#![forbid(unsafe_code)]
//! Integration, epistemic-integrity, fault-regime, statistical-integrity, and `GATE-110` verifier
//! contract tests for `SLO-QUERY-001` (`fss-x4a.30.61`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_query_001::{
    Gate110Query001ExpectedScope, Gate110SloQuery001Rejection, MIN_NOMINAL_QUERY_TRIALS,
    QueryCacheWarmth, QueryGateFixtureSpec, QueryTrialDisposition, QueryTrialRegime,
    REQUIRED_QUERY_FAULT_REGIMES, SLO_QUERY_001_BEAD_ID, SLO_QUERY_001_COST_ID,
    SLO_QUERY_001_GATE_ID, SLO_QUERY_001_ID, SLO_QUERY_001_LANE_ID, SLO_QUERY_001_MAX_P95_MS,
    SLO_QUERY_001_MEASUREMENT_SURFACE, SLO_QUERY_001_TARGET_STATEMENT, SloQuery001PublicStatus,
    SloQuery001QualificationManifest, binomial_p95_ucb_95, compute_slo_query_001_statistics,
    nearest_rank_percentile, run_reference_slo_query_001_campaign, sha256_prefixed_hex,
    verify_gate_110_slo_query_001, wilson_lower_bound_95,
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

fn live_closure_spec() -> Result<QueryGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(QueryGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_query_001.rs")?,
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

fn reseal(mut m: SloQuery001QualificationManifest) -> SloQuery001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloQuery001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_query_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_query_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_QUERY_001_ID));
    assert!(slos_md.contains(SLO_QUERY_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_QUERY_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_QUERY_001_COST_ID));
    assert!(qual_json.contains(SLO_QUERY_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_query_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-QUERY-001\",\"gate_id\":\"GATE-110\",\"lane_id\":\"QL-AGENT-001\",\"cost_id\":\"COST-QUERY-001\"}",
        "{\"slo_id\":\"SLO-QUERY-001\",\"gate_id\":\"GATE-110\",\"lane_id\":\"QL-AGENT-001\",\"cost_id\":\"COST-QUERY-001\"}",
    );
    Ok(())
}

#[test]
fn slo_query_001_reference_campaign_is_bit_identical_and_satisfies_gate_110() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate110Query001ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_query_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_query_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_QUERY_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_slice, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_succeeded_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_cold_rebuild_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(run1.statistics.total_nominal_model_calls, 0);
    assert_eq!(run1.statistics.total_nominal_tokens, 0);
    assert!(run1.statistics.p95_query_ms <= SLO_QUERY_001_MAX_P95_MS);
    assert!(run1.statistics.p95_query_ucb_95_ms <= SLO_QUERY_001_MAX_P95_MS);
    assert!(run1.statistics.success_wilson_lcb_95 >= run1.fixture.min_success_wilson_lcb_95);
    assert!(run1.statistics.all_nominal_epistemic_preserved);
    assert!(run1.statistics.all_nominal_warm);
    assert!(run1.statistics.all_nominal_without_model_refinement);

    for &regime in REQUIRED_QUERY_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault/cold regime {regime:?}"
        );
    }

    let verdict = verify_gate_110_slo_query_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_QUERY_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_QUERY_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_QUERY_001_ID);
    assert_eq!(verdict.verified_nominal_queries, 60);
    assert!(verdict.verified_p95_query_ms <= SLO_QUERY_001_MAX_P95_MS);
    assert!(verdict.verified_p95_ucb_95_ms <= SLO_QUERY_001_MAX_P95_MS);
    assert_eq!(
        verdict.certified_status,
        SloQuery001PublicStatus::QualifiedWarmLocalIndexProfile
    );

    emit_caplog(
        "slo_query_001_reference_campaign_is_bit_identical_and_satisfies_gate_110",
        start,
        &verdict.verdict_digest,
        "{\"nominal_queries\":60,\"slices\":3,\"fault_and_cold_regimes\":10,\"model_calls\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_queries\":60,\"slices\":3,\"fault_and_cold_regimes\":10,\"model_calls\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_110_rejects_all_15_query_breach_leakage_tamper_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate110Query001ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_query_001_campaign(spec.clone())?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_110_slo_query_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-query-manifest");
    assert!(matches!(
        verify_gate_110_slo_query_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_110_slo_query_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate110SloQuery001Rejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.source_digest = sha256_prefixed_hex(b"drifted-query-source");
    assert!(matches!(
        verify_gate_110_slo_query_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::ClosureDigestDrift(
            "source_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_QUERY_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Latency target breached (p95 / UCB > 100.0 ms).
    let mut m6 = base.clone();
    for t in m6
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.query_latency_ms = Some(125.0);
    }
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::LatencyTargetBreached)
    ));

    // 7. Model refinement leakage (1 model call inside a nominal bounded query).
    let mut m7 = base.clone();
    m7.raw_trials[0].model_calls = 1;
    m7.raw_trials[0].without_model_refinement = false;
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::ModelRefinementLeakage)
    ));

    // 8. Nominal failure / Wilson confidence below floor.
    let mut m8 = base.clone();
    m8.raw_trials[0].disposition = QueryTrialDisposition::NominalQueryFailed;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::SuccessConfidenceBelowFloor)
    ));

    // 9. Epistemic / coverage integrity regression.
    let mut m9 = base.clone();
    m9.raw_trials[0].epistemic_integrity_preserved = false;
    let m9 = reseal(m9);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::EpistemicOrCoverageIntegrityRegression)
    ));

    // 10. Forged statistics diverging from raw trials.
    let mut m10 = base.clone();
    m10.statistics.p95_query_ms = 0.01;
    m10.statistics_digest = m10.statistics.digest();
    m10.manifest_digest = m10.compute_manifest_digest();
    assert!(matches!(
        verify_gate_110_slo_query_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::StatisticsRecomputationDiverged)
    ));

    // 11. Missing mandatory fault regime.
    let mut m11 = base.clone();
    m11.raw_trials
        .retain(|t| t.regime != QueryTrialRegime::CoverageGapReturnsNotObservable);
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::MissingOrFailedFaultRegime)
    ));

    // 12. Cold rebuild conflated into warm local ledger/index surface.
    let mut m12 = base.clone();
    m12.raw_trials[0].warmth = QueryCacheWarmth::ColdRebuild;
    let m12 = reseal(m12);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::ColdStateConflatedInWarmSurface)
    ));

    // 13. Overclaim: GlobalAchievedOverclaim or distributed/GPU scale claim refused.
    let mut m13a = base.clone();
    m13a.public_status = SloQuery001PublicStatus::GlobalAchievedOverclaim;
    let m13a = reseal(m13a);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m13a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::OverclaimRefused)
    ));
    let mut m13b = base.clone();
    m13b.claims_distributed_or_gpu_scale = true;
    let m13b = reseal(m13b);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m13b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::OverclaimRefused)
    ));

    // 14. Invalid cost vector (zero inspected bytes across nominal queries).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.inspected_bytes = 0;
    }
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::InvalidCostVector)
    ));

    // 15. Unclassified failure present.
    let mut m15 = base.clone();
    m15.raw_trials[0].disposition = QueryTrialDisposition::UnclassifiedFailure;
    let m15 = reseal(m15);
    assert!(matches!(
        verify_gate_110_slo_query_001(&m15, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloQuery001Rejection::UnclassifiedFailurePresent)
    ));

    emit_caplog(
        "gate_110_rejects_all_15_query_breach_leakage_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":15}",
        "{\"rejection_classes_verified\":15}",
    );
    Ok(())
}

#[test]
fn slo_query_001_never_drops_failures_and_segregates_cold_rebuilds() -> TestResult {
    let start = Instant::now();
    // Exact statistical primitive boundary checks.
    assert!(binomial_p95_ucb_95(&[2.0; 59]).is_infinite());
    assert!((binomial_p95_ucb_95(&[2.0; 60]) - 2.0).abs() < 1e-12);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    assert!((nearest_rank_percentile(&[1.0, 2.0, 3.0, 4.0, 5.0], 0.95) - 5.0).abs() < 1e-12);
    assert!(wilson_lower_bound_95(60, 60) > 0.93);
    assert!(wilson_lower_bound_95(59, 60) < 0.93);

    let spec = live_closure_spec()?;
    let expected_scope = Gate110Query001ExpectedScope::from_fixture(&spec);
    let mut degraded = run_reference_slo_query_001_campaign(spec)?;
    for t in degraded
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.disposition = QueryTrialDisposition::NominalQueryFailed;
        t.query_latency_ms = None;
    }
    let degraded = reseal(degraded);

    // Failed trials remain inside the denominator and drive p95 to +inf!
    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_failed_trials, 4);
    assert_eq!(degraded.statistics.excluded_cold_rebuild_trials, 1);
    assert!(degraded.statistics.p95_query_ms.is_infinite());
    assert!(verify_gate_110_slo_query_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    emit_caplog(
        "slo_query_001_never_drops_failures_and_segregates_cold_rebuilds",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_failed\":4,\"cold_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_failed\":4,\"cold_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
