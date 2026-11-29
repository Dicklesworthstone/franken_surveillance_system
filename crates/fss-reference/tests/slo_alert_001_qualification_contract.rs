#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, statistical-integrity, and `GATE-060` verifier contract
//! tests for `SLO-ALERT-001` (`fss-x4a.30.60`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_reference::slo_alert_001::{
    AlertGateFixtureSpec, AlertTrialDisposition, AlertTrialRegime, Gate060ExpectedScope,
    Gate060SloAlertRejection, MIN_NOMINAL_ALERT_TRIALS, REQUIRED_ALERT_FAULT_REGIMES,
    SLO_ALERT_001_BEAD_ID, SLO_ALERT_001_COST_ID, SLO_ALERT_001_GATE_ID, SLO_ALERT_001_ID,
    SLO_ALERT_001_MEASUREMENT_SURFACE, SLO_ALERT_001_TARGET_P95_MS, SLO_ALERT_001_TARGET_STATEMENT,
    SeparateDeliveryStatus, SloAlert001PublicStatus, SloAlert001QualificationManifest,
    alert_binomial_p95_ucb_95_ms, alert_nearest_rank_percentile_ms, alert_wilson_lower_bound_95,
    compute_slo_alert_statistics, run_reference_slo_alert_001_campaign, sha256_alert_prefixed_hex,
    verify_gate_060_slo_alert_001,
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
    Ok(sha256_alert_prefixed_hex(&bytes))
}

fn alert_closure_spec() -> Result<AlertGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(AlertGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_alert_001.rs")?,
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

fn reseal(mut m: SloAlert001QualificationManifest) -> SloAlert001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAlert001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_alert_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_alert_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_ALERT_001_ID));
    assert!(slos_md.contains(SLO_ALERT_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_ALERT_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_ALERT_001_COST_ID));
    assert!(cost_toml.contains(SLO_ALERT_001_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_alert_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-ALERT-001\",\"gate_id\":\"GATE-060\",\"cost_id\":\"COST-ALERT-001\"}",
        "{\"slo_id\":\"SLO-ALERT-001\",\"gate_id\":\"GATE-060\",\"cost_id\":\"COST-ALERT-001\"}",
    );
    Ok(())
}

#[test]
fn slo_alert_001_reference_campaign_is_bit_identical_and_passes_gate_060() -> TestResult {
    let start = Instant::now();
    let spec = alert_closure_spec()?;
    let expected_scope = Gate060ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_alert_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_alert_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    assert_eq!(run1.raw_trials.len(), 72);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_cold_trials, 20);
    assert_eq!(run1.statistics.nominal_warm_trials, 40);
    assert_eq!(run1.statistics.nominal_dispatched_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.separate_delivery_verified_trials, 60);
    assert_eq!(run1.statistics.fault_total_trials, 11);
    assert_eq!(run1.statistics.fault_contained_trials, 11);
    assert_eq!(run1.statistics.excluded_unhealthy_channel_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(run1.statistics.total_unresolved_obligations, 0);
    assert_eq!(run1.statistics.total_duplicate_deliveries, 0);
    assert!(run1.statistics.all_semantic_invariants_intact);
    assert!(run1.statistics.p95_dispatch_ms <= SLO_ALERT_001_TARGET_P95_MS);
    assert!(run1.statistics.p95_dispatch_ucb_95_ms <= SLO_ALERT_001_TARGET_P95_MS);
    assert!(run1.statistics.separate_delivery_verify_p95_ms.is_finite());
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.cost_vector.payload_bytes > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);
    assert!(run1.statistics.cost_vector.network_bytes > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.tokens, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_ALERT_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict = verify_gate_060_slo_alert_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_ALERT_001_GATE_ID);
    assert_eq!(verdict.slo_id, SLO_ALERT_001_ID);
    assert_eq!(
        verdict.certified_status,
        SloAlert001PublicStatus::QualifiedReferenceProviderChannelOnly
    );
    assert!(verdict.verified_p95_dispatch_ms <= SLO_ALERT_001_TARGET_P95_MS);
    assert!(verdict.verified_p95_dispatch_ucb_95_ms <= SLO_ALERT_001_TARGET_P95_MS);
    assert!(verdict.verified_separate_delivery_p95_ms.is_finite());

    emit_caplog(
        "slo_alert_001_reference_campaign_is_bit_identical_and_passes_gate_060",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"unresolved_obligations\":0,\"duplicate_deliveries\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"unresolved_obligations\":0,\"duplicate_deliveries\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_060_rejects_all_15_breach_tamper_expiry_drift_conflation_and_overclaim_classes()
-> TestResult {
    let start = Instant::now();
    let spec = alert_closure_spec()?;
    let scope = Gate060ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_alert_001_campaign(spec)?;

    // 1. Registry / scope drift.
    let mut m1 = base.clone();
    m1.fixture.cost_id = "COST-WRONG-999".to_owned();
    assert!(matches!(
        verify_gate_060_slo_alert_001(&reseal(m1), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(matches!(
        verify_gate_060_slo_alert_001(&m2, &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert_eq!(
        verify_gate_060_slo_alert_001(&base, &scope, base.fixture.expires_at_ns + 1),
        Err(Gate060SloAlertRejection::ExpiredOrInvalidValidityWindow)
    );

    // 4. Closure drift.
    let mut drifted_scope = scope.clone();
    drifted_scope.lockfile_digest = "sha256:deadbeef".to_owned();
    assert!(matches!(
        verify_gate_060_slo_alert_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Overclaim: live external network delivery claimed or GlobalAchievedOverclaim.
    let mut m5 = base.clone();
    m5.claims_live_external_channel_delivery = true;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m5), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::OverclaimRefused)
    );
    let mut m5b = base.clone();
    m5b.public_status = SloAlert001PublicStatus::GlobalAchievedOverclaim;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m5b), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::OverclaimRefused)
    );

    // 6. Delivery conflated with dispatch acceptance.
    let mut m6 = base.clone();
    m6.delivery_reported_separately = false;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m6), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::DeliveryConflatedWithDispatch)
    );

    // 7. Unhealthy channel conflated into healthy-channel nominal denominator.
    let mut m7 = base.clone();
    m7.unhealthy_channel_included_in_nominal = true;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m7), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::UnhealthyChannelConflated)
    );

    // 8. Insufficient nominal samples (< 60).
    let mut m8 = base.clone();
    m8.raw_trials
        .retain(|t| !t.regime.is_nominal() || t.trial_id <= 30);
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m8), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::InsufficientOrUnboundedSamples)
    );

    // 9. Statistics recomputation divergence (cooked p95 ignoring raw trials).
    let mut m9 = base.clone();
    m9.statistics.p95_dispatch_ms = 5.0;
    m9.statistics_digest = m9.statistics.digest();
    m9.manifest_digest = m9.compute_manifest_digest();
    assert_eq!(
        verify_gate_060_slo_alert_001(&m9, &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::StatisticsRecomputationDiverged)
    );

    // 10. Unresolved obligation or duplicate delivery.
    let mut m10 = base.clone();
    m10.raw_trials[0].unresolved_obligations = 1;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m10), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::UnresolvedObligationOrDuplicateDelivery)
    );
    let mut m10b = base.clone();
    m10b.raw_trials[0].duplicate_deliveries = 1;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m10b), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::UnresolvedObligationOrDuplicateDelivery)
    );

    // 11. Semantic non-regression failure.
    let mut m11 = base.clone();
    m11.raw_trials[0].semantic_invariants_intact = false;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m11), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::SemanticNonRegressionFailed)
    );

    // 12. Missing required fault regime.
    let mut m12 = base.clone();
    m12.raw_trials
        .retain(|t| t.regime != AlertTrialRegime::LostAckIndeterminate);
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m12), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::MissingOrFailedFaultRegime)
    );

    // 13. Dispatch latency target breached (> 3000 ms).
    let mut m13 = base.clone();
    for t in &mut m13.raw_trials {
        if t.regime.is_nominal() && t.trial_id <= 5 {
            t.dispatch_latency_ms = Some(3_450.0);
        }
    }
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m13), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::LatencyTargetBreached)
    );

    // 14. Dispatch confidence below Wilson floor.
    let mut m14 = base.clone();
    m14.fixture.min_wilson_lcb_95 = 0.99;
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m14), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::DispatchConfidenceBelowFloor)
    );

    // 15. Invalid cost vector (zero network bytes across all trials).
    let mut m15 = base.clone();
    for t in &mut m15.raw_trials {
        t.network_bytes = 0;
    }
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(m15), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::InvalidCostVector)
    );

    emit_caplog(
        "gate_060_rejects_all_15_breach_tamper_expiry_drift_conflation_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":15,\"all_fail_closed\":true}",
        "{\"rejection_classes_verified\":15,\"all_fail_closed\":true}",
    );
    Ok(())
}

#[test]
fn slo_alert_001_never_drops_nominal_failures_and_reports_delivery_separately() -> TestResult {
    let start = Instant::now();
    let spec = alert_closure_spec()?;
    let scope = Gate060ExpectedScope::from_fixture(&spec);
    let mut m = run_reference_slo_alert_001_campaign(spec)?;

    assert_eq!(m.bead_id, SLO_ALERT_001_BEAD_ID);
    assert_eq!(MIN_NOMINAL_ALERT_TRIALS, 60);

    // Verify independent math consistency against exported helpers.
    let nominal_latencies: Vec<f64> = m
        .raw_trials
        .iter()
        .filter(|t| t.regime.is_nominal())
        .map(|t| t.dispatch_latency_ms.unwrap_or(f64::INFINITY))
        .collect();
    assert!(
        (alert_nearest_rank_percentile_ms(&nominal_latencies, 0.95) - m.statistics.p95_dispatch_ms)
            .abs()
            < 1e-9
    );
    assert!(
        (alert_binomial_p95_ucb_95_ms(&nominal_latencies) - m.statistics.p95_dispatch_ucb_95_ms)
            .abs()
            < 1e-9
    );
    assert!(
        (alert_wilson_lower_bound_95(60, 60) - m.statistics.nominal_wilson_lcb_95).abs() < 1e-9
    );

    // Removing separate delivery verification from nominal trials MUST fail GATE-060 even when
    // dispatch latency itself is well under 3000 ms!
    let mut no_sep_delivery = m.clone();
    for t in &mut no_sep_delivery.raw_trials {
        if t.regime.is_nominal() {
            t.separate_delivery_status = SeparateDeliveryStatus::UnverifiedOrIndeterminate;
            t.separate_delivery_verify_ms = None;
        }
    }
    assert_eq!(
        verify_gate_060_slo_alert_001(&reseal(no_sep_delivery), &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::DeliveryConflatedWithDispatch)
    );

    // Injecting 1 failed nominal trial keeps it in the denominator (60) and drives p95 UCB -> +inf,
    // which GATE-060 rejects as LatencyTargetBreached (never silently discarded!).
    m.raw_trials[0].disposition = AlertTrialDisposition::NominalFailedOrTimedOut;
    m.raw_trials[0].dispatch_latency_ms = None;
    let failed_manifest = reseal(m);
    assert_eq!(failed_manifest.statistics.nominal_total_trials, 60);
    assert_eq!(failed_manifest.statistics.nominal_failed_trials, 1);
    assert!(
        failed_manifest
            .statistics
            .p95_dispatch_ucb_95_ms
            .is_infinite()
    );
    assert_eq!(
        verify_gate_060_slo_alert_001(&failed_manifest, &scope, VERIFY_NOW_NS),
        Err(Gate060SloAlertRejection::LatencyTargetBreached)
    );

    // Log-space binomial UCB must not underflow at n>=250 and must fail closed on NaN/negative inputs.
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(
        fss_reference::slo_alert_001::alert_binomial_p95_ucb_95_ms(&s300),
        292.0
    );
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(
        fss_reference::slo_alert_001::alert_binomial_p95_ucb_95_ms(&s15k),
        14_295.0
    );
    let mut with_nan = vec![10.0; 100];
    with_nan[99] = f64::NAN;
    assert_eq!(
        fss_reference::slo_alert_001::alert_binomial_p95_ucb_95_ms(&with_nan),
        f64::INFINITY
    );
    assert_eq!(
        fss_reference::slo_alert_001::alert_nearest_rank_percentile_ms(&with_nan, 0.95),
        f64::INFINITY
    );

    emit_caplog(
        "slo_alert_001_never_drops_nominal_failures_and_reports_delivery_separately",
        start,
        &failed_manifest.manifest_digest,
        "{\"failed_nominal_retained\":true,\"delivery_separated\":true,\"gate_rejected_failure\":true}",
        "{\"failed_nominal_retained\":true,\"delivery_separated\":true,\"gate_rejected_failure\":true}",
    );
    Ok(())
}
