#![forbid(unsafe_code)]
//! Integration, benign-exposure distribution, exact Garwood/Poisson 95% UCB, non-degeneracy
//! recall coupling, and standalone `GATE-080` verifier contract tests for `SLO-FALSE-ALERT-001`
//! (`fss-x4a.30.70`).

use std::fs;
use std::path::Path;

use fss_core::{ContentDigest, DigestAlgorithm};
use fss_qual_sim::slo_false_alert_001::{
    FalseAlertGateFixtureSpec, FalseAlertTrialDisposition, FalseAlertTrialRegime,
    Gate080FalseAlertExpectedScope, Gate080FalseAlertRejection, REQUIRED_FALSE_ALERT_FAULT_REGIMES,
    SLO_FALSE_ALERT_001_ALERT_COST_ID, SLO_FALSE_ALERT_001_BEAD_ID, SLO_FALSE_ALERT_001_COST_ID,
    SLO_FALSE_ALERT_001_GATE_ID, SLO_FALSE_ALERT_001_ID, SLO_FALSE_ALERT_001_MEASUREMENT_SURFACE,
    SLO_FALSE_ALERT_001_TARGET_STATEMENT, SloFalseAlert001PublicStatus,
    SloFalseAlert001QualificationManifest, compute_slo_false_alert_001_statistics,
    false_alert_rate_poisson_ucb95, poisson_count_one_sided_ucb95,
    run_reference_slo_false_alert_001_campaign, sha256_prefixed_hex,
    verify_gate_080_slo_false_alert_001,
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

fn live_closure_spec() -> Result<FalseAlertGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(FalseAlertGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_false_alert_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

#[test]
fn slo_false_alert_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_FALSE_ALERT_001_ID));
    assert!(slos_md.contains(SLO_FALSE_ALERT_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_FALSE_ALERT_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_FALSE_ALERT_001_COST_ID));
    assert!(cost_toml.contains(SLO_FALSE_ALERT_001_ALERT_COST_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    println!(
        "CAPLOG {{\"step\":\"slo_false_alert_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"alertCostId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_FALSE_ALERT_001_BEAD_ID,
        SLO_FALSE_ALERT_001_ID,
        SLO_FALSE_ALERT_001_GATE_ID,
        SLO_FALSE_ALERT_001_COST_ID,
        SLO_FALSE_ALERT_001_ALERT_COST_ID,
        slos_digest,
        cost_digest,
    );
    Ok(())
}

#[test]
fn slo_false_alert_001_garwood_poisson_ucb_math_is_monotone_and_exact() -> TestResult {
    let u0 = poisson_count_one_sided_ucb95(0);
    let u1 = poisson_count_one_sided_ucb95(1);
    let u2 = poisson_count_one_sided_ucb95(2);
    let u5 = poisson_count_one_sided_ucb95(5);
    let u10 = poisson_count_one_sided_ucb95(10);

    // Textbook exact Garwood one-sided 95% Poisson count upper bounds: chi2_{0.95, 2(k+1)} / 2.
    assert!((u0 - 2.995_732_273_6).abs() < 1e-6);
    assert!((u1 - 4.743_864_518_4).abs() < 1e-5);
    assert!((u2 - 6.295_793_622_0).abs() < 1e-5);
    assert!((u5 - 10.513_034_908_0).abs() < 1e-5);
    assert!((u10 - 16.962_219_238_0).abs() < 1e-4);
    assert!(u0 < u1 && u1 < u2 && u2 < u5 && u5 < u10);

    // Zero, negative, and NaN exposure denominators must fail conservatively to +inf.
    assert!(false_alert_rate_poisson_ucb95(0, 0.0).is_infinite());
    assert!(false_alert_rate_poisson_ucb95(0, -1.0).is_infinite());
    assert!(false_alert_rate_poisson_ucb95(0, f64::NAN).is_infinite());
    assert!(false_alert_rate_poisson_ucb95(0, f64::INFINITY).is_infinite());

    // 2 false alerts over 60.0 property-days => 6.29579 / 60.0 = 0.10493/day.
    let rate_2_60 = false_alert_rate_poisson_ucb95(2, 60.0);
    assert!((rate_2_60 - (u2 / 60.0)).abs() < 1e-12);
    assert!(rate_2_60 < 0.11);

    println!(
        "CAPLOG {{\"step\":\"slo_false_alert_001_garwood_poisson_ucb_math_is_monotone_and_exact\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"u0\":{:.6},\"u1\":{:.6},\"u2\":{:.6},\"rate2Over60d\":{:.6},\"outcome\":\"pass\"}}",
        SLO_FALSE_ALERT_001_BEAD_ID, SLO_FALSE_ALERT_001_ID, u0, u1, u2, rate_2_60,
    );
    Ok(())
}

#[test]
fn slo_false_alert_001_reference_campaign_is_bit_identical_and_passes_gate_080() -> TestResult {
    let spec = live_closure_spec()?;
    let expected = Gate080FalseAlertExpectedScope::from_fixture(&spec);

    let run1 =
        run_reference_slo_false_alert_001_campaign(spec.clone()).map_err(std::io::Error::other)?;
    let run2 = run_reference_slo_false_alert_001_campaign(spec).map_err(std::io::Error::other)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    assert_eq!(run1.raw_trials.len(), 22);
    assert_eq!(run1.statistics.nominal_total_trials, 12);
    assert_eq!(run1.statistics.nominal_qualified_trials, 12);
    assert_eq!(run1.statistics.fault_total_trials, 10);
    assert_eq!(run1.statistics.fault_contained_trials, 10);
    assert_eq!(run1.statistics.false_accept_count, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(run1.statistics.aggregate_degraded_false_certainty, 0);
    assert_eq!(run1.statistics.aggregate_false_alerts, 2);
    assert!((run1.statistics.aggregate_benign_exposure_property_days - 60.0).abs() < 1e-9);
    assert!(
        run1.statistics
            .aggregate_far_poisson_ucb_95_per_property_day
            <= run1
                .fixture
                .gate_080_max_far_poisson_ucb_95_per_property_day
    );
    assert!(
        run1.statistics.aggregate_observed_far_per_property_day
            <= run1.fixture.gate_080_max_observed_far_per_property_day
    );
    assert!(
        run1.statistics.worst_benign_slice_far_per_property_day
            <= run1
                .fixture
                .gate_080_max_worst_benign_slice_far_per_property_day
    );
    assert!(
        run1.statistics.min_concurrent_threat_recall
            >= run1.fixture.min_non_degeneracy_threat_recall
    );
    assert!(run1.statistics.cost_vector.total_clips_evaluated >= 384);
    assert!(run1.statistics.cost_vector.total_work_units > 0);
    assert!(run1.statistics.cost_vector.total_model_calls > 0);
    assert!(
        (run1
            .statistics
            .cost_vector
            .operator_false_alert_burden_seconds
            - 60.0)
            .abs()
            < 1e-9
    );
    assert_eq!(run1.statistics.cost_vector.network_bytes, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_FALSE_ALERT_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_080_slo_false_alert_001(&run1, &expected, VERIFY_NOW_NS);
    let v2 = verify_gate_080_slo_false_alert_001(&run2, &expected, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-080 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus
    );

    println!(
        "CAPLOG {{\"step\":\"slo_false_alert_001_reference_campaign_is_bit_identical_and_passes_gate_080\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"faultContained\":{},\"benignExposureDays\":{:.2},\"falseAlerts\":{},\"poissonUcb95PerPropDay\":{:.6},\"minConcurrentRecall\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_FALSE_ALERT_001_BEAD_ID,
        SLO_FALSE_ALERT_001_ID,
        SLO_FALSE_ALERT_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.aggregate_benign_exposure_property_days,
        run1.statistics.aggregate_false_alerts,
        run1.statistics
            .aggregate_far_poisson_ucb_95_per_property_day,
        run1.statistics.min_concurrent_threat_recall,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    Ok(())
}

#[test]
fn gate_080_rejects_all_18_false_alert_tamper_spike_degeneracy_and_overclaim_classes() -> TestResult
{
    let spec = live_closure_spec()?;
    let expected = Gate080FalseAlertExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_false_alert_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-false-alert-root");
    let v1 = verify_gate_080_slo_false_alert_001(&m1, &expected, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(v1.rejections.iter().any(
        |r| matches!(r, Gate080FalseAlertRejection::DigestMismatch(k) if k == "manifest_digest")
    ));

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].false_alerts = 9;
    let v2 = verify_gate_080_slo_false_alert_001(&m2, &expected, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(|r| matches!(
        r,
        Gate080FalseAlertRejection::DigestMismatch(k) if k.starts_with("trial_digest:")
    )));

    // 3. Forged summary statistics.
    let mut m3 = base.clone();
    m3.statistics.aggregate_false_alerts = 0;
    let v3 = verify_gate_080_slo_false_alert_001(&m3, &expected, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::StatisticsMismatch(_)))
    );

    // 4. Aggregate Garwood/Poisson 95% UCB ceiling breach via false-alert spike.
    let mut spike_trials = base.raw_trials.clone();
    spike_trials[0].false_alerts = 12;
    spike_trials[0].observed_far_per_property_day = 2.4;
    spike_trials[0].far_poisson_ucb_95_per_property_day =
        false_alert_rate_poisson_ucb95(12, spike_trials[0].benign_exposure_property_days);
    spike_trials[0].trial_digest = spike_trials[0].compute_digest();
    let m4 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        spike_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v4 = verify_gate_080_slo_false_alert_001(&m4, &expected, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(v4.rejections.iter().any(|r| matches!(
        r,
        Gate080FalseAlertRejection::FalseAlertUpperBoundExceeded(_)
    )));

    // 5. Worst single benign-slice FAR burst exceeds slice ceiling.
    let mut slice_trials = base.raw_trials.clone();
    slice_trials[0].worst_benign_slice_far_per_property_day = 2.5;
    slice_trials[0].trial_digest = slice_trials[0].compute_digest();
    let m5 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        slice_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v5 = verify_gate_080_slo_false_alert_001(&m5, &expected, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate080FalseAlertRejection::WorstBenignSliceFarExceeded)
    );

    // 6. Trivial never-alert classifier (0 false alerts, 0.0 threat recall) refused by non-degeneracy lock.
    let mut silent_trials = base.raw_trials.clone();
    silent_trials[0].false_alerts = 0;
    silent_trials[0].observed_far_per_property_day = 0.0;
    silent_trials[0].concurrent_threat_recall = 0.0;
    silent_trials[0].trial_digest = silent_trials[0].compute_digest();
    let m6 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        silent_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v6 = verify_gate_080_slo_false_alert_001(&m6, &expected, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(v6.rejections.contains(
        &Gate080FalseAlertRejection::DegeneracyOrSafetyConstraintBreach(
            "non_degeneracy_threat_recall_collapsed".to_owned()
        )
    ));

    // 7. Degraded camera false certainty refused.
    let mut deg_trials = base.raw_trials.clone();
    deg_trials[0].degraded_false_certainty_count = 1;
    deg_trials[0].trial_digest = deg_trials[0].compute_digest();
    let m7 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        deg_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v7 = verify_gate_080_slo_false_alert_001(&m7, &expected, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(v7.rejections.contains(
        &Gate080FalseAlertRejection::DegeneracyOrSafetyConstraintBreach(
            "degraded_camera_false_certainty_detected".to_owned()
        )
    ));

    // 8. Insufficient aggregate benign exposure (< 30.0 property-days).
    let mut short_exposure = base.raw_trials.clone();
    for t in &mut short_exposure {
        if t.regime.is_nominal() {
            t.benign_exposure_property_days = 1.0; // 12 * 1.0 = 12.0 < 30.0
            t.trial_digest = t.compute_digest();
        }
    }
    let m8 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        short_exposure,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v8 = verify_gate_080_slo_false_alert_001(&m8, &expected, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::InsufficientBenignExposure(_)))
    );

    // 9. Insufficient nominal campaigns (4 < MIN_NOMINAL_FALSE_ALERT_TRIALS).
    let mut few: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| !t.regime.is_nominal())
        .cloned()
        .collect();
    few.extend(
        base.raw_trials
            .iter()
            .filter(|t| t.regime.is_nominal())
            .take(4)
            .cloned(),
    );
    let m9 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        few,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v9 = verify_gate_080_slo_false_alert_001(&m9, &expected, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::InsufficientBenignExposure(_)))
    );

    // 10. Missing required fault regime (dropping TrivialNeverAlertClassifierRejected).
    let no_degen: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != FalseAlertTrialRegime::TrivialNeverAlertClassifierRejected)
        .cloned()
        .collect();
    let m10 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        no_degen,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v10 = verify_gate_080_slo_false_alert_001(&m10, &expected, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate080FalseAlertRejection::MissingRequiredFaultRegime(
                FalseAlertTrialRegime::TrivialNeverAlertClassifierRejected
            ))
    );

    // 11. Laboratory digest in trial report root refused (INV-032).
    let mut lab_trials = base.raw_trials.clone();
    lab_trials[0].eval_report_root_digest = Some(ContentDigest::new_laboratory(
        DigestAlgorithm::Sha256,
        [7u8; 32],
    ));
    lab_trials[0].trial_digest = lab_trials[0].compute_digest();
    let m11 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        lab_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v11 = verify_gate_080_slo_false_alert_001(&m11, &expected, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate080FalseAlertRejection::LabDigestRefused)
    );

    // 12. Plane lock violation (grants_effect_authority == true).
    let mut m12 = base.clone();
    m12.grants_effect_authority = true;
    m12.manifest_digest = m12.compute_manifest_digest();
    let v12 = verify_gate_080_slo_false_alert_001(&m12, &expected, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::PlaneLockViolated(_)))
    );

    // 13. Expired proof.
    let v13 = verify_gate_080_slo_false_alert_001(
        &base,
        &expected,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::ExpiredProof { .. }))
    );

    // 14. Weakened GATE-080 Poisson UCB ceiling refused.
    let mut weak_spec = spec.clone();
    weak_spec.gate_080_max_far_poisson_ucb_95_per_property_day = 5.0;
    let m14 = SloFalseAlert001QualificationManifest::seal(
        weak_spec,
        base.raw_trials.clone(),
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v14 = verify_gate_080_slo_false_alert_001(&m14, &expected, VERIFY_NOW_NS);
    assert!(!v14.is_qualified());
    assert!(
        v14.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::ScopeOrGenerationDrift(_)))
    );

    // 15. Overclaim: GlobalAchievedOverclaim refused.
    let m15 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloFalseAlert001PublicStatus::GlobalAchievedOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v15 = verify_gate_080_slo_false_alert_001(&m15, &expected, VERIFY_NOW_NS);
    assert!(!v15.is_qualified());
    assert!(
        v15.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 16. Overclaim: UnmeasuredPropertyFleetOverclaim & claims_unmeasured_customer_fleet_far refused.
    let mut fleet_spec = spec.clone();
    fleet_spec.claims_unmeasured_customer_fleet_far = true;
    let m16 = SloFalseAlert001QualificationManifest::seal(
        fleet_spec,
        base.raw_trials.clone(),
        SloFalseAlert001PublicStatus::UnmeasuredPropertyFleetOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v16 = verify_gate_080_slo_false_alert_001(&m16, &expected, VERIFY_NOW_NS);
    assert!(!v16.is_qualified());
    assert!(
        v16.rejections
            .iter()
            .any(|r| matches!(r, Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 17. Self-declared NotQualified cannot be upgraded & NaN Wilson floor cannot bypass.
    let m17 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloFalseAlert001PublicStatus::NotQualified,
    )
    .map_err(std::io::Error::other)?;
    let v17 = verify_gate_080_slo_false_alert_001(&m17, &expected, VERIFY_NOW_NS);
    assert!(!v17.is_qualified());
    assert!(
        v17.rejections
            .contains(&Gate080FalseAlertRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    let mut nan_spec = spec.clone();
    nan_spec.min_campaign_wilson_lcb_95 = f64::NAN;
    let m_nan = SloFalseAlert001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v_nan = verify_gate_080_slo_false_alert_001(&m_nan, &expected, VERIFY_NOW_NS);
    assert!(!v_nan.is_qualified());
    assert!(
        v_nan
            .rejections
            .contains(&Gate080FalseAlertRejection::MetadataMismatch(
                "min_campaign_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 18. Duplicate trial_id inflation refused.
    let mut dup_trials = base.raw_trials.clone();
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m18 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        dup_trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v18 = verify_gate_080_slo_false_alert_001(&m18, &expected, VERIFY_NOW_NS);
    assert!(!v18.is_qualified());
    assert!(v18.rejections.iter().any(|r| matches!(
        r,
        Gate080FalseAlertRejection::MetadataMismatch(s) if s.starts_with("duplicate_or_empty_trial_id:")
    )));

    // 19. Per-trial raw-count vs claimed-FAR / Poisson-UCB / worst-slice forgery refused fail-closed!
    let mut forged_far = base.raw_trials.clone();
    forged_far[4].observed_far_per_property_day = 0.0; // false_alerts == 1 over 5.0 days != 0.0!
    forged_far[4].trial_digest = forged_far[4].compute_digest();
    let m19 = SloFalseAlert001QualificationManifest::seal(
        spec.clone(),
        forged_far,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v19 = verify_gate_080_slo_false_alert_001(&m19, &expected, VERIFY_NOW_NS);
    assert!(!v19.is_qualified());
    assert!(v19.rejections.iter().any(|r| matches!(
        r,
        Gate080FalseAlertRejection::StatisticsMismatch(s)
            if s.starts_with("nominal_trial_count_rate_inconsistency:")
    )));

    let mut forged_worst_slice = base.raw_trials;
    forged_worst_slice[4].worst_benign_slice_far_per_property_day = 0.0; // < observed_far 0.2!
    forged_worst_slice[4].trial_digest = forged_worst_slice[4].compute_digest();
    let m19b = SloFalseAlert001QualificationManifest::seal(
        spec,
        forged_worst_slice,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let v19b = verify_gate_080_slo_false_alert_001(&m19b, &expected, VERIFY_NOW_NS);
    assert!(!v19b.is_qualified());
    assert!(v19b.rejections.iter().any(|r| matches!(
        r,
        Gate080FalseAlertRejection::StatisticsMismatch(s)
            if s.starts_with("nominal_trial_count_rate_inconsistency:")
    )));

    println!(
        "CAPLOG {{\"step\":\"gate_080_rejects_all_18_false_alert_tamper_spike_degeneracy_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":19,\"outcome\":\"pass\"}}",
        SLO_FALSE_ALERT_001_BEAD_ID, SLO_FALSE_ALERT_001_ID, SLO_FALSE_ALERT_001_GATE_ID,
    );
    Ok(())
}

#[test]
fn slo_false_alert_001_never_drops_false_alert_bursts_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected = Gate080FalseAlertExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_false_alert_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    let mut degraded = base.raw_trials;
    let mut mutated = 0usize;
    for t in &mut degraded {
        if t.regime.is_nominal() && mutated < 2 {
            t.disposition = FalseAlertTrialDisposition::FalseAlertOrDegeneracyBreach;
            t.censoring_or_fault_reason = "injected_benign_false_alert_burst".to_owned();
            t.trial_digest = t.compute_digest();
            mutated += 1;
        }
    }
    assert_eq!(mutated, 2);

    let stats = compute_slo_false_alert_001_statistics(&degraded, &spec);
    assert_eq!(stats.nominal_total_trials, 12);
    assert_eq!(stats.nominal_qualified_trials, 10);
    assert!(stats.campaign_compliance_wilson_lcb_95 < spec.min_campaign_wilson_lcb_95);

    let manifest = SloFalseAlert001QualificationManifest::seal(
        spec,
        degraded,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(std::io::Error::other)?;
    let verdict = verify_gate_080_slo_false_alert_001(&manifest, &expected, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate080FalseAlertRejection::CampaignWilsonLowerBoundBelowFloor)
    );

    println!(
        "CAPLOG {{\"step\":\"slo_false_alert_001_never_drops_false_alert_bursts_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalQualified\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_FALSE_ALERT_001_BEAD_ID,
        SLO_FALSE_ALERT_001_ID,
        stats.nominal_total_trials,
        stats.nominal_qualified_trials,
        stats.campaign_compliance_wilson_lcb_95,
        verdict.status.as_str(),
    );
    Ok(())
}
