#![forbid(unsafe_code)]
//! Integration, sealed-corpus AUPRC maximization, split-leakage, floor-constraint, statistical-
//! integrity, and standalone `GATE-080` verifier contract tests for `SLO-QUALITY-001` (`fss-x4a.30.68`).

use std::fs;
use std::path::Path;

use fss_core::{ContentDigest, DigestAlgorithm};
use fss_qual_sim::slo_quality_001::{
    Gate080QualityExpectedScope, Gate080QualityRejection, MIN_NOMINAL_QUALITY_TRIALS,
    QualityGateFixtureSpec, QualityTrialDisposition, QualityTrialRegime,
    REQUIRED_QUALITY_FAULT_REGIMES, SLO_QUALITY_001_BEAD_ID, SLO_QUALITY_001_COST_ID,
    SLO_QUALITY_001_GATE_ID, SLO_QUALITY_001_ID, SLO_QUALITY_001_MEASUREMENT_SURFACE,
    SLO_QUALITY_001_TARGET_STATEMENT, SloQuality001PublicStatus,
    SloQuality001QualificationManifest, compute_slo_quality_001_statistics,
    run_reference_slo_quality_001_campaign, sha256_prefixed_hex, verify_gate_080_slo_quality_001,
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

fn live_closure_spec() -> Result<QualityGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(QualityGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_quality_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

#[test]
fn slo_quality_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_QUALITY_001_ID));
    assert!(slos_md.contains(SLO_QUALITY_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_QUALITY_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_QUALITY_001_COST_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    println!(
        "CAPLOG {{\"step\":\"slo_quality_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUALITY_001_BEAD_ID,
        SLO_QUALITY_001_ID,
        SLO_QUALITY_001_GATE_ID,
        SLO_QUALITY_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    Ok(())
}

#[test]
fn slo_quality_001_reference_campaign_is_bit_identical_and_passes_gate_080() -> TestResult {
    let spec = live_closure_spec()?;
    let expected = Gate080QualityExpectedScope::from_fixture(&spec);

    let run1 =
        run_reference_slo_quality_001_campaign(spec.clone()).map_err(std::io::Error::other)?;
    let run2 = run_reference_slo_quality_001_campaign(spec).map_err(std::io::Error::other)?;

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
    assert_eq!(run1.statistics.total_nominal_degraded_false_certainty, 0);
    assert!(run1.statistics.mean_candidate_auprc > run1.statistics.mean_baseline_auprc);
    assert!(run1.statistics.min_candidate_auprc >= run1.fixture.release_min_auprc);
    assert!(
        run1.statistics.worst_recall_wilson_lcb_95 >= run1.fixture.release_min_recall_wilson_lcb_95
    );
    assert!(
        run1.statistics.worst_far_per_property_day <= run1.fixture.release_max_far_per_property_day
    );
    assert!(run1.statistics.cost_vector.total_clips_evaluated >= 480);
    assert!(run1.statistics.cost_vector.total_work_units > 0);
    assert!(run1.statistics.cost_vector.total_model_calls > 0);
    assert_eq!(run1.statistics.cost_vector.network_bytes, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_QUALITY_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_080_slo_quality_001(&run1, &expected, VERIFY_NOW_NS);
    let v2 = verify_gate_080_slo_quality_001(&run2, &expected, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-080 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture
    );

    println!(
        "CAPLOG {{\"step\":\"slo_quality_001_reference_campaign_is_bit_identical_and_passes_gate_080\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalQualified\":{},\"faultTotal\":{},\"faultContained\":{},\"meanCandidateAuprc\":{:.6},\"meanBaselineAuprc\":{:.6},\"worstRecallLcb95\":{:.6},\"worstFarPerPropDay\":{:.6},\"worstEce\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUALITY_001_BEAD_ID,
        SLO_QUALITY_001_ID,
        SLO_QUALITY_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_qualified_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.mean_candidate_auprc,
        run1.statistics.mean_baseline_auprc,
        run1.statistics.worst_recall_wilson_lcb_95,
        run1.statistics.worst_far_per_property_day,
        run1.statistics.worst_ece,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    Ok(())
}

#[test]
fn gate_080_rejects_all_17_quality_floor_tamper_drift_and_overclaim_classes() -> TestResult {
    let spec = live_closure_spec()?;
    let expected = Gate080QualityExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_quality_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-quality-root");
    let v1 = verify_gate_080_slo_quality_001(&m1, &expected, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(v1.rejections.iter().any(
        |r| matches!(r, Gate080QualityRejection::DigestMismatch(k) if k == "manifest_digest")
    ));

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].candidate_auprc = 0.999;
    let v2 = verify_gate_080_slo_quality_001(&m2, &expected, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate080QualityRejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics.
    let mut m3 = base.clone();
    m3.statistics.mean_candidate_auprc = 0.50;
    let v3 = verify_gate_080_slo_quality_001(&m3, &expected, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate080QualityRejection::StatisticsMismatch(_)))
    );

    // 4. Candidate AUPRC regressed below baseline.
    let mut reg_trials = base.raw_trials.clone();
    reg_trials[0].candidate_auprc = reg_trials[0].baseline_auprc - 0.05;
    reg_trials[0].trial_digest = reg_trials[0].compute_digest();
    let m4 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        reg_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v4 = verify_gate_080_slo_quality_001(&m4, &expected, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate080QualityRejection::AuprcTargetOrBaselineBreach)
    );

    // 5. Recall Wilson 95% LCB floor breach despite high AUPRC.
    let mut rec_trials = base.raw_trials.clone();
    rec_trials[0].recall_wilson_lcb_95 = 0.40;
    rec_trials[0].trial_digest = rec_trials[0].compute_digest();
    let m5 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        rec_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v5 = verify_gate_080_slo_quality_001(&m5, &expected, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(v5.rejections.contains(
        &Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
            "recall_wilson_lcb_95_below_floor".to_owned()
        )
    ));

    // 6. False-alert per property-day ceiling breach despite high AUPRC.
    let mut far_trials = base.raw_trials.clone();
    far_trials[0].false_alerts_per_property_day = 2.5;
    far_trials[0].trial_digest = far_trials[0].compute_digest();
    let m6 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        far_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v6 = verify_gate_080_slo_quality_001(&m6, &expected, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(v6.rejections.contains(
        &Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
            "false_alert_rate_exceeds_ceiling".to_owned()
        )
    ));

    // 7. Degraded camera false-certainty breach.
    let mut deg_trials = base.raw_trials.clone();
    deg_trials[0].degraded_false_certainty_count = 1;
    deg_trials[0].trial_digest = deg_trials[0].compute_digest();
    let m7 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        deg_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v7 = verify_gate_080_slo_quality_001(&m7, &expected, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(v7.rejections.contains(
        &Gate080QualityRejection::RecallFalseAlertOrCalibrationConstraintBreach(
            "degraded_camera_false_certainty_detected".to_owned()
        )
    ));

    // 8. Insufficient nominal trials (4 < MIN_NOMINAL_QUALITY_TRIALS).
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
    let m8 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        few,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v8 = verify_gate_080_slo_quality_001(&m8, &expected, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate080QualityRejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_QUALITY_TRIALS,
            })
    );

    // 9. Missing required fault regime (dropping DevSplitClipLeakageRefused).
    let no_leak: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != QualityTrialRegime::DevSplitClipLeakageRefused)
        .cloned()
        .collect();
    let m9 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        no_leak,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v9 = verify_gate_080_slo_quality_001(&m9, &expected, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .contains(&Gate080QualityRejection::MissingRequiredFaultRegime(
                QualityTrialRegime::DevSplitClipLeakageRefused
            ))
    );

    // 10. Laboratory digest in trial report root refused (INV-032).
    let mut lab_trials = base.raw_trials.clone();
    lab_trials[0].eval_report_root_digest = Some(ContentDigest::new_laboratory(
        DigestAlgorithm::Sha256,
        [5u8; 32],
    ));
    lab_trials[0].trial_digest = lab_trials[0].compute_digest();
    let m10 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        lab_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v10 = verify_gate_080_slo_quality_001(&m10, &expected, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate080QualityRejection::LabDigestRefused)
    );

    // 11. Plane lock violation (authorizes_deployment_promotion == true).
    let mut m11 = base.clone();
    m11.authorizes_deployment_promotion = true;
    m11.manifest_digest = m11.compute_manifest_digest();
    let v11 = verify_gate_080_slo_quality_001(&m11, &expected, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .iter()
            .any(|r| matches!(r, Gate080QualityRejection::PlaneLockViolated(_)))
    );

    // 12. Expired proof.
    let v12 = verify_gate_080_slo_quality_001(
        &base,
        &expected,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate080QualityRejection::ExpiredProof { .. }))
    );

    // 13. Scope / corpus / release-floor weakening drift.
    let mut weak_spec = spec.clone();
    weak_spec.release_min_auprc = 0.10;
    let m13 = SloQuality001QualificationManifest::seal(
        weak_spec,
        base.raw_trials.clone(),
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v13 = verify_gate_080_slo_quality_001(&m13, &expected, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .contains(&Gate080QualityRejection::ScopeOrGenerationDrift(
                "release_floors_weakened_or_non_finite".to_owned()
            ))
    );

    // 14. Overclaim: GlobalAchievedOverclaim refused.
    let m14 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloQuality001PublicStatus::GlobalAchievedOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v14 = verify_gate_080_slo_quality_001(&m14, &expected, VERIFY_NOW_NS);
    assert!(!v14.is_qualified());
    assert!(
        v14.rejections
            .iter()
            .any(|r| matches!(r, Gate080QualityRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 15. Overclaim: UniversalWorldGeneralizationOverclaim refused.
    let m15 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloQuality001PublicStatus::UniversalWorldGeneralizationOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v15 = verify_gate_080_slo_quality_001(&m15, &expected, VERIFY_NOW_NS);
    assert!(!v15.is_qualified());
    assert!(
        v15.rejections
            .iter()
            .any(|r| matches!(r, Gate080QualityRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 16. Self-declared NotQualified cannot be upgraded & NaN Wilson floor cannot bypass.
    let m16 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloQuality001PublicStatus::NotQualified,
    )
    .map_err(std::io::Error::other)?;
    let v16 = verify_gate_080_slo_quality_001(&m16, &expected, VERIFY_NOW_NS);
    assert!(!v16.is_qualified());
    assert!(
        v16.rejections
            .contains(&Gate080QualityRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let m_nan = SloQuality001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v_nan = verify_gate_080_slo_quality_001(&m_nan, &expected, VERIFY_NOW_NS);
    assert!(!v_nan.is_qualified());
    assert!(
        v_nan
            .rejections
            .contains(&Gate080QualityRejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 17. Duplicate trial_id inflation refused.
    let mut dup_trials = base.raw_trials.clone();
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m17 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        dup_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v17 = verify_gate_080_slo_quality_001(&m17, &expected, VERIFY_NOW_NS);
    assert!(!v17.is_qualified());
    assert!(v17.rejections.iter().any(|r| matches!(
        r,
        Gate080QualityRejection::MetadataMismatch(s) if s.starts_with("duplicate_or_empty_trial_id:")
    )));

    // 18. Per-trial raw-count vs claimed-rate forgery (0 true positives while claiming 1.0 recall
    //     or impossible true_positives > observable_threat_count) refused fail-closed!
    let mut forged_rate_trials = base.raw_trials.clone();
    forged_rate_trials[0].true_positives = 0;
    forged_rate_trials[0].trial_digest = forged_rate_trials[0].compute_digest();
    let m18 = SloQuality001QualificationManifest::seal(
        spec.clone(),
        forged_rate_trials,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v18 = verify_gate_080_slo_quality_001(&m18, &expected, VERIFY_NOW_NS);
    assert!(!v18.is_qualified());
    assert!(v18.rejections.iter().any(|r| matches!(
        r,
        Gate080QualityRejection::StatisticsMismatch(s)
            if s.starts_with("nominal_trial_count_rate_inconsistency:")
    )));

    let mut impossible_counts = base.raw_trials;
    impossible_counts[0].true_positives = impossible_counts[0].observable_threat_count + 1;
    impossible_counts[0].trial_digest = impossible_counts[0].compute_digest();
    let m18b = SloQuality001QualificationManifest::seal(
        spec,
        impossible_counts,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let v18b = verify_gate_080_slo_quality_001(&m18b, &expected, VERIFY_NOW_NS);
    assert!(!v18b.is_qualified());
    assert!(v18b.rejections.iter().any(|r| matches!(
        r,
        Gate080QualityRejection::StatisticsMismatch(s)
            if s.starts_with("nominal_trial_count_rate_inconsistency:")
    )));

    println!(
        "CAPLOG {{\"step\":\"gate_080_rejects_all_17_quality_floor_tamper_drift_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":18,\"outcome\":\"pass\"}}",
        SLO_QUALITY_001_BEAD_ID, SLO_QUALITY_001_ID, SLO_QUALITY_001_GATE_ID,
    );
    Ok(())
}

#[test]
fn slo_quality_001_never_drops_nominal_breaches_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected = Gate080QualityExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_quality_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    let mut degraded = base.raw_trials;
    let mut mutated = 0usize;
    for t in &mut degraded {
        if t.regime.is_nominal() && mutated < 2 {
            t.disposition = QualityTrialDisposition::ConstraintOrQualityBreach;
            t.censoring_or_fault_reason = "injected_nominal_quality_regression".to_owned();
            t.trial_digest = t.compute_digest();
            mutated += 1;
        }
    }
    assert_eq!(mutated, 2);

    let stats = compute_slo_quality_001_statistics(&degraded, &spec);
    assert_eq!(stats.nominal_total_trials, 12);
    assert_eq!(stats.nominal_qualified_trials, 10);
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloQuality001QualificationManifest::seal(
        spec,
        degraded,
        SloQuality001PublicStatus::QualifiedScopedSealedCorpusFixture,
    )
    .map_err(std::io::Error::other)?;
    let verdict = verify_gate_080_slo_quality_001(&manifest, &expected, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate080QualityRejection::WilsonLowerBoundBelowFloor)
    );

    println!(
        "CAPLOG {{\"step\":\"slo_quality_001_never_drops_nominal_breaches_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalQualified\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUALITY_001_BEAD_ID,
        SLO_QUALITY_001_ID,
        stats.nominal_total_trials,
        stats.nominal_qualified_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    Ok(())
}
