#![forbid(unsafe_code)]
//! Integration, fault-matrix, statistical-integrity, and `GATE-070` verifier contract tests
//! for `SLO-CAL-001` (`fss-x4a.30.63`).
//!
//! Emits structured, secret-free `CAPLOG` JSON lines binding exact repository closure digests
//! (`rust-toolchain.toml`, `Cargo.lock`, `registries/SLOS.md`,
//! `architecture/operation_cost_registry.toml`), raw trial digests, statistical distributions,
//! Wilson 95% lower confidence bounds, cost vectors, and standalone `GATE-070` verdicts.

use std::path::Path;

use fss_geometry::slo_cal_001::{
    CalGateFixtureSpec, CertificateDisposition, Gate070ExpectedScope, Gate070Rejection,
    MIN_NOMINAL_SAMPLES, REQUIRED_FAULT_REGIMES, SLO_CAL_001_BEAD_ID, SLO_CAL_001_COST_ID,
    SLO_CAL_001_GATE_ID, SLO_CAL_001_ID, SLO_CAL_001_MEASUREMENT_SURFACE,
    SLO_CAL_001_TARGET_STATEMENT, SloCal001PublicStatus, SloCal001QualificationManifest,
    TrialRegime, compute_slo_cal_statistics, run_reference_slo_cal_001_campaign,
    sha256_prefixed_hex, verify_gate_070, wilson_lower_bound_95,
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
    let bytes = std::fs::read(repo_root().join(rel))?;
    Ok(sha256_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<CalGateFixtureSpec, Box<dyn std::error::Error>> {
    let source_closure_digest = hash_repo_file("crates/fss-geometry/src/slo_cal_001.rs")?;
    let toolchain_digest = hash_repo_file("rust-toolchain.toml")?;
    let lockfile_digest = hash_repo_file("Cargo.lock")?;
    let slos_registry_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_registry_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    Ok(CalGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        source_closure_digest,
        toolchain_digest,
        lockfile_digest,
        slos_registry_digest,
        cost_registry_digest,
    ))
}

#[test]
fn slo_cal_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = std::fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        std::fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_CAL_001_ID));
    assert!(slos_md.contains(SLO_CAL_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_CAL_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_CAL_001_COST_ID));
    assert!(cost_toml.contains(SLO_CAL_001_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    println!(
        "CAPLOG {{\"step\":\"slo_cal_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CAL_001_BEAD_ID,
        SLO_CAL_001_ID,
        SLO_CAL_001_GATE_ID,
        SLO_CAL_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    Ok(())
}

#[test]
fn slo_cal_001_reference_campaign_is_bit_identical_and_passes_gate_070() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate070ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_cal_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_cal_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent executions.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    // Every single nominal and fault trial is retained verbatim.
    assert_eq!(run1.raw_trials.len(), 27);
    assert_eq!(run1.statistics.nominal_total_trials, 16);
    assert_eq!(run1.statistics.nominal_accepted_trials, 16);
    assert_eq!(run1.statistics.nominal_spatial_trials, 10);
    assert_eq!(run1.statistics.nominal_temporal_trials, 6);
    assert_eq!(run1.statistics.fault_total_trials, 11);
    assert_eq!(run1.statistics.fault_contained_trials, 11);
    assert_eq!(run1.statistics.false_accept_count, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.worst_nominal_train_rms_px <= run1.fixture.max_reprojection_rms_px);
    assert!(
        run1.statistics.worst_nominal_holdout_max_px <= run1.fixture.max_holdout_reprojection_px
    );
    assert!(run1.statistics.worst_nominal_time_error_ns <= run1.fixture.max_time_residual_ns);
    assert!(
        run1.statistics.worst_nominal_interval_reprojection_px
            <= run1.fixture.max_time_residual_reprojection_px
    );
    assert!(run1.statistics.cost_vector.total_work_units > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict1 = verify_gate_070(&run1, &expected_scope, VERIFY_NOW_NS);
    let verdict2 = verify_gate_070(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        verdict1.is_qualified(),
        "unexpected rejections: {:?}",
        verdict1.rejections
    );
    assert_eq!(verdict1.verdict_digest, verdict2.verdict_digest);
    assert_eq!(
        verdict1.status,
        SloCal001PublicStatus::QualifiedScopedFixture
    );

    let spatial_p95 = run1
        .statistics
        .spatial_holdout_max_px
        .map(|s| s.p95)
        .unwrap_or(f64::NAN);
    let temporal_p95_ns = run1
        .statistics
        .temporal_offset_error_ns
        .map(|s| s.p95)
        .unwrap_or(f64::NAN);

    println!(
        "CAPLOG {{\"step\":\"slo_cal_001_reference_campaign_is_bit_identical_and_passes_gate_070\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalAccepted\":{},\"faultTotal\":{},\"faultContained\":{},\"falseAccepts\":{},\"wilsonLcb95\":{:.6},\"worstTrainRmsPx\":{:.6},\"worstHoldoutMaxPx\":{:.6},\"holdoutMaxP95Px\":{:.6},\"worstTimeErrorNs\":{},\"timeErrorP95Ns\":{:.1},\"totalWorkUnits\":{},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CAL_001_BEAD_ID,
        SLO_CAL_001_ID,
        SLO_CAL_001_GATE_ID,
        verdict1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_accepted_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.false_accept_count,
        run1.statistics.nominal_wilson_lcb_95,
        run1.statistics.worst_nominal_train_rms_px,
        run1.statistics.worst_nominal_holdout_max_px,
        spatial_p95,
        run1.statistics.worst_nominal_time_error_ns,
        temporal_p95_ns,
        run1.statistics.cost_vector.total_work_units,
        run1.manifest_digest,
        verdict1.verdict_digest,
    );
    Ok(())
}

#[test]
fn gate_070_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate070ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_cal_001_campaign(spec.clone())?;

    // 1. Tampered manifest root digest.
    let mut m_tamper_root = base.clone();
    m_tamper_root.manifest_digest = sha256_prefixed_hex(b"forged-manifest");
    let v1 = verify_gate_070(&m_tamper_root, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections
            .iter()
            .any(|r| matches!(r, Gate070Rejection::DigestMismatch(k) if k == "manifest_digest"))
    );

    // 2. Tampered raw trial value without resealing -> trial digest + raw digest + stats mismatch.
    let mut m_tamper_trial = base.clone();
    m_tamper_trial.raw_trials[0].holdout_max_px = Some(0.0);
    let v2 = verify_gate_070(&m_tamper_trial, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate070Rejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged statistics summary disagreeing with raw trials.
    let mut m_forged_stats = base.clone();
    m_forged_stats.statistics.worst_nominal_train_rms_px = 0.0;
    let v3 = verify_gate_070(&m_forged_stats, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate070Rejection::StatisticsMismatch(_)))
    );

    // 4. Reprojection residual bound breach (resealed with honest digest, tightened threshold).
    let mut tight_rep_spec = spec.clone();
    tight_rep_spec.max_reprojection_rms_px = 0.000_001;
    let tight_rep_scope = Gate070ExpectedScope::from_fixture(&tight_rep_spec);
    let m_rep_breach = SloCal001QualificationManifest::seal(
        tight_rep_spec,
        base.raw_trials.clone(),
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v4 = verify_gate_070(&m_rep_breach, &tight_rep_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate070Rejection::ReprojectionBoundExceeded)
    );

    // 5. Time residual bound breach (nominal temporal trial exceeds max_time_residual_ns).
    let mut time_breach_trials = base.raw_trials.clone();
    if let Some(t) = time_breach_trials
        .iter_mut()
        .find(|t| t.regime == TrialRegime::Nominal && t.time_offset_error_ns.is_some())
    {
        t.time_offset_error_ns = Some(spec.max_time_residual_ns + 1);
        t.trial_digest = t.compute_digest();
    }
    let m_time_breach = SloCal001QualificationManifest::seal(
        spec.clone(),
        time_breach_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v5 = verify_gate_070(&m_time_breach, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate070Rejection::TimeResidualBoundExceeded)
    );

    // 6. Insufficient nominal sample count (only 3 nominal trials < MIN_NOMINAL_SAMPLES).
    let mut few_trials: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| !t.regime.is_nominal())
        .cloned()
        .collect();
    few_trials.extend(
        base.raw_trials
            .iter()
            .filter(|t| t.regime.is_nominal())
            .take(3)
            .cloned(),
    );
    let m_few = SloCal001QualificationManifest::seal(
        spec.clone(),
        few_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v6 = verify_gate_070(&m_few, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate070Rejection::InsufficientSamples {
                observed: 3,
                required: MIN_NOMINAL_SAMPLES,
            })
    );

    // 7. Semantic regression: fault trial falsely marked Accepted.
    let mut false_accept_trials = base.raw_trials.clone();
    if let Some(f) = false_accept_trials
        .iter_mut()
        .find(|t| t.regime == TrialRegime::StaleGeneration)
    {
        f.disposition = CertificateDisposition::Accepted;
        f.censoring_or_exclusion_reason = "none".to_owned();
        f.trial_digest = f.compute_digest();
    }
    let m_false_accept = SloCal001QualificationManifest::seal(
        spec.clone(),
        false_accept_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v7 = verify_gate_070(&m_false_accept, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .contains(&Gate070Rejection::SemanticRegressionFalseAccept { count: 1 })
    );

    // 8. Unclassified non-accepted trial (missing exclusion/refusal reason).
    let mut unclass_trials = base.raw_trials.clone();
    if let Some(f) = unclass_trials
        .iter_mut()
        .find(|t| t.regime == TrialRegime::Cancellation)
    {
        f.censoring_or_exclusion_reason = "none".to_owned();
        f.trial_digest = f.compute_digest();
    }
    let m_unclass = SloCal001QualificationManifest::seal(
        spec.clone(),
        unclass_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v8 = verify_gate_070(&m_unclass, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate070Rejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 9. Missing required fault regime (dropping Cancellation trials).
    let no_cancel_trials: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != TrialRegime::Cancellation)
        .cloned()
        .collect();
    let m_no_cancel = SloCal001QualificationManifest::seal(
        spec.clone(),
        no_cancel_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v9 = verify_gate_070(&m_no_cancel, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .contains(&Gate070Rejection::MissingRequiredFaultRegime(
                TrialRegime::Cancellation
            ))
    );

    // 10. Expired proof (now_ns past validity_window_ns).
    let expired_now = ISSUED_AT_NS + spec.validity_window_ns + 1;
    let v10 = verify_gate_070(&base, &expected_scope, expired_now);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .iter()
            .any(|r| matches!(r, Gate070Rejection::ExpiredProof { .. }))
    );

    // 11. Scope / closure / generation drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    drifted_scope.policy_generation += 1;
    let v11 = verify_gate_070(&base, &drifted_scope, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate070Rejection::ScopeOrGenerationDrift(
                "lockfile_digest".to_owned()
            ))
    );
    assert!(
        v11.rejections
            .contains(&Gate070Rejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 12. Overclaim: GlobalAchievedOverclaim status refused.
    let m_overclaim_status = SloCal001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloCal001PublicStatus::GlobalAchievedOverclaim,
    )?;
    let v12 = verify_gate_070(&m_overclaim_status, &expected_scope, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate070Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 13. Overclaim: synthetic fixture claiming physical field hardware qualification refused.
    let mut hw_spec = spec;
    hw_spec.claims_field_hardware_qualification = true;
    let hw_scope = Gate070ExpectedScope::from_fixture(&hw_spec);
    let m_hw_overclaim = SloCal001QualificationManifest::seal(
        hw_spec,
        base.raw_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let v13 = verify_gate_070(&m_hw_overclaim, &hw_scope, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .iter()
            .any(|r| matches!(r, Gate070Rejection::UnqualifiedScopeOverclaim(_)))
    );

    println!(
        "CAPLOG {{\"step\":\"gate_070_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":13,\"outcome\":\"pass\"}}",
        SLO_CAL_001_BEAD_ID, SLO_CAL_001_ID, SLO_CAL_001_GATE_ID,
    );
    Ok(())
}

#[test]
fn slo_cal_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate070ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_cal_001_campaign(spec.clone())?;

    // Inject 2 nominal failures (one cancelled, one bound breach) and confirm they remain in
    // nominal_total_trials (16), lowering nominal_accepted_trials to 14 and dropping Wilson LCB.
    let mut degraded_trials = base.raw_trials;
    let mut mutated = 0usize;
    for t in &mut degraded_trials {
        if t.regime == TrialRegime::Nominal && mutated == 0 {
            t.disposition = CertificateDisposition::Cancelled;
            t.censoring_or_exclusion_reason = "injected_nominal_cancellation".to_owned();
            t.trial_digest = t.compute_digest();
            mutated += 1;
        } else if t.regime == TrialRegime::Nominal && mutated == 1 {
            t.disposition = CertificateDisposition::RejectedBoundBreach;
            t.censoring_or_exclusion_reason = "injected_nominal_bound_breach".to_owned();
            t.trial_digest = t.compute_digest();
            mutated += 1;
        }
    }
    assert_eq!(mutated, 2);

    let stats = compute_slo_cal_statistics(&degraded_trials, &spec);
    assert_eq!(stats.nominal_total_trials, 16);
    assert_eq!(stats.nominal_accepted_trials, 14);
    assert_eq!(stats.nominal_wilson_lcb_95, wilson_lower_bound_95(14, 16));
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let degraded_manifest = SloCal001QualificationManifest::seal(
        spec,
        degraded_trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )?;
    let verdict = verify_gate_070(&degraded_manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate070Rejection::WilsonLowerBoundBelowFloor)
    );

    println!(
        "CAPLOG {{\"step\":\"slo_cal_001_never_drops_nominal_failures_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalAccepted\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CAL_001_BEAD_ID,
        SLO_CAL_001_ID,
        stats.nominal_total_trials,
        stats.nominal_accepted_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    Ok(())
}
