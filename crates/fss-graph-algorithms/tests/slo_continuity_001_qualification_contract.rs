#![forbid(unsafe_code)]
//! Integration, gap-detection, separate-class, statistical-integrity, and `GATE-030` verifier
//! contract tests for `SLO-CONTINUITY-001` (`fss-x4a.30.64`).

use std::fs;
use std::path::Path;

use fss_graph_algorithms::slo_continuity_001::{
    ContinuityGateFixtureSpec, ContinuityTrialDisposition, ContinuityTrialRegime,
    Gate030ExpectedScope, Gate030Rejection, MIN_NOMINAL_CONTINUITY_TRIALS,
    REQUIRED_CONTINUITY_FAULT_REGIMES, SLO_CONTINUITY_001_BEAD_ID, SLO_CONTINUITY_001_COST_ID,
    SLO_CONTINUITY_001_GATE_ID, SLO_CONTINUITY_001_ID, SLO_CONTINUITY_001_MEASUREMENT_SURFACE,
    SLO_CONTINUITY_001_TARGET_STATEMENT, SloContinuity001PublicStatus,
    SloContinuity001QualificationManifest, compute_slo_continuity_statistics,
    run_reference_slo_continuity_001_campaign, sha256_prefixed_hex, verify_gate_030,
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

fn live_closure_spec() -> Result<ContinuityGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(ContinuityGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-graph-algorithms/src/slo_continuity_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

#[test]
fn slo_continuity_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_CONTINUITY_001_ID));
    assert!(slos_md.contains(SLO_CONTINUITY_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_CONTINUITY_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_CONTINUITY_001_COST_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    println!(
        "CAPLOG {{\"step\":\"slo_continuity_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CONTINUITY_001_BEAD_ID,
        SLO_CONTINUITY_001_ID,
        SLO_CONTINUITY_001_GATE_ID,
        SLO_CONTINUITY_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    Ok(())
}

#[test]
fn slo_continuity_001_reference_campaign_is_bit_identical_and_passes_gate_030() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate030ExpectedScope::from_fixture(&spec);

    let run1 =
        run_reference_slo_continuity_001_campaign(spec.clone()).map_err(std::io::Error::other)?;
    let run2 = run_reference_slo_continuity_001_campaign(spec).map_err(std::io::Error::other)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    assert_eq!(run1.raw_trials.len(), 19);
    assert_eq!(run1.statistics.nominal_wired_total_trials, 10);
    assert_eq!(run1.statistics.nominal_wired_qualified_trials, 10);
    assert_eq!(run1.statistics.separate_non_wired_trials, 2);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.false_accept_count, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.aggregate_wired_meets_99_9_floor());
    assert!(run1.statistics.worst_nominal_wired_continuity_percent >= 99.9);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);

    for &regime in REQUIRED_CONTINUITY_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required continuity fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_030(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_030(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-030 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture
    );

    println!(
        "CAPLOG {{\"step\":\"slo_continuity_001_reference_campaign_is_bit_identical_and_passes_gate_030\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalWiredTotal\":{},\"nominalWiredQualified\":{},\"separateNonWired\":{},\"faultTotal\":{},\"faultContained\":{},\"falseAccepts\":{},\"worstNominalPct\":{:.4},\"wilsonLcb95\":{:.6},\"totalGraphOps\":{},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CONTINUITY_001_BEAD_ID,
        SLO_CONTINUITY_001_ID,
        SLO_CONTINUITY_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_wired_total_trials,
        run1.statistics.nominal_wired_qualified_trials,
        run1.statistics.separate_non_wired_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.false_accept_count,
        run1.statistics.worst_nominal_wired_continuity_percent,
        run1.statistics.nominal_wilson_lcb_95,
        run1.statistics.cost_vector.total_graph_operations,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    Ok(())
}

#[test]
fn gate_030_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate030ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_continuity_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Tampered manifest root digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-root");
    let v1 = verify_gate_030(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::DigestMismatch(k) if k == "manifest_digest"))
    );

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].unscheduled_gap_ns = 999;
    let v2 = verify_gate_030(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate030Rejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics.
    let mut m3 = base.clone();
    m3.statistics.aggregate_wired_gap_ns = 0;
    let v3 = verify_gate_030(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::StatisticsMismatch(_)))
    );

    // 4. Continuity below 99.9% on nominal wired trial.
    let mut low = base.raw_trials.clone();
    low[0].observed_ns = low[0].qualified_window_ns / 2;
    low[0].unscheduled_gap_ns = low[0].qualified_window_ns - low[0].observed_ns;
    low[0].continuity_percent = 50.0;
    low[0].disposition = ContinuityTrialDisposition::RejectedContinuityBreach;
    low[0].censoring_or_fault_reason = "injected_50_pct_outage".to_owned();
    low[0].trial_digest = low[0].compute_digest();
    let m4 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        low,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v4 = verify_gate_030(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate030Rejection::ContinuityBelow999Floor)
    );

    // 5. Insufficient nominal sample count (4 < MIN_NOMINAL_CONTINUITY_TRIALS).
    let mut few: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| !t.regime.is_nominal_wired())
        .cloned()
        .collect();
    few.extend(
        base.raw_trials
            .iter()
            .filter(|t| t.regime.is_nominal_wired())
            .take(4)
            .cloned(),
    );
    let m5 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        few,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v5 = verify_gate_030(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate030Rejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_CONTINUITY_TRIALS,
            })
    );

    // 6. Semantic regression: battery/vendor trial falsely marked QualifiedContinuityMet.
    let mut false_acc = base.raw_trials.clone();
    if let Some(t) = false_acc
        .iter_mut()
        .find(|t| t.regime == ContinuityTrialRegime::SeparateBatteryVendorClass)
    {
        t.disposition = ContinuityTrialDisposition::QualifiedContinuityMet;
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m6 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        false_acc,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v6 = verify_gate_030(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate030Rejection::SemanticRegressionFalseAccept { count: 1 })
    );

    // 7. Fault containment mismatch.
    let mut bad_fault = base.raw_trials.clone();
    if let Some(t) = bad_fault
        .iter_mut()
        .find(|t| t.regime == ContinuityTrialRegime::ResourcePressure)
    {
        t.disposition = ContinuityTrialDisposition::RejectedContinuityBreach;
        t.trial_digest = t.compute_digest();
    }
    let m7 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v7 = verify_gate_030(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::FaultContainmentIncomplete { .. }))
    );

    // 8. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    if let Some(t) = unclass
        .iter_mut()
        .find(|t| t.regime == ContinuityTrialRegime::FaultCoverageGapBreach)
    {
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m8 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v8 = verify_gate_030(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate030Rejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 9. Missing required fault regime (dropping SeparateBatteryVendorClass).
    let no_sep: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != ContinuityTrialRegime::SeparateBatteryVendorClass)
        .cloned()
        .collect();
    let m9 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        no_sep,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v9 = verify_gate_030(&m9, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .contains(&Gate030Rejection::MissingRequiredFaultRegime(
                ContinuityTrialRegime::SeparateBatteryVendorClass
            ))
    );

    // 10. Expired proof.
    let v10 = verify_gate_030(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::ExpiredProof { .. }))
    );

    // 11. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.slos_registry_digest = sha256_prefixed_hex(b"drifted-slos");
    drifted.graph_schema_generation += 1;
    let v11 = verify_gate_030(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate030Rejection::ScopeOrGenerationDrift(
                "slos_registry_digest".to_owned()
            ))
    );
    assert!(
        v11.rejections
            .contains(&Gate030Rejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 12. Overclaim: GlobalAchievedOverclaim refused.
    let m12 = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloContinuity001PublicStatus::GlobalAchievedOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v12 = verify_gate_030(&m12, &expected_scope, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 13. Overclaim: synthetic timeline claiming physical field hardware soak refused.
    let mut hw_spec = spec;
    hw_spec.claims_field_hardware_soak = true;
    let hw_scope = Gate030ExpectedScope::from_fixture(&hw_spec);
    let m13 = SloContinuity001QualificationManifest::seal(
        hw_spec,
        base.raw_trials,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v13 = verify_gate_030(&m13, &hw_scope, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .iter()
            .any(|r| matches!(r, Gate030Rejection::UnqualifiedScopeOverclaim(_)))
    );

    println!(
        "CAPLOG {{\"step\":\"gate_030_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":13,\"outcome\":\"pass\"}}",
        SLO_CONTINUITY_001_BEAD_ID, SLO_CONTINUITY_001_ID, SLO_CONTINUITY_001_GATE_ID,
    );
    Ok(())
}

#[test]
fn slo_continuity_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate030ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_continuity_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    let mut degraded = base.raw_trials;
    let mut count = 0usize;
    for t in &mut degraded {
        if t.regime == ContinuityTrialRegime::NominalWiredReference && count < 2 {
            t.disposition = ContinuityTrialDisposition::BudgetExhausted;
            t.censoring_or_fault_reason = "injected_nominal_budget_exhaustion".to_owned();
            t.trial_digest = t.compute_digest();
            count += 1;
        }
    }
    assert_eq!(count, 2);

    let stats = compute_slo_continuity_statistics(&degraded, &spec);
    assert_eq!(stats.nominal_wired_total_trials, 10);
    assert_eq!(stats.nominal_wired_qualified_trials, 8);
    assert_eq!(stats.nominal_wilson_lcb_95, wilson_lower_bound_95(8, 10));
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloContinuity001QualificationManifest::seal(
        spec,
        degraded,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let verdict = verify_gate_030(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate030Rejection::WilsonLowerBoundBelowFloor)
    );

    println!(
        "CAPLOG {{\"step\":\"slo_continuity_001_never_drops_nominal_failures_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalWiredTotal\":{},\"nominalWiredQualified\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_CONTINUITY_001_BEAD_ID,
        SLO_CONTINUITY_001_ID,
        stats.nominal_wired_total_trials,
        stats.nominal_wired_qualified_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    Ok(())
}

#[test]
fn gate_030_refuses_not_qualified_nan_weakened_floor_maint_cap_and_duplicate_trial_ids() -> TestResult
{
    let spec = live_closure_spec()?;
    let expected_scope = Gate030ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_continuity_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Self-declared NotQualified cannot be upgraded.
    let m_nq = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloContinuity001PublicStatus::NotQualified,
    )
    .map_err(std::io::Error::other)?;
    let v_nq = verify_gate_030(&m_nq, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nq.is_qualified());
    assert!(
        v_nq.rejections
            .contains(&Gate030Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    // 2. NaN Wilson floor refused fail-closed.
    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let m_nan = SloContinuity001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v_nan = verify_gate_030(&m_nan, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nan.is_qualified());
    assert!(
        v_nan
            .rejections
            .contains(&Gate030Rejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 3. Abusive max_maintenance_fraction_bps (> 500 bps) refused fail-closed.
    let mut maint_spec = spec.clone();
    maint_spec.max_maintenance_fraction_bps = 5_000;
    let m_maint = SloContinuity001QualificationManifest::seal(
        maint_spec,
        base.raw_trials.clone(),
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v_maint = verify_gate_030(&m_maint, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_maint.is_qualified());
    assert!(
        v_maint
            .rejections
            .contains(&Gate030Rejection::MetadataMismatch(
                "max_maintenance_fraction_bps_exceeds_registered_cap".to_owned()
            ))
    );

    // 4. Duplicate trial_id inflation refused.
    let mut dup_trials = base.raw_trials;
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m_dup = SloContinuity001QualificationManifest::seal(
        spec.clone(),
        dup_trials,
        SloContinuity001PublicStatus::QualifiedScopedTimelineFixture,
    )
    .map_err(std::io::Error::other)?;
    let v_dup = verify_gate_030(&m_dup, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_dup.is_qualified());
    assert!(v_dup.rejections.iter().any(|r| matches!(
        r,
        Gate030Rejection::MetadataMismatch(s) if s.starts_with("duplicate_or_empty_trial_id:")
    )));

    // 5. Mismatched CaptureInterval window duration vs qualified_window_ns refused fail-closed.
    let mismatched = fss_graph_algorithms::slo_continuity_001::execute_continuity_timeline_trial(
        "continuity_mismatched_window",
        "site-alpha",
        fss_graph_algorithms::slo_continuity_001::SensorContinuityClass::WiredReference,
        ContinuityTrialRegime::AdversarialMalformed,
        fss_graph_algorithms::slo_continuity_001::TimelineWarmState::ColdFresh,
        fss_graph_algorithms::slo_continuity_001::ContinuityPressureTier::AdversarialFault,
        99,
        ContinuityTrialDisposition::RejectedSemanticFailure,
        &[],
        10_000,
        0,
        fss_core::CaptureInterval::new(fss_core::TimestampNs(0), fss_core::TimestampNs(999))?,
        fss_graph_algorithms::GraphBudget {
            max_operations: 1000,
            max_output_entries: 1000,
        },
        &spec,
    );
    assert_eq!(
        mismatched.disposition,
        ContinuityTrialDisposition::RejectedSemanticFailure
    );
    assert_eq!(
        mismatched.censoring_or_fault_reason,
        "qualified_window_interval_mismatch"
    );

    Ok(())
}
