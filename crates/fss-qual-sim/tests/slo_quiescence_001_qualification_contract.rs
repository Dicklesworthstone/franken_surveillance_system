#![forbid(unsafe_code)]
//! Integration, leak-refusal, cancellation-drain, statistical-integrity, and `GATE-010` verifier
//! contract tests for `SLO-QUIESCENCE-001` (`fss-x4a.30.71`).

use std::fs;
use std::path::Path;

use fss_tensor::model_host_proof::verify_secret_and_media_free_logs;
use fss_qual_sim::slo_quiescence_001::{
    Gate010ExpectedScope, Gate010Rejection, MIN_NOMINAL_QUIESCENCE_TRIALS,
    QuiescenceGateFixtureSpec, QuiescenceTrialDisposition, QuiescenceTrialRegime,
    REQUIRED_QUIESCENCE_FAULT_REGIMES, SLO_QUIESCENCE_001_BEAD_ID, SLO_QUIESCENCE_001_COST_ID,
    SLO_QUIESCENCE_001_GATE_ID, SLO_QUIESCENCE_001_ID, SLO_QUIESCENCE_001_MEASUREMENT_SURFACE,
    SLO_QUIESCENCE_001_TARGET_STATEMENT, SloQuiescence001PublicStatus,
    SloQuiescence001QualificationManifest, compute_slo_quiescence_statistics,
    run_reference_slo_quiescence_001_campaign, sha256_prefixed_hex, verify_gate_010,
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

fn live_closure_spec() -> Result<QuiescenceGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(QuiescenceGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_quiescence_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

#[test]
fn slo_quiescence_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_QUIESCENCE_001_ID));
    assert!(slos_md.contains(SLO_QUIESCENCE_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_QUIESCENCE_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_QUIESCENCE_001_COST_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let line = format!(
        "CAPLOG {{\"step\":\"slo_quiescence_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUIESCENCE_001_BEAD_ID,
        SLO_QUIESCENCE_001_ID,
        SLO_QUIESCENCE_001_GATE_ID,
        SLO_QUIESCENCE_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    verify_secret_and_media_free_logs(std::slice::from_ref(&line))?;
    println!("{line}");
    Ok(())
}

#[test]
fn slo_quiescence_001_reference_campaign_is_bit_identical_and_passes_gate_010() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate010ExpectedScope::from_fixture(&spec);

    let run1 =
        run_reference_slo_quiescence_001_campaign(spec.clone()).map_err(std::io::Error::other)?;
    let run2 = run_reference_slo_quiescence_001_campaign(spec).map_err(std::io::Error::other)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    assert_eq!(run1.raw_trials.len(), 20);
    assert_eq!(run1.statistics.nominal_total_trials, 10);
    assert_eq!(run1.statistics.nominal_quiescent_trials, 10);
    assert_eq!(run1.statistics.fault_total_trials, 10);
    assert_eq!(run1.statistics.fault_contained_trials, 10);
    assert_eq!(run1.statistics.total_residual_tasks, 0);
    assert_eq!(run1.statistics.total_residual_processes_or_hosts, 0);
    assert_eq!(run1.statistics.total_residual_descriptors, 0);
    assert_eq!(run1.statistics.total_residual_live_bytes, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert_eq!(run1.statistics.covered_host_classes.len(), 4);

    for &regime in REQUIRED_QUIESCENCE_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required quiescence fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_010(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_010(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-010 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts
    );

    let line = format!(
        "CAPLOG {{\"step\":\"slo_quiescence_001_reference_campaign_is_bit_identical_and_passes_gate_010\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalQuiescent\":{},\"faultTotal\":{},\"faultContained\":{},\"residualTasks\":{},\"residualHosts\":{},\"residualDescriptors\":{},\"residualBytes\":{},\"wilsonLcb95\":{:.6},\"totalDrainSteps\":{},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUIESCENCE_001_BEAD_ID,
        SLO_QUIESCENCE_001_ID,
        SLO_QUIESCENCE_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_quiescent_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.total_residual_tasks,
        run1.statistics.total_residual_processes_or_hosts,
        run1.statistics.total_residual_descriptors,
        run1.statistics.total_residual_live_bytes,
        run1.statistics.nominal_wilson_lcb_95,
        run1.statistics.cost_vector.total_drain_steps,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    verify_secret_and_media_free_logs(std::slice::from_ref(&line))?;
    println!("{line}");
    Ok(())
}

#[test]
fn gate_010_rejects_all_12_leak_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate010ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_quiescence_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-manifest");
    let v1 = verify_gate_010(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::DigestMismatch(k) if k == "manifest_digest"))
    );

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].drain_steps += 99;
    let v2 = verify_gate_010(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate010Rejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics.
    let mut m3 = base.clone();
    m3.statistics.total_trials += 5;
    let v3 = verify_gate_010(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::StatisticsMismatch(_)))
    );

    // 4. Residual leaked descriptor -> ZERO-TOLERANCE rejection.
    let mut leak_trials = base.raw_trials.clone();
    leak_trials[0].residual_owned_descriptors = 1;
    leak_trials[0].disposition = QuiescenceTrialDisposition::ResidualLeakDetected;
    leak_trials[0].censoring_or_fault_reason = "injected_descriptor_leak".to_owned();
    leak_trials[0].trial_digest = leak_trials[0].compute_digest();
    let m4 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        leak_trials,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v4 = verify_gate_010(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate010Rejection::ResidualOwnedResourcesDetected {
                tasks: 0,
                processes_or_hosts: 0,
                descriptors: 1,
                live_bytes: 0,
            })
    );

    // 5. Insufficient nominal sample count (4 < MIN_NOMINAL_QUIESCENCE_TRIALS).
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
    let m5 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        few,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v5 = verify_gate_010(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate010Rejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_QUIESCENCE_TRIALS,
            })
    );

    // 6. Fault containment violation.
    let mut bad_fault = base.raw_trials.clone();
    if let Some(t) = bad_fault
        .iter_mut()
        .find(|t| t.regime == QuiescenceTrialRegime::LeakRefusalBeforeClose)
    {
        t.disposition = QuiescenceTrialDisposition::ContainmentViolation;
        t.trial_digest = t.compute_digest();
    }
    let m6 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v6 = verify_gate_010(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::FaultContainmentIncomplete { .. }))
    );

    // 7. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    if let Some(t) = unclass
        .iter_mut()
        .find(|t| t.regime == QuiescenceTrialRegime::CancellationDrain)
    {
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m7 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v7 = verify_gate_010(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .contains(&Gate010Rejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 8. Missing required fault regime (dropping CancellationDrain).
    let no_cancel: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != QuiescenceTrialRegime::CancellationDrain)
        .cloned()
        .collect();
    let m8 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        no_cancel,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v8 = verify_gate_010(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate010Rejection::MissingRequiredFaultRegime(
                QuiescenceTrialRegime::CancellationDrain
            ))
    );

    // 9. Expired proof.
    let v9 = verify_gate_010(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::ExpiredProof { .. }))
    );

    // 10. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    drifted.runtime_schema_generation += 1;
    let v10 = verify_gate_010(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate010Rejection::ScopeOrGenerationDrift(
                "lockfile_digest".to_owned()
            ))
    );
    assert!(
        v10.rejections
            .contains(&Gate010Rejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 11. Overclaim: GlobalAchievedOverclaim refused.
    let m11 = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloQuiescence001PublicStatus::GlobalAchievedOverclaim,
    )
    .map_err(std::io::Error::other)?;
    let v11 = verify_gate_010(&m11, &expected_scope, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 12. Overclaim: claiming OS kernel /proc FD/PID fleet audit from pure-Rust hosts refused.
    let mut os_spec = spec;
    os_spec.claims_os_process_fleet_audit = true;
    let os_scope = Gate010ExpectedScope::from_fixture(&os_spec);
    let m12 = SloQuiescence001QualificationManifest::seal(
        os_spec,
        base.raw_trials,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v12 = verify_gate_010(&m12, &os_scope, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate010Rejection::UnqualifiedScopeOverclaim(_)))
    );

    let line = format!(
        "CAPLOG {{\"step\":\"gate_010_rejects_all_12_leak_tamper_expiry_drift_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":12,\"outcome\":\"pass\"}}",
        SLO_QUIESCENCE_001_BEAD_ID, SLO_QUIESCENCE_001_ID, SLO_QUIESCENCE_001_GATE_ID,
    );
    verify_secret_and_media_free_logs(std::slice::from_ref(&line))?;
    println!("{line}");
    Ok(())
}

#[test]
fn slo_quiescence_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate010ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_quiescence_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    let mut degraded = base.raw_trials;
    let mut mutated = 0usize;
    for t in &mut degraded {
        if t.regime == QuiescenceTrialRegime::Nominal && mutated < 2 {
            t.disposition = QuiescenceTrialDisposition::ContainmentViolation;
            t.censoring_or_fault_reason = "injected_nominal_drain_timeout".to_owned();
            t.trial_digest = t.compute_digest();
            mutated += 1;
        }
    }
    assert_eq!(mutated, 2);

    let stats = compute_slo_quiescence_statistics(&degraded);
    assert_eq!(stats.nominal_total_trials, 10);
    assert_eq!(stats.nominal_quiescent_trials, 8);
    assert_eq!(stats.nominal_wilson_lcb_95, wilson_lower_bound_95(8, 10));
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloQuiescence001QualificationManifest::seal(
        spec,
        degraded,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let verdict = verify_gate_010(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate010Rejection::WilsonLowerBoundBelowFloor)
    );

    let line = format!(
        "CAPLOG {{\"step\":\"slo_quiescence_001_never_drops_nominal_failures_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalQuiescent\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_QUIESCENCE_001_BEAD_ID,
        SLO_QUIESCENCE_001_ID,
        stats.nominal_total_trials,
        stats.nominal_quiescent_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    verify_secret_and_media_free_logs(std::slice::from_ref(&line))?;
    println!("{line}");
    Ok(())
}

#[test]
fn gate_010_refuses_not_qualified_nan_weakened_floor_and_duplicate_trial_ids() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate010ExpectedScope::from_fixture(&spec);
    let base =
        run_reference_slo_quiescence_001_campaign(spec.clone()).map_err(std::io::Error::other)?;

    // 1. Self-declared NotQualified cannot be upgraded.
    let m_nq = SloQuiescence001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloQuiescence001PublicStatus::NotQualified,
    )
    .map_err(std::io::Error::other)?;
    let v_nq = verify_gate_010(&m_nq, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nq.is_qualified());
    assert!(
        v_nq.rejections
            .contains(&Gate010Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    // 2. NaN Wilson floor refused fail-closed.
    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let m_nan = SloQuiescence001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v_nan = verify_gate_010(&m_nan, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nan.is_qualified());
    assert!(
        v_nan
            .rejections
            .contains(&Gate010Rejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 3. Weakened Wilson floor below 0.70 refused.
    let mut weak_spec = spec.clone();
    weak_spec.min_wilson_lcb_95 = 0.10;
    let m_weak = SloQuiescence001QualificationManifest::seal(
        weak_spec,
        base.raw_trials.clone(),
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v_weak = verify_gate_010(&m_weak, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_weak.is_qualified());
    assert!(
        v_weak
            .rejections
            .contains(&Gate010Rejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 4. Duplicate trial_id inflation refused.
    let mut dup_trials = base.raw_trials;
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m_dup = SloQuiescence001QualificationManifest::seal(
        spec,
        dup_trials,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(std::io::Error::other)?;
    let v_dup = verify_gate_010(&m_dup, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_dup.is_qualified());
    assert!(v_dup.rejections.iter().any(|r| matches!(
        r,
        Gate010Rejection::MetadataMismatch(s) if s.starts_with("duplicate_or_empty_trial_id:")
    )));

    Ok(())
}
