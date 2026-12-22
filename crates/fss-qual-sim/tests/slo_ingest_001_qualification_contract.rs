#![forbid(unsafe_code)]
//! Integration, declared crash-model, statistical-integrity, and `GATE-040` verifier contract
//! tests for `SLO-INGEST-001` (`fss-x4a.30.57`).

use std::fs;
use std::path::Path;

use fss_qual_sim::slo_ingest_001::{
    Gate040ExpectedScope, Gate040Rejection, IngestGateFixtureSpec, IngestTrialDisposition,
    IngestTrialRegime, MIN_NOMINAL_INGEST_TRIALS, REQUIRED_CRASH_REGIMES, SLO_INGEST_001_BEAD_ID,
    SLO_INGEST_001_COST_ID, SLO_INGEST_001_GATE_ID, SLO_INGEST_001_ID,
    SLO_INGEST_001_MEASUREMENT_SURFACE, SLO_INGEST_001_TARGET_STATEMENT, SloIngest001PublicStatus,
    SloIngest001QualificationManifest, compute_slo_ingest_statistics,
    run_reference_slo_ingest_001_campaign, sha256_prefixed_hex, verify_gate_040,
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

fn live_closure_spec() -> Result<IngestGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(IngestGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_ingest_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

#[test]
fn slo_ingest_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_INGEST_001_ID));
    assert!(slos_md.contains(SLO_INGEST_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_INGEST_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_INGEST_001_COST_ID));
    assert!(cost_toml.contains(SLO_INGEST_001_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    println!(
        "CAPLOG {{\"step\":\"slo_ingest_001_registry_provenance_matches_normative_files\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_INGEST_001_BEAD_ID,
        SLO_INGEST_001_ID,
        SLO_INGEST_001_GATE_ID,
        SLO_INGEST_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    Ok(())
}

#[test]
fn slo_ingest_001_reference_campaign_is_bit_identical_and_passes_gate_040() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate040ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_ingest_001_contract_run");
    let _ = fs::remove_dir_all(&scratch);

    let run1 = run_reference_slo_ingest_001_campaign(spec.clone(), &scratch)?;
    let run2 = run_reference_slo_ingest_001_campaign(spec, &scratch)?;

    // Confirm zero leftover journal or quarantine sidecar files after cleanup.
    let leftover = fs::read_dir(&scratch)?.count();
    assert_eq!(
        leftover, 0,
        "expected clean scratch dir, found {leftover} leftover files"
    );
    let _ = fs::remove_dir_all(&scratch);

    // Exact bit-for-bit determinism across independent runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    assert_eq!(run1.raw_trials.len(), 23);
    assert_eq!(run1.statistics.nominal_total_trials, 10);
    assert_eq!(run1.statistics.nominal_zero_loss_trials, 10);
    assert_eq!(run1.statistics.fault_total_trials, 13);
    assert_eq!(run1.statistics.fault_contained_trials, 13);
    assert_eq!(run1.statistics.total_lost_acknowledged_segments, 0);
    assert_eq!(run1.statistics.total_unreconciled_indeterminate, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(
        run1.statistics.total_acknowledged_segments,
        run1.statistics.total_recovered_segments
    );
    assert!(run1.statistics.total_acknowledged_segments >= 70);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.cost_vector.total_durable_bytes > 0);
    assert!(run1.statistics.cost_vector.total_storage_operations > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_CRASH_REGIMES {
        assert!(
            run1.statistics.covered_crash_regimes.contains(&regime),
            "missing required crash regime {regime:?}"
        );
    }

    let v1 = verify_gate_040(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_040(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-040 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile
    );

    println!(
        "CAPLOG {{\"step\":\"slo_ingest_001_reference_campaign_is_bit_identical_and_passes_gate_040\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalZeroLoss\":{},\"faultTotal\":{},\"faultContained\":{},\"acknowledgedSegments\":{},\"recoveredSegments\":{},\"lostSegments\":{},\"wilsonLcb95\":{:.6},\"totalDurableBytes\":{},\"totalStorageOps\":{},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_INGEST_001_BEAD_ID,
        SLO_INGEST_001_ID,
        SLO_INGEST_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_zero_loss_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.total_acknowledged_segments,
        run1.statistics.total_recovered_segments,
        run1.statistics.total_lost_acknowledged_segments,
        run1.statistics.nominal_wilson_lcb_95,
        run1.statistics.cost_vector.total_durable_bytes,
        run1.statistics.cost_vector.total_storage_operations,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    Ok(())
}

#[test]
fn gate_040_rejects_all_13_loss_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate040ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_ingest_001_gate_negatives");
    let _ = fs::remove_dir_all(&scratch);
    let base = run_reference_slo_ingest_001_campaign(spec.clone(), &scratch)?;
    let _ = fs::remove_dir_all(&scratch);

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-root");
    let v1 = verify_gate_040(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::DigestMismatch(k) if k == "manifest_digest"))
    );

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].recovered_segments = 0;
    let v2 = verify_gate_040(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate040Rejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics disagreeing with raw trials.
    let mut m3 = base.clone();
    m3.statistics.total_acknowledged_segments += 100;
    let v3 = verify_gate_040(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::StatisticsMismatch(_)))
    );

    // 4. Single acknowledged segment lost -> ZERO-TOLERANCE rejection!
    let mut loss_trials = base.raw_trials.clone();
    loss_trials[0].recovered_segments = loss_trials[0].acknowledged_segments.saturating_sub(1);
    loss_trials[0].lost_acknowledged_segments = 1;
    loss_trials[0].disposition = IngestTrialDisposition::AcknowledgedSegmentLost;
    loss_trials[0].censoring_or_fault_reason = "injected_acknowledged_segment_loss".to_owned();
    loss_trials[0].trial_digest = loss_trials[0].compute_digest();
    let m4 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        loss_trials,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v4 = verify_gate_040(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate040Rejection::AcknowledgedSegmentLost { lost: 1 })
    );

    // 5. Unreconciled indeterminate append left open.
    let mut unrec_trials = base.raw_trials.clone();
    if let Some(t) = unrec_trials
        .iter_mut()
        .find(|t| t.regime == IngestTrialRegime::CrashPhaseReconciliation)
    {
        t.unreconciled_indeterminate_count = 1;
        t.trial_digest = t.compute_digest();
    }
    let m5 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        unrec_trials,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v5 = verify_gate_040(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate040Rejection::UnreconciledIndeterminatePresent { count: 1 })
    );

    // 6. Insufficient nominal sample count (4 < MIN_NOMINAL_INGEST_TRIALS).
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
    let m6 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        few,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v6 = verify_gate_040(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate040Rejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_INGEST_TRIALS,
            })
    );

    // 7. Fault containment violation.
    let mut bad_fault = base.raw_trials.clone();
    if let Some(t) = bad_fault
        .iter_mut()
        .find(|t| t.regime == IngestTrialRegime::CorruptionDetection)
    {
        t.disposition = IngestTrialDisposition::ContainmentViolation;
        t.trial_digest = t.compute_digest();
    }
    let m7 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v7 = verify_gate_040(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::FaultContainmentIncomplete { .. }))
    );

    // 8. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    if let Some(t) = unclass
        .iter_mut()
        .find(|t| t.regime == IngestTrialRegime::Cancellation)
    {
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m8 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v8 = verify_gate_040(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate040Rejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 9. Missing required crash regime (dropping ForeignBytesRepair).
    let no_repair: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != IngestTrialRegime::ForeignBytesRepair)
        .cloned()
        .collect();
    let m9 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        no_repair,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v9 = verify_gate_040(&m9, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .contains(&Gate040Rejection::MissingRequiredCrashRegime(
                IngestTrialRegime::ForeignBytesRepair
            ))
    );

    // 10. Expired proof.
    let v10 = verify_gate_040(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::ExpiredProof { .. }))
    );

    // 11. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.toolchain_digest = sha256_prefixed_hex(b"drifted-toolchain");
    drifted.ledger_format_generation += 1;
    let v11 = verify_gate_040(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate040Rejection::ScopeOrGenerationDrift(
                "toolchain_digest".to_owned()
            ))
    );
    assert!(
        v11.rejections
            .contains(&Gate040Rejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 12. Overclaim: GlobalAchievedOverclaim status refused.
    let m12 = SloIngest001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloIngest001PublicStatus::GlobalAchievedOverclaim,
    )?;
    let v12 = verify_gate_040(&m12, &expected_scope, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 13. Overclaim: software crash model claiming physical hardware power-loss testing refused.
    let mut hw_spec = spec;
    hw_spec.claims_hardware_power_loss_testing = true;
    let hw_scope = Gate040ExpectedScope::from_fixture(&hw_spec);
    let m13 = SloIngest001QualificationManifest::seal(
        hw_spec,
        base.raw_trials,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v13 = verify_gate_040(&m13, &hw_scope, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .iter()
            .any(|r| matches!(r, Gate040Rejection::UnqualifiedScopeOverclaim(_)))
    );

    println!(
        "CAPLOG {{\"step\":\"gate_040_rejects_all_13_loss_tamper_expiry_drift_and_overclaim_classes\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":13,\"outcome\":\"pass\"}}",
        SLO_INGEST_001_BEAD_ID, SLO_INGEST_001_ID, SLO_INGEST_001_GATE_ID,
    );
    Ok(())
}

#[test]
fn slo_ingest_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate040ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_ingest_001_denominator");
    let _ = fs::remove_dir_all(&scratch);
    let base = run_reference_slo_ingest_001_campaign(spec.clone(), &scratch)?;
    let _ = fs::remove_dir_all(&scratch);

    let mut degraded = base.raw_trials;
    let mut count = 0usize;
    for t in &mut degraded {
        if t.regime == IngestTrialRegime::Nominal && count < 2 {
            t.disposition = IngestTrialDisposition::CancelledZeroLoss;
            t.censoring_or_fault_reason = "injected_nominal_cancellation".to_owned();
            t.trial_digest = t.compute_digest();
            count += 1;
        }
    }
    assert_eq!(count, 2);

    let stats = compute_slo_ingest_statistics(&degraded);
    assert_eq!(stats.nominal_total_trials, 10);
    assert_eq!(stats.nominal_zero_loss_trials, 8);
    assert_eq!(stats.nominal_wilson_lcb_95, wilson_lower_bound_95(8, 10));
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloIngest001QualificationManifest::seal(
        spec,
        degraded,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let verdict = verify_gate_040(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate040Rejection::WilsonLowerBoundBelowFloor)
    );

    println!(
        "CAPLOG {{\"step\":\"slo_ingest_001_never_drops_nominal_failures_from_denominator\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalZeroLoss\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_INGEST_001_BEAD_ID,
        SLO_INGEST_001_ID,
        stats.nominal_total_trials,
        stats.nominal_zero_loss_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    Ok(())
}

#[test]
fn gate_040_refuses_not_qualified_nan_weakened_floor_and_duplicate_trial_ids() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate040ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_ingest_001_hardening");
    let _ = fs::remove_dir_all(&scratch);
    let base = run_reference_slo_ingest_001_campaign(spec.clone(), &scratch)?;
    let _ = fs::remove_dir_all(&scratch);

    // 1. Self-declared NotQualified must NEVER be upgraded to QualifiedScopedLocalProfile.
    let m_nq = SloIngest001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloIngest001PublicStatus::NotQualified,
    )?;
    let v_nq = verify_gate_040(&m_nq, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nq.is_qualified());
    assert!(
        v_nq.rejections
            .contains(&Gate040Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    // 2. NaN min_wilson_lcb_95 must NOT bypass IEEE-754 comparison.
    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let m_nan = SloIngest001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v_nan = verify_gate_040(&m_nan, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_nan.is_qualified());
    assert!(
        v_nan
            .rejections
            .contains(&Gate040Rejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 3. Weakened min_wilson_lcb_95 below MIN_REQUIRED_WILSON_LCB_95 is refused.
    let mut weak_spec = spec.clone();
    weak_spec.min_wilson_lcb_95 = 0.05;
    let m_weak = SloIngest001QualificationManifest::seal(
        weak_spec,
        base.raw_trials.clone(),
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v_weak = verify_gate_040(&m_weak, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_weak.is_qualified());
    assert!(
        v_weak
            .rejections
            .contains(&Gate040Rejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_bounds".to_owned()
            ))
    );

    // 4. Duplicate trial_id inflation is refused.
    let mut dup_trials = base.raw_trials;
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m_dup = SloIngest001QualificationManifest::seal(
        spec,
        dup_trials,
        SloIngest001PublicStatus::QualifiedScopedLocalProfile,
    )?;
    let v_dup = verify_gate_040(&m_dup, &expected_scope, VERIFY_NOW_NS);
    assert!(!v_dup.is_qualified());
    assert!(v_dup.rejections.iter().any(|r| matches!(
        r,
        Gate040Rejection::MetadataMismatch(s) if s.starts_with("duplicate_or_empty_trial_id:")
    )));

    Ok(())
}
