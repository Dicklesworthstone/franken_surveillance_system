#![forbid(unsafe_code)]
//! Registered proof family suite `TEST-MODEL-QUALITY-001` (`fss-x4a.28.11`, mandatory before
//! `GATE-080`): **held-out event quality, slices, calibration, raw results**.
//!
//! Emits secret-free `CAPLOG` JSONL lines matching `scripts/e2e/test_model_quality_001.sh` and
//! verifies both the complete 10-case proof manifest and `GATE-080`'s fail-closed rejection of
//! missing, expired, pre-creation, partial, duplicate, silently skipped/degraded/unknown/
//! not-observable/indeterminate, orphan-work, unredacted-hydration, tampered, lab-digested,
//! tuple-mismatched, plane/non-goal-violating, miscalibrated, incomplete-slice, non-reproducible,
//! and secret-leaking proofs.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_model_ir::model_quality_proof::{
    GATE_080_ID, Gate080ModelQualityExpectedTuple, Gate080ModelQualityProofVerifier,
    Gate080ModelQualityRejection, MAX_WELL_CALIBRATED_BRIER, ModelQualityProofConfig,
    ModelQualityProofPhase, QualityProofOutcome, REQUIRED_MODEL_QUALITY_CASE_IDS,
    TEST_MODEL_QUALITY_001_ID, run_test_model_quality_001_suite,
    verify_secret_and_media_free_quality_logs,
};
use fss_model_ir::perception_eval_harness::EvalScenarioSlice;

fn emit_caplog(step: &str, details_json: &str) {
    println!(
        "CAPLOG {{\"schema\":\"fss.caplog.v1\",\"bead\":\"fss-x4a.28.11\",\"req\":\"{TEST_MODEL_QUALITY_001_ID}\",\"gate\":\"{GATE_080_ID}\",\"step\":\"{step}\",\"details\":{details_json}}}"
    );
}

fn repo_file_digest(rel: &str) -> Result<ContentDigest, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../..").join(rel);
    let bytes = fs::read(&path)?;
    Ok(ContentDigest::sha256(&bytes))
}

fn pinned_repo_config(seed: u64) -> Result<ModelQualityProofConfig, Box<dyn Error>> {
    Ok(ModelQualityProofConfig {
        seed,
        toolchain: "nightly-2026-08-31".to_owned(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        source_revision: "local-clean-snapshot".to_owned(),
        cargo_lock_digest: repo_file_digest("Cargo.lock")?,
        tests_registry_digest: repo_file_digest("registries/TESTS.md")?,
        slos_registry_digest: repo_file_digest("registries/SLOS.md")?,
        cost_registry_digest: repo_file_digest("architecture/operation_cost_registry.toml")?,
        contract_basis_digest: ContentDigest::sha256(b"contract-basis:test-model-quality-001:v1"),
        evidence_root: ContentDigest::sha256(b"evidence-root:test-model-quality-001:v1"),
        coverage_root: ContentDigest::sha256(b"coverage-root:test-model-quality-001:v1"),
        capability_digest: ContentDigest::sha256(b"capability:model-quality-proof:v1"),
        privacy_policy_digest: ContentDigest::sha256(b"privacy-policy:priv004-inv054:v1"),
        source_generation: Generation::from_u64(11),
        model_generation: Generation::from_u64(21),
        device_generation: Generation::from_u64(31),
        config_generation: Generation::from_u64(41),
        created_epoch_ms: 1_795_500_000_000,
        expires_epoch_ms: 1_795_586_400_000,
        repro_command: "bash scripts/e2e/test_model_quality_001.sh".to_owned(),
    })
}

#[test]
fn test_model_quality_001_full_family_and_deterministic_rerun() -> Result<(), Box<dyn Error>> {
    let cfg = pinned_repo_config(0x5EED_0801)?;
    let expected = Gate080ModelQualityExpectedTuple::from_config(&cfg);
    let run_1 = run_test_model_quality_001_suite(cfg.clone())?;
    let run_2 = run_test_model_quality_001_suite(cfg.clone())?;

    // Bit-identical deterministic reproducibility across independent runs.
    Gate080ModelQualityProofVerifier::verify_deterministic_reproducibility(&run_1, &run_2)?;
    assert_eq!(run_1.manifest_digest, run_2.manifest_digest);
    assert_eq!(run_1.cases.len(), REQUIRED_MODEL_QUALITY_CASE_IDS.len());
    assert_eq!(
        run_1.raw_slice_snapshots.len(),
        EvalScenarioSlice::ALL.len()
    );

    // Distinct seed causality: changing the seed genuinely changes semantic artifact & manifest digests.
    let cfg_other_seed = pinned_repo_config(0x5EED_0809)?;
    let run_other = run_test_model_quality_001_suite(cfg_other_seed)?;
    assert_ne!(run_1.manifest_digest, run_other.manifest_digest);
    assert_ne!(
        run_1.cases[0].semantic_artifact_hash,
        run_other.cases[0].semantic_artifact_hash
    );

    // GATE-080 accepts the complete, fresh, calibrated, secret-free manifest.
    let verdict = Gate080ModelQualityProofVerifier::verify(
        &run_1,
        cfg.created_epoch_ms + 5_000,
        &expected,
    )?;
    assert_eq!(verdict.verified_cases, REQUIRED_MODEL_QUALITY_CASE_IDS.len());
    assert_eq!(verdict.verified_slices, EvalScenarioSlice::ALL.len());
    assert_eq!(verdict.manifest_digest, run_1.manifest_digest);

    // Audit emitted JSONL logs and emit CAPLOG roster lines for E2E verification.
    let logs = run_1.to_jsonl();
    verify_secret_and_media_free_quality_logs(&logs)?;
    for case in &run_1.cases {
        emit_caplog(
            &case.case_id,
            &format!(
                "{{\"phase\":\"{}\",\"scheduleFaultId\":\"{}\",\"outcome\":\"{}\",\"clipsEvaluated\":{},\"workUnits\":{},\"zeroOrphanWork\":{},\"artifactHash\":\"{}\",\"caseDigest\":\"{}\"}}",
                case.phase.as_str(),
                case.schedule_fault_id,
                case.actual_outcome.as_str(),
                case.clips_evaluated,
                case.work_units_charged,
                case.zero_orphan_work,
                case.semantic_artifact_hash,
                case.deterministic_case_digest
            ),
        );
    }

    emit_caplog(
        "gate080_manifest_verified_and_reproducible",
        &format!(
            "{{\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"verifiedCases\":{},\"verifiedSlices\":{},\"auditedLogLines\":{},\"wellCalibratedEce\":{:.6},\"miscalibratedEce\":{:.6},\"cargoLockDigest\":\"{}\",\"testsRegistryDigest\":\"{}\"}}",
            verdict.manifest_digest,
            verdict.verdict_digest,
            verdict.verified_cases,
            verdict.verified_slices,
            verdict.audited_log_lines,
            run_1.calibration_summary.well_calibrated_ece,
            run_1.calibration_summary.miscalibrated_ece,
            cfg.cargo_lock_digest,
            cfg.tests_registry_digest
        ),
    );
    Ok(())
}

#[test]
fn gate080_rejects_expired_partial_skipped_tampered_lab_plane_miscalibrated_and_leaky_proofs()
-> Result<(), Box<dyn Error>> {
    let cfg = pinned_repo_config(0x5EED_0802)?;
    let expected = Gate080ModelQualityExpectedTuple::from_config(&cfg);
    let valid = run_test_model_quality_001_suite(cfg.clone())?;
    let now = cfg.created_epoch_ms + 1_000;

    // 1. Expired and pre-creation timestamps rejected.
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&valid, cfg.expires_epoch_ms + 1, &expected),
        Err(Gate080ModelQualityRejection::Expired { .. })
    ));
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&valid, cfg.created_epoch_ms - 1, &expected),
        Err(Gate080ModelQualityRejection::Expired { .. })
    ));

    // 2. Partial / missing required case rejected.
    let mut partial = valid.clone();
    partial.cases.pop();
    partial.manifest_digest = partial.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&partial, now, &expected),
        Err(Gate080ModelQualityRejection::MissingRequiredCase { .. })
    ));

    // 3. Duplicate case ID rejected.
    let mut dup = valid.clone();
    let first = dup.cases[0].clone();
    dup.cases.push(first);
    dup.manifest_digest = dup.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&dup, now, &expected),
        Err(Gate080ModelQualityRejection::DuplicateCaseId { .. })
    ));

    // 4. All 6 non-pass outcomes (Skipped, Degraded, Unknown, NotObservable, Indeterminate, Fail) rejected.
    for bad_outcome in [
        QualityProofOutcome::Skipped,
        QualityProofOutcome::Degraded,
        QualityProofOutcome::Unknown,
        QualityProofOutcome::NotObservable,
        QualityProofOutcome::Indeterminate,
        QualityProofOutcome::Fail,
    ] {
        let mut nonpass = valid.clone();
        nonpass.cases[0].actual_outcome = bad_outcome;
        nonpass.cases[0].failure_id = Some("ERR-INJECTED-NONPASS".to_owned());
        nonpass.cases[0].remediation_guidance = Some("repair_eval_corpus".to_owned());
        nonpass.cases[0].deterministic_case_digest =
            nonpass.cases[0].compute_deterministic_digest();
        nonpass.overall_outcome = bad_outcome;
        nonpass.manifest_digest = nonpass.compute_digest();
        assert!(matches!(
            Gate080ModelQualityProofVerifier::verify(&nonpass, now, &expected),
            Err(Gate080ModelQualityRejection::NonPassCase { outcome, .. }) if outcome == bad_outcome
        ));
    }

    // 5. Tampered payload digest rejected.
    let mut tampered = valid.clone();
    tampered.cases[2].work_units_charged = tampered.cases[2].work_units_charged.saturating_add(7);
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&tampered, now, &expected),
        Err(Gate080ModelQualityRejection::DigestTampered)
    ));

    // 6. Orphan work detected rejected.
    let mut orphan = valid.clone();
    orphan.cases[8].zero_orphan_work = false;
    orphan.cases[8].deterministic_case_digest = orphan.cases[8].compute_deterministic_digest();
    orphan.manifest_digest = orphan.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&orphan, now, &expected),
        Err(Gate080ModelQualityRejection::OrphanWorkDetected { .. })
    ));

    // 7. Missing or unredacted hydration handles rejected.
    let mut unredacted = valid.clone();
    unredacted.cases[1].hydration_handles[0].redacted = false;
    unredacted.cases[1].deterministic_case_digest =
        unredacted.cases[1].compute_deterministic_digest();
    unredacted.manifest_digest = unredacted.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&unredacted, now, &expected),
        Err(Gate080ModelQualityRejection::MissingOrUnredactedHydrationHandles { .. })
    ));

    // 8. Laboratory digest rejected (INV-032).
    let mut lab = valid.clone();
    lab.cases[0].semantic_artifact_hash =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCE; 32]);
    lab.cases[0].deterministic_case_digest = lab.cases[0].compute_deterministic_digest();
    lab.manifest_digest = lab.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&lab, now, &expected),
        Err(Gate080ModelQualityRejection::LaboratoryDigestPresent)
    ));

    // 9. Toolchain / registry tuple drift rejected.
    let mut wrong_tuple = expected.clone();
    wrong_tuple.expected_toolchain = "nightly-1999-01-01".to_owned();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&valid, now, &wrong_tuple),
        Err(Gate080ModelQualityRejection::ToolchainOrRegistryMismatch)
    ));

    // 10. Plane / NONGOAL-005 / NONGOAL-011 / PRIV-004 lock breaches rejected.
    let mut nongoal_005 = valid.clone();
    nongoal_005.claims_zero_miss_or_zero_false_alert = true;
    nongoal_005.manifest_digest = nongoal_005.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&nongoal_005, now, &expected),
        Err(Gate080ModelQualityRejection::PlaneOrNongoalLockViolated(_))
    ));

    let mut priv_004 = valid.clone();
    priv_004.requires_biometric_identity = true;
    priv_004.manifest_digest = priv_004.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&priv_004, now, &expected),
        Err(Gate080ModelQualityRejection::PlaneOrNongoalLockViolated(_))
    ));

    let mut nongoal_011 = valid.clone();
    nongoal_011.relies_on_monolithic_end_to_end_model = true;
    nongoal_011.manifest_digest = nongoal_011.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&nongoal_011, now, &expected),
        Err(Gate080ModelQualityRejection::PlaneOrNongoalLockViolated(_))
    ));

    // 11. Incomplete raw 9-slice coverage rejected.
    let mut missing_slice = valid.clone();
    missing_slice.raw_slice_snapshots.pop();
    missing_slice.manifest_digest = missing_slice.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&missing_slice, now, &expected),
        Err(Gate080ModelQualityRejection::IncompleteOrInvalidSliceCoverage)
    ));

    // 12. Calibration regression / NaN ECE rejected.
    let mut bad_cal = valid.clone();
    bad_cal.calibration_summary.well_calibrated_ece = f64::NAN;
    bad_cal.manifest_digest = bad_cal.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&bad_cal, now, &expected),
        Err(Gate080ModelQualityRejection::CalibrationRegressionDetected)
    ));

    // 13. Non-reproducible semantic divergence rejected.
    let mut diverged = valid.clone();
    diverged.cases[3].semantic_artifact_hash = ContentDigest::sha256(b"diverged-rerun-case3");
    diverged.cases[3].deterministic_case_digest =
        diverged.cases[3].compute_deterministic_digest();
    diverged.manifest_digest = diverged.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify_deterministic_reproducibility(&valid, &diverged),
        Err(Gate080ModelQualityRejection::NonReproducible { .. })
    ));

    // 14. Secret / raw-media leak inside manifest rejected.
    let mut leaky = valid.clone();
    leaky.claim_boundary = "leaked SECRET_TOKEN_12345 in claim boundary".to_owned();
    leaky.manifest_digest = leaky.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&leaky, now, &expected),
        Err(Gate080ModelQualityRejection::SecretOrMediaLeakDetected {
            pattern: "SECRET_TOKEN_"
        })
    ));

    // 15. Cross-manifest case splicing (mismatched model_generation or seed) rejected.
    let mut spliced = valid.clone();
    spliced.cases[0].model_generation = Generation::from_u64(999);
    spliced.cases[0].deterministic_case_digest = spliced.cases[0].compute_deterministic_digest();
    spliced.manifest_digest = spliced.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&spliced, now, &expected),
        Err(Gate080ModelQualityRejection::InvalidManifestMetadata)
    ));

    let mut wrong_seed_case = valid.clone();
    wrong_seed_case.cases[1].seed = wrong_seed_case.config.seed.wrapping_add(1);
    wrong_seed_case.cases[1].deterministic_case_digest =
        wrong_seed_case.cases[1].compute_deterministic_digest();
    wrong_seed_case.manifest_digest = wrong_seed_case.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&wrong_seed_case, now, &expected),
        Err(Gate080ModelQualityRejection::InvalidManifestMetadata)
    ));

    // 16. Unregistered extra case ID and swapped case phase rejected.
    let mut extra_case = valid.clone();
    let mut bogus = valid.cases[0].clone();
    bogus.case_id = "mq001_unregistered_extra_case".to_owned();
    bogus.deterministic_case_digest = bogus.compute_deterministic_digest();
    extra_case.cases.push(bogus);
    extra_case.manifest_digest = extra_case.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&extra_case, now, &expected),
        Err(Gate080ModelQualityRejection::InvalidManifestMetadata)
    ));

    let mut swapped_phase = valid.clone();
    swapped_phase.cases[0].phase = ModelQualityProofPhase::CalibrationAndMonotonicity;
    swapped_phase.cases[0].deterministic_case_digest =
        swapped_phase.cases[0].compute_deterministic_digest();
    swapped_phase.manifest_digest = swapped_phase.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&swapped_phase, now, &expected),
        Err(Gate080ModelQualityRejection::InvalidManifestMetadata)
    ));

    // 17. Passing case with stale failure_id or zero clips_evaluated rejected.
    let mut stale_fail = valid.clone();
    stale_fail.cases[2].failure_id = Some("ERR-STALE-LEFTOVER".to_owned());
    stale_fail.cases[2].deterministic_case_digest =
        stale_fail.cases[2].compute_deterministic_digest();
    stale_fail.manifest_digest = stale_fail.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&stale_fail, now, &expected),
        Err(Gate080ModelQualityRejection::InvalidManifestMetadata)
    ));

    // 18. Impossible RawSliceMetricSnapshot arithmetic (true_positives > observable_threats
    //     or degraded slice carrying observable threats) rejected.
    let mut bad_slice_arith = valid.clone();
    bad_slice_arith.raw_slice_snapshots[0].true_positives =
        bad_slice_arith.raw_slice_snapshots[0].observable_threats + 1;
    bad_slice_arith.manifest_digest = bad_slice_arith.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&bad_slice_arith, now, &expected),
        Err(Gate080ModelQualityRejection::IncompleteOrInvalidSliceCoverage)
    ));

    let mut bad_degraded_slice = valid.clone();
    if let Some(deg) = bad_degraded_slice
        .raw_slice_snapshots
        .iter_mut()
        .find(|s| s.slice == EvalScenarioSlice::OccludedTamperedCameraDegraded)
    {
        deg.observable_threats = 1;
    }
    bad_degraded_slice.manifest_digest = bad_degraded_slice.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&bad_degraded_slice, now, &expected),
        Err(Gate080ModelQualityRejection::IncompleteOrInvalidSliceCoverage)
    ));

    // 19. Out-of-range calibration (Brier above ceiling or miscalibrated ECE > 1.0) &
    //     calibration reproducibility divergence rejected.
    let mut bad_brier = valid.clone();
    bad_brier.calibration_summary.well_calibrated_brier = MAX_WELL_CALIBRATED_BRIER + 0.05;
    bad_brier.manifest_digest = bad_brier.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&bad_brier, now, &expected),
        Err(Gate080ModelQualityRejection::CalibrationRegressionDetected)
    ));

    let mut bad_miscal = valid.clone();
    bad_miscal.calibration_summary.miscalibrated_ece = 1.5;
    bad_miscal.manifest_digest = bad_miscal.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify(&bad_miscal, now, &expected),
        Err(Gate080ModelQualityRejection::CalibrationRegressionDetected)
    ));

    let mut cal_diverged = valid.clone();
    cal_diverged.calibration_summary.well_calibrated_ece += 0.001;
    cal_diverged.manifest_digest = cal_diverged.compute_digest();
    assert!(matches!(
        Gate080ModelQualityProofVerifier::verify_deterministic_reproducibility(&valid, &cal_diverged),
        Err(Gate080ModelQualityRejection::NonReproducible { case_id }) if case_id == "calibration_summary"
    ));

    emit_caplog(
        "gate080_rejects_invalid_proofs",
        "{\"checkedRejectionClasses\":19,\"allFailClosed\":true}",
    );
    Ok(())
}
