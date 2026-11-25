#![forbid(unsafe_code)]
//! North Star Scenario `NS-5` (`fss-x4a.5.58.5`):
//! Unit/property tests for geometry/time/covariance/degeneracy, complete 20-step deterministic
//! manual drone-assisted calibration proof matrix, root-last bundle publication, byte-identical
//! repeatability, cancellation cut-points, and standalone fail-closed tamper/expiry/ContractBasis/
//! constitutional-lock/sensitive-leak verification.
//!
//! Emits structured `CAPLOG` records compatible with `scripts/e2e/lib.sh` and
//! `scripts/e2e/validate_log.py` (`expected == observed`, zero sensitive keys).

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_reference::ns_5_manual_drone_calibration::{
    CalibrationOptimizerConfig, CalibrationRejectionKind, CalibrationSolveOutcome,
    CalibrationSolveRequest, CandidateHypothesisSpec, NS_5_EXPECTED_STEP_COUNT, NS_5_SCENARIO_ID,
    Ns5CancelStage, Ns5RunConfig, TimeSyncObservation, generate_synthetic_calibration_samples,
    generate_synthetic_time_sync, run_and_publish_ns5_proof_bundle,
    solve_drone_assisted_calibration, verify_ns5_proof_bundle,
};
use fss_reference::{CameraIntrinsics, DistortionModel, Fixed64};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BASE_NOW_NS: u64 = 1_764_000_000_000_000_000;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn unique_temp_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("fss_ns5_{tag}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn sample_truth_intrinsics(fx_raw: i64, fy_raw: i64, k1_raw: i64) -> CameraIntrinsics {
    CameraIntrinsics {
        width_px: 1920,
        height_px: 1080,
        fx: Fixed64::from_raw(fx_raw),
        fy: Fixed64::from_raw(fy_raw),
        cx: Fixed64::from_raw(960_000_000),
        cy: Fixed64::from_raw(540_000_000),
        skew: Fixed64::ZERO,
        distortion: DistortionModel::BrownConrady {
            k1: Fixed64::from_raw(k1_raw),
            k2: Fixed64::ZERO,
            p1: Fixed64::ZERO,
            p2: Fixed64::ZERO,
            k3: Fixed64::ZERO,
        },
    }
}

#[test]
fn ns5_property_geometry_time_covariance_tiebreak_and_degeneracy_matrix() -> TestResult {
    let start = Instant::now();

    // 1. Property sweep across 6 distinct focal/distortion/time-offset/skew configurations:
    //    verifies parameter recovery accuracy, positive Fisher covariance, deterministic CGSE
    //    tie-breaks, and strict non-activation / zero flight-control invariants.
    let cases: &[(i64, i64, i64, i64, i64, u64)] = &[
        (1_200_000_000, 1_195_000_000, -80_000, 15_000, 12, 101),
        (1_450_000_000, 1_448_000_000, -120_000, -45_200, -30, 202),
        (1_600_000_000, 1_602_000_000, -180_000, 250_000, 75, 303),
        (980_000_000, 985_000_000, -50_000, 0, 0, 404),
        (2_100_000_000, 2_090_000_000, -220_000, 88_800, 150, 505),
        (1_350_000_000, 1_350_000_000, 40_000, -120_000, -90, 606),
    ];

    for (idx, &(fx_t, fy_t, k1_t, offset_t, skew_t, seed)) in cases.iter().enumerate() {
        let truth = sample_truth_intrinsics(fx_t, fy_t, k1_t);
        let samples =
            generate_synthetic_calibration_samples(&truth, 28, 1_000, 80_000, 0, false, seed)?;
        let sync = generate_synthetic_time_sync(10, offset_t, skew_t, 25);

        let cands = vec![
            CandidateHypothesisSpec {
                candidate_id: "cand:b-secondary".to_owned(),
                initial_fx_upx: fx_t - 50_000_000,
                initial_fy_upx: fy_t - 50_000_000,
                initial_k1_u: 0,
                synthetic_ambiguity_bias_upx: 350_000,
            },
            CandidateHypothesisSpec {
                candidate_id: "cand:a-primary".to_owned(),
                initial_fx_upx: fx_t + 25_000_000,
                initial_fy_upx: fy_t + 25_000_000,
                initial_k1_u: k1_t / 2,
                synthetic_ambiguity_bias_upx: 0,
            },
        ];

        let res_a = solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: &format!("cert:prop:{idx}"),
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: &format!("cal:prop:{idx}"),
            validity_window_ns: (0, 50_000_000_000),
            samples: &samples,
            occluded_sample_count: 0,
            time_sync_observations: &sync,
            candidates: &cands,
            config: CalibrationOptimizerConfig::default(),
        })?;
        let mut reversed_samples = samples.clone();
        reversed_samples.reverse();
        let mut reversed_sync = sync.clone();
        reversed_sync.reverse();
        let res_b = solve_drone_assisted_calibration(&CalibrationSolveRequest {
            certificate_id: &format!("cert:prop:{idx}"),
            device_id: "cam:north-entry",
            device_generation: "dev:cam-hw:v1",
            firmware_generation: "fw:cam-isp:v1",
            calibration_generation: &format!("cal:prop:{idx}"),
            validity_window_ns: (0, 50_000_000_000),
            samples: &reversed_samples,
            occluded_sample_count: 0,
            time_sync_observations: &reversed_sync,
            candidates: &cands,
            config: CalibrationOptimizerConfig::default(),
        })?;
        assert_eq!(
            res_a, res_b,
            "calibration solver must be bit-identical even under sample/time reordering"
        );

        let CalibrationSolveOutcome::VerifiedInactiveCertificate {
            certificate,
            time_sync,
            schedule,
            activation_affordance,
            ..
        } = res_a
        else {
            return Err(format!("case {idx} unexpectedly rejected").into());
        };
        assert!(!activation_affordance.activated);
        assert!(!activation_affordance.grants_effect_authority);
        assert!(!activation_affordance.grants_flight_control_authority);
        assert_eq!(schedule.selected_candidate_id, "cand:a-primary");
        assert!(certificate.residual.rmse_upx < 500_000);
        assert!(certificate.residual.covariance.fx_variance_upx2 > 0);
        assert!(certificate.residual.covariance.fy_variance_upx2 > 0);
        assert!((certificate.intrinsics.fx.to_raw() - fx_t).abs() < 8_000_000);
        assert!((certificate.intrinsics.fy.to_raw() - fy_t).abs() < 8_000_000);
        assert!((time_sync.offset_us - offset_t).abs() <= 150);
        assert!((time_sync.skew_ppm - skew_t).abs() <= 5);
    }

    // 2. Degeneracy & bad-clock-skew property checks:
    let truth = sample_truth_intrinsics(1_450_000_000, 1_450_000_000, -120_000);
    let good_samples =
        generate_synthetic_calibration_samples(&truth, 24, 1_000, 50_000, 0, false, 777)?;
    let wild_skew_sync = generate_synthetic_time_sync(8, 10_000, 25_000, 10); // 2.5% skew!
    let skew_res = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:prop:wild-skew",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:prop:wild-skew",
        validity_window_ns: (0, 50_000_000_000),
        samples: &good_samples,
        occluded_sample_count: 0,
        time_sync_observations: &wild_skew_sync,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?;
    assert!(matches!(
        skew_res,
        CalibrationSolveOutcome::RejectedWithGuidance {
            kind: CalibrationRejectionKind::TimeOffsetUnconverged,
            ..
        }
    ));

    // Higher measurement noise monotonically increases Fisher parameter covariance variance.
    let low_noise =
        generate_synthetic_calibration_samples(&truth, 28, 1_000, 50_000, 0, false, 888)?;
    let hi_noise =
        generate_synthetic_calibration_samples(&truth, 28, 1_000, 1_200_000, 0, false, 888)?;
    let sync = generate_synthetic_time_sync(8, 0, 0, 10);
    let low_res = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:cov:low",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:cov:low",
        validity_window_ns: (0, 50_000_000_000),
        samples: &low_noise,
        occluded_sample_count: 0,
        time_sync_observations: &sync,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?;
    let hi_res = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:cov:hi",
        device_id: "cam:north-entry",
        device_generation: "dev:cam-hw:v1",
        firmware_generation: "fw:cam-isp:v1",
        calibration_generation: "cal:cov:hi",
        validity_window_ns: (0, 50_000_000_000),
        samples: &hi_noise,
        occluded_sample_count: 0,
        time_sync_observations: &sync,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?;
    let (
        CalibrationSolveOutcome::VerifiedInactiveCertificate {
            certificate: c_low, ..
        },
        CalibrationSolveOutcome::VerifiedInactiveCertificate {
            certificate: c_hi, ..
        },
    ) = (low_res, hi_res)
    else {
        return Err("expected low and high noise solves to converge".into());
    };
    assert!(
        c_hi.residual.covariance.fx_variance_upx2 > c_low.residual.covariance.fx_variance_upx2,
        "higher observation noise must increase Fisher covariance"
    );

    emit_caplog(
        "ns5_property_geometry_time_covariance_tiebreak_and_degeneracy_matrix",
        start.elapsed().as_millis(),
        "{\"property_cases\":6,\"covariance_monotone\":true,\"wild_skew_rejected\":true,\"zero_flight_control\":true}",
    );
    Ok(())
}

#[test]
fn ns5_full_20_step_matrix_deterministic_repeatability_and_standalone_verify() -> TestResult {
    let start = Instant::now();
    let dir_a = unique_temp_dir("repeat_a")?;
    let dir_b = unique_temp_dir("repeat_b")?;
    let dir_cancel = unique_temp_dir("cancel")?;

    let cfg = Ns5RunConfig::default_owner(BASE_NOW_NS);
    let pub_a = run_and_publish_ns5_proof_bundle(&dir_a, &cfg)?;
    let pub_b = run_and_publish_ns5_proof_bundle(&dir_b, &cfg)?;

    assert_eq!(pub_a.manifest.steps.len(), NS_5_EXPECTED_STEP_COUNT);
    assert_eq!(
        pub_a.manifest.manifest_digest,
        pub_b.manifest.manifest_digest
    );
    assert_eq!(pub_a.manifest_file_sha256, pub_b.manifest_file_sha256);
    assert_eq!(pub_a.proof_root_sha256, pub_b.proof_root_sha256);
    assert!(!pub_a.manifest.autonomous_flight_available);
    assert!(!pub_a.manifest.grants_flight_control_authority);
    assert!(!pub_a.manifest.grants_effect_authority);
    assert!(!pub_a.manifest.certifies_physical_absence);

    // Byte-for-byte identical files on disk across isolated runs.
    assert_eq!(
        fs::read(dir_a.join("PROOF_ROOT"))?,
        fs::read(dir_b.join("PROOF_ROOT"))?
    );
    assert_eq!(
        fs::read(dir_a.join("manifest.json"))?,
        fs::read(dir_b.join("manifest.json"))?
    );
    assert_eq!(
        fs::read(dir_a.join("events.jsonl"))?,
        fs::read(dir_b.join("events.jsonl"))?
    );

    // Standalone verifier passes cleanly.
    let verdict =
        verify_ns5_proof_bundle(&dir_a, BASE_NOW_NS + 1_000, Some(cfg.contract_basis_digest))?;
    assert!(
        verdict.passed,
        "standalone verification rejected valid bundle: {:?}",
        verdict.rejection_reasons
    );
    assert_eq!(verdict.scenario_id, NS_5_SCENARIO_ID);
    assert_eq!(verdict.verified_steps, NS_5_EXPECTED_STEP_COUNT);

    // Cancellation cut-point BeforeProofRootFlip never publishes PROOF_ROOT and verifier fails closed.
    let mut cancel_cfg = cfg.clone();
    cancel_cfg.cancel_stage = Ns5CancelStage::BeforeProofRootFlip;
    assert!(run_and_publish_ns5_proof_bundle(&dir_cancel, &cancel_cfg).is_err());
    assert!(!dir_cancel.join("PROOF_ROOT").exists());
    let cancel_verdict = verify_ns5_proof_bundle(&dir_cancel, BASE_NOW_NS + 1_000, None)?;
    assert!(!cancel_verdict.passed);

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_cancel);

    emit_caplog(
        "ns5_full_20_step_matrix_deterministic_repeatability_and_standalone_verify",
        start.elapsed().as_millis(),
        "{\"verified_steps\":20,\"byte_identical_replay\":true,\"cancel_before_root_unpublished\":true,\"autonomous_flight_available\":false}",
    );
    Ok(())
}

#[test]
fn ns5_standalone_verifier_rejects_tamper_expiry_basis_drift_orphan_and_lock_breach() -> TestResult
{
    let start = Instant::now();
    let cfg = Ns5RunConfig::default_owner(BASE_NOW_NS);

    // 1. Expired bundle timestamp fails closed.
    let dir_exp = unique_temp_dir("exp")?;
    run_and_publish_ns5_proof_bundle(&dir_exp, &cfg)?;
    let exp_verdict = verify_ns5_proof_bundle(
        &dir_exp,
        BASE_NOW_NS + cfg.valid_for_ns + 1,
        Some(cfg.contract_basis_digest),
    )?;
    assert!(!exp_verdict.passed);

    // 2. ContractBasis drift fails closed.
    let drifted_basis = ContentDigest::sha256(b"contract_basis:drifted.v99");
    let basis_verdict = verify_ns5_proof_bundle(&dir_exp, BASE_NOW_NS + 10, Some(drifted_basis))?;
    assert!(!basis_verdict.passed);

    // 3. Orphaned .tmp file fails closed.
    fs::write(dir_exp.join(".orphan.tmp"), b"leftover")?;
    let orphan_verdict =
        verify_ns5_proof_bundle(&dir_exp, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!orphan_verdict.passed);
    let _ = fs::remove_file(dir_exp.join(".orphan.tmp"));

    // 4. Mutated step artifact fails SHA-256 verification.
    let step1_path =
        dir_exp.join("artifacts/step_01_ns5_01_manual_capture_manifest_draft_seal_roundtrip.json");
    let orig_step1 = fs::read(&step1_path)?;
    fs::write(&step1_path, b"{\"tampered\":true}")?;
    let tamper_verdict =
        verify_ns5_proof_bundle(&dir_exp, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!tamper_verdict.passed);
    fs::write(&step1_path, &orig_step1)?;

    // 5. Mutated PROOF_ROOT flipping autonomous_flight_available -> true fails closed.
    let root_path = dir_exp.join("PROOF_ROOT");
    let orig_root = fs::read_to_string(&root_path)?;
    let breached_root = orig_root.replace(
        "\"autonomous_flight_available\":false",
        "\"autonomous_flight_available\":true",
    );
    fs::write(&root_path, breached_root.as_bytes())?;
    let lock_verdict =
        verify_ns5_proof_bundle(&dir_exp, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!lock_verdict.passed);
    fs::write(&root_path, orig_root.as_bytes())?;

    // 6. Sensitive material injected into artifact fails closed.
    let injected = String::from_utf8_lossy(&orig_step1).replace(
        "\"unknown_v99_refused\":true",
        "\"unknown_v99_refused\":true,\"note\":\"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\"",
    );
    fs::write(&step1_path, injected.as_bytes())?;
    let leak_verdict =
        verify_ns5_proof_bundle(&dir_exp, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!leak_verdict.passed);

    let _ = fs::remove_dir_all(&dir_exp);

    emit_caplog(
        "ns5_standalone_verifier_rejects_tamper_expiry_basis_drift_orphan_and_lock_breach",
        start.elapsed().as_millis(),
        "{\"expiry_rejected\":true,\"basis_drift_rejected\":true,\"orphan_rejected\":true,\"tamper_rejected\":true,\"flight_lock_breach_rejected\":true,\"leak_rejected\":true}",
    );
    Ok(())
}

#[test]
fn ns5_extreme_timestamps_and_verifier_symlink_and_unindexed_file_hardening() -> TestResult {
    let start = Instant::now();
    let truth = sample_truth_intrinsics(1_450_000_000, 1_448_000_000, -120_000);
    let samples = generate_synthetic_calibration_samples(&truth, 24, 1_000, 100_000, 0, false, 77)?;

    // 1. Extreme i64 timestamp deltas must never panic with signed overflow.
    let extreme_sync = vec![
        TimeSyncObservation {
            event_id: 1,
            drone_time_us: i64::MIN / 2,
            camera_time_us: i64::MIN / 2 + 100,
        },
        TimeSyncObservation {
            event_id: 2,
            drone_time_us: 0,
            camera_time_us: 100,
        },
        TimeSyncObservation {
            event_id: 3,
            drone_time_us: i64::MAX / 2,
            camera_time_us: i64::MAX / 2,
        },
    ];
    let extreme_out = solve_drone_assisted_calibration(&CalibrationSolveRequest {
        certificate_id: "cert:ns5:extreme-ts",
        device_id: "cam:north-entry",
        device_generation: "dev:hw:v1",
        firmware_generation: "fw:isp:v1",
        calibration_generation: "cal:ns5:extreme-ts",
        validity_window_ns: (0, 100_000_000),
        samples: &samples,
        occluded_sample_count: 0,
        time_sync_observations: &extreme_sync,
        candidates: &[],
        config: CalibrationOptimizerConfig::default(),
    })?;
    // Whether accepted or rejected, it must never panic; huge span with tiny residual skew may converge or reject cleanly.
    assert!(matches!(
        extreme_out,
        CalibrationSolveOutcome::VerifiedInactiveCertificate { .. }
            | CalibrationSolveOutcome::RejectedWithGuidance { .. }
    ));

    // 2. Publish a valid bundle, then test unindexed top-level file and symlink rejection.
    let cfg = Ns5RunConfig::default_owner(BASE_NOW_NS);
    let dir = unique_temp_dir("hardening")?;
    let _published = run_and_publish_ns5_proof_bundle(&dir, &cfg)?;
    assert!(
        verify_ns5_proof_bundle(&dir, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?.passed
    );

    // 2a. Unexpected extra top-level file fails closed.
    let stray = dir.join("stray_notes.txt");
    fs::write(&stray, b"unindexed")?;
    let stray_verdict =
        verify_ns5_proof_bundle(&dir, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!stray_verdict.passed);
    assert!(
        stray_verdict
            .rejection_reasons
            .iter()
            .any(|r| r.contains("unexpected unindexed top-level entry"))
    );
    fs::remove_file(&stray)?;

    // 2b. Symlink inside artifacts/ fails closed on Unix.
    #[cfg(unix)]
    {
        let link = dir.join("artifacts").join("evil_link.json");
        std::os::unix::fs::symlink(dir.join("manifest.json"), &link)?;
        let link_verdict =
            verify_ns5_proof_bundle(&dir, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
        assert!(!link_verdict.passed);
        assert!(
            link_verdict
                .rejection_reasons
                .iter()
                .any(|r| r.contains("symlink refused"))
        );
        fs::remove_file(&link)?;

        // 2c. Publisher refuses a symlinked bundle_dir fail-closed without following it.
        let real_target = unique_temp_dir("symlink-target")?;
        let link_bundle = dir.join("symlink_bundle_target");
        std::os::unix::fs::symlink(&real_target, &link_bundle)?;
        let pub_err = run_and_publish_ns5_proof_bundle(&link_bundle, &cfg)
            .expect_err("publisher must refuse symlinked bundle_dir");
        assert!(pub_err.detail.contains("symlink"));
        assert!(!real_target.join("PROOF_ROOT").exists());
        fs::remove_file(&link_bundle)?;
        let _ = fs::remove_dir_all(&real_target);
    }

    // 2d. Unexpected subdirectory inside artifacts/ fails closed.
    let rogue_sub = dir.join("artifacts").join("nested");
    fs::create_dir(&rogue_sub)?;
    let subdir_verdict =
        verify_ns5_proof_bundle(&dir, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?;
    assert!(!subdir_verdict.passed);
    assert!(
        subdir_verdict
            .rejection_reasons
            .iter()
            .any(|r| r.contains("non-regular entry refused in artifacts/"))
    );
    fs::remove_dir(&rogue_sub)?;

    assert!(
        verify_ns5_proof_bundle(&dir, BASE_NOW_NS + 10, Some(cfg.contract_basis_digest))?.passed
    );
    let _ = fs::remove_dir_all(&dir);

    emit_caplog(
        "ns5_extreme_timestamps_and_verifier_symlink_and_unindexed_file_hardening",
        start.elapsed().as_millis(),
        "{\"extreme_ts_no_panic\":true,\"stray_file_rejected\":true,\"symlink_rejected\":true}",
    );
    Ok(())
}
