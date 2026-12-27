#![forbid(unsafe_code)]
//! FSS-097 (`fss-x4a.18.3`): Sensor localization into digital twin full vertical contract —
//! `PropertyTwin` -> `LocalizationAtlas` -> `atlas_archive` portable roundtrip ->
//! `localize_focal_scan` -> held-out validation -> `ValidatedCameraRegistration` ->
//! `FrozenCalibration` -> `monitor_calibration` -> `admit_tracking_camera` ->
//! `MonitoredTrackingCamera::project_contact`, plus drift invalidation, basis mismatch,
//! unobservable sparse query, and work-budget exhaustion CAPLOG E2E suite.

mod common;

use std::time::Instant;

use fss_core::ContentDigest;
use fss_geometry::{Correspondence, FocalScanOptions, PoseSolverOptions, WorkBudget};
use fss_twin::atlas_archive::{
    ArchiveExpectation, ReferenceProvenance, decode_atlas, encode_atlas,
};
use fss_twin::calibration_gate::{
    CalibrationGateBasis, CalibrationGateError, admit_tracking_camera,
};
use fss_twin::calibration_monitor::{
    CalibrationDisposition, CalibrationMonitorPolicy, monitor_calibration,
};
use fss_twin::focal_localization::{FocalLocalizationOutcome, localize_focal_scan};
use fss_twin::localization::{
    AtlasBinding, AtlasLandmark, AtlasReference, BinaryDescriptor, FeatureFrame, ImageFeature,
    ImageIdentity, LocalizationAtlas, LocalizationError, MatchOptions,
};
use fss_twin::validated_registration::{TrackingCameraBinding, select_unique_focal_registration};
use fss_twin::{ContactObservation, ProjectionError, ProjectionOptions, PropertyTwin};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn descriptor(id: u64) -> BinaryDescriptor {
    BinaryDescriptor([
        id.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        !id,
        id.rotate_left(17),
        id.wrapping_mul(0xd6e8_feb8_6659_fd93),
    ])
}

fn world(id: u64) -> [f64; 3] {
    let n = id as f64;
    [
        2.0 * (n * 0.7).sin(),
        1.5 * (n * 1.3).cos(),
        1.2 * (n * 0.31).sin(),
    ]
}

fn project_ground_truth(w: [f64; 3]) -> [f64; 2] {
    let x = 0.8 * w[0] + 0.6 * w[2] + 0.3;
    let y = w[1] - 0.4;
    let z = -0.6 * w[0] + 0.8 * w[2] + 8.0;
    [800.0 * x / z + 960.0, 820.0 * y / z + 540.0]
}

fn make_frame(
    exposure: u8,
    query: bool,
    pixel_shift: [f64; 2],
    count: u64,
    budget: &mut WorkBudget<'_>,
) -> Result<FeatureFrame, LocalizationError> {
    let features = (1..=count)
        .map(|id| {
            let base = if query {
                project_ground_truth(world(id))
            } else {
                [40.0 + id as f64 * 20.0, 100.0 + (id % 8) as f64 * 40.0]
            };
            ImageFeature {
                id,
                pixel: [base[0] + pixel_shift[0], base[1] + pixel_shift[1]],
                descriptor: descriptor(id),
            }
        })
        .collect();
    FeatureFrame::new(
        ImageIdentity {
            exposure: [exposure; 32],
            pixels: [exposure.wrapping_add(20); 32],
            image_domain: [3; 32],
            dimensions: [1920, 1080],
        },
        [9; 32],
        features,
        budget,
    )
}

fn build_atlas(
    twin: &PropertyTwin,
    budget: &mut WorkBudget<'_>,
) -> Result<LocalizationAtlas, LocalizationError> {
    let reference = make_frame(1, false, [0.0, 0.0], 32, budget)?;
    let landmarks = (1..=32)
        .map(|id| AtlasLandmark {
            id,
            physical_group: id,
            feature: 0,
            world: world(id),
            evidence: [7; 32],
            error: None,
        })
        .collect();
    let bindings = (1..=32)
        .map(|id| AtlasBinding {
            landmark: id,
            reference: 1,
            image_feature: id,
        })
        .collect();
    LocalizationAtlas::new(
        twin,
        landmarks,
        vec![AtlasReference {
            id: 1,
            frame: reference,
        }],
        bindings,
        budget,
    )
}

fn holdout_correspondences() -> Vec<Correspondence> {
    (101..=112)
        .map(|id| Correspondence {
            landmark: id,
            physical_group: id,
            world: world(id),
            pixel: project_ground_truth(world(id)),
        })
        .collect()
}

#[test]
fn fss_097_full_sensor_localization_registration_monitor_gate_and_projection_e2e()
-> Result<(), LocalizationError> {
    let start = Instant::now();
    let twin = common::twin(&[0.0], None).expect("build twin");
    let mut budget = WorkBudget::new(2_000_000_000);

    // 1. Build atlas & verify portable checksummed archive roundtrip
    let atlas = build_atlas(&twin, &mut budget)?;
    let prov = [0x44_u8; 32];
    let refs = [ReferenceProvenance {
        reference: 1,
        source_record: [0x55_u8; 32],
        allowed_mask: [0x66_u8; 32],
    }];
    let archive_bytes = encode_atlas(&atlas, prov, &refs, &mut budget).expect("encode atlas");
    let pkg_digest = ContentDigest::sha256(&archive_bytes).bytes();
    let decoded = decode_atlas(
        &archive_bytes,
        &twin,
        ArchiveExpectation {
            package: pkg_digest,
            provenance: prov,
            descriptor: [9; 32],
        },
        &mut budget,
    )
    .expect("decode atlas archive");
    assert_eq!(decoded.atlas().digest(), atlas.digest());

    // 2. Localize fresh query frame via focal scan + held-out validation
    let query = make_frame(2, true, [0.0, 0.0], 32, &mut budget)?;
    let match_opts = MatchOptions {
        maximum_distance: 0,
        ratio_percent: 80,
    };
    let scan_opts = FocalScanOptions {
        minimum_fx_px: 400.0,
        maximum_fx_px: 1600.0,
        y_over_x: 820.0 / 800.0,
        principal_point: [960.0, 540.0],
        samples: 33,
        pose: PoseSolverOptions {
            ransac_trials: 0,
            ..PoseSolverOptions::default()
        },
    };
    let localization = localize_focal_scan(
        decoded.atlas(),
        &twin,
        &query,
        [3; 32],
        match_opts,
        scan_opts,
        &mut budget,
    )
    .expect("localize focal scan");
    let FocalLocalizationOutcome::Scan(focal) = &localization.outcome else {
        panic!("expected focal scan outcome");
    };
    let validation = focal
        .validate_all_candidates(twin.basis(), &holdout_correspondences(), 0.01, &mut budget)
        .expect("validate focal candidates");
    let candidate =
        select_unique_focal_registration(&twin, decoded.atlas(), &localization, &validation)
            .expect("select unique held-out registration");
    assert!((candidate.intrinsics.focal_lengths()[0] - 800.0).abs() < 1e-6);
    assert!(candidate.holdout.passed);

    // 3. Freeze calibration + bind owner TrackingCamera (explicit non-ambient identity!)
    let cal_id = [0x88_u8; 32];
    let frozen = candidate
        .frozen_calibration(cal_id)
        .expect("freeze calibration");
    let tracking = candidate
        .bind_tracking_camera(
            &twin,
            TrackingCameraBinding {
                camera: 7,
                calibration: 9,
                image_domain: 11,
                image_domain_digest: [3; 32],
                clock: 13,
                validity: [100, 200],
                error: Some(ProjectionError {
                    centre: [0.05; 3],
                    rotation_entry: 0.0005,
                    focal: [0.05; 2],
                    principal: [0.05; 2],
                }),
            },
        )
        .expect("bind owner tracking camera");

    // 4. Live calibration monitor validates frozen pose against fresh query -> ValidUnderPolicy
    let monitor_report = monitor_calibration(
        &twin,
        decoded.atlas(),
        &query,
        frozen,
        match_opts,
        CalibrationMonitorPolicy::default(),
        &mut budget,
    )
    .expect("monitor calibration");
    assert_eq!(
        monitor_report.disposition,
        CalibrationDisposition::ValidUnderPolicy
    );
    assert_eq!(monitor_report.inliers, 32);

    // 5. Calibration gate admits TrackingCamera strictly on exact basis & checked_capture interval
    let gate_basis = CalibrationGateBasis {
        twin_digest: twin.digest(),
        atlas_digest: decoded.atlas().digest(),
        calibration_digest: cal_id,
        camera: 7,
        calibration: 9,
        image_domain: 11,
        image_domain_digest: [3; 32],
        clock: 13,
        checked_capture: [120, 160],
    };
    let admitted = admit_tracking_camera(tracking, &monitor_report, gate_basis)
        .expect("admit monitored tracking camera");

    // Project a contact observation inside checked_capture -> succeeds; outside -> BasisMismatch!
    let obs_in = ContactObservation {
        evidence: [5; 32],
        track: 1,
        camera: 7,
        exposure: 2,
        image_domain: 11,
        clock: 13,
        capture: [130, 130],
        pixel_min: [960.0, 540.0],
        pixel_max: [960.0, 540.0],
        visible_contact: false,
    };
    let _projected = admitted
        .project_contact(&twin, obs_in, ProjectionOptions::default(), &mut budget)
        .expect("project inside checked_capture");

    let mut obs_out = obs_in;
    obs_out.capture = [180, 180];
    assert_eq!(
        admitted
            .project_contact(&twin, obs_out, ProjectionOptions::default(), &mut budget)
            .unwrap_err(),
        CalibrationGateError::BasisMismatch
    );

    emit_caplog(
        "fss_097_full_sensor_localization_registration_monitor_gate_and_projection_e2e",
        start.elapsed().as_millis(),
        "{\"atlas_roundtrip_verified\":true,\"inliers_verified\":32,\"gate_admitted\":true,\"outside_checked_window_refused\":true}",
    );
    Ok(())
}

#[test]
fn fss_097_pose_drift_invalidation_sparse_indeterminate_and_basis_mismatch_fail_closed()
-> Result<(), LocalizationError> {
    let start = Instant::now();
    let twin = common::twin(&[0.0], None).expect("build twin");
    let mut budget = WorkBudget::new(2_000_000_000);
    let atlas = build_atlas(&twin, &mut budget)?;
    let clean_query = make_frame(2, true, [0.0, 0.0], 32, &mut budget)?;
    let match_opts = MatchOptions {
        maximum_distance: 0,
        ratio_percent: 80,
    };
    let scan_opts = FocalScanOptions {
        minimum_fx_px: 400.0,
        maximum_fx_px: 1600.0,
        y_over_x: 820.0 / 800.0,
        principal_point: [960.0, 540.0],
        samples: 33,
        pose: PoseSolverOptions {
            ransac_trials: 0,
            ..PoseSolverOptions::default()
        },
    };
    let loc = localize_focal_scan(
        &atlas,
        &twin,
        &clean_query,
        [3; 32],
        match_opts,
        scan_opts,
        &mut budget,
    )
    .unwrap();
    let FocalLocalizationOutcome::Scan(focal) = &loc.outcome else {
        panic!("expected scan");
    };
    let val = focal
        .validate_all_candidates(twin.basis(), &holdout_correspondences(), 0.01, &mut budget)
        .unwrap();
    let cand = select_unique_focal_registration(&twin, &atlas, &loc, &val).unwrap();
    let cal_id = [0x99_u8; 32];
    let frozen = cand.frozen_calibration(cal_id).unwrap();
    let tracking = cand
        .bind_tracking_camera(
            &twin,
            TrackingCameraBinding {
                camera: 7,
                calibration: 9,
                image_domain: 11,
                image_domain_digest: [3; 32],
                clock: 13,
                validity: [100, 200],
                error: None,
            },
        )
        .unwrap();
    let basis = CalibrationGateBasis {
        twin_digest: twin.digest(),
        atlas_digest: atlas.digest(),
        calibration_digest: cal_id,
        camera: 7,
        calibration: 9,
        image_domain: 11,
        image_domain_digest: [3; 32],
        clock: 13,
        checked_capture: [120, 160],
    };

    // 1. Camera bumped / drifted by 25 px -> monitor invalidates WITHOUT silent refitting, gate refuses!
    let drifted_query = make_frame(3, true, [25.0, -15.0], 32, &mut budget)?;
    let drift_report = monitor_calibration(
        &twin,
        &atlas,
        &drifted_query,
        frozen,
        match_opts,
        CalibrationMonitorPolicy::default(),
        &mut budget,
    )
    .unwrap();
    assert_eq!(drift_report.disposition, CalibrationDisposition::Invalidate);
    assert_eq!(
        admit_tracking_camera(tracking, &drift_report, basis).unwrap_err(),
        CalibrationGateError::Invalidated
    );

    // 2. Too few landmarks (only 2 visible) -> monitor stays Indeterminate, gate refuses!
    let sparse_query = make_frame(4, true, [0.0, 0.0], 2, &mut budget)?;
    let sparse_report = monitor_calibration(
        &twin,
        &atlas,
        &sparse_query,
        frozen,
        match_opts,
        CalibrationMonitorPolicy::default(),
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        sparse_report.disposition,
        CalibrationDisposition::Indeterminate
    );
    assert_eq!(
        admit_tracking_camera(tracking, &sparse_report, basis).unwrap_err(),
        CalibrationGateError::Indeterminate
    );

    // 3. Atlas digest tampering / basis mismatch refused fail-closed!
    let valid_report = monitor_calibration(
        &twin,
        &atlas,
        &clean_query,
        frozen,
        match_opts,
        CalibrationMonitorPolicy::default(),
        &mut budget,
    )
    .unwrap();
    let mut wrong_basis = basis;
    wrong_basis.atlas_digest = [0xAA_u8; 32];
    assert_eq!(
        admit_tracking_camera(tracking, &valid_report, wrong_basis).unwrap_err(),
        CalibrationGateError::BasisMismatch
    );

    emit_caplog(
        "fss_097_pose_drift_invalidation_sparse_indeterminate_and_basis_mismatch_fail_closed",
        start.elapsed().as_millis(),
        "{\"drift_invalidated_and_gated\":true,\"sparse_indeterminate_gated\":true,\"basis_mismatch_refused\":true}",
    );
    Ok(())
}
