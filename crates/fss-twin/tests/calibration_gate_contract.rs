#![forbid(unsafe_code)]
//! Calibration gate contracts: disposition thresholds and basis anchoring.
mod common;
#[path = "common/monitor.rs"]
mod monitor_fixture;

use fss_geometry::{GeometryBasis, PinholeIntrinsics, RigidPose, WorkBudget};
use fss_twin::calibration_gate::*;
use fss_twin::calibration_monitor::{CalibrationDisposition, CalibrationMonitorReport};
use fss_twin::{ContactObservation, ProjectionOptions, ProjectionQuality, TrackingCamera};
use std::error::Error;

type Test = Result<(), Box<dyn Error>>;
fn camera(twin: &fss_twin::PropertyTwin) -> Result<TrackingCamera, Box<dyn Error>> {
    Ok(TrackingCamera {
        geometry: twin.basis(),
        camera: 7,
        calibration: 9,
        image_domain: 11,
        clock: 13,
        validity: [100, 200],
        pose: RigidPose::new(
            [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            [0.0, 0.0, 8.0],
        )?,
        intrinsics: PinholeIntrinsics::new(640, 480, 500.0, 500.0, 320.0, 240.0)?,
        error: None,
    })
}
fn basis(twin: &fss_twin::PropertyTwin, report: &CalibrationMonitorReport) -> CalibrationGateBasis {
    CalibrationGateBasis {
        twin_digest: twin.digest(),
        atlas_digest: report.atlas_digest,
        calibration_digest: [8; 32],
        camera: 7,
        calibration: 9,
        image_domain: 11,
        image_domain_digest: [4; 32],
        clock: 13,
        checked_capture: [120, 130],
    }
}
fn observation(capture: [u64; 2]) -> ContactObservation {
    ContactObservation {
        evidence: [5; 32],
        track: 1,
        camera: 7,
        exposure: 2,
        image_domain: 11,
        clock: 13,
        capture,
        pixel_min: [320.0, 240.0],
        pixel_max: [320.0, 240.0],
        visible_contact: false,
    }
}

#[test]
fn valid_monitor_receipt_admits_only_its_checked_capture_interval() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let report = monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    let admitted = admit_tracking_camera(camera, &report, basis(&twin, &report))?;
    let projected = admitted.project_contact(
        &twin,
        observation([125, 125]),
        ProjectionOptions::default(),
        &mut WorkBudget::new(100_000),
    )?;
    assert_eq!(projected.quality(), ProjectionQuality::ContactUnknown);
    assert!(matches!(
        admitted.project_contact(
            &twin,
            observation([131, 131]),
            ProjectionOptions::default(),
            &mut WorkBudget::new(100_000)
        ),
        Err(CalibrationGateError::BasisMismatch)
    ));
    Ok(())
}

#[test]
fn invalidated_and_indeterminate_calibrations_never_expose_tracking_camera() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let invalid = monitor_fixture::report(&twin, camera, CalibrationDisposition::Invalidate)?;
    assert!(matches!(
        admit_tracking_camera(camera, &invalid, basis(&twin, &invalid)),
        Err(CalibrationGateError::Invalidated)
    ));
    let indeterminate =
        monitor_fixture::report(&twin, camera, CalibrationDisposition::Indeterminate)?;
    assert!(matches!(
        admit_tracking_camera(camera, &indeterminate, basis(&twin, &indeterminate)),
        Err(CalibrationGateError::Indeterminate)
    ));
    Ok(())
}

#[test]
fn twin_atlas_digest_handle_clock_and_validity_rebinding_are_refused() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let report = monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    let mut wrong = basis(&twin, &report);
    wrong.image_domain_digest = [6; 32];
    assert!(matches!(
        admit_tracking_camera(camera, &report, wrong),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut wrong = basis(&twin, &report);
    wrong.atlas_digest = [6; 32];
    assert!(matches!(
        admit_tracking_camera(camera, &report, wrong),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut wrong = basis(&twin, &report);
    wrong.twin_digest = [6; 32];
    assert!(matches!(
        admit_tracking_camera(camera, &report, wrong),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut wrong = basis(&twin, &report);
    wrong.checked_capture = [90, 130];
    assert!(matches!(
        admit_tracking_camera(camera, &report, wrong),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut wrong = basis(&twin, &report);
    wrong.clock = 99;
    assert!(matches!(
        admit_tracking_camera(camera, &report, wrong),
        Err(CalibrationGateError::BasisMismatch)
    ));
    Ok(())
}

#[test]
fn passing_monitor_cannot_be_rebound_to_a_changed_pose_lens_or_world() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let report = monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    let binding = report
        .binding
        .as_ref()
        .ok_or("native monitor binding missing")?;
    assert_eq!(binding.frozen_calibration().pose, camera.pose);
    assert_eq!(
        binding.frozen_calibration().camera.intrinsics,
        camera.intrinsics
    );
    assert_eq!(binding.geometry(), twin.basis());

    let mut variants = vec![camera; 7];
    variants[0].pose = RigidPose::new(camera.pose.rotation(), [1.0, 0.0, 8.0])?;
    variants[1].pose = RigidPose::new(
        [[0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]],
        camera.pose.translation(),
    )?;
    variants[2].intrinsics = PinholeIntrinsics::new(640, 480, 501.0, 500.0, 320.0, 240.0)?;
    variants[3].intrinsics = PinholeIntrinsics::new(640, 480, 500.0, 501.0, 320.0, 240.0)?;
    variants[4].intrinsics = PinholeIntrinsics::new(640, 480, 500.0, 500.0, 321.0, 240.0)?;
    variants[5].intrinsics = PinholeIntrinsics::new(640, 480, 500.0, 500.0, 320.0, 241.0)?;
    variants[6].geometry = GeometryBasis::new(1, 2)?;
    for changed in variants {
        assert!(matches!(
            admit_tracking_camera(changed, &report, basis(&twin, &report)),
            Err(CalibrationGateError::BasisMismatch)
        ));
    }
    Ok(())
}

#[test]
fn legacy_unbound_reports_refuse_metric_admission() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let mut report =
        monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    report.binding = None;
    assert_eq!(report.disposition, CalibrationDisposition::ValidUnderPolicy);
    assert!(matches!(
        admit_tracking_camera(camera, &report, basis(&twin, &report)),
        Err(CalibrationGateError::Unbound)
    ));
    Ok(())
}

#[test]
fn presentation_edits_cannot_replace_native_verdict_or_source_binding() -> Test {
    let twin = common::twin(&[0.0], None)?;
    let camera = camera(&twin)?;
    let mut invalid = monitor_fixture::report(&twin, camera, CalibrationDisposition::Invalidate)?;
    invalid.disposition = CalibrationDisposition::ValidUnderPolicy;
    assert!(matches!(
        admit_tracking_camera(camera, &invalid, basis(&twin, &invalid)),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut report =
        monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    report.matches.query.exposure = [99; 32];
    assert!(matches!(
        admit_tracking_camera(camera, &report, basis(&twin, &report)),
        Err(CalibrationGateError::BasisMismatch)
    ));
    let mut report =
        monitor_fixture::report(&twin, camera, CalibrationDisposition::ValidUnderPolicy)?;
    report.atlas_digest = [99; 32];
    report.matches.atlas = [99; 32];
    assert!(matches!(
        admit_tracking_camera(camera, &report, basis(&twin, &report)),
        Err(CalibrationGateError::BasisMismatch)
    ));
    Ok(())
}
