#![forbid(unsafe_code)]
//! RISK-006 (`fss-x4a.3.6`): Adversarial defense-in-depth containment & recovery gauntlet for
//! "3D reconstruction looks convincing but is metrically wrong".
//!
//! Composes `FSS-093` (capture manifest scale anchors), `FSS-096` (offline lab reconstruction
//! multi-anchor metric scale warp gate), `FSS-097` (localization drift monitor + hard gate), and
//! `FSS-098` (relative-scale metric refusal + walkthrough overclaim rejection) to prove detection,
//! containment, safe abstention, and recovery.

mod common;

use std::time::Instant;

use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_geometry::{PinholeIntrinsics, RigidPose, WorkBudget};
use fss_twin::ScaleEvidence;
use fss_twin::calibration_monitor::CalibrationDisposition;
use fss_twin::capture_manifest::{
    CaptureManifestError, CaptureMissionManifest, CapturePlatformKind, CaptureSegmentPlan,
    CapturedMediaBinding, DraftCaptureManifestParams, ScaleAnchorSpec,
};
use fss_twin::coverage_map::{
    CoverageMapPolicy, CoverageSensorSpec, CoverageValidationProbe, CoverageValidationVerdict,
    CoverageZoneSpec, MetricScaleStatus, SensorOperationalState, build_coverage_map,
    validate_coverage_map,
};
use fss_twin::lab_reconstruction::{
    LabBackendTuple, LabReconstructionGatePolicy, LabReconstructionOutcome, ScaleAnchorObservation,
    parse_sparse_neutral_interchange, verify_and_admit_lab_reconstruction,
};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn completed_manifest_with_two_anchors() -> Result<CaptureMissionManifest, CaptureManifestError> {
    let draft = CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "mission:risk-006-metric-audit".to_owned(),
        manifest_generation: 3,
        site_id: "site:risk-006".to_owned(),
        principal: "operator:auditor".to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner-auth-risk-006"),
        privacy_exclusions: vec![],
        scale_anchors: vec![
            ScaleAnchorSpec {
                anchor_id: "anchor:driveway".to_owned(),
                label: "Driveway width".to_owned(),
                distance_mm: 5_000, // 5.0 m
                uncertainty_mm: 25,
            },
            ScaleAnchorSpec {
                anchor_id: "anchor:walkway".to_owned(),
                label: "Walkway length".to_owned(),
                distance_mm: 4_000, // 4.0 m
                uncertainty_mm: 20,
            },
        ],
        segments: vec![CaptureSegmentPlan {
            segment_id: "seg:orbit-1".to_owned(),
            zone_label: "front".to_owned(),
            min_overlap_ppm: 750_000,
            min_keyframes: 20,
            min_elevation_mm: 1_500,
            max_elevation_mm: 12_000,
            camera_profile: "24mm-manual".to_owned(),
        }],
        created_at: TimestampNs(1_000),
    })?;
    let sealed = draft.seal_for_acquisition(TimestampNs(2_000))?;
    sealed.record_completion(
        vec![CapturedMediaBinding {
            segment_id: "seg:orbit-1".to_owned(),
            media_root_digest: ContentDigest::sha256(b"media-orbit-risk-006"),
            frame_count: 60,
            captured_start_ns: TimestampNs(2_100),
            captured_end_ns: TimestampNs(2_900),
            privacy_masks_applied: true,
        }],
        TimestampNs(3_000),
    )
}

fn valid_sparse_inputs() -> (&'static [u8], &'static [u8], &'static [u8]) {
    let cameras = br#"# Cameras
1 PINHOLE 1920 1080 1400.0 1400.0 960.0 540.0
"#;
    let images = br#"# Images
1 1.0 0.0 0.0 0.0 0.0 0.0 0.0 1 f1.jpg
100.0 200.0 1 200.0 200.0 2 300.0 200.0 3 400.0 200.0 4
2 1.0 0.0 0.0 0.0 1.0 0.0 0.0 1 f2.jpg
120.0 200.0 1 220.0 200.0 2 320.0 200.0 3 420.0 200.0 4
"#;
    // 4 clean landmarks:
    // anchor:driveway = pt1 (0,0,0) -> pt2 (2.5,0,0) [2.5 units -> 2.0 m/unit for 5.0m!]
    // anchor:walkway  = pt3 (0,1,0) -> pt4 (0,3.0,0) [2.0 units -> 2.0 m/unit for 4.0m!]
    let points = br#"# Points3D
1 0.0 0.0 0.0 120 120 120 0.45 1 0 2 0
2 2.5 0.0 0.0 120 120 120 0.42 1 1 2 1
3 0.0 1.0 0.0 120 120 120 0.38 1 2 2 2
4 0.0 3.0 0.0 120 120 120 0.51 1 3 2 3
"#;
    (cameras, images, points)
}

fn warped_points() -> &'static [u8] {
    // Convincing low reprojection error (0.4px!) YET 25% projective scale warp between axes:
    // pt1->pt2 = 2.5 units (2.0 m/unit) vs pt3->pt4 = 1.6 units (2.5 m/unit -> 250,000 ppm warp!)
    br#"# Points3D
1 0.0 0.0 0.0 120 120 120 0.41 1 0 2 0
2 2.5 0.0 0.0 120 120 120 0.39 1 1 2 1
3 0.0 1.0 0.0 120 120 120 0.40 1 2 2 2
4 0.0 2.6 0.0 120 120 120 0.42 1 3 2 3
"#
}

#[test]
fn risk_006_scale_warp_detection_unscaled_abstention_and_clean_recovery_e2e()
-> Result<(), CaptureManifestError> {
    let start = Instant::now();
    let manifest = completed_manifest_with_two_anchors()?;
    let tuple = LabBackendTuple {
        engine: "colmap-sfm-offline".to_owned(),
        version: "3.11.1".to_owned(),
        platform: "x86_64-unknown-linux-gnu".to_owned(),
        deterministic_seed: 20260831,
    };
    let policy = LabReconstructionGatePolicy {
        max_mean_reproj_millipx: 1_500,
        min_track_observations: 2,
        min_admitted_points: 4,
        max_scale_disagreement_ppm: 50_000, // 5% max scale warp across anchors!
    };
    let obs = vec![
        ScaleAnchorObservation {
            anchor_id: "anchor:driveway".to_owned(),
            point_a_id: 1,
            point_b_id: 2,
        },
        ScaleAnchorObservation {
            anchor_id: "anchor:walkway".to_owned(),
            point_a_id: 3,
            point_b_id: 4,
        },
    ];
    let (cameras, images, clean_points) = valid_sparse_inputs();
    let warped_model = parse_sparse_neutral_interchange(cameras, images, warped_points())
        .expect("parse warped sparse model");
    let clean_model = parse_sparse_neutral_interchange(cameras, images, clean_points)
        .expect("parse clean sparse model");

    // 1. TRIGGER & CONTAINMENT: Convincing low-reprojection (0.4px) SfM with 25% scale warp
    //    MUST be rejected fail-closed as RejectedMetricScaleInconsistent (never silently averaged)!
    let warped = verify_and_admit_lab_reconstruction(
        &manifest,
        tuple.clone(),
        &warped_model,
        &obs,
        &[],
        policy,
        "operator:auditor",
        TimestampNs(10_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("produce warped rejection receipt");
    warped.verify().expect("verify warped receipt");
    assert_eq!(
        warped.outcome,
        LabReconstructionOutcome::RejectedMetricScaleInconsistent
    );
    assert!(warped.observed_scale_discrepancy_ppm.unwrap() > 50_000);
    assert!(!warped.activated);
    assert!(!warped.certifies_coverage);
    assert!(!warped.grants_world_publication_authority);

    // 2. SAFE DEGRADATION: Missing scale anchor observations -> stays UnscaledRelativeOnly
    //    (NEVER fabricates MeasuredAnchor scale!).
    let unscaled = verify_and_admit_lab_reconstruction(
        &manifest,
        tuple.clone(),
        &clean_model,
        &[],
        &[],
        policy,
        "operator:auditor",
        TimestampNs(11_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("produce relative-only receipt");
    unscaled.verify().expect("verify unscaled receipt");
    assert_eq!(
        unscaled.outcome,
        LabReconstructionOutcome::UnscaledRelativeOnly
    );
    assert_eq!(unscaled.scale_evidence, ScaleEvidence::Relative);
    assert!(!unscaled.activated);

    // 3. RECOVERY: Consistent multi-anchor observations (0 ppm warp) -> AdmittedUnactivatedMetric
    //    (still unactivated & non-coverage-certifying until independent promotion gate!).
    let recovered = verify_and_admit_lab_reconstruction(
        &manifest,
        tuple,
        &clean_model,
        &obs,
        &[],
        policy,
        "operator:auditor",
        TimestampNs(12_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("produce clean metric receipt");
    recovered.verify().expect("verify clean receipt");
    assert_eq!(
        recovered.outcome,
        LabReconstructionOutcome::AdmittedUnactivatedMetric
    );
    assert_eq!(recovered.observed_scale_discrepancy_ppm, Some(0));
    assert!(matches!(
        recovered.scale_evidence,
        ScaleEvidence::MeasuredAnchor { metres_per_unit, .. } if (metres_per_unit - 2.0).abs() < 1e-6
    ));
    assert!(!recovered.activated);
    assert!(!recovered.certifies_coverage);

    emit_caplog(
        "risk_006_scale_warp_detection_unscaled_abstention_and_clean_recovery_e2e",
        start.elapsed().as_millis(),
        &format!(
            "{{\"warped_discrepancy_ppm\":{},\"warped_rejected\":true,\"unscaled_stayed_relative\":true,\"recovered_metric_unactivated\":true}}",
            warped.observed_scale_discrepancy_ppm.unwrap()
        ),
    );
    Ok(())
}

#[test]
fn risk_006_downstream_relative_scale_and_walkthrough_overclaim_fail_closed() {
    let start = Instant::now();
    // Downstream twin protection: a Relative-only twin refuses metric pixel-density certification,
    // AND an unmodeled physical mismatch triggers RejectedOverclaim!
    let twin = common::twin(&[0.0], None).expect("relative twin");
    let basis = twin.basis();
    let mut budget = WorkBudget::new(20_000_000);

    let rot = [[1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 0.0, -1.0]];
    let pose = RigidPose::new(rot, [0.0, 0.0, 10.0]).unwrap();
    let cam = CoverageSensorSpec {
        sensor_id: "sensor:risk-006-cam".to_owned(),
        shared_failure_domain: "poe_a".to_owned(),
        calibration_generation: 1,
        calibration_digest: ContentDigest::sha256(b"cal-risk-006"),
        calibration_disposition: CalibrationDisposition::ValidUnderPolicy,
        operational_state: SensorOperationalState::Online,
        geometry_basis: basis,
        intrinsics: PinholeIntrinsics::new(1920, 1080, 900.0, 900.0, 960.0, 540.0).unwrap(),
        pose,
        privacy_mask_generation: 0,
        privacy_rects: vec![],
    };
    let zones = vec![CoverageZoneSpec {
        zone_id: "zone:test".to_owned(),
        min_x: -1.0,
        max_x: 1.0,
        min_y: -1.0,
        max_y: 1.0,
        elevation_z: 0.0,
        required_visible_ppm: 1_000_000,
    }];
    let policy = CoverageMapPolicy {
        policy_generation: 1,
        grid_side: 2,
        min_pixels_per_metre_milli: Some(40_000),
        max_validation_overclaim_ppm: 0,
        min_validation_probes: 2,
    };

    let map = build_coverage_map(
        &twin,
        std::slice::from_ref(&cam),
        &zones,
        policy,
        "operator:auditor",
        TimestampNs(20_000),
        &mut budget,
    )
    .expect("build relative map");
    assert_eq!(map.scale_status, MetricScaleStatus::RelativeUnscaled);
    assert!(!map.zones[0].meets_zone_threshold);
    assert!(!map.certifies_physical_absence);

    // Walkthrough probes show physical visibility mismatch -> RejectedOverclaim!
    let probes = vec![
        CoverageValidationProbe {
            probe_id: "probe-1".to_owned(),
            zone_id: "zone:test".to_owned(),
            sensor_id: "sensor:risk-006-cam".to_owned(),
            point: [0.0, 0.0, 0.0],
            actually_visible: false,
        },
        CoverageValidationProbe {
            probe_id: "probe-2".to_owned(),
            zone_id: "zone:test".to_owned(),
            sensor_id: "sensor:risk-006-cam".to_owned(),
            point: [0.5, 0.5, 0.0],
            actually_visible: true,
        },
    ];
    let report =
        validate_coverage_map(&twin, &[cam], &map, policy, &probes, &mut budget).expect("validate");
    assert_eq!(report.verdict, CoverageValidationVerdict::RejectedOverclaim);
    assert_eq!(report.false_visible_overclaims, 1);

    emit_caplog(
        "risk_006_downstream_relative_scale_and_walkthrough_overclaim_fail_closed",
        start.elapsed().as_millis(),
        "{\"relative_metric_floor_refused\":true,\"walkthrough_overclaim_rejected\":true}",
    );
}
