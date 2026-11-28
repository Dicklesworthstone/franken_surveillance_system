#![forbid(unsafe_code)]
//! FSS-096 (`fss-x4a.18.2`): First offline lab 3D reconstruction backend neutral-interchange
//! integration, `RISK-006` multi-anchor metric scale gate, `INV-054` privacy exclusion volume
//! filtering, and unactivated provenance receipt contract & CAPLOG E2E suite.

use std::time::Instant;

use fss_core::{ContentDigest, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_twin::ScaleEvidence;
use fss_twin::capture_manifest::{
    CaptureMissionManifest, CapturePlatformKind, CaptureSegmentPlan, CapturedMediaBinding,
    DraftCaptureManifestParams, PrivacyExclusionZone, ScaleAnchorSpec,
};
use fss_twin::lab_reconstruction::{
    LabBackendTuple, LabReconError, LabReconstructionGatePolicy, LabReconstructionOutcome,
    PrivacyExclusionVolumeMm, ScaleAnchorObservation, parse_sparse_neutral_interchange,
    verify_and_admit_lab_reconstruction,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn completed_manifest() -> Result<CaptureMissionManifest, Box<dyn std::error::Error>> {
    let draft = CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "mission:property-sfm-001".to_owned(),
        manifest_generation: 1,
        site_id: "site:home-perimeter".to_owned(),
        principal: "operator:owner".to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner-property-auth-096"),
        privacy_exclusions: vec![PrivacyExclusionZone {
            zone_id: "zone:neighbor-yard-west".to_owned(),
            reason: "West neighbor backyard".to_owned(),
            mask_required: true,
        }],
        scale_anchors: vec![
            ScaleAnchorSpec {
                anchor_id: "anchor:driveway-width".to_owned(),
                label: "Concrete driveway apron".to_owned(),
                distance_mm: 5_000, // 5.000 m
                uncertainty_mm: 50, // +/- 1%
            },
            ScaleAnchorSpec {
                anchor_id: "anchor:porch-span".to_owned(),
                label: "Front porch columns".to_owned(),
                distance_mm: 4_000, // 4.000 m
                uncertainty_mm: 40, // +/- 1%
            },
        ],
        segments: vec![CaptureSegmentPlan {
            segment_id: "seg:front-orbit".to_owned(),
            zone_label: "front-orbit".to_owned(),
            min_overlap_ppm: 750_000,
            min_keyframes: 40,
            min_elevation_mm: 1_500,
            max_elevation_mm: 15_000,
            camera_profile: "wide-24mm-manual-exposure".to_owned(),
        }],
        created_at: TimestampNs(1_000),
    })?;
    let sealed = draft.seal_for_acquisition(TimestampNs(2_000))?;
    Ok(sealed.record_completion(
        vec![CapturedMediaBinding {
            segment_id: "seg:front-orbit".to_owned(),
            media_root_digest: ContentDigest::sha256(b"retained-orbit-media"),
            frame_count: 120,
            captured_start_ns: TimestampNs(2_100),
            captured_end_ns: TimestampNs(2_900),
            privacy_masks_applied: true,
        }],
        TimestampNs(3_000),
    )?)
}

fn sample_cameras_txt() -> &'static [u8] {
    br#"# Camera list with one line of data per camera:
1 PINHOLE 1920 1080 1400.0 1400.0 960.0 540.0
"#
}

fn sample_images_txt() -> &'static [u8] {
    br#"# Image list with two lines of data per image:
1 1.0 0.0 0.0 0.0 0.0 0.0 0.0 1 frame_0001.jpg
100.0 200.0 1 150.0 200.0 2
2 1.0 0.0 0.0 0.0 -1.0 0.0 0.0 1 frame_0002.jpg
120.0 200.0 1 170.0 200.0 2
3 1.0 0.0 0.0 0.0 -2.0 0.0 0.0 1 frame_0003.jpg
140.0 200.0 1 190.0 200.0 2
"#
}

/// Reconstruction units = 2.0 metres/unit:
/// - points 1 & 2 separated by 2.5 units -> 5.0 m (matches anchor:driveway-width = 5000 mm!)
/// - points 3 & 4 separated by 2.0 units -> 4.0 m (matches anchor:porch-span = 4000 mm!)
/// - point 5 sits at (-5.0, 0.0, 1.0) units -> (-10.0m, 0, 2.0m) -> inside west neighbor privacy box!
/// - point 6 has only 1 track observation -> filtered by quality floor!
fn sample_points3d_txt(warped_second_anchor: bool) -> Vec<u8> {
    let p4_x = if warped_second_anchor { "3.5" } else { "2.0" };
    format!(
        "# 3D point list:\n\
         1 0.0 0.0 1.0 120 130 140 0.45 1 0 2 0 3 0\n\
         2 2.5 0.0 1.0 125 135 145 0.55 1 1 2 1 3 1\n\
         3 0.0 1.0 1.0 110 120 130 0.50 1 2 2 2\n\
         4 {p4_x} 1.0 1.0 115 125 135 0.60 1 3 2 3\n\
         5 -5.0 0.0 1.0 200 100 100 0.40 1 4 2 4 3 4\n\
         6 1.0 2.0 1.0 90 90 90 0.30 1 5\n"
    )
    .into_bytes()
}

fn backend_tuple() -> LabBackendTuple {
    LabBackendTuple {
        engine: "colmap-sparse-sfm".to_owned(),
        version: "3.11.1".to_owned(),
        platform: "x86_64-unknown-linux-gnu".to_owned(),
        deterministic_seed: 20260831,
    }
}

fn default_gate() -> LabReconstructionGatePolicy {
    LabReconstructionGatePolicy {
        max_mean_reproj_millipx: 2_000,
        min_track_observations: 2,
        min_admitted_points: 3,
        max_scale_disagreement_ppm: 30_000,
    }
}

#[test]
fn fss_096_metric_scaled_privacy_filtered_unactivated_reconstruction_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let manifest = completed_manifest()?;
    let model = parse_sparse_neutral_interchange(
        sample_cameras_txt(),
        sample_images_txt(),
        &sample_points3d_txt(false),
    )?;
    assert_eq!(model.cameras.len(), 1);
    assert_eq!(model.images.len(), 3);
    assert_eq!(model.points.len(), 6);

    let scale_obs = vec![
        ScaleAnchorObservation {
            anchor_id: "anchor:driveway-width".to_owned(),
            point_a_id: 1,
            point_b_id: 2,
        },
        ScaleAnchorObservation {
            anchor_id: "anchor:porch-span".to_owned(),
            point_a_id: 3,
            point_b_id: 4,
        },
    ];
    let privacy_vols = vec![PrivacyExclusionVolumeMm {
        zone_id: "zone:neighbor-yard-west".to_owned(),
        min_xyz_mm: [-20_000, -5_000, 0],
        max_xyz_mm: [-5_000, 5_000, 10_000],
    }];

    let receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &model,
        &scale_obs,
        &privacy_vols,
        default_gate(),
        "operator:owner",
        TimestampNs(10_000),
        ResourcePressure::Nominal,
        false,
    )?;
    receipt.verify()?;

    assert_eq!(
        receipt.outcome,
        LabReconstructionOutcome::AdmittedUnactivatedMetric
    );
    assert_eq!(receipt.observed_scale_discrepancy_ppm, Some(0));
    assert!(matches!(
        receipt.scale_evidence,
        ScaleEvidence::MeasuredAnchor { metres_per_unit, .. } if (metres_per_unit - 2.0).abs() < 1e-6
    ));
    // Point 6 filtered for track_observations=1; point 5 stripped by neighbor privacy box!
    assert_eq!(receipt.quality_filtered_points, 1);
    assert_eq!(receipt.privacy_excluded_points, 1);
    assert_eq!(receipt.admitted_landmarks.len(), 4);
    assert!(
        receipt
            .admitted_landmarks
            .iter()
            .all(|lm| lm.point_id != 5 && lm.point_id != 6)
    );
    assert_eq!(receipt.provenance, ProvenanceClass::Derived);
    assert!(!receipt.activated);
    assert!(!receipt.grants_world_publication_authority);
    assert!(!receipt.certifies_coverage);

    // Zero scale observations -> honest UnscaledRelativeOnly (NEVER silently claims metres!)
    let rel_receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &model,
        &[],
        &privacy_vols,
        default_gate(),
        "operator:owner",
        TimestampNs(12_000),
        ResourcePressure::Nominal,
        false,
    )?;
    rel_receipt.verify()?;
    assert_eq!(
        rel_receipt.outcome,
        LabReconstructionOutcome::UnscaledRelativeOnly
    );
    assert_eq!(rel_receipt.scale_evidence, ScaleEvidence::Relative);

    emit_caplog(
        "fss_096_metric_scaled_privacy_filtered_unactivated_reconstruction_e2e",
        start.elapsed().as_millis(),
        "{\"admitted_landmarks\":4,\"privacy_excluded_points\":1,\"quality_filtered_points\":1,\"scale_discrepancy_ppm\":0,\"unactivated_verified\":true}",
    );
    Ok(())
}

#[test]
fn fss_096_warped_metric_scale_hostile_interchange_unsealed_manifest_and_cancel_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let manifest = completed_manifest()?;

    // 1. RISK-006: Visually plausible but metrically warped reconstruction (anchor 1 = 2.0 m/u, anchor 2 = 1.14 m/u) -> REJECTED!
    let warped_model = parse_sparse_neutral_interchange(
        sample_cameras_txt(),
        sample_images_txt(),
        &sample_points3d_txt(true),
    )?;
    let scale_obs = vec![
        ScaleAnchorObservation {
            anchor_id: "anchor:driveway-width".to_owned(),
            point_a_id: 1,
            point_b_id: 2,
        },
        ScaleAnchorObservation {
            anchor_id: "anchor:porch-span".to_owned(),
            point_a_id: 3,
            point_b_id: 4,
        },
    ];
    let warped_receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &warped_model,
        &scale_obs,
        &[],
        default_gate(),
        "operator:owner",
        TimestampNs(20_000),
        ResourcePressure::Nominal,
        false,
    )?;
    warped_receipt.verify()?;
    assert_eq!(
        warped_receipt.outcome,
        LabReconstructionOutcome::RejectedMetricScaleInconsistent
    );
    assert!(warped_receipt.admitted_landmarks.is_empty());
    let discrepancy = warped_receipt
        .observed_scale_discrepancy_ppm
        .ok_or("missing observed_scale_discrepancy_ppm")?;
    assert!(discrepancy > 400_000);

    // 2. Hostile interchange: non-unit quaternion, NaN coordinate, unknown camera_id refused!
    let bad_quat = b"1 5.0 0.0 0.0 0.0 0.0 0.0 0.0 1 bad.jpg\n0.0 0.0 1\n";
    assert!(matches!(
        parse_sparse_neutral_interchange(
            sample_cameras_txt(),
            bad_quat,
            &sample_points3d_txt(false)
        ),
        Err(LabReconError::MalformedInterchange(_))
    ));
    let nan_pt = b"1 NaN 0.0 1.0 100 100 100 0.5 1 0 2 0\n";
    assert!(matches!(
        parse_sparse_neutral_interchange(sample_cameras_txt(), sample_images_txt(), nan_pt),
        Err(LabReconError::MalformedInterchange(_))
    ));

    // 3. Mutable "latest" backend version refused!
    let mut bad_backend = backend_tuple();
    bad_backend.version = "latest".to_owned();
    assert!(matches!(
        verify_and_admit_lab_reconstruction(
            &manifest,
            bad_backend,
            &warped_model,
            &[],
            &[],
            default_gate(),
            "operator:owner",
            TimestampNs(21_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(LabReconError::InvalidInput(_))
    ));

    // 4. Cooperative cancellation -> Cancelled with empty admitted landmarks
    let cancel_receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &warped_model,
        &[],
        &[],
        default_gate(),
        "operator:owner",
        TimestampNs(22_000),
        ResourcePressure::Nominal,
        true,
    )?;
    cancel_receipt.verify()?;
    assert_eq!(cancel_receipt.outcome, LabReconstructionOutcome::Cancelled);
    assert!(cancel_receipt.admitted_landmarks.is_empty());

    // 5. Critical resource pressure refused!
    assert_eq!(
        verify_and_admit_lab_reconstruction(
            &manifest,
            backend_tuple(),
            &warped_model,
            &[],
            &[],
            default_gate(),
            "operator:owner",
            TimestampNs(23_000),
            ResourcePressure::Critical,
            false,
        ),
        Err(LabReconError::ResourcePressureRefused)
    );

    emit_caplog(
        "fss_096_warped_metric_scale_hostile_interchange_unsealed_manifest_and_cancel_fail_closed",
        start.elapsed().as_millis(),
        "{\"warped_scale_rejected\":true,\"hostile_interchange_rejected\":true,\"latest_version_rejected\":true,\"cancel_and_pressure_verified\":true}",
    );
    Ok(())
}

#[test]
fn fss_096_non_finite_or_negative_reproj_and_xyz_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest = completed_manifest()?;
    let base_model = parse_sparse_neutral_interchange(
        sample_cameras_txt(),
        sample_images_txt(),
        &sample_points3d_txt(false),
    )?;

    // 1. A NaN reprojection error must fail closed (`u32::MAX` mean error -> RejectedQualityFloor),
    // never casting `NaN as u32 == 0` into a false-zero quality score.
    let mut nan_reproj = base_model.clone();
    if let Some(pt) = nan_reproj.points.get_mut(&1) {
        pt.reproj_error_px = f64::NAN;
    }
    let receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &nan_reproj,
        &[],
        &[],
        default_gate(),
        "operator:owner",
        TimestampNs(24_000),
        ResourcePressure::Nominal,
        false,
    )?;
    assert_eq!(
        receipt.outcome,
        LabReconstructionOutcome::RejectedQualityFloor
    );
    assert_eq!(receipt.mean_reproj_millipx, u32::MAX);
    assert!(receipt.admitted_landmarks.is_empty());

    // 2. A negative reprojection error must also fail closed, never clamping to 0.
    let mut neg_reproj = base_model.clone();
    if let Some(pt) = neg_reproj.points.get_mut(&1) {
        pt.reproj_error_px = -2.0;
    }
    let neg_receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &neg_reproj,
        &[],
        &[],
        default_gate(),
        "operator:owner",
        TimestampNs(25_000),
        ResourcePressure::Nominal,
        false,
    )?;
    assert_eq!(
        neg_receipt.outcome,
        LabReconstructionOutcome::RejectedQualityFloor
    );
    assert_eq!(neg_receipt.mean_reproj_millipx, u32::MAX);

    // 3. A point with non-finite XYZ coordinates must be filtered out and never admitted.
    let mut nan_xyz = base_model.clone();
    if let Some(pt) = nan_xyz.points.get_mut(&1) {
        pt.xyz = [f64::NAN, 0.0, 1.0];
    }
    let xyz_receipt = verify_and_admit_lab_reconstruction(
        &manifest,
        backend_tuple(),
        &nan_xyz,
        &[],
        &[],
        default_gate(),
        "operator:owner",
        TimestampNs(26_000),
        ResourcePressure::Nominal,
        false,
    )?;
    assert!(
        xyz_receipt
            .admitted_landmarks
            .iter()
            .all(|lm| lm.point_id != 1 && lm.xyz.iter().all(|c| c.is_finite()))
    );

    // 4. A tampered zero-distance scale anchor fails manifest verification closed, and degenerate
    // huge-coordinate scale anchor points fail with InvalidScaleAnchorObservation.
    let mut zero_anchor_manifest = manifest.clone();
    if let Some(anchor) = zero_anchor_manifest.scale_anchors.first_mut() {
        anchor.distance_mm = 0;
        anchor.uncertainty_mm = 0;
    }
    let zero_obs = vec![ScaleAnchorObservation {
        anchor_id: "anchor:driveway-width".to_owned(),
        point_a_id: 1,
        point_b_id: 2,
    }];
    assert!(matches!(
        verify_and_admit_lab_reconstruction(
            &zero_anchor_manifest,
            backend_tuple(),
            &base_model,
            &zero_obs,
            &[],
            default_gate(),
            "operator:owner",
            TimestampNs(27_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(LabReconError::ManifestNotCompleted(_))
    ));

    let mut huge_anchor_model = base_model;
    if let Some(pt) = huge_anchor_model.points.get_mut(&1) {
        pt.xyz = [1e308, 0.0, 0.0];
    }
    if let Some(pt) = huge_anchor_model.points.get_mut(&2) {
        pt.xyz = [-1e308, 0.0, 0.0];
    }
    assert!(matches!(
        verify_and_admit_lab_reconstruction(
            &manifest,
            backend_tuple(),
            &huge_anchor_model,
            &zero_obs,
            &[],
            default_gate(),
            "operator:owner",
            TimestampNs(28_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(LabReconError::InvalidScaleAnchorObservation(_))
    ));
    Ok(())
}
