#![forbid(unsafe_code)]
//! FSS-098 (`fss-x4a.18.4`): Multi-camera digital-twin visibility/coverage map and
//! independent walkthrough validation E2E contract suite.

mod common;

use std::time::Instant;

use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass, TimestampNs};
use fss_geometry::{GeometryBasis, GeometryError, PinholeIntrinsics, RigidPose, WorkBudget};
use fss_twin::calibration_monitor::CalibrationDisposition;
use fss_twin::coverage_map::{
    CellCoverageClass, CoverageMapError, CoverageMapPolicy, CoverageSensorSpec,
    CoverageValidationProbe, CoverageValidationVerdict, CoverageZoneSpec, ImagePrivacyRect,
    MetricScaleStatus, SampleSensorVisibility, SensorOperationalState,
    TWIN_COVERAGE_MAP_RECEIPT_DOMAIN, build_coverage_map, validate_coverage_map,
};
use fss_twin::{
    ImportExpectation, ImportLimits, PropertyTwin, ScaleEvidence, TwinError, import_twin,
};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

/// Build a real `MeasuredAnchor` (1.0 m/unit) evaluated `PropertyTwin` containing a ground
/// surface at `z = 0` plus an opaque vertical occluder wall at `x = 1.0, y in [-3..3], z in [0..4]`.
fn metric_twin_with_wall() -> Result<PropertyTwin, TwinError> {
    let mut b = vec![7u8; 32]; // source_scene_sha256
    for text in ["test/metric-Z-up", "2026-11-22T00:00:00Z"] {
        b.extend_from_slice(&(text.len() as u16).to_le_bytes());
        b.extend_from_slice(text.as_bytes());
    }
    // ScaleEvidence::MeasuredAnchor (tag=2), metres_per_unit=1.0, error=0.005, geometry_error=0.01
    b.push(2);
    for n in [1.0f64, 0.005, 0.01] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    // 1 feature, 1 object (support=1, opaque=1), 8 vertices, 4 triangles (ground + wall)
    for n in [1u32, 1, 8, 4] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    // Feature "yard" (SurfaceKind::PedestrianPath = 1)
    b.extend_from_slice(&[4, 0]);
    b.extend_from_slice(b"yard");
    b.push(1);
    // Object "ground_and_wall" -> feature 0, support=1, opaque=1
    b.extend_from_slice(&[15, 0]);
    b.extend_from_slice(b"ground_and_wall");
    b.extend_from_slice(&[0, 0, 0, 0, 1, 1]);

    // 4 ground vertices + 4 vertical opaque wall vertices at x = 1.0
    let verts: [[f64; 3]; 8] = [
        [-20.0, -20.0, 0.0],
        [20.0, -20.0, 0.0],
        [20.0, 20.0, 0.0],
        [-20.0, 20.0, 0.0],
        [1.0, -3.0, 0.0],
        [1.0, 3.0, 0.0],
        [1.0, 3.0, 4.0],
        [1.0, -3.0, 4.0],
    ];
    for p in verts {
        for n in p {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
    for tri in [[0u32, 1, 2, 0], [0, 2, 3, 0], [4, 5, 6, 0], [4, 6, 7, 0]] {
        for n in tri {
            b.extend_from_slice(&n.to_le_bytes());
        }
    }

    let mut bytes = b"FSSTWIN1".to_vec();
    bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&b);
    bytes.extend_from_slice(&ContentDigest::sha256(&bytes).bytes());
    import_twin(
        &bytes,
        ImportExpectation {
            package_sha256: ContentDigest::sha256(&bytes).bytes(),
            source_scene_sha256: [7u8; 32],
            basis: GeometryBasis::new(2, 1)?,
        },
        ImportLimits::default(),
        &mut WorkBudget::new(1_000_000),
    )
}

fn look_at_pose(eye: [f64; 3], target: [f64; 3]) -> Result<RigidPose, GeometryError> {
    let f = [target[0] - eye[0], target[1] - eye[1], target[2] - eye[2]];
    let fn_len = (f[0] * f[0] + f[1] * f[1] + f[2] * f[2]).sqrt();
    let z = [f[0] / fn_len, f[1] / fn_len, f[2] / fn_len];
    let up = [0.0, 0.0, 1.0];
    let r_raw = [
        z[1] * up[2] - z[2] * up[1],
        z[2] * up[0] - z[0] * up[2],
        z[0] * up[1] - z[1] * up[0],
    ];
    let r_len = (r_raw[0] * r_raw[0] + r_raw[1] * r_raw[1] + r_raw[2] * r_raw[2]).sqrt();
    let x = [r_raw[0] / r_len, r_raw[1] / r_len, r_raw[2] / r_len];
    let y = [
        z[1] * x[2] - z[2] * x[1],
        z[2] * x[0] - z[0] * x[2],
        z[0] * x[1] - z[1] * x[0],
    ];
    let rot = [x, y, z];
    let t = [
        -(rot[0][0] * eye[0] + rot[0][1] * eye[1] + rot[0][2] * eye[2]),
        -(rot[1][0] * eye[0] + rot[1][1] * eye[1] + rot[1][2] * eye[2]),
        -(rot[2][0] * eye[0] + rot[2][1] * eye[1] + rot[2][2] * eye[2]),
    ];
    RigidPose::new(rot, t)
}

fn make_sensor(
    id: &str,
    domain: &str,
    pose: RigidPose,
    basis: GeometryBasis,
    disposition: CalibrationDisposition,
    state: SensorOperationalState,
    privacy_rects: Vec<ImagePrivacyRect>,
) -> Result<CoverageSensorSpec, GeometryError> {
    Ok(CoverageSensorSpec {
        sensor_id: id.to_owned(),
        shared_failure_domain: domain.to_owned(),
        calibration_generation: 7,
        calibration_digest: ContentDigest::sha256(id.as_bytes()),
        calibration_disposition: disposition,
        operational_state: state,
        geometry_basis: basis,
        intrinsics: PinholeIntrinsics::new(1920, 1080, 900.0, 900.0, 960.0, 540.0)?,
        pose,
        privacy_mask_generation: if privacy_rects.is_empty() { 0 } else { 3 },
        privacy_rects,
    })
}

#[test]
fn fss_098_multicamera_visibility_occlusion_privacy_redundancy_and_validation_e2e()
-> Result<(), TwinError> {
    let start = Instant::now();
    let twin = metric_twin_with_wall()?;
    let basis = twin.basis();
    let mut budget = WorkBudget::new(50_000_000);

    // 4 sensors around a wall at x = 1.0, y in [-3..3], z in [0..4]:
    // - cam_east (x=8, y=0, z=2.5): looks west at front_yard (x in [2..5]) clearly, but is
    //   OCCLUDED by the opaque wall for behind_wall (x in [-4..-1.5], y in [-1..1])!
    // - cam_north_east (x=5, y=-7, z=5.0, distinct failure domain): sees front_yard cleanly ->
    //   IndependentMultiCamera on front_yard!
    // - cam_tampered: operational_state=Tampered -> excluded (INV-056)!
    // - cam_invalidated: CalibrationDisposition::Invalidate -> excluded!
    let cam_east = make_sensor(
        "sensor:cam_east",
        "power_rail_a",
        look_at_pose([8.0, 0.0, 2.5], [2.0, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Online,
        vec![],
    )?;
    let cam_north_east = make_sensor(
        "sensor:cam_north_east",
        "power_rail_b",
        look_at_pose([5.0, -7.0, 5.0], [3.5, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Online,
        vec![],
    )?;
    let cam_tampered = make_sensor(
        "sensor:cam_tampered",
        "power_rail_c",
        look_at_pose([4.0, 8.0, 5.0], [3.5, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Tampered,
        vec![],
    )?;
    let cam_invalidated = make_sensor(
        "sensor:cam_invalidated",
        "power_rail_d",
        look_at_pose([4.0, -6.0, 4.0], [3.5, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::Invalidate,
        SensorOperationalState::Online,
        vec![],
    )?;
    let sensors = vec![cam_east, cam_north_east, cam_tampered, cam_invalidated];

    let zones = vec![
        CoverageZoneSpec {
            zone_id: "zone:front_yard".to_owned(),
            min_x: 2.5,
            max_x: 4.5,
            min_y: -1.0,
            max_y: 1.0,
            elevation_z: 0.0,
            required_visible_ppm: 1_000_000,
        },
        CoverageZoneSpec {
            zone_id: "zone:behind_wall".to_owned(),
            min_x: -2.0,
            max_x: -0.5,
            min_y: -1.0,
            max_y: 1.0,
            elevation_z: 0.5,
            required_visible_ppm: 500_000,
        },
        CoverageZoneSpec {
            zone_id: "zone:far_blind_corner".to_owned(),
            min_x: -60.0,
            max_x: -50.0,
            min_y: -60.0,
            max_y: -50.0,
            elevation_z: 0.0,
            required_visible_ppm: 500_000,
        },
    ];

    let policy = CoverageMapPolicy {
        policy_generation: 11,
        grid_side: 4,
        min_pixels_per_metre_milli: Some(50_000), // 50 px/m floor
        max_validation_overclaim_ppm: 0,
        min_validation_probes: 4,
    };

    let receipt = build_coverage_map(
        &twin,
        &sensors,
        &zones,
        policy,
        "principal:twin-operator",
        TimestampNs(10_000_000),
        &mut budget,
    )
    .expect("build multi-camera coverage map");

    assert_eq!(receipt.domain, TWIN_COVERAGE_MAP_RECEIPT_DOMAIN);
    assert_eq!(
        receipt.scale_status,
        MetricScaleStatus::MeasuredAnchorMetric
    );
    assert_eq!(receipt.provenance, ProvenanceClass::Derived);
    assert!(!receipt.certifies_physical_absence);
    assert!(!receipt.grants_effect_authority);
    assert_eq!(receipt.total_sensors, 4);
    assert_eq!(receipt.admissible_sensors, 2);
    assert_eq!(
        receipt.excluded_sensors,
        vec!["sensor:cam_invalidated", "sensor:cam_tampered"]
    );

    // Deterministic canonical digest replay
    let receipt_replay = build_coverage_map(
        &twin,
        &sensors,
        &zones,
        policy,
        "principal:twin-operator",
        TimestampNs(10_000_000),
        &mut budget,
    )
    .expect("replay identical coverage map");
    assert_eq!(receipt.receipt_digest, receipt_replay.receipt_digest);

    // Zone 1 (front_yard): independently corroborated across power_rail_a + power_rail_b -> Known!
    let front = receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:front_yard")
        .unwrap();
    assert_eq!(front.total_cells, 16);
    assert_eq!(front.independent_corroborated_cells, 16);
    assert!(front.meets_zone_threshold);
    assert!(!front.absence_certifiable_from_map_alone);
    for c in &front.cells {
        assert_eq!(c.coverage_class, CellCoverageClass::IndependentMultiCamera);
        assert_eq!(c.knowledge_state, KnowledgeState::Known);
        assert!(c.best_pixels_per_metre_milli.unwrap() >= 50_000);
        assert_eq!(
            c.sensor_verdicts["sensor:cam_invalidated"],
            SampleSensorVisibility::SensorCalibrationInvalidated
        );
        assert_eq!(
            c.sensor_verdicts["sensor:cam_tampered"],
            SampleSensorVisibility::SensorOfflineOrTampered
        );
    }

    // Zone 2 (behind_wall): cam_east is OCCLUDED by the opaque wall at x=1.0!
    let behind = receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:behind_wall")
        .unwrap();
    assert!(
        behind.mesh_occluded_cells > 0,
        "expected opaque wall at x=1.0 to occlude cam_east rays"
    );
    assert!(
        behind
            .cells
            .iter()
            .any(|c| c.sensor_verdicts["sensor:cam_east"] == SampleSensorVisibility::MeshOccluded)
    );

    // Zone 3 (far_blind_corner): completely uncovered -> NotObservable + top blind-spot priority!
    let blind = receipt
        .zones
        .iter()
        .find(|z| z.zone_id == "zone:far_blind_corner")
        .unwrap();
    assert_eq!(blind.covered_cells, 0);
    assert_eq!(blind.uncovered_cells, 16);
    assert!(!blind.meets_zone_threshold);
    assert!(blind.cells.iter().all(|c| {
        c.coverage_class == CellCoverageClass::Uncovered
            && c.knowledge_state == KnowledgeState::NotObservable
    }));
    assert!(
        receipt
            .blind_spot_priority_zones
            .contains(&"zone:far_blind_corner".to_owned())
    );

    // Independent walkthrough validation: 4 honest probes matching physical truth -> Validated!
    let probes = vec![
        CoverageValidationProbe {
            probe_id: "p1".to_owned(),
            zone_id: "zone:front_yard".to_owned(),
            sensor_id: "sensor:cam_east".to_owned(),
            point: [3.5, 0.0, 0.0],
            actually_visible: true,
        },
        CoverageValidationProbe {
            probe_id: "p2".to_owned(),
            zone_id: "zone:behind_wall".to_owned(),
            sensor_id: "sensor:cam_east".to_owned(),
            point: [-1.0, 0.0, 0.5],
            actually_visible: false,
        },
        CoverageValidationProbe {
            probe_id: "p3".to_owned(),
            zone_id: "zone:far_blind_corner".to_owned(),
            sensor_id: "sensor:cam_north_east".to_owned(),
            point: [-55.0, -55.0, 0.0],
            actually_visible: false,
        },
        CoverageValidationProbe {
            probe_id: "p4".to_owned(),
            zone_id: "zone:front_yard".to_owned(),
            sensor_id: "sensor:cam_invalidated".to_owned(),
            point: [3.5, 0.0, 0.0],
            actually_visible: false,
        },
    ];
    let val_ok = validate_coverage_map(&twin, &sensors, &receipt, policy, &probes, &mut budget)
        .expect("validate honest walkthrough");
    assert_eq!(val_ok.verdict, CoverageValidationVerdict::Validated);
    assert_eq!(val_ok.false_visible_overclaims, 0);
    assert_eq!(val_ok.overclaim_rate_ppm, 0);

    // RISK-024 overclaim detection: physical walkthrough reveals cam_east is ACTUALLY blocked
    // at [3.5, 0.0, 0.0] (unmodeled parked van / foliage) -> RejectedOverclaim fail-closed!
    let mut bad_probes = probes.clone();
    bad_probes[0].actually_visible = false;
    let val_overclaim =
        validate_coverage_map(&twin, &sensors, &receipt, policy, &bad_probes, &mut budget)
            .expect("detect overclaim");
    assert_eq!(
        val_overclaim.verdict,
        CoverageValidationVerdict::RejectedOverclaim
    );
    assert_eq!(val_overclaim.false_visible_overclaims, 1);
    assert_eq!(val_overclaim.overclaimed_probe_ids, vec!["p1"]);

    emit_caplog(
        "fss_098_multicamera_visibility_occlusion_privacy_redundancy_and_validation_e2e",
        start.elapsed().as_millis(),
        &format!(
            "{{\"independent_corroborated_cells\":{},\"mesh_occluded_cells\":{},\"blind_cells\":{},\"excluded_sensors\":2,\"validation_ok\":true,\"overclaim_rejected\":true}}",
            front.independent_corroborated_cells, behind.mesh_occluded_cells, blind.uncovered_cells
        ),
    );
    Ok(())
}

#[test]
fn fss_098_shared_failure_domain_privacy_mask_relative_scale_and_basis_faults_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    // Relative-only twin: must NEVER fabricate metric pixel density or pass metric floor!
    let twin = common::twin(&[0.0], None)?;
    assert_eq!(twin.scale(), ScaleEvidence::Relative);
    let basis = twin.basis();
    let mut budget = WorkBudget::new(20_000_000);

    // Two cameras on the SAME PoE failure domain -> SharedDomainMultiCamera, NOT Independent!
    // Plus a privacy-masked camera -> INV-054 PrivacyMasked!
    let cam_masked = make_sensor(
        "sensor:cam_masked",
        "poe_switch_1",
        look_at_pose([4.0, -8.0, 5.0], [4.0, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Online,
        vec![ImagePrivacyRect {
            min_x: 0,
            max_x: 1920,
            min_y: 0,
            max_y: 1080,
        }],
    )?;
    let cam_s1 = make_sensor(
        "sensor:cam_s1",
        "poe_switch_1",
        look_at_pose([4.0, -8.0, 5.0], [4.0, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Online,
        vec![],
    )?;
    let cam_s2 = make_sensor(
        "sensor:cam_s2",
        "poe_switch_1",
        look_at_pose([8.0, -6.0, 5.0], [4.0, 0.0, 0.0])?,
        basis,
        CalibrationDisposition::ValidUnderPolicy,
        SensorOperationalState::Online,
        vec![],
    )?;
    let zones = vec![CoverageZoneSpec {
        zone_id: "zone:driveway".to_owned(),
        min_x: 3.0,
        max_x: 5.0,
        min_y: -1.0,
        max_y: 1.0,
        elevation_z: 0.0,
        required_visible_ppm: 1_000_000,
    }];
    // Request a metric floor on a Relative twin -> meets_zone_threshold MUST stay false!
    let policy = CoverageMapPolicy {
        policy_generation: 2,
        grid_side: 2,
        min_pixels_per_metre_milli: Some(25_000),
        max_validation_overclaim_ppm: 0,
        min_validation_probes: 2,
    };

    let receipt = build_coverage_map(
        &twin,
        &[cam_masked.clone(), cam_s1.clone(), cam_s2.clone()],
        &zones,
        policy,
        "principal:auditor",
        TimestampNs(5_000),
        &mut budget,
    )
    .expect("build shared-domain + privacy + relative-scale map");

    assert_eq!(receipt.scale_status, MetricScaleStatus::RelativeUnscaled);
    let driveway = &receipt.zones[0];
    assert_eq!(driveway.privacy_masked_cells, 4);
    assert_eq!(driveway.shared_domain_cells, 4);
    assert_eq!(driveway.independent_corroborated_cells, 0);
    assert!(
        !driveway.meets_zone_threshold,
        "Relative twin must refuse metric pixel-density certification"
    );
    for c in &driveway.cells {
        assert_eq!(c.coverage_class, CellCoverageClass::SharedDomainMultiCamera);
        assert_eq!(c.knowledge_state, KnowledgeState::Estimated);
        assert!(c.best_pixels_per_metre_milli.is_none());
        assert_eq!(
            c.sensor_verdicts["sensor:cam_masked"],
            SampleSensorVisibility::PrivacyMasked
        );
    }

    // GeometryBasis mismatch refused fail-closed!
    let mut bad_basis_cam = cam_s1.clone();
    bad_basis_cam.geometry_basis = GeometryBasis::new(999, 999)?;
    assert_eq!(
        build_coverage_map(
            &twin,
            &[bad_basis_cam],
            &zones,
            policy,
            "principal:auditor",
            TimestampNs(5_000),
            &mut budget,
        ),
        Err(CoverageMapError::BasisMismatch)
    );

    // Insufficient validation probes stays InsufficientProbes!
    let one_probe = vec![CoverageValidationProbe {
        probe_id: "only-1".to_owned(),
        zone_id: "zone:driveway".to_owned(),
        sensor_id: "sensor:cam_s1".to_owned(),
        point: [4.0, 0.0, 0.0],
        actually_visible: true,
    }];
    let val_insuff = validate_coverage_map(
        &twin,
        &[cam_masked, cam_s1, cam_s2],
        &receipt,
        policy,
        &one_probe,
        &mut budget,
    )
    .expect("insufficient probes report");
    assert_eq!(
        val_insuff.verdict,
        CoverageValidationVerdict::InsufficientProbes
    );

    emit_caplog(
        "fss_098_shared_failure_domain_privacy_mask_relative_scale_and_basis_faults_fail_closed",
        start.elapsed().as_millis(),
        "{\"shared_domain_detected\":true,\"privacy_mask_enforced\":true,\"relative_scale_honest\":true,\"basis_mismatch_refused\":true,\"insufficient_probes_refused\":true}",
    );
    Ok(())
}
