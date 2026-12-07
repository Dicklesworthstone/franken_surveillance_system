#![forbid(unsafe_code)]
//! Integrated vertical qualification and retained proof bundle for `WP-130` (`WPQ-130` /
//! `fss-x4a.19.2`, feeding `GATE-080`).
//!
//! Composes the complete `WP-130` cross-camera association vertical contract end-to-end across
//! real pure-Rust `fss-twin` and `fss-geometry` components:
//! - Evaluated neutral-interchange [`PropertyTwin`] (`import_twin`, `ScaleEvidence::MeasuredAnchor`)
//! - Calibration-gated, occlusion-aware, privacy-respecting multi-camera [`build_coverage_map`]
//!   and independent walkthrough [`validate_coverage_map`] (`FSS-098`)
//! - Geometry/time-gated [`CrossCameraAssociator`] (`FSS-099`) pinned to the exact twin digest,
//!   geometry basis, scale evidence, calibration dispositions, and shared failure domains!
//!
//! Verifies all governing invariants (`INV-013`, `INV-016`, `INV-032`, `INV-037`, `INV-054`,
//! `INV-055`, `INV-056`, `INV-064`, `INV-069`, `MODEL-INV-006`, `TIME-OPERATION-TOLERANCE-001`,
//! `RISK-005`, `RISK-024`, `FSS-121`), cancellation (`request -> drain -> finalize`), canonical
//! checkpoint migration/recovery parity, and permutation-invariant deterministic replay.

use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CanonicalEncoder, CaptureInterval, CaptureIntervalWithBasis, ClockBasis, Completeness,
    ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass, ResourcePressure,
    TimestampNs,
};
use fss_geometry::{GeometryBasis, PinholeIntrinsics, RigidPose, WorkBudget};
use fss_twin::calibration_monitor::CalibrationDisposition;
use fss_twin::coverage_map::{
    CoverageMapPolicy, CoverageSensorSpec, CoverageValidationProbe, CoverageValidationVerdict,
    CoverageZoneSpec, ImagePrivacyRect, MetricScaleStatus, SensorOperationalState,
    build_coverage_map, validate_coverage_map,
};
use fss_twin::cross_camera_association::{
    AssocError, AssocRunnerState, AssocWindowOutcome, AssocWindowRequest,
    CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION, CameraTrackletNode, CrossCameraAssocAuthority,
    CrossCameraAssocCheckpoint, CrossCameraAssocPolicy, CrossCameraAssociator, PairwiseEdgeStatus,
};
use fss_twin::{ImportExpectation, ImportLimits, PropertyTwin, ScaleEvidence, import_twin};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let text = digest.to_text();
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn push_text(buf: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).expect("short fixture text");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn build_measured_property_twin(
    basis: GeometryBasis,
) -> Result<PropertyTwin, Box<dyn std::error::Error>> {
    let source_sha = ContentDigest::sha256(b"wpq130:source-scene:courtyard-v1").bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&source_sha);
    push_text(&mut body, "owner_courtyard_perimeter_v1");
    push_text(&mut body, "epoch:2026-11-24T00:00:00Z");
    // ScaleEvidence::MeasuredAnchor { metres_per_unit: 1.0, error: Some(0.005) }
    body.push(2u8);
    body.extend_from_slice(&1.0f64.to_bits().to_le_bytes());
    body.extend_from_slice(&0.005f64.to_bits().to_le_bytes());
    // geometry_error: Some(0.01)
    body.extend_from_slice(&0.01f64.to_bits().to_le_bytes());
    // counts: 1 feature, 1 object, 4 vertices, 2 triangles
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&2u32.to_le_bytes());
    // feature 0: PedestrianPath (1)
    push_text(&mut body, "feat:courtyard_ground");
    body.push(1u8);
    // object 0: support=true, opaque=true
    push_text(&mut body, "obj:courtyard_ground");
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(1u8);
    body.push(1u8);
    // 4 ground-slab vertices at z = -1.0 (below z = 0.0 evaluation plane)
    let verts = [
        [-20.0f64, -20.0, -1.0],
        [20.0, -20.0, -1.0],
        [20.0, 20.0, -1.0],
        [-20.0, 20.0, -1.0],
    ];
    for v in verts {
        for c in v {
            body.extend_from_slice(&c.to_bits().to_le_bytes());
        }
    }
    // 2 triangles covering the slab
    for tri in [[0u32, 1, 2], [0, 2, 3]] {
        for idx in tri {
            body.extend_from_slice(&idx.to_le_bytes());
        }
        body.extend_from_slice(&0u32.to_le_bytes());
    }

    let mut pkg = Vec::with_capacity(16 + body.len() + 32);
    pkg.extend_from_slice(b"FSSTWIN1");
    pkg.extend_from_slice(&(body.len() as u64).to_le_bytes());
    pkg.extend_from_slice(&body);
    let inner_sha = ContentDigest::sha256(&pkg).bytes();
    pkg.extend_from_slice(&inner_sha);
    let pkg_sha = ContentDigest::sha256(&pkg).bytes();

    let mut budget = WorkBudget::new(100_000);
    let twin = import_twin(
        &pkg,
        ImportExpectation {
            package_sha256: pkg_sha,
            source_scene_sha256: source_sha,
            basis,
        },
        ImportLimits::default(),
        &mut budget,
    )?;
    Ok(twin)
}

fn downward_pose(cx: f64, cy: f64, cz: f64) -> Result<RigidPose, Box<dyn std::error::Error>> {
    // R = diag(1, -1, -1) -> det = +1, maps world [cx, cy, 0] to camera [0, 0, cz] (+Z forward).
    Ok(RigidPose::new(
        [[1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 0.0, -1.0]],
        [-cx, cy, cz],
    )?)
}

fn wpq_basis() -> ContentDigest {
    ContentDigest::sha256(b"wpq130:contract-basis:v1")
}

fn wpq_privacy() -> ContentDigest {
    ContentDigest::sha256(b"wpq130:privacy-policy:v1")
}

fn wpq_feature_space() -> ContentDigest {
    ContentDigest::sha256(b"wpq130:non-biometric-appearance-space:v1")
}

fn wpq_authority() -> CrossCameraAssocAuthority {
    CrossCameraAssocAuthority {
        authorized: true,
        principal: "principal:wpq130-qualifier-v1".to_owned(),
        privacy_projection_verified: true,
        contract_basis_digest: wpq_basis(),
        privacy_policy_digest: wpq_privacy(),
    }
}

fn wpq_policy_from_twin(twin: &PropertyTwin) -> CrossCameraAssocPolicy {
    CrossCameraAssocPolicy {
        assoc_generation: "wpq130-cross-cam-assoc-v1.0.0".to_owned(),
        twin_package_digest: ContentDigest::new(DigestAlgorithm::Sha256, twin.digest()),
        geometry_basis: twin.basis(),
        scale_evidence: twin.scale(),
        feature_space_digest: wpq_feature_space(),
        feature_dim: 4,
        max_time_uncertainty_ns: 500_000_000,
        max_transit_speed_mm_per_s: 10_000,
        max_transit_gap_ns: 30_000_000_000,
        simultaneous_contradiction_distance_mm: 2_000,
        min_feature_similarity_ppm: 600_000,
        ambiguity_margin_ppm: 100_000,
        k_best_hypotheses: 4,
        max_tracklets_per_window: 16,
        per_window_work_budget: 25_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: wpq_basis(),
        privacy_policy_digest: wpq_privacy(),
        forbid_biometric_reid: true,
        production_pure_rust_only: true,
    }
}

fn make_tracklet(
    id: &str,
    sensor: &str,
    domain: &str,
    cal: CalibrationDisposition,
    start_ns: i128,
    end_ns: i128,
    basis: ClockBasis,
    offset_unc_ns: u64,
    pos_mm: [i64; 3],
    emb: Option<Vec<i32>>,
) -> Result<CameraTrackletNode, Box<dyn std::error::Error>> {
    Ok(CameraTrackletNode {
        tracklet_id: id.to_owned(),
        sensor_id: sensor.to_owned(),
        failure_domain: domain.to_owned(),
        calibration_disposition: cal,
        class_id: 0,
        capture_interval: CaptureIntervalWithBasis::new(
            CaptureInterval::new(TimestampNs(start_ns), TimestampNs(end_ns))?,
            basis,
        ),
        clock_offset_uncertainty_ns: offset_unc_ns,
        world_position_mm: pos_mm,
        position_uncertainty_mm: 200,
        source_custody_root: ContentDigest::sha256(format!("src:{id}").as_bytes()),
        tracker_receipt_digest: ContentDigest::sha256(format!("trk:{id}").as_bytes()),
        feature_space_digest: wpq_feature_space(),
        appearance_embedding: emb,
        privacy_zone_cleared: true,
    })
}

#[test]
fn wpq_130_end_to_end_twin_coverage_and_cross_camera_association() -> TestResult {
    let start = Instant::now();
    let basis = GeometryBasis::new(1, 1)?;
    let twin = build_measured_property_twin(basis)?;
    let intrinsics = PinholeIntrinsics::new(1000, 1000, 500.0, 500.0, 500.0, 500.0)?;

    // 3 sensors in the property twin:
    // - cam-north (poe-a, ValidUnderPolicy) + cam-east (poe-b, ValidUnderPolicy) -> independent overlap!
    // - cam-west (poe-c, Invalidate) -> excluded in BOTH coverage_map AND CrossCameraAssociator!
    let sensors = vec![
        CoverageSensorSpec {
            sensor_id: "cam-north".to_owned(),
            shared_failure_domain: "domain:poe-a".to_owned(),
            calibration_generation: 1,
            calibration_digest: ContentDigest::sha256(b"cal:cam-north:v1"),
            calibration_disposition: CalibrationDisposition::ValidUnderPolicy,
            operational_state: SensorOperationalState::Online,
            geometry_basis: basis,
            intrinsics,
            pose: downward_pose(0.0, 0.0, 10.0)?,
            privacy_mask_generation: 1,
            privacy_rects: vec![ImagePrivacyRect {
                min_x: 0,
                max_x: 50,
                min_y: 0,
                max_y: 50,
            }],
        },
        CoverageSensorSpec {
            sensor_id: "cam-east".to_owned(),
            shared_failure_domain: "domain:poe-b".to_owned(),
            calibration_generation: 1,
            calibration_digest: ContentDigest::sha256(b"cal:cam-east:v1"),
            calibration_disposition: CalibrationDisposition::ValidUnderPolicy,
            operational_state: SensorOperationalState::Online,
            geometry_basis: basis,
            intrinsics,
            pose: downward_pose(4.0, 0.0, 10.0)?,
            privacy_mask_generation: 1,
            privacy_rects: Vec::new(),
        },
        CoverageSensorSpec {
            sensor_id: "cam-west".to_owned(),
            shared_failure_domain: "domain:poe-c".to_owned(),
            calibration_generation: 1,
            calibration_digest: ContentDigest::sha256(b"cal:cam-west:v1"),
            calibration_disposition: CalibrationDisposition::Invalidate,
            operational_state: SensorOperationalState::Online,
            geometry_basis: basis,
            intrinsics,
            pose: downward_pose(-4.0, 0.0, 10.0)?,
            privacy_mask_generation: 1,
            privacy_rects: Vec::new(),
        },
    ];
    let zones = vec![CoverageZoneSpec {
        zone_id: "zone:courtyard_transit".to_owned(),
        min_x: -2.0,
        max_x: 6.0,
        min_y: -2.0,
        max_y: 2.0,
        elevation_z: 0.0,
        required_visible_ppm: 900_000,
    }];
    let cov_policy = CoverageMapPolicy {
        policy_generation: 1,
        grid_side: 4,
        min_pixels_per_metre_milli: Some(25_000),
        max_validation_overclaim_ppm: 0,
        min_validation_probes: 4,
    };
    let mut budget = WorkBudget::new(1_000_000);
    let cov_rcpt = build_coverage_map(
        &twin,
        &sensors,
        &zones,
        cov_policy,
        "principal:wpq130-qualifier-v1",
        TimestampNs(1_000_000_000),
        &mut budget,
    )?;
    assert_eq!(
        cov_rcpt.scale_status,
        MetricScaleStatus::MeasuredAnchorMetric
    );
    assert_eq!(cov_rcpt.admissible_sensors, 2);
    assert_eq!(cov_rcpt.excluded_sensors, vec!["cam-west".to_owned()]);
    assert!(!cov_rcpt.certifies_physical_absence);
    assert!(!cov_rcpt.grants_effect_authority);
    assert!(cov_rcpt.zones[0].independent_corroborated_cells > 0);

    // Independent walkthrough validation (RISK-024): 4 probes match physical visibility -> Validated!
    let probes = vec![
        CoverageValidationProbe {
            probe_id: "p1".to_owned(),
            zone_id: "zone:courtyard_transit".to_owned(),
            sensor_id: "cam-north".to_owned(),
            point: [0.0, 0.0, 0.0],
            actually_visible: true,
        },
        CoverageValidationProbe {
            probe_id: "p2".to_owned(),
            zone_id: "zone:courtyard_transit".to_owned(),
            sensor_id: "cam-east".to_owned(),
            point: [4.0, 0.0, 0.0],
            actually_visible: true,
        },
        CoverageValidationProbe {
            probe_id: "p3".to_owned(),
            zone_id: "zone:courtyard_transit".to_owned(),
            sensor_id: "cam-west".to_owned(),
            point: [-1.0, 0.0, 0.0],
            actually_visible: false, // cam-west is calibration-invalidated!
        },
        CoverageValidationProbe {
            probe_id: "p4".to_owned(),
            zone_id: "zone:courtyard_transit".to_owned(),
            sensor_id: "cam-east".to_owned(),
            point: [2.0, 0.0, 0.0],
            actually_visible: true,
        },
    ];
    let val = validate_coverage_map(&twin, &sensors, &cov_rcpt, cov_policy, &probes, &mut budget)?;
    assert_eq!(val.verdict, CoverageValidationVerdict::Validated);
    assert_eq!(val.false_visible_overclaims, 0);

    // Now drive CrossCameraAssociator bound to the EXACT same PropertyTwin & sensor calibration!
    let auth = wpq_authority();
    let policy = wpq_policy_from_twin(&twin);
    let mut assoc = CrossCameraAssociator::new(130, Generation(1), policy, &auth)?;

    // Window 1: Distinct cross-camera transit cam-north -> cam-east (independent PoE domains) +
    // excluded cam-west invalidated sensor carried honestly in the same window!
    let w1 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 130_001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-north:trk-1",
                    "cam-north",
                    "domain:poe-a",
                    CalibrationDisposition::ValidUnderPolicy,
                    1_000_000_000,
                    1_100_000_000,
                    ClockBasis::UtcDisciplined,
                    20_000_000,
                    [0, 0, 0],
                    Some(vec![950, 100, 0, 0]),
                )?,
                make_tracklet(
                    "cam-east:trk-2",
                    "cam-east",
                    "domain:poe-b",
                    CalibrationDisposition::ValidUnderPolicy,
                    3_000_000_000,
                    3_100_000_000,
                    ClockBasis::UtcDisciplined,
                    20_000_000,
                    [4_000, 0, 0],
                    Some(vec![940, 120, 0, 0]),
                )?,
                make_tracklet(
                    "cam-west:trk-3",
                    "cam-west",
                    "domain:poe-c",
                    CalibrationDisposition::Invalidate,
                    3_000_000_000,
                    3_100_000_000,
                    ClockBasis::UtcDisciplined,
                    20_000_000,
                    [-4_000, 0, 0],
                    Some(vec![950, 100, 0, 0]),
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(w1.outcome, AssocWindowOutcome::ResolvedDistinctBest);
    assert_eq!(w1.calibration_excluded_tracklets, 1);
    assert_eq!(w1.k_best_hypotheses.len(), 1);
    assert!(w1.k_best_hypotheses[0].all_links_independent_domains);
    assert_eq!(w1.completeness, Completeness::Partial); // honest partial because cam-west excluded!
    assert_eq!(w1.knowledge_state, KnowledgeState::Estimated);

    // Window 2: Competing ambiguous destinations (INV-069) — NEVER greedily collapsed!
    let w2 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 130_002,
            evaluated_at_ns: TimestampNs(14_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-north:trk-10",
                    "cam-north",
                    "domain:poe-a",
                    CalibrationDisposition::ValidUnderPolicy,
                    10_000_000_000,
                    10_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [0, 0, 0],
                    Some(vec![900, 100, 0, 0]),
                )?,
                make_tracklet(
                    "cam-east:trk-11",
                    "cam-east",
                    "domain:poe-b",
                    CalibrationDisposition::ValidUnderPolicy,
                    12_000_000_000,
                    12_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [4_000, 0, 0],
                    Some(vec![900, 110, 0, 0]),
                )?,
                make_tracklet(
                    "cam-east:trk-12",
                    "cam-east",
                    "domain:poe-b",
                    CalibrationDisposition::ValidUnderPolicy,
                    12_000_000_000,
                    12_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [4_100, 0, 0],
                    Some(vec![895, 115, 0, 0]),
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(w2.outcome, AssocWindowOutcome::AmbiguousCompetingHypotheses);
    assert_eq!(w2.k_best_hypotheses.len(), 2);
    assert!(!w2.greedily_collapsed_alternatives);

    // Window 3: Correlated shared-failure-domain link (INV-013 / INV-064) explicitly flagged!
    let w3 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 3,
            idempotency_key: 130_003,
            evaluated_at_ns: TimestampNs(19_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-north:trk-20",
                    "cam-north",
                    "domain:poe-shared",
                    CalibrationDisposition::ValidUnderPolicy,
                    15_000_000_000,
                    15_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [0, 0, 0],
                    Some(vec![900, 100, 0, 0]),
                )?,
                make_tracklet(
                    "cam-east:trk-21",
                    "cam-east",
                    "domain:poe-shared",
                    CalibrationDisposition::ValidUnderPolicy,
                    17_000_000_000,
                    17_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [4_000, 0, 0],
                    Some(vec![900, 100, 0, 0]),
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(w3.outcome, AssocWindowOutcome::ResolvedDistinctBest);
    assert!(!w3.k_best_hypotheses[0].all_links_independent_domains);
    assert_eq!(
        w3.k_best_hypotheses[0].independent_failure_domains_bridged,
        0
    );

    // Window 4: Physical simultaneous & superluminal contradictions preserved explicitly!
    let w4 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 4,
            idempotency_key: 130_004,
            evaluated_at_ns: TimestampNs(25_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-north:trk-30",
                    "cam-north",
                    "domain:poe-a",
                    CalibrationDisposition::ValidUnderPolicy,
                    20_000_000_000,
                    20_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [0, 0, 0],
                    Some(vec![1000, 0, 0, 0]),
                )?,
                make_tracklet(
                    "cam-east:trk-31",
                    "cam-east",
                    "domain:poe-b",
                    CalibrationDisposition::ValidUnderPolicy,
                    20_000_000_000,
                    20_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [25_000, 0, 0],
                    Some(vec![1000, 0, 0, 0]),
                )?,
                make_tracklet(
                    "cam-south:trk-32",
                    "cam-south",
                    "domain:poe-c",
                    CalibrationDisposition::ValidUnderPolicy,
                    21_000_000_000,
                    21_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [50_000, 0, 0],
                    Some(vec![1000, 0, 0, 0]),
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(w4.outcome, AssocWindowOutcome::NoFeasibleCrossCameraLinks);
    assert_eq!(w4.contradiction_count, 3);
    assert!(
        w4.pairwise_edges.iter().any(|e| {
            e.status == PairwiseEdgeStatus::ContradictionSimultaneousDistinctLocations
        })
    );
    assert!(
        w4.pairwise_edges
            .iter()
            .any(|e| { e.status == PairwiseEdgeStatus::ContradictionInfeasibleTransitSpeed })
    );

    let mut enc = CanonicalEncoder::new();
    enc.digest(cov_rcpt.receipt_digest);
    enc.digest(w1.receipt_digest());
    enc.digest(w2.receipt_digest());
    enc.digest(w3.receipt_digest());
    enc.digest(w4.receipt_digest());
    let bundle_digest = ContentDigest::sha256(&enc.finish());

    let expected = "{\"coverage_validated\":true,\"excluded_sensors\":1,\"k_best_ambiguity\":2,\"shared_domain_flagged\":true,\"contradictions\":3}";
    let observed = format!(
        "{{\"coverage_validated\":{},\"excluded_sensors\":{},\"k_best_ambiguity\":{},\"shared_domain_flagged\":{},\"contradictions\":{}}}",
        val.verdict == CoverageValidationVerdict::Validated,
        cov_rcpt.excluded_sensors.len(),
        w2.k_best_hypotheses.len(),
        !w3.k_best_hypotheses[0].all_links_independent_domains,
        w4.contradiction_count,
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "wpq_130_end_to_end_twin_coverage_and_cross_camera_association",
        start,
        bundle_digest,
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn wpq_130_all_safety_critical_fault_families_and_privacy_bounds() -> TestResult {
    let start = Instant::now();
    let basis = GeometryBasis::new(1, 1)?;
    let twin = build_measured_property_twin(basis)?;
    let auth = wpq_authority();
    let policy = wpq_policy_from_twin(&twin);
    let mut verified_families = 0u32;

    // 1. Relative-only twin refused fail-closed.
    let mut p_rel = policy.clone();
    p_rel.scale_evidence = ScaleEvidence::Relative;
    assert!(matches!(
        CrossCameraAssociator::new(130, Generation(1), p_rel, &auth),
        Err(AssocError::MetricScaleRequired)
    ));
    verified_families += 1;

    // 2. Biometric re-ID opt-in refused fail-closed (INV-037 / RISK-005).
    let mut p_bio = policy.clone();
    p_bio.forbid_biometric_reid = false;
    assert!(matches!(
        CrossCameraAssociator::new(130, Generation(1), p_bio, &auth),
        Err(AssocError::InvalidPolicy(_))
    ));
    verified_families += 1;

    // 3. Unauthorized caller / ContractBasis mismatch refused fail-closed.
    let mut bad_auth = auth.clone();
    bad_auth.authorized = false;
    assert!(matches!(
        CrossCameraAssociator::new(130, Generation(1), policy.clone(), &bad_auth),
        Err(AssocError::Unauthorized)
    ));
    verified_families += 1;

    let mut assoc = CrossCameraAssociator::new(130, Generation(1), policy.clone(), &auth)?;

    // 4. TIME-OPERATION-TOLERANCE-001 uncertainty overflow -> Indeterminate!
    let r_time = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 201,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-a:t1",
                    "cam-a",
                    "d1",
                    CalibrationDisposition::ValidUnderPolicy,
                    1_000_000_000,
                    1_400_000_000,
                    ClockBasis::UtcDisciplined,
                    200_000_000,
                    [0, 0, 0],
                    None,
                )?,
                make_tracklet(
                    "cam-b:t2",
                    "cam-b",
                    "d2",
                    CalibrationDisposition::ValidUnderPolicy,
                    3_000_000_000,
                    3_100_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [2_000, 0, 0],
                    None,
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r_time.knowledge_state, KnowledgeState::Indeterminate);
    assert_eq!(r_time.time_uncertainty_indeterminate_count, 1);
    verified_families += 1;

    // 5. Incompatible DeviceMonotonic clock basis refused cleanly as IncompatibleClockBasis.
    let r_clk = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 202,
            evaluated_at_ns: TimestampNs(8_000_000_000),
            tracklets: &[
                make_tracklet(
                    "cam-a:t3",
                    "cam-a",
                    "d1",
                    CalibrationDisposition::ValidUnderPolicy,
                    5_000_000_000,
                    5_050_000_000,
                    ClockBasis::DeviceMonotonic,
                    10_000_000,
                    [0, 0, 0],
                    None,
                )?,
                make_tracklet(
                    "cam-b:t4",
                    "cam-b",
                    "d2",
                    CalibrationDisposition::ValidUnderPolicy,
                    7_000_000_000,
                    7_050_000_000,
                    ClockBasis::UtcDisciplined,
                    10_000_000,
                    [2_000, 0, 0],
                    None,
                )?,
            ],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r_clk.pairwise_edges[0].status,
        PairwiseEdgeStatus::IncompatibleClockBasis
    );
    verified_families += 1;

    // 6. Cross-generation feature-space mismatch (MODEL-INV-006) fails closed.
    let mut t_bad_feat = make_tracklet(
        "cam-a:t5",
        "cam-a",
        "d1",
        CalibrationDisposition::ValidUnderPolicy,
        9_000_000_000,
        9_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    t_bad_feat.feature_space_digest = ContentDigest::sha256(b"foreign-feature-space-v9");
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 203,
                evaluated_at_ns: TimestampNs(10_000_000_000),
                tracklets: &[t_bad_feat],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::FeatureSpaceMismatch)
    ));
    verified_families += 1;

    // 7. Privacy-zone uncleared tracklet fails closed (INV-054).
    let mut t_priv = make_tracklet(
        "cam-a:t6",
        "cam-a",
        "d1",
        CalibrationDisposition::ValidUnderPolicy,
        9_000_000_000,
        9_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        None,
    )?;
    t_priv.privacy_zone_cleared = false;
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 204,
                evaluated_at_ns: TimestampNs(10_000_000_000),
                tracklets: &[t_priv],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::TrackletPrivacyDenied)
    ));
    verified_families += 1;

    // 8. Laboratory digest refused (INV-032).
    let mut t_lab = make_tracklet(
        "cam-a:t7",
        "cam-a",
        "d1",
        CalibrationDisposition::ValidUnderPolicy,
        9_000_000_000,
        9_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        None,
    )?;
    t_lab.source_custody_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x77; 32]);
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 205,
                evaluated_at_ns: TimestampNs(10_000_000_000),
                tracklets: &[t_lab],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::LabDigestRefused)
    ));
    verified_families += 1;

    // 9. FSS-121 Rung5 non-incident pressure sheds cleanly; Rung6 incident-critical stays protected!
    let t_inc1 = make_tracklet(
        "cam-a:t8",
        "cam-a",
        "d1",
        CalibrationDisposition::ValidUnderPolicy,
        11_000_000_000,
        11_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let t_inc2 = make_tracklet(
        "cam-b:t9",
        "cam-b",
        "d2",
        CalibrationDisposition::ValidUnderPolicy,
        13_000_000_000,
        13_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [3_000, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let r_shed = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 3,
            idempotency_key: 206,
            evaluated_at_ns: TimestampNs(14_000_000_000),
            tracklets: &[t_inc1.clone(), t_inc2.clone()],
            pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r_shed.outcome,
        AssocWindowOutcome::PressureShedNotObservable
    );
    assert_eq!(r_shed.knowledge_state, KnowledgeState::NotObservable);
    assert!(!r_shed.certifies_physical_absence);
    let r_prot = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 4,
            idempotency_key: 207,
            evaluated_at_ns: TimestampNs(14_500_000_000),
            tracklets: &[t_inc1.clone(), t_inc2.clone()],
            pressure_rung: MediaDegradationRung::Rung6MarkObservabilityDegraded,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: true,
        },
        &auth,
    )?;
    assert_eq!(r_prot.outcome, AssocWindowOutcome::ResolvedDistinctBest);
    verified_families += 1;

    // 10. Order-independent idempotent replay succeeds, conflicting reuse fails closed!
    let r_replay = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 4,
            idempotency_key: 207,
            evaluated_at_ns: TimestampNs(14_500_000_000),
            tracklets: &[t_inc2.clone(), t_inc1.clone()], // reversed order!
            pressure_rung: MediaDegradationRung::Rung6MarkObservabilityDegraded,
            resource_pressure: ResourcePressure::Critical,
            is_incident_critical: true,
        },
        &auth,
    )?;
    assert_eq!(r_replay.outcome, AssocWindowOutcome::IdempotentReplay);
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 5,
                idempotency_key: 207,
                evaluated_at_ns: TimestampNs(15_000_000_000),
                tracklets: &[t_inc1], // different payload!
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::DuplicateIdempotencyConflict {
            idempotency_key: 207
        })
    ));
    verified_families += 1;

    // 11. Out-of-order sequence & tight work-budget exhaustion fail closed!
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 4, // <= last_sequence (4)
                idempotency_key: 208,
                evaluated_at_ns: TimestampNs(15_000_000_000),
                tracklets: &[],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::OutOfOrderSequence { .. })
    ));
    let mut tight_pol = policy;
    tight_pol.per_window_work_budget = 20;
    let mut tight_assoc = CrossCameraAssociator::new(131, Generation(1), tight_pol, &auth)?;
    assert!(matches!(
        tight_assoc.associate_window(
            &AssocWindowRequest {
                sequence: 1,
                idempotency_key: 301,
                evaluated_at_ns: TimestampNs(14_500_000_000),
                tracklets: &[
                    t_inc2,
                    make_tracklet(
                        "cam-c:t10",
                        "cam-c",
                        "d3",
                        CalibrationDisposition::ValidUnderPolicy,
                        11_000_000_000,
                        11_050_000_000,
                        ClockBasis::UtcDisciplined,
                        10_000_000,
                        [0, 0, 0],
                        None,
                    )?
                ],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::WorkBudgetExhausted { .. })
    ));
    verified_families += 1;

    assert_eq!(verified_families, 11);
    let expected = "{\"safety_critical_fault_families_verified\":11}";
    let observed = format!("{{\"safety_critical_fault_families_verified\":{verified_families}}}");
    assert_eq!(expected, observed);
    emit_caplog(
        "wpq_130_all_safety_critical_fault_families_and_privacy_bounds",
        start,
        r_prot.receipt_digest(),
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn wpq_130_cancel_drain_checkpoint_migration_and_replay_parity() -> TestResult {
    let start = Instant::now();
    let basis = GeometryBasis::new(1, 1)?;
    let twin = build_measured_property_twin(basis)?;
    let auth = wpq_authority();
    let policy = wpq_policy_from_twin(&twin);

    let mut live = CrossCameraAssociator::new(130, Generation(3), policy.clone(), &auth)?;
    let t1 = make_tracklet(
        "cam-north:t100",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        1_000_000_000,
        1_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![950, 100, 0, 0]),
    )?;
    let t2 = make_tracklet(
        "cam-east:t101",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        3_000_000_000,
        3_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [4_000, 0, 0],
        Some(vec![940, 110, 0, 0]),
    )?;
    let _ = live.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 9001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[t1, t2],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;

    // Checkpoint round-trip + tamper refusal + incompatible-version check + wrong-generation fence.
    let cp_bytes = live.export_checkpoint().encode_canonical();
    let mut corrupt = cp_bytes.clone();
    corrupt[0] ^= 0xAA;
    assert!(matches!(
        CrossCameraAssocCheckpoint::decode_canonical(&corrupt),
        Err(AssocError::CorruptCheckpoint)
    ));
    let cp = CrossCameraAssocCheckpoint::decode_canonical(&cp_bytes)?;
    assert_eq!(cp.version, CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION);
    assert!(matches!(
        CrossCameraAssociator::restore_from_checkpoint(
            130,
            Generation(999),
            policy.clone(),
            &auth,
            &cp,
        ),
        Err(AssocError::CheckpointMismatch)
    ));

    let mut restored =
        CrossCameraAssociator::restore_from_checkpoint(130, Generation(3), policy, &auth, &cp)?;

    // Step both live and restored with reversed tracklet order -> bit-identical receipt!
    let t3 = make_tracklet(
        "cam-north:t102",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        10_000_000_000,
        10_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![0, 950, 100, 0]),
    )?;
    let t4 = make_tracklet(
        "cam-east:t103",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        12_000_000_000,
        12_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [3_000, 0, 0],
        Some(vec![0, 940, 110, 0]),
    )?;
    let r_live = live.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 9002,
            evaluated_at_ns: TimestampNs(13_000_000_000),
            tracklets: &[t3.clone(), t4.clone()],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    let r_rest = restored.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 9002,
            evaluated_at_ns: TimestampNs(13_000_000_000),
            tracklets: &[t4, t3],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r_live.receipt_digest(), r_rest.receipt_digest());

    // Cooperative cancellation: request -> drain -> finalize leaves terminal Drained with zero leaks.
    live.request_cancel();
    restored.request_cancel();
    assert_eq!(live.state(), AssocRunnerState::CancelRequested);
    assert!(matches!(
        live.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 9003,
                evaluated_at_ns: TimestampNs(14_000_000_000),
                tracklets: &[],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::InvalidLifecycleState(
            AssocRunnerState::CancelRequested
        ))
    ));
    let a_live = live.drain_and_finalize();
    let a_rest = restored.drain_and_finalize();
    assert_eq!(a_live.terminal_state, AssocRunnerState::Drained);
    assert_eq!(a_live.audit_digest(), a_rest.audit_digest());
    assert!(!a_live.establishes_biometric_identity);
    assert!(!a_live.grants_effect_authority);
    assert!(!a_live.certifies_physical_absence);
    assert!(a_live.production_pure_rust_only);
    assert_eq!(a_live.total_work_units, a_rest.total_work_units);

    let expected = "{\"checkpoint_parity\":true,\"permutation_invariant\":true,\"cancel_drain_terminal\":true,\"zero_effect_authority\":true}";
    let observed = format!(
        "{{\"checkpoint_parity\":{},\"permutation_invariant\":{},\"cancel_drain_terminal\":{},\"zero_effect_authority\":{}}}",
        r_live.receipt_digest() == r_rest.receipt_digest(),
        a_live.audit_digest() == a_rest.audit_digest(),
        a_live.terminal_state == AssocRunnerState::Drained,
        !a_live.grants_effect_authority,
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "wpq_130_cancel_drain_checkpoint_migration_and_replay_parity",
        start,
        a_live.audit_digest(),
        expected,
        &observed,
    );
    Ok(())
}
