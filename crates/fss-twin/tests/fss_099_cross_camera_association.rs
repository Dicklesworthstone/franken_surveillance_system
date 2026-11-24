#![forbid(unsafe_code)]
//! Integration, k-best ambiguity preservation, contradiction detection, TIME-OPERATION-TOLERANCE-001,
//! calibration/feature/privacy gating, pressure shedding, and checkpoint-recovery tests for
//! `FSS-099` (`fss-x4a.19.1` — Implement geometry/time-gated cross-camera association).

use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    CaptureInterval, CaptureIntervalWithBasis, ClockBasis, Completeness, ContentDigest,
    DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};
use fss_geometry::GeometryBasis;
use fss_twin::ScaleEvidence;
use fss_twin::calibration_monitor::CalibrationDisposition;
use fss_twin::cross_camera_association::{
    AssocError, AssocRunnerState, AssocWindowOutcome, AssocWindowRequest,
    CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION, CameraTrackletNode, CrossCameraAssocAuthority,
    CrossCameraAssocCheckpoint, CrossCameraAssocPolicy, CrossCameraAssociator, PairwiseEdgeStatus,
    exact_feature_similarity_ppm, world_distance_mm,
};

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

fn fixture_basis() -> ContentDigest {
    ContentDigest::sha256(b"fss099:contract-basis:seed1")
}

fn fixture_privacy() -> ContentDigest {
    ContentDigest::sha256(b"fss099:privacy-policy:seed1")
}

fn fixture_twin() -> ContentDigest {
    ContentDigest::sha256(b"fss099:property-twin:seed1")
}

fn fixture_feature_space() -> ContentDigest {
    ContentDigest::sha256(b"fss099:non-biometric-appearance-space:v1")
}

fn fixture_policy() -> Result<CrossCameraAssocPolicy, Box<dyn std::error::Error>> {
    Ok(CrossCameraAssocPolicy {
        assoc_generation: "cross-cam-assoc-v1.0.0".to_owned(),
        twin_package_digest: fixture_twin(),
        geometry_basis: GeometryBasis::new(1, 1)?,
        scale_evidence: ScaleEvidence::MeasuredAnchor {
            metres_per_unit: 1.0,
            error: Some(0.005),
        },
        feature_space_digest: fixture_feature_space(),
        feature_dim: 4,
        max_time_uncertainty_ns: 500_000_000, // 500 ms TIME-OPERATION-TOLERANCE-001 ceiling
        max_transit_speed_mm_per_s: 10_000,   // 10 m/s
        max_transit_gap_ns: 30_000_000_000,   // 30 s
        simultaneous_contradiction_distance_mm: 2_000, // 2 m
        min_feature_similarity_ppm: 600_000,
        ambiguity_margin_ppm: 100_000,
        k_best_hypotheses: 4,
        max_tracklets_per_window: 16,
        per_window_work_budget: 20_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: fixture_basis(),
        privacy_policy_digest: fixture_privacy(),
        forbid_biometric_reid: true,
        production_pure_rust_only: true,
    })
}

fn fixture_authority() -> CrossCameraAssocAuthority {
    CrossCameraAssocAuthority {
        authorized: true,
        principal: "principal:cross-cam-assoc-agent-v1".to_owned(),
        privacy_projection_verified: true,
        contract_basis_digest: fixture_basis(),
        privacy_policy_digest: fixture_privacy(),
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
        feature_space_digest: fixture_feature_space(),
        appearance_embedding: emb,
        privacy_zone_cleared: true,
    })
}

#[test]
fn fss_099_geometry_time_gating_k_best_ambiguity_and_contradictions() -> TestResult {
    let start = Instant::now();
    let policy = fixture_policy()?;
    let auth = fixture_authority();
    let mut assoc = CrossCameraAssociator::new(99, Generation(1), policy, &auth)?;

    // 1. Clean distinct cross-camera transit: cam-north (t=1.0..1.1s, x=0m) -> cam-east (t=3.0..3.1s, x=5m).
    // Speed ~ 2.5 m/s <= 10 m/s; independent failure domains (poe-a vs poe-b); matching appearance!
    let t_a = make_tracklet(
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
    )?;
    let t_b = make_tracklet(
        "cam-east:trk-2",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        3_000_000_000,
        3_100_000_000,
        ClockBasis::UtcDisciplined,
        20_000_000,
        [5_000, 0, 0],
        Some(vec![940, 120, 0, 0]),
    )?;
    let r1 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 1001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[t_a, t_b],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r1.outcome, AssocWindowOutcome::ResolvedDistinctBest);
    assert_eq!(r1.k_best_hypotheses.len(), 1);
    assert_eq!(r1.k_best_hypotheses[0].linked_pairs.len(), 1);
    assert!(r1.k_best_hypotheses[0].all_links_independent_domains);
    assert_eq!(
        r1.k_best_hypotheses[0].independent_failure_domains_bridged,
        1
    );
    assert_eq!(r1.knowledge_state, KnowledgeState::Known);
    assert_eq!(r1.provenance_class, ProvenanceClass::Derived);
    assert_eq!(r1.completeness, Completeness::Complete);
    assert!(!r1.establishes_biometric_identity);
    assert!(!r1.grants_effect_authority);
    assert!(!r1.may_claim_source_evidence);
    assert!(!r1.certifies_physical_absence);
    assert!(!r1.greedily_collapsed_alternatives);
    assert!(r1.production_pure_rust_only);

    // 2. Ambiguous competing k-best hypotheses (INV-069): 1 origin tracklet + 2 near-identical
    // destination tracklets on cam-east -> MUST preserve BOTH hypotheses and mark AmbiguousCompetingHypotheses!
    let t_src = make_tracklet(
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
    )?;
    let t_dst1 = make_tracklet(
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
    )?;
    let t_dst2 = make_tracklet(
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
    )?;
    let r2 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 1002,
            evaluated_at_ns: TimestampNs(13_000_000_000),
            tracklets: &[t_src, t_dst1, t_dst2],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r2.outcome, AssocWindowOutcome::AmbiguousCompetingHypotheses);
    assert_eq!(r2.k_best_hypotheses.len(), 2);
    assert_eq!(r2.knowledge_state, KnowledgeState::Estimated);
    assert!(!r2.greedily_collapsed_alternatives);

    // 3. Physical contradictions: simultaneous distinct locations (25 m apart at exact same time)
    // AND infeasible superluminal transit (50 m in 1 s = 50 m/s > 10 m/s)!
    let t_sim1 = make_tracklet(
        "cam-west:trk-20",
        "cam-west",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        20_000_000_000,
        20_100_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let t_sim2 = make_tracklet(
        "cam-south:trk-21",
        "cam-south",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        20_000_000_000,
        20_100_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [25_000, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let t_fast = make_tracklet(
        "cam-east:trk-22",
        "cam-east",
        "domain:poe-c",
        CalibrationDisposition::ValidUnderPolicy,
        21_000_000_000,
        21_100_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [50_000, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let r3 = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 3,
            idempotency_key: 1003,
            evaluated_at_ns: TimestampNs(22_000_000_000),
            tracklets: &[t_sim1, t_sim2, t_fast],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(r3.outcome, AssocWindowOutcome::NoFeasibleCrossCameraLinks);
    assert!(r3.k_best_hypotheses.is_empty());
    assert_eq!(r3.contradiction_count, 3);
    assert!(
        r3.pairwise_edges.iter().any(|e| {
            e.status == PairwiseEdgeStatus::ContradictionSimultaneousDistinctLocations
        })
    );
    assert!(
        r3.pairwise_edges
            .iter()
            .any(|e| { e.status == PairwiseEdgeStatus::ContradictionInfeasibleTransitSpeed })
    );

    let expected = "{\"resolved_distinct\":true,\"ambiguous_k_best\":2,\"contradictions\":3,\"biometric_id\":false}";
    let observed = format!(
        "{{\"resolved_distinct\":true,\"ambiguous_k_best\":{},\"contradictions\":{},\"biometric_id\":{}}}",
        r2.k_best_hypotheses.len(),
        r3.contradiction_count,
        r3.establishes_biometric_identity,
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "fss_099_geometry_time_gating_k_best_ambiguity_and_contradictions",
        start,
        r3.receipt_digest(),
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn fss_099_time_tolerance_calibration_exclusion_feature_space_privacy_and_pressure() -> TestResult {
    let start = Instant::now();
    let policy = fixture_policy()?;
    let auth = fixture_authority();

    // 1. Relative-only twin refuses metric transit association fail-closed!
    let mut rel_pol = policy.clone();
    rel_pol.scale_evidence = ScaleEvidence::Relative;
    assert!(matches!(
        CrossCameraAssociator::new(99, Generation(1), rel_pol, &auth),
        Err(AssocError::MetricScaleRequired)
    ));

    // 2. Biometric re-ID toggle refused fail-closed (RISK-005 / INV-037)!
    let mut bio_pol = policy.clone();
    bio_pol.forbid_biometric_reid = false;
    assert!(matches!(
        CrossCameraAssociator::new(99, Generation(1), bio_pol, &auth),
        Err(AssocError::InvalidPolicy(_))
    ));

    let mut assoc = CrossCameraAssociator::new(99, Generation(1), policy, &auth)?;

    // 3. TIME-OPERATION-TOLERANCE-001: combined uncertainty > 500 ms -> IndeterminateTimeUncertainty!
    let t_unc1 = make_tracklet(
        "cam-north:trk-30",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        1_000_000_000,
        1_400_000_000, // 400 ms uncertainty
        ClockBasis::UtcDisciplined,
        200_000_000, // + 200 ms offset uncertainty -> exceeds 500 ms ceiling!
        [0, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let t_unc2 = make_tracklet(
        "cam-east:trk-31",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        3_000_000_000,
        3_100_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [2_000, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let r_unc = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 2001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[t_unc1, t_unc2],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r_unc.outcome,
        AssocWindowOutcome::DegradedTimingOrCalibration
    );
    assert_eq!(r_unc.time_uncertainty_indeterminate_count, 1);
    assert_eq!(r_unc.knowledge_state, KnowledgeState::Indeterminate);

    // 4. Invalidated calibration camera excluded honestly (INV-056)!
    let t_cal_ok = make_tracklet(
        "cam-north:trk-40",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        5_000_000_000,
        5_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let t_cal_bad = make_tracklet(
        "cam-east:trk-41",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::Invalidate,
        7_000_000_000,
        7_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [2_000, 0, 0],
        Some(vec![1000, 0, 0, 0]),
    )?;
    let r_cal = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 2002,
            evaluated_at_ns: TimestampNs(8_000_000_000),
            tracklets: &[t_cal_ok.clone(), t_cal_bad],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(
        r_cal.outcome,
        AssocWindowOutcome::DegradedTimingOrCalibration
    );
    assert_eq!(r_cal.calibration_excluded_tracklets, 1);
    assert_eq!(
        r_cal.pairwise_edges[0].status,
        PairwiseEdgeStatus::ExcludedCalibrationInvalid
    );

    // 5. Cross-generation feature space mismatch (MODEL-INV-006), privacy-denied tracklet (INV-054),
    // and lab digest (INV-032) ALL fail closed!
    let mut t_wrong_space = t_cal_ok.clone();
    t_wrong_space.feature_space_digest = ContentDigest::sha256(b"foreign-space-v2");
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 2003,
                evaluated_at_ns: TimestampNs(9_000_000_000),
                tracklets: &[t_wrong_space],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::FeatureSpaceMismatch)
    ));

    let mut t_priv_bad = t_cal_ok.clone();
    t_priv_bad.privacy_zone_cleared = false;
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 2004,
                evaluated_at_ns: TimestampNs(9_000_000_000),
                tracklets: &[t_priv_bad],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::TrackletPrivacyDenied)
    ));

    let mut t_lab = t_cal_ok.clone();
    t_lab.source_custody_root =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [3u8; 32]);
    assert!(matches!(
        assoc.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 2005,
                evaluated_at_ns: TimestampNs(9_000_000_000),
                tracklets: &[t_lab],
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                resource_pressure: ResourcePressure::Nominal,
                is_incident_critical: false,
            },
            &auth,
        ),
        Err(AssocError::LabDigestRefused)
    ));

    // 6. FSS-121 Rung5 pressure sheds non-incident cleanly (`NotObservable`, `certifies_physical_absence == false`).
    let r_shed = assoc.associate_window(
        &AssocWindowRequest {
            sequence: 3,
            idempotency_key: 2006,
            evaluated_at_ns: TimestampNs(9_000_000_000),
            tracklets: &[t_cal_ok],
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

    let expected = "{\"time_tolerance_enforced\":true,\"calibration_gated\":true,\"feature_space_enforced\":true,\"privacy_enforced\":true,\"pressure_shed_ok\":true}";
    let observed = "{\"time_tolerance_enforced\":true,\"calibration_gated\":true,\"feature_space_enforced\":true,\"privacy_enforced\":true,\"pressure_shed_ok\":true}";
    emit_caplog(
        "fss_099_time_tolerance_calibration_feature_privacy_and_pressure",
        start,
        r_shed.receipt_digest(),
        expected,
        observed,
    );
    Ok(())
}

#[test]
fn fss_099_checkpoint_recovery_cancel_drain_and_determinism() -> TestResult {
    let start = Instant::now();
    assert_eq!(world_distance_mm([0, 0, 0], [3000, 4000, 0]), 5000);
    assert_eq!(
        exact_feature_similarity_ppm(&[600, 800, 0, 0], &[300, 400, 0, 0])?,
        1_000_000
    );

    let policy = fixture_policy()?;
    let auth = fixture_authority();
    let mut live = CrossCameraAssociator::new(99, Generation(2), policy.clone(), &auth)?;

    let t1 = make_tracklet(
        "cam-north:trk-50",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        1_000_000_000,
        1_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![900, 100, 0, 0]),
    )?;
    let t2 = make_tracklet(
        "cam-east:trk-51",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        3_000_000_000,
        3_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [4_000, 0, 0],
        Some(vec![880, 120, 0, 0]),
    )?;
    let r1 = live.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 5001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[t1.clone(), t2.clone()],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    // Idempotent replay check.
    let replay = live.associate_window(
        &AssocWindowRequest {
            sequence: 1,
            idempotency_key: 5001,
            evaluated_at_ns: TimestampNs(4_000_000_000),
            tracklets: &[t1, t2],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(replay.outcome, AssocWindowOutcome::IdempotentReplay);

    let cp_bytes = live.export_checkpoint().encode_canonical();
    let mut tampered = cp_bytes.clone();
    tampered[0] ^= 0xFF;
    assert!(matches!(
        CrossCameraAssocCheckpoint::decode_canonical(&tampered),
        Err(AssocError::CorruptCheckpoint)
    ));
    let cp = CrossCameraAssocCheckpoint::decode_canonical(&cp_bytes)?;
    assert_eq!(cp.version, CROSS_CAMERA_ASSOC_CHECKPOINT_VERSION);

    let mut restored =
        CrossCameraAssociator::restore_from_checkpoint(99, Generation(2), policy, &auth, &cp)?;

    // Post-restore step must be order-independent and bit-identical to live!
    let t3 = make_tracklet(
        "cam-north:trk-60",
        "cam-north",
        "domain:poe-a",
        CalibrationDisposition::ValidUnderPolicy,
        10_000_000_000,
        10_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [0, 0, 0],
        Some(vec![0, 900, 100, 0]),
    )?;
    let t4 = make_tracklet(
        "cam-east:trk-61",
        "cam-east",
        "domain:poe-b",
        CalibrationDisposition::ValidUnderPolicy,
        12_000_000_000,
        12_050_000_000,
        ClockBasis::UtcDisciplined,
        10_000_000,
        [3_000, 0, 0],
        Some(vec![0, 890, 110, 0]),
    )?;
    let next_live = live.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 5002,
            evaluated_at_ns: TimestampNs(13_000_000_000),
            tracklets: &[t3.clone(), t4.clone()],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    // Reverse input tracklet order to prove permutation invariance!
    let next_rest = restored.associate_window(
        &AssocWindowRequest {
            sequence: 2,
            idempotency_key: 5002,
            evaluated_at_ns: TimestampNs(13_000_000_000),
            tracklets: &[t4, t3],
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            resource_pressure: ResourcePressure::Nominal,
            is_incident_critical: false,
        },
        &auth,
    )?;
    assert_eq!(next_live.receipt_digest(), next_rest.receipt_digest());
    assert_ne!(r1.receipt_digest(), next_live.receipt_digest());

    live.request_cancel();
    restored.request_cancel();
    assert!(matches!(
        live.associate_window(
            &AssocWindowRequest {
                sequence: 3,
                idempotency_key: 5003,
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
    assert_eq!(a_live.audit_digest(), a_rest.audit_digest());
    assert_eq!(a_live.terminal_state, AssocRunnerState::Drained);

    let expected =
        "{\"checkpoint_parity\":true,\"permutation_invariant\":true,\"cancel_drain_parity\":true}";
    let observed =
        "{\"checkpoint_parity\":true,\"permutation_invariant\":true,\"cancel_drain_parity\":true}";
    emit_caplog(
        "fss_099_checkpoint_recovery_cancel_drain_and_determinism",
        start,
        a_live.audit_digest(),
        expected,
        observed,
    );
    Ok(())
}
