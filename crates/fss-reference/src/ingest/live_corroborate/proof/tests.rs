#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use fss_core::{ContentDigest, EventHypothesis, EventState};
use fss_fusion::{Calibration, LlrInterval, ScoreCalibration};

use super::super::{
    BoundedCaptureInterval, CameraClockEstimator, CameraHomography, CameraTopologyEntry,
    ClockBasis, ClockEstimatorConfig, ClockObservationSample, CorroborationOutcome,
    LiveFusionConfig, SharedZoneOverlap, TransitCorridor,
};
use super::*;

type Test = Result<(), Box<dyn std::error::Error>>;
type ProofObjects = Vec<(ContentDigest, Vec<u8>)>;

struct Fixture {
    event: EventHypothesis,
    decision: super::super::LiveCorroborationDecision,
    artifacts: LiveDecisionArtifacts,
}

fn observation(sensor: &str, start: i128) -> Result<LiveObservation, LiveCorroborateError> {
    Ok(LiveObservation {
        sensor_id: sensor.to_owned(),
        stream_id: "stream:main".to_owned(),
        zone_id: "porch".to_owned(),
        track_id: 7,
        foot_px: Some([10.0, 20.0]),
        class_label: "person".to_owned(),
        score_ppm: 900_000,
        bounded_capture: BoundedCaptureInterval::new(
            start,
            start + 10,
            ClockBasis::BoundedReceiveEnvelope,
        )?,
        source_capsule_digest: ContentDigest::sha256(format!("source:{sensor}").as_bytes()),
        model_receipt_digest: ContentDigest::sha256(format!("model:{sensor}").as_bytes()),
        cascade_receipt_digest: ContentDigest::sha256(format!("cascade:{sensor}").as_bytes()),
    })
}

fn topology(shared: bool) -> SiteTopologyRegistry {
    let mut topology = SiteTopologyRegistry::new("site:proof");
    for sensor in ["sensor:a", "sensor:b"] {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: sensor.to_owned(),
            failure_domains: BTreeSet::from([if shared {
                "power:shared".to_owned()
            } else {
                format!("power:{sensor}")
            }]),
            homography: None,
            zones: BTreeSet::from(["porch".to_owned()]),
        });
    }
    topology.add_shared_zone(SharedZoneOverlap {
        zone_id: "porch".to_owned(),
        cameras: BTreeSet::from(["sensor:a".to_owned(), "sensor:b".to_owned()]),
        max_separation_ns: 1_000,
    });
    topology
}

fn calibration() -> Result<ScoreCalibration, fss_fusion::FusionError> {
    ScoreCalibration::from_counts("cal:proof", &[0, 500_000], &[(1, 999), (999, 1)])
}

fn config(calibrated: bool) -> Result<LiveFusionConfig, Box<dyn std::error::Error>> {
    let mut config = LiveFusionConfig::default_policy()?;
    if calibrated {
        config.default_calibration = Some(calibration()?);
    }
    Ok(config)
}

fn fixture(
    shared: bool,
    calibrated: bool,
    clocks: bool,
) -> Result<Fixture, Box<dyn std::error::Error>> {
    let a = observation("sensor:a", 100)?;
    let b = observation("sensor:b", 105)?;
    let topology = topology(shared);
    let mut receipts = Vec::new();
    if clocks {
        for sensor in [&a.sensor_id, &b.sensor_id] {
            let mut estimator =
                CameraClockEstimator::new(sensor.clone(), ClockEstimatorConfig::default())?;
            estimator.observe(ClockObservationSample {
                media_pts_ns: 0,
                host_receive_ns: 100,
                rtt_jitter_ns: 5,
                node_clock_uncertainty_ns: 5,
            })?;
            receipts.push(estimator.receipt()?);
        }
    }
    let decision = super::super::fusion::evaluate_matched_pair(
        1,
        &topology,
        topology.digest(),
        &config(calibrated)?,
        [&a, &b],
        MatchMechanism::SharedZone {
            zone_id: "porch".to_owned(),
            max_separation_ns: 15,
        },
        receipts,
        1_000,
        None,
    )?;
    let event = decision.outcome.event().ok_or("event missing")?.clone();
    let artifacts = decision.retained_proof().ok_or("proof missing")?.clone();
    Ok(Fixture {
        event,
        decision,
        artifacts,
    })
}

fn verify(fixture: &Fixture) -> Result<VerifiedLiveExplanation, LiveCorroborateError> {
    verify_live_explanation(
        &fixture.event,
        fixture.artifacts.explanation_digest(),
        fixture.artifacts.objects(),
    )
}

fn header(fixture: &Fixture) -> Result<LiveExplanationProof, LiveCorroborateError> {
    let digest = fixture.artifacts.explanation_digest();
    let bytes = fixture
        .artifacts
        .objects()
        .iter()
        .find(|(d, _)| *d == digest)
        .ok_or_else(invalid)?;
    LiveExplanationProof::decode_verified(&bytes.1, digest)
}

fn replace_header(
    fixture: &Fixture,
    proof: LiveExplanationProof,
) -> Result<(EventHypothesis, ContentDigest, ProofObjects), LiveCorroborateError> {
    let bytes = proof.canonical_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let old = fixture.artifacts.explanation_digest();
    let mut objects = fixture.artifacts.objects().to_vec();
    let row = objects
        .iter_mut()
        .find(|(id, _)| *id == old)
        .ok_or_else(invalid)?;
    *row = (digest, bytes);
    let mut event = fixture.event.clone();
    event
        .evidence
        .iter_mut()
        .find(|edge| edge.digest == old)
        .ok_or_else(invalid)?
        .digest = digest;
    let action = if event.state == EventState::Corroborated {
        crate::policy::ReferencePolicyAction::PrepareAlert
    } else {
        crate::policy::ReferencePolicyAction::Hold
    };
    event.decision_path = crate::policy::zone_entry_decision_path(
        &event.event_id,
        &event.evidence,
        event.state,
        action,
    );
    Ok((event, digest, objects))
}

#[test]
fn retained_pair_replays_actual_calibration_clusters_and_counterfactuals() -> Test {
    let fixture = fixture(false, true, true)?;
    let verified = verify(&fixture)?;
    assert_eq!(fixture.event.state, EventState::Corroborated);
    assert_eq!(verified.fusion_outcome.supporting_clusters, 2);
    assert_eq!(verified.fusion_outcome.counterfactuals.len(), 2);
    assert_eq!(verified.clock_receipts.len(), 2);
    assert_eq!(
        fixture.artifacts.objects().len(),
        MAX_LIVE_EXPLANATION_OBJECTS
    );
    assert_eq!(verified.proof.event_id, fixture.event.event_id);
    assert_eq!(verified.proof.event_revision, fixture.event.revision);
    assert!(
        verified
            .fusion_query
            .evidence
            .iter()
            .all(|item| matches!(item.calibration, Calibration::Calibrated { .. }))
    );
    for (index, observation) in verified.observations.iter().enumerate() {
        let table = verified.proof.score_calibrations[index]
            .as_ref()
            .ok_or("table missing")?;
        let item = verified
            .fusion_query
            .evidence
            .iter()
            .find(|item| item.id == observation.observation_digest().to_text())
            .ok_or("query input missing")?;
        assert_eq!(table.calibrate(observation.score_ppm), item.calibration);
        assert_eq!(
            LiveObservation::decode_verified(
                &observation.canonical_bytes(),
                observation.observation_digest()
            )?,
            *observation
        );
    }
    for clock in &verified.clock_receipts {
        assert_eq!(
            ClockOffsetReceipt::decode_verified(&clock.canonical_bytes()?, clock.receipt_digest)?,
            *clock
        );
    }
    // The old sealing function remains an independent identity oracle for its original stream.
    let bytes = fixture.decision.canonical_bytes()?;
    assert_eq!(
        ContentDigest::sha256(&bytes),
        fixture.decision.decision_digest
    );
    assert_eq!(
        LiveDecisionProof::decode_verified(&bytes, fixture.decision.decision_digest)?
            .canonical_bytes()?,
        bytes
    );
    Ok(())
}

#[test]
fn shared_domains_and_absent_clocks_remain_explicit() -> Test {
    let fixture = fixture(true, true, false)?;
    let verified = verify(&fixture)?;
    assert_eq!(fixture.event.state, EventState::Indeterminate);
    assert!(matches!(
        fixture.decision.outcome,
        CorroborationOutcome::SharedFailureDomainHeld { .. }
    ));
    assert_eq!(verified.fusion_outcome.supporting_clusters, 1);
    assert!(verified.clock_receipts.is_empty());
    assert!(verified.proof.clock_receipt_digests.is_empty());
    assert_eq!(verified.fusion_outcome.clusters.len(), 1);
    Ok(())
}

#[test]
fn no_table_means_uncalibrated_not_a_calibrated_probability_marker() -> Test {
    let fixture = fixture(false, false, false)?;
    let verified = verify(&fixture)?;
    assert_eq!(fixture.event.state, EventState::Indeterminate);
    assert!(verified.fusion_outcome.clusters.is_empty());
    assert_eq!(verified.fusion_outcome.uncalibrated.len(), 2);
    assert!(
        verified
            .proof
            .score_calibrations
            .iter()
            .all(Option::is_none)
    );
    assert_eq!(fixture.event.probability.calibration_generation, None);
    Ok(())
}

#[test]
fn calibrated_queries_refuse_missing_or_replaced_labelled_count_tables() -> Test {
    let fixture = fixture(false, true, false)?;
    let mut proof = header(&fixture)?;
    proof.score_calibrations[0] = None;
    let (event, digest, objects) = replace_header(&fixture, proof)?;
    assert!(verify_live_explanation(&event, digest, &objects).is_err());
    let mut proof = header(&fixture)?;
    proof.score_calibrations[0] = Some(ScoreCalibration::from_counts(
        "cal:proof",
        &[0, 500_000],
        &[(100, 900), (900, 100)],
    )?);
    let (event, digest, objects) = replace_header(&fixture, proof)?;
    assert!(verify_live_explanation(&event, digest, &objects).is_err());
    Ok(())
}

#[test]
fn tampered_public_score_bin_cannot_become_a_retained_calibration_proof() -> Test {
    let a = observation("sensor:a", 100)?;
    let b = observation("sensor:b", 105)?;
    let topology = topology(false);
    let mut config = config(true)?;
    config
        .default_calibration
        .as_mut()
        .ok_or("table missing")?
        .bins[1]
        .llr = LlrInterval::point(9_999)?;
    assert!(
        super::super::fusion::evaluate_matched_pair(
            1,
            &topology,
            topology.digest(),
            &config,
            [&a, &b],
            MatchMechanism::SharedZone {
                zone_id: "porch".to_owned(),
                max_separation_ns: 15
            },
            Vec::new(),
            1_000,
            None,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn missing_corrupt_duplicate_extra_and_oversized_objects_refuse_complete_projection() -> Test {
    let fixture = fixture(false, true, true)?;
    for index in 0..fixture.artifacts.objects().len() {
        let mut objects = fixture.artifacts.objects().to_vec();
        objects.remove(index);
        assert!(
            verify_live_explanation(
                &fixture.event,
                fixture.artifacts.explanation_digest(),
                &objects
            )
            .is_err()
        );
        let mut objects = fixture.artifacts.objects().to_vec();
        objects[index].1[0] ^= 1;
        assert!(
            verify_live_explanation(
                &fixture.event,
                fixture.artifacts.explanation_digest(),
                &objects
            )
            .is_err()
        );
    }
    let mut objects = fixture.artifacts.objects().to_vec();
    objects.push(objects[0].clone());
    assert!(
        verify_live_explanation(
            &fixture.event,
            fixture.artifacts.explanation_digest(),
            &objects
        )
        .is_err()
    );
    let bytes = vec![0; MAX_LIVE_EXPLANATION_BYTES + 1];
    assert!(LiveExplanationProof::decode_verified(&bytes, ContentDigest::sha256(&bytes)).is_err());
    let mut bytes = header(&fixture)?.canonical_bytes()?;
    bytes.push(0);
    assert!(LiveExplanationProof::decode_verified(&bytes, ContentDigest::sha256(&bytes)).is_err());
    Ok(())
}

#[test]
fn event_binding_refuses_other_revision_source_model_and_support_claims() -> Test {
    let fixture = fixture(false, true, true)?;
    let digest = fixture.artifacts.explanation_digest();
    let mut event = fixture.event.clone();
    event.revision += 1;
    event.supersedes = Some(fixture.event.revision_digest());
    assert!(verify_live_explanation(&event, digest, fixture.artifacts.objects()).is_err());
    let mut event = fixture.event.clone();
    event.model_receipts[0] = ContentDigest::sha256(b"unrelated-model");
    assert!(verify_live_explanation(&event, digest, fixture.artifacts.objects()).is_err());
    let mut event = fixture.event.clone();
    event
        .evidence
        .iter_mut()
        .find(|edge| edge.supports)
        .ok_or("support missing")?
        .capsule_digest = Some(ContentDigest::sha256(b"unrelated-source"));
    assert!(verify_live_explanation(&event, digest, fixture.artifacts.objects()).is_err());
    let mut event = fixture.event.clone();
    event
        .evidence
        .iter_mut()
        .find(|edge| edge.failure_domain == LIVE_EXPLANATION_FAILURE_DOMAIN)
        .ok_or("header edge missing")?
        .supports = true;
    assert!(verify_live_explanation(&event, digest, fixture.artifacts.objects()).is_err());
    Ok(())
}

#[test]
fn historical_topology_keeps_transitive_third_camera_common_causes() -> Test {
    let a = observation("sensor:a", 100)?;
    let b = observation("sensor:b", 105)?;
    let mut topology = topology(false);
    topology.register_camera(CameraTopologyEntry {
        sensor_id: "sensor:bridge".to_owned(),
        failure_domains: BTreeSet::from(["power:sensor:a".to_owned(), "power:sensor:b".to_owned()]),
        homography: None,
        zones: BTreeSet::new(),
    });
    let decision = super::super::fusion::evaluate_matched_pair(
        1,
        &topology,
        topology.digest(),
        &config(true)?,
        [&a, &b],
        MatchMechanism::SharedZone {
            zone_id: "porch".to_owned(),
            max_separation_ns: 15,
        },
        Vec::new(),
        1_000,
        None,
    )?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let artifacts = decision.retained_proof().ok_or("proof missing")?;
    let verified =
        verify_live_explanation(event, artifacts.explanation_digest(), artifacts.objects())?;
    assert_eq!(verified.topology.cameras.len(), 3);
    assert_eq!(verified.fusion_outcome.supporting_clusters, 1);
    assert_eq!(event.state, EventState::Indeterminate);
    Ok(())
}

#[test]
fn ground_coordinate_pair_order_is_retained_and_replayed() -> Test {
    let mut a = observation("sensor:b", 100)?;
    let mut b = observation("sensor:a", 105)?;
    a.foot_px = Some([10.0, 20.0]);
    b.foot_px = Some([11.0, 20.0]);
    let mut topology = topology(false);
    for camera in topology.cameras.values_mut() {
        camera.homography = Some(CameraHomography {
            matrix: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            distance_gate: 3.0,
        });
    }
    let mechanism = MatchMechanism::GroundHomography {
        zone_id: "porch".to_owned(),
        distance: 1.0,
        distance_gate: 3.0,
        ground_a: [10.0, 20.0],
        ground_b: [11.0, 20.0],
        max_separation_ns: 15,
    };
    let decision = super::super::fusion::evaluate_matched_pair(
        1,
        &topology,
        topology.digest(),
        &config(true)?,
        [&a, &b],
        mechanism.clone(),
        Vec::new(),
        1_000,
        None,
    )?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let artifacts = decision.retained_proof().ok_or("proof missing")?;
    let verified =
        verify_live_explanation(event, artifacts.explanation_digest(), artifacts.objects())?;
    assert_eq!(verified.observations[0].sensor_id, "sensor:b");
    assert_eq!(verified.proof.match_mechanism, mechanism);
    Ok(())
}

#[test]
fn directed_transit_replays_complete_original_interval_and_uncertainty_gate() -> Test {
    let a = observation("sensor:a", 100)?;
    let b = observation("sensor:b", 200)?;
    let mut topology = topology(false);
    topology.shared_zones.clear();
    topology.add_transit_corridor(TransitCorridor {
        corridor_id: "corridor:porch".to_owned(),
        from_camera: a.sensor_id.clone(),
        from_zone: a.zone_id.clone(),
        to_camera: b.sensor_id.clone(),
        to_zone: b.zone_id.clone(),
        min_transit_ns: 90,
        max_transit_ns: 110,
        bidirectional: false,
    });
    let mechanism = MatchMechanism::TransitCorridor {
        corridor_id: "corridor:porch".to_owned(),
        from_camera: a.sensor_id.clone(),
        from_zone: a.zone_id.clone(),
        to_camera: b.sensor_id.clone(),
        to_zone: b.zone_id.clone(),
        min_elapsed_ns: 90,
        max_elapsed_ns: 110,
    };
    let decision = super::super::fusion::evaluate_matched_pair(
        1,
        &topology,
        topology.digest(),
        &config(true)?,
        [&a, &b],
        mechanism,
        Vec::new(),
        1_000,
        None,
    )?;
    let event = decision.outcome.event().ok_or("event missing")?.clone();
    let artifacts = decision.retained_proof().ok_or("proof missing")?.clone();
    let fixture = Fixture {
        event,
        decision,
        artifacts,
    };
    verify(&fixture)?;
    let mut proof = header(&fixture)?;
    proof.max_clock_uncertainty_ns = 1;
    let (event, digest, objects) = replace_header(&fixture, proof)?;
    assert!(verify_live_explanation(&event, digest, &objects).is_err());
    Ok(())
}

#[test]
fn repeated_real_proof_closures_exhaust_one_shared_result_allowance() -> Test {
    let fixture = fixture(false, true, true)?;
    let bytes = fixture
        .artifacts
        .objects()
        .iter()
        .map(|(_, bytes)| bytes.len())
        .sum::<usize>();
    assert!(bytes > 0);
    let mut used = 0_usize;
    for _ in 0..(super::super::MAX_LIVE_DECISION_BATCH_BYTES / bytes) {
        used = super::super::admit_decision_bytes(used, &fixture.decision)?;
    }
    assert!(used <= super::super::MAX_LIVE_DECISION_BATCH_BYTES);
    assert!(super::super::admit_decision_bytes(used, &fixture.decision).is_err());
    // Repeated shared topology is still resident once per complete result, so it must
    // consume the allowance; deduplicating only before disk writes is too late.
    assert!(used + bytes > super::super::MAX_LIVE_DECISION_BATCH_BYTES);
    assert!(super::super::admit_decision_bytes(usize::MAX, &fixture.decision).is_err());
    Ok(())
}
