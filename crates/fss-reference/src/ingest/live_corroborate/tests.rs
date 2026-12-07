#![forbid(unsafe_code)]
//! Unit and property tests for live bounded clock estimation, site topology clustering,
//! sliding-window eviction, shared-failure-domain refusal, and clock-skew abstention.

use std::collections::BTreeSet;

use fss_core::{ContentDigest, EventState};
use fss_fusion::ScoreCalibration;

use crate::alert::committed_reference_policy_action;
use crate::policy::ReferencePolicyAction;

use super::*;

fn domains(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn identity_homography(distance_gate: f64) -> CameraHomography {
    CameraHomography {
        matrix: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
        distance_gate,
    }
}

fn sample_calibration() -> Result<ScoreCalibration, Box<dyn std::error::Error>> {
    // High-confidence bin (800_000..=1_000_000): 95 TP vs 1 FP -> strong positive milliban LLR.
    let cal = ScoreCalibration::from_counts(
        "cal:live-person:v1",
        &[0, 500_000, 800_000],
        &[(2, 80), (15, 19), (95, 1)],
    )?;
    Ok(cal)
}

fn make_obs(
    sensor_id: &str,
    zone_id: &str,
    track_id: u64,
    foot_px: Option<[f64; 2]>,
    score_ppm: u32,
    capture: BoundedCaptureInterval,
    tag: &[u8],
) -> LiveObservation {
    LiveObservation {
        sensor_id: sensor_id.to_owned(),
        stream_id: "main".to_owned(),
        zone_id: zone_id.to_owned(),
        track_id,
        foot_px,
        class_label: "person".to_owned(),
        score_ppm,
        bounded_capture: capture,
        source_capsule_digest: ContentDigest::sha256(&[b"cap:", tag].concat()),
        model_receipt_digest: ContentDigest::sha256(&[b"model:", tag].concat()),
        cascade_receipt_digest: ContentDigest::sha256(&[b"cascade:", tag].concat()),
    }
}

#[test]
fn clock_envelope_widens_under_jitter_and_detects_step_jump()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = ClockEstimatorConfig {
        window_size: 16,
        max_drift_ppm: 500,
        step_jump_threshold_ns: 200_000_000,
        max_clock_uncertainty_ns: 1_000_000_000,
        basis: ClockBasis::BoundedReceiveEnvelope,
    };
    let mut est = CameraClockEstimator::new("sensor:wyze-51", cfg)?;

    let tight = est.observe(ClockObservationSample {
        media_pts_ns: 1_000_000_000,
        host_receive_ns: 101_000_000_000,
        rtt_jitter_ns: 10_000_000,
        node_clock_uncertainty_ns: 2_000_000,
    })?;
    assert!(tight.earliest_ns <= tight.latest_ns);
    assert_eq!(tight.width_ns(), 14_000_000);
    assert!(est.anomalies().is_empty());

    // Inject larger network RTT jitter -> interval MUST strictly widen.
    let jittered = est.observe(ClockObservationSample {
        media_pts_ns: 2_000_000_000,
        host_receive_ns: 102_000_000_000,
        rtt_jitter_ns: 120_000_000,
        node_clock_uncertainty_ns: 2_000_000,
    })?;
    assert!(jittered.width_ns() > tight.width_ns());
    assert_eq!(jittered.width_ns(), 124_000_000);

    // Inject sudden 10-second clock skew jump -> widens by 10s & records ClockStepJump anomaly.
    let jumped = est.observe(ClockObservationSample {
        media_pts_ns: 3_000_000_000,
        host_receive_ns: 113_000_000_000,
        rtt_jitter_ns: 10_000_000,
        node_clock_uncertainty_ns: 2_000_000,
    })?;
    assert!(jumped.width_ns() >= 10_000_000_000);
    assert!(
        est.anomalies()
            .iter()
            .any(|a| matches!(a, ClockAnomaly::ClockStepJump { jump_magnitude_ns, .. } if *jump_magnitude_ns == 10_000_000_000))
    );
    let receipt = est.receipt()?;
    assert!(receipt.offset_uncertainty_ns >= 10_000_000_000);
    Ok(())
}

#[test]
fn clock_interval_compatibility_and_transit_properties() -> Result<(), Box<dyn std::error::Error>> {
    let a =
        BoundedCaptureInterval::new(10_000_000_000, 10_020_000_000, ClockBasis::AuthenticatedNtp)?;
    let b =
        BoundedCaptureInterval::new(10_050_000_000, 10_080_000_000, ClockBasis::AuthenticatedNtp)?;

    // Worst-case separation = 80ms <= 500ms gate -> Compatible.
    assert!(matches!(
        intervals_compatible(a, b, 500_000_000, 1_000_000_000),
        MatchDisposition::Compatible {
            max_separation_ns: 80_000_000,
            ..
        }
    ));

    // Gate = 60ms: min separation 30ms <= 60ms < max separation 80ms -> BoundaryUncertain.
    assert!(matches!(
        intervals_compatible(a, b, 60_000_000, 1_000_000_000),
        MatchDisposition::TemporalBoundaryUncertain { .. }
    ));

    // Huge 10-second uncertainty on b -> ClockUncertaintyAbstained!
    let wide = BoundedCaptureInterval::new(
        10_000_000_000,
        20_000_000_000,
        ClockBasis::BoundedReceiveEnvelope,
    )?;
    assert!(matches!(
        intervals_compatible(a, wide, 500_000_000, 1_000_000_000),
        MatchDisposition::ClockUncertaintyAbstained {
            uncertainty_ns: 10_000_000_000,
            max_allowed_ns: 1_000_000_000
        }
    ));

    // Directed transit corridor [1s, 8s]: valid 3s transit passes; 10ms & 30s fail.
    let t_arrive_ok =
        BoundedCaptureInterval::new(13_000_000_000, 13_020_000_000, ClockBasis::AuthenticatedNtp)?;
    assert!(matches!(
        transit_compatible(a, t_arrive_ok, 1_000_000_000, 8_000_000_000, 1_000_000_000),
        MatchDisposition::TransitCompatible { .. }
    ));
    let t_too_fast =
        BoundedCaptureInterval::new(10_010_000_000, 10_030_000_000, ClockBasis::AuthenticatedNtp)?;
    assert!(matches!(
        transit_compatible(a, t_too_fast, 1_000_000_000, 8_000_000_000, 1_000_000_000),
        MatchDisposition::TemporalMismatch { .. }
    ));
    let t_too_slow =
        BoundedCaptureInterval::new(40_000_000_000, 40_020_000_000, ClockBasis::AuthenticatedNtp)?;
    assert!(matches!(
        transit_compatible(a, t_too_slow, 1_000_000_000, 8_000_000_000, 1_000_000_000),
        MatchDisposition::TemporalMismatch { .. }
    ));
    Ok(())
}

#[test]
fn homography_horizon_refusal_and_transitive_cluster_contraction()
-> Result<(), Box<dyn std::error::Error>> {
    // Homography whose denominator w = -1*v + 100 hits horizon at v >= 100.
    let h = CameraHomography {
        matrix: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, -1.0, 100.0],
        distance_gate: 2.0,
    };
    h.validate()?;
    assert!(h.project([10.0, 50.0]).is_some());
    assert!(h.project([10.0, 100.0]).is_none());
    assert!(h.project([10.0, 150.0]).is_none());

    // Singular matrix refused.
    let singular = CameraHomography {
        matrix: [1.0, 2.0, 3.0, 2.0, 4.0, 6.0, 0.0, 0.0, 1.0],
        distance_gate: 1.0,
    };
    assert!(singular.validate().is_err());

    // Transitive bridge: A shares wifi:home with B, B shares power:main with C, D is independent.
    let mut topo = SiteTopologyRegistry::new("site:bridge-test");
    topo.register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-a".to_owned(),
        failure_domains: domains(&["wifi:home"]),
        homography: Some(h),
        zones: domains(&["yard"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-b".to_owned(),
        failure_domains: domains(&["wifi:home", "power:main"]),
        homography: Some(identity_homography(2.0)),
        zones: domains(&["yard"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-c".to_owned(),
        failure_domains: domains(&["power:main"]),
        homography: Some(identity_homography(2.0)),
        zones: domains(&["yard"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-d".to_owned(),
        failure_domains: domains(&["poe_switch:2", "ups:shed"]),
        homography: Some(identity_homography(2.0)),
        zones: domains(&["yard"]),
    });
    topo.validate()?;

    let clusters = topo.failure_domain_clusters();
    assert_eq!(clusters.len(), 2);
    let cluster_a = topo
        .cluster_for_camera("sensor:cam-a")
        .ok_or("missing cam-a cluster")?;
    let cluster_c = topo
        .cluster_for_camera("sensor:cam-c")
        .ok_or("missing cam-c cluster")?;
    let cluster_d = topo
        .cluster_for_camera("sensor:cam-d")
        .ok_or("missing cam-d cluster")?;
    assert_eq!(cluster_a.cluster_id, cluster_c.cluster_id);
    assert_ne!(cluster_a.cluster_id, cluster_d.cluster_id);

    // Horizon refusal check through evaluate_pair_geometry.
    assert!(matches!(
        topo.evaluate_pair_geometry(
            "sensor:cam-a",
            "yard",
            Some([10.0, 120.0]),
            "sensor:cam-d",
            "yard",
            Some([10.0, 10.0]),
        ),
        SpatialRelation::HorizonRefused { ref camera } if camera == "sensor:cam-a"
    ));
    Ok(())
}

#[test]
fn wyze_39_and_51_shared_wifi_and_power_refuses_corroboration()
-> Result<(), Box<dyn std::error::Error>> {
    let mut topo = SiteTopologyRegistry::new("site:home-lab");
    topo.register_camera(CameraTopologyEntry {
        sensor_id: "sensor:wyze-39".to_owned(),
        failure_domains: domains(&["wifi:home", "power:main", "vendor:wyze"]),
        homography: Some(identity_homography(2.5)),
        zones: domains(&["driveway"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:wyze-51".to_owned(),
        failure_domains: domains(&["wifi:home", "power:main", "vendor:wyze"]),
        homography: Some(identity_homography(2.5)),
        zones: domains(&["driveway"]),
    });

    let mut cfg = LiveCorroborationConfig::default_config()?;
    cfg.fusion = cfg.fusion.with_calibration("person", sample_calibration()?);
    let mut engine = LiveCorroborationEngine::new(topo, cfg)?;

    let t39 = engine.observe_clock_sample(
        "sensor:wyze-39",
        ClockObservationSample {
            media_pts_ns: 1_000_000_000,
            host_receive_ns: 50_000_000_000,
            rtt_jitter_ns: 20_000_000,
            node_clock_uncertainty_ns: 2_000_000,
        },
    )?;
    let t51 = engine.observe_clock_sample(
        "sensor:wyze-51",
        ClockObservationSample {
            media_pts_ns: 1_010_000_000,
            host_receive_ns: 50_010_000_000,
            rtt_jitter_ns: 20_000_000,
            node_clock_uncertainty_ns: 2_000_000,
        },
    )?;

    assert!(
        engine
            .ingest_observation(make_obs(
                "sensor:wyze-39",
                "driveway",
                1,
                Some([10.0, 20.0]),
                950_000,
                t39,
                b"w39",
            ))?
            .is_empty()
    );
    let decisions = engine.ingest_observation(make_obs(
        "sensor:wyze-51",
        "driveway",
        2,
        Some([10.5, 20.2]),
        940_000,
        t51,
        b"w51",
    ))?;
    assert_eq!(decisions.len(), 1);
    match &decisions[0].outcome {
        CorroborationOutcome::SharedFailureDomainHeld {
            supporting_clusters,
            shared_domains,
            requires_operator_confirmation,
            event,
            policy_action,
            ..
        } => {
            assert_eq!(*supporting_clusters, 1);
            assert!(*requires_operator_confirmation);
            assert!(shared_domains.contains("wifi:home"));
            assert!(shared_domains.contains("power:main"));
            assert_eq!(event.state, EventState::Indeterminate);
            assert_eq!(*policy_action, ReferencePolicyAction::Hold);
            assert_eq!(
                committed_reference_policy_action(event),
                ReferencePolicyAction::Hold
            );
            event.verify()?;
        }
        other => return Err(format!("expected SharedFailureDomainHeld, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn ten_second_clock_skew_abstains_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let mut topo = SiteTopologyRegistry::new("site:skew-test");
    topo.register_camera(CameraTopologyEntry {
        sensor_id: "sensor:wyze-51".to_owned(),
        failure_domains: domains(&["wifi:home", "power:main"]),
        homography: Some(identity_homography(3.0)),
        zones: domains(&["porch"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:unifi-177".to_owned(),
        failure_domains: domains(&["poe_switch:1", "ups:rack"]),
        homography: Some(identity_homography(3.0)),
        zones: domains(&["porch"]),
    });

    let mut cfg = LiveCorroborationConfig::default_config()?;
    cfg.fusion = cfg.fusion.with_calibration("person", sample_calibration()?);
    let mut engine = LiveCorroborationEngine::new(topo, cfg)?;

    let _baseline = engine.observe_clock_sample(
        "sensor:wyze-51",
        ClockObservationSample {
            media_pts_ns: 1_000_000_000,
            host_receive_ns: 100_000_000_000,
            rtt_jitter_ns: 15_000_000,
            node_clock_uncertainty_ns: 2_000_000,
        },
    )?;
    // Inject 10-second clock skew on Wyze camera.
    let skewed_wyze = engine.observe_clock_sample(
        "sensor:wyze-51",
        ClockObservationSample {
            media_pts_ns: 2_000_000_000,
            host_receive_ns: 111_000_000_000,
            rtt_jitter_ns: 15_000_000,
            node_clock_uncertainty_ns: 2_000_000,
        },
    )?;
    let clean_unifi = engine.observe_clock_sample(
        "sensor:unifi-177",
        ClockObservationSample {
            media_pts_ns: 2_000_000_000,
            host_receive_ns: 111_000_000_000,
            rtt_jitter_ns: 5_000_000,
            node_clock_uncertainty_ns: 1_000_000,
        },
    )?;

    engine.ingest_observation(make_obs(
        "sensor:wyze-51",
        "porch",
        10,
        Some([5.0, 5.0]),
        950_000,
        skewed_wyze,
        b"skew-w",
    ))?;
    let decisions = engine.ingest_observation(make_obs(
        "sensor:unifi-177",
        "porch",
        20,
        Some([5.1, 5.1]),
        950_000,
        clean_unifi,
        b"skew-u",
    ))?;
    assert_eq!(decisions.len(), 1);
    match &decisions[0].outcome {
        CorroborationOutcome::ClockUncertaintyAbstained {
            uncertainty_ns,
            max_allowed_ns,
            ..
        } => {
            assert!(*uncertainty_ns >= 10_000_000_000);
            assert_eq!(*max_allowed_ns, DEFAULT_MAX_CLOCK_UNCERTAINTY_NS);
        }
        other => return Err(format!("expected ClockUncertaintyAbstained, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn sliding_window_evicts_by_watermark_and_bounds_memory() -> Result<(), Box<dyn std::error::Error>>
{
    let cfg = SlidingWindowConfig {
        retention_ns: 5_000_000_000,
        max_total_observations: 12,
        max_observations_per_camera: 8,
    };
    let mut win = ObservationWindow::new(cfg)?;
    for i in 1_u64..=40 {
        let ts = i128::from(i) * 500_000_000;
        let cap = BoundedCaptureInterval::new(ts, ts + 5_000_000, ClockBasis::AuthenticatedNtp)?;
        let cam = if i % 2 == 0 {
            "sensor:cam-a"
        } else {
            "sensor:cam-b"
        };
        win.insert(make_obs(
            cam,
            "entry",
            i,
            None,
            900_000,
            cap,
            &i.to_le_bytes(),
        ));
        assert!(win.len() <= cfg.max_total_observations);
        assert!(win.camera_len("sensor:cam-a") <= cfg.max_observations_per_camera);
        assert!(win.camera_len("sensor:cam-b") <= cfg.max_observations_per_camera);
    }
    // Advance watermark well past all observations -> complete eviction.
    let stats = win.advance_watermark(1_000_000_000_000);
    assert!(stats.evicted_by_watermark > 0);
    assert_eq!(win.len(), 0);
    Ok(())
}

#[test]
fn uncalibrated_scores_fail_closed_and_shared_zone_cascade_bridge_works()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::ingest::model_pool::{
        CameraPriorityTier, CascadeFrameReceipt, ModelDetectionSummary, Stage1Telemetry,
        StageDecision,
    };
    use fss_core::SensorId;

    let mut topo = SiteTopologyRegistry::new("site:shared-zone-test");
    topo.register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-1".to_owned(),
        failure_domains: domains(&["wifi:east", "power:circuit-a"]),
        homography: None,
        zones: domains(&["entryway"]),
    })
    .register_camera(CameraTopologyEntry {
        sensor_id: "sensor:cam-2".to_owned(),
        failure_domains: domains(&["poe_switch:west", "ups:b"]),
        homography: None,
        zones: domains(&["entryway"]),
    })
    .add_shared_zone(SharedZoneOverlap {
        zone_id: "entryway".to_owned(),
        cameras: domains(&["sensor:cam-1", "sensor:cam-2"]),
        max_separation_ns: 2_000_000_000,
    });

    // Without any registered ScoreCalibration, fss-fusion MUST fail closed and hold!
    let mut uncal_engine =
        LiveCorroborationEngine::new(topo.clone(), LiveCorroborationConfig::default_config()?)?;
    let mk_receipt =
        |sensor: &str, tag: &[u8]| -> Result<CascadeFrameReceipt, Box<dyn std::error::Error>> {
            Ok(CascadeFrameReceipt {
                stream_order: 0,
                frame_sequence: 1,
                sensor_id: SensorId::parse(sensor)?,
                source_digest: ContentDigest::sha256(&[b"src:", tag].concat()),
                is_keyframe: true,
                priority: CameraPriorityTier::HighConsequenceZone,
                model_id: "det:person".to_owned(),
                package_digest: ContentDigest::sha256(b"pkg:det"),
                model_generation: "gen:v1".to_owned(),
                execution_profile_digest: ContentDigest::sha256(b"exec:v1"),
                stage_decision: StageDecision::MotionTriggered,
                stage1: Stage1Telemetry {
                    foreground_pixels: 500,
                    foreground_box_count: 1,
                    osd_ignore_regions_digest: ContentDigest::sha256(b"osd:none"),
                    osd_ignore_region_count: 0,
                    health_findings_count: 0,
                    work_units: 10,
                },
                detections: vec![ModelDetectionSummary {
                    class_index: 0,
                    label: "person".to_owned(),
                    score_bits: 0.95_f32.to_bits(),
                    bounds: [100 * 256, 50 * 256, 200 * 256, 300 * 256],
                }],
                activity_score_bits: None,
                inference_output_digest: Some(ContentDigest::sha256(&[b"out:", tag].concat())),
                executed_macs: 1_000,
                unsampled_gap_recorded: false,
                unsampled_reason: None,
                decline_receipt: None,
                work_units_spent: 100,
                absence_certifiable: false,
                effects_authorized: false,
                receipt_digest: ContentDigest::sha256(&[b"rcpt:", tag].concat()),
            })
        };
    let r1 = mk_receipt("sensor:cam-1", b"r1")?;
    let r2 = mk_receipt("sensor:cam-2", b"r2")?;
    let s1 = ClockObservationSample {
        media_pts_ns: 1_000_000_000,
        host_receive_ns: 50_000_000_000,
        rtt_jitter_ns: 10_000_000,
        node_clock_uncertainty_ns: 1_000_000,
    };
    let s2 = ClockObservationSample {
        media_pts_ns: 2_000_000_000,
        host_receive_ns: 50_020_000_000,
        rtt_jitter_ns: 10_000_000,
        node_clock_uncertainty_ns: 1_000_000,
    };
    assert!(
        uncal_engine
            .ingest_cascade_receipt(&r1, "main", "entryway", 1, s1)?
            .is_empty()
    );
    let held = uncal_engine.ingest_cascade_receipt(&r2, "main", "entryway", 2, s2)?;
    assert_eq!(held.len(), 1);
    assert!(matches!(
        held[0].outcome,
        CorroborationOutcome::InsufficientEvidenceHeld { .. }
    ));

    // With calibration registered, the exact same cascade receipts corroborate via SharedZone!
    let mut cal_cfg = LiveCorroborationConfig::default_config()?;
    cal_cfg.fusion = cal_cfg
        .fusion
        .with_calibration("person", sample_calibration()?);
    let mut cal_engine = LiveCorroborationEngine::new(topo, cal_cfg)?;
    assert!(
        cal_engine
            .ingest_cascade_receipt(&r1, "main", "entryway", 1, s1)?
            .is_empty()
    );
    let corr = cal_engine.ingest_cascade_receipt(&r2, "main", "entryway", 2, s2)?;
    assert_eq!(corr.len(), 1);
    assert!(matches!(
        corr[0].outcome,
        CorroborationOutcome::Corroborated {
            supporting_clusters: 2,
            alert_eligible: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn bidirectional_corridor_proves_travel_in_either_direction_regardless_of_arrival_order()
-> Result<(), Box<dyn std::error::Error>> {
    let mut topology = SiteTopologyRegistry::new("site:two-way");
    for (sensor, zone) in [("sensor:a", "porch"), ("sensor:b", "yard")] {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: sensor.to_owned(),
            failure_domains: domains(&[sensor]),
            homography: None,
            zones: domains(&[zone]),
        });
    }
    topology.add_transit_corridor(TransitCorridor {
        corridor_id: "corridor:path".to_owned(),
        from_camera: "sensor:a".to_owned(),
        from_zone: "porch".to_owned(),
        to_camera: "sensor:b".to_owned(),
        to_zone: "yard".to_owned(),
        min_transit_ns: 100,
        max_transit_ns: 200,
        bidirectional: true,
    });
    let mut cfg = LiveCorroborationConfig::default_config()?;
    cfg.fusion = cfg.fusion.with_calibration("person", sample_calibration()?);
    let evaluate = |a: BoundedCaptureInterval,
                    b: BoundedCaptureInterval,
                    reverse_arrival,
                    two_way,
                    minimum| {
        let mut topology = topology.clone();
        topology.transit_corridors[0].bidirectional = two_way;
        topology.transit_corridors[0].min_transit_ns = minimum;
        let mut engine = LiveCorroborationEngine::new(topology, cfg.clone())?;
        let a = make_obs("sensor:a", "porch", 1, None, 950_000, a, b"a");
        let b = make_obs("sensor:b", "yard", 2, None, 950_000, b, b"b");
        let [first, second] = if reverse_arrival { [b, a] } else { [a, b] };
        assert!(engine.ingest_observation(first)?.is_empty());
        engine.ingest_observation(second)
    };
    let early = BoundedCaptureInterval::new(0, 10, ClockBasis::AuthenticatedNtp)?;
    let late = BoundedCaptureInterval::new(150, 160, ClockBasis::AuthenticatedNtp)?;
    for (a, b, from, to) in [
        (early, late, "sensor:a", "sensor:b"),
        (late, early, "sensor:b", "sensor:a"),
    ] {
        let decisions = evaluate(a, b, false, true, 100)?;
        assert_eq!(decisions, evaluate(a, b, true, true, 100)?);
        let [decision] = decisions.as_slice() else {
            return Err("expected one transit match".into());
        };
        assert!(matches!(
            &decision.match_mechanism,
            Some(MatchMechanism::TransitCorridor {
                from_camera, to_camera, min_elapsed_ns: 140, max_elapsed_ns: 160, ..
            }) if from_camera == from && to_camera == to
        ));
    }
    assert!(evaluate(late, early, false, false, 100)?.is_empty());
    let straddles_gate = BoundedCaptureInterval::new(95, 110, ClockBasis::AuthenticatedNtp)?;
    assert!(evaluate(straddles_gate, early, true, true, 100)?.is_empty());
    let simultaneous = BoundedCaptureInterval::new(110, 110, ClockBasis::AuthenticatedNtp)?;
    assert!(evaluate(simultaneous, simultaneous, false, true, 0)?.is_empty());
    assert_eq!(
        evaluate(simultaneous, simultaneous, false, false, 0)?.len(),
        1
    );
    Ok(())
}

#[test]
fn homography_event_has_one_identity_for_both_arrival_orders()
-> Result<(), Box<dyn std::error::Error>> {
    let mut topology = SiteTopologyRegistry::new("site:homography-order");
    for (sensor, zone) in [("sensor:a", "path"), ("sensor:b", "entry")] {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: sensor.to_owned(),
            failure_domains: domains(&[sensor]),
            homography: Some(identity_homography(2.0)),
            zones: domains(&[zone]),
        });
    }
    let cfg = LiveCorroborationConfig::default_config()?;
    let mut first = LiveCorroborationEngine::new(topology.clone(), cfg.clone())?;
    let mut reversed = LiveCorroborationEngine::new(topology, cfg)?;
    let time = BoundedCaptureInterval::new(0, 10, ClockBasis::AuthenticatedNtp)?;
    let a = make_obs("sensor:a", "path", 1, Some([1.0, 2.0]), 950_000, time, b"a");
    let b = make_obs(
        "sensor:b",
        "entry",
        2,
        Some([2.0, 2.0]),
        950_000,
        time,
        b"b",
    );
    assert!(first.ingest_observation(a.clone())?.is_empty());
    let expected = first.ingest_observation(b.clone())?;
    assert_eq!(expected.len(), 1);
    assert!(reversed.ingest_observation(b)?.is_empty());
    assert_eq!(reversed.ingest_observation(a)?, expected);
    Ok(())
}

fn continuing_engine() -> Result<LiveCorroborationEngine, Box<dyn std::error::Error>> {
    let mut topology = SiteTopologyRegistry::new("site:continuing-incidents");
    for (sensor, domain) in [("sensor:cam-a", "power:a"), ("sensor:cam-b", "power:b")] {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: sensor.to_owned(),
            failure_domains: domains(&[domain]),
            homography: Some(identity_homography(5.0)),
            zones: domains(&["yard"]),
        });
    }
    let mut config = LiveCorroborationConfig::default_config()?;
    config.fusion = config
        .fusion
        .with_calibration("person", sample_calibration()?);
    Ok(LiveCorroborationEngine::new(topology, config)?)
}

fn continuing_observation(
    sensor: &str,
    track: u64,
    time: i128,
) -> Result<LiveObservation, Box<dyn std::error::Error>> {
    Ok(make_obs(
        sensor,
        "yard",
        track,
        Some([10.0 + time as f64 / 10_000.0, 10.0]),
        950_000,
        BoundedCaptureInterval::new(time, time, ClockBasis::AuthenticatedNtp)?,
        format!("{sensor}:{track}:{time}").as_bytes(),
    ))
}

fn scoped(
    engine: &mut LiveCorroborationEngine,
    observation: LiveObservation,
) -> Result<Vec<LiveCorroborationDecision>, LiveCorroborateError> {
    let scope = ContentDigest::sha256(observation.sensor_id.as_bytes());
    engine.ingest_tracked_observation(observation, scope)
}

#[test]
fn continuing_tracks_append_verified_revisions_without_recounting_history()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = continuing_engine()?;
    assert!(scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 1)?)?.is_empty());
    let initial = scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 1)?)?;
    let first = initial[0].outcome.event().ok_or("missing genesis")?.clone();
    assert_eq!(first.state, EventState::Corroborated);
    let original_bytes = first.to_revision_bytes()?;
    let mut chain = vec![first.clone()];
    for time in 2..=4 {
        for (sensor, track) in [("sensor:cam-a", 1), ("sensor:cam-b", 7)] {
            let decisions = scoped(&mut engine, continuing_observation(sensor, track, time)?)?;
            assert_eq!(
                decisions.len(),
                1,
                "old frame pairs must not flood new revisions"
            );
            let event = decisions[0]
                .outcome
                .event()
                .ok_or("missing revision")?
                .clone();
            assert_eq!(event.event_id, first.event_id);
            assert_eq!(event.revision, chain.len() as u64 + 1);
            assert_eq!(
                event.supersedes,
                chain.last().map(fss_core::EventHypothesis::revision_digest)
            );
            assert_eq!(event.evidence.iter().filter(|e| e.supports).count(), 2);
            chain.push(event);
        }
    }
    fss_core::EventHypothesis::verify_chain(&chain)?;
    assert_eq!(
        first.to_revision_bytes()?,
        original_bytes,
        "published genesis is immutable"
    );
    assert_eq!(engine.incidents.len(), 1);
    Ok(())
}

#[test]
fn continuing_incident_holds_when_independence_is_lost_then_recovers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = continuing_engine()?;
    let first_a = continuing_observation("sensor:cam-a", 1, 1)?;
    scoped(&mut engine, first_a.clone())?;
    let first = scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 1)?)?;
    let mut chain = vec![first[0].outcome.event().ok_or("missing first")?.clone()];
    let mut duplicated_source = continuing_observation("sensor:cam-b", 7, 2)?;
    duplicated_source.source_capsule_digest = first_a.source_capsule_digest;
    let held = scoped(&mut engine, duplicated_source)?;
    assert!(matches!(
        &held[0].outcome,
        CorroborationOutcome::SharedFailureDomainHeld { .. }
    ));
    chain.push(held[0].outcome.event().ok_or("missing hold")?.clone());
    assert_eq!(chain[1].state, EventState::Indeterminate);
    assert_eq!(chain[1].event_id, chain[0].event_id);
    let recovered = scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 3)?)?;
    chain.push(
        recovered[0]
            .outcome
            .event()
            .ok_or("missing recovery")?
            .clone(),
    );
    assert_eq!(chain[2].state, EventState::Corroborated);
    fss_core::EventHypothesis::verify_chain(&chain)?;
    Ok(())
}

#[test]
fn tracked_replays_distinct_people_and_generation_changes_cannot_alias()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = continuing_engine()?;
    scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 1)?)?;
    let b = continuing_observation("sensor:cam-b", 7, 1)?;
    let first = scoped(&mut engine, b.clone())?;
    let genesis = first[0].outcome.event().ok_or("missing first")?.clone();
    let mut altered_receipt = b;
    altered_receipt.cascade_receipt_digest =
        ContentDigest::sha256(b"same source, reexecuted model");
    altered_receipt.score_ppm = 850_000;
    assert!(scoped(&mut engine, altered_receipt)?.is_empty());
    assert!(scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 0)?)?.is_empty());
    let different_person = scoped(&mut engine, continuing_observation("sensor:cam-a", 2, 2)?)?;
    let separate = different_person[0]
        .outcome
        .event()
        .ok_or("missing separate person")?;
    assert_ne!(separate.event_id, genesis.event_id);
    assert_eq!(separate.revision, 1);

    let changed = engine.ingest_tracked_observation(
        continuing_observation("sensor:cam-a", 1, 3)?,
        ContentDigest::sha256(b"sensor:cam-a:stream-generation-2"),
    )?;
    let reset = changed[0].outcome.event().ok_or("missing reset")?;
    assert_ne!(reset.event_id, genesis.event_id);
    assert_eq!(reset.revision, 1);
    assert_eq!(reset.supersedes, None);
    engine.invalidate_observations("sensor:cam-a")?;
    assert_eq!(engine.incidents.len(), 0);

    let mut cold = continuing_engine()?;
    scoped(&mut cold, continuing_observation("sensor:cam-a", 1, 1)?)?;
    let replay = scoped(&mut cold, continuing_observation("sensor:cam-b", 7, 1)?)?;
    assert_eq!(replay[0].outcome.event().ok_or("missing replay")?, &genesis);
    let mut restarted = continuing_engine()?;
    scoped(
        &mut restarted,
        continuing_observation("sensor:cam-a", 1, 50)?,
    )?;
    let fresh = scoped(
        &mut restarted,
        continuing_observation("sensor:cam-b", 7, 50)?,
    )?;
    assert_ne!(
        fresh[0].outcome.event().ok_or("missing restart")?.event_id,
        genesis.event_id
    );
    Ok(())
}

#[test]
fn continuing_incidents_expire_and_segment_at_verified_lineage_bound()
-> Result<(), Box<dyn std::error::Error>> {
    use fss_core::event::MAX_LINEAGE_DEPTH;
    let mut engine = continuing_engine()?;
    let mut config = engine.config().clone();
    config.fusion.policy.look_penalty_per_doubling = 100_000;
    engine = LiveCorroborationEngine::new(engine.topology().clone(), config)?;
    scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 1)?)?;
    let initial = scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 1)?)?;
    let first = initial[0].outcome.event().ok_or("missing first")?.clone();
    let mut last = first.clone();
    for time in 2..=MAX_LINEAGE_DEPTH {
        let updates = scoped(
            &mut engine,
            continuing_observation("sensor:cam-a", 1, time as i128)?,
        )?;
        last = updates[0].outcome.event().ok_or("missing update")?.clone();
    }
    assert_eq!(last.event_id, first.event_id);
    assert_eq!(last.revision, MAX_LINEAGE_DEPTH as u64);
    assert_eq!(first.state, EventState::Corroborated);
    assert_eq!(last.state, EventState::Indeterminate);
    let next = scoped(
        &mut engine,
        continuing_observation("sensor:cam-a", 1, MAX_LINEAGE_DEPTH as i128 + 1)?,
    )?;
    let segment = next[0].outcome.event().ok_or("missing next segment")?;
    assert_ne!(segment.event_id, first.event_id);
    assert_eq!(segment.revision, 1);
    assert_eq!(segment.supersedes, None);
    assert_eq!(
        segment.state,
        EventState::Indeterminate,
        "a new segment must preserve the accumulated sequential look penalty"
    );
    assert!(segment.evidence.iter().any(|e| {
        e.digest == last.revision_digest()
            && !e.supports
            && e.relation == fss_core::EvidenceEdgeRelation::DerivedFrom
    }));
    assert_eq!(segment.evidence.iter().filter(|e| e.supports).count(), 2);
    fss_core::EventHypothesis::verify_chain(std::slice::from_ref(segment))?;
    engine.advance_watermark(i128::from(DEFAULT_WINDOW_RETENTION_NS) + 1000);
    assert_eq!(engine.incidents.len(), 0);
    assert_eq!(engine.window_len(), 0);
    Ok(())
}

#[test]
fn active_incident_table_has_a_hard_capacity() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = continuing_engine()?;
    scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 1)?)?;
    for track in 1..=(MAX_RETAINED_INCIDENTS as u64 + 8) {
        scoped(
            &mut engine,
            continuing_observation("sensor:cam-a", track, i128::from(track))?,
        )?;
        assert!(engine.incidents.len() <= MAX_RETAINED_INCIDENTS);
    }
    assert_eq!(engine.incidents.len(), MAX_RETAINED_INCIDENTS);
    Ok(())
}

#[test]
fn current_weak_counterpart_cannot_be_replaced_by_an_old_high_score()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = continuing_engine()?;
    scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 1)?)?;
    let initial = scoped(&mut engine, continuing_observation("sensor:cam-b", 7, 1)?)?;
    let first = initial[0].outcome.event().ok_or("missing first")?.clone();
    assert_eq!(first.state, EventState::Corroborated);
    let mut weak = continuing_observation("sensor:cam-b", 7, 2)?;
    weak.score_ppm = 1;
    let held = scoped(&mut engine, weak)?;
    let hold = held[0].outcome.event().ok_or("missing hold")?.clone();
    assert_eq!(hold.state, EventState::Indeterminate);
    let updates = scoped(&mut engine, continuing_observation("sensor:cam-a", 1, 3)?)?;
    assert_eq!(
        updates.len(),
        1,
        "the historical high-score counterpart must not emit another event"
    );
    let latest = updates[0]
        .outcome
        .event()
        .ok_or("missing current hold")?
        .clone();
    assert_eq!(latest.state, EventState::Indeterminate);
    assert_eq!(latest.event_id, first.event_id);
    assert_eq!(
        committed_reference_policy_action(&latest),
        ReferencePolicyAction::Hold
    );
    fss_core::EventHypothesis::verify_chain(&[first, hold, latest])?;
    Ok(())
}
