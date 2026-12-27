#![forbid(unsafe_code)]
//! Source identity and timing invariants at the real cascade-to-fusion boundary.

use std::collections::BTreeMap;

use fss_core::StreamId;
use fss_pack::MediaCodec;
use fss_reference::ingest::live_corroborate::ClockAnomaly;
use fss_reference::ingest::model_pool::{
    CameraPriorityTier, FramePixelInput, ModelDetectionSummary, Stage1Telemetry,
};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn manifest() -> TestResult<SiteManifest> {
    Ok(SiteManifest::parse_json(
        r#"{
          "schema":"fss.site_manifest.v1", "site_id":"perception-source-test",
          "cameras":[
            {"sensor_id":"sensor:a", "adapter":"synthetic", "endpoint":"synthetic://a",
             "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:a"]},
            {"sensor_id":"sensor:b", "adapter":"synthetic", "endpoint":"synthetic://b",
             "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:b"]}
          ],
          "topology":{"shared_zones":[
            {"zone_id":"entry", "cameras":["sensor:a","sensor:b"],
             "max_separation_ns":5000000000}
          ]}
        }"#,
    )?)
}

fn engine() -> TestResult<PerceptionEngine> {
    let manifest = manifest()?;
    let mut engine = PerceptionEngine::new(&manifest, PerceptionConfig::default())?;
    let bindings = manifest
        .cameras
        .iter()
        .map(|camera| (camera.sensor_id.clone(), MaskBinding::NoPolicy))
        .collect();
    engine.synchronize_privacy(&bindings)?;
    Ok(engine)
}

fn frame(sensor: &str, sequence: u64) -> TestResult<CameraFrame> {
    let encoded_payload = format!("synthetic-source:{sensor}:{sequence}").into_bytes();
    Ok(CameraFrame {
        sensor_id: SensorId::parse(sensor)?,
        stream_generation: 1,
        stream_id: StreamId::parse(format!("stream:{sensor}:1"))?,
        sequence,
        media_pts_ns: i128::from(sequence) * 100_000_000,
        host_receive_ns: 50_000_000_000 + i128::from(sequence) * 100_000_000,
        rtt_jitter_ns: 2_000_000,
        node_clock_uncertainty_ns: 1_000_000,
        codec: MediaCodec::Mjpeg,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        source_digest: ContentDigest::sha256(&encoded_payload),
        encoded_payload,
        pixels: FramePixelInput::Luma {
            pixels: vec![80; 32 * 32],
        },
        zone_id: "entry".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

// Scripted model output exercises the same private integration boundary as live
// inference without claiming a trained detector or a physical-camera measurement.
fn receipt(frame: &CameraFrame, detections: usize) -> CascadeFrameReceipt {
    CascadeFrameReceipt {
        stream_order: 0,
        frame_sequence: frame.sequence,
        sensor_id: frame.sensor_id.clone(),
        source_digest: frame.source_digest,
        is_keyframe: frame.is_keyframe,
        priority: CameraPriorityTier::HighConsequenceZone,
        model_id: "model:scripted-detector".to_owned(),
        package_digest: ContentDigest::sha256(b"scripted-package"),
        model_generation: "generation:1".to_owned(),
        execution_profile_digest: ContentDigest::sha256(b"scripted-profile"),
        stage_decision: StageDecision::MotionTriggered,
        stage1: Stage1Telemetry {
            foreground_pixels: 64,
            foreground_box_count: 1,
            osd_ignore_regions_digest: ContentDigest::sha256(b"no-ignore-regions"),
            osd_ignore_region_count: 0,
            health_findings_count: 0,
            work_units: 1024,
        },
        detections: (0..detections)
            .map(|index| ModelDetectionSummary {
                class_index: 0,
                label: "person".to_owned(),
                score_bits: 0.95_f32.to_bits(),
                bounds: [index as u32 * 256, 0, (index as u32 + 1) * 256, 8 * 256],
            })
            .collect(),
        activity_score_bits: None,
        inference_output_digest: Some(ContentDigest::sha256(b"scripted-inference")),
        executed_macs: 100,
        unsampled_gap_recorded: false,
        unsampled_reason: None,
        decline_receipt: None,
        work_units_spent: 1024,
        absence_certifiable: false,
        effects_authorized: false,
        receipt_digest: ContentDigest::sha256(&frame.sequence.to_le_bytes()),
    }
}

#[test]
fn detector_frames_contribute_one_clock_sample_regardless_of_detection_count() -> TestResult {
    let mut engine = engine()?;
    for (sequence, count) in [(1, 3), (2, 1), (3, 2)] {
        let frame = frame("sensor:a", sequence)?;
        engine.ingest_frame_receipt(&receipt(&frame, count), &frame, true, None)?;
        let clock = engine
            .corroborator
            .clock_estimator("sensor:a")
            .ok_or("clock")?;
        assert_eq!(clock.sample_count(), sequence as usize);
        assert!(
            clock.anomalies().is_empty(),
            "inference must not invent clock reversals"
        );
    }
    Ok(())
}

#[test]
fn repeated_objects_keep_distinct_stable_ids_through_cross_camera_publication() -> TestResult {
    let mut engine = engine()?;
    for (sequence, count) in [(1, 3), (2, 2)] {
        let frame = frame("sensor:a", sequence)?;
        assert!(
            engine
                .ingest_frame_receipt(&receipt(&frame, count), &frame, true, None)?
                .is_empty()
        );
    }
    let other = frame("sensor:b", 2)?;
    let decisions = engine.ingest_frame_receipt(&receipt(&other, 1), &other, true, None)?;
    assert_eq!(decisions.len(), 3);
    let mut tracks = BTreeMap::new();
    for decision in decisions {
        let event = decision.outcome.event().ok_or("missing event")?;
        for track in &event.track_ids {
            if track.starts_with("sensor:a:") {
                *tracks.entry(track.clone()).or_insert(0) += 1;
            }
        }
        assert!(
            event
                .evidence
                .iter()
                .any(|edge| edge.capsule_digest == Some(other.source_digest))
        );
        assert!(
            matches!(
                decision.outcome,
                CorroborationOutcome::InsufficientEvidenceHeld { .. }
            ),
            "uncalibrated detections cannot acquire alert authority"
        );
    }
    // Three distinct objects; repeated frames of one track are one current counterpart.
    assert_eq!(tracks.len(), 3);
    assert_eq!(tracks.get("sensor:a:1"), Some(&1));
    assert_eq!(tracks.get("sensor:a:2"), Some(&1));
    assert_eq!(tracks.get("sensor:a:3"), Some(&1));
    Ok(())
}

#[test]
fn identity_exhaustion_refuses_before_publishing_a_partial_detection_frame() -> TestResult {
    let mut engine = engine()?;
    engine.next_track_id = u64::MAX - 1;
    let frame = frame("sensor:a", 1)?;
    assert!(matches!(
        engine.ingest_frame_receipt(&receipt(&frame, 2), &frame, true, None),
        Err(DaemonError::Corroborate(
            LiveCorroborateError::ArithmeticOverflow
        ))
    ));
    assert_eq!(engine.corroborator.window_len(), 0);
    assert_eq!(engine.next_track_id, u64::MAX - 1);
    Ok(())
}

#[test]
fn skipped_frames_calibrate_time_and_real_clock_reversals_remain_visible() -> TestResult {
    let mut engine = engine()?;
    let first = frame("sensor:a", 2)?;
    let mut skipped = receipt(&first, 0);
    skipped.stage_decision = StageDecision::QuiescentSkipped;
    assert!(
        engine
            .ingest_frame_receipt(&skipped, &first, true, None)?
            .is_empty()
    );
    assert_eq!(engine.corroborator.window_len(), 0);
    // A fresh source sequence contains the real raw-clock regression. A replayed old
    // sequence is stale source evidence and is covered separately below.
    let mut reversed = frame("sensor:a", 3)?;
    let old_time = frame("sensor:a", 1)?;
    reversed.media_pts_ns = old_time.media_pts_ns;
    reversed.host_receive_ns = old_time.host_receive_ns;
    engine.ingest_frame_receipt(&receipt(&reversed, 1), &reversed, true, None)?;
    let clock = engine
        .corroborator
        .clock_estimator("sensor:a")
        .ok_or("clock")?;
    assert_eq!(clock.sample_count(), 2);
    assert!(
        clock
            .anomalies()
            .iter()
            .any(|item| matches!(item, ClockAnomaly::NonMonotonicMediaPts { .. }))
    );
    assert!(
        clock
            .anomalies()
            .iter()
            .any(|item| matches!(item, ClockAnomaly::NonMonotonicHostReceive { .. }))
    );
    Ok(())
}

#[test]
fn forced_probe_retains_real_source_identity_without_adding_clock_evidence() -> TestResult {
    let mut engine = engine()?;
    let mut control = self::engine()?;
    let mut source = frame("sensor:a", 7)?;
    source.is_keyframe = false;
    let source = Arc::new(source);
    engine
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("live receipt")?;
    control
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("control receipt")?;
    let before = engine.corroborator.clock_receipt("sensor:a")?;
    let probe = engine
        .probe_frames(&[Arc::clone(&source)])?
        .ok_or("probe receipt")?;
    assert_eq!(probe.batch_receipt.frames.len(), 1);
    let result = &probe.batch_receipt.frames[0];
    assert_eq!(result.frame_sequence, source.sequence);
    assert_eq!(result.source_digest, source.source_digest);
    assert!(
        !result.is_keyframe,
        "a detector probe cannot make a source frame random-access"
    );
    assert!(result.stage_decision.ran_ml_inference());
    assert_eq!(engine.corroborator.clock_receipt("sensor:a")?, before);
    assert_eq!(engine.pool_metrics().loads, 1);
    assert!(probe.privacy_receipts.is_empty());
    assert_eq!(probe.receipt_digest, probe.batch_receipt.batch_digest);
    assert!(probe.privacy_receipt_bytes()?.is_none());
    assert!(probe.decisions.is_empty());
    assert_eq!(engine.next_track_id, 1);
    let mut next = frame("sensor:a", 8)?;
    next.is_keyframe = false;
    let next = Arc::new(next);
    let after_probe = engine
        .process_frames(&[Arc::clone(&next)])?
        .ok_or("next receipt")?;
    let without_probe = control.process_frames(&[next])?.ok_or("control next")?;
    assert_eq!(
        after_probe.batch_receipt.frames[0].stage_decision,
        without_probe.batch_receipt.frames[0].stage_decision
    );
    assert_eq!(
        after_probe.batch_receipt.frames[0].stage1,
        without_probe.batch_receipt.frames[0].stage1
    );
    Ok(())
}

#[test]
fn stale_and_forced_detections_do_not_change_live_motion_clock_or_window() -> TestResult {
    let mut engine = engine()?;
    let source = frame("sensor:a", 2)?;
    engine.ingest_frame_receipt(&receipt(&source, 1), &source, true, None)?;
    let before = engine.corroborator.clock_receipt("sensor:a")?;
    let next_id = engine.next_track_id;
    let old = frame("sensor:a", 1)?;
    for (source, live) in [(&source, true), (&old, true), (&old, false)] {
        assert!(
            engine
                .ingest_frame_receipt(&receipt(source, 2), source, live, None)?
                .is_empty()
        );
    }
    assert_eq!(engine.corroborator.clock_receipt("sensor:a")?, before);
    assert_eq!(engine.corroborator.window_len(), 1);
    assert_eq!(engine.next_track_id, next_id);
    let fresh = frame("sensor:a", 3)?;
    engine.ingest_frame_receipt(&receipt(&fresh, 1), &fresh, true, None)?;
    assert_eq!(engine.next_track_id, next_id);
    Ok(())
}

#[test]
fn generation_and_clock_resets_remove_only_the_affected_camera_observations() -> TestResult {
    let mut engine = engine()?;
    let a = frame("sensor:a", 1)?;
    let b = frame("sensor:b", 1)?;
    engine.ingest_frame_receipt(&receipt(&a, 1), &a, true, None)?;
    engine.ingest_frame_receipt(&receipt(&b, 1), &b, true, None)?;
    assert_eq!(engine.corroborator.window_len(), 2);
    let b_clock = engine.corroborator.clock_receipt("sensor:b")?;
    let mut restarted = frame("sensor:a", 1)?;
    restarted.stream_generation = 2;
    restarted.stream_id = StreamId::parse("stream:sensor:a:2")?;
    engine.ingest_frame_receipt(&receipt(&restarted, 1), &restarted, true, None)?;
    assert_eq!(engine.corroborator.window_len(), 2);
    assert_eq!(engine.corroborator.clock_receipt("sensor:b")?, b_clock);
    assert_eq!(
        engine.corroborator.clock_receipt("sensor:a")?.sample_count,
        1
    );
    let mut regressed = frame("sensor:a", 2)?;
    regressed.stream_generation = 2;
    regressed.stream_id = restarted.stream_id.clone();
    regressed.media_pts_ns = restarted.media_pts_ns - 100_000_000;
    regressed.host_receive_ns = restarted.host_receive_ns - 100_000_000;
    engine.ingest_frame_receipt(&receipt(&regressed, 1), &regressed, true, None)?;
    assert_eq!(engine.corroborator.window_len(), 2);
    let clock = engine.corroborator.clock_receipt("sensor:a")?;
    assert_eq!(clock.sample_count, 2);
    assert!(
        clock
            .anomalies
            .iter()
            .any(|a| matches!(a, ClockAnomaly::NonMonotonicMediaPts { .. }))
    );
    assert!(
        clock
            .anomalies
            .iter()
            .any(|a| matches!(a, ClockAnomaly::NonMonotonicHostReceive { .. }))
    );
    assert_eq!(engine.next_track_id, 5);
    Ok(())
}

#[test]
fn malformed_frame_rolls_back_clock_window_ids_and_other_class_updates() -> TestResult {
    let mut engine = engine()?;
    let first = frame("sensor:a", 1)?;
    engine.ingest_frame_receipt(&receipt(&first, 1), &first, true, None)?;
    let clock = engine.corroborator.clock_receipt("sensor:a")?;
    let next_id = engine.next_track_id;
    let second = frame("sensor:a", 2)?;
    let mut bad = receipt(&second, 2);
    bad.detections[1].class_index = 1;
    bad.detections[1].label = "car".to_owned();
    bad.detections[1].bounds[2] = bad.detections[1].bounds[0];
    assert!(
        engine
            .ingest_frame_receipt(&bad, &second, true, None)
            .is_err()
    );
    assert_eq!(engine.corroborator.clock_receipt("sensor:a")?, clock);
    assert_eq!(engine.corroborator.window_len(), 1);
    assert_eq!(engine.next_track_id, next_id);
    bad = receipt(&second, 1);
    bad.source_digest = ContentDigest::sha256(b"wrong-source");
    assert!(
        engine
            .ingest_frame_receipt(&bad, &second, true, None)
            .is_err()
    );
    assert_eq!(engine.corroborator.clock_receipt("sensor:a")?, clock);
    engine.ingest_frame_receipt(&receipt(&second, 1), &second, true, None)?;
    assert_eq!(engine.next_track_id, next_id);
    Ok(())
}

#[test]
fn duplicate_epoch_sources_are_refused_before_stage_one_state_changes() -> TestResult {
    let mut engine = engine()?;
    let mut control = self::engine()?;
    let source = Arc::new(frame("sensor:a", 1)?);
    assert!(matches!(
        engine.process_frames(&[Arc::clone(&source), Arc::clone(&source)]),
        Err(DaemonError::ModelPool(
            ModelPoolError::DuplicateFrame { .. }
        ))
    ));
    assert_eq!(engine.corroborator.window_len(), 0);
    assert_eq!(engine.next_track_id, 1);
    assert_eq!(
        engine
            .corroborator
            .clock_estimator("sensor:a")
            .ok_or("clock")?
            .sample_count(),
        0
    );
    let admitted = engine
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("live")?;
    let expected = control.process_frames(&[source])?.ok_or("control")?;
    assert_eq!(
        admitted.batch_receipt.frames[0].stage1,
        expected.batch_receipt.frames[0].stage1
    );
    assert_eq!(
        admitted.batch_receipt.frames[0].stage_decision,
        expected.batch_receipt.frames[0].stage_decision
    );
    Ok(())
}

#[test]
fn canonical_long_stream_ids_reach_the_live_observation_window() -> TestResult {
    let mut engine = engine()?;
    let mut source = frame("sensor:a", 1)?;
    let stream = format!("stream:{}:1", "camera".repeat(12));
    assert!(stream.len() > 64);
    source.stream_id = StreamId::parse(&stream)?;
    engine.ingest_frame_receipt(&receipt(&source, 1), &source, true, None)?;
    assert_eq!(engine.corroborator.window_len(), 1);
    assert_eq!(source.stream_id.as_str(), stream);
    assert_eq!(engine.next_track_id, 2);
    Ok(())
}

#[test]
fn continuous_live_sampling_retains_recipe_and_probe_does_not_consume_motion_hold() -> TestResult {
    let manifest = manifest()?;
    let config = PerceptionConfig {
        motion_sampling_policy: MotionSamplingPolicy::ContinuousV1,
        sentinel_interval_frames: 3,
        ..PerceptionConfig::default()
    };
    let mut engine = PerceptionEngine::new(&manifest, config)?;
    engine.synchronize_privacy(
        &manifest
            .cameras
            .iter()
            .map(|cam| (cam.sensor_id.clone(), MaskBinding::NoPolicy))
            .collect(),
    )?;
    for sequence in 1..=8 {
        let mut source = frame("sensor:a", sequence)?;
        source.is_keyframe = false;
        if sequence == 2 {
            let FramePixelInput::Luma { pixels } = &mut source.pixels else {
                return Err("luma fixture".into());
            };
            for row in 12..20 {
                pixels[row * 32 + 12..row * 32 + 20].fill(220);
            }
        }
        let source = Arc::new(source);
        let outcome = engine
            .process_frames(&[Arc::clone(&source)])?
            .ok_or("live epoch")?;
        let expected = match sequence {
            1 | 7 => StageDecision::SentinelSweep,
            2..=4 => StageDecision::MotionTriggered,
            _ => StageDecision::QuiescentSkipped,
        };
        assert_eq!(
            outcome.batch_receipt.frames[0].stage_decision, expected,
            "sequence {sequence}"
        );
        let sampling = outcome.sampling_receipt.as_ref().ok_or("sampling recipe")?;
        assert_eq!(sampling.policy, MotionSamplingPolicy::ContinuousV1);
        assert_eq!(
            sampling.base_receipt_digest,
            outcome.batch_receipt.batch_digest
        );
        assert!(!sampling.forced_probe);
        assert!(outcome.privacy_receipt_bytes()?.is_none());
        let retained = outcome.retained_privacy_objects()?;
        assert_eq!(
            retained,
            vec![(outcome.receipt_digest, sampling.to_bytes())]
        );
        let mut tampered = outcome.clone();
        tampered
            .sampling_receipt
            .as_mut()
            .ok_or("sampling recipe")?
            .sentinel_interval_frames += 1;
        assert!(tampered.retained_privacy_objects().is_err());
        if sequence == 3 {
            let probe = engine.probe_frames(&[source])?.ok_or("probe epoch")?;
            assert!(
                probe
                    .sampling_receipt
                    .as_ref()
                    .ok_or("probe sampling recipe")?
                    .forced_probe
            );
            assert!(
                probe.batch_receipt.frames[0]
                    .stage_decision
                    .ran_ml_inference()
            );
            assert!(probe.decisions.is_empty());
            probe.retained_privacy_objects()?;
        }
    }
    Ok(())
}

#[test]
fn continuous_sampling_masks_private_motion_before_gate_and_retains_the_full_receipt_chain()
-> TestResult {
    use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};
    let manifest = manifest()?;
    let mut engine = PerceptionEngine::new(
        &manifest,
        PerceptionConfig {
            motion_sampling_policy: MotionSamplingPolicy::ContinuousV1,
            ..PerceptionConfig::default()
        },
    )?;
    let sensor = SensorId::parse("sensor:a")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 32]])?;
    let mut bindings = manifest
        .cameras
        .iter()
        .map(|cam| (cam.sensor_id.clone(), MaskBinding::NoPolicy))
        .collect::<BTreeMap<_, _>>();
    bindings.insert(
        sensor,
        MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy.digest(),
            policy,
            generation: 1,
        })),
    );
    engine.synchronize_privacy(&bindings)?;
    for sequence in 1..=2 {
        let mut source = frame("sensor:a", sequence)?;
        source.is_keyframe = false;
        if sequence == 2 {
            let FramePixelInput::Luma { pixels } = &mut source.pixels else {
                return Err("luma fixture".into());
            };
            for row in 0..32 {
                pixels[row * 32..row * 32 + 16].fill(240);
            }
        }
        let original = source.pixels.as_bytes().to_vec();
        let source = Arc::new(source);
        let outcome = engine
            .process_frames(&[Arc::clone(&source)])?
            .ok_or("masked epoch")?;
        assert_eq!(source.pixels.as_bytes(), original);
        assert_eq!(outcome.batch_receipt.frames[0].stage1.foreground_pixels, 0);
        if sequence == 2 {
            assert_eq!(
                outcome.batch_receipt.frames[0].stage_decision,
                StageDecision::QuiescentSkipped
            );
        }
        let privacy = outcome.privacy_receipt_bytes()?.ok_or("privacy epoch")?;
        assert_eq!(
            outcome
                .sampling_receipt
                .as_ref()
                .ok_or("sampling recipe")?
                .base_receipt_digest,
            ContentDigest::sha256(&privacy)
        );
        let objects = outcome.retained_privacy_objects()?;
        assert_eq!(objects.len(), 5);
        for (digest, bytes) in objects {
            assert_eq!(digest, ContentDigest::sha256(&bytes));
        }
    }
    Ok(())
}

#[path = "privacy_tests.rs"]
mod privacy_tests;

#[path = "calibration_fixture.rs"]
mod calibration_fixture;
#[path = "calibration_tests.rs"]
mod calibration_tests;

#[test]
fn tracked_frame_updates_keep_one_incident_until_source_or_model_changes() -> TestResult {
    let mut engine = engine()?;
    let a = frame("sensor:a", 1)?;
    let b = frame("sensor:b", 1)?;
    assert!(
        engine
            .ingest_frame_receipt(&receipt(&a, 1), &a, true, None)?
            .is_empty()
    );
    let initial = engine.ingest_frame_receipt(&receipt(&b, 1), &b, true, None)?;
    let first = initial[0]
        .outcome
        .event()
        .ok_or("missing initial incident")?
        .clone();
    assert_eq!(first.state, fss_core::EventState::Indeterminate);
    let mut chain = vec![first.clone()];
    for sensor in ["sensor:a", "sensor:b"] {
        let next = frame(sensor, 2)?;
        let updates = engine.ingest_frame_receipt(&receipt(&next, 1), &next, true, None)?;
        assert_eq!(updates.len(), 1);
        let event = updates[0]
            .outcome
            .event()
            .ok_or("missing continuing incident")?
            .clone();
        assert_eq!(event.event_id, first.event_id);
        assert_eq!(event.revision, chain.len() as u64 + 1);
        assert_eq!(
            event.supersedes,
            chain.last().map(fss_core::EventHypothesis::revision_digest)
        );
        chain.push(event);
        assert!(
            engine
                .ingest_frame_receipt(&receipt(&next, 1), &next, true, None)?
                .is_empty()
        );
    }
    fss_core::EventHypothesis::verify_chain(&chain)?;
    let next = frame("sensor:a", 3)?;
    let mut changed_model = receipt(&next, 1);
    changed_model.package_digest = ContentDigest::sha256(b"replacement detector");
    let changed = engine.ingest_frame_receipt(&changed_model, &next, true, None)?;
    let new_model_event = changed[0].outcome.event().ok_or("missing model reset")?;
    assert_ne!(new_model_event.event_id, first.event_id);
    assert_eq!(new_model_event.revision, 1);
    assert_eq!(new_model_event.supersedes, None);

    let mut restarted = frame("sensor:b", 1)?;
    restarted.stream_generation = 2;
    restarted.stream_id = StreamId::parse("stream:sensor:b:2")?;
    let changed = engine.ingest_frame_receipt(&receipt(&restarted, 1), &restarted, true, None)?;
    let new_stream_event = changed[0].outcome.event().ok_or("missing stream reset")?;
    assert_ne!(new_stream_event.event_id, first.event_id);
    assert_ne!(new_stream_event.event_id, new_model_event.event_id);
    assert_eq!(new_stream_event.revision, 1);
    Ok(())
}
