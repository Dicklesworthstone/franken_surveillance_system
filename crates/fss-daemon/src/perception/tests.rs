#![forbid(unsafe_code)]
//! Source identity and timing invariants at the real cascade-to-fusion boundary.

use std::collections::BTreeSet;

use fss_core::StreamId;
use fss_pack::MediaCodec;
use fss_reference::ingest::live_corroborate::ClockAnomaly;
use fss_reference::ingest::model_pool::{
    CameraPriorityTier, FramePixelInput, ModelDetectionSummary, Stage1Telemetry,
};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn engine() -> TestResult<PerceptionEngine> {
    let manifest = SiteManifest::parse_json(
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
    )?;
    Ok(PerceptionEngine::new(
        &manifest,
        PerceptionConfig::default(),
    )?)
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
        engine.ingest_frame_receipt(&receipt(&frame, count), &frame, true)?;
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
fn multi_object_frames_keep_distinct_ids_through_cross_camera_event_publication() -> TestResult {
    let mut engine = engine()?;
    for (sequence, count) in [(1, 3), (2, 2)] {
        let frame = frame("sensor:a", sequence)?;
        assert!(
            engine
                .ingest_frame_receipt(&receipt(&frame, count), &frame, true)?
                .is_empty()
        );
    }
    let other = frame("sensor:b", 2)?;
    let decisions = engine.ingest_frame_receipt(&receipt(&other, 1), &other, true)?;
    assert_eq!(decisions.len(), 5);
    let mut tracks = BTreeSet::new();
    for decision in decisions {
        let event = decision.outcome.event().ok_or("missing event")?;
        for track in &event.track_ids {
            if track.starts_with("sensor:a:") {
                assert!(
                    tracks.insert(track.clone()),
                    "unrelated source detections reused {track}"
                );
            }
        }
        assert!(
            matches!(
                decision.outcome,
                CorroborationOutcome::InsufficientEvidenceHeld { .. }
            ),
            "uncalibrated detections cannot acquire alert authority"
        );
    }
    assert_eq!(tracks.len(), 5);
    Ok(())
}

#[test]
fn identity_exhaustion_refuses_before_publishing_a_partial_detection_frame() -> TestResult {
    let mut engine = engine()?;
    engine.next_track_id = u64::MAX - 1;
    let frame = frame("sensor:a", 1)?;
    assert!(matches!(
        engine.ingest_frame_receipt(&receipt(&frame, 2), &frame, true),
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
            .ingest_frame_receipt(&skipped, &first, true)?
            .is_empty()
    );
    assert_eq!(engine.corroborator.window_len(), 0);
    let reversed = frame("sensor:a", 1)?;
    engine.ingest_frame_receipt(&receipt(&reversed, 1), &reversed, true)?;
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
    let mut source = frame("sensor:a", 7)?;
    source.is_keyframe = false;
    let source = Arc::new(source);
    engine
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("live receipt")?;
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
    Ok(())
}

#[test]
fn buffered_probe_bound_contains_receive_and_estimator_uncertainty_without_mutation() -> TestResult
{
    let mut engine = engine()?;
    let source = frame("sensor:a", 1)?;
    let sample = ClockObservationSample {
        media_pts_ns: source.media_pts_ns,
        host_receive_ns: source.host_receive_ns,
        rtt_jitter_ns: source.rtt_jitter_ns,
        node_clock_uncertainty_ns: source.node_clock_uncertainty_ns,
    };
    let initial = engine.buffered_capture_interval(sample, "sensor:a")?;
    assert_eq!(initial.earliest_ns, source.host_receive_ns - 3_000_000);
    assert_eq!(initial.latest_ns, source.host_receive_ns + 1_000_000);
    assert_eq!(
        engine
            .corroborator
            .clock_estimator("sensor:a")
            .ok_or("clock")?
            .sample_count(),
        0
    );
    let mut shifted = sample;
    shifted.media_pts_ns += 100_000_000;
    shifted.host_receive_ns += 200_000_000;
    engine
        .corroborator
        .observe_clock_sample("sensor:a", shifted)?;
    let before = engine.corroborator.clock_receipt("sensor:a")?;
    let expanded = engine.buffered_capture_interval(sample, "sensor:a")?;
    assert!(expanded.earliest_ns <= initial.earliest_ns);
    assert!(expanded.latest_ns >= source.host_receive_ns + 101_000_000);
    assert_eq!(engine.corroborator.clock_receipt("sensor:a")?, before);
    Ok(())
}
