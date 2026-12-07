#![forbid(unsafe_code)]
//! Privacy boundaries exercised through the real resident cascade and corroborator.

use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, PrivacyMaskError, PrivacyMaskPolicy, RetainedMaskPolicy, lineage_digest,
};

use super::super::*;
use super::{TestResult, engine, frame, manifest, receipt};
use crate::sensor::SyntheticDetectionHint;

fn policy(
    sensor: &str,
    dimensions: [u32; 2],
    rectangles: &[[u32; 4]],
    generation: u64,
) -> TestResult<MaskBinding> {
    let policy = PrivacyMaskPolicy::new(SensorId::parse(sensor)?, dimensions, rectangles)?;
    Ok(MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation,
    })))
}

fn synchronize_mask(
    engine: &mut PerceptionEngine,
    rectangles: &[[u32; 4]],
    generation: u64,
) -> TestResult {
    let mut bindings = engine.privacy_bindings.clone();
    bindings.insert(
        SensorId::parse("sensor:a")?,
        policy("sensor:a", [32, 32], rectangles, generation)?,
    );
    engine.synchronize_privacy(&bindings)?;
    Ok(())
}

fn private_motion_frame(sequence: u64, channels: usize) -> TestResult<CameraFrame> {
    let mut frame = frame("sensor:a", sequence)?;
    let mut pixels = vec![80; 32 * 32 * channels];
    for row in 0..32 {
        for value in &mut pixels[(row * 32) * channels..(row * 32 + 16) * channels] {
            *value = if sequence == 1 { 30 } else { 240 };
        }
    }
    frame.pixels = if channels == 1 {
        fss_reference::ingest::model_pool::FramePixelInput::Luma { pixels }
    } else {
        fss_reference::ingest::model_pool::FramePixelInput::Rgb { pixels }
    };
    Ok(frame)
}

#[test]
fn both_pixel_formats_are_masked_before_motion_baselines_and_forced_model_inference() -> TestResult
{
    for channels in [1, 3] {
        let mut masked = engine()?;
        let mut control = engine()?;
        synchronize_mask(&mut masked, &[[0, 0, 16, 32]], 1)?;
        let mut originals = Vec::new();
        let mut expected = Vec::new();
        for sequence in 1..=2 {
            let source = Arc::new(private_motion_frame(sequence, channels)?);
            let original_pixels = source.pixels.as_bytes().to_vec();
            let original_payload = source.encoded_payload.clone();
            let (pixels, proof) = masked.mask_frame(&source)?;
            let proof = proof.ok_or("missing mask proof")?;
            for row in 0..32 {
                assert!(
                    pixels.as_bytes()[(row * 32) * channels..(row * 32 + 16) * channels]
                        .iter()
                        .all(|&value| value == MASK_FILL_LUMA)
                );
                assert!(
                    pixels.as_bytes()[(row * 32 + 16) * channels..(row * 32 + 32) * channels]
                        .iter()
                        .all(|&value| value == 80)
                );
            }
            let mut expected_frame = (*source).clone();
            expected_frame.pixels = pixels;
            let expected_frame = Arc::new(expected_frame);
            let actual = masked
                .process_frames(&[Arc::clone(&source)])?
                .ok_or("masked epoch")?;
            let baseline = control
                .process_frames(&[Arc::clone(&expected_frame)])?
                .ok_or("control epoch")?;
            assert_eq!(
                actual.batch_receipt.batch_digest, baseline.batch_receipt.batch_digest,
                "both stages must consume the same bytes as an independently pre-masked input"
            );
            assert_ne!(actual.receipt_digest, actual.batch_receipt.batch_digest);
            assert_eq!(actual.privacy_receipts, vec![proof.clone()]);
            assert_eq!(
                ContentDigest::sha256(&proof.to_bytes()?),
                proof.receipt_digest
            );
            assert_eq!(
                ContentDigest::sha256(&actual.privacy_receipt_bytes()?.ok_or("epoch proof")?),
                actual.receipt_digest
            );
            assert_eq!(proof.source_digest, source.source_digest);
            assert_eq!(proof.channels as usize, channels);
            assert_eq!(source.pixels.as_bytes(), original_pixels);
            assert_eq!(source.encoded_payload, original_payload);
            if sequence == 2 {
                assert_eq!(actual.batch_receipt.frames[0].stage1.foreground_pixels, 0);
                assert_eq!(
                    actual.batch_receipt.frames[0].stage_decision,
                    StageDecision::QuiescentSkipped
                );
            }
            originals.push(source);
            expected.push(expected_frame);
        }
        let probe = masked.probe_frames(&originals[1..])?.ok_or("probe")?;
        let baseline = control
            .probe_frames(&expected[1..])?
            .ok_or("control probe")?;
        assert!(
            probe.batch_receipt.frames[0]
                .stage_decision
                .ran_ml_inference()
        );
        assert_eq!(
            probe.batch_receipt.batch_digest,
            baseline.batch_receipt.batch_digest
        );
        assert_eq!(
            probe.batch_receipt.frames[0].activity_score_bits,
            baseline.batch_receipt.frames[0].activity_score_bits
        );
        let retained = probe.retained_privacy_objects()?;
        assert_eq!(retained.len(), 4);
        for (digest, bytes) in &retained {
            assert_eq!(*digest, ContentDigest::sha256(bytes));
        }
        let proof = &probe.privacy_receipts[0];
        let model = &probe.batch_receipt.frames[0];
        for (label, base) in [
            (
                "daemon_model_receipt",
                model
                    .inference_output_digest
                    .unwrap_or(model.receipt_digest),
            ),
            ("daemon_cascade_receipt", model.receipt_digest),
        ] {
            assert!(retained.iter().any(|(digest, _)| {
                *digest == lineage_digest(label, base, proof.receipt_digest)
            }));
        }
        assert!(baseline.retained_privacy_objects()?.is_empty());
        assert_eq!(masked.pool_metrics().loads, 1);
    }
    Ok(())
}

#[test]
fn new_and_reloaded_engines_require_complete_explicit_authority() -> TestResult {
    let manifest = manifest()?;
    let mut engine = PerceptionEngine::new(&manifest, PerceptionConfig::default())?;
    let source = Arc::new(frame("sensor:a", 1)?);
    assert!(matches!(
        engine.probe_frames(&[Arc::clone(&source)]),
        Err(DaemonError::PrivacyMask(_))
    ));
    assert_eq!(engine.pool_metrics().frames_inferred, 0);
    let bindings = manifest
        .cameras
        .iter()
        .map(|camera| (camera.sensor_id.clone(), MaskBinding::NoPolicy))
        .collect();
    engine.synchronize_privacy(&bindings)?;
    engine
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("explicit no-policy epoch")?;
    engine.reload_manifest(&manifest)?;
    assert!(matches!(
        engine.process_frames(&[source]),
        Err(DaemonError::PrivacyMask(_))
    ));
    assert_eq!(engine.corroborator.window_len(), 0);
    Ok(())
}

#[test]
fn incomplete_or_invalid_authority_clears_previous_windows_and_fails_before_inference() -> TestResult
{
    for case in 0..6 {
        let mut engine = engine()?;
        let source = Arc::new(frame("sensor:a", 1)?);
        engine.ingest_frame_receipt(&receipt(&source, 1), &source, true, None)?;
        assert_eq!(engine.corroborator.window_len(), 1);
        let mut bindings = engine.privacy_bindings.clone();
        let sensor_a = SensorId::parse("sensor:a")?;
        let sensor_b = SensorId::parse("sensor:b")?;
        match case {
            0 => {
                bindings.remove(&sensor_b);
            }
            1 => {
                bindings.remove(&sensor_b);
                bindings.insert(SensorId::parse("sensor:foreign")?, MaskBinding::NoPolicy);
            }
            2 => {
                bindings.insert(sensor_a, policy("sensor:b", [32, 32], &[[0, 0, 8, 8]], 1)?);
            }
            3 => {
                bindings.insert(sensor_a, policy("sensor:a", [32, 32], &[[0, 0, 8, 8]], 0)?);
            }
            4 => {
                let mut invalid = policy("sensor:a", [32, 32], &[[0, 0, 8, 8]], 1)?;
                if let MaskBinding::Policy(retained) = &mut invalid {
                    retained.digest = ContentDigest::sha256(b"wrong policy bytes");
                }
                bindings.insert(sensor_a, invalid);
            }
            _ => {
                bindings.insert(sensor_a, policy("sensor:a", [16, 64], &[[0, 0, 8, 8]], 1)?);
            }
        }
        assert!(matches!(
            engine.synchronize_privacy(&bindings),
            Err(DaemonError::PrivacyMask(_))
        ));
        assert!(engine.privacy_bindings.is_empty());
        assert_eq!(engine.corroborator.window_len(), 0);
        assert!(matches!(
            engine.probe_frames(&[source]),
            Err(DaemonError::PrivacyMask(_))
        ));
        assert_eq!(engine.pool_metrics().frames_inferred, 0);
    }
    Ok(())
}

#[test]
fn exact_generations_reset_baselines_and_matching_for_cameras_absent_from_the_next_batch()
-> TestResult {
    let mut engine = engine()?;
    synchronize_mask(&mut engine, &[[24, 0, 8, 32]], 1)?;
    let source = frame("sensor:a", 1)?;
    let (_, first) = engine.mask_frame(&source)?;
    let first = first.ok_or("proof")?;
    engine.ingest_frame_receipt(&receipt(&source, 1), &source, true, Some(&first))?;
    assert_eq!(engine.corroborator.window_len(), 1);
    let clock_before = engine.corroborator.clock_receipt("sensor:a")?;
    let unchanged = engine.privacy_bindings.clone();
    engine.synchronize_privacy(&unchanged)?;
    assert_eq!(
        engine.corroborator.window_len(),
        1,
        "unchanged authority must preserve live evidence"
    );

    synchronize_mask(&mut engine, &[[24, 0, 8, 32]], 2)?;
    let (_, second) = engine.mask_frame(&source)?;
    let second = second.ok_or("proof")?;
    assert_eq!(first.policy_digest, second.policy_digest);
    assert_eq!(first.masked_pixels_digest, second.masked_pixels_digest);
    assert_ne!(first.receipt_digest, second.receipt_digest);
    assert_eq!(engine.corroborator.window_len(), 0);
    assert_eq!(
        engine.corroborator.clock_receipt("sensor:a")?,
        clock_before,
        "pixel-policy updates must not erase independent clock uncertainty or anomalies"
    );
    let other = frame("sensor:b", 2)?;
    assert!(
        engine
            .ingest_frame_receipt(&receipt(&other, 1), &other, true, None)?
            .is_empty(),
        "an absent camera cannot corroborate using its previous policy generation"
    );
    assert!(matches!(
        engine.ingest_frame_receipt(&receipt(&source, 1), &source, true, Some(&first)),
        Err(DaemonError::PrivacyMask(_))
    ));

    let mut before = frame("sensor:a", 2)?;
    before.pixels = fss_reference::ingest::model_pool::FramePixelInput::Luma {
        pixels: vec![240; 32 * 32],
    };
    engine
        .process_frames(&[Arc::new(before)])?
        .ok_or("baseline")?;
    synchronize_mask(&mut engine, &[[24, 0, 8, 32]], 3)?;
    let after = engine
        .process_frames(&[Arc::new(frame("sensor:a", 3)?)])?
        .ok_or("new baseline")?;
    assert_eq!(
        after.batch_receipt.frames[0].stage1.foreground_pixels, 0,
        "the old unmasked reference must not survive a policy-generation reset"
    );
    Ok(())
}

#[test]
fn actual_decode_geometry_refuses_before_any_model_or_clock_side_effect() -> TestResult {
    let mut engine = engine()?;
    synchronize_mask(&mut engine, &[[0, 0, 8, 8]], 1)?;
    let mut source = frame("sensor:a", 1)?;
    source.dimensions = [16, 64];
    assert!(matches!(
        engine.probe_frames(&[Arc::new(source)]),
        Err(DaemonError::PrivacyMask(
            PrivacyMaskError::ResolutionMismatch {
                declared: [32, 32],
                decoded: [16, 64],
            }
        ))
    ));
    assert_eq!(engine.pool_metrics().frames_inferred, 0);
    assert_eq!(
        engine
            .corroborator
            .clock_estimator("sensor:a")
            .ok_or("clock")?
            .sample_count(),
        0
    );
    Ok(())
}

#[test]
fn active_masks_suppress_synthetic_hints_even_with_an_outside_foot_point() -> TestResult {
    let mut masked = engine()?;
    let mut unmasked = engine()?;
    synchronize_mask(&mut masked, &[[0, 0, 8, 8]], 1)?;
    let mut source = frame("sensor:a", 1)?;
    source.synthetic_detections = [Some([24.0, 24.0]), None]
        .into_iter()
        .enumerate()
        .map(|(index, foot_px)| SyntheticDetectionHint {
            class_label: "person".to_owned(),
            score_ppm: 950_000,
            foot_px,
            zone_id: None,
            track_id: index as u64 + 1,
        })
        .collect();
    let (_, proof) = masked.mask_frame(&source)?;
    masked.ingest_frame_receipt(&receipt(&source, 0), &source, true, proof.as_ref())?;
    unmasked.ingest_frame_receipt(&receipt(&source, 0), &source, true, None)?;
    assert_eq!(masked.corroborator.window_len(), 0);
    assert_eq!(unmasked.corroborator.window_len(), 2);
    Ok(())
}

#[test]
fn masked_or_fractionally_overlapping_detector_support_cannot_enter_fusion() -> TestResult {
    let mut engine = engine()?;
    synchronize_mask(&mut engine, &[[1, 0, 1, 8]], 1)?;
    let source = frame("sensor:a", 1)?;
    let (_, proof) = engine.mask_frame(&source)?;
    let proof = proof.ok_or("proof")?;
    let mut model = receipt(&source, 3);
    assert!(engine.detection_is_visible(&source, &model.detections[0])?);
    assert!(!engine.detection_is_visible(&source, &model.detections[1])?);
    assert!(engine.detection_is_visible(&source, &model.detections[2])?);
    let mut fractional = model.detections[0].clone();
    fractional.bounds[2] = 257;
    assert!(!engine.detection_is_visible(&source, &fractional)?);
    let mut outside = model.detections[0].clone();
    outside.bounds[2] = 33 * 256;
    assert!(!engine.detection_is_visible(&source, &outside)?);
    model.detections.extend([fractional, outside]);
    engine.ingest_frame_receipt(&model, &source, true, Some(&proof))?;
    assert_eq!(engine.corroborator.window_len(), 2);
    assert_eq!(
        engine.next_track_id, 3,
        "masked proposals must not allocate or steer native local associations"
    );
    let other = frame("sensor:b", 2)?;
    let decisions = engine.ingest_frame_receipt(&receipt(&other, 1), &other, true, None)?;
    assert_eq!(decisions.len(), 2);
    Ok(())
}

#[test]
fn cancellation_and_bounded_epoch_admission_precede_privacy_allocations() -> TestResult {
    let mut engine = engine()?;
    synchronize_mask(&mut engine, &[[0, 0, 32, 32]], 1)?;
    let source = Arc::new(frame("sensor:a", 1)?);
    let oversized = vec![Arc::clone(&source); 8_193];
    assert!(matches!(
        engine.probe_frames(&oversized),
        Err(DaemonError::PrivacyMask(PrivacyMaskError::Contract(
            fss_core::ContractError::BudgetExhausted
        )))
    ));
    assert_eq!(engine.pool_metrics().frames_inferred, 0);
    engine.request_cancellation();
    assert!(engine.probe_frames(&[source]).is_err());
    assert_eq!(engine.pool_metrics().frames_inferred, 0);
    Ok(())
}

#[test]
fn privacy_generation_resets_tracks_without_forgetting_stale_source_watermarks() -> TestResult {
    let mut engine = engine()?;
    synchronize_mask(&mut engine, &[[24, 0, 8, 32]], 1)?;
    let first = frame("sensor:a", 1)?;
    let (_, proof) = engine.mask_frame(&first)?;
    engine.ingest_frame_receipt(&receipt(&first, 1), &first, true, proof.as_ref())?;
    assert_eq!(engine.next_track_id, 2);
    synchronize_mask(&mut engine, &[[24, 0, 8, 32]], 2)?;
    assert!(
        engine.process_frames(&[Arc::new(first)]).is_err(),
        "a policy update cannot replay an already-consumed source frame"
    );
    let second = frame("sensor:a", 2)?;
    let (_, proof) = engine.mask_frame(&second)?;
    engine.ingest_frame_receipt(&receipt(&second, 1), &second, true, proof.as_ref())?;
    assert_eq!(
        engine.next_track_id, 3,
        "a new privacy generation cannot reuse a previous camera-local association"
    );
    assert_eq!(engine.corroborator.window_len(), 1);
    Ok(())
}
