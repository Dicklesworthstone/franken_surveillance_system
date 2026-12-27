#![forbid(unsafe_code)]
//! The production composition with the real checked tracker; no model or camera oracle.

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sensor() -> Result<SensorId, fss_core::ContractError> {
    SensorId::parse("sensor:tracking")
}

fn frame(sensor: &SensorId, sequence: u64) -> TrackingFrame<'_> {
    TrackingFrame {
        sensor_id: sensor,
        stream_id: "stream:tracking:1",
        stream_generation: 1,
        sequence,
        source_digest: ContentDigest::sha256(&sequence.to_le_bytes()),
        dimensions: [1024, 256],
        zone_id: "entry",
        media_pts_ns: i128::from(sequence) * 100_000_000,
        host_receive_ns: 50_000_000_000 + i128::from(sequence) * 100_000_000,
        discontinuity_before: false,
        clock_step_threshold_ns: 1_000_000_000,
        inference_ran: true,
        model: TrackingModel {
            model_id: "model:scripted",
            package_digest: ContentDigest::sha256(b"package"),
            generation: "generation:1",
            execution_profile_digest: ContentDigest::sha256(b"execution"),
        },
    }
}

fn detection(x: u32) -> TrackingDetection<'static> {
    TrackingDetection {
        class_index: 0,
        label: "person",
        score_bits: 0.9_f32.to_bits(),
        bounds: [x * 256, 0, (x + 20) * 256, 20 * 256],
    }
}

fn advance(
    tracking: &mut LiveTracking,
    frame: TrackingFrame<'_>,
    detections: &[TrackingDetection<'_>],
    next: &mut u64,
) -> Result<Vec<ObservedTrack>, Box<dyn std::error::Error>> {
    let prepared = tracking
        .prepare(frame, detections, *next)?
        .ok_or("unexpected stale source")?;
    let observed = prepared.assignments.clone();
    *next = prepared.next_track_id;
    tracking.commit(prepared);
    Ok(observed)
}

#[test]
fn moving_objects_keep_identity_and_original_input_rows() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    let first = advance(
        &mut tracking,
        frame(&sensor, 1),
        &[detection(100), detection(0)],
        &mut next,
    )?;
    assert_eq!(first[0].track_id, 2);
    assert_eq!(first[1].track_id, 1);
    let second = advance(
        &mut tracking,
        frame(&sensor, 2),
        &[detection(2), detection(102)],
        &mut next,
    )?;
    assert_eq!(
        second[0],
        ObservedTrack {
            detection_index: 0,
            track_id: 1
        }
    );
    assert_eq!(
        second[1],
        ObservedTrack {
            detection_index: 1,
            track_id: 2
        }
    );
    assert_eq!(next, 3);
    Ok(())
}

#[test]
fn global_assignment_witness_is_forwarded_without_nearest_box_rematching() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    advance(
        &mut tracking,
        frame(&sensor, 1),
        &[detection(0), detection(8)],
        &mut next,
    )?;
    let result = advance(
        &mut tracking,
        frame(&sensor, 2),
        &[detection(20), detection(2)],
        &mut next,
    )?;
    // Track 1 can only take row 1. Track 2 must take row 0 even though row 1 has
    // higher overlap; selecting source rows independently would borrow row 1 twice.
    assert_eq!(result[0].track_id, 2);
    assert_eq!(result[1].track_id, 1);
    assert_eq!(next, 3);
    Ok(())
}

#[test]
fn camera_and_class_partitions_never_share_association_identity() -> TestResult {
    let a = sensor()?;
    let b = SensorId::parse("sensor:other")?;
    let mut tracking = LiveTracking::new([a.clone(), b.clone()].into_iter())?;
    let mut next = 1;
    let person = detection(0);
    let car = TrackingDetection {
        class_index: 1,
        label: "car",
        ..person
    };
    let a_first = advance(&mut tracking, frame(&a, 1), &[person, car], &mut next)?;
    let b_first = advance(&mut tracking, frame(&b, 1), &[person, car], &mut next)?;
    let a_second = advance(&mut tracking, frame(&a, 2), &[car, person], &mut next)?;
    assert_eq!(a_second[0].track_id, a_first[1].track_id);
    assert_eq!(a_second[1].track_id, a_first[0].track_id);
    let all: BTreeSet<_> = a_first.iter().chain(&b_first).map(|a| a.track_id).collect();
    assert_eq!(all.len(), 4);
    let changed_label = TrackingDetection {
        label: "truck",
        ..car
    };
    assert!(matches!(
        tracking.prepare(frame(&a, 3), &[changed_label], next),
        Err(TrackingError::InvalidDetection)
    ));
    assert_eq!(
        advance(&mut tracking, frame(&a, 3), &[car], &mut next)?[0].track_id,
        a_first[1].track_id
    );
    Ok(())
}

#[test]
fn missed_and_unsampled_frames_never_emit_prediction_observations() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    let original = advance(&mut tracking, frame(&sensor, 1), &[detection(0)], &mut next)?;
    advance(&mut tracking, frame(&sensor, 2), &[detection(0)], &mut next)?;
    for sequence in 3..=6 {
        let mut skipped = frame(&sensor, sequence);
        skipped.inference_ran = sequence % 2 == 0;
        assert!(advance(&mut tracking, skipped, &[], &mut next)?.is_empty());
    }
    let after = advance(&mut tracking, frame(&sensor, 7), &[detection(0)], &mut next)?;
    assert!(after[0].track_id > original[0].track_id);
    let mut skipped = frame(&sensor, 8);
    skipped.inference_ran = false;
    assert!(matches!(
        tracking.prepare(skipped, &[detection(0)], next),
        Err(TrackingError::InvalidFrame)
    ));
    Ok(())
}

#[test]
fn source_model_geometry_and_clock_discontinuities_retire_old_tracks() -> TestResult {
    let sensor = sensor()?;
    for scenario in 0..12 {
        let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
        let mut next = 1;
        advance(&mut tracking, frame(&sensor, 1), &[detection(0)], &mut next)?;
        let mut changed = frame(&sensor, 2);
        match scenario {
            0 => changed.discontinuity_before = true,
            1 => changed.sequence = 4,
            2 => {
                changed.stream_generation = 2;
                changed.sequence = 1;
                changed.stream_id = "stream:tracking:2";
            }
            3 => changed.dimensions = [2048, 256],
            4 => changed.zone_id = "exit",
            5 => changed.model.package_digest = ContentDigest::sha256(b"replacement"),
            6 => changed.model.generation = "generation:2",
            7 => changed.model.execution_profile_digest = ContentDigest::sha256(b"new-profile"),
            8 => changed.media_pts_ns = 1,
            9 => changed.host_receive_ns = 1,
            10 => changed.host_receive_ns += 1_500_000_000,
            11 => {
                changed.media_pts_ns += 3_000_000_000;
                changed.host_receive_ns += 3_000_000_000;
            }
            _ => unreachable!(),
        }
        let candidate = tracking
            .prepare(changed, &[detection(0)], next)?
            .ok_or("fresh")?;
        assert!(candidate.reset_observations, "scenario {scenario}");
        assert_eq!(candidate.reset_clock, scenario == 2, "scenario {scenario}");
        assert_eq!(candidate.assignments[0].track_id, 2, "scenario {scenario}");
    }
    Ok(())
}

#[test]
fn stale_generations_and_repeated_frames_cannot_resurrect_tracks_or_consume_ids() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    advance(&mut tracking, frame(&sensor, 2), &[detection(0)], &mut next)?;
    for sequence in [1, 2] {
        assert!(
            tracking
                .prepare(frame(&sensor, sequence), &[detection(0)], next)?
                .is_none()
        );
    }
    let mut conflict = frame(&sensor, 2);
    conflict.source_digest = ContentDigest::sha256(b"different-source-at-same-sequence");
    assert!(matches!(
        tracking.prepare(conflict, &[detection(0)], next),
        Err(TrackingError::InvalidFrame)
    ));
    let mut switched = frame(&sensor, 3);
    switched.stream_id = "stream:other-without-generation-change";
    assert!(matches!(
        tracking.prepare(switched, &[], next),
        Err(TrackingError::InvalidFrame)
    ));
    tracking.invalidate_sensor(&sensor)?;
    assert!(tracking.prepare(frame(&sensor, 2), &[], next)?.is_none());
    let after_hold = advance(&mut tracking, frame(&sensor, 3), &[detection(0)], &mut next)?;
    assert_eq!(after_hold[0].track_id, 2);
    let mut new_generation = frame(&sensor, 1);
    new_generation.stream_generation = 3;
    new_generation.stream_id = "stream:tracking:3";
    advance(&mut tracking, new_generation, &[detection(0)], &mut next)?;
    assert!(
        tracking
            .prepare(frame(&sensor, 100), &[detection(0)], next)?
            .is_none()
    );
    assert_eq!(next, 4);
    Ok(())
}

#[test]
fn topology_reconfiguration_keeps_high_watermarks_and_never_reuses_public_ids() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    advance(&mut tracking, frame(&sensor, 1), &[detection(0)], &mut next)?;
    tracking = tracking.reconfigured([sensor.clone()].into_iter())?;
    assert!(
        tracking
            .prepare(frame(&sensor, 1), &[detection(0)], next)?
            .is_none()
    );
    assert_eq!(
        advance(&mut tracking, frame(&sensor, 2), &[detection(0)], &mut next)?[0].track_id,
        2
    );
    Ok(())
}

#[test]
fn identity_exhaustion_rolls_back_all_classes_before_commit() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let person = detection(0);
    let car = TrackingDetection {
        class_index: 1,
        label: "car",
        ..person
    };
    assert!(matches!(
        tracking.prepare(frame(&sensor, 1), &[person, car], u64::MAX - 1),
        Err(TrackingError::CounterExhausted)
    ));
    let mut next = 1;
    let result = advance(&mut tracking, frame(&sensor, 1), &[person, car], &mut next)?;
    assert_eq!(
        result.iter().map(|a| a.track_id).collect::<Vec<_>>(),
        [1, 2]
    );
    Ok(())
}

#[test]
fn camera_limit_is_aggregate_and_refusal_leaves_existing_associations_intact() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    let people: Vec<_> = (0..MAX_CAMERA_TRACKS)
        .map(|x| detection((x as u32) * 4))
        .collect();
    let first = advance(&mut tracking, frame(&sensor, 1), &people, &mut next)?;
    advance(&mut tracking, frame(&sensor, 2), &people, &mut next)?;
    let car = TrackingDetection {
        class_index: 1,
        label: "car",
        ..detection(0)
    };
    assert!(matches!(
        tracking.prepare(frame(&sensor, 3), &[car], next),
        Err(TrackingError::Limit)
    ));
    let same = advance(&mut tracking, frame(&sensor, 3), &people, &mut next)?;
    assert_eq!(same, first);
    assert_eq!(next, MAX_CAMERA_TRACKS as u64 + 1);
    let too_many = vec![detection(0); MAX_CAMERA_TRACKS + 1];
    assert!(matches!(
        tracking.prepare(frame(&sensor, 4), &too_many, next),
        Err(TrackingError::Limit)
    ));
    Ok(())
}

#[test]
fn malformed_geometry_scores_and_class_aliases_fail_before_advancing() -> TestResult {
    let sensor = sensor()?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let good = detection(0);
    for bad in [
        TrackingDetection {
            bounds: [0, 0, 0, 256],
            ..good
        },
        TrackingDetection {
            bounds: [0, 256, 256, 0],
            ..good
        },
        TrackingDetection {
            bounds: [0, 0, u32::MAX, 256],
            ..good
        },
        TrackingDetection {
            score_bits: f32::NAN.to_bits(),
            ..good
        },
        TrackingDetection {
            score_bits: 1.1_f32.to_bits(),
            ..good
        },
        TrackingDetection {
            label: "person\n",
            ..good
        },
        TrackingDetection {
            label: "car",
            ..good
        },
    ] {
        assert!(matches!(
            tracking.prepare(frame(&sensor, 1), &[good, bad], 1),
            Err(TrackingError::InvalidDetection)
        ));
    }
    let mut next = 1;
    assert_eq!(
        advance(&mut tracking, frame(&sensor, 1), &[good], &mut next)?[0].track_id,
        1
    );
    Ok(())
}

#[test]
fn canonical_stream_ids_above_sixty_four_bytes_preserve_association() -> TestResult {
    let sensor = sensor()?;
    let stream = format!("stream:{}:1", "camera".repeat(12));
    assert!(stream.len() > 64);
    StreamId::parse(&stream)?;
    let mut tracking = LiveTracking::new([sensor.clone()].into_iter())?;
    let mut next = 1;
    for sequence in 1..=2 {
        let mut source = frame(&sensor, sequence);
        source.stream_id = &stream;
        assert_eq!(
            advance(&mut tracking, source, &[detection(0)], &mut next)?[0].track_id,
            1
        );
    }
    let mut invalid = frame(&sensor, 3);
    invalid.stream_id = "stream:invalid space";
    assert!(matches!(
        tracking.prepare(invalid, &[detection(0)], next),
        Err(TrackingError::InvalidFrame)
    ));
    assert_eq!(next, 2);
    Ok(())
}
