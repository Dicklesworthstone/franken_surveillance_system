#![forbid(unsafe_code)]
//! Opt-in timing witnesses use the same native client, source collector and cold replay.

use super::*;
use fss_packet::hevc::{HevcAssemblyStep, HevcBoundary};

fn variable_input(base: u32) -> Result<Vec<Packet>, Error> {
    let mut input = input()?;
    for packet in &mut input {
        let original = u32::from_be_bytes(packet.bytes[4..8].try_into()?);
        let offset = match original {
            0 => 0,
            18_000 => 3_000,
            36_000 => 7_500,
            54_000 => 8_400,
            _ => return Err("unexpected fixture timestamp".into()),
        };
        packet.bytes[4..8].copy_from_slice(&base.wrapping_add(offset).to_be_bytes());
    }
    Ok(input)
}

fn event_picture(event: &Event) -> Option<&fss_packet::hevc::HevcPictureGroup> {
    match event {
        Event::Assembly {
            step: HevcAssemblyStep::Accepted(output),
            ..
        } => output.picture.as_ref(),
        _ => None,
    }
}

#[test]
fn variable_intervals_and_rtp_wrap_replay_exact_measured_samples_and_retain_the_tail() -> TestResult
{
    for base in [0, u32::MAX - 5_000] {
        let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
        assert!(matches!(
            h.capture.enable_timing_lookahead(),
            Err(CaptureError::Backpressure)
        ));
        let packets = variable_input(base)?;
        for (i, packet) in packets.iter().enumerate() {
            h.feed(&framed(0, &packet.bytes), 20 + i as u64, true)?;
        }
        assert_eq!(h.timed.len(), 3);
        assert!(h.capture.timing_lookahead().is_none());
        assert!(matches!(
            h.capture.supply_timing(timings(4)[3], 40),
            Err(CaptureError::NoPicture)
        ));
        h.capture.seal(40)?;
        h.drain(40, false)?;
        let windows = h.windows();
        assert_eq!(windows.len(), 2);
        let samples: Vec<_> = windows.iter().flat_map(|window| window.samples()).collect();
        assert_eq!(
            samples
                .iter()
                .map(|sample| sample.duration)
                .collect::<Vec<_>>(),
            [3_000, 4_500, 900]
        );
        assert_eq!(
            samples
                .iter()
                .map(|sample| sample.decode_time)
                .collect::<Vec<_>>(),
            [0, 3_000, 7_500]
        );
        assert_eq!(
            samples
                .iter()
                .map(|sample| sample.presentation_time)
                .collect::<Vec<_>>(),
            [0, 3_000, 7_500]
        );
        for window in windows {
            verify_hevc_recording(window.manifest(), window.objects(), &scope()?)?;
        }
        h.client.finish();
        h.pump(41, false)?;
        let Some(P::Stopped {
            reason: CollectionStop::EndOfInput,
            error: None,
            retained,
        }) = h.output.last()
        else {
            return Err("unmeasured final picture was not retained at EOF".into());
        };
        let tail = retained
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .ok_or("complete source-only tail")?;
        assert_eq!(tail.timestamp(), base.wrapping_add(8_400));
        assert_eq!(tail.boundary(), HevcBoundary::EndOfSequence);
        assert!(matches!(
            retained.event.as_deref(),
            Some(Event::Ended { .. })
        ));
        assert!(!retained.collection.sources.is_empty());
        assert!(retained.collection.pictures.is_empty());
        assert!(retained.collection.ready.is_none());
        assert!(matches!(h.capture.poll(42)?, P::Ended { retained: None }));
    }
    Ok(())
}

#[test]
fn missing_successor_cannot_request_timing_and_control_cannot_extend_its_deadline() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    for (i, packet) in input()?[..5].iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, false)?;
    }
    let deadline = 24 + MAX_PENDING_EVENT_AGE_NS;
    assert_eq!(h.capture.next_wake_ns(), Some(deadline));
    assert!(h.capture.timing_lookahead().is_none());
    assert!(matches!(
        h.capture.supply_timing(timings(1)[0], 25),
        Err(CaptureError::NoPicture)
    ));
    h.feed(&framed(1, &[0x80, 201, 0]), 30, false)?;
    assert_eq!(h.capture.next_wake_ns(), Some(deadline));
    let P::Stopped {
        reason: CollectionStop::Deadline,
        retained,
        ..
    } = h.capture.poll(deadline)?
    else {
        return Err("waiting picture did not expire at its original deadline".into());
    };
    assert_eq!(retained.collection.sources.len(), 5);
    assert_eq!(
        retained
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .ok_or("held picture")?
            .timestamp(),
        0
    );
    assert!(retained.event.is_none());
    assert!(retained.collection.pictures.is_empty());
    assert!(retained.collection.ready.is_none());
    Ok(())
}

#[test]
fn refused_timing_and_cancel_preserve_both_original_picture_events() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    let packets = input()?;
    for (i, packet) in packets[..6].iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, false)?;
    }
    assert!(
        matches!(h.capture.poll(26)?, P::TimingRequired(current) if current.rtp_timestamp == 0)
    );
    let successor = h.capture.timing_lookahead().ok_or("verified successor")?;
    assert_eq!(successor.rtp_timestamp, 18_000);
    let deadline = h.capture.next_wake_ns();
    let mut invalid = timings(1)[0];
    invalid.duration = 0;
    assert!(matches!(
        h.capture.supply_timing(invalid, 27),
        Err(CaptureError::Collection(E::Timeline))
    ));
    assert_eq!(h.capture.timing_lookahead(), Some(successor));
    assert_eq!(h.capture.next_wake_ns(), deadline);
    let retired = h.capture.cancel();
    assert_eq!(
        retired
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .ok_or("current picture")?
            .timestamp(),
        0
    );
    assert_eq!(
        retired
            .event
            .as_deref()
            .and_then(event_picture)
            .ok_or("successor picture")?
            .timestamp(),
        18_000
    );
    assert_eq!(retired.collection.sources.len(), 6);
    for (source, original) in retired.collection.sources.iter().zip(&packets) {
        assert_eq!(source.bytes(), original.bytes);
    }
    assert!(retired.collection.pictures.is_empty());
    assert!(retired.collection.ready.is_none());
    Ok(())
}

#[test]
fn an_unverified_eof_group_never_becomes_the_preceding_pictures_timing_witness() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    for (i, packet) in input()?[..5].iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, false)?;
    }
    h.client.finish();
    h.pump(30, true)?;
    assert!(h.timed.is_empty());
    assert!(h.windows().is_empty());
    let Some(P::Stopped {
        reason: CollectionStop::EndOfInput,
        error: None,
        retained,
    }) = h.output.last()
    else {
        return Err("EOF without a verified successor was not retained".into());
    };
    assert!(
        retained
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .is_some()
    );
    assert!(
        matches!(retained.event.as_deref(), Some(Event::Ended { tail: Some(tail), .. })
        if tail.picture.as_ref().is_some_and(|picture| picture.boundary() == HevcBoundary::EndOfInputUnverified))
    );
    assert_eq!(retained.collection.sources.len(), 5);
    assert!(retained.collection.pictures.is_empty());
    Ok(())
}

#[test]
fn an_unverified_group_cannot_be_rewrapped_as_an_assembly_timing_witness() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    for (i, packet) in input()?[..5].iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, false)?;
    }
    h.client.finish();
    let mut tail = None;
    for _ in 0..1000 {
        match h.client.poll(30)? {
            Event::Ended {
                tail: ended_tail, ..
            } => {
                tail = ended_tail;
                break;
            }
            event => {
                h.capture.offer(event, 30)?;
                h.drain(30, false)?;
            }
        }
    }
    let tail = tail.ok_or("native unverified EOF group")?;
    h.capture.offer(
        Event::Assembly {
            step: HevcAssemblyStep::Accepted(tail),
            retirement: None,
        },
        30,
    )?;
    let P::Stopped {
        reason: CollectionStop::InputDiscontinuity,
        error: Some(E::UnverifiedPicture),
        retained,
    } = h.capture.poll(30)?
    else {
        return Err("unverified Assembly witness was exposed".into());
    };
    assert!(h.capture.timing_lookahead().is_none());
    assert!(
        retained
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .is_some()
    );
    assert_eq!(
        retained
            .event
            .as_deref()
            .and_then(event_picture)
            .ok_or("unverified event retained")?
            .boundary(),
        HevcBoundary::EndOfInputUnverified
    );
    assert!(retained.collection.pictures.is_empty());
    Ok(())
}

#[test]
fn eob_witness_times_its_predecessor_but_retains_its_own_terminal_picture_untimed() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    let mut packets = variable_input(0)?;
    packets.last_mut().ok_or("EOS")?.bytes[12] = 37 << 1;
    for (i, packet) in packets.iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, true)?;
    }
    assert_eq!(h.timed.len(), 3);
    assert_eq!(
        h.supplied_timings
            .iter()
            .map(|timing| timing.duration)
            .collect::<Vec<_>>(),
        [3_000, 4_500, 900]
    );
    let Some(P::Stopped {
        reason: CollectionStop::EndOfInput,
        error: None,
        retained,
    }) = h.output.last()
    else {
        return Err("terminal EOB source-only tail was not retained".into());
    };
    let event = retained.picture_event.as_deref().ok_or("terminal tail")?;
    assert_eq!(
        event_picture(event).ok_or("terminal picture")?.boundary(),
        HevcBoundary::EndOfBitstream
    );
    assert!(
        matches!(event, Event::Assembly { retirement: Some(retirement), .. }
        if retirement.client.session.remote_session_may_exist)
    );
    assert!(retained.event.is_none());
    assert_eq!(retained.collection.pictures.len(), 1);
    assert_eq!(retained.collection.pictures[0].timing.duration, 900);
    assert!(retained.collection.ready.is_none());
    assert_eq!(h.windows().len(), 1);
    Ok(())
}

#[test]
fn loss_while_waiting_for_a_successor_fences_the_held_picture_before_sealing() -> TestResult {
    let mut h = Harness::with_lookahead(false, CollectorLimits::default(), true)?;
    let packets = input()?;
    for (i, packet) in packets[..5].iter().enumerate() {
        h.feed(&framed(0, &packet.bytes), 20 + i as u64, false)?;
    }
    h.feed(&framed(0, &packets[6].bytes), 30, false)?;
    let now = 30 + ReorderLimits::default().max_delay_ns;
    let gap = h.client.poll(now)?;
    assert!(matches!(gap, Event::Gap { .. }));
    h.capture.offer(gap, now)?;
    assert!(matches!(
        h.capture.seal(now),
        Err(CaptureError::Backpressure)
    ));
    let P::Stopped {
        reason: CollectionStop::InputDiscontinuity,
        retained,
        ..
    } = h.capture.poll(now)?
    else {
        return Err("lookahead gap did not fence held input".into());
    };
    assert!(
        retained
            .picture_event
            .as_deref()
            .and_then(event_picture)
            .is_some()
    );
    assert!(matches!(retained.event.as_deref(), Some(Event::Gap { .. })));
    assert!(retained.collection.pictures.is_empty());
    assert!(retained.collection.ready.is_none());
    Ok(())
}
