#![forbid(unsafe_code)]
//! Timing lookahead is fixed for the run and each successor belongs to its generation.

use super::*;
use fss_reference::rtsp::recording::hevc::HevcRecordingTiming;

#[test]
fn lookahead_survives_empty_eof_reconnect_without_reusing_timing_or_source() -> Test {
    for chunk in [1, 7, 4096] {
        let mut f = Fixture::new_with_capture_policy(chunk, 2, ClientCommand::KeepAlive, true)?;
        f.negotiate(false, 0)?;
        let resources = f.driver.resource_budget();
        let totals = f.driver.totals();
        assert_eq!(
            f.driver.enable_timing_lookahead(),
            Err(ReconnectRefusal::Scope)
        );
        assert_eq!(f.driver.resource_budget(), resources);
        assert_eq!(f.driver.totals(), totals);
        assert!(f.driver.timing_lookahead().is_none());
        assert!(f.driver.timing_ticket().is_none());

        // Only an actually empty, fully drained first generation can reconnect.
        // No unresolved picture or timing state is carried into its replacement.
        f.peer.shutdown(Shutdown::Write)?;
        assert_eq!(f.drain(20, false, f.raw.len(), true)?, Stop::Ended);
        let previous = f.authority.binding.key();
        assert_eq!(f.driver.status(), ReconnectStatus::Retired(previous));
        assert!(f.timed.is_empty());
        assert!(f.windows.is_empty());
        assert_eq!(f.transports.len(), 1);
        assert!(f.transports[0].totals.peer_eof);
        f.driver.acknowledge_retirement(30, &f.authority)?;
        assert_eq!(f.driver.next_wake_ns(), Some(40));
        assert_eq!(
            f.driver.enable_timing_lookahead(),
            Err(ReconnectRefusal::Scope)
        );
        assert_eq!(f.driver.resource_budget(), resources);
        f.no_connection()?;

        let (live, recording, authority) = configs(f.listener.local_addr()?, chunk, 2)?;
        let attempt = f.driver.connect(live, recording, 40, &authority)?;
        assert_eq!(attempt.ordinal, 2);
        assert_eq!(attempt.previous, Some((previous, 30)));
        let (peer, _) = f.listener.accept()?;
        setup_peer(&peer)?;
        f.peer = peer;
        f.authority = authority;
        f.negotiate(false, 40)?;
        assert_eq!(
            f.feed(&packet(0, 0, false, &nals()?[0]).bytes, 50, false)?,
            Stop::Pending
        );
        let packets = input()?;
        for (index, packet) in packets[..5].iter().enumerate() {
            assert_eq!(
                f.feed(&packet.bytes, 60 + index as u64, false)?,
                Stop::Pending,
                "the first complete picture still needs its successor after reconnect"
            );
        }
        assert!(f.driver.timing_ticket().is_none());
        assert!(f.driver.timing_lookahead().is_none());
        let Stop::Timing(request) = f.feed(&packets[5].bytes, 65, false)? else {
            return Err("missing lookahead-backed timing request".into());
        };
        let successor = f.driver.timing_lookahead().ok_or("missing successor")?;
        assert_eq!(request.key, attempt.key);
        assert_eq!(successor.key, attempt.key);
        assert_eq!(
            (request.rtp_timestamp, successor.rtp_timestamp),
            (0, 18_000)
        );
        let ticket = f
            .driver
            .timing_ticket()
            .ok_or("missing generation ticket")?;
        assert_eq!(ticket.request(), request);
        f.timed.push(f.driver.supply_timing_for(
            &ticket,
            HevcRecordingTiming {
                decode_time: 0,
                duration: successor.rtp_timestamp.wrapping_sub(request.rtp_timestamp),
                composition_offset: 0,
            },
            66,
            &f.authority,
        )?);
        assert!(f.driver.timing_ticket().is_none());
        assert!(f.driver.timing_lookahead().is_none());
        let seal = f.driver.seal(attempt.key, 67, &f.authority)?;
        assert!(seal.window_ready);
        f.seals.push(seal);
        assert_eq!(f.drain(68, false, f.raw.len(), false)?, Stop::Pending);
        assert_eq!(f.windows.len(), 1);
        let window = &f.windows[0];
        assert_eq!(window.summary().samples, 1);
        assert_eq!(window.summary().decode_interval, 0..18_000);
        verify_hevc_recording(window.manifest(), window.objects(), &recording_scope(2)?)?;
        assert!(
            verify_hevc_recording(window.manifest(), window.objects(), &recording_scope(1)?)
                .is_err()
        );

        let (key, retired) = f
            .driver
            .cancel()
            .ok_or("missing untimed successor retirement")?;
        assert_eq!(key, attempt.key);
        let Some(Event::Assembly {
            step: fss_packet::hevc::HevcAssemblyStep::Accepted(output),
            ..
        }) = retired.capture.picture_event.as_deref()
        else {
            return Err("cancellation lost the untimed source successor".into());
        };
        assert_eq!(
            output
                .picture
                .as_ref()
                .ok_or("successor picture")?
                .timestamp(),
            18_000
        );
        assert!(retired.capture.event.is_none());
        assert!(!retired.capture.collection.sources.is_empty());
        assert_eq!(f.driver.resource_budget().admitted_attempts(), 2);
        assert!(f.driver.timing_ticket().is_none());
        assert!(f.driver.timing_lookahead().is_none());
        assert_eq!(
            f.driver.enable_timing_lookahead(),
            Err(ReconnectRefusal::Scope)
        );
    }
    Ok(())
}

#[test]
fn eof_with_an_unwitnessed_picture_never_grants_a_retry() -> Test {
    let mut f = Fixture::new_with_capture_policy(7, 2, ClientCommand::KeepAlive, true)?;
    f.negotiate(false, 0)?;
    f.probation()?;
    for (index, packet) in input()?[..5].iter().enumerate() {
        assert_eq!(
            f.feed(&packet.bytes, 20 + index as u64, false)?,
            Stop::Pending
        );
    }
    let resources = f.driver.resource_budget();
    f.peer.shutdown(Shutdown::Write)?;
    assert_eq!(f.drain(40, false, f.raw.len(), true)?, Stop::Stopped);
    assert_eq!(
        f.driver.status(),
        ReconnectStatus::Stopped(ReconnectStop::PermanentFailure)
    );
    let Some(HevcCapturePoll::Stopped {
        reason: fss_reference::rtsp::recording_collector::CollectionStop::EndOfInput,
        error: None,
        retained,
    }) = f.terminal.as_ref()
    else {
        return Err("unwitnessed EOF lost its explicit source retirement".into());
    };
    assert!(retained.picture_event.is_some());
    assert!(matches!(
        retained.event.as_deref(),
        Some(Event::Ended { .. })
    ));
    assert!(!retained.collection.sources.is_empty());
    assert!(retained.collection.pictures.is_empty());
    assert!(retained.collection.ready.is_none());
    assert!(f.timed.is_empty());
    assert!(f.windows.is_empty());
    assert_eq!(f.transports.len(), 1);
    assert!(f.transports[0].totals.peer_eof);
    assert!(f.driver.timing_ticket().is_none());
    assert!(f.driver.timing_lookahead().is_none());
    assert!(f.driver.acknowledge_retirement(41, &f.authority).is_err());
    assert_eq!(f.driver.resource_budget(), resources);
    assert!(f.driver.next_wake_ns().is_none());
    assert!(f.driver.cancel().is_none());
    f.no_connection()?;
    Ok(())
}
