#![forbid(unsafe_code)]
//! Real selected HEVC capture applies lookahead before every collector installation path.

use super::*;
use fss_packet::hevc::HevcAssemblyStep;
use fss_reference::rtsp::hevc_recording_capture::CaptureError;
use fss_reference::rtsp::recording::hevc::HevcRecordingTiming;

fn source(base: u32) -> Test<Vec<Packet>> {
    let mut packets = packets()?;
    for (index, packet) in packets.iter_mut().enumerate() {
        packet.sequence = index as u64 + 1;
        packet.bytes[2..4].copy_from_slice(&(packet.sequence as u16).to_be_bytes());
        let timestamp = u32::from_be_bytes(packet.bytes[4..8].try_into()?);
        let offset = match timestamp {
            0 => 0,
            18_000 => 3_000,
            36_000 => 7_500,
            54_000 => 8_400,
            _ => return Err("fixture timestamp".into()),
        };
        packet.bytes[4..8].copy_from_slice(&base.wrapping_add(offset).to_be_bytes());
    }
    Ok(packets)
}

fn wire(packets: &[Packet], base: u32) -> Test<Vec<u8>> {
    let mut wire = interleaved(&packet(0, base, false, &nals()?[0]).bytes)?;
    for packet in packets {
        wire.extend_from_slice(&interleaved(&packet.bytes)?);
    }
    Ok(wire)
}

#[test]
fn selected_supplied_and_inband_configuration_publish_only_measured_variable_samples() -> Test {
    for configuration_mode in 0..3 {
        let mut stores = Stores::new()?;
        let root = stores.root.clone();
        let namespace = stores.namespace.clone();
        let mut f = Fixture::configured(
            &mut stores,
            selected()?,
            (configuration_mode == 1).then(configuration).transpose()?,
        )?;
        f.driver.enable_timing_lookahead()?;
        assert!(f.driver.timing_lookahead().is_none());
        if configuration_mode == 2 {
            f.driver.set_allow_inband_parameter_sets(true)?;
        }
        if configuration_mode == 0 {
            f.play()?;
        } else {
            let description = sdp()?
                .split_inclusive("\r\n")
                .filter(|line| !line.starts_with("a=fmtp:"))
                .collect::<String>();
            f.play_description(&description)?;
        }
        assert!(matches!(
            f.driver.enable_timing_lookahead(),
            Err(CaptureError::Backpressure)
        ));
        let base = u32::MAX - 1_000;
        let packets = source(base)?;
        // The third picture closes at packet ten and witnesses picture two's duration.
        // Only the first two measured pictures belong to the explicit final seal.
        f.peer.write_all(&wire(&packets[..10], base)?)?;
        let mut decode_time = 0;
        for (offset, expected_duration) in [(0, 3_000), (3_000, 4_500)] {
            let current = f.next_timing()?;
            let next = f.driver.timing_lookahead().ok_or("complete successor")?;
            assert_eq!(current.key, KEY);
            assert_eq!(next.key, KEY);
            assert_eq!(current.rtp_timestamp, base.wrapping_add(offset));
            assert_eq!(
                next.rtp_timestamp.wrapping_sub(current.rtp_timestamp),
                expected_duration
            );
            assert_ne!(next.boundary, HevcBoundary::EndOfInputUnverified);
            let now = f.tick();
            let timed = f.driver.supply_timing(
                HevcRecordingTiming {
                    decode_time,
                    duration: expected_duration,
                    composition_offset: 0,
                },
                now,
                &f.authority,
                &NeverCancel,
            )?;
            assert!(matches!(
                timed.admission,
                HevcCollectionAdmission::Accepted { .. }
            ));
            f.timed.push(timed);
            decode_time += u64::from(expected_duration);
        }
        assert!(f.driver.timing_lookahead().is_none());
        let now = f.tick();
        let seal = f.driver.seal(now, &f.authority, &NeverCancel)?;
        assert!(seal.window_ready);
        f.seals.push(seal);
        let Step::WindowAccepted(admitted) = f.poll(SocketReadiness::default())? else {
            return Err("measured prefix did not reach the protected writer".into());
        };
        let pending = f.driver.pending().ok_or("pending measured window")?;
        assert_eq!(
            pending
                .samples()
                .iter()
                .map(|sample| sample.duration)
                .collect::<Vec<_>>(),
            [3_000, 4_500]
        );
        assert_eq!(pending.packets()?.len(), 6);
        assert!(f.driver.pin_state().candidate().is_none());
        let now = f.tick();
        let retired = f
            .driver
            .finish_capture(now, &f.authority, &NeverCancel)?
            .ok_or("input retirement")?;
        let capture = retired.capture.as_ref().ok_or("capture retirement")?;
        let Some(Event::Assembly {
            step: HevcAssemblyStep::Accepted(tail),
            ..
        }) = capture.picture_event.as_deref()
        else {
            return Err("unmeasured third picture was not retained".into());
        };
        assert_eq!(
            tail.picture.as_ref().ok_or("third picture")?.timestamp(),
            base.wrapping_add(7_500)
        );
        assert!(capture.collection.pictures.is_empty());
        assert!(
            capture
                .collection
                .sources
                .iter()
                .any(|packet| packet.bytes() == packets[8].bytes)
        );
        assert!(
            !retired
                .connection
                .as_ref()
                .ok_or("native connection")?
                .transport
                .totals
                .peer_eof
        );
        assert_eq!(f.peer.read(&mut [0_u8; 1])?, 0);
        assert_eq!(f.driver.state(), ClientState::Closed);

        let mut publication_order = Vec::new();
        let mut finished = false;
        for _ in 0..128 {
            match f.poll(SocketReadiness::default())? {
                Step::Archive(progress) => match *progress {
                    JournaledArchiveProgress::PinPersisted { .. } => publication_order.push("pin"),
                    JournaledArchiveProgress::WorkConfirmed { .. } => {
                        publication_order.push("work")
                    }
                    JournaledArchiveProgress::Archive(ArchiveWriteProgress::WindowDurable {
                        receipt,
                        ..
                    }) => {
                        assert_eq!(receipt.root, admitted.root);
                        publication_order.push("window");
                    }
                    JournaledArchiveProgress::Archive(ArchiveWriteProgress::CatalogPublished {
                        windows: 1,
                        ..
                    }) => publication_order.push("catalog"),
                    _ => {}
                },
                Step::Finished {
                    archive:
                        ArchiveWriteProgress::Finished {
                            windows: 1,
                            pages: 1,
                            ..
                        },
                    cause: LiveArchiveCompletion::OwnerStopped,
                } => {
                    finished = true;
                    break;
                }
                _ => return Err("storage drain resumed input or changed completion".into()),
            }
        }
        assert!(finished);
        assert_eq!(
            publication_order,
            ["pin", "work", "window", "pin", "work", "catalog"]
        );
        drop(f);
        drop(stores);
        let publisher = LocalRootPublisher::open(&root, store_limits())?;
        let loaded = load_hevc_recording(
            &publisher,
            &admitted.slot,
            admitted.root,
            &scope()?,
            &NeverCancel,
        )?;
        assert_eq!(
            loaded
                .samples()
                .iter()
                .map(|sample| (
                    sample.decode_time,
                    sample.duration,
                    sample.presentation_time
                ))
                .collect::<Vec<_>>(),
            [(0, 3_000, 0), (3_000, 4_500, 3_000)]
        );
        assert_eq!(loaded.source_only_nals(), 1);
        let loaded_packets = loaded.packets()?;
        assert_eq!(loaded_packets.len(), 6);
        for (loaded, original) in loaded_packets.iter().zip(&packets) {
            assert_eq!(loaded.bytes, original.bytes);
        }
        let snapshot =
            HevcArchiveSnapshot::load(&publisher, namespace, archive_limits(), &NeverCancel)?;
        assert_eq!(snapshot.indexed_windows(), 1);
    }
    Ok(())
}

#[test]
fn real_socket_eof_cannot_supply_the_missing_hevc_timing_successor() -> Test {
    let mut stores = Stores::new()?;
    let mut f = Fixture::new(&mut stores, selected()?)?;
    f.driver.enable_timing_lookahead()?;
    f.play()?;
    f.peer.write_all(&input(5)?)?;
    f.peer.shutdown(Shutdown::Write)?;
    let mut stopped = false;
    for _ in 0..32_768 {
        match f.poll(ready())? {
            Step::Stopped { trigger, retained } => {
                let RecordingStep::Capture { event, .. } = *trigger else {
                    return Err("EOF lost capture retirement".into());
                };
                let HevcCapturePoll::Stopped {
                    reason: CollectionStop::EndOfInput,
                    error: None,
                    retained: capture,
                } = *event
                else {
                    return Err("EOF lost the unmeasured-tail cause".into());
                };
                assert!(capture.picture_event.is_some());
                assert!(
                    matches!(capture.event.as_deref(), Some(Event::Ended { tail: Some(tail), .. })
                    if tail.picture.as_ref().is_some_and(|picture| picture.boundary() == HevcBoundary::EndOfInputUnverified))
                );
                assert_eq!(capture.collection.sources.len(), 5);
                assert!(capture.collection.pictures.is_empty());
                assert!(capture.collection.ready.is_none());
                assert!(
                    retained
                        .archive
                        .ok_or("writer retirement")?
                        .writer
                        .archive
                        .snapshot
                        .windows()
                        .is_empty()
                );
                stopped = true;
                break;
            }
            Step::Recording(step) => {
                if matches!(step.as_ref(), RecordingStep::Capture { event, .. }
                    if matches!(event.as_ref(), HevcCapturePoll::TimingRequired(_) | HevcCapturePoll::Window(_) | HevcCapturePoll::Sealed(_)))
                {
                    return Err("EOF fabricated a duration or prepared recording".into());
                }
                f.originals.push(*step);
            }
            _ => return Err("untimed source created archive progress".into()),
        }
        std::thread::yield_now();
    }
    assert!(stopped);
    assert!(f.driver.cancel().is_none());
    Ok(())
}
