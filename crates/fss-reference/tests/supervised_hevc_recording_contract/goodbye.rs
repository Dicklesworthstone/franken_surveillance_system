#![forbid(unsafe_code)]
//! BYE transfers unfinished source ownership before stopping supervision.

use super::*;
use fss_reference::rtsp::client::ClientError;
use fss_reference::rtsp::hevc_client::HevcClientError;
use fss_reference::rtsp::recording_collector::CollectionStop;

#[test]
fn supervised_hevc_bye_retains_incomplete_picture_and_never_retries() -> Test {
    for chunk in [1, 7, 4096] {
        for (channel, expected) in [
            (1, ReconnectStop::SourceEnded),
            (2, ReconnectStop::PermanentFailure),
        ] {
            let mut fixture = Fixture::playing(chunk, false, 2)?;
            fixture.probation()?;
            // Retain parameter sets and one IDR without a following picture boundary.
            for (i, packet) in input()?[..4].iter().enumerate() {
                assert_eq!(
                    fixture.feed(&packet.bytes, 20 + u64::try_from(i)?, true)?,
                    Stop::Pending,
                );
            }
            let reserved = fixture.driver.resource_budget();
            let payload = [
                0x80, 201, 0, 1, 0, 0, 0, 7, 0x81, 202, 0, 2, 0, 0, 0, 7, 1, 1, b'x', 0, 0x81, 203,
                0, 1, 0, 0, 0, 7,
            ];
            let mut wire = framed(&payload)?;
            wire[1] = channel;
            let before = fixture.raw.len();
            fixture.peer.write_all(&wire)?;
            assert_eq!(
                fixture.drain(30, true, before + wire.len(), true)?,
                Stop::Stopped,
            );
            assert_eq!(&fixture.raw[before..], wire);
            assert!(fixture.windows.is_empty());
            assert!(fixture.timed.is_empty());
            assert!(fixture.seals.is_empty());
            assert_eq!(fixture.transports.len(), 1);
            assert!(!fixture.transports[0].totals.peer_eof);
            let Some(HevcCapturePoll::Stopped {
                reason: CollectionStop::InputDiscontinuity,
                error: None,
                retained,
            }) = fixture.terminal.as_ref()
            else {
                return Err("source end lost its explicit capture invalidation".into());
            };
            assert!(!retained.collection.sources.is_empty());
            assert!(retained.collection.ready.is_none());
            let Some(Event::Client {
                event,
                work: Some(work),
            }) = retained.event.as_deref()
            else {
                return Err("source end lost the original terminal event".into());
            };
            assert!(work.picture.is_some());
            let HevcClientPoll::Fault {
                reason,
                source: Some(source),
                ..
            } = event.as_ref()
            else {
                return Err("source end lost the original interleaved frame".into());
            };
            assert_eq!(
                reason,
                &HevcClientError::Session(if channel == 1 {
                    ClientError::SourceEnded
                } else {
                    ClientError::MediaNotAdmitted
                })
            );
            assert_eq!(source.expose_wire(), wire);
            assert_eq!(fixture.driver.status(), ReconnectStatus::Stopped(expected));
            assert_eq!(fixture.driver.resource_budget(), reserved);
            assert!(
                fixture
                    .driver
                    .acknowledge_retirement(31, &fixture.authority)
                    .is_err()
            );
            assert!(fixture.driver.cancel().is_none());
            assert_eq!(fixture.driver.status(), ReconnectStatus::Stopped(expected));
            assert_eq!(fixture.driver.next_wake_ns(), None);
            fixture.no_connection()?;
        }
    }
    Ok(())
}
