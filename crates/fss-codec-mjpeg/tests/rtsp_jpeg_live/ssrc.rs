#![forbid(unsafe_code)]
//! Real sockets keep learned media identity separate from immutable route authority.

use super::*;
use crate::rtsp::tcp::SsrcPolicy;

fn automatic(chunk: usize, digest: bool) -> Test<Fixture> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let (mut config, mut authority) = scope(listener.local_addr()?)?;
    config.binding = config.binding.with_auto_ssrc();
    config.transport.chunk_bytes = chunk;
    authority.binding = config.binding.clone();
    let connection = if digest {
        LiveJpegConnection::connect(config, 0, &authority)?
    } else {
        LiveJpegConnection::connect_unauthenticated(config, 0, &authority)?
    };
    let (peer, _) = listener.accept()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    peer.set_write_timeout(Some(Duration::from_secs(2)))?;
    peer.set_nodelay(true)?;
    Ok(Fixture {
        connection,
        peer,
        authority,
    })
}

fn playing(f: &mut Fixture, digest: bool, advertised: Option<u32>) -> Test {
    assert_eq!(f.connection.bound_key(), None);
    let setup_headers = format!(
        "Session: fixture;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=6-7{}\r\n",
        advertised.map_or_else(String::new, |ssrc| format!(";ssrc={ssrc:08X}"))
    );
    for (command, now, headers, body) in [
        (
            ClientCommand::Describe,
            1,
            "Content-Type: application/sdp\r\n",
            description(),
        ),
        (ClientCommand::Setup, 4, setup_headers.as_str(), ""),
        (ClientCommand::Play, 5, "Session: fixture\r\n", ""),
    ] {
        let mut queued = if digest {
            f.connection
                .request(command, &credentials()?, [now as u8; 16], now, &f.authority)?
        } else {
            f.connection
                .request_unauthenticated(command, now, &f.authority)?
        };
        f.flush(&queued, now)?;
        if digest && command == ClientCommand::Describe {
            let original = challenge(queued.cseq);
            let events = f.receive(&original, 2)?;
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, JpegClientPoll::AuthenticationRequired { .. }))
            );
            assert_eq!(f.connection.bound_key(), None);
            let challenged_cseq = queued.cseq;
            queued = f
                .connection
                .respond(&credentials()?, [3; 16], 3, &f.authority)?;
            assert!(queued.cseq > challenged_cseq);
            assert_eq!(
                queued
                    .challenge
                    .as_ref()
                    .ok_or("original Digest challenge")?
                    .expose_wire(),
                original
            );
            let sent = f.flush(&queued, 3)?;
            assert!(std::str::from_utf8(&sent)?.contains("Authorization: Digest"));
        }
        let at = if command == ClientCommand::Describe {
            3
        } else {
            now
        };
        let events = f.receive(&response(queued.cseq, headers, body), at)?;
        assert!(
            events
                .iter()
                .any(|event| matches!(event, JpegClientPoll::Control { .. }))
        );
        assert_eq!(
            f.connection.bound_key(),
            if command == ClientCommand::Describe {
                None
            } else {
                advertised.map(|ssrc| fss_packet::StreamKey { ssrc, ..KEY })
            }
        );
    }
    assert_eq!(f.connection.state(), ClientState::Playing);
    Ok(())
}

fn source(sequence: u16, ssrc: u32) -> Test<Vec<u8>> {
    let mut packet = packet(sequence, 90_000, true, super::super::scan()?);
    packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
    Ok(interleaved(6, &packet))
}

#[test]
fn plain_and_digest_sockets_learn_once_without_changing_authority_and_decode_actual_pixels() -> Test
{
    for digest in [false, true] {
        for chunk in [1, 17, 4096] {
            for advertised in [None, Some(0x4455_6677)] {
                let mut f = automatic(chunk, digest)?;
                let approved = f.authority.binding.clone();
                playing(&mut f, digest, advertised)?;
                let actual = advertised.unwrap_or(0);
                f.receive(&source(0, actual)?, 6)?;
                let key = fss_packet::StreamKey {
                    ssrc: actual,
                    ..KEY
                };
                assert_eq!(f.connection.bound_key(), Some(key));
                let events = f.receive(&source(1, actual)?, 7)?;
                let frame = super::super::one_frame(events)?;
                assert_eq!(frame.key(), key);
                let digest = fss_core::ContentDigest::sha256(frame.bytes()).bytes();
                let picture = crate::rtsp::jpeg_client::pictures::decode_luma_frame(
                    frame,
                    digest,
                    fss_codec_mjpeg::DecodeLimits::default(),
                    &mut fss_codec_mjpeg::DecodeBudget::new(20_000_000),
                )?;
                assert_eq!(picture.reconstruction().key(), key);
                assert_eq!(picture.pixels().dimensions(), [32, 24]);
                assert!(
                    picture
                        .pixels()
                        .pixels()
                        .iter()
                        .zip(super::super::ORACLE)
                        .all(|(a, b)| a.abs_diff(*b) <= 1)
                );
                assert_eq!(f.authority.binding, approved);
                assert_eq!(f.authority.binding.ssrc_policy(), SsrcPolicy::LearnOnce);
                assert_eq!(f.authority.binding.key().ssrc, 0);
                let retirement = f.connection.cancel().ok_or("live retirement")?;
                assert_eq!(retirement.protocol.source_key, Some(key));
                assert_eq!(f.connection.bound_key(), None);
                assert_eq!(f.peer.read(&mut [0; 1])?, 0);
                assert!(f.connection.cancel().is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn foreign_sender_closes_native_epoch_and_retains_the_original_selected_key() -> Test {
    let mut f = automatic(17, false)?;
    playing(&mut f, false, None)?;
    f.receive(&source(0, 91)?, 6)?;
    let foreign = source(1, 92)?;
    let mut refused = false;
    for event in f.receive(&foreign, 7)? {
        if let JpegClientPoll::Fault {
            retirement, source, ..
        } = event
        {
            assert_eq!(
                retirement.source_key,
                Some(fss_packet::StreamKey { ssrc: 91, ..KEY })
            );
            assert_eq!(
                source.ok_or("foreign original wire")?.expose_wire(),
                foreign
            );
            assert!(retirement.session.remote_session_may_exist);
            refused = true;
        }
    }
    assert!(refused);
    assert_eq!(f.connection.bound_key(), None);
    assert_eq!(f.connection.state(), ClientState::Closed);
    assert_eq!(f.peer.read(&mut [0; 1])?, 0);
    assert!(f.connection.cancel().is_none());
    let failure = f
        .connection
        .request_unauthenticated(ClientCommand::Describe, 8, &f.authority)
        .err()
        .ok_or("closed JPEG owner reopened")?;
    assert_eq!(failure.reason, LiveJpegError::Closed);
    Ok(())
}
