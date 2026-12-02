#![forbid(unsafe_code)]
//! Sender selection preserves native RTP/JPEG source maps and decoder lineage.

use super::*;
use crate::rtsp::tcp::SsrcPolicy;

fn selected_key(ssrc: u32) -> StreamKey {
    StreamKey { ssrc, ..KEY }
}

fn opened_with_policy(
    payload: u8,
    key: StreamKey,
    policy: SsrcPolicy,
    advertised: Option<u32>,
) -> Test<RtspJpegClient> {
    let mut client = RtspJpegClient::new_with_ssrc_policy(
        config(),
        key,
        payload,
        ReorderLimits::default(),
        JpegLimits::default(),
        policy,
    )?;
    assert_eq!(
        client.bound_key(),
        (policy == SsrcPolicy::Pinned).then_some(key)
    );
    let transport = format!(
        "RTP/AVP/TCP;unicast;interleaved=0-1{}",
        advertised.map_or_else(String::new, |ssrc| format!(";ssrc={ssrc:08X}"))
    );
    for (command, headers, body, now) in [
        (
            C::Describe,
            vec![("Content-Type", "application/sdp")],
            description(payload, false),
            1,
        ),
        (
            C::Setup,
            vec![
                ("Session", "fixture-session;timeout=60"),
                ("Transport", transport.as_str()),
            ],
            vec![],
            2,
        ),
        (C::Play, vec![("Session", "fixture-session")], vec![], 3),
    ] {
        let request = client.request(command, now)?;
        let events = feed(
            &mut client,
            &response(request.cseq(), 200, &headers, &body),
            7,
            now,
        )?;
        assert!(!events.iter().any(|event| matches!(event, P::Fault { .. })));
    }
    assert_eq!(client.state(), ClientState::Playing);
    Ok(client)
}

fn source_packet(payload: u8, sequence: u16, ssrc: u32) -> Test<Vec<u8>> {
    let mut packet = packet(payload, sequence, 0..scan()?.len(), true)?;
    packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
    Ok(packet)
}

fn complete(client: &mut RtspJpegClient, payload: u8, ssrc: u32, chunk: usize) -> Test<JpegFrame> {
    let first = interleaved(0, &source_packet(payload, 0, ssrc)?);
    let output = feed(client, &first, chunk, 4)?;
    assert!(
        output
            .iter()
            .any(|event| matches!(event, P::Rtp { source, .. } if source.expose_wire() == first))
    );
    assert_eq!(client.bound_key().map(|key| key.ssrc), Some(ssrc));
    let second = interleaved(0, &source_packet(payload, 1, ssrc)?);
    let output = feed(client, &second, chunk, 5)?;
    let key = client.bound_key().ok_or("selected sender")?;
    assert!(
        output
            .iter()
            .any(|event| matches!(event, P::Rtp { source, .. } if source.expose_wire() == second))
    );
    assert!(output.iter().any(|event| matches!(event,
        P::Jpeg(JpegReceivePoll::Packet { source, .. }) if source.key() == key
    )));
    one_frame(output)
}

fn goodbye(ssrc: u32) -> Vec<u8> {
    let mut bytes = vec![0x80, 201, 0, 1];
    bytes.extend_from_slice(&ssrc.to_be_bytes());
    bytes.extend_from_slice(&[0x81, 202, 0, 2]);
    bytes.extend_from_slice(&ssrc.to_be_bytes());
    bytes.extend_from_slice(&[1, 1, b'x', 0, 0x81, 203, 0, 1]);
    bytes.extend_from_slice(&ssrc.to_be_bytes());
    bytes
}

#[test]
fn setup_or_first_selected_rtp_binds_once_and_native_pixels_keep_the_actual_key() -> Test {
    for payload in [26, 107] {
        for advertised in [None, Some(0), Some(0x1234_5678)] {
            for chunk in [1, 13, 4096] {
                let actual = advertised.unwrap_or(0xaabb_ccdd);
                let mut client =
                    opened_with_policy(payload, KEY, SsrcPolicy::LearnOnce, advertised)?;
                assert_eq!(client.bound_key(), advertised.map(selected_key));
                let frame = complete(&mut client, payload, actual, chunk)?;
                let key = selected_key(actual);
                assert_eq!(frame.key(), key);
                let digest = ContentDigest::sha256(frame.bytes()).bytes();
                let picture = decode_luma_frame(
                    frame,
                    digest,
                    DecodeLimits::default(),
                    &mut DecodeBudget::new(20_000_000),
                )?;
                assert_eq!(picture.reconstruction().key(), key);
                assert_eq!(picture.pixels().dimensions(), [32, 24]);
                assert_eq!(picture.pixels().receipt().encoded_sha256, digest);
                assert!(
                    picture
                        .pixels()
                        .pixels()
                        .iter()
                        .zip(ORACLE)
                        .all(|(a, b)| a.abs_diff(*b) <= 1)
                );
                assert_eq!(client.cancel().source_key, Some(key));
            }
        }
    }
    Ok(())
}

#[test]
fn learned_and_explicitly_pinned_zero_produce_identical_source_maps_and_jpeg_bytes() -> Test {
    let key = selected_key(0);
    let mut pinned = opened_with_policy(26, key, SsrcPolicy::Pinned, Some(0))?;
    let mut learned = opened_with_policy(26, KEY, SsrcPolicy::LearnOnce, None)?;
    let pinned = complete(&mut pinned, 26, 0, 17)?;
    let learned = complete(&mut learned, 26, 0, 17)?;
    assert_eq!(pinned.key(), key);
    assert_eq!(learned.key(), key);
    assert_eq!(pinned.bytes(), learned.bytes());
    assert_eq!(pinned.fragments(), learned.fragments());
    assert_eq!(pinned.source_spans(), learned.source_spans());
    assert_eq!(pinned.header_sources(), learned.header_sources());
    assert_eq!(pinned.generated_ranges(), learned.generated_ranges());
    Ok(())
}

#[test]
fn wrong_channel_payload_and_malformed_rtp_never_select_a_sender() -> Test {
    for case in 0..8 {
        let mut client = opened_with_policy(26, KEY, SsrcPolicy::LearnOnce, None)?;
        let mut packet = source_packet(26, 0, 0x4455_6677)?;
        let channel = match case {
            0 => 2,
            1 => {
                packet[1] = 107 | 0x80;
                0
            }
            2 => {
                packet[0] = 0x40;
                0
            }
            3 => {
                packet.truncate(8);
                0
            }
            4 => {
                packet.truncate(12);
                0
            }
            5 => {
                packet[0] |= 0x10;
                packet.truncate(14);
                0
            }
            6 => {
                packet[0] |= 0x20;
                *packet.last_mut().ok_or("scan byte")? = 0;
                0
            }
            _ => {
                packet[0] |= 15;
                packet.truncate(16);
                0
            }
        };
        let wire = interleaved(channel, &packet);
        let mut fault = None;
        for event in feed(&mut client, &wire, wire.len(), 4)? {
            if let P::Fault {
                retirement, source, ..
            } = event
            {
                fault = Some((retirement, source));
            }
        }
        let (retirement, source) = fault.ok_or("invalid first packet was not refused")?;
        assert_eq!(client.bound_key(), None);
        assert_eq!(retirement.source_key, None);
        assert!(retirement.jpeg.is_none());
        assert_eq!(source.ok_or("invalid original frame")?.expose_wire(), wire);
        assert_eq!(client.state(), ClientState::Closed);
        assert!(
            client
                .ingest(&interleaved(0, &source_packet(26, 1, 7)?), 5)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn changed_sender_is_refused_without_rebinding_or_losing_following_wire() -> Test {
    for actual in [0, 0x1122_3344] {
        for advertised in [None, Some(actual)] {
            let mut client = opened_with_policy(26, KEY, SsrcPolicy::LearnOnce, advertised)?;
            feed(
                &mut client,
                &interleaved(0, &source_packet(26, 0, actual)?),
                4096,
                4,
            )?;
            let foreign = interleaved(0, &source_packet(26, 1, actual.wrapping_add(1))?);
            let following = interleaved(0, &source_packet(26, 2, actual)?);
            let wire = [foreign.as_slice(), following.as_slice()].concat();
            let mut fault = None;
            for event in feed(&mut client, &wire, wire.len(), 5)? {
                if let P::Fault {
                    retirement, source, ..
                } = event
                {
                    fault = Some((retirement, source));
                }
            }
            let (retirement, source) = fault.ok_or("changed sender not refused")?;
            assert_eq!(retirement.source_key, Some(selected_key(actual)));
            assert_eq!(client.bound_key(), Some(selected_key(actual)));
            assert_eq!(
                source.ok_or("foreign original frame")?.expose_wire(),
                foreign
            );
            assert_eq!(retirement.wire.expose(), following);
            assert!(retirement.session.remote_session_may_exist);
            assert_eq!(client.state(), ClientState::Closed);
        }
    }
    Ok(())
}

#[test]
fn rtcp_cannot_bind_even_zero_and_selected_zero_bye_preserves_its_actual_identity() -> Test {
    let mut client = opened_with_policy(26, selected_key(0), SsrcPolicy::LearnOnce, None)?;
    let bye = interleaved(1, &goodbye(0));
    let events = feed(&mut client, &bye, 3, 4)?;
    assert!(events.iter().any(|event| matches!(event, P::Rtcp { source, validation: Ok(3) } if source.expose_wire() == bye)));
    assert_eq!(client.bound_key(), None);
    assert_eq!(client.state(), ClientState::Playing);
    feed(
        &mut client,
        &interleaved(0, &source_packet(26, 0, 0)?),
        4096,
        5,
    )?;
    assert_eq!(client.bound_key(), Some(selected_key(0)));
    let invalid = interleaved(1, &[goodbye(0), vec![0x80, 200, 0, 0]].concat());
    assert!(
        feed(&mut client, &invalid, 3, 6)?
            .iter()
            .any(|event| matches!(
                event,
                P::Rtcp {
                    validation: Err(_),
                    ..
                }
            ))
    );
    assert_eq!(client.state(), ClientState::Playing);
    let mut ended = false;
    for event in feed(&mut client, &bye, 3, 7)? {
        if let P::Fault {
            reason: E::Session(ClientError::SourceEnded),
            retirement,
            source,
        } = event
        {
            assert_eq!(retirement.source_key, Some(selected_key(0)));
            assert_eq!(source.ok_or("source BYE")?.expose_wire(), bye);
            ended = true;
        }
    }
    assert!(ended);
    Ok(())
}

#[test]
fn a_fresh_explicit_generation_learns_independently_and_cannot_relabel_the_old_retirement() -> Test
{
    let mut first = opened_with_policy(26, KEY, SsrcPolicy::LearnOnce, None)?;
    feed(
        &mut first,
        &interleaved(0, &source_packet(26, 0, 99)?),
        4096,
        4,
    )?;
    let old = first.cancel();
    let next_key = StreamKey {
        generation: KEY.generation + 1,
        ..KEY
    };
    let mut second = opened_with_policy(26, next_key, SsrcPolicy::LearnOnce, Some(0))?;
    assert_eq!(old.source_key, Some(selected_key(99)));
    assert_eq!(
        second.bound_key(),
        Some(StreamKey {
            ssrc: 0,
            ..next_key
        })
    );
    let frame = complete(&mut second, 26, 0, 4096)?;
    assert_eq!(frame.key().generation, next_key.generation);
    assert_eq!(old.source_key, Some(selected_key(99)));
    Ok(())
}
