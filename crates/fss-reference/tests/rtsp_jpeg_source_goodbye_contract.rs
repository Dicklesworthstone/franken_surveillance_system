#![forbid(unsafe_code)]
//! Source-scoped RTCP BYE retires incomplete JPEG transport without completing an image.

use fss_packet::jpeg::JpegLimits;
use fss_packet::{ReorderLimits, StreamKey};
use fss_reference::rtsp::client::{ClientCommand as C, ClientConfig, ClientError, ClientState};
use fss_reference::rtsp::jpeg_client::{JpegClientError as E, JpegClientPoll as P, RtspJpegClient};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const KEY: StreamKey = StreamKey {
    ingress: 71,
    generation: 3,
    ssrc: 7,
};

fn interleaved(channel: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![b'$', channel];
    wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn source_goodbye(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![
        0x80, 201, 0, 1, 0, 0, 0, 7, 0x81, 202, 0, 2, 0, 0, 0, 7, 1, 1, b'x', 0, 0x81, 203, 0, 1,
    ];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet
}

fn rtp(sequence: u16, offset: u8, marker: bool) -> Vec<u8> {
    let mut packet = vec![0x80, 26 | if marker { 0x80 } else { 0 }];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&90_000_u32.to_be_bytes());
    packet.extend_from_slice(&KEY.ssrc.to_be_bytes());
    // Baseline RFC 2435 header and one opaque scan byte; no decoder/pixel claim.
    packet.extend_from_slice(&[0, 0, 0, offset, 0, 50, 4, 3, 1]);
    interleaved(0, &packet)
}

fn response(cseq: u32, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn drain(client: &mut RtspJpegClient, now: u64) -> TestResult<Vec<P>> {
    let mut output = Vec::new();
    for _ in 0..128 {
        let event = client.poll(now)?;
        let stop = matches!(
            &event,
            P::Pending { .. } | P::Fault { .. } | P::Ended { .. }
        );
        output.push(event);
        if stop {
            return Ok(output);
        }
    }
    Err("JPEG client did not reach a bounded wait or terminal state".into())
}

fn feed(client: &mut RtspJpegClient, bytes: &[u8], now: u64) -> TestResult<Vec<P>> {
    client.ingest(bytes, now)?;
    drain(client, now)
}

fn playing() -> TestResult<RtspJpegClient> {
    let mut client = RtspJpegClient::new(
        ClientConfig {
            presentation_uri: "rtsp://camera.local/live/".into(),
            control_root_uri: "rtsp://camera.local/live".into(),
            media_index: 0,
            channels: (0, 1),
            response_timeout_ns: 10_000_000_000,
            default_session_timeout_seconds: 60,
        },
        KEY,
        26,
        ReorderLimits::default(),
        JpegLimits::default(),
    )?;
    client.request(C::Describe, 0)?;
    let sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=fixture\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 26\r\na=rtpmap:26 JPEG/90000\r\na=control:track\r\n";
    feed(
        &mut client,
        &response(1, "Content-Type: application/sdp\r\n", sdp),
        1,
    )?;
    assert_eq!(client.state(), ClientState::Described);
    client.request(C::Setup, 2)?;
    feed(
        &mut client,
        &response(
            2,
            "Session: fixture;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
            "",
        ),
        3,
    )?;
    assert_eq!(client.state(), ClientState::Ready);
    client.request(C::Play, 4)?;
    feed(&mut client, &response(3, "Session: fixture\r\n", ""), 5)?;
    assert_eq!(client.state(), ClientState::Playing);
    Ok(client)
}

#[test]
fn selected_source_bye_retires_partial_image_queue_and_following_wire_once() -> TestResult {
    let mut client = playing()?;
    feed(&mut client, &rtp(0, 0, false), 6)?;
    feed(&mut client, &rtp(1, 0, false), 7)?;
    feed(&mut client, &rtp(3, 2, true), 8)?;
    client.request(C::KeepAlive, 9)?;
    let bye = interleaved(1, &source_goodbye(KEY.ssrc));
    let after = rtp(2, 1, false);
    client.ingest(&[bye.as_slice(), after.as_slice()].concat(), 10)?;
    let mut fault = None;
    for event in drain(&mut client, 10)? {
        if let P::Fault {
            reason,
            retirement,
            source,
        } = event
        {
            fault = Some((reason, retirement, source));
        }
    }
    let (reason, retirement, source) = fault.ok_or("missing JPEG source termination")?;
    assert_eq!(reason, E::Session(ClientError::SourceEnded));
    assert_eq!(source.ok_or("missing exact BYE source")?.expose_wire(), bye);
    assert_eq!(retirement.wire.expose(), after);
    assert!(retirement.session.remote_session_may_exist);
    assert_eq!(retirement.session.pending_cseq, Some(4));
    let jpeg = retirement.jpeg.ok_or("missing JPEG retirement")?;
    assert_eq!(jpeg.queue.packets, 1);
    assert!(jpeg.fragment.is_some());
    assert_eq!(client.state(), ClientState::Closed);
    assert_eq!(client.queued_rtp_bytes(), 0);
    assert_eq!(client.retained_frame_bytes(), 0);
    assert_eq!(client.next_wake_ns(), None);
    assert!(client.ingest(&after, 11).is_err());
    assert!(matches!(
        client.poll(11)?,
        P::Ended {
            media: None,
            retirement: None
        }
    ));
    Ok(())
}

#[test]
fn unrelated_and_invalid_bye_do_not_close_jpeg_source() -> TestResult {
    let mut client = playing()?;
    for (now, packet, valid) in [
        (6, source_goodbye(KEY.ssrc + 1), true),
        (
            7,
            [source_goodbye(KEY.ssrc), vec![0x80, 200, 0, 0]].concat(),
            false,
        ),
    ] {
        let wire = interleaved(1, &packet);
        let output = feed(&mut client, &wire, now)?;
        assert!(output.iter().any(|event| matches!(event,
            P::Rtcp { source, validation } if source.expose_wire() == wire && validation.is_ok() == valid
        )));
        assert!(
            output
                .iter()
                .all(|event| !matches!(event, P::Fault { .. } | P::Ended { .. }))
        );
        assert_eq!(client.state(), ClientState::Playing);
    }
    assert!(
        feed(&mut client, &rtp(0, 0, false), 8)?
            .iter()
            .any(|event| matches!(event, P::Rtp { .. }))
    );
    Ok(())
}
