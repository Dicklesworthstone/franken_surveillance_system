#![forbid(unsafe_code)]
//! Deterministic transfer schedules; pixel reconstruction is checked by loopback tests.

use super::*;

// APP data embeds thumbnail SOI/EOI; entropy includes stuffing and a restart marker.
const JPEG: &[u8] = &[
    0xff, 0xd8, 0xff, 0xe1, 0x00, 0x08, 0xff, 0xd8, 0xff, 0xd9, 0x00, 0x00, 0xff, 0xda, 0x00, 0x02,
    0x17, 0xff, 0x00, 0x28, 0xff, 0xd0, 0x39, 0xff, 0xd9,
];

fn decoder(generation: u64) -> HttpSourceDecoder {
    HttpSourceDecoder::new(&SensorId::parse("sensor:http-framing").unwrap(), generation).unwrap()
}

fn consume(
    decoder: &mut HttpSourceDecoder,
    wire: &[u8],
    eof: bool,
    frames: &mut Vec<HttpSourceFrame>,
) -> Result<bool, SensorDisconnectReason> {
    let mut offset = 0;
    for _ in 0..10000 {
        let step = decoder.advance(&wire[offset..], eof)?;
        offset += step.consumed;
        let emitted = step.frame.is_some();
        if let Some(frame) = step.frame {
            frames.push(frame);
        }
        if step.finished {
            assert_eq!(offset, wire.len());
            return Ok(true);
        }
        if offset == wire.len() && !emitted {
            return Ok(false);
        }
    }
    panic!("decoder failed to yield or finish within bounded test input");
}

fn snapshot(header_fields: &str, body: &[u8]) -> Vec<u8> {
    let mut wire =
        format!("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n{header_fields}\r\n").into_bytes();
    wire.extend_from_slice(body);
    wire
}

fn multipart(jpegs: &[&[u8]]) -> Vec<u8> {
    let mut entity = Vec::new();
    for jpeg in jpegs {
        entity.extend_from_slice(
            format!(
                "--camera\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                jpeg.len()
            )
            .as_bytes(),
        );
        entity.extend_from_slice(jpeg);
        entity.extend_from_slice(b"\r\n");
    }
    entity.extend_from_slice(b"--camera--\r\n");
    entity
}

fn chunked(entity: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut offset = 0;
    for length in [1, 2, 7, 3, 13].into_iter().cycle() {
        if offset == entity.len() {
            break;
        }
        let end = (offset + length).min(entity.len());
        wire.extend_from_slice(format!("{:x}\r\n", end - offset).as_bytes());
        wire.extend_from_slice(&entity[offset..end]);
        wire.extend_from_slice(b"\r\n");
        offset = end;
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    wire
}

#[test]
fn content_length_snapshot_preserves_every_wire_split_and_completes_without_eof() {
    let wire = snapshot(&format!("Content-Length: {}\r\n", JPEG.len()), JPEG);
    for split in 0..=wire.len() {
        let mut decoder = decoder(1);
        let mut frames = Vec::new();
        let complete = consume(&mut decoder, &wire[..split], false, &mut frames).unwrap();
        if !complete {
            assert!(consume(&mut decoder, &wire[split..], false, &mut frames).unwrap());
        }
        assert_eq!(frames.len(), 1, "wire split {split}");
        assert_eq!(frames[0].bytes(), JPEG);
    }
}

#[test]
fn chunked_multipart_preserves_jpeg_bytes_and_maps_at_every_transport_split() {
    let mut jpeg2 = JPEG.to_vec();
    jpeg2[16] = 0x41;
    let entity = multipart(&[JPEG, &jpeg2]);
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=camera\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&chunked(&entity));
    for split in 0..=wire.len() {
        let mut decoder = decoder(2);
        let mut frames = Vec::new();
        let complete = consume(&mut decoder, &wire[..split], false, &mut frames).unwrap();
        if !complete {
            assert!(consume(&mut decoder, &wire[split..], false, &mut frames).unwrap());
        }
        assert_eq!(frames.len(), 2, "wire split {split}");
        for (frame, expected) in frames.iter().zip([JPEG, jpeg2.as_slice()]) {
            assert_eq!(frame.bytes(), expected);
            let HttpSourceFrame::Multipart(frame) = frame else {
                panic!("wrong representation")
            };
            let mut mapped = Vec::new();
            for span in frame.source_spans() {
                mapped.extend_from_slice(
                    &wire[span.wire_range[0] as usize..span.wire_range[1] as usize],
                );
            }
            assert_eq!(
                mapped, expected,
                "MIME and chunk wrappers must not enter source bytes"
            );
            assert_eq!(frame.head().wire.generation, 2);
        }
    }
}

#[test]
fn final_jpeg_waits_for_declared_length_chunk_terminator_or_actual_eof() {
    let mut frames = Vec::new();
    let mut close_decoder = decoder(1);
    assert!(!consume(&mut close_decoder, &snapshot("", JPEG), false, &mut frames).unwrap());
    assert!(
        frames.is_empty(),
        "an image EOI does not establish HTTP EOF"
    );
    assert!(consume(&mut close_decoder, &[], true, &mut frames).unwrap());
    assert_eq!(frames[0].bytes(), JPEG);

    let mut frames = Vec::new();
    let mut chunk_decoder = decoder(1);
    let wire = snapshot("Transfer-Encoding: chunked\r\n", &chunked(JPEG));
    assert!(
        !consume(
            &mut chunk_decoder,
            &wire[..wire.len() - 5],
            false,
            &mut frames
        )
        .unwrap()
    );
    assert!(frames.is_empty());
    assert!(consume(&mut chunk_decoder, b"0\r\n\r\n", false, &mut frames).unwrap());
    assert_eq!(frames[0].bytes(), JPEG);

    let mut frames = Vec::new();
    let mut truncated = decoder(1);
    let wire = snapshot(&format!("Content-Length: {}\r\n", JPEG.len() + 1), JPEG);
    assert!(!consume(&mut truncated, &wire, false, &mut frames).unwrap());
    assert!(consume(&mut truncated, &[], true, &mut frames).is_err());
    assert!(
        frames.is_empty(),
        "a shorter body must not publish its complete-looking image"
    );
}

#[test]
fn ambiguous_malformed_and_truncated_responses_never_resynchronize_to_a_jpeg() {
    let length = JPEG.len();
    let fields = [
        format!("Content-Length: {length}\r\nTransfer-Encoding: chunked\r\n"),
        format!("Content-Length: {length}\r\nContent-Length: {length}\r\n"),
        format!("Content-Length: {length}\r\nContent-Encoding: gzip\r\n"),
        "Transfer-Encoding: gzip, chunked\r\n".to_owned(),
    ];
    for fields in fields {
        let mut decoder = decoder(1);
        let mut frames = Vec::new();
        assert!(consume(&mut decoder, &snapshot(&fields, JPEG), true, &mut frames).is_err());
        assert!(frames.is_empty());
        assert!(
            decoder.advance(&snapshot("", JPEG), true).is_err(),
            "failure must latch"
        );
    }

    for invalid in [
        b"z\r\n".to_vec(),
        [format!("{length:x}\r\n").as_bytes(), JPEG, b"!\n0\r\n\r\n"].concat(),
        [
            format!("{length:x}\r\n").as_bytes(),
            JPEG,
            b"\r\n0\r\nContent-Length: 0\r\n\r\n",
        ]
        .concat(),
        [format!("{length:x}\r\n").as_bytes(), JPEG, b"\r\n"].concat(),
    ] {
        let mut decoder = decoder(1);
        let mut frames = Vec::new();
        let wire = snapshot("Transfer-Encoding: chunked\r\n", &invalid);
        assert!(consume(&mut decoder, &wire, true, &mut frames).is_err());
        assert!(frames.is_empty());
    }
    for invalid in [
        [b"garbage".as_slice(), JPEG].concat(),
        [JPEG, JPEG].concat(),
        JPEG[..JPEG.len() - 1].to_vec(),
    ] {
        let mut decoder = decoder(1);
        let mut frames = Vec::new();
        assert!(consume(&mut decoder, &snapshot("", &invalid), true, &mut frames).is_err());
        assert!(frames.is_empty());
    }
}

#[test]
fn multipart_final_image_requires_both_mime_and_http_termination() {
    let entity = multipart(&[JPEG]);
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=camera\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&chunked(&entity));
    wire.truncate(wire.len() - 5);
    let mut decoder = decoder(1);
    let mut frames = Vec::new();
    assert!(!consume(&mut decoder, &wire, false, &mut frames).unwrap());
    assert!(frames.is_empty());
    assert!(consume(&mut decoder, &[], true, &mut frames).is_err());
    assert!(frames.is_empty());

    let mut decoder = self::decoder(1);
    let mut wire =
        b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=camera\r\n\r\n"
            .to_vec();
    wire.extend_from_slice(&entity[..entity.len() - b"--camera--\r\n".len()]);
    assert!(consume(&mut decoder, &wire, true, &mut frames).is_err());
    assert!(
        frames.is_empty(),
        "a JPEG EOI cannot replace a missing MIME delimiter"
    );
}

#[test]
fn header_bounds_and_authentication_fail_closed_without_camera_bytes() {
    let mut oversized = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n".to_vec();
    for _ in 0..6 {
        oversized.extend_from_slice(b"X-Padding: ");
        oversized.extend_from_slice(&[b'x'; 3000]);
        oversized.extend_from_slice(b"\r\n");
    }
    oversized.extend_from_slice(b"\r\n");
    oversized.extend_from_slice(JPEG);
    let mut frames = Vec::new();
    assert!(consume(&mut decoder(1), &oversized, true, &mut frames).is_err());
    for status in [401, 403] {
        let wire = format!("HTTP/1.1 {status} Denied\r\nContent-Length: 0\r\n\r\n");
        assert!(matches!(
            consume(&mut decoder(1), wire.as_bytes(), true, &mut frames),
            Err(SensorDisconnectReason::AuthFailure)
        ));
    }
    assert!(frames.is_empty());
}
