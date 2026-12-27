#![forbid(unsafe_code)]
//! The supervised daemon HTTP adapter, exercised with actual loopback sockets and JPEGs.
//! No camera, credential, HTTP client library, or external codec is used.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_core::{ContentDigest, SensorId};
use fss_daemon::{
    CameraAdapterKind, CameraFrame, CameraManifestEntry, NetworkAdapterDriver, SensorDriver,
    SensorDriverEvent,
};
use fss_reference::ingest::model_pool::{CameraPriorityTier, FramePixelInput};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn jpeg(seed: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let pixels: Vec<u8> = (0..16 * 16 * 3)
        .map(|n| seed.wrapping_add((n * 7) as u8))
        .collect();
    Ok(encode_jpeg(
        16,
        16,
        &pixels,
        ContentDigest::sha256(&pixels).bytes(),
        EncodeConfig {
            quality: 85,
            format: PixelFormat::Rgb,
        },
        &EncodeLimits::default(),
        &mut EncodeBudget::new(10_000_000),
    )?
    .into_bytes())
}

fn driver(addr: SocketAddr) -> Result<NetworkAdapterDriver, Box<dyn std::error::Error>> {
    Ok(NetworkAdapterDriver::new(&CameraManifestEntry {
        sensor_id: SensorId::parse("sensor:http-transfer")?,
        adapter: CameraAdapterKind::OnvifHttp,
        endpoint: format!("http://{addr}/camera"),
        secret_id: None,
        priority_tier: CameraPriorityTier::Standard,
        primary_zone: "entry".to_owned(),
        zones: BTreeSet::from(["entry".to_owned()]),
        dimensions: [16, 16],
        osd_ignore_rects: Vec::new(),
        failure_domains: BTreeSet::from(["network:loopback".to_owned()]),
        reconnect_min_ms: 10,
        reconnect_max_ms: 100,
        stall_timeout_ms: 1000,
        ring_max_frames: 8,
        ring_max_bytes: 1024 * 1024,
        retain_hot_ns: None,
        max_sensor_bytes: None,
        gop_frames: 1,
        auth_realm: None,
        allow_inband_sps_pps: false,
        setup_companion_tracks: false,
    }))
}

fn read_request(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut request = Vec::new();
    let mut buffer = [0; 1024];
    while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let count = stream.read(&mut buffer)?;
        if count == 0 || request.len() + count > 16 * 1024 {
            return Err(io::Error::other("missing bounded HTTP request"));
        }
        request.extend_from_slice(&buffer[..count]);
    }
    assert!(request.starts_with(b"GET /camera HTTP/1.1\r\n"));
    assert!(
        request
            .windows(b"Accept-Encoding: identity".len())
            .any(|bytes| bytes == b"Accept-Encoding: identity")
    );
    Ok(())
}

struct Server {
    addr: SocketAddr,
    sent: mpsc::Receiver<()>,
    close: mpsc::Sender<()>,
    join: Option<JoinHandle<io::Result<()>>>,
}

impl Server {
    fn once(wire: Vec<u8>, keep_open: bool) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (sent_tx, sent) = mpsc::channel();
        let (close, close_rx) = mpsc::channel();
        let join = thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            read_request(&mut stream)?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
            // Deliberately split even the HTTP control syntax across socket writes.
            for fragment in wire.chunks(13) {
                if let Err(error) = stream.write_all(fragment) {
                    // An early framing refusal may close before the planted bad
                    // response's suffix is sent. That is the expected boundary.
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ) {
                        return Ok(());
                    }
                    return Err(error);
                }
            }
            let _ = sent_tx.send(());
            if keep_open {
                let _ = close_rx.recv_timeout(Duration::from_secs(3));
            }
            Ok(())
        });
        Ok(Self {
            addr,
            sent,
            close,
            join: Some(join),
        })
    }

    fn finish(mut self) -> TestResult {
        let _ = self.close.send(());
        self.join
            .take()
            .ok_or("HTTP fixture thread handle missing")?
            .join()
            .map_err(|_| "HTTP fixture thread panicked")??;
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.close.send(());
    }
}

fn poll_frame(
    driver: &mut NetworkAdapterDriver,
) -> Result<Arc<CameraFrame>, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match driver.poll_frame(1_700_000_000_000_000_000) {
            SensorDriverEvent::Frame(frame) => return Ok(frame),
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(1)),
            SensorDriverEvent::Disconnected(reason) => {
                return Err(format!("unexpected HTTP disconnect: {reason:?}").into());
            }
        }
    }
    Err("timed out waiting for HTTP camera frame".into())
}

fn assert_source(frame: &CameraFrame, expected: &[u8]) -> TestResult {
    assert_eq!(frame.encoded_payload, expected);
    assert_eq!(frame.source_digest, ContentDigest::sha256(expected));
    assert_eq!(frame.dimensions, [16, 16]);
    let FramePixelInput::Rgb { pixels } = &frame.pixels else {
        return Err("expected native decoded RGB".into());
    };
    assert_eq!(pixels.len(), 16 * 16 * 3);
    assert!(pixels.iter().any(|byte| *byte != pixels[0]));
    Ok(())
}

fn snapshot(jpeg: &[u8], extra_fields: &str) -> Vec<u8> {
    let mut wire =
        format!("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n{extra_fields}\r\n").into_bytes();
    wire.extend_from_slice(jpeg);
    wire
}

#[test]
fn chunked_mjpeg_decodes_exact_frames_across_jpeg_chunk_boundaries() -> TestResult {
    let first = jpeg(17)?;
    let second = jpeg(93)?;
    let mut entity = Vec::new();
    for image in [&first, &second] {
        entity.extend_from_slice(
            format!(
                "--camera\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                image.len()
            )
            .as_bytes(),
        );
        entity.extend_from_slice(image);
        entity.extend_from_slice(b"\r\n");
    }
    entity.extend_from_slice(b"--camera--\r\n");
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=camera\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    // One-byte HTTP chunks cut through marker lengths, tables, entropy and MIME boundaries.
    for byte in entity {
        wire.extend_from_slice(b"1\r\n");
        wire.push(byte);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    let server = Server::once(wire, true)?;
    let mut driver = driver(server.addr)?;
    driver
        .connect(1)
        .map_err(|reason| format!("connect: {reason:?}"))?;
    let frame1 = poll_frame(&mut driver)?;
    let frame2 = poll_frame(&mut driver)?;
    assert_source(&frame1, &first)?;
    assert_source(&frame2, &second)?;
    assert_eq!((frame1.sequence, frame2.sequence), (1, 2));
    assert_eq!(frame1.stream_id, frame2.stream_id);
    assert!(!frame1.discontinuity_before && !frame2.discontinuity_before);
    assert_eq!(driver.total_connections(), 1);
    assert_eq!(
        driver.active_session_count(),
        0,
        "zero chunk completes without waiting for socket EOF"
    );
    server.finish()
}

#[test]
fn content_length_snapshot_completes_on_an_open_keepalive_connection() -> TestResult {
    let image = jpeg(35)?;
    let wire = snapshot(&image, &format!("Content-Length: {}\r\n", image.len()));
    let server = Server::once(wire, true)?;
    let mut driver = driver(server.addr)?;
    driver
        .connect(1)
        .map_err(|reason| format!("connect: {reason:?}"))?;
    assert_source(poll_frame(&mut driver)?.as_ref(), &image)?;
    assert_eq!(driver.active_session_count(), 0);
    server.finish()
}

#[test]
fn close_delimited_snapshot_waits_for_observed_socket_eof() -> TestResult {
    let image = jpeg(69)?;
    let server = Server::once(snapshot(&image, ""), true)?;
    let mut driver = driver(server.addr)?;
    driver
        .connect(1)
        .map_err(|reason| format!("connect: {reason:?}"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(matches!(driver.poll_frame(1), SensorDriverEvent::Idle));
        if server.sent.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..4 {
        assert!(matches!(driver.poll_frame(2), SensorDriverEvent::Idle));
    }
    server.close.send(())?;
    assert_source(poll_frame(&mut driver)?.as_ref(), &image)?;
    assert_eq!(driver.active_session_count(), 0);
    server.finish()
}

#[test]
fn malformed_transfer_never_emits_complete_looking_images() -> TestResult {
    let image = jpeg(29)?;
    let length = image.len();
    let cases = [
        snapshot(
            &image,
            &format!("Content-Length: {length}\r\nTransfer-Encoding: chunked\r\n"),
        ),
        snapshot(
            &image,
            &format!("Content-Length: {length}\r\nContent-Length: {length}\r\n"),
        ),
        snapshot(&image, &format!("Content-Length: {}\r\n", length + 1)),
        snapshot(
            &[
                format!("{length:x}\r\n").as_bytes(),
                &image,
                b"!\n0\r\n\r\n",
            ]
            .concat(),
            "Transfer-Encoding: chunked\r\n",
        ),
        snapshot(
            &[format!("{length:x}\r\n").as_bytes(), &image, b"\r\n"].concat(),
            "Transfer-Encoding: chunked\r\n",
        ),
    ];
    for (index, wire) in cases.into_iter().enumerate() {
        let server = Server::once(wire, false)?;
        let mut driver = driver(server.addr)?;
        driver
            .connect(1)
            .map_err(|reason| format!("connect: {reason:?}"))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match driver.poll_frame(1) {
                SensorDriverEvent::Disconnected(_) => break,
                SensorDriverEvent::Frame(_) => {
                    return Err(format!("malformed transfer case {index} emitted a frame").into());
                }
                SensorDriverEvent::Idle => {
                    assert!(
                        Instant::now() < deadline,
                        "malformed transfer case {index} never failed"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(driver.active_session_count(), 0);
        server.finish()?;
    }
    Ok(())
}

#[test]
fn disconnect_drops_partial_transfer_before_a_new_generation() -> TestResult {
    let stale = jpeg(5)?;
    let fresh = jpeg(107)?;
    let fresh_wire = snapshot(&fresh, &format!("Content-Length: {}\r\n", fresh.len()));
    let partial = snapshot(
        &stale[..stale.len() / 2],
        &format!("Content-Length: {}\r\n", stale.len()),
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sent_tx, sent) = mpsc::channel();
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut first, _) = listener.accept()?;
        read_request(&mut first)?;
        first.write_all(&partial)?;
        let _ = sent_tx.send(());
        assert_eq!(
            first.read(&mut [0])?,
            0,
            "disconnect must close its old socket"
        );
        let (mut second, _) = listener.accept()?;
        read_request(&mut second)?;
        second.write_all(&fresh_wire)?;
        Ok(())
    });
    let mut driver = driver(addr)?;
    driver
        .connect(1)
        .map_err(|reason| format!("connect: {reason:?}"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(matches!(driver.poll_frame(1), SensorDriverEvent::Idle));
        if sent.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    assert!(matches!(driver.poll_frame(2), SensorDriverEvent::Idle));
    driver.disconnect();
    assert_eq!(driver.active_session_count(), 0);
    driver
        .connect(2)
        .map_err(|reason| format!("reconnect: {reason:?}"))?;
    let frame = poll_frame(&mut driver)?;
    assert_source(&frame, &fresh)?;
    assert_eq!(frame.stream_generation, 2);
    assert_eq!(frame.sequence, 1);
    assert!(frame.discontinuity_before);
    assert_eq!(driver.total_connections(), 2);
    server
        .join()
        .map_err(|_| "reconnect fixture thread panicked")??;
    Ok(())
}
