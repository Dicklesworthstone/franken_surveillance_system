#![forbid(unsafe_code)]
//! Real loopback RTSP -> native HEVC decode -> durable source custody contracts.

use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use fss_core::{ContentDigest, TimestampNs};
use fss_pack::MediaChunkView;
use fss_vault::AdapterFamily;

use super::super::hevc_decode::tests::{B_PICTURES, INTRA, configuration, units};
use super::*;
use crate::{DaemonRegionTree, SiteManifest, StorageEngine};

type Test = Result<(), Box<dyn Error>>;

#[derive(Clone, Copy)]
enum Fixture {
    Complete,
    Goodbye,
    PendingPictureGoodbye,
    ForeignGoodbye,
    Digest,
    WrongRealm,
    Truncated,
    Gap,
    StandaloneEos,
    RetiredParameters,
    MissingConfiguration,
    ChangedDimensions,
    SharedAudio,
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        encoded.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        encoded.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 63) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(value & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn request(stream: &mut TcpStream) -> Result<String, String> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 8_192 {
            return Err("fixture request limit".into());
        }
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .map_err(|error| error.to_string())?;
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).map_err(|error| error.to_string())
}

fn serve(listener: TcpListener, fixture: Fixture) -> Result<(), String> {
    let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| error.to_string())?;
    let source = if matches!(fixture, Fixture::StandaloneEos) {
        B_PICTURES
    } else {
        INTRA
    };
    let config = configuration(source).map_err(|error| error.to_string())?;
    let parameters = if matches!(fixture, Fixture::MissingConfiguration) {
        String::new()
    } else {
        format!(
            "a=fmtp:96 sprop-vps={};sprop-sps={};sprop-pps={}\r\n",
            base64(config.vps()),
            base64(config.sps()),
            base64(config.pps())
        )
    };
    let mut sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=daemon-hevc-test\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H265/90000\r\n{parameters}a=control:trackID=0\r\n"
    );
    if matches!(fixture, Fixture::SharedAudio) {
        sdp.push_str("m=audio 0 RTP/AVP 0\r\na=control:/trackID=0\r\n");
    }
    for method in ["DESCRIBE", "SETUP", "PLAY"] {
        let mut request_text = request(&mut stream)?;
        if request_text.split_whitespace().next() != Some(method) {
            return Err("unexpected HEVC control sequence".into());
        }
        if method == "DESCRIBE" && matches!(fixture, Fixture::Digest | Fixture::WrongRealm) {
            if request_text.contains("Authorization:") {
                return Err("credentials sent without an admitted challenge".into());
            }
            let first_cseq = request_text
                .lines()
                .find_map(|line| line.strip_prefix("CSeq: "))
                .ok_or("missing first CSeq")?
                .to_owned();
            let realm = if matches!(fixture, Fixture::WrongRealm) {
                "unapproved-realm"
            } else {
                "fss"
            };
            stream.write_all(format!("RTSP/1.0 401 Unauthorized\r\nCSeq: {first_cseq}\r\nWWW-Authenticate: Digest realm=\"{realm}\", nonce=\"fixture-nonce\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .map_err(|error| error.to_string())?;
            if matches!(fixture, Fixture::WrongRealm) {
                let mut byte = [0];
                return match stream.read(&mut byte) {
                    Ok(0) => Ok(()),
                    Ok(_) => Err("credentials escaped the pinned realm".into()),
                    Err(error) => Err(error.to_string()),
                };
            }
            request_text = request(&mut stream)?;
            if request_text.split_whitespace().next() != Some(method)
                || !request_text.contains("Authorization: Digest ")
                || !request_text.contains("algorithm=SHA-256")
                || request_text.contains("fixture-password")
                || request_text
                    .lines()
                    .any(|line| line == format!("CSeq: {first_cseq}"))
            {
                return Err("HEVC Digest response was not correctly scoped".into());
            }
        }
        let cseq = request_text
            .lines()
            .find_map(|line| line.strip_prefix("CSeq: "))
            .ok_or("missing CSeq")?;
        let (headers, body) = match method {
            "DESCRIBE" => ("Content-Type: application/sdp\r\n", sdp.as_str()),
            "SETUP" => (
                "Session: fixture;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
                "",
            ),
            _ => ("Session: fixture\r\n", ""),
        };
        stream
            .write_all(
                format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .map_err(|error| error.to_string())?;
        if matches!(
            fixture,
            Fixture::MissingConfiguration | Fixture::ChangedDimensions | Fixture::SharedAudio
        ) {
            let mut byte = [0];
            return match stream.read(&mut byte) {
                Ok(0) => Ok(()),
                Ok(_) => Err("SETUP was sent before complete HEVC configuration admission".into()),
                Err(error) => Err(error.to_string()),
            };
        }
    }
    if matches!(
        fixture,
        Fixture::Goodbye | Fixture::PendingPictureGoodbye | Fixture::ForeignGoodbye
    ) {
        if matches!(fixture, Fixture::PendingPictureGoodbye) {
            let units = units(source).map_err(|error| error.to_string())?;
            let first = units.first().ok_or("missing first HEVC picture")?;
            let mut saw_vcl = false;
            let mut sequence = 0_u16;
            for nal in &first.nals {
                let kind = (nal[0] >> 1) & 63;
                if matches!(kind, 35..=37) {
                    continue;
                }
                saw_vcl |= kind < 32;
                sequence += 1;
                let mut packet = vec![0x80, 96];
                packet.extend_from_slice(&sequence.to_be_bytes());
                packet.extend_from_slice(&90_000_u32.to_be_bytes());
                packet.extend_from_slice(&7_u32.to_be_bytes());
                packet.extend_from_slice(nal);
                stream
                    .write_all(&[b'$', 0])
                    .and_then(|()| stream.write_all(&(packet.len() as u16).to_be_bytes()))
                    .and_then(|()| stream.write_all(&packet))
                    .map_err(|error| error.to_string())?;
            }
            if !saw_vcl {
                return Err("missing pending HEVC VCL".into());
            }
            // No next picture, AUD, EOS or EOB authorizes transferring this group.
            // BYE must retire it without manufacturing an EOF-flushed frame.
        }
        let source = if matches!(fixture, Fixture::ForeignGoodbye) {
            8_u32
        } else {
            7
        };
        let mut compound = vec![
            0x80, 201, 0, 1, 0, 0, 0, 7, 0x81, 202, 0, 2, 0, 0, 0, 7, 1, 1, b'x', 0, 0x81, 203, 0,
            1,
        ];
        compound.extend_from_slice(&source.to_be_bytes());
        let mut wire = vec![b'$', 1];
        wire.extend_from_slice(&(compound.len() as u16).to_be_bytes());
        wire.extend(compound);
        stream.write_all(&wire).map_err(|error| error.to_string())?;
        if !matches!(fixture, Fixture::ForeignGoodbye) {
            // The source-ending receipt must close this still-open transport.
            let mut byte = [0];
            return match stream.read(&mut byte) {
                Ok(0) => Ok(()),
                Ok(_) => Err("HEVC request after source BYE".into()),
                Err(error) => Err(error.to_string()),
            };
        }
        return Ok(());
    }
    let mut units = units(source).map_err(|error| error.to_string())?;
    if matches!(fixture, Fixture::RetiredParameters) {
        // A superseding AUD retires parameter-only work before a complete group
        // can validate it against SDP. Never silently continue with the old tuple.
        let position = units[0]
            .nals
            .iter()
            .position(|nal| (nal[0] >> 1) & 63 < 32)
            .ok_or("fixture VCL")?;
        units[0].nals.insert(position, vec![0x46, 1, 0x10]);
    }
    if matches!(fixture, Fixture::Truncated) {
        units.truncate(1);
        let nal = units[0]
            .nals
            .iter_mut()
            .find(|nal| (nal[0] >> 1) & 63 < 32)
            .ok_or("fixture VCL")?;
        nal.truncate(4);
    }
    let mut sequence = 0_u16;
    let mut wire = Vec::new();
    let mut push_rtp = |timestamp: u32, marker: bool, nal: &[u8]| -> Result<(), String> {
        sequence += 1;
        // Introduce a real RTP hole after probation, before the first source picture.
        if matches!(fixture, Fixture::Gap) && sequence == 4 {
            sequence += 1;
        }
        let mut packet = vec![0x80, 96 | (u8::from(marker) << 7)];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&7_u32.to_be_bytes());
        packet.extend_from_slice(nal);
        wire.extend_from_slice(&[b'$', 0]);
        wire.extend_from_slice(
            &u16::try_from(packet.len())
                .map_err(|_| "fixture packet too large".to_owned())?
                .to_be_bytes(),
        );
        wire.extend(packet);
        Ok(())
    };
    for (index, unit) in units.iter().enumerate() {
        let ts = 90_000 + index as u32 * 3_000;
        for (nal_index, nal) in unit.nals.iter().enumerate() {
            let marker = nal_index + 1 == unit.nals.len();
            push_rtp(ts, marker, nal)?;
        }
        if matches!(fixture, Fixture::StandaloneEos) && index == 0 {
            // Distinct RTP timestamp so the AUD validly ends picture 0 (HEVC assembly
            // requires timestamp advancement at an access-unit boundary), leaving EOS
            // standalone before the following predictive picture.
            push_rtp(ts + 1_500, false, &[0x46, 1, 0x10])?;
            push_rtp(ts + 1_500, true, &[0x48, 1, 0x80])?;
        }
    }
    stream.write_all(&wire).map_err(|error| error.to_string())?;
    Ok(())
}

fn manifest(addr: SocketAddr) -> Result<SiteManifest, Box<dyn Error>> {
    Ok(SiteManifest::parse_json(&format!(
        r#"{{
      "schema":"fss.site_manifest.v1","site_id":"site-hevc-test",
      "ring_cap_bytes":10485760,"pack_target_bytes":65536,
      "cameras":[{{"sensor_id":"sensor:hevc-test","adapter":"rtsp_hevc",
        "endpoint":"rtsp://{addr}/live","dimensions":[64,64],"zone_id":"entry",
        "failure_domains":["power:loopback"],"gop_frames":3}}]
    }}"#
    ))?)
}

type CapturedSession = (SiteManifest, Vec<Arc<CameraFrame>>, SensorDisconnectReason);

fn capture(fixture: Fixture, generation: u64) -> Result<CapturedSession, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut manifest = manifest(listener.local_addr()?)?;
    match fixture {
        // The reordered EOS input is QCIF. The other fixtures use 64x64.
        Fixture::StandaloneEos => manifest.cameras[0].dimensions = [176, 144],
        Fixture::ChangedDimensions => manifest.cameras[0].dimensions = [64, 48],
        _ => {}
    }
    let server = thread::spawn(move || serve(listener, fixture));
    let mut driver = NetworkAdapterDriver::new(&manifest.cameras[0]);
    if matches!(fixture, Fixture::Digest | Fixture::WrongRealm) {
        driver = driver.with_vault_credentials(
            "fixture-user",
            SecretBytes::from_slice(b"fixture-password")?,
        );
    }
    driver
        .connect(generation)
        .map_err(|reason| format!("{reason:?}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut now_ns = 1_000_000_i128;
    let mut frames = Vec::new();
    let mut disconnected = None;
    while Instant::now() < deadline {
        now_ns += 10_000;
        match driver.poll_frame(now_ns) {
            SensorDriverEvent::Frame(frame) => frames.push(frame),
            SensorDriverEvent::Disconnected(reason) => {
                disconnected = Some(reason);
                break;
            }
            SensorDriverEvent::Idle => thread::sleep(Duration::from_millis(1)),
        }
    }
    driver.disconnect();
    server.join().map_err(|_| "HEVC fixture panicked")??;
    assert_eq!(driver.active_session_count(), 0);
    assert_eq!(driver.total_connections(), 1);
    Ok((
        manifest,
        frames,
        disconnected.ok_or("HEVC fixture did not disconnect")?,
    ))
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-daemon-hevc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn hevc_bye_disconnects_only_the_bound_source_before_socket_eof() -> Test {
    for fixture in [Fixture::Goodbye, Fixture::PendingPictureGoodbye] {
        let (_, frames, reason) = capture(fixture, 1)?;
        assert_eq!(reason, SensorDisconnectReason::SourceEnded);
        assert!(
            frames.is_empty(),
            "BYE cannot publish a final source picture"
        );
    }
    let (_, frames, reason) = capture(Fixture::ForeignGoodbye, 1)?;
    assert_eq!(reason, SensorDisconnectReason::NetworkDrop);
    assert!(frames.is_empty());
    Ok(())
}

#[test]
fn hevc_native_frames_keep_source_custody_across_storage_restart() -> Test {
    let (manifest, frames, reason) = capture(Fixture::Complete, 1)?;
    assert_eq!(reason, SensorDisconnectReason::NetworkDrop);
    assert_eq!(
        frames.len(),
        units(INTRA)?.len(),
        "EOF drains every complete native picture"
    );
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(frame.sequence, index as u64 + 1);
        assert_eq!(frame.codec, MediaCodec::H265);
        assert_eq!(frame.dimensions, [64, 64]);
        assert_eq!(
            frame.source_digest,
            ContentDigest::sha256(&frame.encoded_payload)
        );
        assert_eq!(
            frame.media_pts_ns,
            (90_000 + index as i128 * 3_000) * 1_000_000_000 / 90_000
        );
        assert!(frame.synthetic_detections.is_empty());
        let FramePixelInput::Rgb { pixels } = &frame.pixels else {
            return Err("HEVC native RGB pixels missing".into());
        };
        assert_eq!(pixels.len(), 64 * 64 * 3);
        assert!(pixels.iter().any(|pixel| *pixel != 0));
    }
    let dir = TempDir::new()?;
    let regions = DaemonRegionTree::initialize(&manifest, "principal:hevc-test", TimestampNs(0))?;
    let digest = {
        let mut storage = StorageEngine::open(&manifest, Some(&dir.0))?;
        for frame in &frames {
            storage.ingest_frame(
                Arc::clone(frame),
                CameraAdapterKind::RtspHevc,
                frames.len(),
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
        }
        assert_eq!(storage.retention_candidates().len(), 1);
        let digest = storage
            .retention_candidates()
            .values()
            .next()
            .ok_or("missing HEVC custody root")?
            .object_digests[0];
        storage.shutdown_and_flush()?;
        digest
    };
    let storage = StorageEngine::open(&manifest, Some(&dir.0))?;
    assert_eq!(storage.retention_candidates().len(), 1);
    let bytes = storage.pack_store().read_verified(&digest)?;
    let chunk = MediaChunkView::parse(&bytes)?;
    chunk.verify_all_frames()?;
    assert_eq!(chunk.codec(), MediaCodec::H265);
    assert_eq!(chunk.frame_count(), frames.len());
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(chunk.frame_bytes_verified(index)?, frame.encoded_payload);
        assert_eq!(chunk.frame_entry(index)?.digest, frame.source_digest);
    }
    Ok(())
}

#[test]
fn hevc_rechecks_control_and_display_size_before_setup() -> Test {
    for (fixture, expected) in [
        (
            Fixture::SharedAudio,
            driver_error("RTSP description refused"),
        ),
        (
            Fixture::ChangedDimensions,
            SensorDisconnectReason::FrameDimensionsMismatch,
        ),
    ] {
        let (_, frames, reason) = capture(fixture, 2)?;
        assert!(frames.is_empty());
        assert_eq!(reason, expected);
    }
    Ok(())
}

#[test]
fn hevc_refuses_incomplete_configuration_picture_and_packet_loss() -> Test {
    for fixture in [
        Fixture::MissingConfiguration,
        Fixture::Truncated,
        Fixture::Gap,
        Fixture::RetiredParameters,
    ] {
        let (_, frames, reason) = capture(fixture, 1)?;
        assert!(
            frames.is_empty(),
            "refused source cannot publish partial or concealed frames"
        );
        assert!(
            matches!(reason, SensorDisconnectReason::DriverError(_)),
            "{reason:?}"
        );
    }
    let (_, frames, reason) = capture(Fixture::Complete, 2)?;
    assert_eq!(reason, SensorDisconnectReason::NetworkDrop);
    assert_eq!(frames[0].stream_generation, 2);
    assert!(frames[0].discontinuity_before);
    assert!(
        frames
            .iter()
            .skip(1)
            .all(|frame| !frame.discontinuity_before)
    );
    Ok(())
}

#[test]
fn explicit_hevc_adapter_keeps_rtsp_vault_binding_and_distinct_manifest_identity() -> Test {
    let hevc = manifest("127.0.0.1:554".parse()?)?;
    assert_eq!(hevc.cameras[0].adapter, CameraAdapterKind::RtspHevc);
    assert_eq!(hevc.cameras[0].adapter.as_str(), "rtsp_hevc");
    assert_eq!(
        hevc.cameras[0].adapter.vault_adapter_family(),
        AdapterFamily::Rtsp
    );
    let mut avc = hevc.clone();
    avc.cameras[0].adapter = CameraAdapterKind::Rtsp;
    assert_ne!(hevc.digest(), avc.digest());
    let mut camera = hevc.cameras[0].clone();
    camera.allow_inband_sps_pps = true;
    let mut driver = NetworkAdapterDriver::new(&camera);
    assert!(matches!(
        driver.connect(1),
        Err(SensorDisconnectReason::DriverError(_))
    ));
    assert_eq!(driver.active_session_count(), 0);
    Ok(())
}

#[test]
fn hevc_digest_uses_vault_credentials_only_for_the_pinned_realm() -> Test {
    let (_, frames, reason) = capture(Fixture::Digest, 1)?;
    assert_eq!(reason, SensorDisconnectReason::NetworkDrop);
    assert_eq!(frames.len(), units(INTRA)?.len());
    let (_, frames, reason) = capture(Fixture::WrongRealm, 1)?;
    assert_eq!(reason, SensorDisconnectReason::AuthFailure);
    assert!(frames.is_empty());
    Ok(())
}

#[test]
fn hevc_standalone_end_of_sequence_cannot_silently_reuse_predictive_references() -> Test {
    let (_, frames, reason) = capture(Fixture::StandaloneEos, 1)?;
    assert_eq!(
        reason,
        driver_error("HEVC standalone sequence termination requires a new stream generation")
    );
    assert!(
        frames.len() <= 1,
        "no picture after EOS may escape the terminated generation"
    );
    Ok(())
}
