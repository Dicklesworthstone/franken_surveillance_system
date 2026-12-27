#![forbid(unsafe_code)]
//! Live pure-Rust UniFi Protect HTTPS controller bootstrap (with automatic token refresh) +
//! verified `RC-19` TLS 1.3 RTSPS (port 7441) H.264/H.265 stream driver wired into
//! `NetworkAdapterDriver` (`RC-08`; `INV-003`, `INV-016`, `INV-024`).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural guarantees
//! - **Unified `RC-19` TLS 1.3 WebPKI/SPKI verification:** Every HTTPS bootstrap call AND every
//!   RTSPS media socket connects via `fss_reference::net::tls13::connect_tls13_tcp` against an
//!   explicit caller-supplied [`TlsTrustPolicy`] (pinned leaf SPKI or CA roots). Refuses silent
//!   plaintext downgrade (`http://` / `rtsp://`) fail-closed!
//! - **Automatic token refresh:** When the controller bootstrap `GET` returns `401 Unauthorized`
//!   (expired token), transparently re-authenticates once via `POST /api/auth/login` using
//!   vault-held [`SecretBytes`] (zeroized on drop) and retries the bootstrap `GET`.
//! - **Live H.264 AND H.265 RTSPS ingest:** Negotiates `DESCRIBE` -> `SETUP` (`interleaved=0-1`)
//!   -> `PLAY` over the verified TLS 1.3 stream, decodes interleaved `$` RTP channel-0 packets
//!   through `fss_packet::H264Receiver` / `H265Receiver` + pure-Rust `fss-codec-h264` /
//!   `fss-codec-h265` with SPS-VUI BT.709/BT.601 colorimetry!

use std::collections::VecDeque;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_codec_h264::{Decoder as AvcDecoder, DecoderLimits as AvcDecoderLimits};
use fss_codec_h265::{Decoder as HevcDecoder, DecoderLimits as HevcDecoderLimits};
use fss_core::{ContentDigest, TimestampNs};
use fss_pack::MediaCodec;
use fss_packet::{
    H264Limits, H264Mode, H264ReceivePoll, H264Receiver, H265Limits, H265ReceivePoll, H265Receiver,
    ReorderLimits, StreamKey,
};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::recorded_decode::video_rgb::{
    VideoColorMatrix, i420_to_rgb_with_matrix,
};
use fss_reference::net::tls13::{
    Tls13ClientConfig, Tls13Stream, TlsTrustPolicy, connect_tls13_tcp,
};
use fss_reference::rtsp::sdp::decode_base64;
use fss_vault::{OsEntropy, SecretBytes};
use zeroize::Zeroizing;

use super::*;

const UNIFI_TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UNIFI_HTTP_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_RTSPS_READ_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_RTSPS_READ_CALLS_PER_TICK: usize = 16;

/// Verified result of a UniFi Protect HTTPS controller bootstrap (`POST /api/auth/login` +
/// `GET /proxy/protect/api/cameras`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UniFiBootstrapOutcome {
    /// Verified leaf SPKI SHA-256 of the Protect controller TLS certificate.
    pub verified_spki: ContentDigest,
    /// Discovered RTSPS stream URI (`rtsps://host:port/path`).
    pub rtsps_stream_uri: String,
    /// Number of token refreshes triggered due to `401 Unauthorized`.
    pub token_refreshes: u32,
}

enum RtspsMediaPipeline {
    H264 {
        rx: H264Receiver,
        decoder: Box<AvcDecoder>,
        sprop_nals: Vec<Vec<u8>>,
        sent_sprop: bool,
        pending_au: Vec<u8>,
    },
    H265 {
        rx: H265Receiver,
        decoder: Box<HevcDecoder>,
        sprop_nals: Vec<Vec<u8>>,
        sent_sprop: bool,
        pending_au: Vec<u8>,
    },
}

pub(super) struct UniFiRtspsSessionState {
    tls: Tls13Stream<TcpStream>,
    verified_spki: ContentDigest,
    token_refreshes: u32,
    stream_key: StreamKey,
    pipeline: RtspsMediaPipeline,
    read_buf: Vec<u8>,
    started: Instant,
    last_elapsed_ns: u64,
    ready_frames: VecDeque<Arc<CameraFrame>>,
    eof_observed: bool,
}

impl UniFiRtspsSessionState {
    pub(super) const fn verified_spki(&self) -> ContentDigest {
        self.verified_spki
    }

    pub(super) const fn token_refreshes(&self) -> u32 {
        self.token_refreshes
    }
}

impl NetworkAdapterDriver {
    pub(super) fn connect_unifi_protect(
        &mut self,
        generation: u64,
        peer: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        let Some(trust) = self.tls_trust_policy.clone() else {
            return Err(SensorDisconnectReason::DriverError(
                "UniFi Protect adapter requires an explicit TlsTrustPolicy (SPKI pin or CA roots); refusing unverified TLS or plaintext downgrade".to_owned(),
            ));
        };
        let now_unix_ns = self.tls_clock_override_ns.unwrap_or_else(current_unix_ns);

        let (rtsps_peer, rtsps_server_name, rtsps_path, token_refreshes) = if self
            .endpoint
            .starts_with("https://")
        {
            let server_name = extract_tls_host_name(&self.endpoint)?;
            let bootstrap_path = extract_endpoint_path_and_query(&self.endpoint);
            let username = self.vault_username.as_deref().unwrap_or("fss-protect");
            let Some(password) = self.vault_password.as_ref() else {
                return Err(SensorDisconnectReason::DriverError(
                    "UniFi Protect HTTPS bootstrap requires vault-resolved credentials".to_owned(),
                ));
            };
            let outcome = bootstrap_unifi_protect_https(
                peer,
                &server_name,
                &bootstrap_path,
                username,
                password,
                &trust,
                now_unix_ns,
                &mut self.unifi_cached_token,
            )?;
            let (stream_peer, stream_host, stream_path) =
                parse_rtsps_endpoint(&outcome.rtsps_stream_uri)?;
            (
                stream_peer,
                stream_host,
                stream_path,
                outcome.token_refreshes,
            )
        } else if self.endpoint.starts_with("rtsps://") {
            let (stream_peer, stream_host, stream_path) = parse_rtsps_endpoint(&self.endpoint)?;
            (stream_peer, stream_host, stream_path, 0)
        } else {
            return Err(SensorDisconnectReason::DriverError(
                    "UniFi Protect refuses plaintext rtsp:// or http:// endpoints; use https:// or rtsps://".to_owned(),
                ));
        };

        let connect_start = Instant::now();
        let mut entropy = OsEntropy;
        let mut tls = connect_tls13_tcp(
            rtsps_peer,
            &Tls13ClientConfig {
                server_name: &rtsps_server_name,
                trust: &trust,
                alpn_protocols: &[],
                connect_timeout: UNIFI_TLS_CONNECT_TIMEOUT,
                now_unix_ns,
                nonblocking_after_handshake: false,
            },
            &mut entropy,
        )
        .map_err(|err| {
            SensorDisconnectReason::DriverError(format!(
                "UniFi Protect RTSPS TLS verify failed: {err}"
            ))
        })?;
        self.record_rtt_sample(connect_start.elapsed());

        let verified_spki = tls
            .verified_peer_cert()
            .map(|c| c.leaf_spki_sha256)
            .ok_or_else(|| {
                SensorDisconnectReason::DriverError(
                    "UniFi Protect RTSPS missing verified peer SPKI".to_owned(),
                )
            })?;

        let rtsps_uri = format!(
            "rtsps://{}:{}{}",
            rtsps_server_name,
            rtsps_peer.port(),
            rtsps_path
        );
        let mut read_buf = Vec::new();

        // 1. RTSP DESCRIBE over verified TLS 1.3
        let describe_req = format!(
            "DESCRIBE {rtsps_uri} RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\nUser-Agent: fss-daemon/1.0\r\n\r\n"
        );
        tls.write_application_data(describe_req.as_bytes())
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        let describe_resp = read_rtsp_response(&mut tls, &mut read_buf)?;
        if describe_resp.status != 200 {
            return Err(SensorDisconnectReason::DriverError(format!(
                "UniFi RTSPS DESCRIBE refused with status {}",
                describe_resp.status
            )));
        }
        let sdp_info = parse_sdp_video_track(&describe_resp.body)?;

        // 2. RTSP SETUP (interleaved TCP inside TLS 1.3)
        let setup_uri = if sdp_info.control.starts_with("rtsps://")
            || sdp_info.control.starts_with("rtsp://")
        {
            sdp_info.control.clone()
        } else if sdp_info.control.starts_with('/') {
            format!(
                "rtsps://{}:{}{}",
                rtsps_server_name,
                rtsps_peer.port(),
                sdp_info.control
            )
        } else {
            format!(
                "{}/{control}",
                rtsps_uri.trim_end_matches('/'),
                control = sdp_info.control
            )
        };
        let setup_req = format!(
            "SETUP {setup_uri} RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        );
        tls.write_application_data(setup_req.as_bytes())
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        let setup_resp = read_rtsp_response(&mut tls, &mut read_buf)?;
        if setup_resp.status != 200 {
            return Err(SensorDisconnectReason::DriverError(format!(
                "UniFi RTSPS SETUP refused with status {}",
                setup_resp.status
            )));
        }
        let session_header = setup_resp.session.unwrap_or_else(|| "1".to_owned());
        let ssrc = setup_resp.ssrc.unwrap_or(0x5546_4901);

        // 3. RTSP PLAY over verified TLS 1.3
        let play_req = format!(
            "PLAY {rtsps_uri} RTSP/1.0\r\nCSeq: 3\r\nSession: {session_header}\r\nRange: npt=0.000-\r\n\r\n"
        );
        tls.write_application_data(play_req.as_bytes())
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        let play_resp = read_rtsp_response(&mut tls, &mut read_buf)?;
        if play_resp.status != 200 {
            return Err(SensorDisconnectReason::DriverError(format!(
                "UniFi RTSPS PLAY refused with status {}",
                play_resp.status
            )));
        }

        // Transition underlying TCP stream to non-blocking for live supervisor polling!
        let _ = tls.get_ref().set_read_timeout(None);
        let _ = tls.get_ref().set_write_timeout(None);
        tls.get_ref()
            .set_nonblocking(true)
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;

        let stream_key = StreamKey {
            ingress: 0x0055_4600_u128 + u128::from(rtsps_peer.port()),
            generation,
            ssrc,
        };
        let pipeline = match sdp_info.codec {
            MediaCodec::H264 => {
                let rx = H264Receiver::new(
                    stream_key,
                    sdp_info.payload_type,
                    H264Mode::NonInterleaved,
                    ReorderLimits::default(),
                    H264Limits::default(),
                )
                .map_err(|_| {
                    SensorDisconnectReason::DriverError("invalid UniFi H.264 receiver".to_owned())
                })?;
                let decoder = AvcDecoder::new(AvcDecoderLimits::default()).map_err(|_| {
                    SensorDisconnectReason::DriverError("failed init H.264 decoder".to_owned())
                })?;
                RtspsMediaPipeline::H264 {
                    rx,
                    decoder: Box::new(decoder),
                    sprop_nals: sdp_info.sprop_nals,
                    sent_sprop: false,
                    pending_au: Vec::new(),
                }
            }
            MediaCodec::H265 => {
                let rx = H265Receiver::new(
                    stream_key,
                    sdp_info.payload_type,
                    0,
                    ReorderLimits::default(),
                    H265Limits::default(),
                )
                .map_err(|_| {
                    SensorDisconnectReason::DriverError("invalid UniFi H.265 receiver".to_owned())
                })?;
                let decoder = HevcDecoder::new(HevcDecoderLimits::default()).map_err(|_| {
                    SensorDisconnectReason::DriverError("failed init H.265 decoder".to_owned())
                })?;
                RtspsMediaPipeline::H265 {
                    rx,
                    decoder: Box::new(decoder),
                    sprop_nals: sdp_info.sprop_nals,
                    sent_sprop: false,
                    pending_au: Vec::new(),
                }
            }
            _ => {
                return Err(SensorDisconnectReason::DriverError(
                    "UniFi Protect RTSPS supports H.264 and H.265 tracks only".to_owned(),
                ));
            }
        };

        self.session = ActiveSession::UniFiRtsps(Box::new(UniFiRtspsSessionState {
            tls,
            verified_spki,
            token_refreshes,
            stream_key,
            pipeline,
            read_buf,
            started: Instant::now(),
            last_elapsed_ns: 0,
            ready_frames: VecDeque::new(),
            eof_observed: false,
        }));
        Ok(())
    }

    pub(super) fn poll_unifi_rtsps(&mut self, now_ns: i128) -> SensorDriverEvent {
        let Some(stream_id) = self.stream_id.clone() else {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop);
        };

        if let ActiveSession::UniFiRtsps(state) = &mut self.session
            && let Some(frame) = state.ready_frames.pop_front()
        {
            return SensorDriverEvent::Frame(frame);
        }

        let (rtt_jitter_ns, node_clock_uncertainty_ns) = self.frame_timing_uncertainty_ns();
        let sensor_id = self.sensor_id.clone();
        let primary_zone = self.primary_zone.clone();
        let generation = self.generation;
        let mut new_frames: Vec<(Arc<CameraFrame>, [u32; 2])> = Vec::new();
        let mut disconnect: Option<SensorDisconnectReason> = None;

        if let ActiveSession::UniFiRtsps(state) = &mut self.session {
            // 1. Read non-blocking TLS 1.3 decrypted application bytes into bounded read_buf.
            let mut tmp = [0_u8; 32 * 1024];
            if !state.eof_observed {
                for _ in 0..MAX_RTSPS_READ_CALLS_PER_TICK {
                    let room = MAX_RTSPS_READ_BUFFER_BYTES
                        .saturating_sub(state.read_buf.len())
                        .min(tmp.len());
                    if room == 0 {
                        break;
                    }
                    match state.tls.read(&mut tmp[..room]) {
                        Ok(0) => {
                            state.eof_observed = true;
                            break;
                        }
                        Ok(n) => state.read_buf.extend_from_slice(&tmp[..n]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            break;
                        }
                        Err(_) => {
                            disconnect = Some(SensorDisconnectReason::NetworkDrop);
                            break;
                        }
                    }
                }
            }

            // 2. Parse RFC 2326 §10.12 interleaved `$` frames (`[b'$', channel, len_hi, len_lo, payload...]`).
            let elapsed_ns = u64::try_from(state.started.elapsed().as_nanos())
                .unwrap_or(u64::MAX)
                .max(state.last_elapsed_ns.saturating_add(1));
            state.last_elapsed_ns = elapsed_ns;

            while disconnect.is_none() && state.read_buf.len() >= 4 {
                if state.read_buf[0] != b'$' {
                    // Skip any stray RTSP keepalive CRLF/response line cleanly.
                    if let Some(pos) = state.read_buf.iter().position(|&b| b == b'$') {
                        state.read_buf.drain(..pos);
                    } else {
                        state.read_buf.clear();
                    }
                    continue;
                }
                let channel = state.read_buf[1];
                let pkt_len =
                    usize::from(u16::from_be_bytes([state.read_buf[2], state.read_buf[3]]));
                if state.read_buf.len() < 4 + pkt_len {
                    break;
                }
                let pkt_bytes: Vec<u8> = state.read_buf.drain(..4 + pkt_len).skip(4).collect();
                if channel != 0 {
                    continue; // RTCP channel 1 or companion track
                }
                match &mut state.pipeline {
                    RtspsMediaPipeline::H264 { rx, .. } => {
                        let _ = rx.ingest(state.stream_key, &pkt_bytes, state.last_elapsed_ns);
                    }
                    RtspsMediaPipeline::H265 { rx, .. } => {
                        let _ = rx.ingest(state.stream_key, &pkt_bytes, state.last_elapsed_ns);
                    }
                }
            }

            // 3. Drain ordered RTP NALs -> pure-Rust H.264 / H.265 decoder -> CameraFrame.
            let mut next_seq = self.sequence;
            match &mut state.pipeline {
                RtspsMediaPipeline::H264 {
                    rx,
                    decoder,
                    sprop_nals,
                    sent_sprop,
                    pending_au,
                } => {
                    if state.eof_observed {
                        rx.finish();
                    }
                    while disconnect.is_none() {
                        match rx.poll(state.last_elapsed_ns) {
                            Ok(H264ReceivePoll::Packet {
                                reconstruction: Ok(out),
                                ..
                            }) => {
                                if !*sent_sprop {
                                    for sprop in sprop_nals.iter() {
                                        let _ = decoder.decode_nal(sprop);
                                        pending_au.extend_from_slice(&[0, 0, 0, 1]);
                                        pending_au.extend_from_slice(sprop);
                                    }
                                    *sent_sprop = true;
                                }
                                for nal in out.nals {
                                    pending_au.extend_from_slice(&[0, 0, 0, 1]);
                                    pending_au.extend_from_slice(nal.bytes());
                                    let is_idr = nal.nal_type() == 5;
                                    match decoder.decode_nal(nal.bytes()) {
                                        Ok(opt_pic) => {
                                            let mut pics = Vec::new();
                                            if let Some(p) = opt_pic {
                                                pics.push(p);
                                            }
                                            while let Some(p) = decoder.next_output() {
                                                pics.push(p);
                                            }
                                            for pic in pics {
                                                next_seq = next_seq.saturating_add(1);
                                                let dims = [pic.width(), pic.height()];
                                                let vui = pic.video_signal();
                                                let mat = VideoColorMatrix::from_vui(
                                                    vui.map(|v| v.full_range),
                                                    vui.and_then(|v| v.color).map(|c| c.matrix),
                                                    dims,
                                                );
                                                if let Ok(rgb) = i420_to_rgb_with_matrix(
                                                    pic.luma(),
                                                    pic.cb(),
                                                    pic.cr(),
                                                    dims,
                                                    mat,
                                                ) {
                                                    let au = std::mem::take(pending_au);
                                                    let source_digest = ContentDigest::sha256(&au);
                                                    new_frames.push((
                                                        Arc::new(CameraFrame {
                                                            sensor_id: sensor_id.clone(),
                                                            stream_generation: generation,
                                                            stream_id: stream_id.clone(),
                                                            sequence: next_seq,
                                                            media_pts_ns: now_ns,
                                                            host_receive_ns: now_ns,
                                                            rtt_jitter_ns,
                                                            node_clock_uncertainty_ns,
                                                            codec: MediaCodec::H264,
                                                            is_keyframe: is_idr || next_seq == 1,
                                                            discontinuity_before: out.gap_before
                                                                || (generation > 1
                                                                    && next_seq == 1),
                                                            dimensions: dims,
                                                            encoded_payload: au,
                                                            pixels: FramePixelInput::Rgb {
                                                                pixels: rgb,
                                                            },
                                                            source_digest,
                                                            zone_id: primary_zone.clone(),
                                                            synthetic_detections: Vec::new(),
                                                        }),
                                                        dims,
                                                    ));
                                                }
                                            }
                                        }
                                        Err(_) => {
                                            disconnect = Some(SensorDisconnectReason::DriverError(
                                                "UniFi RTSPS H.264 decode failed".to_owned(),
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(H264ReceivePoll::Pending { .. }) => break,
                            Ok(H264ReceivePoll::Ended { .. }) => {
                                if let Ok(flushed) = decoder.finish() {
                                    for pic in flushed {
                                        next_seq = next_seq.saturating_add(1);
                                        let dims = [pic.width(), pic.height()];
                                        let vui = pic.video_signal();
                                        let mat = VideoColorMatrix::from_vui(
                                            vui.map(|v| v.full_range),
                                            vui.and_then(|v| v.color).map(|c| c.matrix),
                                            dims,
                                        );
                                        if let Ok(rgb) = i420_to_rgb_with_matrix(
                                            pic.luma(),
                                            pic.cb(),
                                            pic.cr(),
                                            dims,
                                            mat,
                                        ) {
                                            let au = std::mem::take(pending_au);
                                            let source_digest = ContentDigest::sha256(&au);
                                            new_frames.push((
                                                Arc::new(CameraFrame {
                                                    sensor_id: sensor_id.clone(),
                                                    stream_generation: generation,
                                                    stream_id: stream_id.clone(),
                                                    sequence: next_seq,
                                                    media_pts_ns: now_ns,
                                                    host_receive_ns: now_ns,
                                                    rtt_jitter_ns,
                                                    node_clock_uncertainty_ns,
                                                    codec: MediaCodec::H264,
                                                    is_keyframe: next_seq == 1,
                                                    discontinuity_before: generation > 1
                                                        && next_seq == 1,
                                                    dimensions: dims,
                                                    encoded_payload: au,
                                                    pixels: FramePixelInput::Rgb { pixels: rgb },
                                                    source_digest,
                                                    zone_id: primary_zone.clone(),
                                                    synthetic_detections: Vec::new(),
                                                }),
                                                dims,
                                            ));
                                        }
                                    }
                                }
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                disconnect = Some(SensorDisconnectReason::NetworkDrop);
                                break;
                            }
                        }
                    }
                }
                RtspsMediaPipeline::H265 {
                    rx,
                    decoder,
                    sprop_nals,
                    sent_sprop,
                    pending_au,
                } => {
                    if state.eof_observed {
                        rx.finish();
                    }
                    while disconnect.is_none() {
                        match rx.poll(state.last_elapsed_ns) {
                            Ok(H265ReceivePoll::Packet {
                                reconstruction: Ok(out),
                                ..
                            }) => {
                                if !*sent_sprop {
                                    for sprop in sprop_nals.iter() {
                                        let _ = decoder.decode_nal(sprop);
                                        pending_au.extend_from_slice(&[0, 0, 0, 1]);
                                        pending_au.extend_from_slice(sprop);
                                    }
                                    *sent_sprop = true;
                                }
                                for nal in out.nals {
                                    pending_au.extend_from_slice(&[0, 0, 0, 1]);
                                    pending_au.extend_from_slice(nal.bytes());
                                    let is_irap = (16..=23).contains(&nal.nal_type());
                                    match decoder.decode_nal(nal.bytes()) {
                                        Ok(opt_pic) => {
                                            let mut pics = Vec::new();
                                            if let Some(p) = opt_pic {
                                                pics.push(p);
                                            }
                                            while let Some(p) = decoder.next_output() {
                                                pics.push(p);
                                            }
                                            for pic in pics {
                                                next_seq = next_seq.saturating_add(1);
                                                let dims = [pic.width(), pic.height()];
                                                let vui = pic.video_signal();
                                                let mat = VideoColorMatrix::from_vui(
                                                    vui.map(|v| v.full_range),
                                                    vui.and_then(|v| v.color).map(|c| c.matrix),
                                                    dims,
                                                );
                                                if let Ok(rgb) = i420_to_rgb_with_matrix(
                                                    pic.luma(),
                                                    pic.cb(),
                                                    pic.cr(),
                                                    dims,
                                                    mat,
                                                ) {
                                                    let au = std::mem::take(pending_au);
                                                    let source_digest = ContentDigest::sha256(&au);
                                                    new_frames.push((
                                                        Arc::new(CameraFrame {
                                                            sensor_id: sensor_id.clone(),
                                                            stream_generation: generation,
                                                            stream_id: stream_id.clone(),
                                                            sequence: next_seq,
                                                            media_pts_ns: now_ns,
                                                            host_receive_ns: now_ns,
                                                            rtt_jitter_ns,
                                                            node_clock_uncertainty_ns,
                                                            codec: MediaCodec::H265,
                                                            is_keyframe: is_irap || next_seq == 1,
                                                            discontinuity_before: out.gap_before
                                                                || (generation > 1
                                                                    && next_seq == 1),
                                                            dimensions: dims,
                                                            encoded_payload: au,
                                                            pixels: FramePixelInput::Rgb {
                                                                pixels: rgb,
                                                            },
                                                            source_digest,
                                                            zone_id: primary_zone.clone(),
                                                            synthetic_detections: Vec::new(),
                                                        }),
                                                        dims,
                                                    ));
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            disconnect = Some(SensorDisconnectReason::DriverError(
                                                format!("UniFi RTSPS H.265 decode failed: {err:?}"),
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(H265ReceivePoll::Pending { .. }) => break,
                            Ok(H265ReceivePoll::Ended { .. }) => {
                                if let Ok(flushed) = decoder.finish() {
                                    for pic in flushed {
                                        next_seq = next_seq.saturating_add(1);
                                        let dims = [pic.width(), pic.height()];
                                        let vui = pic.video_signal();
                                        let mat = VideoColorMatrix::from_vui(
                                            vui.map(|v| v.full_range),
                                            vui.and_then(|v| v.color).map(|c| c.matrix),
                                            dims,
                                        );
                                        if let Ok(rgb) = i420_to_rgb_with_matrix(
                                            pic.luma(),
                                            pic.cb(),
                                            pic.cr(),
                                            dims,
                                            mat,
                                        ) {
                                            let au = std::mem::take(pending_au);
                                            let source_digest = ContentDigest::sha256(&au);
                                            new_frames.push((
                                                Arc::new(CameraFrame {
                                                    sensor_id: sensor_id.clone(),
                                                    stream_generation: generation,
                                                    stream_id: stream_id.clone(),
                                                    sequence: next_seq,
                                                    media_pts_ns: now_ns,
                                                    host_receive_ns: now_ns,
                                                    rtt_jitter_ns,
                                                    node_clock_uncertainty_ns,
                                                    codec: MediaCodec::H265,
                                                    is_keyframe: next_seq == 1,
                                                    discontinuity_before: generation > 1
                                                        && next_seq == 1,
                                                    dimensions: dims,
                                                    encoded_payload: au,
                                                    pixels: FramePixelInput::Rgb { pixels: rgb },
                                                    source_digest,
                                                    zone_id: primary_zone.clone(),
                                                    synthetic_detections: Vec::new(),
                                                }),
                                                dims,
                                            ));
                                        }
                                    }
                                }
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                disconnect = Some(SensorDisconnectReason::NetworkDrop);
                                break;
                            }
                        }
                    }
                }
            }
            self.sequence = next_seq;
            for (frame, dims) in new_frames {
                self.dimensions = dims;
                state.ready_frames.push_back(frame);
            }
            if let Some(frame) = state.ready_frames.pop_front() {
                return SensorDriverEvent::Frame(frame);
            }
            if state.eof_observed && disconnect.is_none() {
                disconnect = Some(SensorDisconnectReason::NetworkDrop);
            }
        }

        if let Some(reason) = disconnect {
            self.disconnect();
            return SensorDriverEvent::Disconnected(reason);
        }
        SensorDriverEvent::Idle
    }
}

/// Runs UniFi Protect HTTPS controller bootstrap over verified `RC-19` TLS 1.3 with automatic
/// single-retry token refresh on `401 Unauthorized`.
#[allow(clippy::too_many_arguments)]
pub fn bootstrap_unifi_protect_https(
    peer: SocketAddr,
    server_name: &str,
    bootstrap_path: &str,
    username: &str,
    password: &SecretBytes,
    trust: &TlsTrustPolicy,
    now_unix_ns: TimestampNs,
    cached_token: &mut Option<Zeroizing<String>>,
) -> Result<UniFiBootstrapOutcome, SensorDisconnectReason> {
    let mut token_refreshes = 0_u32;

    for attempt in 0..2 {
        if cached_token.is_none() {
            let (token, _login_spki) =
                unifi_https_login(peer, server_name, username, password, trust, now_unix_ns)?;
            *cached_token = Some(token);
        }
        let token_ref = cached_token.as_deref().map_or("", String::as_str);
        let (status, body, verified_spki) = unifi_https_get(
            peer,
            server_name,
            bootstrap_path,
            token_ref,
            trust,
            now_unix_ns,
        )?;

        if status == 401 && attempt == 0 {
            *cached_token = None;
            token_refreshes = token_refreshes.saturating_add(1);
            continue;
        }
        if status != 200 {
            return Err(SensorDisconnectReason::DriverError(format!(
                "UniFi Protect HTTPS bootstrap failed with HTTP {status}"
            )));
        }
        let rtsps_stream_uri = extract_json_string_field(&body, "rtspsUri")
            .or_else(|| extract_json_string_field(&body, "rtsps_uri"))
            .ok_or_else(|| {
                SensorDisconnectReason::DriverError(
                    "UniFi Protect bootstrap response omitted rtspsUri".to_owned(),
                )
            })?;
        return Ok(UniFiBootstrapOutcome {
            verified_spki,
            rtsps_stream_uri,
            token_refreshes,
        });
    }

    Err(SensorDisconnectReason::DriverError(
        "UniFi Protect token refresh failed after 401 retry".to_owned(),
    ))
}

fn unifi_https_login(
    peer: SocketAddr,
    server_name: &str,
    username: &str,
    password: &SecretBytes,
    trust: &TlsTrustPolicy,
    now_unix_ns: TimestampNs,
) -> Result<(Zeroizing<String>, ContentDigest), SensorDisconnectReason> {
    let pass_str = std::str::from_utf8(password.as_slice()).map_err(|_| {
        SensorDisconnectReason::DriverError("UniFi vault password is not valid UTF-8".to_owned())
    })?;
    let mut body = Zeroizing::new(format!(
        "{{\"username\":\"{}\",\"password\":\"{}\"}}",
        escape_json_minimal(username),
        escape_json_minimal(pass_str)
    ));
    let mut req = Zeroizing::new(format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: {server_name}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body.as_str()
    ));
    let mut entropy = OsEntropy;
    let mut tls = connect_tls13_tcp(
        peer,
        &Tls13ClientConfig {
            server_name,
            trust,
            alpn_protocols: &[b"http/1.1"],
            connect_timeout: UNIFI_TLS_CONNECT_TIMEOUT,
            now_unix_ns,
            nonblocking_after_handshake: false,
        },
        &mut entropy,
    )
    .map_err(|err| {
        SensorDisconnectReason::DriverError(format!(
            "UniFi Protect HTTPS login TLS verify failed: {err}"
        ))
    })?;
    let spki = tls
        .verified_peer_cert()
        .map(|c| c.leaf_spki_sha256)
        .ok_or_else(|| {
            SensorDisconnectReason::DriverError("UniFi login missing peer SPKI".to_owned())
        })?;
    tls.write_application_data(req.as_bytes())
        .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
    req.clear();
    body.clear();
    let (status, headers, resp_body) = read_http_response(&mut tls)?;
    let _ = tls.close_notify();
    if status != 200 {
        return Err(SensorDisconnectReason::DriverError(format!(
            "UniFi Protect HTTPS login rejected with HTTP {status}"
        )));
    }
    let token = extract_header_value(&headers, "x-auth-token")
        .or_else(|| extract_header_value(&headers, "x-csrf-token"))
        .or_else(|| extract_json_string_field(&resp_body, "token"))
        .ok_or_else(|| {
            SensorDisconnectReason::DriverError(
                "UniFi Protect login response omitted session token".to_owned(),
            )
        })?;
    Ok((Zeroizing::new(token), spki))
}

fn unifi_https_get(
    peer: SocketAddr,
    server_name: &str,
    path: &str,
    token: &str,
    trust: &TlsTrustPolicy,
    now_unix_ns: TimestampNs,
) -> Result<(u16, String, ContentDigest), SensorDisconnectReason> {
    let mut req = Zeroizing::new(format!(
        "GET {path} HTTP/1.1\r\nHost: {server_name}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    ));
    let mut entropy = OsEntropy;
    let mut tls = connect_tls13_tcp(
        peer,
        &Tls13ClientConfig {
            server_name,
            trust,
            alpn_protocols: &[b"http/1.1"],
            connect_timeout: UNIFI_TLS_CONNECT_TIMEOUT,
            now_unix_ns,
            nonblocking_after_handshake: false,
        },
        &mut entropy,
    )
    .map_err(|err| {
        SensorDisconnectReason::DriverError(format!(
            "UniFi Protect HTTPS GET TLS verify failed: {err}"
        ))
    })?;
    let spki = tls
        .verified_peer_cert()
        .map(|c| c.leaf_spki_sha256)
        .ok_or_else(|| {
            SensorDisconnectReason::DriverError("UniFi GET missing peer SPKI".to_owned())
        })?;
    tls.write_application_data(req.as_bytes())
        .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
    req.clear();
    let (status, _headers, body) = read_http_response(&mut tls)?;
    let _ = tls.close_notify();
    Ok((status, body, spki))
}

fn read_http_response(
    tls: &mut Tls13Stream<TcpStream>,
) -> Result<(u16, String, String), SensorDisconnectReason> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut expected_total: Option<usize> = None;
    while raw.len() < MAX_UNIFI_HTTP_RESPONSE_BYTES {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    if let Some(cl) = extract_header_value(&head, "content-length")
                        && let Ok(len) = cl.parse::<usize>()
                    {
                        expected_total = Some(pos + 4 + len);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(SensorDisconnectReason::NetworkDrop),
        }
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(SensorDisconnectReason::DriverError(
            "malformed UniFi HTTP response (missing CRLFCRLF)".to_owned(),
        ));
    };
    let headers = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body_end = expected_total.unwrap_or(raw.len()).min(raw.len());
    let body = String::from_utf8_lossy(&raw[split + 4..body_end]).into_owned();
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            SensorDisconnectReason::DriverError("malformed UniFi HTTP status line".to_owned())
        })?;
    Ok((status, headers, body))
}

struct RtspReply {
    status: u16,
    session: Option<String>,
    ssrc: Option<u32>,
    body: String,
}

fn read_rtsp_response(
    tls: &mut Tls13Stream<TcpStream>,
    read_buf: &mut Vec<u8>,
) -> Result<RtspReply, SensorDisconnectReason> {
    let mut tmp = [0_u8; 4096];
    let split = loop {
        if let Some(pos) = read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if read_buf.len() >= MAX_UNIFI_HTTP_RESPONSE_BYTES {
            return Err(SensorDisconnectReason::DriverError(
                "RTSPS header exceeded 256 KiB bound".to_owned(),
            ));
        }
        match tls.read(&mut tmp) {
            Ok(0) => return Err(SensorDisconnectReason::NetworkDrop),
            Ok(n) => read_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(SensorDisconnectReason::NetworkDrop),
        }
    };
    let headers = String::from_utf8_lossy(&read_buf[..split]).into_owned();
    let content_len = extract_header_value(&headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let total_needed = split + 4 + content_len;
    while read_buf.len() < total_needed {
        match tls.read(&mut tmp) {
            Ok(0) => return Err(SensorDisconnectReason::NetworkDrop),
            Ok(n) => read_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(SensorDisconnectReason::NetworkDrop),
        }
    }
    let body = String::from_utf8_lossy(&read_buf[split + 4..total_needed]).into_owned();
    read_buf.drain(..total_needed);

    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            SensorDisconnectReason::DriverError("malformed RTSPS status line".to_owned())
        })?;
    let session = extract_header_value(&headers, "session")
        .map(|s| s.split(';').next().unwrap_or(&s).trim().to_owned());
    let ssrc = extract_header_value(&headers, "transport").and_then(|t| {
        t.split(';').find_map(|part| {
            let trimmed = part.trim();
            let hex = trimmed
                .strip_prefix("ssrc=")
                .or_else(|| trimmed.strip_prefix("SSRC="))?;
            u32::from_str_radix(hex.trim(), 16).ok()
        })
    });
    Ok(RtspReply {
        status,
        session,
        ssrc,
        body,
    })
}

struct SdpVideoTrack {
    codec: MediaCodec,
    payload_type: u8,
    control: String,
    sprop_nals: Vec<Vec<u8>>,
}

fn parse_sdp_video_track(sdp: &str) -> Result<SdpVideoTrack, SensorDisconnectReason> {
    let mut in_video = false;
    let mut codec = None;
    let mut payload_type = 96_u8;
    let mut control = "trackID=0".to_owned();
    let mut sprop_nals = Vec::new();

    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(m_rest) = line.strip_prefix("m=") {
            in_video = m_rest.starts_with("video ");
            if in_video
                && let Some(pt_str) = m_rest.split_whitespace().nth(3)
                && let Ok(pt) = pt_str.parse::<u8>()
            {
                payload_type = pt;
            }
            continue;
        }
        if !in_video {
            continue;
        }
        if let Some(rtpmap) = line.strip_prefix("a=rtpmap:")
            && let Some((pt_s, enc)) = rtpmap.split_once(' ')
        {
            if let Ok(pt) = pt_s.parse::<u8>() {
                payload_type = pt;
            }
            let upper = enc.to_ascii_uppercase();
            if upper.starts_with("H264/") {
                codec = Some(MediaCodec::H264);
            } else if upper.starts_with("H265/") || upper.starts_with("HEVC/") {
                codec = Some(MediaCodec::H265);
            }
        } else if let Some(ctrl) = line.strip_prefix("a=control:") {
            control = ctrl.trim().to_owned();
        } else if let Some(fmtp) = line.strip_prefix("a=fmtp:") {
            let params_str = fmtp.split_once(' ').map_or(fmtp, |(_, rest)| rest);
            for param in params_str.split(';') {
                let p = param.trim();
                if let Some(vals) = p.strip_prefix("sprop-parameter-sets=") {
                    for b64 in vals.split(',') {
                        if let Ok(bytes) = decode_base64(b64.trim())
                            && !bytes.is_empty()
                        {
                            sprop_nals.push(bytes);
                        }
                    }
                } else if let Some(val) = p
                    .strip_prefix("sprop-vps=")
                    .or_else(|| p.strip_prefix("sprop-sps="))
                    .or_else(|| p.strip_prefix("sprop-pps="))
                    && let Ok(bytes) = decode_base64(val.trim())
                    && !bytes.is_empty()
                {
                    sprop_nals.push(bytes);
                }
            }
        }
    }

    let codec = codec.ok_or_else(|| {
        SensorDisconnectReason::DriverError(
            "UniFi RTSPS SDP missing supported H264/H265 video rtpmap".to_owned(),
        )
    })?;
    Ok(SdpVideoTrack {
        codec,
        payload_type,
        control,
        sprop_nals,
    })
}

fn parse_rtsps_endpoint(uri: &str) -> Result<(SocketAddr, String, String), SensorDisconnectReason> {
    let rest = uri.strip_prefix("rtsps://").ok_or_else(|| {
        SensorDisconnectReason::DriverError("expected rtsps:// stream URI".to_owned())
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SensorDisconnectReason::DriverError(
            "invalid or credential-bearing rtsps:// authority".to_owned(),
        ));
    }
    let path = extract_endpoint_path_and_query(uri);
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, tail) = bracketed.split_once(']').ok_or_else(|| {
            SensorDisconnectReason::DriverError("malformed IPv6 in rtsps:// URI".to_owned())
        })?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| SensorDisconnectReason::DriverError("invalid rtsps port".to_owned()))?
            .unwrap_or(7441);
        (h.to_owned(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| SensorDisconnectReason::DriverError("invalid rtsps port".to_owned()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 7441)
    };
    let addr = format!("{host}:{port}")
        .parse::<SocketAddr>()
        .map_err(|_| {
            SensorDisconnectReason::DriverError(
                "rtsps:// host must resolve to a routable socket address".to_owned(),
            )
        })?;
    Ok((addr, host, path))
}

fn extract_tls_host_name(uri: &str) -> Result<String, SensorDisconnectReason> {
    let rest = uri
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| SensorDisconnectReason::DriverError("missing URL scheme".to_owned()))?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.is_empty() || auth.contains('@') {
        return Err(SensorDisconnectReason::DriverError(
            "invalid TLS host authority".to_owned(),
        ));
    }
    if let Some(bracketed) = auth.strip_prefix('[') {
        let (h, _) = bracketed
            .split_once(']')
            .ok_or_else(|| SensorDisconnectReason::DriverError("malformed IPv6 host".to_owned()))?;
        return Ok(h.to_owned());
    }
    Ok(auth.rsplit_once(':').map_or(auth, |(h, _)| h).to_owned())
}

fn extract_header_value(headers: &str, name_lower: &str) -> Option<String> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name_lower)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn extract_json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = body.find(&needle)?;
    let rest = &body[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn escape_json_minimal(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn current_unix_ns() -> TimestampNs {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    TimestampNs(nanos as i128)
}
