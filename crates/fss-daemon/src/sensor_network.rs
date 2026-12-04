#![forbid(unsafe_code)]
//! Real pure-Rust single-session network camera drivers (`Rtsp`, `OnvifHttp`, `Tutk`,
//! `UniFiProtect`) for `SensorRegion`.
//!
//! Semantic plane: `"authority"`.
//!
//! # Honesty Invariant
//! This module NEVER fabricates synthetic or blank frames on network adapters. Every emitted
//! [`CameraFrame`] carries real encoded wire access units (H.264/HEVC Annex-B or JPEG bytes),
//! their exact SHA-256 digest, and real pure-Rust decoded pixels from the admitted codecs.
//! Adapters whose session bootstrap credentials are not provisioned (`Tutk`, `UniFiProtect`) fail
//! closed with an explicit typed [`SensorDisconnectReason::DriverError`].

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeError as JpegDecodeError};
use fss_core::{ContentDigest, SensorId, StreamId};
use fss_pack::MediaCodec;
use fss_packet::StreamKey;
use fss_packet::avc::AvcReceiveLimits;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::recorded_decode::video_rgb::i420_to_rgb;
use fss_reference::retained_source::native::native_sensor_component;
use fss_reference::rtsp::authentication::{DigestCredentials, DigestPolicy};
use fss_reference::rtsp::avc_client::authenticated::DigestAvcPoll;
use fss_reference::rtsp::avc_client::{AvcClientError, AvcClientPoll};
use fss_reference::rtsp::client::{ClientConfig, ClientError};
use fss_reference::rtsp::live_avc::automatic::{AutomaticAvcConnection, AutomaticAvcStep};
use fss_reference::rtsp::live_avc::{LiveAvcConfig, LiveAvcError, LiveAvcStep, SocketReadiness};
use fss_reference::rtsp::tcp::{
    TcpAuthority, TcpBinding, TcpDenial, TcpLimits, TcpOperation, TcpSecurityPolicy,
};
use fss_vault::{SecretBytes, SecretId};

use crate::manifest::{CameraAdapterKind, CameraManifestEntry};
use crate::sensor::{CameraFrame, SensorDisconnectReason, SensorDriver, SensorDriverEvent};

mod avc_decode;
use avc_decode::{AvcSourceDecoder, collect_avc_media};
mod hevc_decode;
mod hevc_network;
use hevc_network::HevcSessionState;
mod http_decode;
use http_decode::HttpSourceDecoder;

const MAX_RTSP_POLL_STEPS_PER_TICK: usize = 32;
const MAX_HTTP_BUFFER_BYTES: usize = 64 * 1024;
const HTTP_READ_CHUNK_BYTES: usize = 32 * 1024;
const MAX_HTTP_READ_CALLS_PER_TICK: usize = 16;
const MAX_HTTP_WRITE_CALLS_PER_TICK: usize = 16;
const RTSP_SESSION_LEASE_NS: u64 = 24 * 3_600 * 1_000_000_000;
const RTSP_MAX_STEPS: u64 = 100_000_000;

struct DaemonRtspAuthority {
    expected_peer: SocketAddr,
}

impl TcpAuthority for DaemonRtspAuthority {
    fn checkpoint(
        &self,
        binding: &TcpBinding,
        _operation: TcpOperation,
        now_ns: u64,
        deadline_ns: u64,
    ) -> Result<(), TcpDenial> {
        if binding.peer() != self.expected_peer {
            return Err(TcpDenial::Unauthorized);
        }
        if now_ns >= deadline_ns {
            return Err(TcpDenial::Deadline);
        }
        Ok(())
    }
}

struct RtspSessionState {
    conn: AutomaticAvcConnection,
    authority: DaemonRtspAuthority,
    decoder: AvcSourceDecoder,
    started: Instant,
    last_elapsed_ns: u64,
}

struct HttpMjpegSessionState {
    stream: TcpStream,
    pending_request: Vec<u8>,
    write_offset: usize,
    decoder: HttpSourceDecoder,
    eof_observed: bool,
    read_buf: Vec<u8>,
}

impl Drop for HttpMjpegSessionState {
    fn drop(&mut self) {
        self.pending_request.fill(0);
    }
}

enum ActiveSession {
    Disconnected,
    Rtsp(Box<RtspSessionState>),
    Hevc(Box<HevcSessionState>),
    HttpMjpeg(Box<HttpMjpegSessionState>),
}

/// Heterogeneous single-session network camera driver (`Rtsp`, `OnvifHttp`, `Tutk`, `UniFiProtect`).
///
/// Enforces strictly `<= 1` active upstream socket per camera, never logs plaintext credentials,
/// and never fabricates synthetic blank frames.
pub struct NetworkAdapterDriver {
    sensor_id: SensorId,
    adapter: CameraAdapterKind,
    endpoint: String,
    primary_zone: String,
    dimensions: [u32; 2],
    secret_id: Option<SecretId>,
    auth_realm: Option<String>,
    allow_inband_sps_pps: bool,
    setup_companion_tracks: bool,
    vault_username: Option<String>,
    vault_password: Option<SecretBytes>,
    generation: u64,
    sequence: u64,
    total_connections: u64,
    peer_addr: Option<SocketAddr>,
    stream_id: Option<StreamId>,
    session: ActiveSession,
    pending_disconnect: Option<SensorDisconnectReason>,
    step_counter: u64,
}

impl NetworkAdapterDriver {
    /// Creates a real single-session network adapter driver for a validated [`CameraManifestEntry`].
    #[must_use]
    pub fn new(entry: &CameraManifestEntry) -> Self {
        let peer_addr = parse_endpoint_socket_addr(&entry.endpoint, entry.adapter);
        Self {
            sensor_id: entry.sensor_id.clone(),
            adapter: entry.adapter,
            endpoint: entry.endpoint.clone(),
            primary_zone: entry.primary_zone.clone(),
            dimensions: entry.dimensions,
            secret_id: entry.secret_id.clone(),
            auth_realm: entry.auth_realm.clone(),
            allow_inband_sps_pps: entry.allow_inband_sps_pps,
            setup_companion_tracks: entry.setup_companion_tracks,
            vault_username: None,
            vault_password: None,
            generation: 0,
            sequence: 0,
            total_connections: 0,
            peer_addr,
            stream_id: None,
            session: ActiveSession::Disconnected,
            pending_disconnect: None,
            step_counter: 0,
        }
    }

    /// Attaches vault-resolved credentials (`SecretBytes`, zeroized on drop) for Digest/Basic auth.
    #[must_use]
    pub fn with_vault_credentials(
        mut self,
        username: impl Into<String>,
        password: SecretBytes,
    ) -> Self {
        self.vault_username = Some(username.into());
        self.vault_password = Some(password);
        self
    }

    /// Returns the non-secret configured endpoint descriptor.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns the optional non-secret vault handle identifier bound to this camera.
    #[must_use]
    pub const fn secret_id(&self) -> Option<&SecretId> {
        self.secret_id.as_ref()
    }

    fn connect_rtsp(
        &mut self,
        generation: u64,
        addr: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        let Some(authority_str) = extract_endpoint_authority(&self.endpoint) else {
            return Err(SensorDisconnectReason::DriverError(
                "invalid RTSP endpoint authority".to_owned(),
            ));
        };
        let control_root_uri = format!("rtsp://{authority_str}/");
        let stream_key = StreamKey {
            ingress: 1,
            generation: generation.max(1),
            ssrc: 0,
        };
        let binding = TcpBinding::new(
            stream_key,
            addr,
            &authority_str,
            TcpSecurityPolicy::OwnerApprovedPlaintext,
        )
        .map_err(|_| {
            SensorDisconnectReason::DriverError("invalid RTSP TCP route binding".to_owned())
        })?
        .with_auto_ssrc();

        let protocol = ClientConfig {
            presentation_uri: self.endpoint.clone(),
            control_root_uri,
            media_index: 0,
            channels: (0, 1),
            response_timeout_ns: 5_000_000_000,
            default_session_timeout_seconds: 60,
        };
        let transport = TcpLimits {
            connect_timeout_ns: 1_000_000_000,
            ..TcpLimits::default()
        };
        let config = LiveAvcConfig {
            protocol,
            binding,
            transport,
            media: AvcReceiveLimits::default(),
            realm: self.auth_realm.clone().unwrap_or_else(|| "fss".to_owned()),
            digest_policy: DigestPolicy {
                allow_legacy_md5: true,
                allow_legacy_no_qop: true,
            },
            deadline_ns: RTSP_SESSION_LEASE_NS,
            max_steps: RTSP_MAX_STEPS,
        };
        let authority = DaemonRtspAuthority {
            expected_peer: addr,
        };
        let mut conn = AutomaticAvcConnection::connect(config, 0, &authority).map_err(|err| {
            match err.reason {
                LiveAvcError::Configuration => SensorDisconnectReason::DriverError(
                    "invalid RTSP live connection configuration".to_owned(),
                ),
                _ => SensorDisconnectReason::NetworkDrop,
            }
        })?;
        if self.allow_inband_sps_pps {
            conn.set_allow_inband_parameter_sets(true).map_err(|_| {
                SensorDisconnectReason::DriverError(
                    "failed configuring in-band RTSP parameter sets".to_owned(),
                )
            })?;
        }
        if self.setup_companion_tracks {
            conn.set_setup_companion_tracks(true).map_err(|_| {
                SensorDisconnectReason::DriverError(
                    "failed configuring RTSP companion audio track drain".to_owned(),
                )
            })?;
        }
        let decoder = AvcSourceDecoder::new().map_err(avc_driver_error)?;
        self.session = ActiveSession::Rtsp(Box::new(RtspSessionState {
            conn,
            authority,
            decoder,
            started: Instant::now(),
            last_elapsed_ns: 0,
        }));
        Ok(())
    }

    fn connect_http_mjpeg(
        &mut self,
        generation: u64,
        addr: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        let decoder = HttpSourceDecoder::new(&self.sensor_id, generation)?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        stream
            .set_nonblocking(true)
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;

        let host_header =
            extract_endpoint_authority(&self.endpoint).unwrap_or_else(|| addr.to_string());
        let path_and_query = extract_endpoint_path_and_query(&self.endpoint);
        let mut req_bytes = Vec::with_capacity(256);
        req_bytes.extend_from_slice(b"GET ");
        req_bytes.extend_from_slice(path_and_query.as_bytes());
        req_bytes.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req_bytes.extend_from_slice(host_header.as_bytes());
        req_bytes.extend_from_slice(
            b"\r\nAccept: multipart/x-mixed-replace, image/jpeg\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n",
        );
        if let (Some(user), Some(pass)) = (&self.vault_username, &self.vault_password) {
            let Ok(pass_str) = std::str::from_utf8(pass.as_slice()) else {
                req_bytes.fill(0);
                return Err(SensorDisconnectReason::AuthFailure);
            };
            let mut encoded = encode_basic_auth_bytes(user, pass_str);
            req_bytes.extend_from_slice(b"Authorization: Basic ");
            req_bytes.extend_from_slice(&encoded);
            req_bytes.extend_from_slice(b"\r\n");
            encoded.fill(0);
        }
        req_bytes.extend_from_slice(b"\r\n");

        self.session = ActiveSession::HttpMjpeg(Box::new(HttpMjpegSessionState {
            stream,
            pending_request: req_bytes,
            write_offset: 0,
            decoder,
            eof_observed: false,
            read_buf: Vec::with_capacity(MAX_HTTP_BUFFER_BYTES),
        }));
        Ok(())
    }

    fn poll_rtsp(&mut self, now_ns: i128) -> SensorDriverEvent {
        let has_creds = self.vault_username.is_some() && self.vault_password.is_some();
        let (user_str, pass_str) = match (&self.vault_username, &self.vault_password) {
            (Some(u), Some(p)) => match std::str::from_utf8(p.as_slice()) {
                Ok(pass) => (u.as_str(), pass),
                Err(_) => {
                    self.disconnect();
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::AuthFailure);
                }
            },
            _ => ("unauthenticated", ""),
        };
        let Ok(creds) = DigestCredentials::new(user_str, pass_str) else {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::AuthFailure);
        };

        let mut extracted_group = None;
        let mut disconnect_reason = None;
        let mut clean_end = false;

        if let ActiveSession::Rtsp(state) = &mut self.session {
            for _ in 0..MAX_RTSP_POLL_STEPS_PER_TICK {
                let raw_elapsed =
                    u64::try_from(state.started.elapsed().as_nanos()).unwrap_or(u64::MAX / 2);
                let elapsed_ns = raw_elapsed.max(state.last_elapsed_ns);
                state.last_elapsed_ns = elapsed_ns;

                self.step_counter = self.step_counter.saturating_add(1);
                let cnonce = derive_cnonce(
                    self.sensor_id.as_str(),
                    self.generation,
                    self.step_counter,
                    now_ns,
                );

                match state.conn.poll(
                    SocketReadiness {
                        readable: true,
                        writable: true,
                    },
                    &creds,
                    cnonce,
                    elapsed_ns,
                    &state.authority,
                ) {
                    Ok(AutomaticAvcStep::Queued(_)) => {}
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Wire(_)))
                    | Ok(AutomaticAvcStep::Live(LiveAvcStep::Write(_))) => {}
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Pending(_))) => break,
                    // Socket EOF is not protocol EOF: accepted RTP/NAL/picture input still
                    // belongs to this generation and must drain before the codec is flushed.
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::InputEnded)) => {}
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Ended)) => {
                        clean_end = true;
                        break;
                    }
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Protocol { event, transport })) => {
                        let media_result = match event {
                            DigestAvcPoll::AuthenticationRequired { .. } => {
                                if has_creds {
                                    Ok(false)
                                } else {
                                    Err(SensorDisconnectReason::AuthFailure)
                                }
                            }
                            DigestAvcPoll::Fault { .. } => Err(SensorDisconnectReason::AuthFailure),
                            DigestAvcPoll::Client { event, .. } => match *event {
                                AvcClientPoll::Media(media) => {
                                    collect_avc_media(media, &mut extracted_group)
                                        .map_err(avc_driver_error)
                                }
                                AvcClientPoll::Ended { media, .. } => {
                                    if let Some(media) = media {
                                        collect_avc_media(media, &mut extracted_group)
                                            .map(|_| true)
                                            .map_err(avc_driver_error)
                                    } else {
                                        Ok(true)
                                    }
                                }
                                AvcClientPoll::Fault { reason, .. } => Err(match reason {
                                    AvcClientError::Session(ClientError::SourceEnded) => {
                                        SensorDisconnectReason::SourceEnded
                                    }
                                    _ => SensorDisconnectReason::NetworkDrop,
                                }),
                                _ => Ok(false),
                            },
                        };
                        match media_result {
                            Ok(ended) => clean_end = ended,
                            Err(reason) => {
                                disconnect_reason = Some(reason);
                                break;
                            }
                        }
                        if transport.is_some() && !clean_end {
                            disconnect_reason = Some(SensorDisconnectReason::NetworkDrop);
                            break;
                        }
                        if extracted_group.is_some() || clean_end {
                            break;
                        }
                    }
                    Err(failure) => {
                        disconnect_reason = Some(match failure.reason {
                            LiveAvcError::Protocol(_) => SensorDisconnectReason::AuthFailure,
                            _ => SensorDisconnectReason::NetworkDrop,
                        });
                        break;
                    }
                }
            }
            if disconnect_reason.is_none() {
                if let Some(group) = extracted_group
                    && let Err(reason) = state.decoder.push(&group, now_ns)
                {
                    disconnect_reason = Some(avc_driver_error(reason));
                }
                if clean_end && disconnect_reason.is_none() {
                    match state.decoder.finish() {
                        Ok(()) => {
                            // Deliver validated delayed pictures first, then expose EOF to
                            // SensorRegion so reconnect/backoff and coverage-gap handling run.
                            self.pending_disconnect = Some(SensorDisconnectReason::NetworkDrop);
                        }
                        Err(reason) => disconnect_reason = Some(avc_driver_error(reason)),
                    }
                }
            }
        }

        if let Some(reason) = disconnect_reason {
            self.disconnect();
            return SensorDriverEvent::Disconnected(reason);
        }
        self.buffered_rtsp_event()
            .unwrap_or(SensorDriverEvent::Idle)
    }

    fn ready_rtsp_frame(&mut self) -> Result<Option<Arc<CameraFrame>>, SensorDisconnectReason> {
        if matches!(self.session, ActiveSession::Hevc(_)) {
            return self.ready_hevc_frame();
        }
        let ActiveSession::Rtsp(state) = &mut self.session else {
            return Ok(None);
        };
        let Some(decoded) = state.decoder.take_ready() else {
            return Ok(None);
        };
        let stream_id = self
            .stream_id
            .clone()
            .ok_or_else(|| avc_driver_error("AVC decoded picture has no active stream identity"))?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| avc_driver_error("AVC frame sequence exhausted its generation"))?;
        let pic = decoded.picture;
        let source = decoded.source;
        let dims = [pic.width(), pic.height()];
        self.dimensions = dims;
        // Convert full 4:2:0 YCbCr planes via declared Q16 BT.601 limited-range RGB so RGB
        // object detectors (e.g. YOLOX-Nano) receive true color pixels from live RTSP streams.
        let pixels = match i420_to_rgb(pic.luma(), pic.cb(), pic.cr(), dims) {
            Ok(rgb) => FramePixelInput::Rgb { pixels: rgb },
            Err(_) => FramePixelInput::Luma {
                pixels: pic.luma().to_vec(),
            },
        };
        Ok(Some(Arc::new(CameraFrame {
            sensor_id: self.sensor_id.clone(),
            stream_generation: self.generation,
            stream_id,
            sequence: self.sequence,
            media_pts_ns: source.media_pts_ns,
            host_receive_ns: source.host_receive_ns,
            rtt_jitter_ns: 10_000_000,
            node_clock_uncertainty_ns: 2_000_000,
            codec: MediaCodec::H264,
            is_keyframe: pic.is_idr(),
            discontinuity_before: source.discontinuity_before
                || (self.generation > 1 && self.sequence == 1),
            dimensions: dims,
            encoded_payload: source.encoded,
            pixels,
            source_digest: source.digest,
            zone_id: self.primary_zone.clone(),
            synthetic_detections: Vec::new(),
        })))
    }

    fn buffered_rtsp_event(&mut self) -> Option<SensorDriverEvent> {
        match self.ready_rtsp_frame() {
            Ok(Some(frame)) => return Some(SensorDriverEvent::Frame(frame)),
            Err(reason) => {
                self.disconnect();
                return Some(SensorDriverEvent::Disconnected(reason));
            }
            Ok(None) => {}
        }
        self.pending_disconnect.take().map(|reason| {
            self.disconnect();
            SensorDriverEvent::Disconnected(reason)
        })
    }

    fn poll_http_mjpeg(&mut self, now_ns: i128) -> SensorDriverEvent {
        let Some(stream_id) = self.stream_id.clone() else {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop);
        };

        let mut extracted_jpeg: Option<Vec<u8>> = None;
        let mut disconnect_reason: Option<SensorDisconnectReason> = None;
        let mut response_finished = false;

        if let ActiveSession::HttpMjpeg(state) = &mut self.session {
            // Each nonblocking poll bounds writes, reads, and parser work independently.
            match write_http_request(
                &mut state.stream,
                &mut state.pending_request,
                &mut state.write_offset,
            ) {
                Ok(false) => return SensorDriverEvent::Idle,
                Ok(true) => {}
                Err(reason) => disconnect_reason = Some(reason),
            }

            // Read only what this bounded owner can retain. Unread tail bytes remain in
            // the socket until transfer decoding makes room; they are never dropped.
            if disconnect_reason.is_none()
                && !state.eof_observed
                && let Err(reason) = read_http_into_buffer(
                    &mut state.stream,
                    &mut state.read_buf,
                    &mut state.eof_observed,
                )
            {
                disconnect_reason = Some(reason);
            }

            if disconnect_reason.is_none() {
                match state.decoder.advance(&state.read_buf, state.eof_observed) {
                    Ok(step) => {
                        state.read_buf.drain(..step.consumed);
                        extracted_jpeg = step.frame.map(|frame| frame.bytes().to_vec());
                        response_finished = step.finished;
                    }
                    Err(reason) => disconnect_reason = Some(reason),
                }
            }
        }

        if let Some(jpeg_bytes) = extracted_jpeg {
            let source_digest = ContentDigest::sha256(&jpeg_bytes);
            let rgb_limits = RgbDecodeLimits::default();
            let mut budget = DecodeBudget::new(rgb_limits.rgb_work_bound());
            let decoded = match decode_rgb(
                &jpeg_bytes,
                source_digest.bytes(),
                ComponentInterpretation::YCbCr,
                rgb_limits,
                &mut budget,
            ) {
                Ok(img) => Ok(img),
                Err(JpegDecodeError::Unsupported) => {
                    let mut gray_budget = DecodeBudget::new(rgb_limits.rgb_work_bound());
                    decode_rgb(
                        &jpeg_bytes,
                        source_digest.bytes(),
                        ComponentInterpretation::Grayscale,
                        rgb_limits,
                        &mut gray_budget,
                    )
                }
                Err(err) => Err(err),
            };
            match decoded {
                Ok(img) => {
                    let Some(sequence) = self.sequence.checked_add(1) else {
                        self.disconnect();
                        return SensorDriverEvent::Disconnected(
                            SensorDisconnectReason::DriverError(
                                "HTTP frame sequence exhausted its generation".to_owned(),
                            ),
                        );
                    };
                    self.sequence = sequence;
                    let dims = img.dimensions();
                    self.dimensions = dims;
                    let frame = Arc::new(CameraFrame {
                        sensor_id: self.sensor_id.clone(),
                        stream_generation: self.generation,
                        stream_id,
                        sequence: self.sequence,
                        media_pts_ns: now_ns,
                        host_receive_ns: now_ns,
                        rtt_jitter_ns: 10_000_000,
                        node_clock_uncertainty_ns: 2_000_000,
                        codec: MediaCodec::Mjpeg,
                        is_keyframe: true,
                        discontinuity_before: self.generation > 1 && self.sequence == 1,
                        dimensions: dims,
                        encoded_payload: jpeg_bytes,
                        pixels: FramePixelInput::Rgb {
                            pixels: img.pixels().to_vec(),
                        },
                        source_digest,
                        zone_id: self.primary_zone.clone(),
                        synthetic_detections: Vec::new(),
                    });
                    if response_finished {
                        self.disconnect();
                    }
                    return SensorDriverEvent::Frame(frame);
                }
                Err(err) => {
                    self.disconnect();
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(
                        format!("pure-Rust JPEG decode failed: {err}"),
                    ));
                }
            }
        }

        if let Some(reason) = disconnect_reason {
            self.disconnect();
            return SensorDriverEvent::Disconnected(reason);
        }
        if response_finished {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop);
        }

        SensorDriverEvent::Idle
    }
}

impl SensorDriver for NetworkAdapterDriver {
    fn connect(&mut self, generation: u64) -> Result<(), SensorDisconnectReason> {
        if !matches!(self.session, ActiveSession::Disconnected) {
            self.disconnect();
        }
        let stream_name = format!(
            "stream:{}:g{generation}",
            native_sensor_component(&self.sensor_id)
        );
        let stream_id = StreamId::parse(stream_name).map_err(|_| {
            SensorDisconnectReason::DriverError(
                "failed constructing canonical stream id".to_owned(),
            )
        })?;
        let Some(addr) = self.peer_addr else {
            return Err(SensorDisconnectReason::NetworkDrop);
        };

        match self.adapter {
            CameraAdapterKind::Rtsp => {
                self.connect_rtsp(generation, addr)?;
            }
            CameraAdapterKind::RtspHevc => {
                self.connect_hevc(generation, addr)?;
            }
            CameraAdapterKind::OnvifHttp => {
                self.connect_http_mjpeg(generation, addr)?;
            }
            CameraAdapterKind::Tutk => {
                return Err(SensorDisconnectReason::DriverError(
                    "TUTK P2P adapter requires device enrollment/DTLS session driver (refusing to emit synthetic frames)".to_owned(),
                ));
            }
            CameraAdapterKind::UniFiProtect => {
                return Err(SensorDisconnectReason::DriverError(
                    "UniFi Protect adapter requires TLS controller bootstrap session (use native RTSP endpoint or custom driver; refusing to emit synthetic frames)".to_owned(),
                ));
            }
            CameraAdapterKind::Synthetic => {
                return Err(SensorDisconnectReason::DriverError(
                    "synthetic cameras must use SyntheticCameraDriver".to_owned(),
                ));
            }
        }

        self.stream_id = Some(stream_id);
        self.generation = generation;
        self.sequence = 0;
        self.pending_disconnect = None;
        self.total_connections = self.total_connections.saturating_add(1);
        Ok(())
    }

    fn poll_frame(&mut self, now_ns: i128) -> SensorDriverEvent {
        if let Some(event) = self.buffered_rtsp_event() {
            return event;
        }
        match self.session {
            ActiveSession::Disconnected => {
                SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop)
            }
            ActiveSession::Rtsp(_) => self.poll_rtsp(now_ns),
            ActiveSession::Hevc(_) => self.poll_hevc(now_ns),
            ActiveSession::HttpMjpeg(_) => self.poll_http_mjpeg(now_ns),
        }
    }

    fn disconnect(&mut self) {
        match std::mem::replace(&mut self.session, ActiveSession::Disconnected) {
            ActiveSession::Rtsp(mut state) => {
                let _ = state.conn.cancel();
            }
            ActiveSession::Hevc(mut state) => state.cancel(),
            _ => {}
        }
        self.pending_disconnect = None;
    }

    fn active_session_count(&self) -> u32 {
        u32::from(!matches!(self.session, ActiveSession::Disconnected))
    }

    fn total_connections(&self) -> u64 {
        self.total_connections
    }

    fn adapter_kind(&self) -> CameraAdapterKind {
        self.adapter
    }

    fn update_manifest_entry(&mut self, entry: &CameraManifestEntry) {
        let secret_changed = self.secret_id != entry.secret_id;
        let transport_changed = self.endpoint != entry.endpoint
            || self.adapter != entry.adapter
            || secret_changed
            || self.auth_realm != entry.auth_realm
            || self.allow_inband_sps_pps != entry.allow_inband_sps_pps
            || self.setup_companion_tracks != entry.setup_companion_tracks;
        self.adapter = entry.adapter;
        self.endpoint = entry.endpoint.clone();
        self.peer_addr = parse_endpoint_socket_addr(&entry.endpoint, entry.adapter);
        self.secret_id = entry.secret_id.clone();
        if secret_changed {
            // Never reuse cached vault credentials across a rotated or changed secret_id.
            self.vault_username = None;
            self.vault_password = None;
        }
        self.primary_zone = entry.primary_zone.clone();
        self.dimensions = entry.dimensions;
        self.auth_realm = entry.auth_realm.clone();
        self.allow_inband_sps_pps = entry.allow_inband_sps_pps;
        self.setup_companion_tracks = entry.setup_companion_tracks;
        if transport_changed && self.active_session_count() > 0 {
            self.disconnect();
        }
    }
}

fn avc_driver_error(reason: &'static str) -> SensorDisconnectReason {
    SensorDisconnectReason::DriverError(reason.to_owned())
}

/// Interrupted writes consume the same allowance as successful writes. Credentials
/// remain owned until fully sent, then are cleared before the response is polled.
fn write_http_request(
    stream: &mut impl Write,
    pending: &mut Vec<u8>,
    offset: &mut usize,
) -> Result<bool, SensorDisconnectReason> {
    for _ in 0..MAX_HTTP_WRITE_CALLS_PER_TICK {
        if *offset == pending.len() {
            pending.fill(0);
            pending.clear();
            *offset = 0;
            return Ok(true);
        }
        match stream.write(&pending[*offset..]) {
            Ok(0) => return Err(SensorDisconnectReason::NetworkDrop),
            Ok(n) => *offset += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SensorDisconnectReason::NetworkDrop),
        }
    }
    Ok(false)
}

/// Bounded transport admission shared by the live socket and deterministic byte schedules.
/// An exhausted buffer is backpressure, not EOF; no call consumes bytes it cannot retain.
fn read_http_into_buffer(
    stream: &mut impl Read,
    read_buf: &mut Vec<u8>,
    eof_observed: &mut bool,
) -> Result<(), SensorDisconnectReason> {
    if *eof_observed {
        return Ok(());
    }
    let mut tmp = [0_u8; HTTP_READ_CHUNK_BYTES];
    for _ in 0..MAX_HTTP_READ_CALLS_PER_TICK {
        let allowed = MAX_HTTP_BUFFER_BYTES
            .saturating_sub(read_buf.len())
            .min(tmp.len());
        if allowed == 0 {
            break;
        }
        match stream.read(&mut tmp[..allowed]) {
            Ok(0) => {
                *eof_observed = true;
                break;
            }
            Ok(n) => read_buf.extend_from_slice(&tmp[..n]),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SensorDisconnectReason::NetworkDrop),
        }
    }
    Ok(())
}

fn extract_endpoint_authority(endpoint: &str) -> Option<String> {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_owned())
    }
}

fn extract_endpoint_path_and_query(endpoint: &str) -> String {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    match rest.find('/') {
        Some(pos) => {
            let tail = &rest[pos..];
            tail.split('#').next().unwrap_or("/").to_owned()
        }
        None => "/".to_owned(),
    }
}

fn parse_endpoint_socket_addr(endpoint: &str, adapter: CameraAdapterKind) -> Option<SocketAddr> {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    let host_port = rest.split(['/', '?', '#']).next()?;
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Some(addr);
    }
    let default_port = match adapter {
        CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc => 554,
        CameraAdapterKind::OnvifHttp => 80,
        CameraAdapterKind::UniFiProtect => 7441,
        CameraAdapterKind::Tutk => 32100,
        CameraAdapterKind::Synthetic => return None,
    };
    format!("{host_port}:{default_port}")
        .parse::<SocketAddr>()
        .ok()
}

fn derive_cnonce(sensor_id: &str, generation: u64, step: u64, now_ns: i128) -> [u8; 16] {
    let mut input = Vec::with_capacity(sensor_id.len() + 32);
    input.extend_from_slice(b"fss.daemon.rtsp.cnonce:");
    input.extend_from_slice(sensor_id.as_bytes());
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&step.to_be_bytes());
    input.extend_from_slice(&now_ns.to_be_bytes());
    let digest = ContentDigest::sha256(&input);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest.bytes()[..16]);
    out
}

fn encode_basic_auth_bytes(username: &str, password: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = Vec::with_capacity(username.len() + password.len() + 1);
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(password.as_bytes());
    let mut out = Vec::with_capacity(raw.len().div_ceil(3) * 4);
    let mut idx = 0;
    while idx < raw.len() {
        let b0 = raw[idx];
        let b1 = if idx + 1 < raw.len() { raw[idx + 1] } else { 0 };
        let b2 = if idx + 2 < raw.len() { raw[idx + 2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 63) as usize]);
        out.push(TABLE[((n >> 12) & 63) as usize]);
        if idx + 1 < raw.len() {
            out.push(TABLE[((n >> 6) & 63) as usize]);
        } else {
            out.push(b'=');
        }
        if idx + 2 < raw.len() {
            out.push(TABLE[(n & 63) as usize]);
        } else {
            out.push(b'=');
        }
        idx += 3;
    }
    // Zeroize temporary raw credential buffer before dropping.
    raw.fill(0);
    out
}

#[cfg(test)]
mod http_tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn bounded_http_read_preserves_unread_tail_without_inventing_eof() {
        let wire = vec![b'x'; MAX_HTTP_BUFFER_BYTES + 7];
        let mut stream = Cursor::new(wire);
        let mut buf = vec![b'y'; MAX_HTTP_BUFFER_BYTES - 5];
        let mut eof = false;

        assert!(read_http_into_buffer(&mut stream, &mut buf, &mut eof).is_ok());
        assert_eq!(buf.len(), MAX_HTTP_BUFFER_BYTES);
        assert_eq!(stream.position(), 5, "tail must remain in the transport");
        assert!(!eof, "capacity exhaustion is not EOF");
        assert_eq!(&buf[MAX_HTTP_BUFFER_BYTES - 5..], b"xxxxx");

        buf.clear();
        assert!(read_http_into_buffer(&mut stream, &mut buf, &mut eof).is_ok());
        assert_eq!(stream.position(), (MAX_HTTP_BUFFER_BYTES + 5) as u64);
        assert!(!eof);
        buf.clear();
        assert!(read_http_into_buffer(&mut stream, &mut buf, &mut eof).is_ok());
        assert_eq!(buf, b"xx");
        assert!(eof);
    }

    #[test]
    fn interrupted_http_writes_yield_and_preserve_the_pending_request() {
        struct Interrupted {
            calls: usize,
        }
        impl Write for Interrupted {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = Interrupted { calls: 0 };
        let mut pending = b"request-secret".to_vec();
        let mut offset = 0;
        assert!(matches!(
            write_http_request(&mut stream, &mut pending, &mut offset),
            Ok(false)
        ));
        assert_eq!(stream.calls, MAX_HTTP_WRITE_CALLS_PER_TICK);
        assert_eq!(pending, b"request-secret");
        assert_eq!(offset, 0);

        let mut wire = Vec::new();
        assert!(matches!(
            write_http_request(&mut wire, &mut pending, &mut offset),
            Ok(true)
        ));
        assert_eq!(wire, b"request-secret");
        assert!(pending.is_empty());
        assert_eq!(offset, 0);
    }

    #[test]
    fn interrupted_http_reads_exhaust_the_work_allowance_without_inventing_eof() {
        struct Interrupted {
            calls: usize,
        }
        impl Read for Interrupted {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
        let mut stream = Interrupted { calls: 0 };
        let mut buf = Vec::new();
        let mut eof = false;
        assert!(read_http_into_buffer(&mut stream, &mut buf, &mut eof).is_ok());
        assert_eq!(stream.calls, MAX_HTTP_READ_CALLS_PER_TICK);
        assert!(buf.is_empty());
        assert!(!eof);
    }
}
