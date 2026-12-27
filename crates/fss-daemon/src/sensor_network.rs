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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeError as JpegDecodeError};
use fss_core::{ContentDigest, SensorId, StreamId, TimestampNs};
use fss_pack::MediaCodec;
use fss_packet::StreamKey;
use fss_packet::avc::AvcReceiveLimits;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::recorded_decode::video_rgb::{
    VideoColorMatrix, i420_to_rgb_with_matrix,
};
use fss_reference::net::tls13::TlsTrustPolicy;
use fss_reference::retained_source::native::native_sensor_component;
use fss_reference::rtsp::authentication::{DigestCredentials, DigestPolicy};
use fss_reference::rtsp::avc_client::authenticated::{DigestAvcError, DigestAvcPoll};
use fss_reference::rtsp::avc_client::{AvcClientError, AvcClientPoll};
use fss_reference::rtsp::client::{ClientConfig, ClientError, ClientProgress, ClientState};
use fss_reference::rtsp::live_avc::automatic::{AutomaticAvcConnection, AutomaticAvcStep};
use fss_reference::rtsp::live_avc::{LiveAvcConfig, LiveAvcError, LiveAvcStep, SocketReadiness};
use fss_reference::rtsp::tcp::{
    TcpAuthority, TcpBinding, TcpDenial, TcpLimits, TcpOperation, TcpSecurityPolicy, TcpWriteStep,
};
use fss_vault::{EntropySource, OsEntropy, SecretBytes, SecretId};
use zeroize::Zeroizing;

use crate::manifest::{CameraAdapterKind, CameraManifestEntry};
use crate::sensor::{CameraFrame, SensorDisconnectReason, SensorDriver, SensorDriverEvent};

mod avc_decode;
use avc_decode::{AvcSourceDecoder, collect_avc_media};
mod hevc_decode;
mod hevc_network;
use hevc_network::HevcSessionState;
mod http_decode;
use http_decode::HttpSourceDecoder;
pub mod onvif_network;
pub mod tutk_network;
use tutk_network::{TutkEnrollmentConfig, TutkSessionState, TutkVerifiedFirmwareIdentity};
/// Live pure-Rust Tuya LAN v3.4/v3.5 daemon supervision driver (`RC-96`, `RC-T89`).
pub mod tuya_network;
pub mod unifi_network;
use unifi_network::UniFiRtspsSessionState;
/// Audited Linux V4L2/UVC supervision handoff interface consumed by `RC-76` (`DEP-V4L2-001`, `RC-93`).
pub mod uvc_v4l2_handoff;

const MAX_RTSP_POLL_STEPS_PER_TICK: usize = 32;
const MAX_HTTP_BUFFER_BYTES: usize = 64 * 1024;
const HTTP_READ_CHUNK_BYTES: usize = 32 * 1024;
const MAX_HTTP_READ_CALLS_PER_TICK: usize = 16;
const MAX_HTTP_WRITE_CALLS_PER_TICK: usize = 16;
const RTSP_SESSION_LEASE_NS: u64 = 24 * 3_600 * 1_000_000_000;
const RTSP_MAX_STEPS: u64 = 100_000_000;
const MAX_DNS_HOSTNAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;
const MAX_RESOLVED_SOCKET_ADDRS: usize = 8;
const MIN_MEASURED_RTT_JITTER_NS: u64 = 100_000;
const MAX_MEASURED_TIMING_UNCERTAINTY_NS: u64 = 5_000_000_000;
const BASE_LOCAL_CLOCK_UNCERTAINTY_NS: u64 = 500_000;
const UNMEASURED_FALLBACK_RTT_JITTER_NS: u64 = 10_000_000;
const UNMEASURED_FALLBACK_CLOCK_UNCERTAINTY_NS: u64 = 2_000_000;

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
    description_checked: bool,
    authority: DaemonRtspAuthority,
    decoder: AvcSourceDecoder,
    started: Instant,
    last_elapsed_ns: u64,
    handshake_rtt_recorded: bool,
}

struct HttpMjpegSessionState {
    stream: TcpStream,
    pending_request: Vec<u8>,
    write_offset: usize,
    decoder: HttpSourceDecoder,
    eof_observed: bool,
    read_buf: Vec<u8>,
    first_byte_rtt_recorded: bool,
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
    Tutk(Box<TutkSessionState>),
    UniFiRtsps(Box<UniFiRtspsSessionState>),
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
    tutk_enrollment: Option<TutkEnrollmentConfig>,
    tls_trust_policy: Option<TlsTrustPolicy>,
    tls_clock_override_ns: Option<TimestampNs>,
    unifi_cached_token: Option<Zeroizing<String>>,
    generation: u64,
    sequence: u64,
    total_connections: u64,
    peer_addr: Option<SocketAddr>,
    stream_id: Option<StreamId>,
    session: ActiveSession,
    pending_disconnect: Option<SensorDisconnectReason>,
    rtt_min_ns: Option<u64>,
    rtt_max_ns: Option<u64>,
}

impl NetworkAdapterDriver {
    /// Creates a real single-session network adapter driver for a validated [`CameraManifestEntry`].
    #[must_use]
    pub fn new(entry: &CameraManifestEntry) -> Self {
        let peer_addr = parse_endpoint_literal_addr(&entry.endpoint, entry.adapter);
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
            tutk_enrollment: None,
            tls_trust_policy: None,
            tls_clock_override_ns: None,
            unifi_cached_token: None,
            generation: 0,
            sequence: 0,
            total_connections: 0,
            peer_addr,
            stream_id: None,
            session: ActiveSession::Disconnected,
            pending_disconnect: None,
            rtt_min_ns: None,
            rtt_max_ns: None,
        }
    }

    /// Provisions vault-backed TUTK enrollment parameters (`uid`, `mac`, `enr`, `known_tuples`)
    /// required by `CameraAdapterKind::Tutk`.
    #[must_use]
    pub fn with_tutk_enrollment(mut self, enrollment: TutkEnrollmentConfig) -> Self {
        self.tutk_enrollment = Some(enrollment);
        self
    }

    /// Provisions an explicit `RC-19` RFC 8446 TLS 1.3 trust policy (pinned leaf SPKI or CA roots)
    /// required for `UniFiProtect` (`https://` / `rtsps://`) and verified HTTPS endpoints.
    #[must_use]
    pub fn with_tls_trust_policy(mut self, policy: TlsTrustPolicy) -> Self {
        self.tls_trust_policy = Some(policy);
        self
    }

    /// Overrides the explicit Unix clock used for X.509 `notBefore`/`notAfter` validation in
    /// deterministic lab/CI tests.
    #[must_use]
    pub fn with_tls_clock_override_ns(mut self, now_unix_ns: TimestampNs) -> Self {
        self.tls_clock_override_ns = Some(now_unix_ns);
        self
    }

    /// Pre-seeds a cached UniFi Protect session token (for deterministic 401 refresh testing).
    #[must_use]
    pub fn with_unifi_cached_token(mut self, token: impl Into<String>) -> Self {
        self.unifi_cached_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Returns the verified TUTK `(model, firmware)` identity once K-auth completes.
    #[must_use]
    pub fn verified_tutk_firmware(&self) -> Option<&TutkVerifiedFirmwareIdentity> {
        match &self.session {
            ActiveSession::Tutk(state) => state.verified_firmware(),
            _ => None,
        }
    }

    /// Returns observed TUTK session continuity gap count.
    #[must_use]
    pub fn tutk_continuity_gaps(&self) -> u64 {
        match &self.session {
            ActiveSession::Tutk(state) => state.continuity_gaps(),
            _ => 0,
        }
    }

    /// Returns the verified leaf SPKI SHA-256 of an active UniFi Protect RTSPS TLS 1.3 session.
    #[must_use]
    pub fn verified_unifi_spki(&self) -> Option<ContentDigest> {
        match &self.session {
            ActiveSession::UniFiRtsps(state) => Some(state.verified_spki()),
            _ => None,
        }
    }

    /// Returns the number of UniFi Protect 401 token refreshes completed during connection bootstrap.
    #[must_use]
    pub fn unifi_token_refreshes(&self) -> u32 {
        match &self.session {
            ActiveSession::UniFiRtsps(state) => state.token_refreshes(),
            _ => 0,
        }
    }

    pub(super) fn reset_rtt_samples(&mut self) {
        self.rtt_min_ns = None;
        self.rtt_max_ns = None;
    }

    pub(super) fn record_rtt_sample(&mut self, elapsed: Duration) {
        let sample_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1);
        self.rtt_min_ns = Some(self.rtt_min_ns.map_or(sample_ns, |min| min.min(sample_ns)));
        self.rtt_max_ns = Some(self.rtt_max_ns.map_or(sample_ns, |max| max.max(sample_ns)));
    }

    /// Derives `(rtt_jitter_ns, node_clock_uncertainty_ns)` from measured TCP connect and first
    /// protocol-response RTT samples (`spread = max - min`, `half_rtt = max / 2` per RFC 5905
    /// conservative asymmetric delay bound). Falls back to conservative unmeasured ceilings before
    /// any sample.
    #[must_use]
    pub(super) fn frame_timing_uncertainty_ns(&self) -> (u64, u64) {
        match (self.rtt_min_ns, self.rtt_max_ns) {
            (Some(min_ns), Some(max_ns)) => {
                let spread_ns = max_ns.saturating_sub(min_ns);
                let half_rtt_ns = max_ns / 2;
                let rtt_jitter_ns = spread_ns.max(half_rtt_ns).clamp(
                    MIN_MEASURED_RTT_JITTER_NS,
                    MAX_MEASURED_TIMING_UNCERTAINTY_NS,
                );
                let node_clock_uncertainty_ns = BASE_LOCAL_CLOCK_UNCERTAINTY_NS
                    .saturating_add(half_rtt_ns)
                    .min(MAX_MEASURED_TIMING_UNCERTAINTY_NS);
                (rtt_jitter_ns, node_clock_uncertainty_ns)
            }
            _ => (
                UNMEASURED_FALLBACK_RTT_JITTER_NS,
                UNMEASURED_FALLBACK_CLOCK_UNCERTAINTY_NS,
            ),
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
        let rest = strip_allowed_scheme(&self.endpoint, self.adapter)?;
        let presentation_uri = format!("rtsp://{rest}");
        let Some(authority_str) = extract_endpoint_authority(&self.endpoint, self.adapter) else {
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
            presentation_uri,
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
        let connect_started = Instant::now();
        let mut conn = AutomaticAvcConnection::connect(config, 0, &authority).map_err(|err| {
            match err.reason {
                LiveAvcError::Configuration => SensorDisconnectReason::DriverError(
                    "invalid RTSP live connection configuration".to_owned(),
                ),
                _ => SensorDisconnectReason::NetworkDrop,
            }
        })?;
        let connect_rtt = connect_started.elapsed();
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
            description_checked: false,
            authority,
            decoder,
            started: Instant::now(),
            last_elapsed_ns: 0,
            handshake_rtt_recorded: false,
        }));
        self.record_rtt_sample(connect_rtt);
        Ok(())
    }

    fn connect_http_mjpeg(
        &mut self,
        generation: u64,
        addr: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        let _ = strip_allowed_scheme(&self.endpoint, self.adapter)?;
        let host_header = extract_endpoint_authority(&self.endpoint, self.adapter)
            .unwrap_or_else(|| addr.to_string());
        let path_and_query = extract_endpoint_path_and_query(&self.endpoint);
        if path_and_query
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(SensorDisconnectReason::DriverError(
                "HTTP camera endpoint path contains forbidden whitespace or control characters"
                    .to_owned(),
            ));
        }
        let decoder = HttpSourceDecoder::new(&self.sensor_id, generation)?;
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

        let connect_started = Instant::now();
        let stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
            Ok(stream) => stream,
            Err(_) => {
                req_bytes.fill(0);
                return Err(SensorDisconnectReason::NetworkDrop);
            }
        };
        let connect_rtt = connect_started.elapsed();
        if stream.set_nonblocking(true).is_err() {
            req_bytes.fill(0);
            return Err(SensorDisconnectReason::NetworkDrop);
        }

        self.session = ActiveSession::HttpMjpeg(Box::new(HttpMjpegSessionState {
            stream,
            pending_request: req_bytes,
            write_offset: 0,
            decoder,
            eof_observed: false,
            read_buf: Vec::with_capacity(MAX_HTTP_BUFFER_BYTES),
            first_byte_rtt_recorded: false,
        }));
        self.record_rtt_sample(connect_rtt);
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
        let mut observed_handshake_rtt = None;
        // Scoped strictly to this poll call so cross-tick supervisor sleep is never misattributed
        // to network RTT.
        let mut control_sent_in_tick: Option<Instant> = None;

        if let ActiveSession::Rtsp(state) = &mut self.session {
            for _ in 0..MAX_RTSP_POLL_STEPS_PER_TICK {
                let raw_elapsed =
                    u64::try_from(state.started.elapsed().as_nanos()).unwrap_or(u64::MAX / 2);
                let elapsed_ns = raw_elapsed.max(state.last_elapsed_ns);
                state.last_elapsed_ns = elapsed_ns;

                // Draw OS entropy lazily only when an RTSP control/Digest request is actually
                // about to be constructed (`needs_credentials()` == `control.action().is_some()`).
                let cnonce = if state.conn.needs_credentials() {
                    match generate_cnonce() {
                        Ok(nonce) => nonce,
                        Err(reason) => {
                            disconnect_reason = Some(reason);
                            break;
                        }
                    }
                } else {
                    [0_u8; 16]
                };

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
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Write(TcpWriteStep::Sent {
                        ..
                    }))) => {
                        if !state.handshake_rtt_recorded {
                            control_sent_in_tick = Some(Instant::now());
                        }
                    }
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Write(_) | LiveAvcStep::Wire(_))) => {}
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Pending(_))) => break,
                    // Socket EOF is not protocol EOF: accepted RTP/NAL/picture input still
                    // belongs to this generation and must drain before the codec is flushed.
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::InputEnded)) => {}
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Ended)) => {
                        clean_end = true;
                        break;
                    }
                    Ok(AutomaticAvcStep::Live(LiveAvcStep::Protocol { event, transport })) => {
                        let is_control_response =
                            matches!(&event, DigestAvcPoll::AuthenticationRequired { .. })
                                || matches!(
                                    &event,
                                    DigestAvcPoll::Client { event, .. }
                                        if matches!(
                                            event.as_ref(),
                                            AvcClientPoll::Control(
                                                ClientProgress::Interim
                                                    | ClientProgress::Accepted(_)
                                                    | ClientProgress::ReplayAccepted(_)
                                            )
                                        )
                                );
                        if is_control_response
                            && !state.handshake_rtt_recorded
                            && let Some(sent_at) = control_sent_in_tick.take()
                        {
                            state.handshake_rtt_recorded = true;
                            observed_handshake_rtt = Some(sent_at.elapsed());
                        }
                        let media_result = match event {
                            DigestAvcPoll::AuthenticationRequired { .. } => {
                                if has_creds {
                                    Ok(false)
                                } else {
                                    Err(SensorDisconnectReason::AuthFailure)
                                }
                            }
                            DigestAvcPoll::Fault { reason, .. } => Err(avc_protocol_error(reason)),
                            DigestAvcPoll::Client { event, .. } => match *event {
                                AvcClientPoll::Control(ClientProgress::Accepted(
                                    ClientState::Described,
                                )) if !state.description_checked => {
                                    // The automatic owner prepares SETUP on its next poll.
                                    // Companion SETUP replies can repeat Described.
                                    match state.conn.described_dimensions() {
                                        Ok(Some(size)) if size != self.dimensions => {
                                            Err(SensorDisconnectReason::FrameDimensionsMismatch)
                                        }
                                        Ok(_) => {
                                            state.description_checked = true;
                                            Ok(false)
                                        }
                                        Err(_) => Err(rtsp_description_refused()),
                                    }
                                }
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
                                    AvcClientError::Session(ClientError::Description) => {
                                        rtsp_description_refused()
                                    }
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
                            LiveAvcError::Protocol(error) => avc_protocol_error(error),
                            _ => SensorDisconnectReason::NetworkDrop,
                        });
                        break;
                    }
                }
            }
            if disconnect_reason.is_none() {
                if let Some(group) = extracted_group {
                    // In-band parameter sets can be the first geometry witness.
                    let (width, height) = group.sps().display_dimensions();
                    if [width, height] != self.dimensions {
                        disconnect_reason = Some(SensorDisconnectReason::FrameDimensionsMismatch);
                    } else if let Err(reason) = state.decoder.push(&group, now_ns) {
                        disconnect_reason = Some(avc_driver_error(reason));
                    }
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
        if let Some(rtt) = observed_handshake_rtt {
            self.record_rtt_sample(rtt);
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
        if dims != self.dimensions {
            return Err(SensorDisconnectReason::FrameDimensionsMismatch);
        }
        // Select exact Q16 BT.601/BT.709 limited/full matrix directly from H.264 SPS VUI
        // colourimetry (falling back to HD->BT.709 / SD->BT.601 when VUI omits colour fields).
        let signal = pic.video_signal();
        let matrix = VideoColorMatrix::from_vui(
            signal.map(|s| s.full_range),
            signal.and_then(|s| s.color).map(|c| c.matrix),
            dims,
        );
        let pixels = i420_to_rgb_with_matrix(pic.luma(), pic.cb(), pic.cr(), dims, matrix)
            .map(|pixels| FramePixelInput::Rgb { pixels })
            .map_err(|_| {
                avc_driver_error("AVC decoded picture has invalid RGB plane dimensions")
            })?;
        let (rtt_jitter_ns, node_clock_uncertainty_ns) = self.frame_timing_uncertainty_ns();
        Ok(Some(Arc::new(CameraFrame {
            sensor_id: self.sensor_id.clone(),
            stream_generation: self.generation,
            stream_id,
            sequence: self.sequence,
            media_pts_ns: source.media_pts_ns,
            host_receive_ns: source.host_receive_ns,
            rtt_jitter_ns,
            node_clock_uncertainty_ns,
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
        let mut observed_first_byte_rtt = None;
        // Measure HTTP first-byte RTT only when write completion and first response bytes occur
        // in the same poll, avoiding cross-tick supervisor sleep pollution.
        let mut request_sent_in_tick: Option<Instant> = None;

        if let ActiveSession::HttpMjpeg(state) = &mut self.session {
            let had_pending = !state.pending_request.is_empty();
            // Each nonblocking poll bounds writes, reads, and parser work independently.
            match write_http_request(
                &mut state.stream,
                &mut state.pending_request,
                &mut state.write_offset,
            ) {
                Ok(false) => return SensorDriverEvent::Idle,
                Ok(true) => {
                    if had_pending && !state.first_byte_rtt_recorded {
                        request_sent_in_tick = Some(Instant::now());
                    }
                }
                Err(reason) => disconnect_reason = Some(reason),
            }

            // Read only what this bounded owner can retain. Unread tail bytes remain in
            // the socket until transfer decoding makes room; they are never dropped.
            if disconnect_reason.is_none() && !state.eof_observed {
                let before_len = state.read_buf.len();
                if let Err(reason) = read_http_into_buffer(
                    &mut state.stream,
                    &mut state.read_buf,
                    &mut state.eof_observed,
                ) {
                    disconnect_reason = Some(reason);
                } else if !state.first_byte_rtt_recorded
                    && state.read_buf.len() > before_len
                    && let Some(sent_at) = request_sent_in_tick.take()
                {
                    state.first_byte_rtt_recorded = true;
                    observed_first_byte_rtt = Some(sent_at.elapsed());
                }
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
        if disconnect_reason.is_none()
            && let Some(rtt) = observed_first_byte_rtt
        {
            self.record_rtt_sample(rtt);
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
                    let (rtt_jitter_ns, node_clock_uncertainty_ns) =
                        self.frame_timing_uncertainty_ns();
                    let frame = Arc::new(CameraFrame {
                        sensor_id: self.sensor_id.clone(),
                        stream_generation: self.generation,
                        stream_id,
                        sequence: self.sequence,
                        media_pts_ns: now_ns,
                        host_receive_ns: now_ns,
                        rtt_jitter_ns,
                        node_clock_uncertainty_ns,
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
        self.reset_rtt_samples();
        let stream_name = format!(
            "stream:{}:g{generation}",
            native_sensor_component(&self.sensor_id)
        );
        let stream_id = StreamId::parse(stream_name).map_err(|_| {
            SensorDisconnectReason::DriverError(
                "failed constructing canonical stream id".to_owned(),
            )
        })?;
        match self.adapter {
            CameraAdapterKind::Rtsp => {
                let addrs = self.resolve_connect_addrs()?;
                self.connect_first_candidate(&addrs, |drv, addr| {
                    drv.connect_rtsp(generation, addr)
                })?;
            }
            CameraAdapterKind::RtspHevc => {
                let addrs = self.resolve_connect_addrs()?;
                self.connect_first_candidate(&addrs, |drv, addr| {
                    drv.connect_hevc(generation, addr)
                })?;
            }
            CameraAdapterKind::OnvifHttp => {
                let addrs = self.resolve_connect_addrs()?;
                self.connect_first_candidate(&addrs, |drv, addr| {
                    drv.connect_http_mjpeg(generation, addr)
                })?;
            }
            CameraAdapterKind::Tutk => {
                let addrs = self.resolve_connect_addrs_for_live_adapter()?;
                self.connect_first_candidate(&addrs, |drv, addr| {
                    drv.connect_tutk(generation, addr)
                })?;
            }
            CameraAdapterKind::UniFiProtect => {
                let addrs = self.resolve_connect_addrs_for_live_adapter()?;
                self.connect_first_candidate(&addrs, |drv, addr| {
                    drv.connect_unifi_protect(generation, addr)
                })?;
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
            ActiveSession::Tutk(_) => self.poll_tutk(now_ns),
            ActiveSession::UniFiRtsps(_) => self.poll_unifi_rtsps(now_ns),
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
        self.reset_rtt_samples();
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
            || (matches!(
                self.adapter,
                CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc
            ) && self.dimensions != entry.dimensions)
            || secret_changed
            || self.auth_realm != entry.auth_realm
            || self.allow_inband_sps_pps != entry.allow_inband_sps_pps
            || self.setup_companion_tracks != entry.setup_companion_tracks;
        self.adapter = entry.adapter;
        self.endpoint = entry.endpoint.clone();
        self.peer_addr = parse_endpoint_literal_addr(&entry.endpoint, entry.adapter);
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
        if transport_changed {
            self.reset_rtt_samples();
            if self.active_session_count() > 0 {
                self.disconnect();
            }
        }
    }
}

fn rtsp_description_refused() -> SensorDisconnectReason {
    SensorDisconnectReason::DriverError("RTSP description refused".into())
}

fn avc_protocol_error(error: DigestAvcError) -> SensorDisconnectReason {
    match error {
        DigestAvcError::Client(AvcClientError::Session(ClientError::Description)) => {
            rtsp_description_refused()
        }
        _ => SensorDisconnectReason::AuthFailure,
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
            Ok(n) => {
                *offset += n;
                if *offset == pending.len() {
                    pending.fill(0);
                    pending.clear();
                    *offset = 0;
                    return Ok(true);
                }
            }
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

pub(super) fn strip_allowed_scheme(
    endpoint: &str,
    adapter: CameraAdapterKind,
) -> Result<&str, SensorDisconnectReason> {
    let expected = match adapter {
        CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc => "rtsp",
        CameraAdapterKind::OnvifHttp => "http",
        CameraAdapterKind::Tutk
        | CameraAdapterKind::UniFiProtect
        | CameraAdapterKind::Synthetic => {
            return Err(SensorDisconnectReason::DriverError(format!(
                "adapter {adapter:?} does not support direct plaintext network endpoints"
            )));
        }
    };
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err(SensorDisconnectReason::DriverError(format!(
            "camera endpoint must start with {expected}:// (missing URL scheme)"
        )));
    };
    if !scheme.eq_ignore_ascii_case(expected) {
        return Err(SensorDisconnectReason::DriverError(format!(
            "unsupported camera endpoint scheme for {adapter:?}: only plaintext {expected}:// is supported (refusing silent downgrade)"
        )));
    }
    Ok(rest)
}

fn strip_live_adapter_scheme(
    endpoint: &str,
    adapter: CameraAdapterKind,
) -> Result<&str, SensorDisconnectReason> {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint missing URL scheme".to_owned(),
        ));
    };
    match adapter {
        CameraAdapterKind::Tutk if scheme.eq_ignore_ascii_case("tutk") => Ok(rest),
        CameraAdapterKind::UniFiProtect
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("rtsps") =>
        {
            Ok(rest)
        }
        CameraAdapterKind::UniFiProtect => Err(SensorDisconnectReason::DriverError(
            "UniFi Protect refuses plaintext http:// or rtsp:// endpoints (use https:// or rtsps://)"
                .to_owned(),
        )),
        CameraAdapterKind::Tutk => Err(SensorDisconnectReason::DriverError(
            "TUTK adapter requires tutk:// endpoint scheme".to_owned(),
        )),
        _ => strip_allowed_scheme(endpoint, adapter),
    }
}

pub(super) fn extract_endpoint_authority(
    endpoint: &str,
    adapter: CameraAdapterKind,
) -> Option<String> {
    let rest = strip_allowed_scheme(endpoint, adapter).ok()?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_owned())
    }
}

fn extract_endpoint_path_and_query(endpoint: &str) -> String {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    let before_fragment = rest.split('#').next().unwrap_or("");
    match before_fragment.find(['/', '?']) {
        Some(pos) if before_fragment.as_bytes()[pos] == b'?' => {
            format!("/{}", &before_fragment[pos..])
        }
        Some(pos) => before_fragment[pos..].to_owned(),
        None => "/".to_owned(),
    }
}

impl NetworkAdapterDriver {
    fn resolve_connect_addrs(&self) -> Result<Vec<SocketAddr>, SensorDisconnectReason> {
        let _ = strip_allowed_scheme(&self.endpoint, self.adapter)?;
        if let Some(literal) = self.peer_addr {
            return Ok(vec![literal]);
        }
        resolve_endpoint_socket_addr(&self.endpoint, self.adapter)
    }

    fn resolve_connect_addrs_for_live_adapter(
        &self,
    ) -> Result<Vec<SocketAddr>, SensorDisconnectReason> {
        let rest = strip_live_adapter_scheme(&self.endpoint, self.adapter)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(SensorDisconnectReason::DriverError(
                "invalid or credential-bearing live adapter endpoint authority".to_owned(),
            ));
        }
        let default_port = match self.adapter {
            CameraAdapterKind::Tutk => 32100,
            CameraAdapterKind::UniFiProtect => {
                if self.endpoint.starts_with("https://") {
                    443
                } else {
                    7441
                }
            }
            _ => default_adapter_port(self.adapter).unwrap_or(80),
        };
        if let Ok(addr) = authority.parse::<SocketAddr>() {
            if is_routable_peer_addr(addr) {
                return Ok(vec![addr]);
            }
            return Err(SensorDisconnectReason::DriverError(
                "endpoint IP address must be routable".to_owned(),
            ));
        }
        let with_port = if authority.starts_with('[') {
            if authority.contains("]:") {
                authority.to_owned()
            } else {
                format!("{authority}:{default_port}")
            }
        } else if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:{default_port}")
        };
        let resolved: Vec<SocketAddr> = with_port
            .to_socket_addrs()
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?
            .collect();
        let filtered = filter_resolved_addrs(resolved);
        if filtered.is_empty() {
            return Err(SensorDisconnectReason::NetworkDrop);
        }
        Ok(filtered)
    }

    fn connect_first_candidate(
        &mut self,
        addrs: &[SocketAddr],
        mut attempt: impl FnMut(&mut Self, SocketAddr) -> Result<(), SensorDisconnectReason>,
    ) -> Result<(), SensorDisconnectReason> {
        let mut last_network_err = None;
        for &addr in addrs {
            self.reset_rtt_samples();
            match attempt(self, addr) {
                Ok(()) => return Ok(()),
                Err(SensorDisconnectReason::NetworkDrop) => {
                    last_network_err = Some(SensorDisconnectReason::NetworkDrop);
                }
                Err(err) => {
                    self.reset_rtt_samples();
                    return Err(err);
                }
            }
        }
        self.reset_rtt_samples();
        Err(last_network_err.unwrap_or(SensorDisconnectReason::NetworkDrop))
    }
}

fn is_allowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return !mapped.is_unspecified()
                    && !mapped.is_multicast()
                    && !mapped.is_broadcast();
            }
            true
        }
    }
}

fn is_routable_peer_addr(addr: SocketAddr) -> bool {
    addr.port() != 0 && is_allowed_ip(addr.ip())
}

fn filter_resolved_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut candidates = Vec::new();
    for addr in addrs {
        if !is_routable_peer_addr(addr) || candidates.contains(&addr) {
            continue;
        }
        candidates.push(addr);
        if candidates.len() >= MAX_RESOLVED_SOCKET_ADDRS {
            break;
        }
    }
    candidates
}

fn default_adapter_port(adapter: CameraAdapterKind) -> Option<u16> {
    match adapter {
        CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc => Some(554),
        CameraAdapterKind::OnvifHttp => Some(80),
        CameraAdapterKind::UniFiProtect => Some(7441),
        CameraAdapterKind::Tutk => Some(32100),
        CameraAdapterKind::Synthetic => None,
    }
}

fn parse_endpoint_literal_addr(endpoint: &str, adapter: CameraAdapterKind) -> Option<SocketAddr> {
    let rest = strip_allowed_scheme(endpoint, adapter).ok()?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    if host_port.is_empty()
        || host_port.contains('@')
        || host_port
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return is_routable_peer_addr(addr).then_some(addr);
    }
    let default_port = default_adapter_port(adapter)?;
    format!("{host_port}:{default_port}")
        .parse::<SocketAddr>()
        .ok()
        .filter(|&addr| is_routable_peer_addr(addr))
}

fn parse_endpoint_host_and_port(
    endpoint: &str,
    adapter: CameraAdapterKind,
) -> Result<(String, u16), SensorDisconnectReason> {
    let default_port = default_adapter_port(adapter).ok_or_else(|| {
        SensorDisconnectReason::DriverError("adapter has no network endpoint".to_owned())
    })?;
    let rest = strip_allowed_scheme(endpoint, adapter)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint authority must not be empty".to_owned(),
        ));
    }
    if authority.contains('@') {
        return Err(SensorDisconnectReason::DriverError(
            "embedded credentials in camera endpoint URL are forbidden (use vault secret_id)"
                .to_owned(),
        ));
    }
    if authority
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint authority contains forbidden whitespace or control characters"
                .to_owned(),
        ));
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return Err(SensorDisconnectReason::DriverError(
                "unterminated IPv6 bracket in camera endpoint".to_owned(),
            ));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_nonzero_port(port_str)?
        } else {
            return Err(SensorDisconnectReason::DriverError(
                "unexpected trailing characters after IPv6 address in camera endpoint".to_owned(),
            ));
        };
        let parsed = ipv6.parse::<Ipv6Addr>().map_err(|_| {
            SensorDisconnectReason::DriverError(
                "invalid IPv6 address in camera endpoint".to_owned(),
            )
        })?;
        if !is_allowed_ip(IpAddr::V6(parsed)) {
            return Err(SensorDisconnectReason::DriverError(
                "camera endpoint IP address must not be unspecified, multicast, or broadcast"
                    .to_owned(),
            ));
        }
        return Ok((ipv6.to_owned(), port));
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        (h, parse_nonzero_port(port_str)?)
    } else {
        (authority, default_port)
    };

    if let Ok(parsed) = host.parse::<Ipv4Addr>() {
        if !is_allowed_ip(IpAddr::V4(parsed)) {
            return Err(SensorDisconnectReason::DriverError(
                "camera endpoint IP address must not be unspecified, multicast, or broadcast"
                    .to_owned(),
            ));
        }
        return Ok((host.to_owned(), port));
    }
    validate_dns_hostname(host)?;
    Ok((host.to_owned(), port))
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, SensorDisconnectReason> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SensorDisconnectReason::DriverError(
            "invalid numeric port in camera endpoint".to_owned(),
        ));
    }
    let port = port_str.parse::<u16>().map_err(|_| {
        SensorDisconnectReason::DriverError("camera endpoint port out of range".to_owned())
    })?;
    if port == 0 {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint port must be nonzero".to_owned(),
        ));
    }
    Ok(port)
}

fn validate_dns_hostname(host: &str) -> Result<(), SensorDisconnectReason> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_HOSTNAME_BYTES {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint hostname length must be 1..=253 bytes".to_owned(),
        ));
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        return Err(SensorDisconnectReason::DriverError(
            "camera endpoint hostname contains empty DNS label".to_owned(),
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return Err(SensorDisconnectReason::DriverError(
                "camera endpoint DNS label length must be 1..=63 bytes".to_owned(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SensorDisconnectReason::DriverError(
                "camera endpoint DNS label cannot start or end with '-'".to_owned(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SensorDisconnectReason::DriverError(
                "camera endpoint hostname contains invalid character".to_owned(),
            ));
        }
    }
    Ok(())
}

fn resolve_endpoint_socket_addr(
    endpoint: &str,
    adapter: CameraAdapterKind,
) -> Result<Vec<SocketAddr>, SensorDisconnectReason> {
    let _ = strip_allowed_scheme(endpoint, adapter)?;
    if let Some(literal) = parse_endpoint_literal_addr(endpoint, adapter) {
        return Ok(vec![literal]);
    }
    let (host, port) = parse_endpoint_host_and_port(endpoint, adapter)?;
    // Use standard synchronous OS resolution (no detached timeout threads, per AGENTS.md).
    let addrs = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
    let candidates = filter_resolved_addrs(addrs);
    if candidates.is_empty() {
        return Err(SensorDisconnectReason::NetworkDrop);
    }
    Ok(candidates)
}

pub(super) fn generate_cnonce() -> Result<[u8; 16], SensorDisconnectReason> {
    let mut out = [0_u8; 16];
    let mut entropy = OsEntropy::new();
    entropy.fill_bytes(&mut out).map_err(|_| {
        SensorDisconnectReason::DriverError(
            "OS CSPRNG unavailable for RTSP Digest cnonce".to_owned(),
        )
    })?;
    if out == [0_u8; 16] {
        return Err(SensorDisconnectReason::DriverError(
            "OS CSPRNG produced degenerate all-zero RTSP Digest cnonce".to_owned(),
        ));
    }
    Ok(out)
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

        // Completing the final byte on the MAX_HTTP_WRITE_CALLS_PER_TICK-th write call returns
        // Ok(true) and clears credentials immediately without deferring to the next tick.
        struct OneByteWriter(Vec<u8>);
        impl Write for OneByteWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                self.0.push(buf[0]);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut exact_stream = OneByteWriter(Vec::new());
        let mut exact_pending = vec![b'z'; MAX_HTTP_WRITE_CALLS_PER_TICK];
        let mut exact_offset = 0;
        assert!(matches!(
            write_http_request(&mut exact_stream, &mut exact_pending, &mut exact_offset),
            Ok(true)
        ));
        assert_eq!(exact_stream.0.len(), MAX_HTTP_WRITE_CALLS_PER_TICK);
        assert!(exact_pending.is_empty());
        assert_eq!(exact_offset, 0);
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

    #[test]
    fn generate_cnonce_produces_distinct_nonzero_csprng_nonces()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..32 {
            let nonce = generate_cnonce().map_err(|err| format!("{err:?}"))?;
            assert_ne!(nonce, [0_u8; 16], "cnonce must never be all zeros");
            assert!(seen.insert(nonce), "OS CSPRNG repeated a 128-bit cnonce");
        }
        Ok(())
    }

    #[test]
    fn endpoint_resolver_handles_literals_localhost_and_refuses_bad_hosts()
    -> Result<(), Box<dyn std::error::Error>> {
        let v4 =
            resolve_endpoint_socket_addr("rtsp://127.0.0.1:8554/stream", CameraAdapterKind::Rtsp)
                .map_err(|err| format!("{err:?}"))?;
        assert_eq!(v4, vec!["127.0.0.1:8554".parse::<SocketAddr>()?]);

        let v4_default =
            resolve_endpoint_socket_addr("rtsp://127.0.0.1/live", CameraAdapterKind::Rtsp)
                .map_err(|err| format!("{err:?}"))?;
        assert_eq!(v4_default[0].port(), 554);

        let v6 = resolve_endpoint_socket_addr("rtsp://[::1]:8554/stream", CameraAdapterKind::Rtsp)
            .map_err(|err| format!("{err:?}"))?;
        assert_eq!(v6, vec!["[::1]:8554".parse::<SocketAddr>()?]);

        let v6_default =
            resolve_endpoint_socket_addr("http://[::1]/mjpeg", CameraAdapterKind::OnvifHttp)
                .map_err(|err| format!("{err:?}"))?;
        assert_eq!(v6_default[0].port(), 80);

        let local =
            resolve_endpoint_socket_addr("rtsp://localhost:8554/h264", CameraAdapterKind::Rtsp)
                .map_err(|err| format!("{err:?}"))?;
        assert!(!local.is_empty() && local.len() <= MAX_RESOLVED_SOCKET_ADDRS);
        assert!(
            local
                .iter()
                .all(|addr| addr.ip().is_loopback() && addr.port() == 8554)
        );

        // Dual-stack candidate filter skips unspecified/multicast, deduplicates, and caps at 8.
        let mut raw = vec![
            "0.0.0.0:554".parse::<SocketAddr>()?,
            "[::]:554".parse::<SocketAddr>()?,
            "224.0.0.1:554".parse::<SocketAddr>()?,
            "[ff02::1]:554".parse::<SocketAddr>()?,
            "[::1]:8554".parse::<SocketAddr>()?,
            "127.0.0.1:8554".parse::<SocketAddr>()?,
            "[::1]:8554".parse::<SocketAddr>()?,
        ];
        for octet in 2..=12_u8 {
            raw.push(format!("127.0.0.{octet}:8554").parse::<SocketAddr>()?);
        }
        let filtered = filter_resolved_addrs(raw);
        assert_eq!(filtered.len(), MAX_RESOLVED_SOCKET_ADDRS);
        assert_eq!(filtered[0], "[::1]:8554".parse::<SocketAddr>()?);
        assert_eq!(filtered[1], "127.0.0.1:8554".parse::<SocketAddr>()?);
        assert!(
            filtered
                .iter()
                .all(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
        );

        let long_host = format!("rtsp://{}.lan:554/s", "a".repeat(255));
        for bad in [
            "rtsp:///no-host",
            "rtsp://admin:secret@127.0.0.1:554/s",
            "rtsp://cam host:554/s",
            "rtsp://cam..lan:554/s",
            "rtsp://-bad.lan:554/s",
            "rtsp://127.0.0.1:0/s",
            "rtsp://0.0.0.0:554/s",
            "rtsp://255.255.255.255:554/s",
            "rtsp://[::]:554/s",
            "rtsp://[::ffff:0.0.0.0]:554/s",
            "rtsp://[::ffff:255.255.255.255]:554/s",
            "rtsp://[::ffff:224.0.0.1]:554/s",
            "rtsp://224.0.0.1:554/s",
            "rtsp://[ff02::1]:554/s",
            "rtsp://[::1/s",
            "rtsps://127.0.0.1:322/s",
            "http://127.0.0.1:80/s",
            "https://127.0.0.1:443/s",
            "127.0.0.1:554/s",
            long_host.as_str(),
        ] {
            let res = resolve_endpoint_socket_addr(bad, CameraAdapterKind::Rtsp);
            assert!(
                matches!(res, Err(SensorDisconnectReason::DriverError(_))),
                "expected DriverError for malformed endpoint {bad:?}, got {res:?}"
            );
        }

        // Strict scheme enforcement prevents silent plaintext downgrade before DNS/connect.
        for (adapter, bad_url) in [
            (CameraAdapterKind::OnvifHttp, "https://127.0.0.1:443/mjpeg"),
            (CameraAdapterKind::OnvifHttp, "https://camera.invalid/mjpeg"),
            (CameraAdapterKind::OnvifHttp, "rtsp://127.0.0.1:554/stream"),
            (CameraAdapterKind::OnvifHttp, "127.0.0.1:80/mjpeg"),
            (CameraAdapterKind::Rtsp, "rtsps://127.0.0.1:322/stream"),
            (CameraAdapterKind::RtspHevc, "rtsps://127.0.0.1:322/stream"),
            (CameraAdapterKind::RtspHevc, "http://127.0.0.1:80/stream"),
            (CameraAdapterKind::RtspHevc, "ftp://127.0.0.1/stream"),
        ] {
            assert!(
                matches!(
                    strip_allowed_scheme(bad_url, adapter),
                    Err(SensorDisconnectReason::DriverError(_))
                ),
                "expected DriverError rejecting {bad_url:?} for {adapter:?}"
            );
        }

        // Fragment stripping before path/query delimiter extraction.
        assert_eq!(
            extract_endpoint_path_and_query("http://127.0.0.1#frag/bar"),
            "/"
        );
        assert_eq!(
            extract_endpoint_path_and_query("http://127.0.0.1?fps=5#frag/bar"),
            "/?fps=5"
        );
        assert_eq!(
            extract_endpoint_path_and_query("http://127.0.0.1?a=1/b#x"),
            "/?a=1/b"
        );
        assert_eq!(
            extract_endpoint_path_and_query("http://127.0.0.1/mjpeg?fps=5#x"),
            "/mjpeg?fps=5"
        );
        assert_eq!(extract_endpoint_path_and_query("http://127.0.0.1"), "/");

        assert!(!is_allowed_ip("::ffff:0.0.0.0".parse::<IpAddr>()?));
        assert!(!is_allowed_ip("255.255.255.255".parse::<IpAddr>()?));
        assert!(!is_allowed_ip("::ffff:255.255.255.255".parse::<IpAddr>()?));
        assert!(!is_allowed_ip("::ffff:224.0.0.1".parse::<IpAddr>()?));
        assert!(is_allowed_ip("::ffff:192.168.1.10".parse::<IpAddr>()?));

        let unresolvable = resolve_endpoint_socket_addr(
            "rtsp://fss-nonexistent-host.invalid:554/s",
            CameraAdapterKind::Rtsp,
        );
        assert!(
            matches!(unresolvable, Err(SensorDisconnectReason::NetworkDrop)),
            "expected NetworkDrop for .invalid DNS failure, got {unresolvable:?}"
        );
        Ok(())
    }

    #[test]
    fn measured_rtt_samples_drive_timing_uncertainty_instead_of_constants()
    -> Result<(), Box<dyn std::error::Error>> {
        let entry = CameraManifestEntry {
            sensor_id: SensorId::parse("sensor:front:door")?,
            adapter: CameraAdapterKind::Rtsp,
            endpoint: "rtsp://127.0.0.1:8554/stream".to_owned(),
            secret_id: None,
            priority_tier: fss_reference::ingest::model_pool::CameraPriorityTier::Standard,
            primary_zone: "zone:front".to_owned(),
            zones: std::collections::BTreeSet::from(["zone:front".to_owned()]),
            dimensions: [640, 360],
            osd_ignore_rects: Vec::new(),
            failure_domains: std::collections::BTreeSet::from(["power:main".to_owned()]),
            reconnect_min_ms: 100,
            reconnect_max_ms: 1000,
            stall_timeout_ms: 5000,
            ring_max_frames: 8,
            ring_max_bytes: 1024 * 1024,
            retain_hot_ns: None,
            max_sensor_bytes: None,
            gop_frames: 1,
            auth_realm: None,
            allow_inband_sps_pps: false,
            setup_companion_tracks: false,
        };
        let mut drv = NetworkAdapterDriver::new(&entry);
        assert_eq!(
            drv.frame_timing_uncertainty_ns(),
            (
                UNMEASURED_FALLBACK_RTT_JITTER_NS,
                UNMEASURED_FALLBACK_CLOCK_UNCERTAINTY_NS
            )
        );

        // Low loopback RTT clamps jitter to the 100 us kernel floor, far below the 10 ms fallback.
        drv.record_rtt_sample(Duration::from_micros(40));
        let (loopback_jitter, loopback_clock) = drv.frame_timing_uncertainty_ns();
        assert_eq!(loopback_jitter, MIN_MEASURED_RTT_JITTER_NS);
        assert_eq!(loopback_clock, BASE_LOCAL_CLOCK_UNCERTAINTY_NS + 20_000);

        // High-variance LAN RTT expands both jitter (max - min) and asymmetric clock bound (last/2).
        drv.record_rtt_sample(Duration::from_millis(40));
        let (lan_jitter, lan_clock) = drv.frame_timing_uncertainty_ns();
        assert_eq!(lan_jitter, 40_000_000 - 40_000);
        assert_eq!(lan_clock, BASE_LOCAL_CLOCK_UNCERTAINTY_NS + 20_000_000);
        assert!(lan_jitter > loopback_jitter);
        assert!(lan_clock > loopback_clock);

        // A later smaller RTT sample preserves the conservative max_ns / 2 bound.
        drv.record_rtt_sample(Duration::from_millis(1));
        let (retained_jitter, retained_clock) = drv.frame_timing_uncertainty_ns();
        assert_eq!(retained_jitter, 40_000_000 - 40_000);
        assert_eq!(retained_clock, BASE_LOCAL_CLOCK_UNCERTAINTY_NS + 20_000_000);

        // disconnect() resets RTT samples back to conservative unmeasured fallbacks.
        drv.disconnect();
        assert_eq!(
            drv.frame_timing_uncertainty_ns(),
            (
                UNMEASURED_FALLBACK_RTT_JITTER_NS,
                UNMEASURED_FALLBACK_CLOCK_UNCERTAINTY_NS
            )
        );

        // Changing endpoint also clears stale RTT observations.
        drv.record_rtt_sample(Duration::from_millis(20));
        let mut moved = entry;
        moved.endpoint = "rtsp://127.0.0.1:9554/stream".to_owned();
        drv.update_manifest_entry(&moved);
        assert_eq!(
            drv.frame_timing_uncertainty_ns(),
            (
                UNMEASURED_FALLBACK_RTT_JITTER_NS,
                UNMEASURED_FALLBACK_CLOCK_UNCERTAINTY_NS
            )
        );

        // connect() fails closed with DriverError on https:// OnvifHttp without touching network.
        let mut https_entry = moved;
        https_entry.adapter = CameraAdapterKind::OnvifHttp;
        https_entry.endpoint = "https://127.0.0.1:443/mjpeg".to_owned();
        let mut https_drv = NetworkAdapterDriver::new(&https_entry);
        assert!(matches!(
            https_drv.connect(1),
            Err(SensorDisconnectReason::DriverError(_))
        ));
        Ok(())
    }
}
