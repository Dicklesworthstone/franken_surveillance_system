#![forbid(unsafe_code)]
//! Opt-in, strictly outbound read-only Home Assistant state publisher (`RC-08`; `INV-024`,
//! `NEG-003`).
//!
//! Semantic plane: `"effect"`.
//!
//! ## Architectural guarantees
//! - **Disabled by default (`enabled: false`):** Zero outbound traffic unless explicitly enabled
//!   by the site owner.
//! - **Strictly outbound read-only:** Publishes FSS sensor liveness, optical degradation, and
//!   event counters to Home Assistant (`HTTP POST /api/states/<entity_id>` over verified `RC-19`
//!   TLS 1.3 or explicit loopback HTTP, OR pure-Rust MQTT 3.1.1 QoS-0 `PUBLISH`).
//! - **Hard inbound control refusal:** Any attempt to accept an inbound Home Assistant command,
//!   webhook mutation, or MQTT subscription control message fails closed with
//!   [`HomeAssistantError::InboundControlForbidden`] — Home Assistant can NEVER disarm alerts,
//!   move PTZ cameras, delete footage, or grant effect authority inside FSS.
//! - **Zero secret leaks:** Long-lived Home Assistant bearer tokens or MQTT passwords live inside
//!   [`fss_vault::SecretBytes`] (zeroized on drop) and are NEVER rendered in `Debug`, errors, or
//!   publish receipts.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use fss_core::{ContentDigest, TimestampNs};
use fss_reference::net::tls13::{Tls13ClientConfig, TlsTrustPolicy, connect_tls13_tcp};
use fss_vault::{EntropySource, SecretBytes};

use crate::metrics::MetricsSnapshot;
use crate::telemetry::escape_json;

/// Default per-publish TCP/TLS I/O timeout (`3 s`).
pub const DEFAULT_HA_PUBLISH_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum bytes read from a Home Assistant HTTP response (`16 KiB`).
const MAX_HA_HTTP_RESPONSE_BYTES: usize = 16 * 1024;

/// Outbound transport mode for the opt-in Home Assistant read-only publisher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HomeAssistantTransport {
    /// Home Assistant REST API (`POST /api/states/<entity_id>`) over verified `RC-19` TLS 1.3.
    HttpsRestTls13,
    /// Loopback-only plaintext HTTP REST API (permitted ONLY on `127.0.0.1` / `::1`).
    LoopbackHttpRest,
    /// Pure-Rust MQTT 3.1.1 QoS-0 outbound `PUBLISH` only (zero `SUBSCRIBE`, zero inbound topics!).
    MqttOutboundOnly,
}

/// Immutable configuration for the opt-in read-only Home Assistant publisher.
///
/// Carries zero secrets — bearer tokens or MQTT passwords are supplied ephemerally via
/// [`SecretBytes`] at publish time or held inside [`HomeAssistantPublisher`].
#[derive(Clone, Debug)]
pub struct HomeAssistantConfig {
    /// Opt-in gate (default `false`: disabled).
    pub enabled: bool,
    /// Outbound transport mode.
    pub transport: HomeAssistantTransport,
    /// Target Home Assistant / MQTT broker socket address.
    pub peer: SocketAddr,
    /// Verified TLS SNI / HTTP `Host` header authority (no credentials).
    pub server_name: String,
    /// Optional MQTT topic prefix (default `"fss/state"`).
    pub mqtt_topic_prefix: String,
    /// Bounded I/O timeout.
    pub timeout: Duration,
}

impl HomeAssistantConfig {
    /// Returns a disabled default configuration (zero outbound traffic).
    #[must_use]
    pub fn disabled(peer: SocketAddr, server_name: impl Into<String>) -> Self {
        Self {
            enabled: false,
            transport: HomeAssistantTransport::HttpsRestTls13,
            peer,
            server_name: server_name.into(),
            mqtt_topic_prefix: "fss/state".to_owned(),
            timeout: DEFAULT_HA_PUBLISH_TIMEOUT,
        }
    }
}

/// One read-only Home Assistant entity state payload derived from [`MetricsSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HomeAssistantEntityState {
    /// Entity ID (e.g., `"binary_sensor.fss_cam_front_streaming"`).
    pub entity_id: String,
    /// Read-only state value (`"on"`, `"off"`, or integer counter).
    pub state: String,
    /// Strictly non-secret JSON attributes object.
    pub attributes_json: String,
}

/// Secret-free receipt emitted after one outbound state publish batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HomeAssistantPublishReceipt {
    /// Total read-only entity states published in this batch.
    pub states_published: usize,
    /// Transport used.
    pub transport: HomeAssistantTransport,
    /// SHA-256 digest of the concatenated published JSON payloads (no secrets!).
    pub payload_digest: ContentDigest,
    /// Always `true`: guarantees strictly outbound read-only publication.
    pub read_only_outbound_verified: bool,
    /// Always `false`: Home Assistant integration grants ZERO inbound control authority.
    pub inbound_control_enabled: bool,
}

/// Typed fail-closed errors for [`HomeAssistantPublisher`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HomeAssistantError {
    /// Publisher is disabled (`enabled == false`); zero network I/O performed.
    Disabled,
    /// Hard architectural invariant: inbound Home Assistant commands/controls are strictly forbidden.
    InboundControlForbidden(&'static str),
    /// Plaintext HTTP or MQTT attempted against a non-loopback endpoint without TLS.
    NonLoopbackPlaintextRefused(SocketAddr),
    /// Invalid configuration (missing TLS trust policy, empty server_name, invalid topic).
    Configuration(&'static str),
    /// Verified TLS 1.3 handshake or certificate verification failed.
    TlsVerify(String),
    /// Remote server returned a non-2xx HTTP status or refused MQTT CONNACK.
    RemoteRejected {
        /// HTTP status code or MQTT CONNACK return code.
        code: u16,
    },
    /// Underlying network I/O failure.
    Io(String),
}

impl fmt::Display for HomeAssistantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Home Assistant publisher error: {self:?}")
    }
}

impl std::error::Error for HomeAssistantError {}

/// Opt-in, strictly outbound read-only Home Assistant state publisher.
pub struct HomeAssistantPublisher {
    config: HomeAssistantConfig,
    bearer_token: Option<SecretBytes>,
    tls_trust: Option<TlsTrustPolicy>,
}

impl fmt::Debug for HomeAssistantPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeAssistantPublisher")
            .field("enabled", &self.config.enabled)
            .field("transport", &self.config.transport)
            .field("peer", &self.config.peer)
            .field("has_token", &self.bearer_token.is_some())
            .field("inbound_control_enabled", &false)
            .finish()
    }
}

impl HomeAssistantPublisher {
    /// Creates a new publisher after enforcing fail-closed transport security checks.
    pub fn new(
        config: HomeAssistantConfig,
        bearer_token: Option<SecretBytes>,
        tls_trust: Option<TlsTrustPolicy>,
    ) -> Result<Self, HomeAssistantError> {
        if config.server_name.is_empty()
            || config.server_name.contains('@')
            || config.server_name.chars().any(char::is_control)
        {
            return Err(HomeAssistantError::Configuration(
                "invalid Home Assistant server_name",
            ));
        }
        if config.timeout.is_zero() {
            return Err(HomeAssistantError::Configuration(
                "timeout must be non-zero",
            ));
        }
        if matches!(
            config.transport,
            HomeAssistantTransport::LoopbackHttpRest | HomeAssistantTransport::MqttOutboundOnly
        ) && !config.peer.ip().is_loopback()
        {
            return Err(HomeAssistantError::NonLoopbackPlaintextRefused(config.peer));
        }
        if config.transport == HomeAssistantTransport::HttpsRestTls13 && tls_trust.is_none() {
            return Err(HomeAssistantError::Configuration(
                "HttpsRestTls13 requires an explicit TlsTrustPolicy",
            ));
        }
        Ok(Self {
            config,
            bearer_token,
            tls_trust,
        })
    }

    /// HARD INVARIANT: inbound Home Assistant control commands, service calls, or MQTT command
    /// subscriptions are ALWAYS refused fail-closed (`NEG-003`).
    pub fn handle_inbound_control_attempt(
        &self,
        _command_payload: &[u8],
    ) -> Result<(), HomeAssistantError> {
        Err(HomeAssistantError::InboundControlForbidden(
            "Home Assistant integration is strictly outbound read-only; inbound control is forbidden",
        ))
    }

    /// Derives deterministic, non-secret read-only Home Assistant entity states from a
    /// [`MetricsSnapshot`].
    #[must_use]
    pub fn build_entity_states(snapshot: &MetricsSnapshot) -> Vec<HomeAssistantEntityState> {
        let t = &snapshot.telemetry;
        let mut states = Vec::with_capacity(2 + t.sensors.len() * 2);
        states.push(HomeAssistantEntityState {
            entity_id: "sensor.fss_corroborated_events".to_owned(),
            state: t.corroborated_events.to_string(),
            attributes_json: format!(
                "{{\"site_id\":\"{}\",\"read_only\":true,\"pressure\":\"{}\"}}",
                escape_json(&t.site_id),
                escape_json(&t.pressure)
            ),
        });
        states.push(HomeAssistantEntityState {
            entity_id: "sensor.fss_coverage_gaps".to_owned(),
            state: t.coverage_gaps.to_string(),
            attributes_json: format!(
                "{{\"site_id\":\"{}\",\"read_only\":true,\"absence_certifiable\":false}}",
                escape_json(&t.site_id)
            ),
        });

        for s in &t.sensors {
            let slug = sanitize_ha_slug(&s.sensor_id);
            let streaming = if s.state == "streaming" { "on" } else { "off" };
            states.push(HomeAssistantEntityState {
                entity_id: format!("binary_sensor.fss_{slug}_streaming"),
                state: streaming.to_owned(),
                attributes_json: format!(
                    "{{\"sensor_id\":\"{}\",\"stream_generation\":{},\"fps_in\":{:.2},\"read_only\":true}}",
                    escape_json(&s.sensor_id),
                    s.stream_generation,
                    s.fps_in
                ),
            });

            let opt = snapshot
                .camera_optical
                .get(&s.sensor_id)
                .copied()
                .unwrap_or_default();
            states.push(HomeAssistantEntityState {
                entity_id: format!("binary_sensor.fss_{slug}_optical_degraded"),
                state: if opt.optical_degraded { "on" } else { "off" }.to_owned(),
                attributes_json: format!(
                    "{{\"sensor_id\":\"{}\",\"bocpd_shifts\":{},\"read_only\":true}}",
                    escape_json(&s.sensor_id),
                    opt.bocpd_shifts_total
                ),
            });
        }
        states
    }

    /// Publishes read-only entity states outbound to Home Assistant. Fails closed with
    /// [`HomeAssistantError::Disabled`] when `enabled == false`.
    pub fn publish_snapshot(
        &self,
        snapshot: &MetricsSnapshot,
        now_unix_ns: TimestampNs,
        entropy: &mut dyn EntropySource,
    ) -> Result<HomeAssistantPublishReceipt, HomeAssistantError> {
        if !self.config.enabled {
            return Err(HomeAssistantError::Disabled);
        }
        let states = Self::build_entity_states(snapshot);
        let mut digest_material = Vec::new();

        match self.config.transport {
            HomeAssistantTransport::HttpsRestTls13 => {
                let trust = self
                    .tls_trust
                    .as_ref()
                    .ok_or(HomeAssistantError::Configuration("missing TlsTrustPolicy"))?;
                for st in &states {
                    let body = format!(
                        "{{\"state\":\"{}\",\"attributes\":{}}}",
                        escape_json(&st.state),
                        st.attributes_json
                    );
                    digest_material.extend_from_slice(body.as_bytes());
                    let req = self.build_http_state_request(&st.entity_id, &body);
                    let mut tls = connect_tls13_tcp(
                        self.config.peer,
                        &Tls13ClientConfig {
                            server_name: &self.config.server_name,
                            trust,
                            alpn_protocols: &[b"http/1.1"],
                            connect_timeout: self.config.timeout,
                            now_unix_ns,
                            nonblocking_after_handshake: false,
                        },
                        entropy,
                    )
                    .map_err(|e| HomeAssistantError::TlsVerify(e.to_string()))?;
                    tls.write_application_data(&req)
                        .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                    let status = read_http_status_code(&mut tls)?;
                    let _ = tls.close_notify();
                    if !(200..300).contains(&status) {
                        return Err(HomeAssistantError::RemoteRejected { code: status });
                    }
                }
            }
            HomeAssistantTransport::LoopbackHttpRest => {
                for st in &states {
                    let body = format!(
                        "{{\"state\":\"{}\",\"attributes\":{}}}",
                        escape_json(&st.state),
                        st.attributes_json
                    );
                    digest_material.extend_from_slice(body.as_bytes());
                    let req = self.build_http_state_request(&st.entity_id, &body);
                    let mut tcp =
                        TcpStream::connect_timeout(&self.config.peer, self.config.timeout)
                            .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                    let _ = tcp.set_read_timeout(Some(self.config.timeout));
                    let _ = tcp.set_write_timeout(Some(self.config.timeout));
                    tcp.write_all(&req)
                        .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                    tcp.flush()
                        .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                    let status = read_http_status_code(&mut tcp)?;
                    if !(200..300).contains(&status) {
                        return Err(HomeAssistantError::RemoteRejected { code: status });
                    }
                }
            }
            HomeAssistantTransport::MqttOutboundOnly => {
                let mut tcp = TcpStream::connect_timeout(&self.config.peer, self.config.timeout)
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                let _ = tcp.set_read_timeout(Some(self.config.timeout));
                let _ = tcp.set_write_timeout(Some(self.config.timeout));

                // Pure-Rust MQTT 3.1.1 CONNECT (clean_session=1, zero SUBSCRIBE ever sent!).
                let connect_pkt = build_mqtt311_connect("fss-readonly-pub");
                tcp.write_all(&connect_pkt)
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                tcp.flush()
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;

                let mut connack = [0_u8; 4];
                tcp.read_exact(&mut connack)
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                if connack[0] != 0x20 || connack[1] != 0x02 || connack[3] != 0x00 {
                    return Err(HomeAssistantError::RemoteRejected {
                        code: u16::from(connack[3]),
                    });
                }

                for st in &states {
                    let topic = format!(
                        "{}/{}",
                        self.config.mqtt_topic_prefix.trim_end_matches('/'),
                        st.entity_id.replace('.', "/")
                    );
                    let body = format!(
                        "{{\"state\":\"{}\",\"attributes\":{}}}",
                        escape_json(&st.state),
                        st.attributes_json
                    );
                    digest_material.extend_from_slice(body.as_bytes());
                    let pub_pkt = build_mqtt311_publish_qos0(&topic, body.as_bytes());
                    tcp.write_all(&pub_pkt)
                        .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                }
                // MQTT 3.1.1 DISCONNECT (0xE0, 0x00)
                tcp.write_all(&[0xE0, 0x00])
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
                tcp.flush()
                    .map_err(|e| HomeAssistantError::Io(e.to_string()))?;
            }
        }

        Ok(HomeAssistantPublishReceipt {
            states_published: states.len(),
            transport: self.config.transport,
            payload_digest: ContentDigest::sha256(&digest_material),
            read_only_outbound_verified: true,
            inbound_control_enabled: false,
        })
    }

    fn build_http_state_request(&self, entity_id: &str, body: &str) -> Vec<u8> {
        let mut req = Vec::with_capacity(256 + body.len());
        let header = format!(
            "POST /api/states/{entity_id} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.config.server_name,
            body.len()
        );
        req.extend_from_slice(header.as_bytes());
        if let Some(tok) = &self.bearer_token {
            req.extend_from_slice(b"Authorization: Bearer ");
            req.extend_from_slice(tok.as_slice());
            req.extend_from_slice(b"\r\n");
        }
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(body.as_bytes());
        req
    }
}

fn sanitize_ha_slug(sensor_id: &str) -> String {
    let mut out = String::with_capacity(sensor_id.len());
    for ch in sensor_id.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

fn read_http_status_code(stream: &mut impl Read) -> Result<u16, HomeAssistantError> {
    let mut buf = [0_u8; 512];
    let mut total = 0_usize;
    let mut head = Vec::new();
    while head.len() < MAX_HA_HTTP_RESPONSE_BYTES {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                head.extend_from_slice(&buf[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HomeAssistantError::Io(e.to_string())),
        }
    }
    if total == 0 {
        return Err(HomeAssistantError::Io(
            "empty HTTP response from Home Assistant".to_owned(),
        ));
    }
    let text = std::str::from_utf8(&head)
        .map_err(|_| HomeAssistantError::Io("non-UTF-8 HTTP status line".to_owned()))?;
    let first_line = text.lines().next().unwrap_or("");
    let code_str = first_line.split_whitespace().nth(1).unwrap_or("");
    code_str
        .parse::<u16>()
        .map_err(|_| HomeAssistantError::Io(format!("malformed HTTP status line: {first_line}")))
}

fn build_mqtt311_connect(client_id: &str) -> Vec<u8> {
    let mut var_and_payload = Vec::new();
    // Protocol Name "MQTT"
    var_and_payload.extend_from_slice(&[0x00, 0x04, b'M', b'Q', b'T', b'T']);
    // Protocol Level 4 (MQTT 3.1.1)
    var_and_payload.push(0x04);
    // Connect Flags: Clean Session (0x02)
    var_and_payload.push(0x02);
    // Keep Alive: 30s
    var_and_payload.extend_from_slice(&30_u16.to_be_bytes());
    // Client Identifier
    let id_bytes = client_id.as_bytes();
    var_and_payload.extend_from_slice(&(id_bytes.len() as u16).to_be_bytes());
    var_and_payload.extend_from_slice(id_bytes);

    let mut pkt = Vec::with_capacity(2 + var_and_payload.len());
    pkt.push(0x10); // CONNECT
    encode_mqtt_remaining_len(&mut pkt, var_and_payload.len());
    pkt.extend_from_slice(&var_and_payload);
    pkt
}

fn build_mqtt311_publish_qos0(topic: &str, payload: &[u8]) -> Vec<u8> {
    let topic_bytes = topic.as_bytes();
    let mut body = Vec::with_capacity(2 + topic_bytes.len() + payload.len());
    body.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(topic_bytes);
    body.extend_from_slice(payload);

    let mut pkt = Vec::with_capacity(5 + body.len());
    pkt.push(0x30); // PUBLISH QoS 0, DUP=0, RETAIN=0
    encode_mqtt_remaining_len(&mut pkt, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

fn encode_mqtt_remaining_len(out: &mut Vec<u8>, mut len: usize) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}
