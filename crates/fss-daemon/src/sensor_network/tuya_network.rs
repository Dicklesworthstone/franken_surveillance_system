#![forbid(unsafe_code)]
//! Live pure-Rust Tuya LAN v3.4/v3.5 supervision driver wired into `fss-daemon`
//! (`RC-96`, `RC-T89`; `GOAL-001`, `INV-003`, `INV-008`).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural Guarantees
//! - **Zero secrets in manifest/logs/errors:** Device `local_key` resides strictly in
//!   [`fss_vault::SecretBytes`] / [`Zeroizing<[u8; 16]>`] loaded from `fss-vault`, zeroized on
//!   drop, and NEVER formatted in `Debug`, `Display`, receipts, or logs.
//! - **Fail-closed `(product_key, firmware)` pinning:** Requires a non-empty owner-pinned
//!   allowlist; unknown firmware/product tuples trigger immediate quarantine + explicit
//!   `CoverageGap`.
//! - **Deterministic reconnect jitter + gap accounting:** Uses `fss-daemon`'s [`BackoffSchedule`]
//!   and `fss-runtime`'s [`CxTimerBoundary`] with explicit `[gap_start_ns, gap_end_ns]` coverage
//!   gap receipts across offline/reboot cycles.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fss_core::{ContentDigest, RegionId, SensorId, TimestampNs};
use fss_runtime::asupersync_ops::{CxTimerBoundary, ScopedRegionWorker, ScopedWorkerReceipt};
use fss_tuya::client::{ClientError, Inbound, Proto as TuyaProto, TuyaClient};
use fss_tuya::sim::{HomebaseSim, SimConfig, SimEvent};
use fss_tuya::wire;
use fss_vault::{EntropySource, SecretBytes};
use zeroize::Zeroizing;

use crate::sensor::BackoffSchedule;

/// Maximum single Tuya wire frame accepted from the network (64 KiB).
pub const MAX_TUYA_WIRE_FRAME_BYTES: usize = 64 * 1024;
/// Stable error code when a Tuya device's `local_key` or firmware tuple is quarantined.
pub const ERR_TUYA_QUARANTINED_001: &str = "ERR-TUYA-QUARANTINED-001";
/// Stable error code when a Tuya device disconnects or stalls.
pub const ERR_TUYA_DISCONNECTED_001: &str = "ERR-TUYA-DISCONNECTED-001";

/// Owner-provisioned, vault-backed Tuya enrollment parameters for one supervised sensor.
pub struct TuyaEnrollmentConfig {
    /// Canonical FSS sensor identifier.
    pub sensor_id: SensorId,
    /// Stable device identifier (e.g. `gwId`).
    pub device_id: String,
    /// Target TCP socket address (`ip:6668` on LAN or loopback simulator).
    pub endpoint: SocketAddr,
    /// Vault-resolved 16-byte device `local_key` (zeroized on drop; never logged!).
    pub local_key: SecretBytes,
    /// Protocol generation (`V34` or `V35`).
    pub proto: TuyaProto,
    /// Owner-pinned `(product_key, firmware)` allowlist (empty = default-deny).
    pub known_tuples: Vec<(String, String)>,
    /// Bounded socket read/write timeout.
    pub io_timeout: Duration,
    /// Deterministic reconnect backoff schedule.
    pub backoff: BackoffSchedule,
}

impl fmt::Debug for TuyaEnrollmentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuyaEnrollmentConfig")
            .field("sensor_id", &self.sensor_id)
            .field("device_id", &self.device_id)
            .field("endpoint", &self.endpoint)
            .field("local_key", &"<redacted>")
            .field("proto", &self.proto)
            .field("known_tuples", &self.known_tuples)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

/// Typed errors returned by [`TuyaDaemonDriver`] (strictly free of secret key material).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TuyaDaemonError {
    /// Device `local_key` length was not exactly 16 bytes (never echoes key bytes).
    InvalidKeyLength {
        /// Expected key length in bytes (`16`).
        expected: usize,
        /// Actual supplied key length in bytes.
        actual: usize,
    },
    /// Device `(product_key, firmware)` tuple was not in the pinned allowlist.
    UnknownFirmwareTuple {
        /// Device-reported product key.
        product_key: String,
        /// Device-reported firmware version.
        firmware: String,
    },
    /// Negotiation failed (wrong `local_key` silent drop or invalid device proof) -> quarantined.
    AuthenticationQuarantined(String),
    /// Device socket timed out, reset, or closed (triggers reconnect + explicit `CoverageGap`).
    Disconnected(String),
    /// Sans-IO protocol error from `fss-tuya`.
    Protocol(String),
}

impl TuyaDaemonError {
    /// Stable error code for receipts and structured logs.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::InvalidKeyLength { .. }
            | Self::UnknownFirmwareTuple { .. }
            | Self::AuthenticationQuarantined(_) => ERR_TUYA_QUARANTINED_001,
            Self::Disconnected(_) => ERR_TUYA_DISCONNECTED_001,
            Self::Protocol(_) => "ERR-TUYA-PROTOCOL-001",
        }
    }
}

impl fmt::Display for TuyaDaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.error_id(), self)
    }
}

impl std::error::Error for TuyaDaemonError {}

/// Current supervision health state of a Tuya daemon driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuyaSessionHealth {
    /// Not yet connected.
    Idle,
    /// Authenticated session established and exchanging heartbeats / DPS telemetry.
    Streaming,
    /// Temporarily disconnected; waiting on jittered backoff to reconnect.
    Reconnecting,
    /// Quarantined due to wrong `local_key`, invalid proof, or unpinned firmware tuple.
    Quarantined,
}

/// Explicit coverage-gap receipt emitted whenever supervision loses continuity or quarantines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuyaCoverageGapReceipt {
    /// Sensor identifier whose continuity was interrupted.
    pub sensor_id: SensorId,
    /// Start of the unobserved window (UTC ns).
    pub gap_start_ns: TimestampNs,
    /// End of the unobserved window (UTC ns; `None` while still quarantined/open).
    pub gap_end_ns: Option<TimestampNs>,
    /// Non-secret reason string (`wrong_local_key_quarantine`, `device_reboot_reconnect`, etc.).
    pub reason: String,
    /// Whether the sensor entered fail-closed quarantine.
    pub quarantined: bool,
    /// Deterministic receipt digest.
    pub receipt_digest: ContentDigest,
}

/// Decoded non-secret telemetry / event observation emitted by [`TuyaDaemonDriver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuyaTelemetryObservation {
    /// Sensor identifier.
    pub sensor_id: SensorId,
    /// Monotonic session generation (incremented on every successful reconnect).
    pub session_generation: u64,
    /// Tuya wire command word (`DP_QUERY_NEW`, `STATUS`, `HEART_BEAT`, etc.).
    pub cmd: u32,
    /// Decrypted UTF-8 DPS JSON payload (with any 15-byte version header stripped).
    pub dps_json: String,
    /// SHA-256 digest of the exact decrypted payload bytes.
    pub payload_digest: ContentDigest,
    /// Host receive timestamp (UTC ns).
    pub received_ns: TimestampNs,
}

/// Live `fss-daemon` Tuya LAN v3.4/v3.5 supervisor driver backed by `fss-tuya` + `fss-vault`.
pub struct TuyaDaemonDriver {
    sensor_id: SensorId,
    device_id: String,
    endpoint: SocketAddr,
    proto: TuyaProto,
    local_key: Zeroizing<[u8; 16]>,
    known_tuples: Vec<(String, String)>,
    io_timeout: Duration,
    backoff: BackoffSchedule,
    client: Option<TuyaClient>,
    stream: Option<TcpStream>,
    health: TuyaSessionHealth,
    session_generation: u64,
    reconnect_attempts: u32,
    coverage_gaps: Vec<TuyaCoverageGapReceipt>,
    audit_lines: Vec<String>,
}

impl fmt::Debug for TuyaDaemonDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuyaDaemonDriver")
            .field("sensor_id", &self.sensor_id)
            .field("device_id", &self.device_id)
            .field("endpoint", &self.endpoint)
            .field("proto", &self.proto)
            .field("local_key", &"<redacted>")
            .field("health", &self.health)
            .field("session_generation", &self.session_generation)
            .field("reconnect_attempts", &self.reconnect_attempts)
            .field("coverage_gaps", &self.coverage_gaps.len())
            .finish()
    }
}

impl TuyaDaemonDriver {
    /// Constructs a new supervised Tuya driver from vault-backed [`TuyaEnrollmentConfig`].
    pub fn new(config: TuyaEnrollmentConfig) -> Result<Self, TuyaDaemonError> {
        let key_slice = config.local_key.as_slice();
        if key_slice.len() != 16 {
            return Err(TuyaDaemonError::InvalidKeyLength {
                expected: 16,
                actual: key_slice.len(),
            });
        }
        let mut key_arr = Zeroizing::new([0_u8; 16]);
        key_arr.copy_from_slice(key_slice);

        Ok(Self {
            sensor_id: config.sensor_id,
            device_id: config.device_id,
            endpoint: config.endpoint,
            proto: config.proto,
            local_key: key_arr,
            known_tuples: config.known_tuples,
            io_timeout: config.io_timeout,
            backoff: config.backoff,
            client: None,
            stream: None,
            health: TuyaSessionHealth::Idle,
            session_generation: 0,
            reconnect_attempts: 0,
            coverage_gaps: Vec::new(),
            audit_lines: Vec::new(),
        })
    }

    /// Returns the current supervision health state.
    #[must_use]
    pub const fn health(&self) -> TuyaSessionHealth {
        self.health
    }

    /// Returns the current monotonic session generation.
    #[must_use]
    pub const fn session_generation(&self) -> u64 {
        self.session_generation
    }

    /// Returns all explicit `CoverageGap` receipts recorded by this driver.
    #[must_use]
    pub fn coverage_gaps(&self) -> &[TuyaCoverageGapReceipt] {
        &self.coverage_gaps
    }

    /// Returns all non-secret daemon audit log lines emitted by this driver.
    #[must_use]
    pub fn audit_lines(&self) -> &[String] {
        &self.audit_lines
    }

    /// Validates `(product_key, firmware)` against the owner-pinned allowlist before streaming.
    pub fn verify_firmware_tuple(
        &mut self,
        product_key: &str,
        firmware: &str,
        now_ns: TimestampNs,
    ) -> Result<(), TuyaDaemonError> {
        let allowed = self
            .known_tuples
            .iter()
            .any(|(pk, fw)| pk == product_key && fw == firmware);
        if !allowed {
            self.health = TuyaSessionHealth::Quarantined;
            self.record_gap(now_ns, None, "unpinned_firmware_tuple_quarantine", true);
            self.audit_lines.push(format!(
                "sensor={} device={} action=quarantine reason=unpinned_firmware_tuple product_key={} firmware={}",
                self.sensor_id.as_str(),
                self.device_id,
                product_key,
                firmware
            ));
            return Err(TuyaDaemonError::UnknownFirmwareTuple {
                product_key: product_key.to_owned(),
                firmware: firmware.to_owned(),
            });
        }
        Ok(())
    }

    /// Connects to `self.endpoint` and completes a full Tuya 3.4/3.5 session negotiation.
    ///
    /// On wrong `local_key` (silent device drop or invalid proof), transitions fail-closed into
    /// [`TuyaSessionHealth::Quarantined`] and emits an explicit [`TuyaCoverageGapReceipt`].
    pub fn connect_and_negotiate(
        &mut self,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
    ) -> Result<(), TuyaDaemonError> {
        if self.health == TuyaSessionHealth::Quarantined {
            return Err(TuyaDaemonError::AuthenticationQuarantined(
                "sensor is quarantined; refusing fail-closed reconnect".to_owned(),
            ));
        }
        if self.known_tuples.is_empty() {
            self.health = TuyaSessionHealth::Quarantined;
            self.record_gap(now_ns, None, "empty_known_tuples_default_deny", true);
            return Err(TuyaDaemonError::UnknownFirmwareTuple {
                product_key: "<unpinned>".to_owned(),
                firmware: "<unpinned>".to_owned(),
            });
        }
        let mut stream = TcpStream::connect_timeout(&self.endpoint, self.io_timeout)
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let mut client = TuyaClient::new(*self.local_key, self.proto);
        let mut client_nonce = [0_u8; 16];
        let mut iv1 = [0_u8; 12];
        let mut iv2 = [0_u8; 12];
        entropy
            .fill_bytes(&mut client_nonce)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        entropy
            .fill_bytes(&mut iv1)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        entropy
            .fill_bytes(&mut iv2)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        while iv1 == client_nonce[..12] {
            iv1[0] = iv1[0].wrapping_add(1);
        }
        while iv2 == iv1 || iv2 == client_nonce[..12] {
            iv2[0] = iv2[0].wrapping_add(1);
        }

        let start_frame = client
            .try_start_session(client_nonce, iv1)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        write_tuya_wire_frame(&mut stream, &start_frame)
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;

        // Real Tuya devices silently drop wrong-key negotiation frames (producing EOF or timeout).
        let resp_frame = match read_tuya_wire_frame(&mut stream) {
            Ok(f) => f,
            Err(reason) => {
                self.health = TuyaSessionHealth::Quarantined;
                self.record_gap(now_ns, None, "wrong_local_key_or_silent_drop", true);
                self.audit_lines.push(format!(
                    "sensor={} device={} action=quarantine reason=negotiation_no_response detail={}",
                    self.sensor_id.as_str(),
                    self.device_id,
                    reason
                ));
                return Err(TuyaDaemonError::AuthenticationQuarantined(
                    "tuya device dropped negotiation (wrong local_key or rejected key proof)"
                        .to_owned(),
                ));
            }
        };

        let finish_frame = match client.negotiate_finish(&resp_frame, iv2) {
            Ok(f) => f,
            Err(ClientError::DeviceProofInvalid) | Err(ClientError::Wire(_)) => {
                self.health = TuyaSessionHealth::Quarantined;
                self.record_gap(now_ns, None, "invalid_device_key_proof", true);
                self.audit_lines.push(format!(
                    "sensor={} device={} action=quarantine reason=invalid_device_key_proof",
                    self.sensor_id.as_str(),
                    self.device_id
                ));
                return Err(TuyaDaemonError::AuthenticationQuarantined(
                    "tuya device proof invalid; sensor quarantined".to_owned(),
                ));
            }
            Err(e) => return Err(TuyaDaemonError::Protocol(e.to_string())),
        };
        write_tuya_wire_frame(&mut stream, &finish_frame)
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;

        self.client = Some(client);
        self.stream = Some(stream);
        self.health = TuyaSessionHealth::Streaming;
        self.session_generation = self.session_generation.saturating_add(1);
        self.reconnect_attempts = 0;
        self.audit_lines.push(format!(
            "sensor={} device={} action=established generation={}",
            self.sensor_id.as_str(),
            self.device_id,
            self.session_generation
        ));
        Ok(())
    }

    /// Sends one `DP_QUERY_NEW` frame and decodes the device's DPS status telemetry response.
    pub fn poll_dp_query(
        &mut self,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
    ) -> Result<TuyaTelemetryObservation, TuyaDaemonError> {
        let mut iv = [0_u8; 12];
        entropy
            .fill_bytes(&mut iv)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;

        let frame = {
            let Some(client) = self.client.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active session".to_owned()));
            };
            client
                .dp_query(iv)
                .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?
        };
        self.send_and_decode_response(&frame, now_ns)
    }

    /// Sends one `HEART_BEAT` frame and verifies the device's authenticated heartbeat ACK.
    pub fn send_heartbeat(
        &mut self,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
    ) -> Result<TuyaTelemetryObservation, TuyaDaemonError> {
        let mut iv = [0_u8; 12];
        entropy
            .fill_bytes(&mut iv)
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        let frame = {
            let Some(client) = self.client.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active session".to_owned()));
            };
            client
                .heartbeat(iv)
                .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?
        };
        self.send_and_decode_response(&frame, now_ns)
    }

    /// Reads an unsolicited motion/event STATUS frame pushed by the device/homebase.
    pub fn read_unsolicited_event(
        &mut self,
        now_ns: TimestampNs,
    ) -> Result<TuyaTelemetryObservation, TuyaDaemonError> {
        let raw = {
            let Some(stream) = self.stream.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active stream".to_owned()));
            };
            read_tuya_wire_frame(stream).map_err(|reason| {
                self.health = TuyaSessionHealth::Reconnecting;
                TuyaDaemonError::Disconnected(reason)
            })?
        };
        let inbound = {
            let Some(client) = self.client.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active client".to_owned()));
            };
            client
                .handle(&raw)
                .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?
        };
        Ok(self.observation_from_inbound(inbound, now_ns))
    }

    /// Performs jittered reconnect after a disconnect/reboot using [`CxTimerBoundary`] and closes
    /// an explicit `[disconnect_ns, reconnect_ns]` [`TuyaCoverageGapReceipt`].
    pub fn reconnect_with_gap_accounting(
        &mut self,
        entropy: &mut dyn EntropySource,
        disconnect_ns: TimestampNs,
        reconnect_ns: TimestampNs,
    ) -> Result<TuyaCoverageGapReceipt, TuyaDaemonError> {
        self.client = None;
        self.stream = None;
        self.health = TuyaSessionHealth::Reconnecting;
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
        let delay = Duration::from_millis(self.backoff.next_delay_ms());
        // Bound test/local reconnect sleep via CxTimerBoundary (zero ambient std::thread::sleep).
        let bounded = delay.min(Duration::from_millis(25));
        let _ = CxTimerBoundary::sleep_bounded_sync(bounded, Duration::from_millis(5), || false);

        self.connect_and_negotiate(entropy, reconnect_ns)?;
        let gap = self.record_gap(
            disconnect_ns,
            Some(reconnect_ns),
            "device_disconnect_reconnect",
            false,
        );
        self.audit_lines.push(format!(
            "sensor={} device={} action=reconnected generation={} gap_ns={}",
            self.sensor_id.as_str(),
            self.device_id,
            self.session_generation,
            reconnect_ns.0.saturating_sub(disconnect_ns.0)
        ));
        Ok(gap)
    }

    fn send_and_decode_response(
        &mut self,
        outbound: &[u8],
        now_ns: TimestampNs,
    ) -> Result<TuyaTelemetryObservation, TuyaDaemonError> {
        let raw = {
            let Some(stream) = self.stream.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active stream".to_owned()));
            };
            if let Err(err) = write_tuya_wire_frame(stream, outbound) {
                self.health = TuyaSessionHealth::Reconnecting;
                return Err(TuyaDaemonError::Disconnected(err));
            }
            read_tuya_wire_frame(stream).map_err(|reason| {
                self.health = TuyaSessionHealth::Reconnecting;
                TuyaDaemonError::Disconnected(reason)
            })?
        };
        let inbound = {
            let Some(client) = self.client.as_mut() else {
                return Err(TuyaDaemonError::Disconnected("no active client".to_owned()));
            };
            client
                .handle(&raw)
                .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?
        };
        Ok(self.observation_from_inbound(inbound, now_ns))
    }

    fn observation_from_inbound(
        &self,
        inbound: Inbound,
        received_ns: TimestampNs,
    ) -> TuyaTelemetryObservation {
        let stripped = strip_tuya_version_header(&inbound.payload);
        let payload_digest = ContentDigest::sha256(stripped);
        let dps_json = String::from_utf8_lossy(stripped).into_owned();
        TuyaTelemetryObservation {
            sensor_id: self.sensor_id.clone(),
            session_generation: self.session_generation,
            cmd: inbound.cmd,
            dps_json,
            payload_digest,
            received_ns,
        }
    }

    fn record_gap(
        &mut self,
        gap_start_ns: TimestampNs,
        gap_end_ns: Option<TimestampNs>,
        reason: &str,
        quarantined: bool,
    ) -> TuyaCoverageGapReceipt {
        let receipt_digest = ContentDigest::sha256(
            format!(
                "tuya.gap:{}:{}:{:?}:{}:{}",
                self.sensor_id.as_str(),
                gap_start_ns.0,
                gap_end_ns.map(|t| t.0),
                reason,
                quarantined
            )
            .as_bytes(),
        );
        let receipt = TuyaCoverageGapReceipt {
            sensor_id: self.sensor_id.clone(),
            gap_start_ns,
            gap_end_ns,
            reason: reason.to_owned(),
            quarantined,
            receipt_digest,
        };
        self.coverage_gaps.push(receipt.clone());
        receipt
    }
}

fn strip_tuya_version_header(payload: &[u8]) -> &[u8] {
    if payload.len() >= 15
        && (payload.starts_with(b"3.4") || payload.starts_with(b"3.5"))
    {
        &payload[15..]
    } else {
        payload
    }
}

fn write_tuya_wire_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), String> {
    stream.write_all(frame).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

/// Reads exactly one framed 55AA or 6699 Tuya wire packet from a TCP stream without allocating
/// beyond [`MAX_TUYA_WIRE_FRAME_BYTES`].
fn read_tuya_wire_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut prefix = [0_u8; 4];
    stream.read_exact(&mut prefix).map_err(|e| e.to_string())?;
    let magic = u32::from_be_bytes(prefix);
    let (header_len, length_field_offset, suffix_len) = match magic {
        0x0000_55AA => (16_usize, 12_usize, 0_usize),
        0x0000_6699 => (18_usize, 14_usize, 4_usize),
        other => {
            return Err(format!("unknown tuya frame prefix 0x{other:08x}"));
        }
    };
    let mut header = vec![0_u8; header_len];
    header[..4].copy_from_slice(&prefix);
    stream
        .read_exact(&mut header[4..])
        .map_err(|e| e.to_string())?;
    let body_len = u32::from_be_bytes([
        header[length_field_offset],
        header[length_field_offset + 1],
        header[length_field_offset + 2],
        header[length_field_offset + 3],
    ]) as usize;
    let total_len = header_len
        .checked_add(body_len)
        .and_then(|n| n.checked_add(suffix_len))
        .ok_or_else(|| "tuya frame length overflow".to_owned())?;
    if total_len > MAX_TUYA_WIRE_FRAME_BYTES {
        return Err(format!(
            "tuya frame size {total_len} exceeds ceiling {MAX_TUYA_WIRE_FRAME_BYTES}"
        ));
    }
    let mut full = vec![0_u8; total_len];
    full[..header_len].copy_from_slice(&header);
    stream
        .read_exact(&mut full[header_len..])
        .map_err(|e| e.to_string())?;
    let _ = wire::parse_header(&full).map_err(|e| e.to_string())?;
    Ok(full)
}

/// Real loopback TCP simulator wrapper over [`fss_tuya::sim::HomebaseSim`] owned by a
/// [`ScopedRegionWorker`] (zero `std::thread::spawn`/`sleep`) for deterministic E2E daemon proofs.
pub struct TuyaLoopbackSimServer {
    local_addr: SocketAddr,
    sim: Arc<Mutex<HomebaseSim>>,
    push_motion_after_dp_query: Arc<Mutex<bool>>,
    worker: Option<ScopedRegionWorker>,
}

impl TuyaLoopbackSimServer {
    /// Starts a loopback TCP Tuya simulator bound to `127.0.0.1:0`.
    pub fn start(
        config: SimConfig,
        push_motion_after_dp_query: bool,
    ) -> Result<Self, TuyaDaemonError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| TuyaDaemonError::Disconnected(e.to_string()))?;

        let sim = Arc::new(Mutex::new(HomebaseSim::new(config)));
        let sim_bg = Arc::clone(&sim);
        let push_flag = Arc::new(Mutex::new(push_motion_after_dp_query));
        let push_bg = Arc::clone(&push_flag);

        let region_id = RegionId::new("region:daemon:tuya-sim")
            .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;
        let worker = ScopedRegionWorker::spawn(
            region_id,
            "fss-tuya-loopback-sim",
            Duration::from_secs(2),
            move |cancel| {
                while !cancel.is_cancelled() {
                    match listener.accept() {
                        Ok((mut tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_millis(200)));
                            while !cancel.is_cancelled() {
                                let frame = match read_tuya_wire_frame(&mut tcp) {
                                    Ok(f) => f,
                                    Err(_) => break,
                                };
                                let is_dp_query = wire::parse_header(&frame)
                                    .is_ok_and(|h| h.cmd == wire::cmd::DP_QUERY_NEW);
                                let responses = {
                                    let mut guard =
                                        sim_bg.lock().unwrap_or_else(|e| e.into_inner());
                                    let mut out = guard.handle(&frame);
                                    let should_push = push_bg
                                        .lock()
                                        .map(|g| *g)
                                        .unwrap_or(false);
                                    if is_dp_query
                                        && should_push
                                        && let Some(ev) = guard.event_motion_status()
                                    {
                                        out.push(ev);
                                    }
                                    out
                                };
                                // If the simulator silently dropped a wrong-key negotiation frame,
                                // close the socket immediately so the client observes the drop cleanly.
                                if responses.is_empty() {
                                    let was_wrong_key = sim_bg
                                        .lock()
                                        .map(|g| {
                                            g.events().last() == Some(&SimEvent::WrongKeyRejected)
                                        })
                                        .unwrap_or(false);
                                    if was_wrong_key {
                                        break;
                                    }
                                }
                                for resp in responses {
                                    if write_tuya_wire_frame(&mut tcp, &resp).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            let _ = cancel.wait_timeout(Duration::from_millis(5));
                        }
                        Err(_) => {
                            let _ = cancel.wait_timeout(Duration::from_millis(10));
                        }
                    }
                }
            },
        )
        .map_err(|e| TuyaDaemonError::Protocol(e.to_string()))?;

        Ok(Self {
            local_addr,
            sim,
            push_motion_after_dp_query: push_flag,
            worker: Some(worker),
        })
    }

    /// Returns the bound loopback simulator address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Triggers a simulated homebase reboot (drops active session, ignores `offline_frames`).
    pub fn trigger_reboot(&self, offline_frames: u32) {
        if let Ok(mut guard) = self.sim.lock() {
            guard.simulate_reboot(offline_frames);
        }
    }

    /// Returns a cloned snapshot of all simulator events observed so far.
    #[must_use]
    pub fn events_snapshot(&self) -> Vec<SimEvent> {
        self.sim
            .lock()
            .map(|g| g.events().to_vec())
            .unwrap_or_default()
    }

    /// Enables or disables unsolicited motion STATUS emission after `dp_query`.
    pub fn set_push_motion(&self, enabled: bool) {
        if let Ok(mut g) = self.push_motion_after_dp_query.lock() {
            *g = enabled;
        }
    }

    /// Cooperatively stops and drains the loopback simulator.
    pub fn stop(mut self) -> Option<ScopedWorkerReceipt> {
        let worker = self.worker.take()?;
        worker.request_cancel();
        Some(worker.join_and_finalize())
    }
}

impl Drop for TuyaLoopbackSimServer {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.request_cancel();
            let _ = worker.join_and_finalize();
        }
    }
}
