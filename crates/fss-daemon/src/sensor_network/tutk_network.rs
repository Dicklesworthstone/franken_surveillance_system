#![forbid(unsafe_code)]
//! Live pure-Rust TUTK/IOTC (`0xCC51`, DTLS 1.2 ECDHE_PSK) session driver wired into
//! `NetworkAdapterDriver` (`RC-08`; `INV-003`, `INV-008`, `INV-024`, plan §8.8).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural guarantees
//! - **Zero secrets in manifest/logs:** ENR secret bytes live strictly in [`fss_vault::SecretBytes`]
//!   (zeroized on drop) and are NEVER printed in `Debug` or disconnect errors.
//! - **Fail-closed `fw_identity` pinning (plan §8.8):** Requires a non-empty owner-supplied
//!   `known_tuples: Vec<(String, String)>` allowlist; unknown `(model, firmware)` tuples trigger
//!   immediate `KAuthQuarantined` fail-closed refusal before any stream start.
//! - **Hard audio-off (`INV-008`):** `SessionConfig::audio` is unconditionally pinned to `false`.
//! - **Honest decoded pixels & SPS-VUI colorimetry:** Decodes real H.264 Annex-B access units
//!   via `fss-codec-h264` and converts I420->RGB using `VideoColorMatrix::from_vui(...)`.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

use fss_codec_h264::{Decoder, DecoderLimits, annex_b_nal_units};
use fss_core::ContentDigest;
use fss_pack::MediaCodec;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::recorded_decode::video_rgb::{
    VideoColorMatrix, i420_to_rgb_with_matrix,
};
use fss_tutk::av::CHANNEL_AUDIO;
use fss_tutk::session::{AssembledFrame, SessionConfig, SessionEvent, TutkSession};
use fss_vault::{EntropySource, OsEntropy, SecretBytes};

use super::*;

/// Maximum outbound/inbound UDP datagrams pumped per single non-blocking daemon poll tick.
const MAX_TUTK_DATAGRAMS_PER_TICK: usize = 64;
/// Maximum queued decoded frames buffered per TUTK session before backpressure.
const MAX_TUTK_DECODED_QUEUE: usize = 32;

/// Owner-provisioned, vault-backed TUTK enrollment parameters for one `CameraAdapterKind::Tutk`
/// sensor (zero secrets in `site.json`).
pub struct TutkEnrollmentConfig {
    /// 20-character device UID.
    pub uid: String,
    /// Device MAC address (`AABBCCDDEEFF` or colon-separated).
    pub mac: String,
    /// Vault-resolved device ENR secret (zeroized on drop; never logged!).
    pub enr: SecretBytes,
    /// Owner-pinned `(model, firmware)` compatibility allowlist (empty = default-deny).
    pub known_tuples: Vec<(String, String)>,
    /// Legacy NUL-truncated PSK derivation opt-in (default `false`).
    pub psk_truncated: bool,
}

impl fmt::Debug for TutkEnrollmentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TutkEnrollmentConfig")
            .field("uid", &self.uid)
            .field("mac", &self.mac)
            .field("enr", &"<redacted>")
            .field("known_tuples", &self.known_tuples)
            .field("psk_truncated", &self.psk_truncated)
            .finish()
    }
}

/// Verified `(model, firmware)` identity reported by the TUTK camera in K10003 after passing
/// the `known_tuples` allowlist check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TutkVerifiedFirmwareIdentity {
    /// Camera-reported model string.
    pub model: String,
    /// Camera-reported firmware string.
    pub firmware: String,
    /// SHA-256 digest of the exact K10003 camera authentication receipt JSON.
    pub auth_receipt_digest: ContentDigest,
}

pub(super) struct TutkSessionState {
    sock: UdpSocket,
    session: TutkSession,
    decoder: Decoder,
    started: Instant,
    last_elapsed_ns: u64,
    recv_buf: Vec<u8>,
    ready_frames: VecDeque<Arc<CameraFrame>>,
    verified_firmware: Option<TutkVerifiedFirmwareIdentity>,
    stream_accepted: bool,
    handshake_rtt_recorded: bool,
}

impl TutkSessionState {
    pub(super) fn verified_firmware(&self) -> Option<&TutkVerifiedFirmwareIdentity> {
        self.verified_firmware.as_ref()
    }

    pub(super) fn continuity_gaps(&self) -> u64 {
        self.session.stats().continuity_gaps
    }
}

impl NetworkAdapterDriver {
    pub(super) fn connect_tutk(
        &mut self,
        _generation: u64,
        peer: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        let Some(enrollment) = self.tutk_enrollment.as_ref() else {
            return Err(SensorDisconnectReason::DriverError(
                "TUTK P2P adapter requires vault-provisioned TutkEnrollmentConfig (uid/mac/enr/known_tuples); refusing to emit synthetic frames".to_owned(),
            ));
        };
        if enrollment.known_tuples.is_empty() {
            return Err(SensorDisconnectReason::DriverError(
                "TUTK P2P adapter requires a non-empty known_tuples (model, firmware) allowlist (plan §8.8 default-deny)".to_owned(),
            ));
        }
        let enr_str = std::str::from_utf8(enrollment.enr.as_slice()).map_err(|_| {
            SensorDisconnectReason::DriverError("TUTK ENR secret is not valid UTF-8".to_owned())
        })?;

        let mut entropy = [0_u8; 32];
        let mut os_rng = OsEntropy;
        os_rng.fill_bytes(&mut entropy).map_err(|_| {
            SensorDisconnectReason::DriverError("OS CSPRNG unavailable for TUTK DTLS".to_owned())
        })?;
        let seed = u64::from_le_bytes([
            entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
            entropy[7],
        ]);

        let cfg = SessionConfig {
            uid: enrollment.uid.clone(),
            enr: enr_str.to_owned(),
            mac: enrollment.mac.clone(),
            // INV-008 hard audio-off default: video only!
            audio: false,
            psk_truncated: enrollment.psk_truncated,
            seed,
            entropy: Some(entropy),
            known_tuples: enrollment.known_tuples.clone(),
        };
        let session = TutkSession::new(cfg).ok_or_else(|| {
            SensorDisconnectReason::DriverError(
                "invalid TUTK SessionConfig (check uid length/mac/enr)".to_owned(),
            )
        })?;

        let bind_addr: SocketAddr = if peer.is_ipv6() {
            "[::]:0"
                .parse()
                .map_err(|_| SensorDisconnectReason::NetworkDrop)?
        } else {
            "0.0.0.0:0"
                .parse()
                .map_err(|_| SensorDisconnectReason::NetworkDrop)?
        };
        let sock = UdpSocket::bind(bind_addr).map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        sock.connect(peer)
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;
        sock.set_nonblocking(true)
            .map_err(|_| SensorDisconnectReason::NetworkDrop)?;

        let decoder = Decoder::new(DecoderLimits::default()).map_err(|_| {
            SensorDisconnectReason::DriverError(
                "failed initializing pure-Rust H.264 decoder for TUTK".to_owned(),
            )
        })?;

        let mut state = TutkSessionState {
            sock,
            session,
            decoder,
            started: Instant::now(),
            last_elapsed_ns: 0,
            recv_buf: vec![0_u8; 65_535],
            ready_frames: VecDeque::new(),
            verified_firmware: None,
            stream_accepted: false,
            handshake_rtt_recorded: false,
        };
        // Flush initial discovery datagram immediately.
        while let Some(dgram) = state.session.poll_send() {
            let _ = state.sock.send(&dgram);
        }
        self.session = ActiveSession::Tutk(Box::new(state));
        Ok(())
    }

    pub(super) fn poll_tutk(&mut self, now_ns: i128) -> SensorDriverEvent {
        let Some(stream_id) = self.stream_id.clone() else {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::NetworkDrop);
        };

        let mut disconnect_reason: Option<SensorDisconnectReason> = None;
        let mut assembled_frames: Vec<AssembledFrame> = Vec::new();
        let mut rtt_sample = None;

        if let ActiveSession::Tutk(state) = &mut self.session {
            if let Some(frame) = state.ready_frames.pop_front() {
                return SensorDriverEvent::Frame(frame);
            }

            let elapsed_ns = u64::try_from(state.started.elapsed().as_nanos())
                .unwrap_or(u64::MAX)
                .max(state.last_elapsed_ns.saturating_add(1));
            state.last_elapsed_ns = elapsed_ns;

            // 1. Drain outbound datagrams queued by the sans-IO TUTK state machine.
            for _ in 0..MAX_TUTK_DATAGRAMS_PER_TICK {
                let Some(dgram) = state.session.poll_send() else {
                    break;
                };
                match state.sock.send(&dgram) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        disconnect_reason = Some(SensorDisconnectReason::NetworkDrop);
                        break;
                    }
                }
            }

            // 2. Receive inbound UDP datagrams non-blockingly and feed TutkSession.
            if disconnect_reason.is_none() {
                for _ in 0..MAX_TUTK_DATAGRAMS_PER_TICK {
                    match state.sock.recv(&mut state.recv_buf) {
                        Ok(n) if n > 0 => {
                            if !state.handshake_rtt_recorded {
                                state.handshake_rtt_recorded = true;
                                rtt_sample = Some(state.started.elapsed());
                            }
                            let rx_now = u64::try_from(state.started.elapsed().as_nanos())
                                .unwrap_or(u64::MAX)
                                .max(state.last_elapsed_ns);
                            state.last_elapsed_ns = rx_now;
                            state.session.feed_datagram(&state.recv_buf[..n], rx_now);
                        }
                        Ok(_) => break,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            break;
                        }
                        Err(_) => {
                            disconnect_reason = Some(SensorDisconnectReason::NetworkDrop);
                            break;
                        }
                    }
                }
            }

            // 3. Advance sans-IO timers (DTLS retransmits, login2, IOCTRL resends, ACK ticker).
            if disconnect_reason.is_none() {
                state.session.advance(state.last_elapsed_ns);
                while let Some(dgram) = state.session.poll_send() {
                    if let Err(e) = state.sock.send(&dgram)
                        && e.kind() == io::ErrorKind::WouldBlock
                    {
                        break;
                    }
                }
            }

            // 4. Drain typed TUTK SessionEvents fail-closed!
            while disconnect_reason.is_none() {
                let Some(event) = state.session.poll_event() else {
                    break;
                };
                match event {
                    SessionEvent::KAuthQuarantined {
                        model,
                        firmware,
                        detail,
                    } => {
                        disconnect_reason = Some(SensorDisconnectReason::DriverError(format!(
                            "TUTK firmware quarantine (plan §8.8): model={model} firmware={firmware} detail={detail}"
                        )));
                    }
                    SessionEvent::LoginRejected { response_type } => {
                        disconnect_reason = Some(SensorDisconnectReason::DriverError(format!(
                            "TUTK AV login rejected (response_type=0x{response_type:02x})"
                        )));
                    }
                    SessionEvent::KAuthRejected { connection_res } => {
                        disconnect_reason = Some(SensorDisconnectReason::DriverError(format!(
                            "TUTK K-auth rejected (connectionRes={connection_res})"
                        )));
                    }
                    SessionEvent::Failed { stage, reason } => {
                        disconnect_reason = Some(SensorDisconnectReason::DriverError(format!(
                            "TUTK session failed at {stage}: {reason}"
                        )));
                    }
                    SessionEvent::KAuthComplete { camera_info } => {
                        let auth_receipt_digest = ContentDigest::sha256(camera_info.as_bytes());
                        let (model, firmware) = parse_k10003_model_firmware(&camera_info);
                        state.verified_firmware = Some(TutkVerifiedFirmwareIdentity {
                            model,
                            firmware,
                            auth_receipt_digest,
                        });
                    }
                    SessionEvent::StreamStarted { .. } => {
                        state.stream_accepted = true;
                    }
                    SessionEvent::Frame(frame) => {
                        // INV-008 defense in depth: never retain audio channel frames!
                        if frame.channel == CHANNEL_AUDIO {
                            continue;
                        }
                        assembled_frames.push(frame);
                        if assembled_frames.len() >= MAX_TUTK_DECODED_QUEUE {
                            break;
                        }
                    }
                    SessionEvent::DiscoveryComplete { .. }
                    | SessionEvent::DtlsEstablished
                    | SessionEvent::LoginAccepted { .. }
                    | SessionEvent::Ioctl { .. } => {}
                }
            }
        }

        if let Some(rtt) = rtt_sample {
            self.record_rtt_sample(rtt);
        }

        if let Some(reason) = disconnect_reason {
            self.disconnect();
            return SensorDriverEvent::Disconnected(reason);
        }

        // 5. Decode every assembled H.264 Annex-B AU through pure-Rust fss-codec-h264 + SPS-VUI RGB.
        let (rtt_jitter_ns, node_clock_uncertainty_ns) = self.frame_timing_uncertainty_ns();
        for assembled in assembled_frames {
            let source_digest = ContentDigest::sha256(&assembled.au);
            let mut decoded_pics = Vec::new();
            if let ActiveSession::Tutk(state) = &mut self.session {
                for nal in annex_b_nal_units(&assembled.au) {
                    match state.decoder.decode_nal(nal) {
                        Ok(Some(pic)) => decoded_pics.push(pic),
                        Ok(None) => {}
                        Err(_) => {
                            self.disconnect();
                            return SensorDriverEvent::Disconnected(
                                SensorDisconnectReason::DriverError(
                                    "TUTK H.264 pure-Rust decode failed".to_owned(),
                                ),
                            );
                        }
                    }
                    while let Some(pic) = state.decoder.next_output() {
                        decoded_pics.push(pic);
                    }
                }
            }

            let is_keyframe = assembled.info.as_ref().is_some_and(|fi| fi.is_keyframe)
                || annex_b_nal_units(&assembled.au)
                    .any(|nal| !nal.is_empty() && (nal[0] & 0x1f) == 5);
            let media_pts_ns = assembled
                .info
                .as_ref()
                .map_or(now_ns, |fi| i128::from(fi.timestamp_us) * 1_000);

            for pic in decoded_pics {
                let Some(seq) = self.sequence.checked_add(1) else {
                    self.disconnect();
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(
                        "TUTK frame sequence exhausted".to_owned(),
                    ));
                };
                self.sequence = seq;
                let dims = [pic.width(), pic.height()];
                self.dimensions = dims;
                let vui = pic.video_signal();
                let color_matrix = VideoColorMatrix::from_vui(
                    vui.map(|v| v.full_range),
                    vui.and_then(|v| v.color).map(|c| c.matrix),
                    dims,
                );
                let Ok(rgb) =
                    i420_to_rgb_with_matrix(pic.luma(), pic.cb(), pic.cr(), dims, color_matrix)
                else {
                    self.disconnect();
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::DriverError(
                        "TUTK H.264 I420->RGB conversion failed".to_owned(),
                    ));
                };

                let frame = Arc::new(CameraFrame {
                    sensor_id: self.sensor_id.clone(),
                    stream_generation: self.generation,
                    stream_id: stream_id.clone(),
                    sequence: seq,
                    media_pts_ns,
                    host_receive_ns: now_ns,
                    rtt_jitter_ns,
                    node_clock_uncertainty_ns,
                    codec: MediaCodec::H264,
                    is_keyframe,
                    discontinuity_before: assembled.gap_before || (self.generation > 1 && seq == 1),
                    dimensions: dims,
                    encoded_payload: assembled.au.clone(),
                    pixels: FramePixelInput::Rgb { pixels: rgb },
                    source_digest,
                    zone_id: self.primary_zone.clone(),
                    synthetic_detections: Vec::new(),
                });
                if let ActiveSession::Tutk(state) = &mut self.session {
                    state.ready_frames.push_back(frame);
                }
            }
        }

        if let ActiveSession::Tutk(state) = &mut self.session
            && let Some(frame) = state.ready_frames.pop_front()
        {
            return SensorDriverEvent::Frame(frame);
        }
        SensorDriverEvent::Idle
    }
}

fn parse_k10003_model_firmware(camera_info_json: &str) -> (String, String) {
    let extract = |key: &str| -> String {
        let needle = format!("\"{key}\":\"");
        let Some(pos) = camera_info_json.find(&needle) else {
            return "unknown".to_owned();
        };
        let rest = &camera_info_json[pos + needle.len()..];
        let end = rest.find('"').unwrap_or(rest.len());
        rest[..end].to_owned()
    };
    (extract("model"), extract("firmware"))
}
