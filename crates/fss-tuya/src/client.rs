//! Sans-IO Tuya LAN client core (LAB-AOSU-5, bead fss-x4a.21.3.5): the
//! client side of the 3.4/3.5 session — negotiation, heartbeat, dp_query,
//! control — as an explicit state machine over bytes. No sockets, no clock,
//! no randomness of its own: nonces and IVs are supplied by the caller
//! (production adapters MUST supply a fresh cryptographic nonce per
//! negotiation and a fresh 12-byte IV per frame; the tests use fixed
//! fixtures for determinism).
//!
//! The state machine is deliberately small and total: negotiation is an
//! explicit two-step exchange (`start_session` → `negotiate_finish`), and
//! every other inbound frame either decodes to an [`Inbound`] or is a typed
//! error. It never panics, never blocks, and never retries on its own —
//! transport concerns stay with the caller.
//!
//! Provenance: mirrored against the tinytuya laboratory oracle and
//! differentially exercised against [`crate::sim::HomebaseSim`] in
//! `tests/client_sim_contract.rs` (the simulator is the development test
//! harness per INTEROPERABILITY_LAB §5; the owned-device differential
//! comparison lands with LAB-AOSU-2 once the owner extracts the local_key).

use std::collections::VecDeque;

use crate::crypto;
use crate::wire::{self, cmd};

/// Bounded history of V35 GCM IVs tracked per session for reflection, replay, and nonce-reuse guards.
const MAX_TRACKED_V35_IVS: usize = 2048;

/// Protocol generation to speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// 3.4: 55AA frames, HMAC trailer, AES-128-ECB-PKCS7 payloads.
    V34,
    /// 3.5: 6699 frames, AES-128-GCM payloads.
    V35,
}

/// Typed client errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Frame failed to parse or authenticate.
    Wire(wire::WireError),
    /// Frame arrived in a state that cannot consume it.
    UnexpectedFrame {
        /// What the client was doing.
        state: &'static str,
        /// The command word received.
        cmd: u32,
    },
    /// The device's key proof did not verify (wrong key or hostile peer).
    DeviceProofInvalid,
    /// The session is not (or no longer) established.
    NoSession,
    /// `negotiate_finish` called without a pending negotiation.
    NoPendingNegotiation,
    /// Caller supplied a duplicate or key-derivation-colliding V35 GCM IV.
    NonceReuse,
    /// Inbound V35 frame replayed a prior device IV or reflected a client outbound IV.
    ReplayedOrReflectedFrame,
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ClientError::Wire(e) => write!(f, "wire: {e}"),
            ClientError::UnexpectedFrame { state, cmd } => {
                write!(f, "unexpected cmd 0x{cmd:02x} while {state}")
            }
            ClientError::DeviceProofInvalid => write!(f, "device key proof invalid"),
            ClientError::NoSession => write!(f, "no established session"),
            ClientError::NoPendingNegotiation => write!(f, "no pending negotiation"),
            ClientError::NonceReuse => write!(f, "duplicate or colliding V35 GCM nonce refused"),
            ClientError::ReplayedOrReflectedFrame => {
                write!(f, "replayed or reflected V35 frame refused")
            }
        }
    }
}

impl std::error::Error for ClientError {}

impl From<wire::WireError> for ClientError {
    fn from(e: wire::WireError) -> Self {
        ClientError::Wire(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    AwaitingNegResp { client_nonce: [u8; 16] },
    Established { session_key: [u8; 16] },
}

/// One decoded inbound session frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// Command word.
    pub cmd: u32,
    /// Decrypted payload (dps JSON for STATUS responses).
    pub payload: Vec<u8>,
    /// Device return code where present.
    pub retcode: Option<u32>,
}

/// The sans-IO client. One instance per device session channel.
pub struct TuyaClient {
    local_key: [u8; 16],
    proto: Proto,
    state: State,
    seq: u32,
    v35_local_key_ivs: Vec<[u8; 12]>,
    v35_outbound_ivs: VecDeque<[u8; 12]>,
    v35_inbound_ivs: VecDeque<[u8; 12]>,
}

fn push_bounded_iv(queue: &mut VecDeque<[u8; 12]>, iv: [u8; 12]) {
    if queue.len() >= MAX_TRACKED_V35_IVS {
        queue.pop_front();
    }
    queue.push_back(iv);
}

impl TuyaClient {
    /// Creates a client for one owner-authorized device. `local_key` is the
    /// owner-provisioned device key (LAB-AOSU-1 territory).
    #[must_use]
    pub fn new(local_key: [u8; 16], proto: Proto) -> Self {
        Self {
            local_key,
            proto,
            state: State::Idle,
            seq: 0,
            v35_local_key_ivs: Vec::new(),
            v35_outbound_ivs: VecDeque::new(),
            v35_inbound_ivs: VecDeque::new(),
        }
    }

    /// Whether a session is established.
    #[must_use]
    pub fn is_established(&self) -> bool {
        matches!(self.state, State::Established { .. })
    }

    /// Drops the session (device reboot, transport error, explicit close).
    pub fn reset(&mut self) {
        self.state = State::Idle;
        self.v35_local_key_ivs.clear();
        self.v35_outbound_ivs.clear();
        self.v35_inbound_ivs.clear();
    }

    fn try_pack(
        &mut self,
        cmd_word: u32,
        key: &[u8; 16],
        plaintext: &[u8],
        iv: [u8; 12],
        use_local_key: bool,
    ) -> Result<Vec<u8>, ClientError> {
        if self.proto == Proto::V35 {
            if use_local_key {
                if self.v35_local_key_ivs.contains(&iv) {
                    return Err(ClientError::NonceReuse);
                }
            } else if self.v35_outbound_ivs.contains(&iv) || self.v35_inbound_ivs.contains(&iv) {
                return Err(ClientError::NonceReuse);
            }
        }
        let next_seq = self.seq.wrapping_add(1);
        let frame = match self.proto {
            Proto::V35 => wire::pack_6699(next_seq, cmd_word, None, plaintext, key, iv)?,
            Proto::V34 => {
                // Pre-validate PKCS7-padded + 36-byte HMAC/suffix wire length before allocating or
                // running AES-128-ECB over an over-bound plaintext.
                let pad_len = 16 - (plaintext.len() % 16);
                let body_len = plaintext
                    .len()
                    .checked_add(pad_len)
                    .and_then(|n| n.checked_add(36))
                    .ok_or(wire::WireError::LengthOverBound(usize::MAX))?;
                if body_len > wire::MAX_PAYLOAD_LENGTH {
                    return Err(ClientError::Wire(wire::WireError::LengthOverBound(
                        body_len,
                    )));
                }
                let sealed = crypto::aes128_ecb_encrypt_pkcs7(key, plaintext);
                wire::pack_55aa(next_seq, cmd_word, None, &sealed, Some(key))?
            }
        };
        if self.proto == Proto::V35 {
            if use_local_key {
                self.v35_local_key_ivs.push(iv);
            } else {
                push_bounded_iv(&mut self.v35_outbound_ivs, iv);
            }
        }
        self.seq = next_seq;
        Ok(frame)
    }

    fn session_key(&self) -> Result<[u8; 16], ClientError> {
        match self.state {
            State::Established { session_key } => Ok(session_key),
            _ => Err(ClientError::NoSession),
        }
    }

    /// Fallible session negotiation start; rejects V35 `iv == client_nonce[..12]`
    /// (which would collide with `derive_session_key_35`'s GCM IV under `local_key`).
    pub fn try_start_session(
        &mut self,
        client_nonce: [u8; 16],
        iv: [u8; 12],
    ) -> Result<Vec<u8>, ClientError> {
        let mut derived_iv = [0u8; 12];
        derived_iv.copy_from_slice(&client_nonce[..12]);
        if self.proto == Proto::V35 && iv == derived_iv {
            return Err(ClientError::NonceReuse);
        }
        self.v35_local_key_ivs.clear();
        self.v35_outbound_ivs.clear();
        self.v35_inbound_ivs.clear();
        if self.proto == Proto::V35 {
            self.v35_local_key_ivs.push(derived_iv);
        }
        let key = self.local_key;
        let frame = self.try_pack(cmd::SESS_KEY_NEG_START, &key, &client_nonce, iv, true)?;
        self.state = State::AwaitingNegResp { client_nonce };
        Ok(frame)
    }

    /// Begins session negotiation: emits the cmd-3 frame carrying
    /// `client_nonce` (caller-supplied, MUST be fresh per negotiation).
    /// Invalidates any previous session.
    pub fn start_session(&mut self, client_nonce: [u8; 16], iv: [u8; 12]) -> Vec<u8> {
        self.try_start_session(client_nonce, iv).unwrap_or_default()
    }

    /// Completes negotiation: consumes the device's cmd-4 response, verifies
    /// the device key proof, derives the session key, and returns the cmd-5
    /// finish frame to send. The device does not ACK the finish frame; the
    /// session is live once this returns `Ok`.
    pub fn negotiate_finish(
        &mut self,
        resp_frame: &[u8],
        iv: [u8; 12],
    ) -> Result<Vec<u8>, ClientError> {
        let client_nonce = match self.state {
            State::AwaitingNegResp { client_nonce } => client_nonce,
            _ => return Err(ClientError::NoPendingNegotiation),
        };
        let key = self.local_key;
        let (msg, resp_iv) = match self.proto {
            Proto::V35 => {
                let m = wire::unpack_6699_mode(resp_frame, &key, wire::RetcodeMode::Present)?;
                let mut r_iv = [0u8; 12];
                if let Some(slice) = resp_frame.get(18..30) {
                    r_iv.copy_from_slice(slice);
                } else {
                    return Err(ClientError::Wire(wire::WireError::ShortBody));
                }
                if self.v35_local_key_ivs.contains(&r_iv) {
                    return Err(ClientError::ReplayedOrReflectedFrame);
                }
                (m, Some(r_iv))
            }
            Proto::V34 => {
                let mut m = wire::unpack_55aa(resp_frame, Some(&key), false)?;
                m.payload = crypto::aes128_ecb_decrypt_pkcs7(&key, &m.payload)
                    .ok_or(wire::WireError::DecryptFailed)?;
                (m, None)
            }
        };
        if msg.cmd != cmd::SESS_KEY_NEG_RESP {
            return Err(ClientError::UnexpectedFrame {
                state: "awaiting negotiation response",
                cmd: msg.cmd,
            });
        }
        if msg.payload.len() != 48 {
            self.state = State::Idle;
            return Err(ClientError::DeviceProofInvalid);
        }
        let device_nonce: [u8; 16] = match msg.payload[..16].try_into() {
            Ok(n) => n,
            Err(_) => {
                self.state = State::Idle;
                return Err(ClientError::DeviceProofInvalid);
            }
        };
        let proof = &msg.payload[16..];
        let expected_proof = crypto::hmac_sha256(&self.local_key, &client_nonce);
        let mut diff = 0u8;
        for (&a, &b) in proof.iter().zip(expected_proof.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            self.state = State::Idle;
            return Err(ClientError::DeviceProofInvalid);
        }
        let session_key = match self.proto {
            Proto::V35 => {
                wire::derive_session_key_35(&self.local_key, &client_nonce, &device_nonce)
            }
            Proto::V34 => {
                match wire::derive_session_key_34(&self.local_key, &client_nonce, &device_nonce) {
                    Some(k) => k,
                    None => return Err(ClientError::Wire(wire::WireError::ShortBody)),
                }
            }
        };
        if let Some(r_iv) = resp_iv
            && iv == r_iv
        {
            return Err(ClientError::NonceReuse);
        }
        let finish = crypto::hmac_sha256(&self.local_key, &device_nonce);
        let frame = self.try_pack(cmd::SESS_KEY_NEG_FINISH, &key, &finish, iv, true)?;
        if let Some(r_iv) = resp_iv {
            self.v35_local_key_ivs.push(r_iv);
        }
        self.v35_outbound_ivs.clear();
        self.v35_inbound_ivs.clear();
        self.state = State::Established { session_key };
        Ok(frame)
    }

    /// Emits a heartbeat frame; `Err(NoSession)` without a session.
    pub fn heartbeat(&mut self, iv: [u8; 12]) -> Result<Vec<u8>, ClientError> {
        let key = self.session_key()?;
        self.try_pack(cmd::HEART_BEAT, &key, b"", iv, false)
    }

    /// Emits a dp_query frame: DP_QUERY_NEW (0x10) with an empty JSON
    /// object payload, the oracle's default 3.4/3.5 dialect (DP_QUERY_NEW
    /// is in the header-exempt command set, so no version header).
    pub fn dp_query(&mut self, iv: [u8; 12]) -> Result<Vec<u8>, ClientError> {
        let key = self.session_key()?;
        self.try_pack(cmd::DP_QUERY_NEW, &key, b"{}", iv, false)
    }

    /// Emits a control frame writing the given dps JSON payload.
    /// Wire-faithful per the laboratory oracle: 3.4/3.5 use CONTROL_NEW
    /// (0x0d) and prepend the 15-byte version header (CONTROL is not in the
    /// header-exempt command set). Fails closed before allocation when the
    /// encoded frame would exceed [`wire::MAX_PAYLOAD_LENGTH`].
    pub fn control(&mut self, dps_json: &[u8], iv: [u8; 12]) -> Result<Vec<u8>, ClientError> {
        let key = self.session_key()?;
        let header = match self.proto {
            Proto::V34 => wire::PROTOCOL_VERSION_HEADER_34,
            Proto::V35 => wire::PROTOCOL_VERSION_HEADER_35,
        };
        let plain_len = header
            .len()
            .checked_add(dps_json.len())
            .ok_or(wire::WireError::LengthOverBound(usize::MAX))?;
        let wire_len = match self.proto {
            Proto::V35 => plain_len
                .checked_add(12 + 16)
                .ok_or(wire::WireError::LengthOverBound(usize::MAX))?,
            Proto::V34 => {
                let pad_len = 16 - (plain_len % 16);
                plain_len
                    .checked_add(pad_len)
                    .and_then(|n| n.checked_add(36))
                    .ok_or(wire::WireError::LengthOverBound(usize::MAX))?
            }
        };
        if wire_len > wire::MAX_PAYLOAD_LENGTH {
            return Err(ClientError::Wire(wire::WireError::LengthOverBound(
                wire_len,
            )));
        }
        let mut payload = Vec::with_capacity(plain_len);
        payload.extend_from_slice(&header);
        payload.extend_from_slice(dps_json);
        self.try_pack(cmd::CONTROL_NEW, &key, &payload, iv, false)
    }

    /// Consumes one inbound session-traffic frame (heartbeats, status
    /// reports, control ACKs, unsolicited event reports). Negotiation
    /// responses belong to [`TuyaClient::negotiate_finish`]; passing one
    /// here is an [`ClientError::UnexpectedFrame`].
    pub fn handle(&mut self, frame: &[u8]) -> Result<Inbound, ClientError> {
        let session_key = self.session_key()?;
        let (msg, inbound_v35_iv) = match self.proto {
            // Device→client 6699 responses always embed a leading retcode
            // (the oracle's default strips it unconditionally); using the
            // content heuristic here would misread a retcode-only heartbeat
            // ACK (4 raw bytes) as payload.
            Proto::V35 => {
                let m = wire::unpack_6699_mode(frame, &session_key, wire::RetcodeMode::Present)?;
                let mut iv = [0u8; 12];
                if let Some(slice) = frame.get(18..30) {
                    iv.copy_from_slice(slice);
                } else {
                    return Err(ClientError::Wire(wire::WireError::ShortBody));
                }
                if self.v35_outbound_ivs.contains(&iv) || self.v35_inbound_ivs.contains(&iv) {
                    return Err(ClientError::ReplayedOrReflectedFrame);
                }
                (m, Some(iv))
            }
            Proto::V34 => {
                let mut m = wire::unpack_55aa(frame, Some(&session_key), false)?;
                m.payload = crypto::aes128_ecb_decrypt_pkcs7(&session_key, &m.payload)
                    .ok_or(wire::WireError::DecryptFailed)?;
                (m, None)
            }
        };
        // Header-emitting devices prepend the 15-byte version header inside
        // the encrypted region; strip it before surfacing the dps JSON
        // (oracle `_decode_payload` semantics).
        let payload = wire::strip_version_header(&msg.payload).to_vec();
        match msg.cmd {
            cmd::SESS_KEY_NEG_RESP | cmd::SESS_KEY_NEG_START | cmd::SESS_KEY_NEG_FINISH => {
                Err(ClientError::UnexpectedFrame {
                    state: "established",
                    cmd: msg.cmd,
                })
            }
            _ => {
                if let Some(iv) = inbound_v35_iv {
                    push_bounded_iv(&mut self.v35_inbound_ivs, iv);
                }
                Ok(Inbound {
                    cmd: msg.cmd,
                    payload,
                    retcode: msg.retcode,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_over_bound_fails_closed_for_both_v34_and_v35() {
        for proto in [Proto::V34, Proto::V35] {
            let mut client = TuyaClient::new(*b"0123456789abcdef", proto);
            client.state = State::Established {
                session_key: *b"fedcba9876543210",
            };
            let oversized = vec![b'a'; wire::MAX_PAYLOAD_LENGTH];
            let res = client.control(&oversized, [0u8; 12]);
            assert!(
                matches!(
                    res,
                    Err(ClientError::Wire(wire::WireError::LengthOverBound(_)))
                ),
                "proto={proto:?} got={res:?}"
            );
            assert_eq!(client.seq, 0, "over-bound control must not advance seq");
        }
    }

    #[test]
    fn v35_blocks_reflection_replay_and_nonce_reuse() -> Result<(), Box<dyn std::error::Error>> {
        let local_key = *b"0123456789abcdef";
        let nonce = *b"abcdefghijklmnop";
        let mut colliding_iv = [0u8; 12];
        colliding_iv.copy_from_slice(&nonce[..12]);
        let mut client = TuyaClient::new(local_key, Proto::V35);
        assert_eq!(
            client.try_start_session(nonce, colliding_iv),
            Err(ClientError::NonceReuse)
        );
        assert_eq!(wire::version_prefix(b"3.5"), None);

        let mut sim = crate::sim::HomebaseSim::new(crate::sim::SimConfig {
            local_key,
            ..crate::sim::SimConfig::v35_homebase()
        });
        assert!(
            !format!("{:?}", crate::sim::SimConfig::v35_homebase()).contains("fss_sim_test_key")
        );

        let iv1 = *b"iv_start_001";
        let iv2 = *b"iv_finish_02";
        let start = client.try_start_session(nonce, iv1)?;
        let resp = sim.handle(&start);
        assert_eq!(resp.len(), 1);
        // Reusing start's IV or client_nonce[..12] in negotiate_finish under local_key must fail.
        assert_eq!(
            client.negotiate_finish(&resp[0], iv1),
            Err(ClientError::NonceReuse)
        );
        assert_eq!(
            client.negotiate_finish(&resp[0], colliding_iv),
            Err(ClientError::NonceReuse)
        );
        let fin = client.negotiate_finish(&resp[0], iv2)?;
        assert!(sim.handle(&fin).is_empty());
        assert!(client.is_established());

        let iv3 = *b"iv_ctl_00003";
        let ctl = client.control(b"{\"dps\":{\"101\":\"disarmed\"}}", iv3)?;
        // Reusing an outbound session IV must fail closed.
        assert_eq!(client.heartbeat(iv3), Err(ClientError::NonceReuse));
        // Reflecting the client's own outbound CONTROL_NEW frame back into handle() must fail closed.
        assert_eq!(
            client.handle(&ctl),
            Err(ClientError::ReplayedOrReflectedFrame)
        );

        // Genuine device ACK succeeds once, then replaying it is refused.
        let ack = sim.handle(&ctl);
        assert_eq!(ack.len(), 1);
        let inbound = client.handle(&ack[0])?;
        assert_eq!(inbound.cmd, cmd::CONTROL_NEW);
        assert_eq!(
            client.handle(&ack[0]),
            Err(ClientError::ReplayedOrReflectedFrame)
        );
        Ok(())
    }
}
