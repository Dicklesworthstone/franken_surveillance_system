//! Minimal DTLS 1.2 client for `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`
//! (0xCCAC), X25519 key exchange, PSK identity `AUTHPWD_admin` — sans-IO.
//!
//! The caller owns the datagram transport: feed received datagrams in, pull
//! outgoing datagrams out. No sockets, no clocks except injected, no panics.
//!
//! Wire details (RFC 6347, RFC 5489, RFC 7905; live-verified against OpenSSL
//! `s_server` and owner Wyze cameras via the Python reference):
//!   * record header: type(1) version(2)=FE FD epoch(2) seq(6) len(2) — 13 B
//!   * handshake header: type(1) length(3) message_seq(2) frag_off(3) frag_len(3)
//!   * nonce = IV XOR (0x00*4 || epoch[2] || seq[6])  (RFC 7905 §2;
//!     the right-padded variant is available for stacks that deviate)
//!   * AAD = epoch || seq || type || version || plaintext_len
//!   * premaster = u16|Z || u16|PSK  (RFC 5489 §2)
//!   * PRF = TLS 1.2 SHA-256 (RFC 5246 §5); Finished verify_data = 12 B

use crate::chacha::{aead_decrypt, aead_encrypt};
use crate::digest::{Sha256, hmac_sha256};
use crate::x25519::{x25519, x25519_base};

/// DTLS 1.2 version bytes (FE FD).
pub const DTLS12: [u8; 2] = [0xFE, 0xFD];
pub(crate) const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const CT_ALERT: u8 = 21;
pub(crate) const CT_HANDSHAKE: u8 = 22;
pub(crate) const CT_APPLICATION_DATA: u8 = 23;

pub(crate) const HT_CLIENT_HELLO: u8 = 1;
pub(crate) const HT_SERVER_HELLO: u8 = 2;
pub(crate) const HT_HELLO_VERIFY_REQUEST: u8 = 3;
pub(crate) const HT_SERVER_KEY_EXCHANGE: u8 = 12;
pub(crate) const HT_SERVER_HELLO_DONE: u8 = 14;
pub(crate) const HT_CLIENT_KEY_EXCHANGE: u8 = 16;
pub(crate) const HT_FINISHED: u8 = 20;

pub(crate) const CIPHER_ECDHE_PSK_CHACHA20_POLY1305: u16 = 0xCCAC;
pub(crate) const GROUP_X25519: u16 = 0x001D;

/// Maximum 48-bit DTLS sequence number (RFC 6347 §4.1); never wrap and reuse a nonce.
const MAX_DTLS_SEQ: u64 = (1u64 << 48) - 1;
/// Maximum DTLS 1.2 plaintext fragment length (RFC 6347 §4.1 / RFC 5246 §6.2.1).
const MAX_DTLS_PLAINTEXT_LEN: usize = 16_384;

/// PSK identity used by TUTK AV sessions.
pub const PSK_IDENTITY: &[u8] = b"AUTHPWD_admin";

/// Errors from the DTLS client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtlsError {
    /// Malformed input at some protocol layer.
    Malformed(&'static str),
    /// A timeout budget expired.
    Timeout(&'static str),
    /// The peer sent an alert (level, description).
    Alert(u8, u8),
    /// Server Finished verify_data mismatch.
    VerifyMismatch,
    /// The server selected something unsupported.
    Unsupported(&'static str),
}

impl core::fmt::Display for DtlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::Timeout(what) => write!(f, "timeout: {what}"),
            Self::Alert(l, d) => write!(f, "dtls alert level={l} desc={d}"),
            Self::VerifyMismatch => write!(f, "server Finished verify_data mismatch"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl std::error::Error for DtlsError {}

/// TLS 1.2 PRF with SHA-256 (RFC 5246 §5).
#[must_use]
pub fn prf(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);
    let mut out = Vec::with_capacity(out_len);
    let mut a = full_seed.clone();
    while out.len() < out_len {
        a = hmac_sha256(secret, &a).to_vec();
        let mut round_input = a.clone();
        round_input.extend_from_slice(&full_seed);
        out.extend_from_slice(&hmac_sha256(secret, &round_input));
    }
    out.truncate(out_len);
    out
}

/// Pack one DTLS record.
#[must_use]
pub fn pack_record(content_type: u8, epoch: u16, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&DTLS12);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes()[2..]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// One parsed record from a datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Content type.
    pub content_type: u8,
    /// Epoch.
    pub epoch: u16,
    /// 48-bit sequence number.
    pub seq: u64,
    /// Payload bytes (owned for lifetimes simplicity).
    pub payload: Vec<u8>,
}

/// Split a datagram into records.
pub fn parse_records(datagram: &[u8]) -> Result<Vec<Record>, DtlsError> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 13 <= datagram.len() {
        let ct = datagram[off];
        let epoch = u16::from_be_bytes([datagram[off + 3], datagram[off + 4]]);
        let mut seq = [0u8; 8];
        seq[2..].copy_from_slice(&datagram[off + 5..off + 11]);
        let seq = u64::from_be_bytes(seq);
        let length = u16::from_be_bytes([datagram[off + 11], datagram[off + 12]]) as usize;
        let end = off
            .checked_add(13)
            .and_then(|v| v.checked_add(length))
            .ok_or(DtlsError::Malformed("record length overflow"))?;
        if end > datagram.len() {
            return Err(DtlsError::Malformed("record overruns datagram"));
        }
        out.push(Record {
            content_type: ct,
            epoch,
            seq,
            payload: datagram[off + 13..end].to_vec(),
        });
        off = end;
    }
    if off != datagram.len() {
        return Err(DtlsError::Malformed(
            "truncated trailing DTLS record header",
        ));
    }
    Ok(out)
}

/// Pack one handshake message (single fragment).
#[must_use]
pub fn pack_handshake(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let len24 = (body.len() as u32).to_be_bytes();
    let mut out = Vec::with_capacity(12 + body.len());
    out.push(msg_type);
    out.extend_from_slice(&len24[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&len24[1..]);
    out.extend_from_slice(body);
    out
}

/// Maximum single DTLS handshake message size admitted by [`HandshakeReassembler`] (64 KiB).
/// Bounds allocation against unauthenticated 24-bit `message_length` DoS packets (16 MiB).
pub const MAX_HANDSHAKE_MSG_LEN: usize = 65_536;

/// Maximum concurrent incomplete or unconsumed DTLS handshake messages retained.
pub const MAX_PENDING_HANDSHAKE_MSGS: usize = 16;

/// Maximum aggregate bytes retained across one server handshake flight (256 KiB).
const MAX_SERVER_FLIGHT_BYTES: usize = MAX_HANDSHAKE_MSG_LEN * 4;

/// Maximum consecutive `HelloVerifyRequest` cookie retries per handshake.
const MAX_HVR_RETRIES: u8 = 4;

/// Maximum PSK identity bytes so `ClientKeyExchange` always fits one DTLS plaintext record.
const MAX_PSK_IDENTITY_LEN: usize = MAX_DTLS_PLAINTEXT_LEN - 64;

struct PartialHandshake {
    mtype: u8,
    mlen: usize,
    buf: Vec<u8>,
    received: Vec<bool>,
    received_bytes: usize,
}

/// Reassembles (possibly fragmented) DTLS handshake messages with strict bounds
/// and exact byte-coverage tracking (handling out-of-order, duplicate, and
/// overlapping fragments safely without trusting unauthenticated 24-bit lengths).
#[derive(Default)]
pub struct HandshakeReassembler {
    frags: std::collections::BTreeMap<u16, PartialHandshake>,
    done: std::collections::BTreeMap<u16, (u8, Vec<u8>)>,
}

impl HandshakeReassembler {
    /// New empty reassembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one record's handshake payload.
    pub fn feed(&mut self, data: &[u8]) -> Result<(), DtlsError> {
        let mut off = 0;
        while off + 12 <= data.len() {
            let mtype = data[off];
            let mlen =
                u32::from_be_bytes([0, data[off + 1], data[off + 2], data[off + 3]]) as usize;
            let mseq = u16::from_be_bytes([data[off + 4], data[off + 5]]);
            let foff =
                u32::from_be_bytes([0, data[off + 6], data[off + 7], data[off + 8]]) as usize;
            let flen =
                u32::from_be_bytes([0, data[off + 9], data[off + 10], data[off + 11]]) as usize;
            if mlen > MAX_HANDSHAKE_MSG_LEN {
                return Err(DtlsError::Malformed(
                    "handshake message exceeds maximum size",
                ));
            }
            let end_in_data = off
                .checked_add(12)
                .and_then(|v| v.checked_add(flen))
                .ok_or(DtlsError::Malformed("handshake fragment length overflow"))?;
            if end_in_data > data.len() {
                return Err(DtlsError::Malformed("truncated handshake fragment"));
            }
            let frag = &data[off + 12..end_in_data];
            let end_in_msg = foff
                .checked_add(flen)
                .ok_or(DtlsError::Malformed("handshake fragment offset overflow"))?;
            if end_in_msg > mlen {
                return Err(DtlsError::Malformed(
                    "handshake fragment overruns declared length",
                ));
            }
            off = end_in_data;
            if self.done.contains_key(&mseq) {
                continue;
            }
            if !self.frags.contains_key(&mseq)
                && self.frags.len().saturating_add(self.done.len()) >= MAX_PENDING_HANDSHAKE_MSGS
            {
                return Err(DtlsError::Malformed("too many pending handshake messages"));
            }
            let slot = self.frags.entry(mseq).or_insert_with(|| PartialHandshake {
                mtype,
                mlen,
                buf: vec![0u8; mlen],
                received: vec![false; mlen],
                received_bytes: 0,
            });
            if slot.mtype != mtype || slot.mlen != mlen {
                return Err(DtlsError::Malformed(
                    "inconsistent handshake fragment header",
                ));
            }
            for (i, &byte) in frag.iter().enumerate() {
                let pos = foff + i;
                if slot.received[pos] {
                    if slot.buf[pos] != byte {
                        return Err(DtlsError::Malformed(
                            "conflicting overlapping handshake fragment",
                        ));
                    }
                } else {
                    slot.buf[pos] = byte;
                    slot.received[pos] = true;
                    slot.received_bytes += 1;
                }
            }
            if slot.received_bytes == mlen
                && let Some(partial) = self.frags.remove(&mseq)
            {
                self.done.insert(mseq, (partial.mtype, partial.buf));
            }
        }
        if off != data.len() {
            return Err(DtlsError::Malformed("trailing garbage in handshake record"));
        }
        Ok(())
    }

    /// Take an assembled message by sequence.
    pub fn take(&mut self, msg_seq: u16) -> Option<(u8, Vec<u8>)> {
        self.done.remove(&msg_seq)
    }

    /// Sorted list of complete message sequences.
    #[must_use]
    pub fn complete_seqs(&self) -> Vec<u16> {
        self.done.keys().copied().collect()
    }
}

fn record_nonce(iv: &[u8; 12], epoch: u16, seq: u64) -> [u8; 12] {
    let mut seq64 = [0u8; 8];
    seq64[..2].copy_from_slice(&epoch.to_be_bytes());
    seq64[2..].copy_from_slice(&seq.to_be_bytes()[2..]);
    let mut out = [0u8; 12];
    for i in 0..12 {
        out[i] = iv[i] ^ if i < 4 { 0 } else { seq64[i - 4] };
    }
    out
}

fn record_aad(epoch: u16, seq: u64, content_type: u8, plain_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes()[2..]);
    out.push(content_type);
    out.extend_from_slice(&DTLS12);
    out.extend_from_slice(&(plain_len as u16).to_be_bytes());
    out
}

/// Sans-IO ECDHE_PSK DTLS 1.2 client state machine.
pub struct DtlsClient {
    psk: Vec<u8>,
    identity: Vec<u8>,
    state: State,
    client_random: [u8; 32],
    eph_secret: [u8; 32],
    epoch0_seq: u64,
    send_seq: u64,
    c_key: [u8; 32],
    s_key: [u8; 32],
    c_iv: [u8; 12],
    s_iv: [u8; 12],
    transcript: Vec<u8>,
    outgoing: std::collections::VecDeque<Vec<u8>>,
    server_reasm: HandshakeReassembler,
    seen_server_seqs: std::collections::BTreeSet<u16>,
    server_flight_msgs: std::collections::BTreeMap<u16, (u8, Vec<u8>)>,
    server_flight_bytes: usize,
    client_msg_seq: u16,
    hvr_retries: u8,
    server_hello_done: bool,
    recv_replay_max: Option<u64>,
    recv_replay_mask: u64,
    server_hello: Option<ServerHello>,
    server_ske: Option<ServerKeyExchange>,
    master: Option<Vec<u8>>,
    expected_server_verify: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    SendClientHello,
    WaitServerFlight,
    WaitServerFinished,
    Established,
    Failed,
}

struct ServerHello {
    random: [u8; 32],
    cipher: u16,
}

struct ServerKeyExchange {
    public: [u8; 32],
}

impl DtlsClient {
    /// New client with the owner-supplied PSK and two independent 32-byte
    /// secrets from the caller's CSPRNG: the ClientHello `client_random`
    /// (public on the wire) and the `eph_secret` X25519 ephemeral private key
    /// (never leaves the client). They must be independent: reusing
    /// `client_random` as the ephemeral would expose the ECDH shared secret
    /// to any passive observer. The PSK is never logged or persisted here.
    #[must_use]
    pub fn new(psk: &[u8], client_random: [u8; 32], eph_secret: [u8; 32]) -> Option<Self> {
        Self::with_identity(psk, None, client_random, eph_secret)
    }

    /// Same as [`Self::new`] with an explicit PSK identity. `identity = None`
    /// keeps the normal TUTK AV identity. Firmware that predates the
    /// CVE-2023-6324 fix accepts any `AUTHTKN_*` identity and hashes an empty
    /// buffer for the PSK, so `psk` may be any non-empty placeholder then.
    #[must_use]
    pub fn with_identity(
        psk: &[u8],
        identity: Option<Vec<u8>>,
        client_random: [u8; 32],
        eph_secret: [u8; 32],
    ) -> Option<Self> {
        let identity = identity.unwrap_or_else(|| PSK_IDENTITY.to_vec());
        if psk.is_empty()
            || psk.len() > u16::MAX as usize
            || identity.len() > MAX_PSK_IDENTITY_LEN
            || client_random == eph_secret
            || eph_secret == [0u8; 32]
        {
            return None;
        }
        Some(Self {
            psk: psk.to_vec(),
            identity,
            state: State::SendClientHello,
            client_random,
            eph_secret,
            epoch0_seq: 0,
            send_seq: 0,
            c_key: [0; 32],
            s_key: [0; 32],
            c_iv: [0; 12],
            s_iv: [0; 12],
            transcript: Vec::new(),
            outgoing: Default::default(),
            server_reasm: HandshakeReassembler::new(),
            seen_server_seqs: std::collections::BTreeSet::new(),
            server_flight_msgs: std::collections::BTreeMap::new(),
            server_flight_bytes: 0,
            client_msg_seq: 0,
            hvr_retries: 0,
            server_hello_done: false,
            recv_replay_max: None,
            recv_replay_mask: 0,
            server_hello: None,
            server_ske: None,
            master: None,
            expected_server_verify: None,
        })
    }

    /// Whether the handshake completed.
    #[must_use]
    pub fn established(&self) -> bool {
        self.state == State::Established
    }

    /// Whether the client entered a terminal failure state.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.state == State::Failed
    }

    /// Take the next outgoing datagram, if any.
    pub fn poll_send(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    fn client_hello(&self, cookie: &[u8], message_seq: u16) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x000Au16.to_be_bytes()); // supported_groups
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
        exts.extend_from_slice(&0x000Bu16.to_be_bytes()); // ec_point_formats
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&[1, 0]);
        let mut body = Vec::with_capacity(64 + cookie.len());
        body.extend_from_slice(&DTLS12);
        body.extend_from_slice(&self.client_random);
        body.push(0); // session id: empty
        body.push(cookie.len() as u8);
        body.extend_from_slice(cookie);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&CIPHER_ECDHE_PSK_CHACHA20_POLY1305.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // compression: null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        pack_handshake(HT_CLIENT_HELLO, message_seq, &body)
    }

    fn send_client_hello(&mut self, cookie: &[u8]) {
        let mseq = self.client_msg_seq;
        self.client_msg_seq = self.client_msg_seq.wrapping_add(1);
        let msg = self.client_hello(cookie, mseq);
        self.transcript.clear();
        self.transcript.extend_from_slice(&msg);
        let rec = pack_record(CT_HANDSHAKE, 0, self.epoch0_seq, &msg);
        self.epoch0_seq += 1;
        self.outgoing.push_back(rec);
        self.state = State::WaitServerFlight;
    }

    /// Kick off the handshake (queues the first ClientHello).
    pub fn start(&mut self) {
        if self.state == State::SendClientHello {
            self.send_client_hello(&[]);
        }
    }

    fn encrypt(&mut self, content_type: u8, plain: &[u8]) -> Result<Vec<u8>, DtlsError> {
        if self.send_seq > MAX_DTLS_SEQ {
            self.state = State::Failed;
            return Err(DtlsError::Malformed("DTLS sequence number exhausted"));
        }
        if plain.len() > MAX_DTLS_PLAINTEXT_LEN {
            return Err(DtlsError::Malformed("plaintext exceeds DTLS record limit"));
        }
        let nonce = record_nonce(&self.c_iv, 1, self.send_seq);
        let aad = record_aad(1, self.send_seq, content_type, plain.len());
        let (ct, tag) = aead_encrypt(&self.c_key, &nonce, &aad, plain);
        let mut sealed = ct;
        sealed.extend_from_slice(&tag);
        let rec = pack_record(content_type, 1, self.send_seq, &sealed);
        self.send_seq += 1;
        Ok(rec)
    }

    fn check_replay(&self, seq: u64) -> Result<(), DtlsError> {
        if let Some(max_seq) = self.recv_replay_max
            && seq <= max_seq
        {
            let diff = max_seq - seq;
            if diff >= 64 || (self.recv_replay_mask & (1u64 << diff)) != 0 {
                return Err(DtlsError::Malformed("replayed or stale DTLS record"));
            }
        }
        Ok(())
    }

    fn record_replay(&mut self, seq: u64) {
        match self.recv_replay_max {
            None => {
                self.recv_replay_max = Some(seq);
                self.recv_replay_mask = 1;
            }
            Some(max_seq) if seq > max_seq => {
                let shift = seq - max_seq;
                if shift >= 64 {
                    self.recv_replay_mask = 1;
                } else {
                    self.recv_replay_mask = (self.recv_replay_mask << shift) | 1;
                }
                self.recv_replay_max = Some(seq);
            }
            Some(max_seq) => {
                let diff = max_seq - seq;
                if diff < 64 {
                    self.recv_replay_mask |= 1u64 << diff;
                }
            }
        }
    }

    fn decrypt_checked(
        &mut self,
        content_type: u8,
        seq: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, DtlsError> {
        self.check_replay(seq)?;
        let plain = self.decrypt(content_type, seq, payload)?;
        self.record_replay(seq);
        Ok(plain)
    }

    fn decrypt(&self, content_type: u8, seq: u64, payload: &[u8]) -> Result<Vec<u8>, DtlsError> {
        if payload.len() < 16 {
            return Err(DtlsError::Malformed("ciphertext shorter than tag"));
        }
        let (ct, tag) = payload.split_at(payload.len() - 16);
        let nonce = record_nonce(&self.s_iv, 1, seq);
        let aad = record_aad(1, seq, content_type, ct.len());
        let mut t = [0u8; 16];
        t.copy_from_slice(tag);
        aead_decrypt(&self.s_key, &nonce, &aad, ct, &t)
            .ok_or(DtlsError::Malformed("record AEAD open failed"))
    }

    fn parse_server_hello(body: &[u8]) -> Result<ServerHello, DtlsError> {
        if body.len() < 38 {
            return Err(DtlsError::Malformed("ServerHello too short"));
        }
        if body[0..2] != DTLS12 {
            return Err(DtlsError::Unsupported("server version"));
        }
        let mut random = [0u8; 32];
        random.copy_from_slice(&body[2..34]);
        let sid_len = body[34] as usize;
        let p = 35 + sid_len;
        if body.len() < p + 3 {
            return Err(DtlsError::Malformed(
                "ServerHello truncated after session id",
            ));
        }
        let cipher = u16::from_be_bytes([body[p], body[p + 1]]);
        if body[p + 2] != 0 {
            return Err(DtlsError::Unsupported("non-null compression"));
        }
        Ok(ServerHello { random, cipher })
    }

    fn parse_server_key_exchange(body: &[u8]) -> Result<ServerKeyExchange, DtlsError> {
        // ECDHE_PSK (RFC 5489 §2): psk_identity_hint<0..2^16-1> then ECDH params.
        let parse_hint_first = |b: &[u8]| -> Result<[u8; 32], DtlsError> {
            if b.len() < 2 {
                return Err(DtlsError::Malformed("SKE too short"));
            }
            let hint_len = u16::from_be_bytes([b[0], b[1]]) as usize;
            let p = 2 + hint_len;
            if b.len() < p + 4 {
                return Err(DtlsError::Malformed("SKE truncated"));
            }
            if b[p] != 3 {
                return Err(DtlsError::Unsupported("curve type"));
            }
            let curve = u16::from_be_bytes([b[p + 1], b[p + 2]]);
            if curve != GROUP_X25519 {
                return Err(DtlsError::Unsupported("curve"));
            }
            let plen = b[p + 3] as usize;
            if b.len() < p + 4 + plen || plen != 32 {
                return Err(DtlsError::Malformed("SKE bad point"));
            }
            let mut public = [0u8; 32];
            public.copy_from_slice(&b[p + 4..p + 4 + 32]);
            Ok(public)
        };
        let parse_params_first = |b: &[u8]| -> Result<[u8; 32], DtlsError> {
            if b.len() < 4 + 32 {
                return Err(DtlsError::Malformed("SKE too short"));
            }
            if b[0] != 3 {
                return Err(DtlsError::Unsupported("curve type"));
            }
            let curve = u16::from_be_bytes([b[1], b[2]]);
            if curve != GROUP_X25519 {
                return Err(DtlsError::Unsupported("curve"));
            }
            let plen = b[3] as usize;
            if b.len() < 4 + plen + 2 || plen != 32 {
                return Err(DtlsError::Malformed("SKE bad point"));
            }
            let mut public = [0u8; 32];
            public.copy_from_slice(&b[4..4 + 32]);
            Ok(public)
        };
        let public = parse_hint_first(body).or_else(|_| parse_params_first(body))?;
        Ok(ServerKeyExchange { public })
    }

    /// Feed one received datagram. Drives the state machine; outgoing records
    /// appear via [`poll_send`].
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> Result<(), DtlsError> {
        match self.state {
            State::Failed | State::Established => return Ok(()),
            _ => {}
        }
        let records = parse_records(datagram)?;
        match self.state {
            State::WaitServerFlight => self.handle_server_flight(records),
            State::WaitServerFinished => self.handle_server_finished(records),
            _ => Ok(()),
        }
    }

    fn handle_server_flight(&mut self, records: Vec<Record>) -> Result<(), DtlsError> {
        for rec in records {
            if rec.content_type == CT_ALERT {
                if rec.payload.len() >= 2 {
                    if rec.payload[0] == 2 {
                        self.state = State::Failed;
                    }
                    return Err(DtlsError::Alert(rec.payload[0], rec.payload[1]));
                }
                return Err(DtlsError::Malformed("alert"));
            }
            if rec.content_type != CT_HANDSHAKE || rec.epoch != 0 {
                continue;
            }
            self.server_reasm.feed(&rec.payload)?;
            for mseq in self.server_reasm.complete_seqs() {
                if self.seen_server_seqs.contains(&mseq) {
                    self.server_reasm.take(mseq);
                    continue;
                }
                let (mtype, body) = match self.server_reasm.take(mseq) {
                    Some(v) => v,
                    None => continue,
                };
                if mtype == HT_HELLO_VERIFY_REQUEST {
                    if !self.server_flight_msgs.is_empty() {
                        return Err(DtlsError::Malformed(
                            "unexpected HelloVerifyRequest after server flight started",
                        ));
                    }
                    if self.hvr_retries >= MAX_HVR_RETRIES {
                        self.state = State::Failed;
                        return Err(DtlsError::Malformed("too many HelloVerifyRequest messages"));
                    }
                    if self.epoch0_seq > MAX_DTLS_SEQ {
                        self.state = State::Failed;
                        return Err(DtlsError::Malformed("DTLS epoch-0 sequence exhausted"));
                    }
                    if body.len() < 3 {
                        return Err(DtlsError::Malformed("HelloVerifyRequest"));
                    }
                    let clen = body[2] as usize;
                    if body.len() != 3 + clen {
                        return Err(DtlsError::Malformed("HelloVerifyRequest cookie"));
                    }
                    let cookie = body[3..3 + clen].to_vec();
                    self.hvr_retries += 1;
                    self.server_reasm = HandshakeReassembler::new();
                    self.seen_server_seqs.clear();
                    self.server_flight_msgs.clear();
                    self.server_flight_bytes = 0;
                    self.server_hello_done = false;
                    self.transcript.clear();
                    self.send_client_hello(&cookie);
                    return Ok(());
                }
                if self.server_flight_msgs.len() >= MAX_PENDING_HANDSHAKE_MSGS
                    || self.seen_server_seqs.len() >= MAX_PENDING_HANDSHAKE_MSGS
                    || self
                        .server_flight_bytes
                        .checked_add(body.len())
                        .is_none_or(|n| n > MAX_SERVER_FLIGHT_BYTES)
                {
                    self.state = State::Failed;
                    return Err(DtlsError::Malformed(
                        "server handshake flight exceeds limits",
                    ));
                }
                match mtype {
                    HT_CLIENT_HELLO => {
                        return Err(DtlsError::Malformed("unexpected ClientHello from server"));
                    }
                    HT_SERVER_HELLO => {
                        if self.server_hello.is_some() {
                            return Err(DtlsError::Malformed("duplicate ServerHello"));
                        }
                        self.server_hello = Some(Self::parse_server_hello(&body)?);
                    }
                    HT_SERVER_KEY_EXCHANGE => {
                        if self.server_ske.is_some() {
                            return Err(DtlsError::Malformed("duplicate ServerKeyExchange"));
                        }
                        self.server_ske = Some(Self::parse_server_key_exchange(&body)?);
                    }
                    HT_SERVER_HELLO_DONE => {
                        if !body.is_empty() {
                            return Err(DtlsError::Malformed("non-empty ServerHelloDone"));
                        }
                        if self.server_hello_done {
                            return Err(DtlsError::Malformed("duplicate ServerHelloDone"));
                        }
                        self.server_hello_done = true;
                    }
                    _ => {}
                }
                self.seen_server_seqs.insert(mseq);
                self.server_flight_bytes += body.len();
                self.server_flight_msgs.insert(mseq, (mtype, body));
                if self.server_hello_done
                    && self.server_hello.is_some()
                    && self.server_ske.is_some()
                {
                    let ordered = std::mem::take(&mut self.server_flight_msgs);
                    self.server_flight_bytes = 0;
                    for (seq, (ht, msg_body)) in ordered {
                        self.transcript
                            .extend_from_slice(&pack_handshake(ht, seq, &msg_body));
                    }
                    return self.finish_client_side();
                }
            }
        }
        Ok(())
    }

    fn finish_client_side(&mut self) -> Result<(), DtlsError> {
        let sh = match &self.server_hello {
            Some(v) => v,
            None => return Err(DtlsError::Malformed("no ServerHello in flight")),
        };
        let ske = match &self.server_ske {
            Some(v) => v,
            None => return Err(DtlsError::Malformed("no ServerKeyExchange in flight")),
        };
        if sh.cipher != CIPHER_ECDHE_PSK_CHACHA20_POLY1305 {
            self.state = State::Failed;
            return Err(DtlsError::Unsupported("cipher"));
        }
        if self.epoch0_seq > MAX_DTLS_SEQ - 2 {
            self.state = State::Failed;
            return Err(DtlsError::Malformed("DTLS epoch-0 sequence exhausted"));
        }
        let shared = x25519(&self.eph_secret, &ske.public);
        // RFC 7748 §6.1: abort if X25519 produces the all-zero shared secret
        // (low-order peer public key destroys forward secrecy).
        if shared.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            self.state = State::Failed;
            return Err(DtlsError::Malformed("low-order X25519 peer public key"));
        }
        let mut premaster = Vec::with_capacity(4 + shared.len() + self.psk.len());
        premaster.extend_from_slice(&(shared.len() as u16).to_be_bytes());
        premaster.extend_from_slice(&shared);
        premaster.extend_from_slice(&(self.psk.len() as u16).to_be_bytes());
        premaster.extend_from_slice(&self.psk);
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&self.client_random);
        seed.extend_from_slice(&sh.random);
        let master = prf(&premaster, b"master secret", &seed, 48);
        let mut kseed = Vec::with_capacity(64);
        kseed.extend_from_slice(&sh.random);
        kseed.extend_from_slice(&self.client_random);
        let kb = prf(&master, b"key expansion", &kseed, 88);
        self.c_key.copy_from_slice(&kb[0..32]);
        self.s_key.copy_from_slice(&kb[32..64]);
        self.c_iv.copy_from_slice(&kb[64..76]);
        self.s_iv.copy_from_slice(&kb[76..88]);

        let mut cke_body = Vec::with_capacity(3 + self.identity.len() + 33);
        cke_body.extend_from_slice(&(self.identity.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(&self.identity);
        cke_body.push(32u8);
        let client_pub = x25519_base(&self.eph_secret);
        cke_body.extend_from_slice(&client_pub);
        let cke_seq = self.client_msg_seq;
        self.client_msg_seq = self.client_msg_seq.wrapping_add(1);
        let cke_msg = pack_handshake(HT_CLIENT_KEY_EXCHANGE, cke_seq, &cke_body);
        self.transcript.extend_from_slice(&cke_msg);

        let client_verify = prf(
            &master,
            b"client finished",
            &Sha256::digest(&self.transcript),
            12,
        );
        let fin_seq = self.client_msg_seq;
        self.client_msg_seq = self.client_msg_seq.wrapping_add(1);
        let fin_msg = pack_handshake(HT_FINISHED, fin_seq, &client_verify);

        let cke_rec = pack_record(CT_HANDSHAKE, 0, self.epoch0_seq, &cke_msg);
        let ccs_rec = pack_record(CT_CHANGE_CIPHER_SPEC, 0, self.epoch0_seq + 1, &[1]);
        self.epoch0_seq += 2;
        self.master = Some(master.clone());
        let fin_rec = self.encrypt(CT_HANDSHAKE, &fin_msg)?;
        self.outgoing.push_back(cke_rec);
        self.outgoing.push_back(ccs_rec);
        self.outgoing.push_back(fin_rec);
        self.transcript.extend_from_slice(&fin_msg);
        self.expected_server_verify = Some(prf(
            &master,
            b"server finished",
            &Sha256::digest(&self.transcript),
            12,
        ));
        self.server_reasm = HandshakeReassembler::new();
        self.state = State::WaitServerFinished;
        Ok(())
    }

    fn handle_server_finished(&mut self, records: Vec<Record>) -> Result<(), DtlsError> {
        for rec in records {
            match rec.content_type {
                CT_ALERT => {
                    let payload = if rec.epoch == 1 {
                        self.decrypt_checked(CT_ALERT, rec.seq, &rec.payload)?
                    } else {
                        rec.payload.clone()
                    };
                    if payload.len() >= 2 {
                        if payload[0] == 2 {
                            self.state = State::Failed;
                        }
                        return Err(DtlsError::Alert(payload[0], payload[1]));
                    }
                    return Err(DtlsError::Malformed("alert"));
                }
                CT_CHANGE_CIPHER_SPEC => {}
                CT_HANDSHAKE => {
                    if rec.epoch != 1 {
                        continue;
                    }
                    let plain = self.decrypt_checked(CT_HANDSHAKE, rec.seq, &rec.payload)?;
                    self.server_reasm.feed(&plain)?;
                    for mseq in self.server_reasm.complete_seqs() {
                        let (mtype, body) = match self.server_reasm.take(mseq) {
                            Some(v) => v,
                            None => continue,
                        };
                        if mtype != HT_FINISHED {
                            continue;
                        }
                        let expected = match &self.expected_server_verify {
                            Some(v) => v,
                            None => return Err(DtlsError::Malformed("no expected verify")),
                        };
                        let verify_ok = body.len() == expected.len()
                            && body
                                .iter()
                                .zip(expected.iter())
                                .fold(0u8, |acc, (&a, &b)| acc | (a ^ b))
                                == 0;
                        if !verify_ok {
                            self.state = State::Failed;
                            return Err(DtlsError::VerifyMismatch);
                        }
                        self.state = State::Established;
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Queue one application-data datagram (post-handshake).
    pub fn send_appdata(&mut self, data: &[u8]) -> Result<(), DtlsError> {
        if !self.established() {
            return Err(DtlsError::Malformed("handshake not complete"));
        }
        let rec = self.encrypt(CT_APPLICATION_DATA, data)?;
        self.outgoing.push_back(rec);
        Ok(())
    }

    /// Decrypt one application-data datagram (post-handshake).
    ///
    /// Enforces RFC 6347 §4.1.2.6 64-bit sliding anti-replay window over
    /// epoch-1 records and ignores unauthenticated epoch-0 alerts.
    pub fn recv_appdata(&mut self, datagram: &[u8]) -> Result<Vec<u8>, DtlsError> {
        if !self.established() {
            return Err(DtlsError::Malformed("handshake not complete"));
        }
        let mut app = Vec::new();
        for rec in parse_records(datagram)? {
            match rec.content_type {
                CT_APPLICATION_DATA if rec.epoch == 1 => {
                    match self.decrypt_checked(CT_APPLICATION_DATA, rec.seq, &rec.payload) {
                        Ok(plain) => app.extend_from_slice(&plain),
                        Err(e) => {
                            // RFC 6347 §4.1.2.7: if an earlier record in this coalesced datagram
                            // already authenticated and advanced the replay window, preserve its
                            // plaintext and discard the invalid trailing record rather than losing
                            // already-consumed authenticated data.
                            if app.is_empty() {
                                return Err(e);
                            }
                        }
                    }
                }
                // Once established, ignore unauthenticated epoch-0 alerts (RFC 6347 §4.1.2.7).
                CT_ALERT if rec.epoch == 1 => {
                    let payload = match self.decrypt_checked(CT_ALERT, rec.seq, &rec.payload) {
                        Ok(p) => p,
                        Err(e) => {
                            if app.is_empty() {
                                return Err(e);
                            }
                            continue;
                        }
                    };
                    if payload.len() >= 2 {
                        if payload[0] == 2 || (payload[0] == 1 && payload[1] == 0) {
                            self.state = State::Failed;
                        }
                        if app.is_empty() {
                            return Err(DtlsError::Alert(payload[0], payload[1]));
                        }
                        break;
                    }
                    if app.is_empty() {
                        return Err(DtlsError::Malformed("alert"));
                    }
                }
                _ => {}
            }
        }
        Ok(app)
    }

    /// Queue a close_notify alert.
    pub fn close(&mut self) {
        if self.established()
            && let Ok(rec) = self.encrypt(CT_ALERT, &[1, 0])
        {
            self.outgoing.push_back(rec);
        }
    }
}

#[cfg(test)]
mod reassembler_tests {
    use super::*;

    fn frag_packet(mtype: u8, mlen: usize, mseq: u16, foff: usize, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + payload.len());
        out.push(mtype);
        out.extend_from_slice(&mlen.to_be_bytes()[5..]);
        out.extend_from_slice(&mseq.to_be_bytes());
        out.extend_from_slice(&foff.to_be_bytes()[5..]);
        out.extend_from_slice(&payload.len().to_be_bytes()[5..]);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn refuses_oversized_declared_handshake_length() {
        let mut r = HandshakeReassembler::new();
        let pkt = frag_packet(HT_SERVER_HELLO, MAX_HANDSHAKE_MSG_LEN + 1, 0, 0, b"abcd");
        assert!(matches!(r.feed(&pkt), Err(DtlsError::Malformed(_))));
        let dos = frag_packet(HT_SERVER_HELLO, 0x00FF_FFFF, 0, 0, b"x");
        assert!(matches!(r.feed(&dos), Err(DtlsError::Malformed(_))));
    }

    #[test]
    fn refuses_excessive_pending_handshake_messages() {
        let mut r = HandshakeReassembler::new();
        for seq in 0..MAX_PENDING_HANDSHAKE_MSGS as u16 {
            let pkt = frag_packet(HT_SERVER_HELLO, 8, seq, 0, b"1234");
            assert!(r.feed(&pkt).is_ok());
        }
        let extra = frag_packet(
            HT_SERVER_HELLO,
            8,
            MAX_PENDING_HANDSHAKE_MSGS as u16,
            0,
            b"1234",
        );
        assert!(matches!(r.feed(&extra), Err(DtlsError::Malformed(_))));
    }

    #[test]
    fn overlapping_fragments_do_not_falsely_complete_or_overwrite_with_zeros() {
        let mut r = HandshakeReassembler::new();
        let f1 = frag_packet(HT_SERVER_HELLO, 8, 1, 0, b"ABCD");
        let f2 = frag_packet(HT_SERVER_HELLO, 8, 1, 2, b"CDEF");
        assert!(r.feed(&f1).is_ok());
        assert!(r.feed(&f2).is_ok());
        // Bytes [6..8] are still missing even though 4 + 4 == 8!
        assert!(r.complete_seqs().is_empty());
        assert!(r.take(1).is_none());

        // Sending the remaining tail completes the message with exact bytes.
        let f3 = frag_packet(HT_SERVER_HELLO, 8, 1, 6, b"GH");
        assert!(r.feed(&f3).is_ok());
        assert_eq!(r.take(1), Some((HT_SERVER_HELLO, b"ABCDEFGH".to_vec())));
    }

    #[test]
    fn conflicting_overlapping_fragment_is_refused() {
        let mut r = HandshakeReassembler::new();
        let f1 = frag_packet(HT_SERVER_HELLO, 8, 2, 0, b"ABCD");
        let bad = frag_packet(HT_SERVER_HELLO, 8, 2, 2, b"XXEF");
        assert!(r.feed(&f1).is_ok());
        assert!(matches!(r.feed(&bad), Err(DtlsError::Malformed(_))));
    }

    #[test]
    fn out_of_order_and_duplicate_fragments_reassemble_cleanly() {
        let mut r = HandshakeReassembler::new();
        let tail = frag_packet(HT_SERVER_HELLO, 6, 3, 3, b"DEF");
        let head = frag_packet(HT_SERVER_HELLO, 6, 3, 0, b"ABC");
        assert!(r.feed(&tail).is_ok());
        assert!(r.feed(&tail).is_ok());
        assert!(r.complete_seqs().is_empty());
        assert!(r.feed(&head).is_ok());
        assert_eq!(r.take(3), Some((HT_SERVER_HELLO, b"ABCDEF".to_vec())));
    }

    fn build_server_hello(server_random: &[u8; 32]) -> Vec<u8> {
        let mut body = Vec::with_capacity(38);
        body.extend_from_slice(&DTLS12);
        body.extend_from_slice(server_random);
        body.push(0); // empty session id
        body.extend_from_slice(&CIPHER_ECDHE_PSK_CHACHA20_POLY1305.to_be_bytes());
        body.push(0); // null compression
        body
    }

    fn build_server_ske(server_pub: &[u8; 32]) -> Vec<u8> {
        let mut body = Vec::with_capacity(38);
        body.extend_from_slice(&0u16.to_be_bytes()); // empty psk_identity_hint
        body.push(3); // named_curve
        body.extend_from_slice(&GROUP_X25519.to_be_bytes());
        body.push(32);
        body.extend_from_slice(server_pub);
        body
    }

    #[test]
    fn with_identity_refuses_reused_random_zero_secret_and_empty_psk() {
        assert!(DtlsClient::new(b"psk", [0x11; 32], [0x11; 32]).is_none());
        assert!(DtlsClient::new(b"psk", [0x11; 32], [0x00; 32]).is_none());
        assert!(DtlsClient::new(b"", [0x11; 32], [0x22; 32]).is_none());
        assert!(DtlsClient::new(b"psk", [0x11; 32], [0x22; 32]).is_some());
    }

    #[test]
    fn parse_records_refuses_truncated_trailing_header() {
        assert!(matches!(
            parse_records(&[0x16, 0xFE, 0xFD, 0, 0]),
            Err(DtlsError::Malformed(_))
        ));
    }

    #[test]
    fn low_order_x25519_peer_key_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let mut client =
            DtlsClient::new(b"test-psk", [0x11; 32], [0x22; 32]).ok_or("valid dtls client")?;
        client.start();
        let _ = client.poll_send();

        let sh = pack_handshake(HT_SERVER_HELLO, 0, &build_server_hello(&[0x33; 32]));
        let ske = pack_handshake(HT_SERVER_KEY_EXCHANGE, 1, &build_server_ske(&[0x00; 32]));
        let shd = pack_handshake(HT_SERVER_HELLO_DONE, 2, &[]);

        let mut flight = Vec::new();
        flight.extend_from_slice(&pack_record(CT_HANDSHAKE, 0, 0, &sh));
        flight.extend_from_slice(&pack_record(CT_HANDSHAKE, 0, 1, &ske));
        flight.extend_from_slice(&pack_record(CT_HANDSHAKE, 0, 2, &shd));

        let err = client.feed_datagram(&flight);
        assert_eq!(
            err,
            Err(DtlsError::Malformed("low-order X25519 peer public key"))
        );
        assert_eq!(client.state, State::Failed);
        Ok(())
    }

    #[test]
    fn multi_datagram_fragmented_handshake_replay_window_and_unauth_alert_hardening()
    -> Result<(), Box<dyn std::error::Error>> {
        let psk = b"owner-test-psk-32-bytes-01234567";
        let client_random = [0x11; 32];
        let client_secret = [0x22; 32];
        let server_random = [0x33; 32];
        let server_secret = [0x44; 32];
        let server_pub = x25519_base(&server_secret);

        let mut client =
            DtlsClient::new(psk, client_random, client_secret).ok_or("valid dtls client")?;
        client.start();
        let ch_rec = client.poll_send().ok_or("ClientHello queued")?;
        let ch_parsed = parse_records(&ch_rec)?;
        let ch_msg = ch_parsed[0].payload.clone();

        // Deliver ServerKeyExchange (mseq=1) BEFORE fragmented ServerHello (mseq=0)
        // across separate datagrams, plus a retransmitted ServerHello, to prove
        // persistent reassembly, deduplication, and RFC 6347 message_seq transcript order.
        let sh_body = build_server_hello(&server_random);
        let sh_frag1 = frag_packet(HT_SERVER_HELLO, sh_body.len(), 0, 0, &sh_body[..16]);
        let sh_frag2 = frag_packet(HT_SERVER_HELLO, sh_body.len(), 0, 16, &sh_body[16..]);
        let ske_body = build_server_ske(&server_pub);
        let ske_msg = pack_handshake(HT_SERVER_KEY_EXCHANGE, 1, &ske_body);
        let shd_msg = pack_handshake(HT_SERVER_HELLO_DONE, 2, &[]);

        client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 0, &ske_msg))?;
        client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 1, &sh_frag1))?;
        client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 2, &sh_frag2))?;
        // Duplicate retransmitted ServerHello in another datagram must NOT corrupt transcript!
        client.feed_datagram(&pack_record(
            CT_HANDSHAKE,
            0,
            3,
            &pack_handshake(HT_SERVER_HELLO, 0, &sh_body),
        ))?;
        client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 4, &shd_msg))?;

        // Drain client flight: CKE, CCS, encrypted ClientFinished.
        let cke_rec = client.poll_send().ok_or("CKE queued")?;
        let _ccs_rec = client.poll_send().ok_or("CCS queued")?;
        let cfin_rec = client.poll_send().ok_or("ClientFinished queued")?;
        let cke_msg = parse_records(&cke_rec)?[0].payload.clone();

        // Server-side key derivation matching RFC 5489 / RFC 5246.
        let shared = x25519(&server_secret, &x25519_base(&client_secret));
        let mut premaster = Vec::new();
        premaster.extend_from_slice(&(shared.len() as u16).to_be_bytes());
        premaster.extend_from_slice(&shared);
        premaster.extend_from_slice(&(psk.len() as u16).to_be_bytes());
        premaster.extend_from_slice(psk);
        let mut seed = Vec::new();
        seed.extend_from_slice(&client_random);
        seed.extend_from_slice(&server_random);
        let master = prf(&premaster, b"master secret", &seed, 48);
        let mut kseed = Vec::new();
        kseed.extend_from_slice(&server_random);
        kseed.extend_from_slice(&client_random);
        let kb = prf(&master, b"key expansion", &kseed, 88);
        let mut s_key = [0u8; 32];
        let mut s_iv = [0u8; 12];
        s_key.copy_from_slice(&kb[32..64]);
        s_iv.copy_from_slice(&kb[76..88]);

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_msg);
        transcript.extend_from_slice(&pack_handshake(HT_SERVER_HELLO, 0, &sh_body));
        transcript.extend_from_slice(&ske_msg);
        transcript.extend_from_slice(&shd_msg);
        transcript.extend_from_slice(&cke_msg);
        let client_verify = prf(
            &master,
            b"client finished",
            &Sha256::digest(&transcript),
            12,
        );
        let cfin_msg = pack_handshake(HT_FINISHED, 2, &client_verify);
        assert!(!cfin_rec.is_empty());
        transcript.extend_from_slice(&cfin_msg);
        let server_verify = prf(
            &master,
            b"server finished",
            &Sha256::digest(&transcript),
            12,
        );
        let sfin_msg = pack_handshake(HT_FINISHED, 3, &server_verify);

        let seal_server = |ct_type: u8, seq: u64, plain: &[u8]| -> Vec<u8> {
            let nonce = record_nonce(&s_iv, 1, seq);
            let aad = record_aad(1, seq, ct_type, plain.len());
            let (ct, tag) = aead_encrypt(&s_key, &nonce, &aad, plain);
            let mut body = ct;
            body.extend_from_slice(&tag);
            pack_record(ct_type, 1, seq, &body)
        };

        client.feed_datagram(&seal_server(CT_HANDSHAKE, 0, &sfin_msg))?;
        assert!(client.established());

        // 1. Valid application data seq=1 accepted; exact replay rejected.
        let app1 = seal_server(CT_APPLICATION_DATA, 1, b"frame-1");
        assert_eq!(client.recv_appdata(&app1)?, b"frame-1");
        assert_eq!(
            client.recv_appdata(&app1),
            Err(DtlsError::Malformed("replayed or stale DTLS record"))
        );

        // 2. Out-of-order seq=3 then seq=2 accepted; replay of seq=2 rejected.
        let app3 = seal_server(CT_APPLICATION_DATA, 3, b"frame-3");
        let app2 = seal_server(CT_APPLICATION_DATA, 2, b"frame-2");
        assert_eq!(client.recv_appdata(&app3)?, b"frame-3");
        assert_eq!(client.recv_appdata(&app2)?, b"frame-2");
        assert_eq!(
            client.recv_appdata(&app2),
            Err(DtlsError::Malformed("replayed or stale DTLS record"))
        );

        // 3. Forged packet at seq=1000 fails AEAD and MUST NOT poison replay window!
        let mut forged = seal_server(CT_APPLICATION_DATA, 1000, b"forged");
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        assert!(client.recv_appdata(&forged).is_err());
        let app4 = seal_server(CT_APPLICATION_DATA, 4, b"frame-4");
        assert_eq!(client.recv_appdata(&app4)?, b"frame-4");

        // 4. Unauthenticated epoch-0 alert post-handshake MUST be ignored!
        let fake_alert = pack_record(CT_ALERT, 0, 99, &[2, 40]);
        assert!(client.recv_appdata(&fake_alert)?.is_empty());
        assert!(client.established());

        // 5. Oversized plaintext and exhausted 48-bit sequence number fail closed.
        let too_big = vec![0u8; MAX_DTLS_PLAINTEXT_LEN + 1];
        assert!(client.send_appdata(&too_big).is_err());
        client.send_seq = MAX_DTLS_SEQ + 1;
        assert!(client.send_appdata(b"x").is_err());
        assert!(!client.established());
        Ok(())
    }

    #[test]
    fn bounds_unauthenticated_server_flight_hvr_loop_and_psk_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        // Oversized PSK identity that would overflow a single DTLS plaintext record is refused.
        assert!(
            DtlsClient::with_identity(
                b"psk",
                Some(vec![b'a'; MAX_PSK_IDENTITY_LEN + 1]),
                [0x11; 32],
                [0x22; 32],
            )
            .is_none()
        );

        // Unauthenticated flood of unknown handshake messages in WaitServerFlight fails closed.
        let mut client =
            DtlsClient::new(b"test-psk", [0x11; 32], [0x22; 32]).ok_or("valid dtls client")?;
        client.start();
        let _ = client.poll_send();
        for seq in 0..MAX_PENDING_HANDSHAKE_MSGS as u16 {
            let msg = pack_handshake(99, seq, b"pad");
            client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, u64::from(seq), &msg))?;
        }
        let overflow = pack_handshake(99, MAX_PENDING_HANDSHAKE_MSGS as u16, b"pad");
        assert_eq!(
            client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 99, &overflow)),
            Err(DtlsError::Malformed(
                "server handshake flight exceeds limits"
            ))
        );
        assert_eq!(client.state, State::Failed);

        // HelloVerifyRequest with trailing garbage is refused, and repeated HVRs are capped.
        let mut hvr_client =
            DtlsClient::new(b"test-psk", [0x11; 32], [0x22; 32]).ok_or("valid dtls client")?;
        hvr_client.start();
        let _ = hvr_client.poll_send();
        let bad_hvr = pack_handshake(HT_HELLO_VERIFY_REQUEST, 0, &[0xFE, 0xFD, 2, 1, 2, 99]);
        assert_eq!(
            hvr_client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 0, &bad_hvr)),
            Err(DtlsError::Malformed("HelloVerifyRequest cookie"))
        );
        let good_hvr = pack_handshake(HT_HELLO_VERIFY_REQUEST, 0, &[0xFE, 0xFD, 2, 1, 2]);
        for i in 0..u64::from(MAX_HVR_RETRIES) {
            hvr_client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, i + 1, &good_hvr))?;
        }
        assert_eq!(
            hvr_client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 10, &good_hvr)),
            Err(DtlsError::Malformed("too many HelloVerifyRequest messages"))
        );
        assert_eq!(hvr_client.state, State::Failed);

        // HVR must advance client handshake message_seq (0 -> HVR -> 1) per RFC 6347 §4.2.2,
        // and reflected ClientHello / malformed ServerHello must not poison seen_server_seqs.
        let mut seq_client =
            DtlsClient::new(b"test-psk", [0x11; 32], [0x22; 32]).ok_or("valid dtls client")?;
        seq_client.start();
        let ch0 = seq_client.poll_send().ok_or("initial ClientHello")?;
        assert_eq!(u16::from_be_bytes([ch0[17], ch0[18]]), 0);
        // Reflected ClientHello at mseq=0 is rejected without poisoning seen_server_seqs[0].
        assert!(seq_client.feed_datagram(&ch0).is_err());
        assert!(!seq_client.is_failed());
        assert!(!seq_client.seen_server_seqs.contains(&0));
        // Valid HVR causes second ClientHello with message_seq == 1.
        seq_client.feed_datagram(&pack_record(CT_HANDSHAKE, 0, 1, &good_hvr))?;
        let ch1 = seq_client.poll_send().ok_or("cookie ClientHello")?;
        assert_eq!(u16::from_be_bytes([ch1[17], ch1[18]]), 1);
        Ok(())
    }
}
