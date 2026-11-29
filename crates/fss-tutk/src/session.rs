//! Sans-IO TUTK-NEW session driver: discovery → DTLS → AV login → K-command
//! auth → stream. No sockets, no threads, no clocks: the owner pumps
//! datagrams and time in, and takes datagrams and typed events out.
//!
//! Sequencing mirrors the live-proven Python reference client (LAB-2026-10-07)
//! and go2rtc: discovery seq 0→1→2→3 with ticket echo and session-port
//! adoption, login1 then login2 10 ms later, ACK after the login response and
//! every IOCTRL/channel message plus a 100 ms ticker while streaming, 1 s
//! IOCTRL retransmits until the K-response arrives, K10010 video (and audio
//! only when explicitly enabled) to start the stream.
//!
//! Bounded everything: event queue, pending frames, phase deadlines, retry
//! counters. A drop is always counted and surfaced — never silent.

use crate::av::{self, AvPacket, CHANNEL_AUDIO, FrameInfo, FrameReassembler, ReassemblyOutcome};
use crate::av_stream::{AvStreamParser, StreamMsg};
use crate::digest::Sha256;
use crate::dtls::DtlsClient;
use crate::wire::{self, CHANNEL_MAIN, CMD_KEEPALIVE, MAGIC_NEWPROTO, NewProto, ProtoError};

/// Default per-phase deadline (10 s, matching the reference client).
pub const PHASE_TIMEOUT_NS: u64 = 10_000_000_000;
/// Discovery resend interval (2 s).
pub const DISCOVERY_INTERVAL_NS: u64 = 2_000_000_000;
/// Discovery attempts before Failed.
pub const DISCOVERY_ATTEMPTS: u32 = 5;
/// IOCTRL retransmit interval while awaiting a K-response (1 s).
pub const RESEND_INTERVAL_NS: u64 = 1_000_000_000;
/// DTLS flight retransmit interval (RFC 6347; 1 s, bounded).
pub const DTLS_RESEND_INTERVAL_NS: u64 = 1_000_000_000;
/// DTLS flight retransmit cap before the phase deadline fires.
pub const DTLS_RESEND_MAX: u32 = 5;
/// Streaming ACK ticker interval (100 ms).
pub const ACK_TICKER_NS: u64 = 100_000_000;
/// Delay between login1 and login2 (10 ms, per go2rtc).
pub const LOGIN2_DELAY_NS: u64 = 10_000_000;
/// Cap on queued events awaiting the owner.
pub const EVENT_QUEUE_MAX: usize = 1024;
/// Cap on queued outbound UDP datagrams awaiting `poll_send`.
pub const OUTGOING_QUEUE_MAX: usize = 256;
/// Cap on incomplete frames held by the reassembler.
pub const PENDING_FRAMES_MAX: usize = 64;
/// Mid-stream silence budget: no datagram of ANY kind for this long while
/// streaming means the camera is gone (power loss, network drop) — the
/// session fails closed instead of streaming nothing forever.
pub const STREAM_SILENCE_TIMEOUT_NS: u64 = 10_000_000_000;

/// Codec preference list the reference client sends in K10000.
pub const DEFAULT_AUDIO_ENCODERS: [u32; 3] = [137, 138, 140];

/// Owner-supplied session configuration.
#[derive(Clone)]
pub struct SessionConfig {
    /// 20-character device UID.
    pub uid: String,
    /// Device ENR string (secret-adjacent; never logged or persisted here).
    pub enr: String,
    /// Device MAC as "AABBCCDDEEFF" or colon-separated.
    pub mac: String,
    /// Request and keep audio (privacy default: false — video only).
    pub audio: bool,
    /// Use the NUL-truncated legacy PSK derivation (interop fallback).
    pub psk_truncated: bool,
    /// Seed for the session's deterministic randomness in sans-IO tests.
    /// Production callers should also supply 256-bit OS CSPRNG bytes in
    /// [`Self::entropy`]. Never derived from device secrets.
    pub seed: u64,
    /// Optional 256-bit OS CSPRNG entropy mixed into the session's SHA-256
    /// CTR-DRBG for DTLS `client_random`, X25519 ephemeral private keys, and
    /// discovery session IDs.
    pub entropy: Option<[u8; 32]>,
    /// Known-good compatibility tuples `(model, firmware)` per plan §8.8.
    /// An unknown tuple — or a camera self-reporting a non-"normal"
    /// `cameraInfo.type` — fails closed at K-auth: quarantine event, terminal
    /// failure, and NO stream-start is ever dispatched. An empty list refuses
    /// every camera (default-deny).
    pub known_tuples: Vec<(String, String)>,
}

impl core::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionConfig")
            .field("uid", &self.uid)
            .field("enr", &"<redacted>")
            .field("mac", &self.mac)
            .field("audio", &self.audio)
            .field("psk_truncated", &self.psk_truncated)
            .field("seed", &self.seed)
            .field("entropy", &self.entropy.as_ref().map(|_| "<redacted>"))
            .field("known_tuples", &self.known_tuples)
            .finish()
    }
}

/// A reassembled access unit with receive timing and continuity context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledFrame {
    /// AV channel (`CHANNEL_I_VIDEO`/`CHANNEL_P_VIDEO`/`CHANNEL_AUDIO`).
    pub channel: u8,
    /// Camera frame number.
    pub frame_no: u32,
    /// Assembled access-unit payload (codec passthrough; never transcoded).
    pub au: Vec<u8>,
    /// Camera FRAMEINFO when the trailer validated.
    pub info: Option<FrameInfo>,
    /// Host receive time of the frame's first packet (ns).
    pub first_recv_ns: u64,
    /// Host receive time of the frame's last packet (ns).
    pub last_recv_ns: u64,
    /// Number of wire packets the frame arrived in.
    pub packets: u16,
    /// A continuity gap (frame-number jump or dropped pending frame) precedes.
    pub gap_before: bool,
}

/// Typed session outcomes for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Discovery handshake completed; session lives on the adopted port.
    DiscoveryComplete {
        /// Server-assigned session ticket.
        ticket: u16,
        /// Session id the camera echoed.
        session_id: [u8; 8],
    },
    /// DTLS 1.2 handshake finished; the channel is encrypted.
    DtlsEstablished,
    /// Camera accepted the AV login.
    LoginAccepted {
        /// Advertised capability bitfield.
        capabilities: u32,
        /// Whether intercom (two-way audio) is supported.
        two_way_audio: bool,
    },
    /// Camera refused the AV login (expiry/revocation shape).
    LoginRejected {
        /// Camera refusal code (`0x20` = expiry/revocation shape).
        response_type: u8,
    },
    /// K-command auth succeeded; raw K10003 JSON payload included.
    KAuthComplete {
        /// Raw K10003 JSON payload (the auth receipt witness).
        camera_info: String,
    },
    /// K-command auth refused (`connectionRes` verbatim).
    KAuthRejected {
        /// `connectionRes` verbatim.
        connection_res: String,
    },

    /// Unconsumed IOCTRL command received while streaming (vendor-defined).
    Ioctl {
        /// HL command id.
        cmd: u16,
        /// Raw HL payload.
        payload: Vec<u8>,
    },
    /// Camera authenticated but its (model, firmware) tuple — or a
    /// self-reported non-"normal" `cameraInfo.type` — is absent from the
    /// owner-supplied allowlist; the session fails closed BEFORE any stream
    /// request is dispatched (plan §8.8 unknown-tuple quarantine).
    KAuthQuarantined {
        /// Camera-reported model.
        model: String,
        /// Camera-reported firmware.
        firmware: String,
        /// Why the tuple was quarantined.
        detail: String,
    },
    /// K10011 received; media stream is running. The exact acceptance
    /// payload is the witness for the acquisition ledger.
    StreamStarted {
        /// Exact K10011 acceptance bytes (the ledger witness).
        payload: Vec<u8>,
    },
    /// One reassembled media frame (video always; audio only if enabled).
    Frame(AssembledFrame),
    /// Terminal failure at a named stage with a concrete reason.
    Failed {
        /// Stage where the session failed.
        stage: &'static str,
        /// Concrete failure reason.
        reason: String,
    },
}

/// Phase names for external state reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseName {
    /// Discovery handshake (seq 0..=3) in progress.
    Discovery,
    /// DTLS 1.2 handshake in progress.
    Dtls,
    /// AV login exchange in progress.
    Login,
    /// K-command challenge/response in progress.
    KAuth,
    /// K10010/K10011 stream negotiation in progress.
    StreamStart,
    /// Media streaming.
    Streaming,
    /// Session over (failure, cancellation, or close).
    Terminal,
}

/// Monotone session counters (drops are always visible here).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Reassembled video frames emitted.
    pub video_frames: u64,
    /// Audio frames dropped because the privacy gate kept audio off.
    pub audio_frames_dropped: u64,
    /// Continuity gaps observed (frame-number jumps, evictions, drops).
    pub continuity_gaps: u64,
    /// msgACK frames sent.
    pub acks_sent: u64,
    /// Incomplete frames evicted under the pending-frames bound.
    pub pending_frames_dropped: u64,
    /// Frame events dropped under the event-queue bound.
    pub events_dropped: u64,
    /// Bytes consumed by stream resync.
    pub resync_bytes: u64,
    /// Incoming `0x1502` frames dropped because their outer HMAC-SHA1 did not verify.
    pub outer_auth_dropped: u64,
}

/// Domain-separated SHA-256 CTR-DRBG for session randomness (replaces xorshift64*).
///
/// Each cryptographic purpose (`session_id`, `dtls_client_random`,
/// `dtls_x25519_secret`) draws under a distinct domain tag so exposing public
/// values such as `client_random` never reveals private key material.
struct SessionDrbg {
    key: [u8; 32],
    counter: u64,
}

impl SessionDrbg {
    fn new(seed: u64, entropy: Option<[u8; 32]>) -> Self {
        let mut h = Sha256::new();
        h.update(b"fss.tutk.drbg.init.v1");
        h.update(&seed.to_be_bytes());
        match entropy {
            Some(bytes) => {
                h.update(&[1]);
                h.update(&bytes);
            }
            None => {
                h.update(&[0]);
            }
        }
        Self {
            key: h.finish(),
            counter: 0,
        }
    }

    fn derive_block(&mut self, domain: &[u8]) -> [u8; 32] {
        self.counter = self.counter.wrapping_add(1);
        let mut h = Sha256::new();
        h.update(domain);
        h.update(&self.key);
        h.update(&self.counter.to_be_bytes());
        h.finish()
    }

    fn fill(&mut self, domain: &[u8], out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            let block = self.derive_block(domain);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Discovery,
    Dtls,
    Login,
    KAuth,
    StreamStart,
    Streaming,
    Terminal,
}

/// Sans-IO TUTK-NEW session. See module docs for the pump contract.
pub struct TutkSession {
    cfg: SessionConfig,
    proto: NewProto,
    drbg: SessionDrbg,
    phase: Phase,
    phase_deadline: u64,
    now_ns: u64,
    outgoing: std::collections::VecDeque<Vec<u8>>,
    events: std::collections::VecDeque<SessionEvent>,
    // discovery
    session_id: [u8; 8],
    ticket: u16,
    discovery_attempts: u32,
    discovery_next_ns: u64,
    discovery_seq: u16,
    // dtls
    dtls: Option<DtlsClient>,
    dtls_flight: Vec<Vec<u8>>,
    dtls_flight_next_ns: Option<u64>,
    dtls_flight_retries: u32,
    login2_due_ns: Option<u64>,
    // av state
    parser: AvStreamParser,
    reasm: FrameReassembler,
    avseq: u32,
    subchannel: u16,
    ack_flags: u16,
    rx_seq_start: u16,
    rx_seq_end: u16,
    rx_seq_init: bool,
    rx_seq_seen: bool,
    ack_ticker_next_ns: Option<u64>,
    resend_frame: Option<Vec<u8>>,
    resend_next_ns: Option<u64>,
    audio_started: bool,
    // per-packet frame timing + continuity
    pkt_times: std::collections::BTreeMap<(u8, u32), (u64, u64, u16)>, // (first,last,count)
    last_recv_ns: Option<u64>,
    last_frame_no: Option<u32>,
    last_audio_frame_no: Option<u32>,
    gap_pending: bool,
    audio_gap_pending: bool,
    stats: SessionStats,
}

impl TutkSession {
    /// New session; queues the first discovery request immediately.
    #[must_use]
    pub fn new(cfg: SessionConfig) -> Option<Self> {
        let proto = NewProto::new(&cfg.uid, &cfg.enr, &cfg.mac)?;
        let mut drbg = SessionDrbg::new(cfg.seed, cfg.entropy);
        let mut r2 = [0u8; 2];
        drbg.fill(b"fss.tutk.drbg.session_id.v1", &mut r2);
        let session_id = wire::new_session_id(r2);
        let mut s = Self {
            cfg,
            proto,
            drbg,
            phase: Phase::Discovery,
            phase_deadline: 0,
            now_ns: 0,
            outgoing: Default::default(),
            events: Default::default(),
            session_id,
            ticket: 0,
            discovery_attempts: 0,
            discovery_next_ns: 0,
            discovery_seq: 0,
            dtls: None,
            dtls_flight: Vec::new(),
            dtls_flight_next_ns: None,
            dtls_flight_retries: 0,
            login2_due_ns: None,
            parser: AvStreamParser::new(),
            reasm: FrameReassembler::new(),
            avseq: 0,
            subchannel: 0,
            ack_flags: 0,
            rx_seq_start: 0,
            rx_seq_end: 0,
            rx_seq_init: false,
            rx_seq_seen: false,
            ack_ticker_next_ns: None,
            resend_frame: None,
            resend_next_ns: None,
            audio_started: false,
            pkt_times: Default::default(),
            last_frame_no: None,
            last_audio_frame_no: None,
            last_recv_ns: None,
            gap_pending: false,
            audio_gap_pending: false,
            stats: SessionStats::default(),
        };
        let pkt = s.proto.build_discovery(0, 0, &s.session_id).ok()?;
        s.outgoing.push_back(pkt.to_vec());
        s.discovery_attempts = 1;
        s.discovery_next_ns = DISCOVERY_INTERVAL_NS;
        s.phase_deadline = DISCOVERY_INTERVAL_NS * (DISCOVERY_ATTEMPTS as u64 + 1);
        Some(s)
    }

    /// Current phase name for state reporting.
    #[must_use]
    pub fn phase(&self) -> PhaseName {
        match self.phase {
            Phase::Discovery => PhaseName::Discovery,
            Phase::Dtls => PhaseName::Dtls,
            Phase::Login => PhaseName::Login,
            Phase::KAuth => PhaseName::KAuth,
            Phase::StreamStart => PhaseName::StreamStart,
            Phase::Streaming => PhaseName::Streaming,
            Phase::Terminal => PhaseName::Terminal,
        }
    }

    /// Monotone counters (drops always visible).
    #[must_use]
    pub fn stats(&self) -> SessionStats {
        self.stats
    }

    /// Session id chosen at construction (echoed by the camera).
    #[must_use]
    pub fn session_id(&self) -> [u8; 8] {
        self.session_id
    }

    /// Take the next datagram to send, if any.
    pub fn poll_send(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    /// Take the next typed event, if any.
    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        self.events.pop_front()
    }

    /// Drive timers: discovery resends, DTLS/login/K deadlines, IOCTRL
    /// retransmits, the 100 ms ACK ticker. Call at least every 10 ms.
    pub fn advance(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
        if self.phase == Phase::Terminal {
            return;
        }
        match self.phase {
            Phase::Discovery => {
                if self.discovery_seq == 0 && now_ns >= self.discovery_next_ns {
                    if self.discovery_attempts >= DISCOVERY_ATTEMPTS {
                        self.fail("discovery", "camera did not answer seq=0");
                        return;
                    }
                    if let Ok(pkt) = self.proto.build_discovery(0, 0, &self.session_id) {
                        self.push_outgoing(pkt.to_vec());
                    }
                    self.discovery_attempts += 1;
                    self.discovery_next_ns = now_ns.saturating_add(DISCOVERY_INTERVAL_NS);
                }
                if now_ns >= self.phase_deadline {
                    self.fail("discovery", "handshake deadline exceeded");
                }
            }
            Phase::Dtls | Phase::Login | Phase::KAuth | Phase::StreamStart => {
                if now_ns >= self.phase_deadline {
                    let stage = match self.phase {
                        Phase::Dtls => "dtls",
                        Phase::Login => "login",
                        Phase::KAuth => "kauth",
                        _ => "stream-start",
                    };
                    self.fail(stage, "phase deadline exceeded");
                    return;
                }
                if self.phase == Phase::Dtls
                    && let (Some(next), false) =
                        (self.dtls_flight_next_ns, self.dtls_flight.is_empty())
                    && now_ns >= next
                {
                    if self.dtls_flight_retries >= DTLS_RESEND_MAX {
                        self.fail("dtls", "flight retransmit budget exhausted");
                        return;
                    }
                    let (ticket, sid) = (self.ticket, self.session_id);
                    for dgram in self.dtls_flight.clone() {
                        if let Ok(wrapped) =
                            self.proto.try_wrap_dtls(&dgram, ticket, &sid, CHANNEL_MAIN)
                        {
                            self.push_outgoing(wrapped);
                        }
                    }
                    self.dtls_flight_retries += 1;
                    self.dtls_flight_next_ns = Some(now_ns.saturating_add(DTLS_RESEND_INTERVAL_NS));
                }
                if let Some(due) = self.login2_due_ns
                    && now_ns >= due
                {
                    self.login2_due_ns = None;
                    self.send_login2();
                }
                if let (Some(frame), Some(next)) = (self.resend_frame.clone(), self.resend_next_ns)
                    && now_ns >= next
                {
                    let _ = self.send_appdata(&frame);
                    self.resend_next_ns = Some(now_ns.saturating_add(RESEND_INTERVAL_NS));
                }
            }
            Phase::Streaming => {
                if let Some(last_recv) = self.last_recv_ns
                    && now_ns.saturating_sub(last_recv) > STREAM_SILENCE_TIMEOUT_NS
                {
                    self.fail(
                        "stream",
                        "camera silent beyond stream budget (power loss or network drop)",
                    );
                    return;
                }
                if let Some(next) = self.ack_ticker_next_ns
                    && now_ns >= next
                {
                    self.send_ack();
                    self.ack_ticker_next_ns = Some(now_ns.saturating_add(ACK_TICKER_NS));
                }
            }
            Phase::Terminal => {}
        }
    }

    /// Feed one received UDP datagram (caller-owned IO).
    pub fn feed_datagram(&mut self, data: &[u8], now_ns: u64) {
        self.now_ns = now_ns;
        if self.phase == Phase::Terminal || data.is_empty() {
            return;
        }
        match self.phase {
            Phase::Discovery => self.feed_discovery(data, now_ns),
            Phase::Dtls => self.feed_dtls(data, now_ns),
            _ => self.feed_appdata_wrapped(data, now_ns),
        }
    }

    /// Ask the session to close (DTLS close_notify, then terminal).
    pub fn close(&mut self) {
        if let Some(d) = self.dtls.as_mut() {
            d.close();
            self.drain_dtls_out();
        }
        self.phase = Phase::Terminal;
    }

    /// Send raw pre-framed application data (already in the vendor's AV
    /// framing) on the DTLS channel. Used by lab probes that must reproduce a
    /// camera-side parser exactly; the frame is retained for retransmission.
    pub fn send_raw(&mut self, frame: &[u8]) {
        self.send_hl_raw(frame);
    }

    fn send_hl_raw(&mut self, frame: &[u8]) {
        if self.send_appdata(frame) {
            self.resend_frame = Some(frame.to_vec());
            self.resend_next_ns = Some(self.now_ns.saturating_add(RESEND_INTERVAL_NS));
        }
    }

    /// Send raw application data (already DTLS-wrapped by the session).
    pub fn send_raw_appdata(&mut self, data: &[u8]) {
        self.send_appdata(data);
    }

    /// Send an IOCTRL (`0x7000`) command on the main channel. Valid once the
    /// DTLS channel exists; commands are vendor-defined (see the camera's
    /// ioctl descriptor table). The frame is retained for retransmission.
    pub fn send_ioctl(&mut self, command_id: u16, payload: &[u8]) {
        let hl = av::build_ioctl_hl(command_id, payload);
        self.send_hl(hl);
    }

    // -- discovery ----------------------------------------------------------

    fn feed_discovery(&mut self, data: &[u8], now_ns: u64) {
        let resp = match self.proto.parse_discovery(data) {
            Ok(r) => r,
            Err(_) => return,
        };
        if !resp.auth_ok {
            self.stats.outer_auth_dropped = self.stats.outer_auth_dropped.saturating_add(1);
            return;
        }
        if resp.direction != wire::DIR_RESPONSE || resp.session_id != self.session_id {
            return;
        }
        self.last_recv_ns = Some(now_ns);
        match (self.discovery_seq, resp.seq) {
            (0, 1) => {
                self.ticket = resp.ticket;
                if let Ok(pkt) = self.proto.build_discovery(2, self.ticket, &self.session_id) {
                    self.push_outgoing(pkt.to_vec());
                }
                self.discovery_seq = 2;
                self.phase_deadline =
                    now_ns.saturating_add(DISCOVERY_INTERVAL_NS * DISCOVERY_ATTEMPTS as u64);
            }
            (2, 3) if resp.ticket == self.ticket => {
                let sid = self.session_id;
                let ticket = self.ticket;
                self.events.push_back(SessionEvent::DiscoveryComplete {
                    ticket,
                    session_id: sid,
                });
                self.start_dtls(now_ns);
            }
            _ => {}
        }
    }

    // -- dtls ---------------------------------------------------------------

    fn start_dtls(&mut self, now_ns: u64) {
        let psk = if self.cfg.psk_truncated {
            wire::derive_psk_truncated(&self.cfg.enr)
        } else {
            wire::derive_psk(&self.cfg.enr).to_vec()
        };
        let mut cr = [0u8; 32];
        self.drbg
            .fill(b"fss.tutk.drbg.dtls_client_random.v1", &mut cr);
        let mut es = [0u8; 32];
        self.drbg
            .fill(b"fss.tutk.drbg.dtls_x25519_secret.v1", &mut es);
        match DtlsClient::with_identity(&psk, None, cr, es) {
            Some(mut c) => {
                c.start();
                self.dtls = Some(c);
                self.phase = Phase::Dtls;
                self.drain_dtls_out();
                self.phase_deadline = now_ns.saturating_add(PHASE_TIMEOUT_NS);
            }
            None => self.fail("dtls", "empty PSK"),
        }
    }

    fn feed_dtls(&mut self, data: &[u8], now_ns: u64) {
        let unwrapped = match self.proto.unwrap_dtls_meta(data, true) {
            Ok(v) => v,
            Err(ProtoError::AuthMismatch) => {
                self.stats.outer_auth_dropped = self.stats.outer_auth_dropped.saturating_add(1);
                return;
            }
            Err(_) => return,
        };
        if unwrapped.channel != CHANNEL_MAIN
            || unwrapped.ticket != self.ticket
            || unwrapped.session_id != self.session_id
        {
            return;
        }
        let dtls = match self.dtls.as_mut() {
            Some(d) => d,
            None => return,
        };
        if let Err(e) = dtls.feed_datagram(unwrapped.payload) {
            if dtls.is_failed() {
                self.fail("dtls", &format!("{e:?}"));
            }
            return;
        }
        self.last_recv_ns = Some(now_ns);
        self.drain_dtls_out();
        let established = self.dtls.as_ref().is_some_and(|d| d.established());
        if established {
            self.events.push_back(SessionEvent::DtlsEstablished);
            self.phase = Phase::Login;
            self.phase_deadline = now_ns.saturating_add(PHASE_TIMEOUT_NS);
            self.send_login1();
            self.login2_due_ns = Some(now_ns.saturating_add(LOGIN2_DELAY_NS));
        }
    }

    fn push_outgoing(&mut self, frame: Vec<u8>) {
        if self.outgoing.len() < OUTGOING_QUEUE_MAX {
            self.outgoing.push_back(frame);
        }
    }

    fn drain_dtls_out(&mut self) {
        let (ticket, sid) = (self.ticket, self.session_id);
        let mut to_wrap = Vec::new();
        if let Some(d) = self.dtls.as_mut() {
            let mut flight = Vec::new();
            while let Some(dgram) = d.poll_send() {
                flight.push(dgram);
            }
            if !flight.is_empty() && self.phase == Phase::Dtls {
                // RFC 6347 retransmission: cache the LATEST flight; resend it
                // on schedule until the peer answers (bounded).
                self.dtls_flight = flight.clone();
                self.dtls_flight_next_ns =
                    Some(self.now_ns.saturating_add(DTLS_RESEND_INTERVAL_NS));
            }
            to_wrap = flight;
        }
        for dgram in to_wrap {
            if let Ok(wrapped) = self.proto.try_wrap_dtls(&dgram, ticket, &sid, CHANNEL_MAIN) {
                self.push_outgoing(wrapped);
            }
        }
    }

    // -- appdata phases (login, kauth, stream-start, streaming) -------------

    fn feed_appdata_wrapped(&mut self, data: &[u8], now_ns: u64) {
        // Keepalive: verify full framing, HMAC-SHA1 trailer, and session_id
        // before treating it as liveness (no echo by default; matches reference
        // client default cfg echo_keepalive=false).
        if data.len() >= 6
            && u16::from_le_bytes([data[0], data[1]]) == MAGIC_NEWPROTO
            && u16::from_le_bytes([data[4], data[5]]) == CMD_KEEPALIVE
        {
            match self.proto.parse_keepalive(data) {
                Ok((_, ksid, true)) if ksid == self.session_id => {
                    self.last_recv_ns = Some(now_ns);
                }
                Ok((_, _, false)) => {
                    self.stats.outer_auth_dropped = self.stats.outer_auth_dropped.saturating_add(1);
                }
                _ => {}
            }
            return;
        }
        let unwrapped = match self.proto.unwrap_dtls_meta(data, true) {
            Ok(v) => v,
            Err(ProtoError::AuthMismatch) => {
                self.stats.outer_auth_dropped = self.stats.outer_auth_dropped.saturating_add(1);
                return;
            }
            Err(_) => return,
        };
        if unwrapped.channel != CHANNEL_MAIN
            || unwrapped.ticket != self.ticket
            || unwrapped.session_id != self.session_id
        {
            return;
        }
        let msgs = {
            let dtls = match self.dtls.as_mut() {
                Some(d) => d,
                None => return,
            };
            match dtls.recv_appdata(unwrapped.payload) {
                Ok(plain) => plain,
                Err(e) => {
                    if !dtls.established() {
                        self.fail("dtls", &format!("{e:?}"));
                    }
                    return;
                }
            }
        };
        if msgs.is_empty() {
            return;
        }
        self.last_recv_ns = Some(now_ns);
        let parsed = match self.parser.feed(&msgs) {
            Ok(m) => m,
            Err(_) => {
                self.fail("av-stream", "buffer overflow without progress");
                return;
            }
        };
        let mut pending_ack = false;
        for msg in parsed {
            self.handle_msg_inner(msg, now_ns, Some(&mut pending_ack));
            if self.phase == Phase::Terminal {
                return;
            }
        }
        if pending_ack && self.phase != Phase::Terminal {
            self.send_ack();
        }
        self.stats.resync_bytes = self.parser.dropped_bytes();
    }

    #[cfg(test)]
    fn handle_msg(&mut self, msg: StreamMsg, now_ns: u64) {
        self.handle_msg_inner(msg, now_ns, None);
    }

    fn handle_msg_inner(&mut self, msg: StreamMsg, now_ns: u64, pending_ack: Option<&mut bool>) {
        match msg {
            StreamMsg::Ack(_) => {}
            StreamMsg::LoginResp(resp) => {
                if self.phase != Phase::Login {
                    return;
                }
                if resp.success {
                    self.send_ack();
                    self.ack_ticker_next_ns = Some(now_ns.saturating_add(ACK_TICKER_NS));
                    self.events.push_back(SessionEvent::LoginAccepted {
                        capabilities: resp.capabilities,
                        two_way_audio: resp.two_way_audio != 0,
                    });
                    self.phase = Phase::KAuth;
                    self.phase_deadline = now_ns.saturating_add(PHASE_TIMEOUT_NS);
                    self.send_k10000();
                } else {
                    self.events.push_back(SessionEvent::LoginRejected {
                        response_type: resp.response_type,
                    });
                    self.fail("login", "camera rejected AV login");
                }
            }
            StreamMsg::Ioctrl(cmd, payload, wseq) => {
                self.track_rx(wseq);
                if let Some(flag) = pending_ack {
                    *flag = true;
                } else {
                    self.send_ack();
                }
                match self.phase {
                    Phase::Login => {}
                    Phase::KAuth => self.handle_kauth(cmd, &payload, now_ns),
                    Phase::StreamStart => self.handle_stream_start(cmd, &payload, now_ns),
                    _ => {
                        if self.events.len() >= EVENT_QUEUE_MAX {
                            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
                        } else {
                            self.events.push_back(SessionEvent::Ioctl { cmd, payload });
                        }
                    }
                }
            }
            StreamMsg::ChanMsg(_, _wseq) => {
                if let Some(flag) = pending_ack {
                    *flag = true;
                } else {
                    self.send_ack();
                }
            }
            StreamMsg::Packet(pkt) => self.handle_packet(pkt, now_ns),
        }
    }

    fn handle_kauth(&mut self, cmd: u16, payload: &[u8], now_ns: u64) {
        match cmd {
            10001 => {
                self.resend_frame = None;
                self.resend_next_ns = None;
                let (status, challenge) = match av::parse_k10001(payload) {
                    Ok(v) => v,
                    Err(_) => {
                        self.fail("kauth", "malformed K10001");
                        return;
                    }
                };
                if !matches!(status, 1 | 3 | 6) {
                    self.fail("kauth", "camera reports unusable status");
                    return;
                }
                let response = match av::k_challenge_response(status, &challenge, &self.cfg.enr) {
                    Ok(r) => r,
                    Err(_) => {
                        self.fail("kauth", "challenge response failed");
                        return;
                    }
                };
                let mut sid4 = [0u8; 4];
                self.drbg.fill(b"tutk.k10002_sid4.v1", &mut sid4);
                let hl = av::build_k10002(&response, sid4, true, self.cfg.audio);
                self.send_hl(hl);
            }
            10003 => {
                self.resend_frame = None;
                self.resend_next_ns = None;
                let info = match av::parse_k10003(payload) {
                    Ok(s) => s.to_string(),
                    Err(_) => {
                        self.fail("kauth", "malformed K10003");
                        return;
                    }
                };
                let parsed = match parse_k10003_auth_fields(&info) {
                    Some(v) => v,
                    None => {
                        self.events.push_back(SessionEvent::KAuthRejected {
                            connection_res: String::new(),
                        });
                        self.fail("kauth", "malformed K10003 JSON");
                        return;
                    }
                };
                if parsed.connection_res.as_deref() != Some("1") {
                    self.events.push_back(SessionEvent::KAuthRejected {
                        connection_res: parsed.connection_res.unwrap_or_default(),
                    });
                    self.fail("kauth", "authentication failed");
                    return;
                }
                // Plan §8.8: unknown (model, firmware) tuples fail closed
                // here — before any stream request exists to cancel. The
                // cameraInfo.type field is codec info on live firmware
                // (e.g. "H264"), NOT a health signal; the tuple allowlist is
                // the quarantine mechanism.
                let model = parsed.model.unwrap_or_default();
                let firmware = parsed.firmware.unwrap_or_default();
                let known = self
                    .cfg
                    .known_tuples
                    .iter()
                    .any(|(m, f)| *m == model && *f == firmware);
                if !known {
                    let detail = "tuple not in owner allowlist".to_string();
                    self.events.push_back(SessionEvent::KAuthQuarantined {
                        model,
                        firmware,
                        detail: detail.clone(),
                    });
                    self.fail("kauth", &format!("unknown tuple quarantined ({detail})"));
                    return;
                }
                self.events
                    .push_back(SessionEvent::KAuthComplete { camera_info: info });
                self.phase = Phase::StreamStart;
                self.phase_deadline = now_ns.saturating_add(PHASE_TIMEOUT_NS);
                let hl = av::build_k10010(1, true);
                self.send_hl(hl);
            }
            _ => {}
        }
    }

    fn handle_stream_start(&mut self, cmd: u16, payload: &[u8], now_ns: u64) {
        if cmd != 10011 {
            return;
        }
        self.resend_frame = None;
        self.resend_next_ns = None;
        if self.cfg.audio && !self.audio_started {
            self.audio_started = true;
            let hl = av::build_k10010(2, true);
            self.send_hl(hl);
            return;
        }
        self.events.push_back(SessionEvent::StreamStarted {
            payload: payload.to_vec(),
        });
        self.phase = Phase::Streaming;
        // Silence budget starts at stream start: a camera that never sends
        // its first packet dies by the same clock as one that stops mid-stream.
        self.last_recv_ns = Some(now_ns);
    }

    // -- packets, continuity, reassembly -------------------------------------

    fn handle_packet(&mut self, pkt: AvPacket, now_ns: u64) {
        if self.phase != Phase::Streaming && self.phase != Phase::StreamStart {
            return;
        }
        if pkt.channel == CHANNEL_AUDIO && !self.cfg.audio {
            self.stats.audio_frames_dropped += 1;
            return;
        }
        let key = (pkt.channel, pkt.frame_no);
        match self.reasm.push(&pkt) {
            ReassemblyOutcome::Rejected => {}
            ReassemblyOutcome::Pending { evicted, duplicate } => {
                self.record_evictions(&evicted);
                let entry = self.pkt_times.entry(key).or_insert((now_ns, now_ns, 0));
                entry.1 = now_ns;
                if !duplicate {
                    entry.2 = entry.2.saturating_add(1);
                }
            }
            ReassemblyOutcome::Complete {
                channel,
                frame_no,
                data: au,
                frameinfo: info,
                evicted,
            } => {
                self.record_evictions(&evicted);
                let (first, last, count) = match self.pkt_times.remove(&key) {
                    Some((first, _, prev_count)) => (first, now_ns, prev_count.saturating_add(1)),
                    None => (now_ns, now_ns, 1),
                };
                let gap = self.compute_gap(channel, frame_no);
                if gap {
                    self.stats.continuity_gaps += 1;
                }
                if self.events.len() >= EVENT_QUEUE_MAX {
                    self.stats.events_dropped += 1;
                    if channel == CHANNEL_AUDIO {
                        self.audio_gap_pending = true;
                    } else {
                        self.gap_pending = true;
                    }
                    return;
                }
                if channel != CHANNEL_AUDIO {
                    self.stats.video_frames += 1;
                }
                self.events.push_back(SessionEvent::Frame(AssembledFrame {
                    channel,
                    frame_no,
                    au,
                    info,
                    first_recv_ns: first,
                    last_recv_ns: last,
                    packets: count,
                    gap_before: gap,
                }));
            }
        }
    }

    fn compute_gap(&mut self, channel: u8, frame_no: u32) -> bool {
        let (slot, pending) = if channel == CHANNEL_AUDIO {
            (&mut self.last_audio_frame_no, &mut self.audio_gap_pending)
        } else {
            (&mut self.last_frame_no, &mut self.gap_pending)
        };
        let gap = match *slot {
            None => *pending,
            Some(last) => frame_no != last.wrapping_add(1) || *pending,
        };
        *slot = Some(frame_no);
        *pending = false;
        gap
    }

    fn record_evictions(&mut self, evicted: &[(u8, u32)]) {
        if evicted.is_empty() {
            return;
        }
        for key in evicted {
            self.pkt_times.remove(key);
            if key.0 == CHANNEL_AUDIO {
                self.audio_gap_pending = true;
            } else {
                self.gap_pending = true;
            }
        }
        self.stats.pending_frames_dropped = self
            .stats
            .pending_frames_dropped
            .saturating_add(evicted.len() as u64);
    }

    // -- senders --------------------------------------------------------------

    fn next_avseq(&mut self) -> u32 {
        let v = self.avseq;
        self.avseq = self.avseq.wrapping_add(1);
        v
    }

    fn next_subchannel(&mut self) -> u16 {
        let v = self.subchannel;
        self.subchannel = self.subchannel.wrapping_add(1);
        v
    }

    fn track_rx(&mut self, wseq: u16) {
        if !self.rx_seq_seen {
            self.rx_seq_end = wseq;
            self.rx_seq_seen = true;
            return;
        }
        let delta = wseq.wrapping_sub(self.rx_seq_end);
        if delta > 0 && delta < 0x8000 {
            self.rx_seq_end = wseq;
        }
    }

    fn send_appdata(&mut self, data: &[u8]) -> bool {
        let Some(d) = self.dtls.as_mut() else {
            return true;
        };
        match d.send_appdata(data) {
            Ok(()) => {
                self.drain_dtls_out();
                true
            }
            Err(e) => {
                if !d.established() {
                    self.fail("dtls", &format!("{e:?}"));
                }
                false
            }
        }
    }

    fn send_ack(&mut self) {
        let next_flags = self.ack_flags.wrapping_add(1);
        let ts_ms = (self.now_ns / 1_000_000) as u16;
        let avseq = self.avseq;
        let frame = av::build_ack(avseq, self.rx_seq_start, self.rx_seq_end, next_flags, ts_ms);
        if !self.send_appdata(&frame) {
            return;
        }
        self.ack_flags = next_flags;
        let _ = self.next_avseq();
        if self.rx_seq_init {
            self.rx_seq_start = self.rx_seq_end;
        }
        self.rx_seq_init = true;
        self.stats.acks_sent = self.stats.acks_sent.saturating_add(1);
    }

    fn send_login1(&mut self) {
        let mut rid = [0u8; 4];
        self.drbg.fill(b"tutk.av_login1_rid.v1", &mut rid);
        let login1 = av::build_av_login1(&self.cfg.enr, rid);
        let _ = self.send_appdata(&login1);
    }

    fn send_login2(&mut self) {
        let mut rid = [0u8; 4];
        self.drbg.fill(b"tutk.av_login2_rid.v1", &mut rid);
        let login1 = av::build_av_login1(&self.cfg.enr, rid);
        let login2 = av::build_av_login2(&login1);
        let _ = self.send_appdata(&login2);
    }

    fn send_hl(&mut self, hl_msg: Vec<u8>) {
        let avseq = self.avseq;
        let sub = self.subchannel;
        let frame = av::build_ioctrl(avseq, sub, &hl_msg);
        if !self.send_appdata(&frame) {
            return;
        }
        let _ = self.next_avseq();
        let _ = self.next_subchannel();
        self.resend_frame = Some(frame);
        self.resend_next_ns = Some(self.now_ns.saturating_add(RESEND_INTERVAL_NS));
    }

    fn send_k10000(&mut self) {
        let hl = av::build_k10000_with(&DEFAULT_AUDIO_ENCODERS);
        self.send_hl(hl);
    }

    fn fail(&mut self, stage: &'static str, reason: &str) {
        if self.phase == Phase::Terminal {
            return;
        }
        self.events.push_back(SessionEvent::Failed {
            stage,
            reason: reason.to_string(),
        });
        self.phase = Phase::Terminal;
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct K10003AuthFields {
    connection_res: Option<String>,
    model: Option<String>,
    firmware: Option<String>,
}

const K10003_MAX_JSON_DEPTH: usize = 16;

struct K10003JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    connection_res: Option<String>,
    basic_model: Option<String>,
    basic_firmware: Option<String>,
    top_model: Option<String>,
    top_firmware: Option<String>,
}

impl<'a> K10003JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            connection_res: None,
            basic_model: None,
            basic_firmware: None,
            top_model: None,
            top_firmware: None,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(4)?;
        let slice = self.bytes.get(self.pos..end)?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let s = core::str::from_utf8(slice).ok()?;
        let code = u16::from_str_radix(s, 16).ok()?;
        self.pos = end;
        Some(code)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                out.push(char::from_u32(cp)?);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return None;
                            } else {
                                out.push(char::from_u32(u32::from(code))?);
                            }
                        }
                        _ => return None,
                    }
                }
                b if b < 0x20 => return None,
                _ => {
                    let ch = self.input.get(self.pos..)?.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        None
    }

    fn parse_primitive(&mut self) -> Option<String> {
        let start = self.pos;
        match *self.bytes.get(self.pos)? {
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Some("true".to_owned())
                } else {
                    None
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Some("false".to_owned())
                } else {
                    None
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Some("null".to_owned())
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => {
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                let digits_start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos == digits_start {
                    return None;
                }
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    let frac_start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    if self.pos == frac_start {
                        return None;
                    }
                }
                if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                        self.pos += 1;
                    }
                    let exp_start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    if self.pos == exp_start {
                        return None;
                    }
                }
                Some(self.input.get(start..self.pos)?.to_owned())
            }
            _ => None,
        }
    }

    fn parse_value(&mut self, path: &mut Vec<String>, depth: usize) -> Option<Option<String>> {
        if depth > K10003_MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match *self.bytes.get(self.pos)? {
            b'"' => Some(Some(self.parse_string()?)),
            b'{' => {
                self.parse_object(path, depth + 1)?;
                Some(None)
            }
            b'[' => {
                self.parse_array(path, depth + 1)?;
                Some(None)
            }
            _ => Some(Some(self.parse_primitive()?)),
        }
    }

    fn parse_array(&mut self, path: &mut Vec<String>, depth: usize) -> Option<()> {
        if depth > K10003_MAX_JSON_DEPTH || self.bytes.get(self.pos) != Some(&b'[') {
            return None;
        }
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(());
        }
        loop {
            path.push(String::new());
            let parsed = self.parse_value(path, depth);
            path.pop();
            parsed?;
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, path: &mut Vec<String>, depth: usize) -> Option<()> {
        if depth > K10003_MAX_JSON_DEPTH || self.bytes.get(self.pos) != Some(&b'{') {
            return None;
        }
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(());
        }
        let mut seen_keys = std::collections::BTreeSet::new();
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return None;
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            path.push(key);
            let scalar = self.parse_value(path, depth)?;
            if let Some(val) = scalar {
                let path_refs: Vec<&str> = path.iter().map(String::as_str).collect();
                match path_refs.as_slice() {
                    ["connectionRes"] => self.connection_res = Some(val),
                    ["model"] => self.top_model = Some(val),
                    ["firmware"] => self.top_firmware = Some(val),
                    ["cameraInfo", "basicInfo", "model"] => self.basic_model = Some(val),
                    ["cameraInfo", "basicInfo", "firmware"] => self.basic_firmware = Some(val),
                    _ => {}
                }
            }
            path.pop();
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

/// Strict, depth-aware RFC 8259 parser for K10003 authentication & quarantine JSON.
/// Reads top-level `connectionRes` and `cameraInfo.basicInfo.{model,firmware}`
/// (falling back to top-level `{model,firmware}` only when `basicInfo` omits them).
fn parse_k10003_auth_fields(json: &str) -> Option<K10003AuthFields> {
    let mut parser = K10003JsonParser::new(json);
    parser.skip_ws();
    let mut path = Vec::new();
    parser.parse_object(&mut path, 0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return None;
    }
    Some(K10003AuthFields {
        connection_res: parser.connection_res,
        model: parser.basic_model.or(parser.top_model),
        firmware: parser.basic_firmware.or(parser.top_firmware),
    })
}

/// `connectionRes == "1"` in the K10003 JSON (verbatim compare).
#[cfg(test)]
fn json_connection_res_ok(json: &str) -> bool {
    parse_k10003_auth_fields(json)
        .and_then(|f| f.connection_res)
        .is_some_and(|v| v == "1")
}

/// Extract a `"field":"value"` string/primitive value from K10003 JSON,
/// scanning quoted JSON keys (ignoring escaped quotes and values that happen
/// to contain the field name) and requiring a `:` key separator.
#[cfg(test)]
fn extract_json_field(json: &str, field: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let key_start = i + 1;
        i = key_start;
        let mut key_escaped = false;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                key_escaped = true;
                i += 1;
                let ch = json[i..].chars().next()?;
                i += ch.len_utf8();
            } else if bytes[i] == b'"' {
                break;
            } else {
                let ch = json[i..].chars().next()?;
                i += ch.len_utf8();
            }
        }
        if i >= bytes.len() {
            return None;
        }
        let key_slice = &json[key_start..i];
        i += 1;
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b':' || key_escaped || key_slice != field {
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() {
            return None;
        }
        if bytes[j] == b'"' {
            j += 1;
            let mut out = String::new();
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 1;
                    let esc = json[j..].chars().next()?;
                    out.push(esc);
                    j += esc.len_utf8();
                } else if bytes[j] == b'"' {
                    return Some(out);
                } else {
                    let ch = json[j..].chars().next()?;
                    out.push(ch);
                    j += ch.len_utf8();
                }
            }
            return None;
        }
        let rest = &json[j..];
        let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
        return Some(rest[..end].trim().to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_field_extraction() {
        let j = r#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"model":"HL_CAM4"}}}"#;
        assert_eq!(extract_json_field(j, "connectionRes").as_deref(), Some("1"));
        assert!(json_connection_res_ok(j));
        let bad = r#"{"connectionRes":"3"}"#;
        assert!(!json_connection_res_ok(bad));
    }

    #[test]
    fn drbg_is_deterministic_domain_separated_and_entropy_sensitive() {
        let mut a = SessionDrbg::new(7, Some([0x11; 32]));
        let mut b = SessionDrbg::new(7, Some([0x11; 32]));
        let mut c = SessionDrbg::new(7, Some([0x22; 32]));
        let mut cr_a = [0u8; 32];
        let mut cr_b = [0u8; 32];
        let mut cr_c = [0u8; 32];
        let mut es_a = [0u8; 32];
        a.fill(b"fss.tutk.drbg.dtls_client_random.v1", &mut cr_a);
        b.fill(b"fss.tutk.drbg.dtls_client_random.v1", &mut cr_b);
        c.fill(b"fss.tutk.drbg.dtls_client_random.v1", &mut cr_c);
        a.fill(b"fss.tutk.drbg.dtls_x25519_secret.v1", &mut es_a);
        assert_eq!(cr_a, cr_b);
        assert_ne!(cr_a, [0u8; 32]);
        assert_ne!(cr_a, cr_c);
        assert_ne!(cr_a, es_a);
    }

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn forged_outer_dtls_hmac_is_dropped_and_counted() -> TestResult {
        let (mut s, _) = session_in_dtls()?;
        let mut forged =
            s.proto
                .wrap_dtls(&[0x16, 0xfe, 0xfd, 0, 0], 0x42, &s.session_id, CHANNEL_MAIN);
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        s.feed_datagram(&forged, 300_000_000);
        assert_eq!(s.stats().outer_auth_dropped, 1);
        assert!(matches!(s.phase(), PhaseName::Dtls));
        Ok(())
    }

    fn test_cfg() -> SessionConfig {
        SessionConfig {
            uid: "SIMCAMSIMCAMSIMCAM11".to_string(),
            enr: "sim-enr-16byte!!".to_string(),
            mac: "00AA11BB22CC".to_string(),
            audio: false,
            psk_truncated: false,
            seed: 99,
            entropy: Some([0xA5; 32]),
            known_tuples: vec![("SIM-CAM".to_string(), "9.99.0.SIM".to_string())],
        }
    }

    /// Drive discovery to completion with scripted camera responses; returns
    /// the session in DTLS phase and the count of DTLS datagrams queued.
    fn session_in_dtls() -> TestResult<(TutkSession, usize)> {
        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        let first = s.poll_send().ok_or("discovery seq=0 queued")?;
        assert_eq!(first.len(), 52);
        // camera answers seq=1 with ticket 0x42
        let resp1 = s.proto.build_discovery_response(1, 0x42, &s.session_id);
        s.feed_datagram(&resp1, 100_000_000);
        // session queues seq=2 echo
        let echo = s.poll_send().ok_or("seq=2 echo queued")?;
        assert_eq!(echo.len(), 52);
        // camera completes with seq=3
        let resp3 = s.proto.build_discovery_response(3, 0x42, &s.session_id);
        s.feed_datagram(&resp3, 200_000_000);
        assert!(matches!(s.phase(), PhaseName::Dtls));
        let ev = s.poll_event();
        assert!(
            matches!(
                ev,
                Some(SessionEvent::DiscoveryComplete { ticket: 0x42, .. })
            ),
            "{ev:?}"
        );
        // first DTLS flight (ClientHello) is queued, wrapped
        let mut dtls_dgrams = 0;
        let mut first_flight = Vec::new();
        while let Some(d) = s.poll_send() {
            dtls_dgrams += 1;
            first_flight.push(d);
        }
        assert!(dtls_dgrams >= 1, "ClientHello flight queued");
        Ok((s, dtls_dgrams))
    }

    #[test]
    fn discovery_handshake_drives_to_dtls() -> TestResult {
        let (s, _) = session_in_dtls()?;
        assert!(matches!(s.phase(), PhaseName::Dtls));
        Ok(())
    }

    #[test]
    fn stream_silence_fails_closed() -> TestResult {
        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s.phase = Phase::Login;
        // Drive to streaming via the internal handler (unit scope).
        s.handle_msg(
            StreamMsg::LoginResp(crate::av::parse_av_login_response(&{
                let mut l = vec![0u8; 44];
                l[0..2].copy_from_slice(&0x2100u16.to_le_bytes());
                l[4] = 0x10;
                l[16..20].copy_from_slice(&20u32.to_le_bytes());
                l
            })?),
            1_000,
        );
        s.handle_msg(StreamMsg::Ioctrl(10003, br#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"model":"SIM-CAM","firmware":"9.99.0.SIM","type":"normal"}}}"#.to_vec(), 7), 1_100);
        s.handle_msg(StreamMsg::Ioctrl(10011, b"ok".to_vec(), 8), 1_200);
        assert!(matches!(s.phase(), PhaseName::Streaming));
        // Camera goes silent: no feed_datagram for > STREAM_SILENCE_TIMEOUT_NS.
        let t_dead = 1_200 + STREAM_SILENCE_TIMEOUT_NS + 1;
        s.advance(t_dead);
        assert!(matches!(s.phase(), PhaseName::Terminal));
        let mut failure = None;
        while let Some(ev) = s.poll_event() {
            if matches!(ev, SessionEvent::Failed { .. }) {
                failure = Some(ev);
            }
        }
        match failure {
            Some(SessionEvent::Failed {
                stage: "stream",
                reason,
            }) => {
                assert!(reason.contains("silent"), "reason: {reason}");
            }
            other => return Err(format!("expected stream-silence failure, got {other:?}").into()),
        }
        // Within the budget it stays streaming (ACK ticker does not kill it).
        let mut s2 = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s2.phase = Phase::Login;
        s2.handle_msg(
            StreamMsg::LoginResp(crate::av::parse_av_login_response(&{
                let mut l = vec![0u8; 44];
                l[0..2].copy_from_slice(&0x2100u16.to_le_bytes());
                l[4] = 0x10;
                l[16..20].copy_from_slice(&20u32.to_le_bytes());
                l
            })?),
            1_000,
        );
        s2.handle_msg(StreamMsg::Ioctrl(10003, br#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"model":"SIM-CAM","firmware":"9.99.0.SIM","type":"normal"}}}"#.to_vec(), 7), 1_100);
        s2.handle_msg(StreamMsg::Ioctrl(10011, b"ok".to_vec(), 8), 1_200);
        s2.advance(1_200 + STREAM_SILENCE_TIMEOUT_NS - 1);
        assert!(matches!(s2.phase(), PhaseName::Streaming));
        Ok(())
    }

    #[test]
    fn dtls_flight_retransmits_bounded_then_fails() -> TestResult {
        let (mut s, initial) = session_in_dtls()?;
        let mut retransmits = 0u32;
        // no peer answers; advance through resend schedule (1s) x budget (5)
        for step in 1..=6u64 {
            let t = 200_000_000 + step * 1_000_000_000; // 1.2s, 2.2s, ...
            s.advance(t);
            let mut n = 0;
            while s.poll_send().is_some() {
                n += 1;
            }
            if n > 0 {
                retransmits += 1;
                assert_eq!(n, initial, "retransmit resends the whole flight");
            }
            if s.phase() == PhaseName::Terminal {
                break;
            }
        }
        assert_eq!(
            retransmits,
            DTLS_RESEND_MAX,
            "retransmits={retransmits} phase={:?}",
            s.phase()
        );
        // budget exhausted: next resend point fails the session
        s.advance(200_000_000 + 7 * 1_000_000_000);
        assert!(matches!(s.phase(), PhaseName::Terminal));
        let ev = s.poll_event();
        assert!(
            matches!(ev, Some(SessionEvent::Failed { stage: "dtls", .. })),
            "{ev:?}"
        );
        Ok(())
    }

    #[test]
    fn forged_discovery_response_is_dropped_and_counted() -> TestResult {
        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        let _ = s.poll_send();
        let mut forged = s.proto.build_discovery_response(1, 0x42, &s.session_id);
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        s.feed_datagram(&forged, 100_000_000);
        assert_eq!(s.stats().outer_auth_dropped, 1);
        assert_eq!(s.discovery_seq, 0);
        assert!(matches!(s.phase(), PhaseName::Discovery));
        Ok(())
    }

    #[test]
    fn unauthenticated_garbage_and_spoofed_keepalive_cannot_defeat_stream_silence() -> TestResult {
        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s.phase = Phase::Login;
        s.handle_msg(
            StreamMsg::LoginResp(crate::av::parse_av_login_response(&{
                let mut l = vec![0u8; 44];
                l[0..2].copy_from_slice(&0x2100u16.to_le_bytes());
                l[4] = 0x10;
                l[16..20].copy_from_slice(&20u32.to_le_bytes());
                l
            })?),
            1_000,
        );
        s.handle_msg(
            StreamMsg::Ioctrl(
                10003,
                br#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"model":"SIM-CAM","firmware":"9.99.0.SIM","type":"normal"}}}"#
                    .to_vec(),
                7,
            ),
            1_100,
        );
        s.handle_msg(StreamMsg::Ioctrl(10011, b"ok".to_vec(), 8), 1_200);
        assert!(matches!(s.phase(), PhaseName::Streaming));

        // Feed spoofed 6-byte keepalive + forged 48-byte keepalive + random garbage near timeout.
        let t_near = 1_200 + STREAM_SILENCE_TIMEOUT_NS - 100;
        s.feed_datagram(&[0x51, 0xCC, 0x00, 0x00, 0x02, 0x12], t_near);
        let mut forged_ka = s.proto.build_keepalive_echo(1, &s.session_id);
        let last = forged_ka.len() - 1;
        forged_ka[last] ^= 0x55;
        s.feed_datagram(&forged_ka, t_near);
        s.feed_datagram(b"unauthenticated-udp-garbage", t_near);
        assert_eq!(s.stats().outer_auth_dropped, 1);

        // Stream MUST still time out because no authenticated packet arrived!
        s.advance(1_200 + STREAM_SILENCE_TIMEOUT_NS + 1);
        assert!(matches!(s.phase(), PhaseName::Terminal));

        // Contrast: a properly authenticated keepalive DOES refresh liveness!
        let mut s2 = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s2.phase = Phase::Login;
        s2.handle_msg(
            StreamMsg::LoginResp(crate::av::parse_av_login_response(&{
                let mut l = vec![0u8; 44];
                l[0..2].copy_from_slice(&0x2100u16.to_le_bytes());
                l[4] = 0x10;
                l[16..20].copy_from_slice(&20u32.to_le_bytes());
                l
            })?),
            1_000,
        );
        s2.handle_msg(
            StreamMsg::Ioctrl(
                10003,
                br#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"model":"SIM-CAM","firmware":"9.99.0.SIM","type":"normal"}}}"#
                    .to_vec(),
                7,
            ),
            1_100,
        );
        s2.handle_msg(StreamMsg::Ioctrl(10011, b"ok".to_vec(), 8), 1_200);
        let valid_ka = s2.proto.build_keepalive_echo(1, &s2.session_id);
        s2.feed_datagram(&valid_ka, t_near);
        s2.advance(1_200 + STREAM_SILENCE_TIMEOUT_NS + 1);
        assert!(matches!(s2.phase(), PhaseName::Streaming));
        Ok(())
    }

    #[test]
    fn extract_json_field_ignores_embedded_values_and_requires_colon() {
        let j = r#"{"note":"fake \"model\":\"SIM-CAM\"","other":"model","model":"REAL-CAM","firmware":"2.0"}"#;
        assert_eq!(extract_json_field(j, "model").as_deref(), Some("REAL-CAM"));
        assert_eq!(extract_json_field(j, "firmware").as_deref(), Some("2.0"));
        let utf8_esc = "{\"bad\\\u{00E9}\":\"1\",\"model\":\"OK\\\u{00E9}\"}";
        assert_eq!(
            extract_json_field(utf8_esc, "model").as_deref(),
            Some("OK\u{00E9}")
        );
    }

    #[test]
    fn rejected_packets_never_evict_or_corrupt_pending_and_track_rx_wraps_cleanly() -> TestResult {
        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s.phase = Phase::Streaming;
        s.last_recv_ns = Some(0);

        // Stream silence must still fire even when streaming started at timestamp 0.
        s.advance(STREAM_SILENCE_TIMEOUT_NS + 1);
        assert_eq!(s.phase(), PhaseName::Terminal);

        let mut s = TutkSession::new(test_cfg()).ok_or("valid test session config")?;
        s.phase = Phase::Streaming;
        let mk = |channel: u8, frame_no: u32, pkt_total: u16, pkt_idx: u16, data: &[u8]| AvPacket {
            channel,
            ftype: 0x00,
            pkt_total,
            pkt_idx,
            frame_no,
            payload: data.to_vec(),
            frameinfo: None,
            total: 28 + data.len(),
        };

        // Fill PENDING_FRAMES_MAX incomplete frames (frame_no 1..=64).
        for fno in 1..=(PENDING_FRAMES_MAX as u32) {
            s.handle_packet(
                mk(av::CHANNEL_I_VIDEO, fno, 2, 0, b"head"),
                1_000 + u64::from(fno),
            );
        }
        assert_eq!(s.reasm.pending(), PENDING_FRAMES_MAX);
        assert_eq!(s.stats().pending_frames_dropped, 0);

        // Malformed packet for a brand-new frame must NOT evict any valid pending frame.
        s.handle_packet(mk(av::CHANNEL_I_VIDEO, 999, 0, 0, b"bad"), 5_000);
        assert_eq!(s.stats().pending_frames_dropped, 0);
        assert!(s.reasm.contains_pending(av::CHANNEL_I_VIDEO, 1));

        // Conflicting pkt_total for already-pending frame 1 must NOT corrupt its pkt_times.
        s.handle_packet(mk(av::CHANNEL_I_VIDEO, 1, 3, 1, b"conflict"), 9_999);
        assert_eq!(
            s.pkt_times.get(&(av::CHANNEL_I_VIDEO, 1)),
            Some(&(1_001, 1_001, 1))
        );

        // Completing frame 1 yields exact count=2 and last_recv_ns=2_000 (not 9_999).
        s.handle_packet(mk(av::CHANNEL_I_VIDEO, 1, 2, 1, b"tail"), 2_000);
        let frame = s.poll_event().ok_or("completed frame event")?;
        match frame {
            SessionEvent::Frame(f) => {
                assert_eq!(f.frame_no, 1);
                assert_eq!(f.au, b"headtail");
                assert_eq!(f.first_recv_ns, 1_001);
                assert_eq!(f.last_recv_ns, 2_000);
                assert_eq!(f.packets, 2);
            }
            other => return Err(format!("expected frame, got {other:?}").into()),
        }

        // 16-bit rx_seq wraparound must advance even when wseq == 0xFFFF was lost in transit.
        s.track_rx(0xFFFE);
        assert_eq!(s.rx_seq_end, 0xFFFE);
        s.track_rx(0x0000);
        assert_eq!(s.rx_seq_end, 0x0000);
        s.track_rx(0xFFFD); // stale out-of-order behind wrap must not rewind
        assert_eq!(s.rx_seq_end, 0x0000);

        // An interleaved audio frame must not clear a pending video gap or inflate video_frames.
        s.cfg.audio = true;
        s.gap_pending = true;
        let video_before = s.stats().video_frames;
        s.handle_packet(mk(av::CHANNEL_AUDIO, 10, 1, 0, b"aud"), 3_000);
        assert_eq!(s.stats().video_frames, video_before);
        match s.poll_event() {
            Some(SessionEvent::Frame(f)) => {
                assert_eq!(f.channel, av::CHANNEL_AUDIO);
                assert!(!f.gap_before);
            }
            other => return Err(format!("expected audio frame, got {other:?}").into()),
        }
        assert!(s.gap_pending);

        // Near-u64::MAX timestamps must saturate instead of panicking/wrapping.
        s.advance(u64::MAX - 10);
        Ok(())
    }

    #[test]
    fn session_config_redacts_secrets_dtls_ignores_transient_and_k10003_enforces_paths()
    -> TestResult {
        let cfg = test_cfg();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sim-enr-16byte!!"));
        assert!(!dbg.contains("165, 165, 165"));
        assert!(dbg.contains("<redacted>"));

        // Transient malformed DTLS payload and wrong-channel/wrong-ticket packets must NOT kill the session.
        let (mut s, _) = session_in_dtls()?;
        let bad_payload = s.proto.wrap_dtls(
            &[0x16, 0xfe, 0xfd, 0, 0, 0xFF],
            0x42,
            &s.session_id,
            CHANNEL_MAIN,
        );
        s.feed_datagram(&bad_payload, 300_000_000);
        assert_eq!(s.phase(), PhaseName::Dtls);
        let wrong_chan = s.proto.wrap_dtls(
            &[0x15, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40],
            0x42,
            &s.session_id,
            1,
        );
        s.feed_datagram(&wrong_chan, 310_000_000);
        assert_eq!(s.phase(), PhaseName::Dtls);
        let wrong_ticket = s.proto.wrap_dtls(
            &[0x15, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40],
            0x99,
            &s.session_id,
            CHANNEL_MAIN,
        );
        s.feed_datagram(&wrong_ticket, 320_000_000);
        assert_eq!(s.phase(), PhaseName::Dtls);

        // Nested shadowed model/firmware under cameraInfo.note must not bypass cameraInfo.basicInfo.
        let shadowed = r#"{"connectionRes":"1","cameraInfo":{"note":{"model":"SIM-CAM","firmware":"9.99.0.SIM"},"basicInfo":{"model":"DRIFTED","firmware":"9.99.1"}}}"#;
        let parsed = parse_k10003_auth_fields(shadowed).ok_or("valid json")?;
        assert_eq!(parsed.connection_res.as_deref(), Some("1"));
        assert_eq!(parsed.model.as_deref(), Some("DRIFTED"));
        assert_eq!(parsed.firmware.as_deref(), Some("9.99.1"));

        // Escaped key names must decode properly and duplicate keys must fail closed.
        let escaped = r#"{"connectionRes":"1","cameraInfo":{"basicInfo":{"\u006dodel":"ESC-CAM","firmware":"1.0"}}}"#;
        let parsed_esc = parse_k10003_auth_fields(escaped).ok_or("escaped json")?;
        assert_eq!(parsed_esc.model.as_deref(), Some("ESC-CAM"));
        let dup_key = r#"{"connectionRes":"1","connectionRes":"0"}"#;
        assert!(parse_k10003_auth_fields(dup_key).is_none());

        // Ioctl event queue must stay bounded by EVENT_QUEUE_MAX and ignore pre-KAuth Login Ioctls.
        let mut s2 = TutkSession::new(test_cfg()).ok_or("valid session")?;
        s2.phase = Phase::Login;
        s2.handle_msg(StreamMsg::Ioctrl(9999, b"pre-auth".to_vec(), 1), 100);
        assert!(s2.events.is_empty());
        s2.phase = Phase::Streaming;
        for i in 0..(EVENT_QUEUE_MAX + 5) {
            s2.handle_msg(
                StreamMsg::Ioctrl(9999, vec![i as u8], i as u16),
                200 + i as u64,
            );
        }
        assert_eq!(s2.events.len(), EVENT_QUEUE_MAX);
        assert_eq!(s2.stats().events_dropped, 5);
        Ok(())
    }
}
