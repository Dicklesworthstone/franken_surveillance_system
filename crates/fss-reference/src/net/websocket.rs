#![forbid(unsafe_code)]
//! First-party pure-Rust RFC 6455 WebSocket client over non-fatal staged RFC 8446 TLS 1.3
//! ([`crate::notify::tls13::Tls13Stream`]), reusing [`fss_tutk::digest::Sha1`] (`SSO-05`).
//!
//! # Security & Framing Guarantees
//! - Remote endpoints require verified TLS 1.3 with ALPN restricted to `Some(b"http/1.1") | None`
//!   (`h2` and any other protocol are refused fail-closed).
//! - Plaintext `ws://` is refused everywhere except explicit opt-in loopback (`127.0.0.1` or `::1`
//!   with `allow_insecure_loopback_sidecar == true`).
//! - The entire HTTP/1.1 upgrade request (which may carry `Authorization` / API key headers) and
//!   upgrade response head are wrapped in [`Zeroizing<Vec<u8>>`] so early errors never retain key
//!   bytes in heap buffers; `path_and_query` is screened with [`reject_secret_in_endpoint`].
//! - Client→server frames always set `MASK = 1` using fresh 4-byte CSPRNG keys (`OsEntropy` in
//!   production, injectable [`EntropySource`] in deterministic tests) and minimal length encoding.
//! - Server→client frames are strictly validated: masked frames, non-zero `RSV1..3`, reserved
//!   opcodes, fragmented control frames, control payloads `> 125` bytes, non-minimal 16-/64-bit
//!   lengths, 64-bit MSB set, stray continuations, nested data frames, `> max_fragments` frames,
//!   invalid incremental UTF-8 across continuation boundaries, invalid close lengths/codes,
//!   frames received after a peer `Close`, and consecutive ping floods `> max_auto_pongs_per_poll`
//!   (persisting across `WouldBlock`/`TimedOut` and unsolicited `Pong` frames) all fail closed and
//!   latch `fatal = true`.
//! - [`assert_audio_egress_hard_off`] enforces `AudioMode::HardOff && !stages.remote_transfer`
//!   (`ERR-OBSERVER-AUDIO-FORBIDDEN-001`) per `ADR-0017` and `fss-core::audio_governance`.
//!
//! # Non-Claims
//! Does not implement `permessage-deflate` (any unsolicited `Sec-WebSocket-Extensions` header is
//! rejected fail-closed), HTTP `CONNECT` proxy tunneling, WebSocket server mode, reconnect backoff
//! scheduling (owned by `fss-daemon`), P-256 ECDHE (`X25519` only), or OCSP/CRL revocation.

use core::fmt;
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;

use fss_core::TimestampNs;
use fss_core::audio_governance::{AudioMode, AudioStageCapabilities};
use fss_core::text_sanitize::{
    EndpointSecretReason, MAX_ENDPOINT_URL_BYTES, reject_secret_in_endpoint,
};
use fss_tutk::digest::Sha1;
use fss_vault::{EntropySource, OsEntropy, constant_time_eq};
use zeroize::{Zeroize, Zeroizing};

use crate::notify::encode_base64_std;
use crate::notify::tls13::{Tls13Error, Tls13Stream};
use crate::notify::x509::TlsTrustPolicy;

/// Stable error ID for RFC 6455 WebSocket handshake, framing, ALPN, and transport refusals.
pub const ERR_OBSERVER_WS_PROTOCOL_001: &str = "ERR-OBSERVER-WS-PROTOCOL-001";

/// Stable error ID when remote observer audio egress is not locked to `AudioMode::HardOff` with
/// `remote_transfer == false` (`ADR-0017`).
pub const ERR_OBSERVER_AUDIO_FORBIDDEN_001: &str = "ERR-OBSERVER-AUDIO-FORBIDDEN-001";

/// Default maximum payload length of a single RFC 6455 frame (512 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 512 * 1024;

/// Default maximum assembled payload length of a complete data message (1 MiB).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Default maximum byte length of an HTTP/1.1 `101` upgrade response header block (16 KiB).
pub const DEFAULT_MAX_HANDSHAKE_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum number of frames in one fragmented WebSocket data message.
pub const DEFAULT_MAX_FRAGMENTS: usize = 32;

/// Default maximum consecutive automatic `Pong` replies queued without an intervening complete
/// `Text` or `Binary` message (persists across `WouldBlock`/`TimedOut` and unsolicited `Pong`).
pub const DEFAULT_MAX_AUTO_PONGS_PER_POLL: usize = 4;

/// Default heartbeat `Ping` cadence in milliseconds (20 s).
pub const DEFAULT_PING_INTERVAL_MS: u64 = 20_000;

/// Default heartbeat `Pong` timeout in milliseconds (10 s).
pub const DEFAULT_PONG_TIMEOUT_MS: u64 = 10_000;

/// Default close-frame drain timeout in milliseconds (1 s).
pub const DEFAULT_CLOSE_DRAIN_TIMEOUT_MS: u64 = 1_000;

/// Hard upper ceiling on `close_drain_timeout_ms` (1 s).
pub const MAX_CLOSE_DRAIN_TIMEOUT_MS: u64 = 1_000;

/// RFC 6455 §1.3 globally unique identifier appended to `Sec-WebSocket-Key` before SHA-1.
const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 §5.5 maximum control frame payload length in bytes.
const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;

/// Absolute upper sanity ceiling for caller-supplied frame/message/header byte limits (64 MiB).
const ABSOLUTE_MAX_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum outbound HTTP/1.1 upgrade request bytes.
const MAX_OUTBOUND_HANDSHAKE_BYTES: usize = 32 * 1024;

/// Maximum header lines parsed from an HTTP/1.1 `101` upgrade response.
const MAX_RESPONSE_HEADERS: usize = 64;

/// Maximum caller-supplied custom upgrade headers.
const MAX_CUSTOM_HEADERS: usize = 32;

/// Maximum caller-supplied `Sec-WebSocket-Protocol` tokens.
const MAX_OFFERED_SUBPROTOCOLS: usize = 16;

/// Maximum byte length for an individual header name or subprotocol token.
const MAX_HEADER_TOKEN_BYTES: usize = 128;

/// Maximum byte length for an individual custom header value.
const MAX_CUSTOM_HEADER_VALUE_BYTES: usize = 4096;

/// RFC 6455 §5.2 frame opcodes.
const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Reserved HTTP/1.1 headers that callers may not supply in `custom_headers`.
const RESERVED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "upgrade",
    "connection",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-protocol",
    "content-length",
    "transfer-encoding",
];

/// Enforces that remote observer audio egress is unconditionally locked off
/// (`AudioMode::HardOff` and `!stages.remote_transfer`) per `ADR-0017` and
/// `crates/fss-core/src/audio_governance.rs`.
///
/// # Errors
/// Returns [`WsError::AudioEgressForbidden`] (whose [`WsError::error_code`] is
/// [`ERR_OBSERVER_AUDIO_FORBIDDEN_001`]) unless `mode == AudioMode::HardOff` and
/// `!stages.remote_transfer`.
pub fn assert_audio_egress_hard_off(
    mode: AudioMode,
    stages: &AudioStageCapabilities,
) -> Result<(), WsError> {
    if mode == AudioMode::HardOff && !stages.remote_transfer {
        Ok(())
    } else {
        Err(WsError::AudioEgressForbidden)
    }
}

/// Computes the RFC 6455 §1.3 / §4.2.2 `Sec-WebSocket-Accept` header value for a base64
/// `Sec-WebSocket-Key` using first-party [`fss_tutk::digest::Sha1`] and RFC 4648 base64.
///
/// Verified against the RFC 6455 §1.3 known-answer vector:
/// `"dGhlIHNhbXBsZSBub25jZQ=="` -> `"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="`.
#[must_use]
pub fn compute_websocket_accept(sec_websocket_key_b64: &str) -> String {
    let mut input = Zeroizing::new(Vec::with_capacity(
        sec_websocket_key_b64.len() + WS_ACCEPT_GUID.len(),
    ));
    input.extend_from_slice(sec_websocket_key_b64.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID.as_bytes());
    let digest = Sha1::digest(&input);
    encode_base64_std(&digest)
}

/// Returns `true` iff `code` is a valid RFC 6455 wire Close (`0x8`) status code.
///
/// Strictly rejects `0..=999`, `1004`, `1005`, `1006`, `1015`, `1016..=2999`, and `>= 5000`
/// (accepting `1000..=1003`, `1007..=1014`, and `3000..=4999`).
#[must_use]
pub const fn is_valid_wire_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Secret-free error taxonomy for pure-Rust RFC 6455 WebSocket operations.
///
/// Formatting via [`fmt::Display`] or [`fmt::Debug`] never echoes raw header values, endpoint
/// query values, request/response bodies, or secret tokens.
#[derive(Debug)]
pub enum WsError {
    /// Remote observer audio egress attempted without `AudioMode::HardOff && !remote_transfer`.
    AudioEgressForbidden,
    /// Plaintext `ws://` refused (non-loopback host or `allow_insecure_loopback_sidecar == false`).
    InsecurePlaintextRefused(&'static str),
    /// Invalid caller-supplied request field, header, subprotocol, close code, or limit.
    InvalidRequest(&'static str),
    /// Embedded plaintext credential detected in WebSocket path/query target.
    SecretInEndpoint(EndpointSecretReason),
    /// Underlying RFC 8446 TLS 1.3 handshake or record-layer error.
    Tls(Tls13Error),
    /// Peer negotiated a non-HTTP/1.1 ALPN protocol (for example `h2`).
    UnsupportedAlpn,
    /// HTTP/1.1 `101 Switching Protocols` upgrade response failed strict validation.
    HandshakeRejected {
        /// Parsed 3-digit HTTP status code, if a valid HTTP/1.1 status line was received.
        status: Option<u16>,
        /// Static secret-free refusal reason.
        reason: &'static str,
    },
    /// RFC 6455 wire framing, fragmentation, size, UTF-8, or close-code violation.
    Protocol {
        /// Associated RFC 6455 close status code (`1002`, `1007`, or `1009`).
        close_code: u16,
        /// Static secret-free violation description.
        reason: &'static str,
    },
    /// Underlying stream I/O error (`WouldBlock`/`TimedOut` are non-fatal on staged operations).
    Io(io::Error),
    /// Explicit CSPRNG / entropy source failure or degenerate all-zero output.
    EntropyFailed(&'static str),
    /// Connection was already poisoned by a prior fatal protocol or transport error.
    ConnectionFatal,
    /// Outbound frame rejected because a WebSocket Close frame was already sent.
    CloseAlreadySent,
}

impl WsError {
    /// Returns the stable registered FSS error code for this failure.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::AudioEgressForbidden => ERR_OBSERVER_AUDIO_FORBIDDEN_001,
            Self::Tls(err) => match err.cert_error_code() {
                Some(code) => code,
                None => ERR_OBSERVER_WS_PROTOCOL_001,
            },
            _ => ERR_OBSERVER_WS_PROTOCOL_001,
        }
    }

    /// Returns the RFC 6455 wire close code associated with a [`Self::Protocol`] failure, if any.
    #[must_use]
    pub const fn close_code(&self) -> Option<u16> {
        match self {
            Self::Protocol { close_code, .. } => Some(*close_code),
            _ => None,
        }
    }

    /// Returns `true` if this error represents a retryable non-blocking `WouldBlock` or `TimedOut`.
    #[must_use]
    pub fn is_would_block_or_timeout(&self) -> bool {
        match self {
            Self::Io(err) => is_retryable_io(err),
            Self::Tls(err) => err.is_timeout(),
            _ => false,
        }
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AudioEgressForbidden => write!(
                f,
                "{ERR_OBSERVER_AUDIO_FORBIDDEN_001}: remote observer audio egress forbidden unless AudioMode::HardOff and remote_transfer == false"
            ),
            Self::InsecurePlaintextRefused(reason) => {
                write!(
                    f,
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: insecure plaintext WebSocket refused: {reason}"
                )
            }
            Self::InvalidRequest(reason) => {
                write!(
                    f,
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: invalid WebSocket request: {reason}"
                )
            }
            Self::SecretInEndpoint(reason) => {
                write!(f, "{ERR_OBSERVER_WS_PROTOCOL_001}: {reason}")
            }
            Self::Tls(err) => write!(f, "{}: {err}", self.error_code()),
            Self::UnsupportedAlpn => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: TLS negotiated unsupported ALPN protocol (only http/1.1 or none allowed)"
            ),
            Self::HandshakeRejected {
                status: Some(code),
                reason,
            } => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket handshake rejected (HTTP {code}): {reason}"
            ),
            Self::HandshakeRejected {
                status: None,
                reason,
            } => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket handshake rejected: {reason}"
            ),
            Self::Protocol { close_code, reason } => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket protocol error ({close_code}): {reason}"
            ),
            Self::Io(err) => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket transport I/O error: {:?}",
                err.kind()
            ),
            Self::EntropyFailed(reason) => {
                write!(
                    f,
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: entropy failure: {reason}"
                )
            }
            Self::ConnectionFatal => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket connection poisoned by prior fatal error"
            ),
            Self::CloseAlreadySent => write!(
                f,
                "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket write refused after Close frame was sent"
            ),
        }
    }
}

impl std::error::Error for WsError {}

/// Bounded wire, fragmentation, and timing ceilings for [`PureRustWsClient`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WsLimits {
    /// Maximum payload bytes permitted in a single RFC 6455 frame (default: `512 * 1024`).
    pub max_frame_bytes: usize,
    /// Maximum assembled payload bytes permitted for one data message (default: `1024 * 1024`).
    pub max_message_bytes: usize,
    /// Maximum byte length of the HTTP/1.1 `101` response header block (default: `16 * 1024`).
    pub max_handshake_header_bytes: usize,
    /// Maximum number of frames composing a single fragmented data message (default: `32`).
    pub max_fragments: usize,
    /// Maximum consecutive automatic `Pong` replies queued without an intervening complete `Text`
    /// or `Binary` message (default: `4`; persists across `WouldBlock`/`TimedOut` and `Pong`).
    pub max_auto_pongs_per_poll: usize,
    /// Periodic `Ping` interval in milliseconds (default: `20_000`).
    pub ping_interval_ms: u64,
    /// Maximum wait for a `Pong` response in milliseconds (default: `10_000`).
    pub pong_timeout_ms: u64,
    /// Maximum close-frame drain wait in milliseconds (default: `1_000`, clamped `<= 1_000`).
    pub close_drain_timeout_ms: u64,
}

impl Default for WsLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_handshake_header_bytes: DEFAULT_MAX_HANDSHAKE_HEADER_BYTES,
            max_fragments: DEFAULT_MAX_FRAGMENTS,
            max_auto_pongs_per_poll: DEFAULT_MAX_AUTO_PONGS_PER_POLL,
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            pong_timeout_ms: DEFAULT_PONG_TIMEOUT_MS,
            close_drain_timeout_ms: DEFAULT_CLOSE_DRAIN_TIMEOUT_MS,
        }
    }
}

impl WsLimits {
    /// Validates bounds and returns a copy with `close_drain_timeout_ms` clamped to `<= 1_000`.
    ///
    /// # Errors
    /// Returns [`WsError::InvalidRequest`] if any required limit is zero or exceeds the hard
    /// 64 MiB ceiling.
    pub fn validated(mut self) -> Result<Self, WsError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > ABSOLUTE_MAX_LIMIT_BYTES {
            return Err(WsError::InvalidRequest(
                "max_frame_bytes must be within 1..=64 MiB",
            ));
        }
        if self.max_message_bytes == 0 || self.max_message_bytes > ABSOLUTE_MAX_LIMIT_BYTES {
            return Err(WsError::InvalidRequest(
                "max_message_bytes must be within 1..=64 MiB",
            ));
        }
        if self.max_handshake_header_bytes == 0
            || self.max_handshake_header_bytes > ABSOLUTE_MAX_LIMIT_BYTES
        {
            return Err(WsError::InvalidRequest(
                "max_handshake_header_bytes must be within 1..=64 MiB",
            ));
        }
        if self.max_fragments == 0 || self.max_fragments > 4096 {
            return Err(WsError::InvalidRequest(
                "max_fragments must be within 1..=4096",
            ));
        }
        if self.max_auto_pongs_per_poll > 256 {
            return Err(WsError::InvalidRequest(
                "max_auto_pongs_per_poll must be <= 256",
            ));
        }
        if self.close_drain_timeout_ms > MAX_CLOSE_DRAIN_TIMEOUT_MS {
            self.close_drain_timeout_ms = MAX_CLOSE_DRAIN_TIMEOUT_MS;
        }
        Ok(self)
    }
}

/// Underlying stream transport for [`PureRustWsClient`].
///
/// [`WsTransport::PlaintextLoopback`] is ONLY accepted when `host` is literally `"127.0.0.1"` or
/// `"::1"` **and** `allow_insecure_loopback_sidecar == true`. Use
/// [`WsTransport::plaintext_loopback`] or [`PureRustWsClient::connect_loopback_plaintext`] to
/// enforce this invariant at construction time.
pub enum WsTransport<S: Read + Write> {
    /// Verified RFC 8446 TLS 1.3 transport (`wss://`).
    Tls(Box<Tls13Stream<S>>),
    /// Explicit opt-in plaintext loopback sidecar transport (`ws://127.0.0.1` or `ws://[::1]`).
    PlaintextLoopback(S),
}

impl<S: Read + Write> WsTransport<S> {
    /// Wraps an established [`Tls13Stream`] as a [`WsTransport::Tls`].
    #[must_use]
    pub fn tls(stream: Tls13Stream<S>) -> Self {
        Self::Tls(Box::new(stream))
    }

    /// Constructs [`WsTransport::PlaintextLoopback`] ONLY if `allow_insecure_loopback_sidecar` is
    /// `true` and `host` is strictly `"127.0.0.1"` or `"::1"`.
    ///
    /// # Errors
    /// Returns [`WsError::InsecurePlaintextRefused`] otherwise.
    pub fn plaintext_loopback(
        stream: S,
        host: &str,
        allow_insecure_loopback_sidecar: bool,
    ) -> Result<Self, WsError> {
        verify_loopback_plaintext_allowed(host, allow_insecure_loopback_sidecar)?;
        Ok(Self::PlaintextLoopback(stream))
    }

    /// Returns `true` if this transport is protected by TLS 1.3.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    /// Borrows the inner raw stream `S`.
    #[must_use]
    pub fn inner_stream(&self) -> &S {
        match self {
            Self::Tls(tls) => tls.get_ref(),
            Self::PlaintextLoopback(stream) => stream,
        }
    }

    /// Borrows the inner [`Tls13Stream`] when running over TLS 1.3.
    #[must_use]
    pub fn tls_stream(&self) -> Option<&Tls13Stream<S>> {
        match self {
            Self::Tls(tls) => Some(tls),
            Self::PlaintextLoopback(_) => None,
        }
    }

    fn default_port(&self) -> u16 {
        match self {
            Self::Tls(_) => 443,
            Self::PlaintextLoopback(_) => 80,
        }
    }

    fn buffered_read_bytes(&self) -> usize {
        match self {
            Self::Tls(tls) => tls.buffered_plaintext_len(),
            Self::PlaintextLoopback(_) => 0,
        }
    }

    fn pending_write_bytes(&self) -> usize {
        match self {
            Self::Tls(tls) => tls.pending_write_bytes(),
            Self::PlaintextLoopback(_) => 0,
        }
    }

    fn has_pending_flush(&self) -> bool {
        match self {
            Self::Tls(tls) => tls.has_pending_flush(),
            Self::PlaintextLoopback(_) => false,
        }
    }

    fn try_read(&mut self, out: &mut [u8]) -> Result<usize, WsError> {
        match self {
            Self::Tls(tls) => tls.try_read_application_data(out).map_err(WsError::Tls),
            Self::PlaintextLoopback(stream) => loop {
                match stream.read(out) {
                    Ok(n) if n <= out.len() => return Ok(n),
                    Ok(_) => {
                        return Err(WsError::Protocol {
                            close_code: 1002,
                            reason: "underlying stream read returned more bytes than requested",
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(WsError::Io(err)),
                }
            },
        }
    }

    fn try_write(&mut self, data: &[u8]) -> Result<usize, WsError> {
        match self {
            Self::Tls(tls) => tls.try_write_application_data(data).map_err(WsError::Tls),
            Self::PlaintextLoopback(stream) => {
                if data.is_empty() {
                    return Ok(0);
                }
                loop {
                    match stream.write(data) {
                        Ok(0) => {
                            return Err(WsError::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF writing plaintext loopback stream",
                            )));
                        }
                        Ok(n) if n <= data.len() => return Ok(n),
                        Ok(_) => {
                            return Err(WsError::Protocol {
                                close_code: 1002,
                                reason: "underlying stream write returned more bytes than requested",
                            });
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => return Err(WsError::Io(err)),
                    }
                }
            }
        }
    }

    fn flush_pending(&mut self) -> Result<(), WsError> {
        match self {
            Self::Tls(tls) => tls.flush_pending_writes().map(|_| ()).map_err(WsError::Tls),
            Self::PlaintextLoopback(stream) => loop {
                match stream.flush() {
                    Ok(()) => return Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(WsError::Io(err)),
                }
            },
        }
    }

    fn queue_tls_close_notify(&mut self) -> Result<(), WsError> {
        match self {
            Self::Tls(tls) => tls.queue_close_notify().map_err(WsError::Tls),
            Self::PlaintextLoopback(_) => Ok(()),
        }
    }
}

/// Decoded RFC 6455 WebSocket message or control frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WsMessage {
    /// Complete strict UTF-8 validated text message (`0x1` plus any `0x0` continuations).
    Text(String),
    /// Complete binary message (`0x2` plus any `0x0` continuations).
    Binary(Vec<u8>),
    /// Control `Ping` frame (`0x9`, payload `<= 125` bytes).
    Ping(Vec<u8>),
    /// Control `Pong` frame (`0xA`, payload `<= 125` bytes).
    Pong(Vec<u8>),
    /// Control `Close` frame (`0x8`, optional validated wire status code and UTF-8 reason).
    Close {
        /// Validated RFC 6455 wire close status code, or `None` if the frame payload was empty.
        code: Option<u16>,
        /// Validated UTF-8 close reason (empty when omitted).
        reason: String,
    },
}

struct FragmentAccumulator {
    is_text: bool,
    data: Vec<u8>,
    utf8_valid_up_to: usize,
    fragment_count: usize,
}

impl FragmentAccumulator {
    fn new(is_text: bool) -> Self {
        Self {
            is_text,
            data: Vec::new(),
            utf8_valid_up_to: 0,
            fragment_count: 0,
        }
    }

    /// Appends one data fragment and performs incremental strict UTF-8 validation across
    /// continuation boundaries when `self.is_text` is `true`.
    fn push_fragment(&mut self, payload: &[u8], fin: bool) -> Result<(), ()> {
        self.data.extend_from_slice(payload);
        self.fragment_count += 1;
        if !self.is_text {
            return Ok(());
        }
        let tail = &self.data[self.utf8_valid_up_to..];
        match core::str::from_utf8(tail) {
            Ok(_) => {
                self.utf8_valid_up_to = self.data.len();
                Ok(())
            }
            Err(err) => {
                self.utf8_valid_up_to += err.valid_up_to();
                if err.error_len().is_some() || fin {
                    Err(())
                } else {
                    // Valid 1..=3 byte prefix of a multi-byte UTF-8 codepoint split across frames.
                    Ok(())
                }
            }
        }
    }
}

impl Drop for FragmentAccumulator {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

enum FramePeek {
    NeedMore,
    Complete {
        fin: bool,
        opcode: u8,
        header_len: usize,
        payload_len: usize,
    },
    ProtocolError {
        close_code: u16,
        reason: &'static str,
    },
}

/// Pure-Rust, zero-`unsafe`, non-blocking RFC 6455 WebSocket client.
pub struct PureRustWsClient<S: Read + Write> {
    transport: WsTransport<S>,
    limits: WsLimits,
    entropy: Box<dyn EntropySource + Send>,
    negotiated_subprotocol: Option<String>,
    recv_wire_buf: Zeroizing<Vec<u8>>,
    recv_wire_pos: usize,
    send_wire_buf: Zeroizing<Vec<u8>>,
    send_wire_pos: usize,
    frag_state: Option<FragmentAccumulator>,
    close_sent: bool,
    close_received: bool,
    fatal: bool,
    auto_pongs_sent: u64,
    consecutive_auto_pongs: usize,
}

impl<S: Read + Write> fmt::Debug for PureRustWsClient<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PureRustWsClient")
            .field("is_tls", &self.transport.is_tls())
            .field("negotiated_subprotocol", &self.negotiated_subprotocol)
            .field("buffered_read_bytes", &self.buffered_read_bytes())
            .field("pending_write_bytes", &self.pending_write_bytes())
            .field("close_sent", &self.close_sent)
            .field("close_received", &self.close_received)
            .field("fatal", &self.fatal)
            .field("auto_pongs_sent", &self.auto_pongs_sent)
            .field("consecutive_auto_pongs", &self.consecutive_auto_pongs)
            .field("limits", &self.limits)
            .finish()
    }
}

impl<S: Read + Write> PureRustWsClient<S> {
    /// Connects over verified RFC 8446 TLS 1.3 (`wss://`) using [`OsEntropy`] and completes the
    /// RFC 6455 HTTP/1.1 `101 Switching Protocols` upgrade handshake.
    ///
    /// Offers ALPN `&[b"http/1.1"]` and accepts only `Some(b"http/1.1") | None` (rejecting `h2` or
    /// any other negotiated protocol fail-closed).
    ///
    /// # Errors
    /// Returns [`WsError`] on invalid inputs, embedded endpoint secrets, TLS/X.509 failures,
    /// unsupported ALPN, entropy failure, I/O error, or strict HTTP `101` validation failure.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_tls(
        stream: S,
        host: &str,
        port: u16,
        path_and_query: &str,
        custom_headers: &[(&str, &str)],
        offered_subprotocols: &[&str],
        trust_policy: &TlsTrustPolicy,
        now_unix_secs: i64,
        limits: WsLimits,
    ) -> Result<Self, WsError> {
        Self::connect_tls_with_entropy(
            stream,
            host,
            port,
            path_and_query,
            custom_headers,
            offered_subprotocols,
            trust_policy,
            now_unix_secs,
            limits,
            Box::new(OsEntropy::new()),
        )
    }

    /// Same as [`Self::connect_tls`], with an explicit injectable [`EntropySource`] for
    /// deterministic tests and laboratories.
    ///
    /// Production callers should use [`Self::connect_tls`] (backed by [`OsEntropy`]).
    ///
    /// # Errors
    /// Returns [`WsError`] on invalid inputs, embedded endpoint secrets, TLS/X.509 failures,
    /// unsupported ALPN, entropy failure, I/O error, or strict HTTP `101` validation failure.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_tls_with_entropy(
        stream: S,
        host: &str,
        port: u16,
        path_and_query: &str,
        custom_headers: &[(&str, &str)],
        offered_subprotocols: &[&str],
        trust_policy: &TlsTrustPolicy,
        now_unix_secs: i64,
        limits: WsLimits,
        mut entropy: Box<dyn EntropySource + Send>,
    ) -> Result<Self, WsError> {
        // Validate all caller inputs pre-send before performing any TLS network I/O.
        let limits = limits.validated()?;
        validate_host(host)?;
        validate_port(port)?;
        validate_path_and_query(path_and_query)?;
        validate_custom_headers(custom_headers)?;
        validate_offered_subprotocols(offered_subprotocols)?;

        let now = TimestampNs(i128::from(now_unix_secs) * 1_000_000_000);
        let tls = Tls13Stream::connect_client_with_alpn(
            stream,
            host,
            trust_policy,
            now,
            &mut *entropy,
            &[b"http/1.1"],
        )
        .map_err(WsError::Tls)?;
        verify_http11_alpn(tls.negotiated_alpn())?;

        Self::handshake_over_transport(
            WsTransport::Tls(Box::new(tls)),
            host,
            port,
            path_and_query,
            custom_headers,
            offered_subprotocols,
            false,
            limits,
            entropy,
        )
    }

    /// Connects over plaintext loopback (`ws://127.0.0.1` or `ws://[::1]`) using [`OsEntropy`]
    /// when `allow_insecure_loopback_sidecar` is explicitly `true`.
    ///
    /// Refuses all other hosts (including `"localhost"` and public/LAN hosts) and refuses loopback
    /// whenever `allow_insecure_loopback_sidecar` is `false`.
    ///
    /// # Errors
    /// Returns [`WsError::InsecurePlaintextRefused`] if the loopback policy fails, or [`WsError`]
    /// on input, entropy, I/O, or HTTP `101` validation errors.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_loopback_plaintext(
        stream: S,
        host: &str,
        port: u16,
        path_and_query: &str,
        custom_headers: &[(&str, &str)],
        offered_subprotocols: &[&str],
        allow_insecure_loopback_sidecar: bool,
        limits: WsLimits,
    ) -> Result<Self, WsError> {
        let transport =
            WsTransport::plaintext_loopback(stream, host, allow_insecure_loopback_sidecar)?;
        Self::handshake_over_transport(
            transport,
            host,
            port,
            path_and_query,
            custom_headers,
            offered_subprotocols,
            allow_insecure_loopback_sidecar,
            limits,
            Box::new(OsEntropy::new()),
        )
    }

    /// Performs the RFC 6455 HTTP/1.1 `101 Switching Protocols` upgrade handshake over an already
    /// established [`WsTransport`] with an explicit [`EntropySource`].
    ///
    /// Enforces both ALPN restriction (`None | Some(b"http/1.1")`) on TLS transports and the strict
    /// loopback opt-in policy (`127.0.0.1` / `::1` and `allow_insecure_loopback_sidecar == true`)
    /// on plaintext transports. Any bytes coalesced immediately after `\r\n\r\n` are carried into
    /// the client receive buffer without loss.
    ///
    /// # Errors
    /// Returns [`WsError`] on policy refusal, invalid inputs, embedded endpoint secrets, degenerate
    /// all-zero CSPRNG `Sec-WebSocket-Key`, I/O failure, or strict HTTP `101` mismatch.
    #[allow(clippy::too_many_arguments)]
    pub fn handshake_over_transport(
        mut transport: WsTransport<S>,
        host: &str,
        port: u16,
        path_and_query: &str,
        custom_headers: &[(&str, &str)],
        offered_subprotocols: &[&str],
        allow_insecure_loopback_sidecar: bool,
        limits: WsLimits,
        mut entropy: Box<dyn EntropySource + Send>,
    ) -> Result<Self, WsError> {
        match &transport {
            WsTransport::Tls(tls) => verify_http11_alpn(tls.negotiated_alpn())?,
            WsTransport::PlaintextLoopback(_) => {
                verify_loopback_plaintext_allowed(host, allow_insecure_loopback_sidecar)?;
            }
        }
        let limits = limits.validated()?;
        validate_host(host)?;
        validate_port(port)?;
        validate_path_and_query(path_and_query)?;
        validate_custom_headers(custom_headers)?;
        validate_offered_subprotocols(offered_subprotocols)?;

        let mut key_raw = Zeroizing::new([0_u8; 16]);
        entropy
            .fill_bytes(&mut *key_raw)
            .map_err(|_| WsError::EntropyFailed("failed to generate Sec-WebSocket-Key"))?;
        if *key_raw == [0_u8; 16] {
            return Err(WsError::EntropyFailed(
                "refused degenerate all-zero Sec-WebSocket-Key",
            ));
        }
        let key_b64 = Zeroizing::new(encode_base64_std(&*key_raw));

        let req_buf = build_upgrade_request(
            host,
            port,
            transport.default_port(),
            path_and_query,
            &key_b64,
            offered_subprotocols,
            custom_headers,
        )?;
        write_all_staged(&mut transport, &req_buf)?;
        drop(req_buf);

        let mut resp_raw = Zeroizing::new(Vec::with_capacity(
            512.min(limits.max_handshake_header_bytes),
        ));
        let mut scanned_from = 0_usize;
        let mut scratch = Zeroizing::new([0_u8; 4096]);
        let header_end = loop {
            let search_start = scanned_from.saturating_sub(3);
            if let Some(rel) = find_header_terminator(&resp_raw[search_start..]) {
                break search_start + rel;
            }
            scanned_from = resp_raw.len();
            let remaining = limits
                .max_handshake_header_bytes
                .saturating_sub(resp_raw.len());
            if remaining == 0 {
                return Err(WsError::HandshakeRejected {
                    status: None,
                    reason: "HTTP handshake response headers exceed max_handshake_header_bytes",
                });
            }
            let to_read = remaining.min(scratch.len());
            let count = transport.try_read(&mut scratch[..to_read])?;
            if count == 0 {
                return Err(WsError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during WebSocket HTTP upgrade response",
                )));
            }
            resp_raw.extend_from_slice(&scratch[..count]);
        };

        let head_bytes = &resp_raw[..header_end - 4];
        let negotiated_subprotocol =
            validate_upgrade_response(head_bytes, &key_b64, offered_subprotocols)?;

        let mut coalesced = Zeroizing::new(Vec::new());
        if header_end < resp_raw.len() {
            coalesced.extend_from_slice(&resp_raw[header_end..]);
        }
        drop(resp_raw);

        Ok(Self {
            transport,
            limits,
            entropy,
            negotiated_subprotocol,
            recv_wire_buf: coalesced,
            recv_wire_pos: 0,
            send_wire_buf: Zeroizing::new(Vec::new()),
            send_wire_pos: 0,
            frag_state: None,
            close_sent: false,
            close_received: false,
            fatal: false,
            auto_pongs_sent: 0,
            consecutive_auto_pongs: 0,
        })
    }

    /// Returns the negotiated `Sec-WebSocket-Protocol` token, if the server selected one.
    #[must_use]
    pub fn negotiated_subprotocol(&self) -> Option<&str> {
        self.negotiated_subprotocol.as_deref()
    }

    /// Returns the validated (and clamped) [`WsLimits`] active on this connection.
    #[must_use]
    pub const fn limits(&self) -> WsLimits {
        self.limits
    }

    /// Returns `true` if a fatal protocol or non-retryable transport error has poisoned this client.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        self.fatal
    }

    /// Returns `true` once a client→server Close (`0x8`) frame has been queued or sent.
    #[must_use]
    pub const fn close_sent(&self) -> bool {
        self.close_sent
    }

    /// Returns `true` once a valid server→client Close (`0x8`) frame has been received.
    #[must_use]
    pub const fn close_received(&self) -> bool {
        self.close_received
    }

    /// Returns total automatic `Pong` frames queued in response to server `Ping` frames.
    #[must_use]
    pub const fn auto_pongs_sent(&self) -> u64 {
        self.auto_pongs_sent
    }

    /// Returns total outbound bytes still queued in the WebSocket staging buffer plus the
    /// underlying TLS 1.3 ciphertext staging buffer.
    #[must_use]
    pub fn pending_write_bytes(&self) -> usize {
        self.send_wire_buf
            .len()
            .saturating_sub(self.send_wire_pos)
            .saturating_add(self.transport.pending_write_bytes())
    }

    /// Returns `true` if encrypted TLS 1.3 ciphertext bytes have been written to the underlying
    /// stream since the last successful [`Write::flush`] (always `false` for plaintext loopback
    /// transports).
    ///
    /// On buffered TLS writers, callers draining non-blocking sends should continue driving
    /// [`Self::flush`] until both [`Self::pending_write_bytes`] returns `0` and
    /// `has_pending_flush()` returns `false`.
    #[must_use]
    pub fn has_pending_flush(&self) -> bool {
        self.transport.has_pending_flush()
    }

    /// Returns total unread wire/plaintext bytes already buffered locally (including any coalesced
    /// post-`101` bytes and buffered TLS 1.3 plaintext).
    #[must_use]
    pub fn buffered_read_bytes(&self) -> usize {
        self.recv_wire_buf
            .len()
            .saturating_sub(self.recv_wire_pos)
            .saturating_add(self.transport.buffered_read_bytes())
    }

    /// Borrows the underlying [`WsTransport`] (for example to inspect the verified TLS peer
    /// certificate or adjust socket non-blocking mode after the upgrade handshake).
    #[must_use]
    pub const fn transport_ref(&self) -> &WsTransport<S> {
        &self.transport
    }

    /// Queues a masked single-frame UTF-8 text message (`0x1`, `FIN = 1`) and attempts a
    /// non-blocking flush.
    ///
    /// `WouldBlock`/`TimedOut` during the flush is **non-fatal**; drive [`Self::flush`] until
    /// [`Self::pending_write_bytes`] returns `0` and [`Self::has_pending_flush`] returns `false`.
    /// If the outbound staging buffer is already full, returns `Err(WsError::Io(WouldBlock))`
    /// without setting `fatal` or queueing the frame.
    ///
    /// # Errors
    /// Returns [`WsError`] if the connection is fatal, Close was already sent, the payload exceeds
    /// `max_frame_bytes` or `max_message_bytes`, entropy fails, backpressure applies, or the
    /// transport suffers a non-retryable I/O error.
    pub fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.send_data_frame(OPCODE_TEXT, text.as_bytes())
    }

    /// Queues a masked single-frame binary message (`0x2`, `FIN = 1`) and attempts a non-blocking
    /// flush.
    ///
    /// `WouldBlock`/`TimedOut` during the flush is **non-fatal**; drive [`Self::flush`] until
    /// [`Self::pending_write_bytes`] returns `0` and [`Self::has_pending_flush`] returns `false`.
    ///
    /// # Errors
    /// Returns [`WsError`] under the same conditions as [`Self::send_text`].
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        self.send_data_frame(OPCODE_BINARY, data)
    }

    /// Queues a masked control `Ping` frame (`0x9`, `FIN = 1`, payload `<= 125` bytes) and
    /// attempts a non-blocking flush.
    ///
    /// # Errors
    /// Returns [`WsError`] if fatal, Close already sent, payload `> 125` bytes, entropy fails,
    /// control buffer is full, or transport hits a non-retryable error.
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.send_control_frame(OPCODE_PING, payload)
    }

    /// Queues a masked control `Pong` frame (`0xA`, `FIN = 1`, payload `<= 125` bytes) and
    /// attempts a non-blocking flush.
    ///
    /// # Errors
    /// Returns [`WsError`] if fatal, Close already sent, payload `> 125` bytes, entropy fails,
    /// control buffer is full, or transport hits a non-retryable error.
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.send_control_frame(OPCODE_PONG, payload)
    }

    /// Queues a masked control `Close` frame (`0x8`, `FIN = 1`) at most once (`close_sent` latch)
    /// and attempts a non-blocking flush.
    ///
    /// Calling `send_close` again after a Close frame has already been queued is a no-op aside from
    /// attempting a best-effort non-blocking flush of any remaining staged bytes.
    ///
    /// # Errors
    /// Returns [`WsError::ConnectionFatal`] if already poisoned, [`WsError::InvalidRequest`] for an
    /// invalid wire status code, a non-empty reason without a status code, or a payload exceeding
    /// 125 bytes, or a non-retryable transport/entropy error.
    pub fn send_close(&mut self, code: Option<u16>, reason: &str) -> Result<(), WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        if self.close_sent {
            return self.flush_best_effort();
        }
        let mut payload = Zeroizing::new(Vec::new());
        match code {
            None => {
                if !reason.is_empty() {
                    return Err(WsError::InvalidRequest(
                        "close reason requires a close status code",
                    ));
                }
            }
            Some(c) => {
                if !is_valid_wire_close_code(c) {
                    return Err(WsError::InvalidRequest(
                        "invalid RFC 6455 wire close status code",
                    ));
                }
                if 2_usize.saturating_add(reason.len()) > MAX_CONTROL_PAYLOAD_BYTES {
                    return Err(WsError::InvalidRequest(
                        "close frame payload exceeds 125 bytes",
                    ));
                }
                payload.extend_from_slice(&c.to_be_bytes());
                payload.extend_from_slice(reason.as_bytes());
            }
        }
        self.enqueue_masked_frame(OPCODE_CLOSE, &payload, true, true)?;
        self.close_sent = true;
        self.flush_best_effort()
    }

    /// Queues a TLS 1.3 `close_notify` alert after any staged WebSocket bytes have been drained
    /// (no-op on plaintext loopback transports).
    ///
    /// # Errors
    /// Returns [`WsError::ConnectionFatal`] if fatal, `WouldBlock` if WebSocket bytes are still
    /// waiting to be handed to the TLS layer, or a TLS/transport error.
    pub fn queue_tls_close_notify(&mut self) -> Result<(), WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        if self.send_wire_pos < self.send_wire_buf.len() {
            self.flush()?;
        }
        self.transport.queue_tls_close_notify().inspect_err(|err| {
            if !err.is_would_block_or_timeout() {
                self.fatal = true;
            }
        })
    }

    /// Flushes staged outbound WebSocket frame bytes and any queued TLS 1.3 ciphertext (including
    /// `KeyUpdate(0)` replies).
    ///
    /// On `WouldBlock` or `TimedOut`, preserves exact buffer offsets and returns `Err(err)`
    /// **without** latching `fatal = true`.
    ///
    /// # Errors
    /// Returns [`WsError::ConnectionFatal`] if poisoned, a retryable `WouldBlock`/`TimedOut` error,
    /// or a fatal transport/TLS error (latching `fatal = true`).
    pub fn flush(&mut self) -> Result<(), WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        while self.send_wire_pos < self.send_wire_buf.len() {
            match self
                .transport
                .try_write(&self.send_wire_buf[self.send_wire_pos..])
            {
                Ok(0) => {
                    self.fatal = true;
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "transport accepted 0 bytes while flushing WebSocket frame",
                    )));
                }
                Ok(n) => {
                    self.send_wire_pos += n;
                }
                Err(err) if err.is_would_block_or_timeout() => return Err(err),
                Err(err) => {
                    self.fatal = true;
                    return Err(err);
                }
            }
        }
        if !self.send_wire_buf.is_empty() {
            self.send_wire_buf.zeroize();
            self.send_wire_buf.clear();
            self.send_wire_pos = 0;
        }
        match self.transport.flush_pending() {
            Ok(()) => Ok(()),
            Err(err) if err.is_would_block_or_timeout() => Err(err),
            Err(err) => {
                self.fatal = true;
                Err(err)
            }
        }
    }

    /// Non-blockingly polls for the next complete RFC 6455 message or control notification.
    ///
    /// - Returns `Ok(None)` without setting `fatal` when the underlying transport yields
    ///   `WouldBlock` or `TimedOut` mid-record or mid-frame, or on clean EOF after a valid `Close`.
    /// - Control frames (`Ping`, `Pong`, `Close`) may interleave inside active fragmented data
    ///   messages without resetting the fragment accumulator.
    /// - Inbound `Ping` frames automatically queue a masked `Pong` echoing the ping payload (when
    ///   `!close_sent`) and continue polling; receiving more than `limits.max_auto_pongs_per_poll`
    ///   consecutive pings without an intervening complete `Text` or `Binary` message (persisting
    ///   across `WouldBlock`/`TimedOut` and unsolicited `Pong` frames) fails closed
    ///   (`1002` + `fatal = true`).
    /// - Inbound `Close` frames validate payload length (`!= 1`), wire close code, and strict UTF-8
    ///   reason, and echo a single masked `Close` status code at most once (`close_sent` latch)
    ///   without latching `fatal` on simultaneous peer teardown errors. Per RFC 6455 §5.5.1, any
    ///   subsequent frame received after a valid peer `Close` fails closed (`1002` + `fatal = true`).
    /// - All protocol violations send a best-effort Close frame, latch `fatal = true`, and return
    ///   `Err(WsError::Protocol { close_code, reason })`.
    ///
    /// # Errors
    /// Returns [`WsError`] on prior fatal poison, RFC 6455 protocol violation, abrupt EOF without
    /// a preceding `Close`, or non-retryable TLS/transport error.
    pub fn poll_message(&mut self) -> Result<Option<WsMessage>, WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        loop {
            let avail = &self.recv_wire_buf[self.recv_wire_pos..];
            if self.close_received {
                if !avail.is_empty() {
                    return Err(
                        self.fail_protocol(1002, "unexpected frame received after peer Close")
                    );
                }
                if !self.read_more_wire_bytes()? {
                    return Ok(None);
                }
                continue;
            }
            match peek_server_frame(avail, &self.limits, self.frag_state.as_ref()) {
                FramePeek::ProtocolError { close_code, reason } => {
                    return Err(self.fail_protocol(close_code, reason));
                }
                FramePeek::Complete {
                    fin,
                    opcode,
                    header_len,
                    payload_len,
                } => {
                    let start = self.recv_wire_pos + header_len;
                    let end = start + payload_len;
                    match opcode {
                        OPCODE_PING => {
                            let payload = self.recv_wire_buf[start..end].to_vec();
                            self.advance_recv_pos(end);
                            if self.consecutive_auto_pongs >= self.limits.max_auto_pongs_per_poll {
                                return Err(self.fail_protocol(
                                    1002,
                                    "peer ping flood exceeded max_auto_pongs_per_poll",
                                ));
                            }
                            self.consecutive_auto_pongs += 1;
                            if !self.close_sent {
                                if let Err(err) =
                                    self.enqueue_masked_frame(OPCODE_PONG, &payload, true, true)
                                {
                                    if err.is_would_block_or_timeout() {
                                        return Err(self.fail_protocol(
                                            1002,
                                            "outbound control staging buffer saturated by peer pings",
                                        ));
                                    }
                                    self.fatal = true;
                                    return Err(err);
                                }
                                self.auto_pongs_sent = self.auto_pongs_sent.saturating_add(1);
                                self.flush_best_effort()?;
                            }
                        }
                        OPCODE_PONG => {
                            let payload = self.recv_wire_buf[start..end].to_vec();
                            self.advance_recv_pos(end);
                            return Ok(Some(WsMessage::Pong(payload)));
                        }
                        OPCODE_CLOSE => {
                            let payload = self.recv_wire_buf[start..end].to_vec();
                            self.advance_recv_pos(end);
                            let (code, reason) = match payload.len() {
                                0 => (None, String::new()),
                                1 => {
                                    return Err(self.fail_protocol(
                                        1002,
                                        "close frame payload length 1 is invalid",
                                    ));
                                }
                                _ => {
                                    let raw_code = u16::from_be_bytes([payload[0], payload[1]]);
                                    if !is_valid_wire_close_code(raw_code) {
                                        return Err(self.fail_protocol(
                                            1002,
                                            "invalid RFC 6455 wire close status code",
                                        ));
                                    }
                                    let reason = String::from_utf8(payload[2..].to_vec()).map_err(
                                        |err| {
                                            let mut bad = err.into_bytes();
                                            bad.zeroize();
                                            self.fail_protocol(
                                                1007,
                                                "invalid UTF-8 in close frame reason",
                                            )
                                        },
                                    )?;
                                    (Some(raw_code), reason)
                                }
                            };
                            self.close_received = true;
                            if !self.close_sent {
                                let echo_payload = code.map(u16::to_be_bytes);
                                let echo_slice: &[u8] = match &echo_payload {
                                    Some(bytes) => bytes.as_slice(),
                                    None => &[],
                                };
                                // Enqueue and flush the Close echo without latching `self.fatal`:
                                // a peer tearing down immediately after sending Close may trigger
                                // `BrokenPipe`/`ConnectionReset`, and if `send_wire_buf` remains
                                // full after a non-fatal best-effort flush we omit the echo rather
                                // than poisoning subsequent clean EOF handling.
                                if self
                                    .enqueue_masked_frame(OPCODE_CLOSE, echo_slice, true, false)
                                    .is_ok()
                                {
                                    self.close_sent = true;
                                    let _ = self.flush_best_effort_without_fatal();
                                }
                            }
                            return Ok(Some(WsMessage::Close { code, reason }));
                        }
                        OPCODE_TEXT if fin => {
                            let payload = self.recv_wire_buf[start..end].to_vec();
                            self.advance_recv_pos(end);
                            let text = String::from_utf8(payload).map_err(|err| {
                                let mut bad = err.into_bytes();
                                bad.zeroize();
                                self.fail_protocol(1007, "invalid UTF-8 in WebSocket text frame")
                            })?;
                            self.consecutive_auto_pongs = 0;
                            return Ok(Some(WsMessage::Text(text)));
                        }
                        OPCODE_BINARY if fin => {
                            let payload = self.recv_wire_buf[start..end].to_vec();
                            self.advance_recv_pos(end);
                            self.consecutive_auto_pongs = 0;
                            return Ok(Some(WsMessage::Binary(payload)));
                        }
                        OPCODE_TEXT | OPCODE_BINARY => {
                            let is_text = opcode == OPCODE_TEXT;
                            let mut acc = FragmentAccumulator::new(is_text);
                            let push_ok = acc
                                .push_fragment(&self.recv_wire_buf[start..end], false)
                                .is_ok();
                            self.advance_recv_pos(end);
                            if !push_ok {
                                drop(acc);
                                return Err(self.fail_protocol(
                                    1007,
                                    "invalid UTF-8 in initial fragmented text frame",
                                ));
                            }
                            self.frag_state = Some(acc);
                        }
                        OPCODE_CONTINUATION => {
                            let Some(mut acc) = self.frag_state.take() else {
                                return Err(self.fail_protocol(
                                    1002,
                                    "unexpected continuation frame without active fragmented message",
                                ));
                            };
                            let push_ok = acc
                                .push_fragment(&self.recv_wire_buf[start..end], fin)
                                .is_ok();
                            self.advance_recv_pos(end);
                            if !push_ok {
                                drop(acc);
                                return Err(self.fail_protocol(
                                    1007,
                                    "invalid UTF-8 across WebSocket continuation frame boundary",
                                ));
                            }
                            if fin {
                                let is_text = acc.is_text;
                                let bytes = core::mem::take(&mut acc.data);
                                drop(acc);
                                if is_text {
                                    let text = String::from_utf8(bytes).map_err(|err| {
                                        let mut bad = err.into_bytes();
                                        bad.zeroize();
                                        self.fail_protocol(
                                            1007,
                                            "invalid UTF-8 in assembled WebSocket text message",
                                        )
                                    })?;
                                    self.consecutive_auto_pongs = 0;
                                    return Ok(Some(WsMessage::Text(text)));
                                }
                                self.consecutive_auto_pongs = 0;
                                return Ok(Some(WsMessage::Binary(bytes)));
                            }
                            self.frag_state = Some(acc);
                        }
                        _ => {
                            return Err(self.fail_protocol(1002, "reserved WebSocket opcode"));
                        }
                    }
                }
                FramePeek::NeedMore => {
                    if !self.read_more_wire_bytes()? {
                        return Ok(None);
                    }
                }
            }
        }
    }

    fn send_data_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        if self.close_sent {
            return Err(WsError::CloseAlreadySent);
        }
        if payload.len() > self.limits.max_frame_bytes {
            return Err(WsError::Protocol {
                close_code: 1009,
                reason: "outbound frame payload exceeds max_frame_bytes",
            });
        }
        if payload.len() > self.limits.max_message_bytes {
            return Err(WsError::Protocol {
                close_code: 1009,
                reason: "outbound message payload exceeds max_message_bytes",
            });
        }
        self.enqueue_masked_frame(opcode, payload, false, true)?;
        self.flush_best_effort()
    }

    fn send_control_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), WsError> {
        if self.fatal {
            return Err(WsError::ConnectionFatal);
        }
        if self.close_sent {
            return Err(WsError::CloseAlreadySent);
        }
        if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(WsError::Protocol {
                close_code: 1002,
                reason: "outbound control frame payload exceeds 125 bytes",
            });
        }
        self.enqueue_masked_frame(opcode, payload, true, true)?;
        self.flush_best_effort()
    }

    fn send_data_cap(&self) -> usize {
        14_usize.saturating_add(self.limits.max_frame_bytes)
    }

    fn send_total_cap(&self) -> usize {
        let ctrl_headroom = self
            .limits
            .max_auto_pongs_per_poll
            .saturating_mul(131)
            .saturating_add(512);
        self.send_data_cap().saturating_add(ctrl_headroom)
    }

    fn compact_send_buf(&mut self) {
        if self.send_wire_pos >= self.send_wire_buf.len() {
            self.send_wire_buf.zeroize();
            self.send_wire_buf.clear();
            self.send_wire_pos = 0;
        } else if self.send_wire_pos > 0 {
            let pos = self.send_wire_pos;
            self.send_wire_buf[..pos].zeroize();
            self.send_wire_buf.drain(..pos);
            self.send_wire_pos = 0;
        }
    }

    fn enqueue_masked_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        is_control: bool,
        latch_fatal_on_flush: bool,
    ) -> Result<(), WsError> {
        let wire_len = masked_frame_wire_len(payload.len());
        let cap = if is_control {
            self.send_total_cap()
        } else {
            self.send_data_cap()
        };
        let queued = self.send_wire_buf.len().saturating_sub(self.send_wire_pos);
        if queued.saturating_add(wire_len) > cap {
            if latch_fatal_on_flush {
                self.flush_best_effort()?;
            } else {
                let _ = self.flush_best_effort_without_fatal();
            }
        }
        self.compact_send_buf();
        if self.send_wire_buf.len().saturating_add(wire_len) > cap {
            return Err(WsError::Io(io::Error::new(
                io::ErrorKind::WouldBlock,
                "outbound WebSocket staging buffer full",
            )));
        }

        let mut mask = Zeroizing::new([0_u8; 4]);
        self.entropy
            .fill_bytes(&mut *mask)
            .map_err(|_| WsError::EntropyFailed("failed to generate WebSocket masking key"))?;

        self.send_wire_buf.reserve(wire_len);
        self.send_wire_buf.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len <= 125 {
            self.send_wire_buf.push(0x80 | (len as u8));
        } else if len <= 65_535 {
            self.send_wire_buf.push(0x80 | 126);
            self.send_wire_buf
                .extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.send_wire_buf.push(0x80 | 127);
            self.send_wire_buf
                .extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.send_wire_buf.extend_from_slice(&*mask);
        for (idx, &byte) in payload.iter().enumerate() {
            self.send_wire_buf.push(byte ^ mask[idx & 3]);
        }
        Ok(())
    }

    fn flush_best_effort(&mut self) -> Result<(), WsError> {
        match self.flush() {
            Ok(()) => Ok(()),
            Err(err) if err.is_would_block_or_timeout() => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn flush_best_effort_without_fatal(&mut self) -> Result<(), WsError> {
        while self.send_wire_pos < self.send_wire_buf.len() {
            match self
                .transport
                .try_write(&self.send_wire_buf[self.send_wire_pos..])
            {
                Ok(0) => {
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "transport closed during Close echo",
                    )));
                }
                Ok(n) => self.send_wire_pos += n,
                Err(err) => return Err(err),
            }
        }
        if !self.send_wire_buf.is_empty() {
            self.send_wire_buf.zeroize();
            self.send_wire_buf.clear();
            self.send_wire_pos = 0;
        }
        self.transport.flush_pending()
    }

    fn advance_recv_pos(&mut self, new_pos: usize) {
        self.recv_wire_pos = new_pos;
        if self.recv_wire_pos >= self.recv_wire_buf.len() {
            self.recv_wire_buf.zeroize();
            self.recv_wire_buf.clear();
            self.recv_wire_pos = 0;
        }
    }

    fn read_more_wire_bytes(&mut self) -> Result<bool, WsError> {
        let max_recv_cap = 10_usize
            .saturating_add(self.limits.max_frame_bytes)
            .max(4096);
        if self.recv_wire_pos >= self.recv_wire_buf.len() {
            self.recv_wire_buf.zeroize();
            self.recv_wire_buf.clear();
            self.recv_wire_pos = 0;
        } else if self.recv_wire_pos > 0
            && (self.recv_wire_pos >= 4096 || self.recv_wire_buf.len() >= max_recv_cap)
        {
            let pos = self.recv_wire_pos;
            self.recv_wire_buf[..pos].zeroize();
            self.recv_wire_buf.drain(..pos);
            self.recv_wire_pos = 0;
        }
        let avail_len = self.recv_wire_buf.len().saturating_sub(self.recv_wire_pos);
        let headroom = max_recv_cap.saturating_sub(avail_len);
        if headroom == 0 {
            return Err(self.fail_protocol(1009, "inbound WebSocket wire buffer exhausted"));
        }
        let mut scratch = Zeroizing::new([0_u8; 4096]);
        let to_read = headroom.min(scratch.len());
        match self.transport.try_read(&mut scratch[..to_read]) {
            Ok(0) => {
                if self.close_received && avail_len == 0 && self.frag_state.is_none() {
                    Ok(false)
                } else {
                    self.fatal = true;
                    Err(WsError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF before WebSocket Close handshake completed",
                    )))
                }
            }
            Ok(n) if n <= to_read => {
                self.recv_wire_buf.extend_from_slice(&scratch[..n]);
                Ok(true)
            }
            Ok(_) => {
                self.fatal = true;
                Err(WsError::Protocol {
                    close_code: 1002,
                    reason: "transport read returned more bytes than requested",
                })
            }
            Err(err) if err.is_would_block_or_timeout() => Ok(false),
            Err(err) => {
                self.fatal = true;
                Err(err)
            }
        }
    }

    fn fail_protocol(&mut self, close_code: u16, reason: &'static str) -> WsError {
        self.frag_state = None;
        self.recv_wire_buf.zeroize();
        self.recv_wire_buf.clear();
        self.recv_wire_pos = 0;
        if !self.close_sent && !self.fatal {
            let payload = close_code.to_be_bytes();
            if self
                .enqueue_masked_frame(OPCODE_CLOSE, &payload, true, false)
                .is_ok()
            {
                self.close_sent = true;
                let _ = self.flush_best_effort_without_fatal();
            }
        }
        self.fatal = true;
        WsError::Protocol { close_code, reason }
    }
}

fn peek_server_frame(
    avail: &[u8],
    limits: &WsLimits,
    frag_state: Option<&FragmentAccumulator>,
) -> FramePeek {
    if avail.len() < 2 {
        return FramePeek::NeedMore;
    }
    let b0 = avail[0];
    let b1 = avail[1];
    let fin = (b0 & 0x80) != 0;
    if (b0 & 0x70) != 0 {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "non-zero RSV1..3 bits without negotiated extension",
        };
    }
    let opcode = b0 & 0x0F;
    if !matches!(
        opcode,
        OPCODE_CONTINUATION
            | OPCODE_TEXT
            | OPCODE_BINARY
            | OPCODE_CLOSE
            | OPCODE_PING
            | OPCODE_PONG
    ) {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "reserved WebSocket opcode",
        };
    }
    if (b1 & 0x80) != 0 {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "masked server-to-client WebSocket frame forbidden",
        };
    }
    let is_control = (opcode & 0x08) != 0;
    if is_control && !fin {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "fragmented control frame forbidden",
        };
    }
    let len7 = b1 & 0x7F;
    if is_control && len7 > MAX_CONTROL_PAYLOAD_BYTES as u8 {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "control frame payload exceeds 125 bytes",
        };
    }
    let (header_len, payload_len) = match len7 {
        0..=125 => (2_usize, usize::from(len7)),
        126 => {
            if avail.len() < 4 {
                return FramePeek::NeedMore;
            }
            let ext = u16::from_be_bytes([avail[2], avail[3]]);
            if ext < 126 {
                return FramePeek::ProtocolError {
                    close_code: 1002,
                    reason: "non-minimal 16-bit payload length encoding",
                };
            }
            (4_usize, usize::from(ext))
        }
        _ => {
            if avail.len() < 10 {
                return FramePeek::NeedMore;
            }
            let ext = u64::from_be_bytes([
                avail[2], avail[3], avail[4], avail[5], avail[6], avail[7], avail[8], avail[9],
            ]);
            if (ext & (1_u64 << 63)) != 0 {
                return FramePeek::ProtocolError {
                    close_code: 1002,
                    reason: "64-bit payload length has MSB set",
                };
            }
            if ext <= 65_535 {
                return FramePeek::ProtocolError {
                    close_code: 1002,
                    reason: "non-minimal 64-bit payload length encoding",
                };
            }
            let Ok(len) = usize::try_from(ext) else {
                return FramePeek::ProtocolError {
                    close_code: 1009,
                    reason: "frame payload exceeds max_frame_bytes",
                };
            };
            (10_usize, len)
        }
    };
    if payload_len > limits.max_frame_bytes {
        return FramePeek::ProtocolError {
            close_code: 1009,
            reason: "frame payload exceeds max_frame_bytes",
        };
    }
    if opcode == OPCODE_CONTINUATION && frag_state.is_none() {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "unexpected continuation frame without active fragmented message",
        };
    }
    if matches!(opcode, OPCODE_TEXT | OPCODE_BINARY) && frag_state.is_some() {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "nested data frame while fragmented message is active",
        };
    }
    if !is_control {
        match frag_state {
            Some(acc) => {
                if acc.fragment_count >= limits.max_fragments {
                    return FramePeek::ProtocolError {
                        close_code: 1009,
                        reason: "fragmented message exceeds max_fragments",
                    };
                }
                if acc.data.len().saturating_add(payload_len) > limits.max_message_bytes {
                    return FramePeek::ProtocolError {
                        close_code: 1009,
                        reason: "assembled message exceeds max_message_bytes",
                    };
                }
            }
            None => {
                if payload_len > limits.max_message_bytes {
                    return FramePeek::ProtocolError {
                        close_code: 1009,
                        reason: "message payload exceeds max_message_bytes",
                    };
                }
            }
        }
    }
    if opcode == OPCODE_CLOSE && payload_len == 1 {
        return FramePeek::ProtocolError {
            close_code: 1002,
            reason: "close frame payload length 1 is invalid",
        };
    }
    let Some(total_len) = header_len.checked_add(payload_len) else {
        return FramePeek::ProtocolError {
            close_code: 1009,
            reason: "frame length overflow",
        };
    };
    if avail.len() < total_len {
        return FramePeek::NeedMore;
    }
    FramePeek::Complete {
        fin,
        opcode,
        header_len,
        payload_len,
    }
}

fn masked_frame_wire_len(payload_len: usize) -> usize {
    let ext = if payload_len <= 125 {
        0
    } else if payload_len <= 65_535 {
        2
    } else {
        8
    };
    2_usize
        .saturating_add(ext)
        .saturating_add(4)
        .saturating_add(payload_len)
}

fn is_retryable_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn verify_http11_alpn(alpn: Option<&[u8]>) -> Result<(), WsError> {
    match alpn {
        None | Some(b"http/1.1") => Ok(()),
        Some(_) => Err(WsError::UnsupportedAlpn),
    }
}

fn verify_loopback_plaintext_allowed(
    host: &str,
    allow_insecure_loopback_sidecar: bool,
) -> Result<(), WsError> {
    if !allow_insecure_loopback_sidecar {
        return Err(WsError::InsecurePlaintextRefused(
            "allow_insecure_loopback_sidecar must be true for plaintext ws:// loopback",
        ));
    }
    if host != "127.0.0.1" && host != "::1" {
        return Err(WsError::InsecurePlaintextRefused(
            "plaintext ws:// is restricted strictly to 127.0.0.1 or ::1",
        ));
    }
    Ok(())
}

fn is_http_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_http_tchar)
}

fn trim_http_ows(value: &str) -> &str {
    value.trim_matches(|ch| ch == ' ' || ch == '\t')
}

fn validate_host(host: &str) -> Result<(), WsError> {
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(WsError::InvalidRequest("invalid WebSocket host"));
    }
    if host.contains(':') {
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(WsError::InvalidRequest(
                "invalid IPv6 literal WebSocket host (pass unbracketed IPv6 address)",
            ));
        }
        return Ok(());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(WsError::InvalidRequest(
            "WebSocket hostname contains disallowed characters",
        ));
    }
    Ok(())
}

fn validate_port(port: u16) -> Result<(), WsError> {
    if port == 0 {
        return Err(WsError::InvalidRequest("TCP port must be non-zero"));
    }
    Ok(())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_path_segment_percent(seg: &str) -> Result<Vec<u8>, WsError> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(WsError::InvalidRequest(
                    "WebSocket path contains truncated percent-escape",
                ));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
            else {
                return Err(WsError::InvalidRequest(
                    "WebSocket path contains invalid hex digits in percent-escape",
                ));
            };
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    Ok(out)
}

fn validate_path_and_query(path_and_query: &str) -> Result<(), WsError> {
    if path_and_query.is_empty()
        || path_and_query.len() > MAX_ENDPOINT_URL_BYTES
        || !path_and_query.starts_with('/')
        || path_and_query.starts_with("//")
        || path_and_query.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(WsError::InvalidRequest(
            "WebSocket path_and_query must start with '/' and contain printable non-whitespace ASCII",
        ));
    }
    if path_and_query.contains('#') {
        return Err(WsError::SecretInEndpoint(
            EndpointSecretReason::FragmentForbidden,
        ));
    }
    let path_only = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    if path_only.contains('\\') || path_only.contains("//") {
        return Err(WsError::InvalidRequest(
            "WebSocket path must not contain backslashes or '//' segments",
        ));
    }
    for seg in path_only.split('/') {
        let decoded = decode_path_segment_percent(seg)?;
        if decoded.as_slice() == b"."
            || decoded.as_slice() == b".."
            || decoded
                .iter()
                .any(|&b| b == b'%' || b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
            || core::str::from_utf8(&decoded).is_err()
        {
            return Err(WsError::InvalidRequest(
                "WebSocket path must not contain dot, separator, double-encoded, non-UTF-8, or control segments (raw or percent-encoded)",
            ));
        }
    }
    reject_secret_in_endpoint(path_and_query).map_err(WsError::SecretInEndpoint)
}

fn validate_custom_headers(custom_headers: &[(&str, &str)]) -> Result<(), WsError> {
    if custom_headers.len() > MAX_CUSTOM_HEADERS {
        return Err(WsError::InvalidRequest("too many custom upgrade headers"));
    }
    for &(name, value) in custom_headers {
        if name.is_empty() || name.len() > MAX_HEADER_TOKEN_BYTES || !is_http_token(name) {
            return Err(WsError::InvalidRequest(
                "custom header name is not a bounded RFC 9110 token",
            ));
        }
        if RESERVED_REQUEST_HEADERS
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            return Err(WsError::InvalidRequest(
                "custom header may not override reserved WebSocket handshake header",
            ));
        }
        if value.len() > MAX_CUSTOM_HEADER_VALUE_BYTES
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7f)
        {
            return Err(WsError::InvalidRequest(
                "custom header value contains forbidden control or non-ASCII bytes",
            ));
        }
    }
    Ok(())
}

fn validate_offered_subprotocols(offered_subprotocols: &[&str]) -> Result<(), WsError> {
    if offered_subprotocols.len() > MAX_OFFERED_SUBPROTOCOLS {
        return Err(WsError::InvalidRequest("too many offered subprotocols"));
    }
    for (idx, &proto) in offered_subprotocols.iter().enumerate() {
        if proto.is_empty() || proto.len() > MAX_HEADER_TOKEN_BYTES || !is_http_token(proto) {
            return Err(WsError::InvalidRequest(
                "offered subprotocol must be a bounded RFC 9110 token",
            ));
        }
        if offered_subprotocols[..idx].contains(&proto) {
            return Err(WsError::InvalidRequest(
                "duplicate offered WebSocket subprotocol",
            ));
        }
    }
    Ok(())
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn build_upgrade_request(
    host: &str,
    port: u16,
    default_port: u16,
    path_and_query: &str,
    key_b64: &str,
    offered_subprotocols: &[&str],
    custom_headers: &[(&str, &str)],
) -> Result<Zeroizing<Vec<u8>>, WsError> {
    const PREFIX: &[u8] = b"GET ";
    const HOST_PREFIX: &[u8] = b" HTTP/1.1\r\nHost: ";
    const UPGRADE_HEADERS: &[u8] =
        b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ";
    const VERSION_HEADER: &[u8] = b"\r\nSec-WebSocket-Version: 13\r\n";
    const PROTO_PREFIX: &[u8] = b"Sec-WebSocket-Protocol: ";
    const COMMA_SPACE: &[u8] = b", ";
    const COLON_SPACE: &[u8] = b": ";
    const CRLF: &[u8] = b"\r\n";

    let host_header = format_host_header(host, port, default_port);
    let too_large = || WsError::InvalidRequest("HTTP upgrade request exceeds 32 KiB ceiling");
    let mut total_len = 0_usize;
    let mut add_len = |n: usize| -> Result<(), WsError> {
        total_len = total_len.checked_add(n).ok_or_else(too_large)?;
        if total_len > MAX_OUTBOUND_HANDSHAKE_BYTES {
            return Err(too_large());
        }
        Ok(())
    };
    add_len(PREFIX.len())?;
    add_len(path_and_query.len())?;
    add_len(HOST_PREFIX.len())?;
    add_len(host_header.len())?;
    add_len(UPGRADE_HEADERS.len())?;
    add_len(key_b64.len())?;
    add_len(VERSION_HEADER.len())?;
    if !offered_subprotocols.is_empty() {
        add_len(PROTO_PREFIX.len())?;
        for (idx, proto) in offered_subprotocols.iter().enumerate() {
            if idx > 0 {
                add_len(COMMA_SPACE.len())?;
            }
            add_len(proto.len())?;
        }
        add_len(CRLF.len())?;
    }
    for &(name, value) in custom_headers {
        add_len(name.len())?;
        add_len(COLON_SPACE.len())?;
        add_len(value.len())?;
        add_len(CRLF.len())?;
    }
    add_len(CRLF.len())?;

    // Single upfront allocation so secret headers (`Authorization`, `x-api-key`) are never copied
    // and freed unzeroized during `Vec` growth.
    let mut req = Zeroizing::new(Vec::with_capacity(total_len));
    let initial_cap = req.capacity();
    req.extend_from_slice(PREFIX);
    req.extend_from_slice(path_and_query.as_bytes());
    req.extend_from_slice(HOST_PREFIX);
    req.extend_from_slice(host_header.as_bytes());
    req.extend_from_slice(UPGRADE_HEADERS);
    req.extend_from_slice(key_b64.as_bytes());
    req.extend_from_slice(VERSION_HEADER);
    if !offered_subprotocols.is_empty() {
        req.extend_from_slice(PROTO_PREFIX);
        for (idx, proto) in offered_subprotocols.iter().enumerate() {
            if idx > 0 {
                req.extend_from_slice(COMMA_SPACE);
            }
            req.extend_from_slice(proto.as_bytes());
        }
        req.extend_from_slice(CRLF);
    }
    for &(name, value) in custom_headers {
        req.extend_from_slice(name.as_bytes());
        req.extend_from_slice(COLON_SPACE);
        req.extend_from_slice(value.as_bytes());
        req.extend_from_slice(CRLF);
    }
    req.extend_from_slice(CRLF);
    if req.capacity() != initial_cap || req.len() != total_len {
        return Err(WsError::InvalidRequest(
            "HTTP upgrade request buffer size invariant violated",
        ));
    }
    Ok(req)
}

fn write_all_staged<S: Read + Write>(
    transport: &mut WsTransport<S>,
    data: &[u8],
) -> Result<(), WsError> {
    let mut written = 0_usize;
    while written < data.len() {
        let n = transport.try_write(&data[written..])?;
        if n == 0 {
            return Err(WsError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "transport accepted 0 bytes writing WebSocket upgrade request",
            )));
        }
        written += n;
    }
    transport.flush_pending()
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn validate_upgrade_response(
    head_bytes: &[u8],
    expected_key_b64: &str,
    offered_subprotocols: &[&str],
) -> Result<Option<String>, WsError> {
    if head_bytes
        .iter()
        .any(|&b| !matches!(b, b'\r' | b'\n' | b'\t' | 0x20..=0x7e))
    {
        return Err(WsError::HandshakeRejected {
            status: None,
            reason: "HTTP handshake response contains disallowed control or non-ASCII bytes",
        });
    }
    let head = core::str::from_utf8(head_bytes).map_err(|_| WsError::HandshakeRejected {
        status: None,
        reason: "HTTP handshake response is not valid UTF-8",
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(WsError::HandshakeRejected {
        status: None,
        reason: "empty HTTP handshake response",
    })?;
    if status_line.contains('\r') || status_line.contains('\n') {
        return Err(WsError::HandshakeRejected {
            status: None,
            reason: "bare CR or LF in HTTP status line",
        });
    }
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .ok_or(WsError::HandshakeRejected {
            status: None,
            reason: "expected HTTP/1.1 status line",
        })?;
    let rest_bytes = rest.as_bytes();
    if rest_bytes.len() < 3 || !rest_bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(WsError::HandshakeRejected {
            status: None,
            reason: "malformed HTTP/1.1 status code",
        });
    }
    let status = u16::from(rest_bytes[0] - b'0') * 100
        + u16::from(rest_bytes[1] - b'0') * 10
        + u16::from(rest_bytes[2] - b'0');
    if rest_bytes.len() == 3 || rest_bytes[3] != b' ' {
        return Err(WsError::HandshakeRejected {
            status: if rest_bytes.len() == 3 {
                Some(status)
            } else {
                None
            },
            reason: "HTTP/1.1 status line requires SP after status code",
        });
    }
    if status != 101 {
        return Err(WsError::HandshakeRejected {
            status: Some(status),
            reason: "expected HTTP/1.1 101 Switching Protocols",
        });
    }

    let mut header_count = 0_usize;
    let mut has_upgrade_websocket = false;
    let mut has_connection_upgrade = false;
    let mut accept_count = 0_usize;
    let mut accept_value: Option<&str> = None;
    let mut protocol_count = 0_usize;
    let mut negotiated_subprotocol: Option<String> = None;

    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "malformed HTTP handshake header line",
            });
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "obsolete HTTP header folding refused",
            });
        }
        header_count += 1;
        if header_count > MAX_RESPONSE_HEADERS {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "too many HTTP handshake response headers",
            });
        }
        let (name, raw_value) = line.split_once(':').ok_or(WsError::HandshakeRejected {
            status: Some(101),
            reason: "HTTP response header missing colon",
        })?;
        if !is_http_token(name) {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "invalid HTTP response header name",
            });
        }
        let value = trim_http_ows(raw_value);
        if name.eq_ignore_ascii_case("upgrade") {
            if has_upgrade_websocket {
                return Err(WsError::HandshakeRejected {
                    status: Some(101),
                    reason: "duplicate Upgrade header",
                });
            }
            if !value.eq_ignore_ascii_case("websocket") {
                return Err(WsError::HandshakeRejected {
                    status: Some(101),
                    reason: "Upgrade header must equal websocket",
                });
            }
            has_upgrade_websocket = true;
        } else if name.eq_ignore_ascii_case("connection") {
            for element in value.split(',') {
                let token = trim_http_ows(element);
                if token.is_empty() {
                    continue;
                }
                if !is_http_token(token) {
                    return Err(WsError::HandshakeRejected {
                        status: Some(101),
                        reason: "invalid token in Connection header",
                    });
                }
                if token.eq_ignore_ascii_case("upgrade") {
                    has_connection_upgrade = true;
                }
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_count += 1;
            if accept_count > 1 {
                return Err(WsError::HandshakeRejected {
                    status: Some(101),
                    reason: "duplicate Sec-WebSocket-Accept header",
                });
            }
            accept_value = Some(value);
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "unsolicited Sec-WebSocket-Extensions header refused",
            });
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            protocol_count += 1;
            if protocol_count > 1 {
                return Err(WsError::HandshakeRejected {
                    status: Some(101),
                    reason: "duplicate Sec-WebSocket-Protocol header",
                });
            }
            if !is_http_token(value) || !offered_subprotocols.contains(&value) {
                return Err(WsError::HandshakeRejected {
                    status: Some(101),
                    reason: "unoffered or invalid Sec-WebSocket-Protocol header",
                });
            }
            negotiated_subprotocol = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "Transfer-Encoding forbidden on HTTP 101 response",
            });
        } else if name.eq_ignore_ascii_case("content-length") && value != "0" {
            return Err(WsError::HandshakeRejected {
                status: Some(101),
                reason: "non-zero Content-Length forbidden on HTTP 101 response",
            });
        }
    }

    if !has_upgrade_websocket {
        return Err(WsError::HandshakeRejected {
            status: Some(101),
            reason: "missing Upgrade: websocket header",
        });
    }
    if !has_connection_upgrade {
        return Err(WsError::HandshakeRejected {
            status: Some(101),
            reason: "missing Connection: upgrade token",
        });
    }
    let Some(actual_accept) = accept_value else {
        return Err(WsError::HandshakeRejected {
            status: Some(101),
            reason: "missing Sec-WebSocket-Accept header",
        });
    };
    let expected_accept = compute_websocket_accept(expected_key_b64);
    if !constant_time_eq(actual_accept.as_bytes(), expected_accept.as_bytes()) {
        return Err(WsError::HandshakeRejected {
            status: Some(101),
            reason: "Sec-WebSocket-Accept mismatch",
        });
    }
    Ok(negotiated_subprotocol)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use fss_vault::{LabEntropy, SecretError};

    use crate::notify::ed25519::Ed25519SigningKey;
    use crate::notify::x509::{CertBuilderParams, build_ed25519_x509_der};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct PipeDir {
        buf: VecDeque<u8>,
        closed: bool,
        blocking: bool,
        max_read_chunk: usize,
        max_write_chunk: usize,
        block_writes: bool,
        write_zero: bool,
        write_broken_pipe: bool,
        alternate_read_would_block: bool,
        next_read_would_block: bool,
        alternate_write_would_block: bool,
        next_write_would_block: bool,
    }

    impl PipeDir {
        fn new_blocking() -> Self {
            Self {
                buf: VecDeque::new(),
                closed: false,
                blocking: true,
                max_read_chunk: usize::MAX,
                max_write_chunk: usize::MAX,
                block_writes: false,
                write_zero: false,
                write_broken_pipe: false,
                alternate_read_would_block: false,
                next_read_would_block: false,
                alternate_write_would_block: false,
                next_write_would_block: false,
            }
        }
    }

    #[derive(Clone)]
    struct PipeControl {
        dir: Arc<(Mutex<PipeDir>, Condvar)>,
    }

    impl PipeControl {
        fn set_nonblocking_byte_paced(&self, alternate_wb: bool) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.blocking = false;
            st.max_read_chunk = 1;
            st.max_write_chunk = 1;
            st.alternate_read_would_block = alternate_wb;
            st.next_read_would_block = alternate_wb;
            st.alternate_write_would_block = alternate_wb;
            st.next_write_would_block = alternate_wb;
            self.dir.1.notify_all();
            Ok(())
        }

        fn set_nonblocking_unpaced(&self) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.blocking = false;
            st.max_read_chunk = usize::MAX;
            st.max_write_chunk = usize::MAX;
            st.alternate_read_would_block = false;
            st.next_read_would_block = false;
            st.alternate_write_would_block = false;
            st.next_write_would_block = false;
            self.dir.1.notify_all();
            Ok(())
        }

        fn set_block_writes(&self, blocked: bool) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.block_writes = blocked;
            Ok(())
        }

        fn set_write_zero(&self, zero: bool) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.write_zero = zero;
            Ok(())
        }

        fn set_write_broken_pipe(&self, broken: bool) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.write_broken_pipe = broken;
            Ok(())
        }

        fn set_max_write_chunk(&self, limit: usize) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.max_write_chunk = limit;
            Ok(())
        }

        fn set_blocking(&self, blocking: bool) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.blocking = blocking;
            if blocking {
                st.max_read_chunk = usize::MAX;
                st.max_write_chunk = usize::MAX;
                st.alternate_read_would_block = false;
                st.alternate_write_would_block = false;
                st.block_writes = false;
            }
            self.dir.1.notify_all();
            Ok(())
        }

        fn push_raw(&self, bytes: &[u8]) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.buf.extend(bytes);
            self.dir.1.notify_all();
            Ok(())
        }

        fn drain_raw(&self) -> Result<Vec<u8>, String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            Ok(st.buf.drain(..).collect())
        }

        fn close(&self) -> Result<(), String> {
            let mut st = self.dir.0.lock().map_err(|_| "lock poisoned".to_owned())?;
            st.closed = true;
            self.dir.1.notify_all();
            Ok(())
        }
    }

    struct MemPipeEnd {
        rx: Arc<(Mutex<PipeDir>, Condvar)>,
        tx: Arc<(Mutex<PipeDir>, Condvar)>,
        close_on_drop: bool,
    }

    impl MemPipeEnd {
        fn detach(mut self) {
            self.close_on_drop = false;
        }
    }

    impl Drop for MemPipeEnd {
        fn drop(&mut self) {
            if self.close_on_drop
                && let Ok(mut st) = self.tx.0.lock()
            {
                st.closed = true;
                self.tx.1.notify_all();
            }
        }
    }

    impl Read for MemPipeEnd {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            let mut st = self
                .rx
                .0
                .lock()
                .map_err(|_| io::Error::other("pipe rx lock poisoned"))?;
            if st.blocking {
                while st.buf.is_empty() && !st.closed {
                    let (guard, timeout) = self
                        .rx
                        .1
                        .wait_timeout(st, Duration::from_secs(5))
                        .map_err(|_| io::Error::other("pipe condvar poisoned"))?;
                    st = guard;
                    if timeout.timed_out() && st.buf.is_empty() && !st.closed {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "blocking mem pipe timed out",
                        ));
                    }
                }
            } else {
                if st.alternate_read_would_block {
                    let inject = st.next_read_would_block;
                    st.next_read_would_block = !inject;
                    if inject {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "injected mid-record read WouldBlock",
                        ));
                    }
                }
                if st.buf.is_empty() {
                    if st.closed {
                        return Ok(0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "mem pipe rx empty",
                    ));
                }
            }
            let take = st.buf.len().min(out.len()).min(st.max_read_chunk);
            for slot in &mut out[..take] {
                if let Some(byte) = st.buf.pop_front() {
                    *slot = byte;
                }
            }
            Ok(take)
        }
    }

    impl Write for MemPipeEnd {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            let mut st = self
                .tx
                .0
                .lock()
                .map_err(|_| io::Error::other("pipe tx lock poisoned"))?;
            if st.write_zero {
                return Ok(0);
            }
            if st.write_broken_pipe {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected write BrokenPipe",
                ));
            }
            if st.block_writes {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "injected write WouldBlock",
                ));
            }
            if !st.blocking && st.alternate_write_would_block {
                let inject = st.next_write_would_block;
                st.next_write_would_block = !inject;
                if inject {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "injected mid-record write WouldBlock",
                    ));
                }
            }
            let take = data.len().min(st.max_write_chunk);
            st.buf.extend(&data[..take]);
            self.tx.1.notify_all();
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn mem_pipe_pair() -> (MemPipeEnd, MemPipeEnd, PipeControl, PipeControl) {
        let c2s = Arc::new((Mutex::new(PipeDir::new_blocking()), Condvar::new()));
        let s2c = Arc::new((Mutex::new(PipeDir::new_blocking()), Condvar::new()));
        let cli = MemPipeEnd {
            rx: Arc::clone(&s2c),
            tx: Arc::clone(&c2s),
            close_on_drop: true,
        };
        let srv = MemPipeEnd {
            rx: Arc::clone(&c2s),
            tx: Arc::clone(&s2c),
            close_on_drop: true,
        };
        (cli, srv, PipeControl { dir: c2s }, PipeControl { dir: s2c })
    }

    struct ZeroEntropy;
    impl EntropySource for ZeroEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), SecretError> {
            dest.fill(0);
            Ok(())
        }
    }

    struct TestPki {
        trust: TlsTrustPolicy,
        leaf_der: Vec<u8>,
        leaf_sk: Ed25519SigningKey,
        now_unix_secs: i64,
    }

    fn build_test_pki(dns: &str, seed: u8) -> TestPki {
        let ca_sk = Ed25519SigningKey::from_seed([seed; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([seed.wrapping_add(1); 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "FSS WS Test CA",
                subject_cn: "FSS WS Test CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 2,
                issuer_cn: "FSS WS Test CA",
                subject_cn: dns,
                san_dns: &[dns],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        TestPki {
            trust: TlsTrustPolicy::from_ca_certs_der(vec![ca_der]),
            leaf_der,
            leaf_sk,
            now_unix_secs: 1_750_000_000,
        }
    }

    type TlsPair = (
        Tls13Stream<MemPipeEnd>,
        Tls13Stream<MemPipeEnd>,
        PipeControl,
        PipeControl,
    );

    fn connect_tls_pair(
        dns: &str,
        seed: u8,
        client_alpn: &[&[u8]],
        server_alpn: Option<&[u8]>,
    ) -> TestResult<TlsPair> {
        let pki = build_test_pki(dns, seed);
        let (cli_end, srv_end, c2s, s2c) = mem_pipe_pair();
        let now = TimestampNs(i128::from(pki.now_unix_secs) * 1_000_000_000);
        let (cli_tls, srv_tls) = std::thread::scope(
            |scope| -> Result<
                (Tls13Stream<MemPipeEnd>, Tls13Stream<MemPipeEnd>),
                Box<dyn std::error::Error>,
            > {
                let chain = vec![pki.leaf_der.clone()];
                let sk = pki.leaf_sk.clone();
                let srv_handle = scope.spawn(move || {
                    let mut srv_ent = LabEntropy::from_seed([seed.wrapping_add(10); 32]);
                    Tls13Stream::accept_server_with_alpn(
                        srv_end,
                        &chain,
                        &sk,
                        &mut srv_ent,
                        server_alpn,
                    )
                });
                let mut cli_ent = LabEntropy::from_seed([seed.wrapping_add(20); 32]);
                let cli = Tls13Stream::connect_client_with_alpn(
                    cli_end,
                    dns,
                    &pki.trust,
                    now,
                    &mut cli_ent,
                    client_alpn,
                )?;
                let srv = srv_handle.join().map_err(|_| "server thread panicked")??;
                Ok((cli, srv))
            },
        )?;
        Ok((cli_tls, srv_tls, c2s, s2c))
    }

    fn encode_server_frame(fin: bool, rsv: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push((if fin { 0x80 } else { 0 }) | (rsv & 0x70) | (opcode & 0x0F));
        let len = payload.len();
        if len <= 125 {
            out.push(len as u8);
        } else if len <= 65_535 {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    type DecodedClientFrame = (bool, u8, [u8; 4], Vec<u8>);

    fn decode_client_frames(mut raw: &[u8]) -> Result<Vec<DecodedClientFrame>, String> {
        let mut frames = Vec::new();
        while !raw.is_empty() {
            if raw.len() < 2 {
                return Err("truncated client frame header".to_owned());
            }
            let fin = (raw[0] & 0x80) != 0;
            if (raw[0] & 0x70) != 0 {
                return Err("client set non-zero RSV bits".to_owned());
            }
            let opcode = raw[0] & 0x0F;
            if (raw[1] & 0x80) == 0 {
                return Err("client frame missing mandatory MASK bit".to_owned());
            }
            let len7 = raw[1] & 0x7F;
            let (hdr_len, payload_len) = match len7 {
                0..=125 => (2, usize::from(len7)),
                126 => {
                    if raw.len() < 4 {
                        return Err("truncated 16-bit client len".to_owned());
                    }
                    let v = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
                    if v < 126 {
                        return Err("non-minimal 16-bit client len".to_owned());
                    }
                    (4, v)
                }
                _ => {
                    if raw.len() < 10 {
                        return Err("truncated 64-bit client len".to_owned());
                    }
                    let v = u64::from_be_bytes([
                        raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
                    ]);
                    if v <= 65_535 {
                        return Err("non-minimal 64-bit client len".to_owned());
                    }
                    (10, v as usize)
                }
            };
            if raw.len() < hdr_len + 4 + payload_len {
                return Err("truncated client frame payload".to_owned());
            }
            let mask = [
                raw[hdr_len],
                raw[hdr_len + 1],
                raw[hdr_len + 2],
                raw[hdr_len + 3],
            ];
            let masked = &raw[hdr_len + 4..hdr_len + 4 + payload_len];
            let mut unmasked = Vec::with_capacity(payload_len);
            for (idx, &b) in masked.iter().enumerate() {
                unmasked.push(b ^ mask[idx & 3]);
            }
            frames.push((fin, opcode, mask, unmasked));
            raw = &raw[hdr_len + 4 + payload_len..];
        }
        Ok(frames)
    }

    fn extract_ws_key(req_bytes: &[u8]) -> Result<String, String> {
        let req = core::str::from_utf8(req_bytes).map_err(|e| e.to_string())?;
        for line in req.split("\r\n") {
            if let Some((name, val)) = line.split_once(':')
                && name.eq_ignore_ascii_case("sec-websocket-key")
            {
                return Ok(val.trim().to_owned());
            }
        }
        Err("missing Sec-WebSocket-Key in client upgrade request".to_owned())
    }

    /// Completes a plaintext loopback handshake (`127.0.0.1`, explicit opt-in) with deterministic
    /// entropy and returns the live client plus raw `c2s` / `s2c` pipe controls (non-blocking).
    fn open_mock_loopback_ws(
        limits: WsLimits,
        coalesced_after_101: &[u8],
    ) -> Result<(PureRustWsClient<MemPipeEnd>, PipeControl, PipeControl), Box<dyn std::error::Error>>
    {
        let (cli_end, mut srv_end, c2s, s2c) = mem_pipe_pair();
        let coalesced = coalesced_after_101.to_vec();
        let cli = std::thread::scope(
            |scope| -> Result<PureRustWsClient<MemPipeEnd>, Box<dyn std::error::Error>> {
                let srv_h = scope.spawn(move || -> Result<(), String> {
                    let mut req = Vec::new();
                    let mut tmp = [0_u8; 512];
                    while find_header_terminator(&req).is_none() {
                        let n = srv_end.read(&mut tmp).map_err(|e| e.to_string())?;
                        if n == 0 {
                            return Err("client EOF during upgrade".to_owned());
                        }
                        req.extend_from_slice(&tmp[..n]);
                    }
                    let key = extract_ws_key(&req)?;
                    let accept = compute_websocket_accept(&key);
                    let mut resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes();
                    resp.extend_from_slice(&coalesced);
                    srv_end.write_all(&resp).map_err(|e| e.to_string())?;
                    // Leave s2c open after server thread exits; main thread controls it via PipeControl.
                    srv_end.detach();
                    Ok(())
                });
                let transport = WsTransport::plaintext_loopback(cli_end, "127.0.0.1", true)?;
                let client = PureRustWsClient::handshake_over_transport(
                    transport,
                    "127.0.0.1",
                    8080,
                    "/v1/live",
                    &[],
                    &[],
                    true,
                    limits,
                    Box::new(LabEntropy::from_seed([0x5A; 32])),
                )?;
                srv_h.join().map_err(|_| "server panicked")??;
                Ok(client)
            },
        )?;
        c2s.set_nonblocking_unpaced()?;
        s2c.set_nonblocking_unpaced()?;
        Ok((cli, c2s, s2c))
    }

    #[test]
    fn rfc6455_kat_close_codes_and_audio_hard_off_guard() {
        // RFC 6455 §1.3 exact known-answer test vector.
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        // Wire close code validity sweep.
        for bad in [
            0,
            1,
            999,
            1004,
            1005,
            1006,
            1015,
            1016,
            2000,
            2999,
            5000,
            u16::MAX,
        ] {
            assert!(
                !is_valid_wire_close_code(bad),
                "expected invalid code {bad}"
            );
        }
        for good in [
            1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999,
        ] {
            assert!(is_valid_wire_close_code(good), "expected valid code {good}");
        }

        // Round-5 AudioMode::HardOff && !stages.remote_transfer guard.
        let all_off = AudioStageCapabilities::all_off();
        assert!(assert_audio_egress_hard_off(AudioMode::HardOff, &all_off).is_ok());

        let mut remote_on = AudioStageCapabilities::all_off();
        remote_on.remote_transfer = true;
        let err = assert_audio_egress_hard_off(AudioMode::HardOff, &remote_on);
        assert!(err.is_err_and(|e| {
            matches!(e, WsError::AudioEgressForbidden)
                && e.error_code() == ERR_OBSERVER_AUDIO_FORBIDDEN_001
        }));

        for forbidden_mode in [
            AudioMode::ExplicitOptIn,
            AudioMode::RevokedHardOff,
            AudioMode::HardwareFaultNotObservable,
        ] {
            let err = assert_audio_egress_hard_off(forbidden_mode, &all_off);
            assert!(err.is_err_and(|e| {
                matches!(e, WsError::AudioEgressForbidden)
                    && e.error_code() == ERR_OBSERVER_AUDIO_FORBIDDEN_001
            }));
        }
    }

    #[test]
    fn tls13_staged_io_byte_at_a_time_wouldblock_and_key_update_ordering() -> TestResult {
        let (mut cli, mut srv, c2s, s2c) =
            connect_tls_pair("ws.fss.local", 0x11, &[b"http/1.1"], Some(b"http/1.1"))?;

        // Byte-at-a-time alternating WouldBlock on BOTH client read and write paths.
        c2s.set_nonblocking_byte_paced(true)?;
        s2c.set_nonblocking_byte_paced(true)?;

        // Server writes an application message (blocking side for setup).
        s2c.set_blocking(true)?;
        srv.write_application_data(b"hello-from-staged-tls-13")?;
        s2c.set_nonblocking_byte_paced(true)?;

        // Client reads mid-header & mid-body through repeated WouldBlock without latching fatal!
        let mut first_half = [0_u8; 10];
        let mut wb_hits = 0_usize;
        let n1 = loop {
            match cli.try_read_application_data(&mut first_half) {
                Ok(n) => break n,
                Err(err) if err.is_timeout() => {
                    wb_hits += 1;
                    assert!(!cli.is_fatal(), "WouldBlock must never latch fatal");
                }
                Err(err) => return Err(err.into()),
            }
        };
        assert!(
            wb_hits >= 10,
            "expected repeated mid-record WouldBlock hits, got {wb_hits}"
        );
        assert_eq!(&first_half[..n1], b"hello-from");
        assert_eq!(cli.buffered_plaintext_len(), 14);

        // Remaining plaintext drains immediately even if socket would block!
        let mut rest = [0_u8; 32];
        let n2 = cli.try_read_application_data(&mut rest)?;
        assert_eq!(&rest[..n2], b"-staged-tls-13");
        assert_eq!(cli.buffered_plaintext_len(), 0);

        // Client writes while c2s is byte-paced with alternating WouldBlock.
        let accepted = cli.try_write_application_data(b"client-staged-msg")?;
        assert_eq!(accepted, 17);
        let initial_pending = cli.pending_write_bytes();
        assert_eq!(initial_pending, 5 + 17 + 17);
        assert!(!cli.is_fatal());

        // Flush exactly 1 byte (next byte hits alternating WouldBlock) so raw_send_pos > 0!
        assert!(cli.flush_pending_writes().is_err_and(|e| e.is_timeout()));
        assert_eq!(cli.pending_write_bytes(), initial_pending - 1);
        assert!(!cli.is_fatal());

        // Calling try_write_application_data while raw_send_buf is blocked must NOT advance seq!
        let seq_before = cli.send_cipher_seq_for_test();
        c2s.set_block_writes(true)?;
        let blocked_res = cli.try_write_application_data(b"must-wait");
        assert!(blocked_res.is_err_and(|e| e.is_timeout()));
        assert!(!cli.is_fatal());
        assert_eq!(cli.send_cipher_seq_for_test(), seq_before);

        // Now server sends KeyUpdate(1) + post-rotation app data while client STILL has a partial
        // app-data record staged in raw_send_buf AND writes are blocked with WouldBlock!
        s2c.set_blocking(true)?;
        srv.send_test_key_update(1)?;
        srv.write_application_data(b"after-ku1")?;
        s2c.set_nonblocking_byte_paced(true)?;

        let pending_before_ku = cli.pending_write_bytes();
        let mut after_ku = [0_u8; 32];
        let n_ku = loop {
            match cli.try_read_application_data(&mut after_ku) {
                Ok(n) => break n,
                Err(err) if err.is_timeout() => assert!(!cli.is_fatal()),
                Err(err) => return Err(err.into()),
            }
        };
        assert_eq!(&after_ku[..n_ku], b"after-ku1");
        assert!(!cli.is_fatal());
        // KeyUpdate(0) (27 bytes: 5 hdr + 5 msg + 1 inner ct + 16 tag) was queued BEFORE rotation!
        assert_eq!(cli.pending_write_bytes(), pending_before_ku + 27);
        // Send cipher rotated cleanly to seq == 0 under the new key!
        assert_eq!(cli.send_cipher_seq_for_test(), 0);

        // While KeyUpdate(0) + partial record remain blocked, try_write must NOT advance new seq!
        let blocked2 = cli.try_write_application_data(b"under-new-key");
        assert!(blocked2.is_err_and(|e| e.is_timeout()));
        assert_eq!(cli.send_cipher_seq_for_test(), 0);
        assert!(!cli.is_fatal());

        // Unblock writes and flush byte-by-byte through alternating WouldBlock.
        c2s.set_block_writes(false)?;
        while cli.pending_write_bytes() > 0 {
            match cli.flush_pending_writes() {
                Ok(_) => {}
                Err(err) if err.is_timeout() => assert!(!cli.is_fatal()),
                Err(err) => return Err(err.into()),
            }
        }

        // Now send a message under the rotated send key.
        let n_new = cli.try_write_application_data(b"under-new-key")?;
        assert_eq!(n_new, 13);
        while cli.pending_write_bytes() > 0 {
            match cli.flush_pending_writes() {
                Ok(_) => {}
                Err(err) if err.is_timeout() => assert!(!cli.is_fatal()),
                Err(err) => return Err(err.into()),
            }
        }

        // Server receives: (1) old-key "client-staged-msg", (2) old-key KeyUpdate(0) rotating
        // server recv_cipher, (3) new-key "under-new-key" — all decrypt cleanly!
        c2s.set_blocking(true)?;
        let mut sbuf = [0_u8; 64];
        let sn1 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..sn1], b"client-staged-msg");
        let sn2 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..sn2], b"under-new-key");

        // Verify blocking write_application_data also flushes queued KeyUpdate(0) first!
        c2s.set_nonblocking_unpaced()?;
        c2s.set_block_writes(true)?;
        s2c.set_blocking(true)?;
        srv.send_test_key_update(1)?;
        srv.write_application_data(b"ku2")?;
        let n_ku2 = cli.try_read_application_data(&mut after_ku)?;
        assert_eq!(&after_ku[..n_ku2], b"ku2");
        assert_eq!(cli.pending_write_bytes(), 27);
        c2s.set_blocking(true)?;
        cli.write_application_data(b"after-ku2-blocking")?;
        assert_eq!(cli.pending_write_bytes(), 0);
        let sn3 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..sn3], b"after-ku2-blocking");

        // Verify queue_close_notify is non-fatal on WouldBlock and delivers clean EOF once flushed.
        c2s.set_nonblocking_unpaced()?;
        c2s.set_block_writes(true)?;
        cli.queue_close_notify()?;
        assert!(!cli.is_fatal());
        assert_eq!(cli.pending_write_bytes(), 24);
        // Repeating queue_close_notify is a no-op (does not enqueue a second alert).
        cli.queue_close_notify()?;
        assert_eq!(cli.pending_write_bytes(), 24);
        assert!(cli.try_write_application_data(b"after-close").is_err());
        c2s.set_block_writes(false)?;
        cli.flush_pending_writes()?;
        assert_eq!(cli.pending_write_bytes(), 0);
        c2s.set_blocking(true)?;
        assert_eq!(srv.read_application_data(&mut sbuf)?, 0);
        Ok(())
    }

    #[test]
    fn tls13_flush_write_zero_and_dos_caps_latch_fatal() -> TestResult {
        let (mut cli, mut srv, c2s, s2c) =
            connect_tls_pair("ws-zero.fss.local", 0x21, &[b"http/1.1"], Some(b"http/1.1"))?;

        // Persistent consecutive_empty_app across non-blocking WouldBlock still fails on 5th.
        s2c.set_blocking(true)?;
        for _ in 0..3 {
            srv.send_test_empty_app_data()?;
        }
        s2c.set_nonblocking_unpaced()?;
        let mut rbuf = [0_u8; 16];
        assert!(
            cli.try_read_application_data(&mut rbuf)
                .is_err_and(|e| e.is_timeout())
        );
        assert!(!cli.is_fatal());
        s2c.set_blocking(true)?;
        srv.send_test_empty_app_data()?;
        srv.send_test_empty_app_data()?;
        s2c.set_nonblocking_unpaced()?;
        assert!(matches!(
            cli.try_read_application_data(&mut rbuf),
            Err(Tls13Error::BudgetExceeded(_))
        ));
        assert!(cli.is_fatal());

        // Ok(0) during flush_pending_writes returns UnexpectedEof and latches fatal = true.
        let (mut cli2, _srv2, c2s2, _s2c2) =
            connect_tls_pair("ws-wz.fss.local", 0x29, &[b"http/1.1"], Some(b"http/1.1"))?;
        c2s2.set_nonblocking_unpaced()?;
        c2s2.set_block_writes(true)?;
        assert_eq!(cli2.try_write_application_data(b"hi")?, 2);
        assert!(!cli2.is_fatal());
        c2s2.set_block_writes(false)?;
        c2s2.set_write_zero(true)?;
        let err = cli2.flush_pending_writes();
        assert!(matches!(
            err,
            Err(Tls13Error::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(cli2.is_fatal());
        // Suppress unused variable warning on first c2s.
        let _ = c2s;
        Ok(())
    }

    #[test]
    fn tls13_ws_full_duplex_alpn_subprotocol_coalesced_and_key_update() -> TestResult {
        let pki = build_test_pki("live.fss.local", 0x31);
        let (cli_end, srv_end, c2s, s2c) = mem_pipe_pair();
        let canary = "synth-ws-canary-987654321";
        let auth_header = format!("Bearer {canary}");

        let (mut ws, mut srv_tls) = std::thread::scope(
            |scope| -> Result<
                (PureRustWsClient<MemPipeEnd>, Tls13Stream<MemPipeEnd>),
                Box<dyn std::error::Error>,
            > {
                let chain = vec![pki.leaf_der.clone()];
                let sk = pki.leaf_sk.clone();
                let expected_auth = auth_header.clone();
                let h = scope.spawn(move || -> Result<Tls13Stream<MemPipeEnd>, String> {
                    let mut ent = LabEntropy::from_seed([0x33; 32]);
                    let mut srv = Tls13Stream::accept_server_with_alpn(
                        srv_end,
                        &chain,
                        &sk,
                        &mut ent,
                        Some(b"http/1.1"),
                    )
                    .map_err(|e| e.to_string())?;
                    let mut req = Vec::new();
                    let mut tmp = [0_u8; 512];
                    while find_header_terminator(&req).is_none() {
                        let n = srv.read_application_data(&mut tmp).map_err(|e| e.to_string())?;
                        req.extend_from_slice(&tmp[..n]);
                    }
                    let req_text = core::str::from_utf8(&req).map_err(|e| e.to_string())?;
                    if !req_text.contains(&expected_auth) {
                        return Err("missing Authorization header".to_owned());
                    }
                    let key = extract_ws_key(&req)?;
                    let accept = compute_websocket_accept(&key);
                    let mut resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: realtime.v1\r\n\r\n"
                    )
                    .into_bytes();
                    // Coalesce a server Text frame directly after `\r\n\r\n`!
                    resp.extend_from_slice(&encode_server_frame(
                        true,
                        0,
                        OPCODE_TEXT,
                        b"coalesced-hello",
                    ));
                    srv.write_application_data(&resp)
                        .map_err(|e| e.to_string())?;
                    Ok(srv)
                });
                let client = PureRustWsClient::connect_tls_with_entropy(
                    cli_end,
                    "live.fss.local",
                    443,
                    "/v1/realtime?model=span-test",
                    &[("Authorization", &auth_header)],
                    &["realtime.v1", "fallback.v1"],
                    &pki.trust,
                    pki.now_unix_secs,
                    WsLimits::default(),
                    Box::new(LabEntropy::from_seed([0x34; 32])),
                )?;
                let srv = h.join().map_err(|_| "server panicked")??;
                Ok((client, srv))
            },
        )?;

        assert_eq!(ws.negotiated_subprotocol(), Some("realtime.v1"));
        assert!(!format!("{ws:?}").contains(canary));

        // Coalesced post-101 frame returned immediately even with non-blocking empty socket!
        c2s.set_nonblocking_byte_paced(true)?;
        s2c.set_nonblocking_byte_paced(true)?;
        assert_eq!(
            ws.poll_message()?,
            Some(WsMessage::Text("coalesced-hello".to_owned()))
        );
        assert_eq!(ws.poll_message()?, None);
        assert!(!ws.is_fatal());

        // Client sends masked Text & Binary over byte-paced WouldBlock TLS 1.3 + KeyUpdate(1).
        ws.send_text("frame-1")?;
        ws.send_binary(&[0xDE, 0xAD, 0xBE, 0xEF])?;
        assert!(ws.pending_write_bytes() > 0);

        s2c.set_blocking(true)?;
        srv_tls.send_test_key_update(1)?;
        srv_tls.write_application_data(&encode_server_frame(
            true,
            0,
            OPCODE_BINARY,
            &[1, 2, 3, 4],
        ))?;
        s2c.set_nonblocking_byte_paced(true)?;

        let msg = loop {
            if let Some(m) = ws.poll_message()? {
                break m;
            }
            assert!(!ws.is_fatal());
        };
        assert_eq!(msg, WsMessage::Binary(vec![1, 2, 3, 4]));

        while ws.pending_write_bytes() > 0 {
            match ws.flush() {
                Ok(()) => {}
                Err(err) if err.is_would_block_or_timeout() => assert!(!ws.is_fatal()),
                Err(err) => return Err(err.into()),
            }
        }

        // Verify server receives both masked frames (plus transparent KeyUpdate(0)) with fresh masks.
        c2s.set_blocking(true)?;
        let mut received = Vec::new();
        let mut sbuf = [0_u8; 256];
        while received.len() < (6 + 7) + (6 + 4) {
            let n = srv_tls.read_application_data(&mut sbuf)?;
            assert!(n > 0);
            received.extend_from_slice(&sbuf[..n]);
        }
        let decoded = decode_client_frames(&received)?;
        assert_eq!(decoded.len(), 2);
        assert_eq!(
            (decoded[0].0, decoded[0].1, decoded[0].3.as_slice()),
            (true, OPCODE_TEXT, b"frame-1".as_slice())
        );
        assert_eq!(
            (decoded[1].0, decoded[1].1, decoded[1].3.as_slice()),
            (true, OPCODE_BINARY, &[0xDE, 0xAD, 0xBE, 0xEF][..])
        );
        assert_ne!(
            decoded[0].2, decoded[1].2,
            "masking keys must rotate per frame"
        );

        // Server without ALPN (None) is also accepted cleanly.
        let (cli_no_alpn, mut srv_no_alpn, _, _) =
            connect_tls_pair("live.fss.local", 0x39, &[b"http/1.1"], None)?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let mut req = Vec::new();
                let mut tmp = [0_u8; 512];
                while find_header_terminator(&req).is_none() {
                    let n = srv_no_alpn
                        .read_application_data(&mut tmp)
                        .map_err(|e| e.to_string())?;
                    req.extend_from_slice(&tmp[..n]);
                }
                let key = extract_ws_key(&req)?;
                let accept = compute_websocket_accept(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                srv_no_alpn
                    .write_application_data(resp.as_bytes())
                    .map_err(|e| e.to_string())
            });
            let _ws_none = PureRustWsClient::handshake_over_transport(
                WsTransport::tls(cli_no_alpn),
                "live.fss.local",
                443,
                "/",
                &[],
                &[],
                false,
                WsLimits::default(),
                Box::new(LabEntropy::from_seed([0x3A; 32])),
            )?;
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn utf8_split_across_continuations_interleaved_ping_and_close_echo_latch() -> TestResult {
        let (mut ws, c2s, s2c) = open_mock_loopback_ws(WsLimits::default(), &[])?;

        // '€' = [0xE2, 0x82, 0xAC] split across 3 frames, with an empty middle continuation and an
        // interleaved Ping AND Pong inside the active fragmented Text message!
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_server_frame(false, 0, OPCODE_TEXT, &[0xE2]));
        wire.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PING, b"keepalive"));
        wire.extend_from_slice(&encode_server_frame(false, 0, OPCODE_CONTINUATION, &[]));
        wire.extend_from_slice(&encode_server_frame(false, 0, OPCODE_CONTINUATION, &[0x82]));
        wire.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PONG, b"unsolicited"));
        wire.extend_from_slice(&encode_server_frame(true, 0, OPCODE_CONTINUATION, &[0xAC]));
        s2c.push_raw(&wire)?;

        // Interleaved Pong surfaces without corrupting the active fragment accumulator.
        assert_eq!(
            ws.poll_message()?,
            Some(WsMessage::Pong(b"unsolicited".to_vec()))
        );
        // Complete '€' assembles after the interleaved Ping and Pong!
        assert_eq!(ws.poll_message()?, Some(WsMessage::Text("€".to_owned())));
        assert_eq!(ws.auto_pongs_sent(), 1);

        let sent = decode_client_frames(&c2s.drain_raw()?)?;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, OPCODE_PONG);
        assert_eq!(sent[0].3, b"keepalive");

        // '🚀' = [0xF0, 0x9F, 0x9A, 0x80] split across 3 continuation frames.
        let mut rocket = Vec::new();
        rocket.extend_from_slice(&encode_server_frame(false, 0, OPCODE_TEXT, &[0xF0, 0x9F]));
        rocket.extend_from_slice(&encode_server_frame(false, 0, OPCODE_CONTINUATION, &[0x9A]));
        rocket.extend_from_slice(&encode_server_frame(true, 0, OPCODE_CONTINUATION, &[0x80]));
        s2c.push_raw(&rocket)?;
        assert_eq!(ws.poll_message()?, Some(WsMessage::Text("🚀".to_owned())));

        // Exactly 32 fragments accepted cleanly.
        let mut frag32 = Vec::new();
        frag32.extend_from_slice(&encode_server_frame(false, 0, OPCODE_TEXT, b"a"));
        for _ in 0..30 {
            frag32.extend_from_slice(&encode_server_frame(false, 0, OPCODE_CONTINUATION, b"b"));
        }
        frag32.extend_from_slice(&encode_server_frame(true, 0, OPCODE_CONTINUATION, b"c"));
        s2c.push_raw(&frag32)?;
        let expected_32 = format!("a{}c", "b".repeat(30));
        assert_eq!(ws.poll_message()?, Some(WsMessage::Text(expected_32)));

        // Graceful Close echo & single-echo `close_sent` latch.
        let mut close_payload = 1000_u16.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"normal-bye");
        s2c.push_raw(&encode_server_frame(true, 0, OPCODE_CLOSE, &close_payload))?;
        assert_eq!(
            ws.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: "normal-bye".to_owned()
            })
        );
        assert!(ws.close_sent());
        assert!(ws.close_received());
        let echoed = decode_client_frames(&c2s.drain_raw()?)?;
        assert_eq!(echoed.len(), 1);
        assert_eq!(echoed[0].1, OPCODE_CLOSE);
        assert_eq!(echoed[0].3, 1000_u16.to_be_bytes());

        // Explicit send_close after the automatic echo MUST NOT emit a second Close frame!
        ws.send_close(Some(1000), "")?;
        assert!(
            c2s.drain_raw()?.is_empty(),
            "Close must be echoed at most once"
        );
        assert!(matches!(
            ws.send_text("too-late"),
            Err(WsError::CloseAlreadySent)
        ));

        // Clean EOF after Close returns Ok(None) without latching fatal.
        s2c.close()?;
        assert_eq!(ws.poll_message()?, None);
        assert!(!ws.is_fatal());
        Ok(())
    }

    #[test]
    fn planted_negatives_wire_framing_utf8_close_codes_and_ping_flood() -> TestResult {
        let assert_proto_fail = |raw: Vec<u8>,
                                 expected_code: u16,
                                 limits: WsLimits,
                                 label: &str|
         -> TestResult {
            let (mut ws, _c2s, s2c) = open_mock_loopback_ws(limits, &[])?;
            s2c.push_raw(&raw)?;
            let err = ws.poll_message();
            assert!(
                matches!(err, Err(WsError::Protocol { close_code, .. }) if close_code == expected_code),
                "case `{label}` expected close code {expected_code}, got {err:?}"
            );
            assert!(ws.is_fatal(), "case `{label}` must latch fatal = true");
            assert!(
                matches!(ws.poll_message(), Err(WsError::ConnectionFatal)),
                "case `{label}` subsequent poll must return ConnectionFatal"
            );
            assert!(
                matches!(ws.send_text("x"), Err(WsError::ConnectionFatal)),
                "case `{label}` subsequent send must return ConnectionFatal"
            );
            Ok(())
        };

        let def = WsLimits::default();

        // 1. Masked server->client frame (1002).
        assert_proto_fail(
            vec![0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2],
            1002,
            def,
            "masked-server",
        )?;

        // 2. Non-zero RSV1, RSV2, RSV3 (1002).
        assert_proto_fail(
            encode_server_frame(true, 0x40, OPCODE_TEXT, b"a"),
            1002,
            def,
            "rsv1",
        )?;
        assert_proto_fail(
            encode_server_frame(true, 0x20, OPCODE_TEXT, b"a"),
            1002,
            def,
            "rsv2",
        )?;
        assert_proto_fail(
            encode_server_frame(true, 0x10, OPCODE_TEXT, b"a"),
            1002,
            def,
            "rsv3",
        )?;

        // 3. Fragmented Ping (1002).
        assert_proto_fail(
            encode_server_frame(false, 0, OPCODE_PING, b"p"),
            1002,
            def,
            "frag-ping",
        )?;

        // 4. Control payload 126 bytes (1002).
        let mut big_ping = vec![0x89, 126, 0x00, 126];
        big_ping.extend_from_slice(&[b'x'; 126]);
        assert_proto_fail(big_ping, 1002, def, "ping-126b")?;

        // 5. Non-minimal 2-byte length for len=50 & 8-byte length for len=500 (1002).
        let mut nm16 = vec![0x82, 126, 0x00, 50];
        nm16.extend_from_slice(&[0_u8; 50]);
        assert_proto_fail(nm16, 1002, def, "non-minimal-16")?;
        let mut nm64 = vec![0x82, 127];
        nm64.extend_from_slice(&500_u64.to_be_bytes());
        nm64.extend_from_slice(&[0_u8; 500]);
        assert_proto_fail(nm64, 1002, def, "non-minimal-64")?;

        // 6. 64-bit length MSB set (1002).
        let mut msb64 = vec![0x82, 127];
        msb64.extend_from_slice(&0x8000_0000_0001_0000_u64.to_be_bytes());
        assert_proto_fail(msb64, 1002, def, "len64-msb")?;

        // 7. Reserved opcodes 0x3..=0x7 and 0xB..=0xF (1002).
        for op in [0x3, 0x4, 0x5, 0x6, 0x7, 0xB, 0xC, 0xD, 0xE, 0xF] {
            assert_proto_fail(vec![0x80 | op, 0x00], 1002, def, "reserved-opcode")?;
        }

        // 8. Stray continuation 0x0 (1002).
        assert_proto_fail(
            encode_server_frame(true, 0, OPCODE_CONTINUATION, b"orphan"),
            1002,
            def,
            "stray-cont",
        )?;

        // 9. Nested 0x1 / 0x2 while fragmented message is active (1002).
        let mut nested_text = encode_server_frame(false, 0, OPCODE_TEXT, b"start");
        nested_text.extend_from_slice(&encode_server_frame(true, 0, OPCODE_TEXT, b"nested"));
        assert_proto_fail(nested_text, 1002, def, "nested-text")?;

        let mut nested_bin = encode_server_frame(false, 0, OPCODE_TEXT, b"start");
        nested_bin.extend_from_slice(&encode_server_frame(true, 0, OPCODE_BINARY, b"nested"));
        assert_proto_fail(nested_bin, 1002, def, "nested-bin")?;

        // 10. Invalid UTF-8 text (unfragmented, early surrogate in non-final fragment, truncated final,
        // and invalid Close reason) -> 1007.
        assert_proto_fail(
            encode_server_frame(true, 0, OPCODE_TEXT, &[0xFF, 0xFE]),
            1007,
            def,
            "bad-utf8-single",
        )?;
        assert_proto_fail(
            encode_server_frame(false, 0, OPCODE_TEXT, &[0xED, 0xA0]),
            1007,
            def,
            "bad-utf8-surrogate-mid-frag",
        )?;
        let mut trunc_utf8 = encode_server_frame(false, 0, OPCODE_TEXT, &[0xE2, 0x82]);
        trunc_utf8.extend_from_slice(&encode_server_frame(true, 0, OPCODE_CONTINUATION, &[]));
        assert_proto_fail(trunc_utf8, 1007, def, "bad-utf8-truncated-fin")?;
        let mut bad_close_reason = 1000_u16.to_be_bytes().to_vec();
        bad_close_reason.extend_from_slice(&[0xC0, 0xAF]);
        assert_proto_fail(
            encode_server_frame(true, 0, OPCODE_CLOSE, &bad_close_reason),
            1007,
            def,
            "bad-utf8-close-reason",
        )?;

        // 11. Close payload length 1 & invalid wire close codes (1002).
        assert_proto_fail(
            encode_server_frame(true, 0, OPCODE_CLOSE, &[0x03]),
            1002,
            def,
            "close-len-1",
        )?;
        for bad_code in [0_u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
            assert_proto_fail(
                encode_server_frame(true, 0, OPCODE_CLOSE, &bad_code.to_be_bytes()),
                1002,
                def,
                "invalid-close-code",
            )?;
        }

        // 12. 33 fragments (1009).
        let mut frag33 = encode_server_frame(false, 0, OPCODE_BINARY, b"a");
        for _ in 0..31 {
            frag33.extend_from_slice(&encode_server_frame(false, 0, OPCODE_CONTINUATION, b"b"));
        }
        frag33.extend_from_slice(&encode_server_frame(true, 0, OPCODE_CONTINUATION, b"c"));
        assert_proto_fail(frag33, 1009, def, "33-fragments")?;

        // 13. Oversized single frame & oversized assembled message (1009).
        let small = WsLimits {
            max_frame_bytes: 16,
            max_message_bytes: 24,
            ..WsLimits::default()
        };
        assert_proto_fail(
            encode_server_frame(true, 0, OPCODE_BINARY, &[0_u8; 17]),
            1009,
            small,
            "oversized-frame",
        )?;
        let mut over_msg = encode_server_frame(false, 0, OPCODE_BINARY, &[0_u8; 16]);
        over_msg.extend_from_slice(&encode_server_frame(
            true,
            0,
            OPCODE_CONTINUATION,
            &[0_u8; 9],
        ));
        assert_proto_fail(over_msg, 1009, small, "oversized-message")?;

        // 14. Ping flood: 4 pings per poll accepted; 5th ping in same poll fails closed (1002 + fatal).
        let (mut ws_ok, _c2s, s2c) = open_mock_loopback_ws(def, &[])?;
        let mut four_pings = Vec::new();
        for i in 0_u8..4 {
            four_pings.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PING, &[i]));
        }
        four_pings.extend_from_slice(&encode_server_frame(true, 0, OPCODE_TEXT, b"survived"));
        s2c.push_raw(&four_pings)?;
        assert_eq!(
            ws_ok.poll_message()?,
            Some(WsMessage::Text("survived".to_owned()))
        );
        assert_eq!(ws_ok.auto_pongs_sent(), 4);

        let mut five_pings = Vec::new();
        for i in 0_u8..5 {
            five_pings.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PING, &[i]));
        }
        assert_proto_fail(five_pings, 1002, def, "ping-flood-5")?;

        // 15. Verify close_drain_timeout_ms clamped to <= 1_000.
        let clamped = WsLimits {
            close_drain_timeout_ms: 9_999,
            ..WsLimits::default()
        }
        .validated()?;
        assert_eq!(clamped.close_drain_timeout_ms, MAX_CLOSE_DRAIN_TIMEOUT_MS);
        Ok(())
    }

    #[test]
    fn planted_negatives_handshake_alpn_plaintext_headers_and_entropy() -> TestResult {
        // 1. Plaintext ws:// refusals (off-loopback, localhost, and loopback without opt-in).
        for (host, allow) in [
            ("example.com", true),
            ("example.com", false),
            ("localhost", true),
            ("127.0.0.2", true),
            ("127.0.0.1", false),
            ("::1", false),
        ] {
            let (cli_end, _srv_end, _, _) = mem_pipe_pair();
            let err = PureRustWsClient::connect_loopback_plaintext(
                cli_end,
                host,
                8080,
                "/ws",
                &[],
                &[],
                allow,
                WsLimits::default(),
            );
            assert!(
                matches!(err, Err(WsError::InsecurePlaintextRefused(_))),
                "expected plaintext refusal for host={host}, allow={allow}, got {err:?}"
            );
        }

        // 2. IPv6 loopback `::1` WITH opt-in succeeds and formats bracketed `Host: [::1]:8080`.
        let (cli_end, mut srv_end, _, _) = mem_pipe_pair();
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let mut req = Vec::new();
                let mut tmp = [0_u8; 512];
                while find_header_terminator(&req).is_none() {
                    let n = srv_end.read(&mut tmp).map_err(|e| e.to_string())?;
                    req.extend_from_slice(&tmp[..n]);
                }
                let text = core::str::from_utf8(&req).map_err(|e| e.to_string())?;
                if !text.contains("Host: [::1]:8080\r\n") {
                    return Err(format!("missing bracketed IPv6 Host header: {text}"));
                }
                let key = extract_ws_key(&req)?;
                let accept = compute_websocket_accept(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                srv_end.write_all(resp.as_bytes()).map_err(|e| e.to_string())
            });
            let transport = WsTransport::plaintext_loopback(cli_end, "::1", true)?;
            let _ws = PureRustWsClient::handshake_over_transport(
                transport,
                "::1",
                8080,
                "/ws",
                &[],
                &[],
                true,
                WsLimits::default(),
                Box::new(LabEntropy::from_seed([0x61; 32])),
            )?;
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 3. CRLF, NUL, invalid tchar, reserved header override, and endpoint query secret canary.
        let canary = "synth-query-secret-424242";
        let secret_path = format!("/v1/realtime?api_key={canary}");
        let (cli_end, _srv, _, _) = mem_pipe_pair();
        let secret_err = PureRustWsClient::handshake_over_transport(
            WsTransport::PlaintextLoopback(cli_end),
            "127.0.0.1",
            8080,
            &secret_path,
            &[],
            &[],
            true,
            WsLimits::default(),
            Box::new(LabEntropy::from_seed([0x62; 32])),
        );
        assert!(matches!(secret_err, Err(WsError::SecretInEndpoint(_))));
        if let Err(err) = secret_err {
            assert!(!format!("{err}").contains(canary));
            assert!(!format!("{err:?}").contains(canary));
        }

        type HandshakeCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);
        let bad_requests: &[HandshakeCase<'_>] = &[
            ("/ws\r\nX-Evil: 1", &[], &[]),
            ("/ws\0null", &[], &[]),
            ("ws-no-slash", &[], &[]),
            ("//evil.test/ws", &[], &[]),
            ("/v1/../secret", &[], &[]),
            ("/v1/./admin", &[], &[]),
            ("/v1/%2e%2e/admin", &[], &[]),
            ("/v1/%2E/admin", &[], &[]),
            ("/v1/.%2e/admin", &[], &[]),
            ("/v1/..\\admin", &[], &[]),
            ("/v1//admin", &[], &[]),
            ("/v1/%2fadmin", &[], &[]),
            ("/v1/%2Fadmin", &[], &[]),
            ("/v1/%5cadmin", &[], &[]),
            ("/v1/%5Cadmin", &[], &[]),
            ("/v1/%00admin", &[], &[]),
            ("/v1/%0d%0aadmin", &[], &[]),
            ("/v1/bad%", &[], &[]),
            ("/v1/%2", &[], &[]),
            ("/v1/%ZZ", &[], &[]),
            ("/v1/%252e%252e/admin", &[], &[]),
            ("/v1/%252fsecret", &[], &[]),
            ("/v1/%c0%af", &[], &[]),
            ("/ws", &[("X-Test", "ok\r\nInjected: yes")], &[]),
            ("/ws", &[("X-Test", "ok\nInjected: yes")], &[]),
            ("/ws", &[("X-Test", "ok\0null")], &[]),
            ("/ws", &[("Bad Header", "val")], &[]),
            (
                "/ws",
                &[("Sec-WebSocket-Extensions", "permessage-deflate")],
                &[],
            ),
            ("/ws", &[("Host", "evil.test")], &[]),
            ("/ws", &[], &["proto\r\nbad"]),
            ("/ws", &[], &["dup", "dup"]),
        ];
        for &(path, headers, protos) in bad_requests {
            let (cli_end, _srv, _, _) = mem_pipe_pair();
            let res = PureRustWsClient::handshake_over_transport(
                WsTransport::PlaintextLoopback(cli_end),
                "127.0.0.1",
                8080,
                path,
                headers,
                protos,
                true,
                WsLimits::default(),
                Box::new(LabEntropy::from_seed([0x63; 32])),
            );
            assert!(
                matches!(res, Err(WsError::InvalidRequest(_))),
                "expected InvalidRequest for path={path:?}, got {res:?}"
            );
        }

        // URI fragments rejected fail-closed; valid percent-encoded non-traversal paths accepted.
        assert!(matches!(
            validate_path_and_query("/v1/live#frag"),
            Err(WsError::SecretInEndpoint(
                EndpointSecretReason::FragmentForbidden
            ))
        ));
        assert!(validate_path_and_query("/v1/models/gemini%3Alive?alt=ws").is_ok());

        // 4. All-zero 16-byte Sec-WebSocket-Key rejected.
        let (cli_end, _srv, _, _) = mem_pipe_pair();
        let zero_err = PureRustWsClient::handshake_over_transport(
            WsTransport::PlaintextLoopback(cli_end),
            "127.0.0.1",
            8080,
            "/ws",
            &[],
            &[],
            true,
            WsLimits::default(),
            Box::new(ZeroEntropy),
        );
        assert!(matches!(zero_err, Err(WsError::EntropyFailed(_))));

        // 5. Malformed / hostile HTTP upgrade responses.
        let run_resp = |build_resp: fn(&str) -> String, offered: &[&str], limits: WsLimits| {
            let (cli_end, mut srv_end, _, _) = mem_pipe_pair();
            std::thread::scope(|scope| {
                let h = scope.spawn(move || {
                    let mut req = Vec::new();
                    let mut tmp = [0_u8; 512];
                    while find_header_terminator(&req).is_none() {
                        let Ok(n) = srv_end.read(&mut tmp) else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&tmp[..n]);
                    }
                    let Ok(key) = extract_ws_key(&req) else {
                        return;
                    };
                    let accept = compute_websocket_accept(&key);
                    let resp = build_resp(&accept);
                    let _ = srv_end.write_all(resp.as_bytes());
                });
                let res = PureRustWsClient::handshake_over_transport(
                    WsTransport::PlaintextLoopback(cli_end),
                    "127.0.0.1",
                    8080,
                    "/ws",
                    &[],
                    offered,
                    true,
                    limits,
                    Box::new(LabEntropy::from_seed([0x64; 32])),
                );
                let _ = h.join();
                res
            })
        };

        // Unsolicited Sec-WebSocket-Extensions: permessage-deflate.
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
                ),
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // Duplicate Sec-WebSocket-Accept (even when both match!).
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                ),
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // Wrong Sec-WebSocket-Accept.
        assert!(matches!(
            run_resp(
                |_| {
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n".to_owned()
                },
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // Unoffered & duplicate Sec-WebSocket-Protocol.
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Protocol: evil.v1\r\n\r\n"
                ),
                &["good.v1"],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Protocol: good.v1\r\nSec-WebSocket-Protocol: good.v1\r\n\r\n"
                ),
                &["good.v1"],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // Connection token must match exact RFC 9110 token `upgrade`, not substring `my-upgrade`.
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, my-upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                ),
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // HTTP 401 preserves status code without leaking secrets.
        assert!(matches!(
            run_resp(
                |_| "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_owned(),
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(401),
                ..
            })
        ));

        // Missing SP after `101` rejected.
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                ),
                &[],
                WsLimits::default(),
            ),
            Err(WsError::HandshakeRejected {
                status: Some(101),
                ..
            })
        ));

        // Oversized response header block rejected.
        let tiny_hdr = WsLimits {
            max_handshake_header_bytes: 64,
            ..WsLimits::default()
        };
        assert!(matches!(
            run_resp(
                |acc| format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                ),
                &[],
                tiny_hdr,
            ),
            Err(WsError::HandshakeRejected { status: None, .. })
        ));

        // 6a. `h2` ALPN forced by server when client offered only `http/1.1` fails closed.
        let pki = build_test_pki("alpn.fss.local", 0x71);
        let (cli_end, srv_end, _, _) = mem_pipe_pair();
        std::thread::scope(|scope| {
            let chain = vec![pki.leaf_der.clone()];
            let sk = pki.leaf_sk.clone();
            let h = scope.spawn(move || {
                let mut ent = LabEntropy::from_seed([0x72; 32]);
                let _ = Tls13Stream::accept_server_with_alpn(
                    srv_end,
                    &chain,
                    &sk,
                    &mut ent,
                    Some(b"h2"),
                );
            });
            let err = PureRustWsClient::connect_tls_with_entropy(
                cli_end,
                "alpn.fss.local",
                443,
                "/ws",
                &[],
                &[],
                &pki.trust,
                pki.now_unix_secs,
                WsLimits::default(),
                Box::new(LabEntropy::from_seed([0x73; 32])),
            );
            assert!(err.is_err_and(|e| e.error_code() == ERR_OBSERVER_WS_PROTOCOL_001));
            let _ = h.join();
        });

        // 6b. Pre-established TLS 1.3 stream with `h2` ALPN refused with WsError::UnsupportedAlpn.
        let (cli_h2, _srv_h2, _, _) =
            connect_tls_pair("alpn2.fss.local", 0x75, &[b"h2", b"http/1.1"], Some(b"h2"))?;
        let h2_err = PureRustWsClient::handshake_over_transport(
            WsTransport::tls(cli_h2),
            "alpn2.fss.local",
            443,
            "/ws",
            &[],
            &[],
            false,
            WsLimits::default(),
            Box::new(LabEntropy::from_seed([0x76; 32])),
        );
        assert!(matches!(h2_err, Err(WsError::UnsupportedAlpn)));
        Ok(())
    }

    #[test]
    fn coalesced_multiple_frames_after_101_and_partial_outbound_flush() -> TestResult {
        let mut coalesced = encode_server_frame(true, 0, OPCODE_TEXT, b"first");
        coalesced.extend_from_slice(&encode_server_frame(true, 0, OPCODE_BINARY, &[9, 8, 7]));
        let (mut ws, c2s, _s2c) = open_mock_loopback_ws(WsLimits::default(), &coalesced)?;

        assert_eq!(ws.buffered_read_bytes(), coalesced.len());
        assert_eq!(
            ws.poll_message()?,
            Some(WsMessage::Text("first".to_owned()))
        );
        assert_eq!(ws.poll_message()?, Some(WsMessage::Binary(vec![9, 8, 7])));
        assert_eq!(ws.buffered_read_bytes(), 0);
        assert_eq!(ws.poll_message()?, None);

        // Partial outbound staging with max_write_chunk = 3 bytes & 16-bit extended client length.
        c2s.set_max_write_chunk(3)?;
        c2s.set_block_writes(true)?;
        let big_text = "z".repeat(200);
        ws.send_text(&big_text)?;
        assert_eq!(ws.pending_write_bytes(), 2 + 2 + 4 + 200);
        assert!(!ws.is_fatal());
        c2s.set_block_writes(false)?;
        ws.flush()?;
        assert_eq!(ws.pending_write_bytes(), 0);
        let decoded = decode_client_frames(&c2s.drain_raw()?)?;
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].1, OPCODE_TEXT);
        assert_eq!(decoded[0].3, big_text.as_bytes());
        Ok(())
    }

    struct FlushState {
        pending: Vec<u8>,
        flush_calls: usize,
        outcomes: VecDeque<io::Result<()>>,
    }

    struct BufferedFlushPipe {
        inner: MemPipeEnd,
        state: Arc<Mutex<FlushState>>,
    }

    impl Read for BufferedFlushPipe {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.inner.read(out)
        }
    }

    impl Write for BufferedFlushPipe {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::other("flush state lock poisoned"))?;
            st.pending.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::other("flush state lock poisoned"))?;
            st.flush_calls += 1;
            if let Some(outcome) = st.outcomes.pop_front() {
                outcome?;
            }
            if !st.pending.is_empty() {
                let bytes = core::mem::take(&mut st.pending);
                drop(st);
                self.inner.write_all(&bytes)?;
            }
            Ok(())
        }
    }

    type BufferedTlsPair = (
        Tls13Stream<BufferedFlushPipe>,
        Tls13Stream<MemPipeEnd>,
        Arc<Mutex<FlushState>>,
        PipeControl,
    );

    fn connect_buffered_tls_pair(dns: &str, seed: u8) -> TestResult<BufferedTlsPair> {
        let pki = build_test_pki(dns, seed);
        let (cli_end, srv_end, c2s, _s2c) = mem_pipe_pair();
        let state = Arc::new(Mutex::new(FlushState {
            pending: Vec::new(),
            flush_calls: 0,
            outcomes: VecDeque::new(),
        }));
        let cli_pipe = BufferedFlushPipe {
            inner: cli_end,
            state: Arc::clone(&state),
        };
        let now = TimestampNs(i128::from(pki.now_unix_secs) * 1_000_000_000);
        let (cli_tls, srv_tls) = std::thread::scope(
            |scope| -> Result<
                (Tls13Stream<BufferedFlushPipe>, Tls13Stream<MemPipeEnd>),
                Box<dyn std::error::Error>,
            > {
                let chain = vec![pki.leaf_der.clone()];
                let sk = pki.leaf_sk.clone();
                let srv_handle = scope.spawn(move || {
                    let mut srv_ent = LabEntropy::from_seed([seed.wrapping_add(10); 32]);
                    Tls13Stream::accept_server_with_alpn(
                        srv_end,
                        &chain,
                        &sk,
                        &mut srv_ent,
                        Some(b"http/1.1"),
                    )
                });
                let mut cli_ent = LabEntropy::from_seed([seed.wrapping_add(20); 32]);
                let cli = Tls13Stream::connect_client_with_alpn(
                    cli_pipe,
                    dns,
                    &pki.trust,
                    now,
                    &mut cli_ent,
                    &[b"http/1.1"],
                )?;
                let srv = srv_handle.join().map_err(|_| "server thread panicked")??;
                Ok((cli, srv))
            },
        )?;
        Ok((cli_tls, srv_tls, state, c2s))
    }

    #[test]
    fn tls13_buffered_writer_flush_wouldblock_retry_and_fatal() -> TestResult {
        let (mut cli, mut srv, state, c2s) = connect_buffered_tls_pair("ws-buf.fss.local", 0x81)?;
        assert_eq!(cli.pending_write_bytes(), 0);
        assert!(!cli.has_pending_flush());

        // 1. Write accepted into buffered writer, but inner.flush() yields WouldBlock (non-fatal).
        state
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "injected flush WouldBlock",
            )));
        assert_eq!(cli.try_write_application_data(b"buffered-msg-1")?, 14);
        assert_eq!(cli.pending_write_bytes(), 0);
        assert!(cli.has_pending_flush());
        assert!(!cli.is_fatal());
        assert!(
            !state
                .lock()
                .map_err(|_| "lock poisoned")?
                .pending
                .is_empty(),
            "ciphertext must remain in buffered writer until flush succeeds"
        );
        assert!(c2s.drain_raw()?.is_empty());

        // 2. try_write_application_data while inner_flush_pending is blocked must NOT advance seq.
        let seq_before = cli.send_cipher_seq_for_test();
        state
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "injected flush TimedOut",
            )));
        let blocked = cli.try_write_application_data(b"buffered-msg-2");
        assert!(blocked.is_err_and(|e| e.is_timeout()));
        assert!(!cli.is_fatal());
        assert!(cli.has_pending_flush());
        assert_eq!(cli.send_cipher_seq_for_test(), seq_before);

        // 3. flush_pending_writes retries Interrupted and completes flush even with 0 raw_send_buf bytes.
        {
            let mut st = state.lock().map_err(|_| "lock poisoned")?;
            st.outcomes.push_back(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "injected flush EINTR",
            )));
            st.outcomes.push_back(Ok(()));
        }
        assert_eq!(cli.flush_pending_writes()?, 0);
        assert!(!cli.has_pending_flush());
        assert!(!cli.is_fatal());
        assert!(
            state
                .lock()
                .map_err(|_| "lock poisoned")?
                .pending
                .is_empty()
        );

        let mut sbuf = [0_u8; 64];
        let n1 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..n1], b"buffered-msg-1");

        // 4. Subsequent flush_pending_writes early-returns Ok(0) without calling inner.flush().
        let calls_before = state.lock().map_err(|_| "lock poisoned")?.flush_calls;
        assert_eq!(cli.flush_pending_writes()?, 0);
        let calls_after = state.lock().map_err(|_| "lock poisoned")?.flush_calls;
        assert_eq!(calls_after, calls_before);

        // 5. Blocking write_application_data flushes pending inner flush first in exact order.
        state
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "flush wb before blocking write",
            )));
        assert_eq!(cli.try_write_application_data(b"before-blocking")?, 15);
        assert_eq!(cli.pending_write_bytes(), 0);
        assert!(cli.has_pending_flush());
        cli.write_application_data(b"blocking-second")?;
        assert!(!cli.has_pending_flush());
        assert!(!cli.is_fatal());
        let n2 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..n2], b"before-blocking");
        let n3 = srv.read_application_data(&mut sbuf)?;
        assert_eq!(&sbuf[..n3], b"blocking-second");

        // 6. queue_close_notify flush WouldBlock is completed cleanly by close_notify().
        state
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "flush wb on close_notify",
            )));
        cli.queue_close_notify()?;
        assert!(!cli.is_fatal());
        assert_eq!(cli.pending_write_bytes(), 0);
        assert!(cli.has_pending_flush());
        cli.close_notify()?;
        assert!(!cli.is_fatal());
        assert!(!cli.has_pending_flush());
        assert_eq!(srv.read_application_data(&mut sbuf)?, 0);

        // 7. Non-retryable error during inner.flush() latches fatal = true and preserves pending flag.
        let (mut cli2, _srv2, state2, _c2s2) =
            connect_buffered_tls_pair("ws-buf-err.fss.local", 0x89)?;
        state2
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "initial flush wb",
            )));
        assert_eq!(cli2.try_write_application_data(b"fail-flush")?, 10);
        assert!(cli2.has_pending_flush());
        assert!(!cli2.is_fatal());
        state2
            .lock()
            .map_err(|_| "lock poisoned")?
            .outcomes
            .push_back(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer closed during flush",
            )));
        let err = cli2.flush_pending_writes();
        assert!(matches!(
            err,
            Err(Tls13Error::Io(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(cli2.is_fatal());
        assert!(cli2.has_pending_flush());
        Ok(())
    }

    #[test]
    fn ping_flood_counter_persists_across_wouldblock_and_unsolicited_pong() -> TestResult {
        let def = WsLimits::default();

        // (a) 4 Pings -> WouldBlock (Ok(None)) -> 5th Ping fails closed (1002 + fatal).
        let (mut ws_wb, c2s_wb, s2c_wb) = open_mock_loopback_ws(def, &[])?;
        let mut four = Vec::new();
        for i in 0_u8..4 {
            four.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PING, &[i]));
        }
        s2c_wb.push_raw(&four)?;
        assert_eq!(ws_wb.poll_message()?, None);
        assert!(!ws_wb.is_fatal());
        assert_eq!(ws_wb.auto_pongs_sent(), 4);
        assert_eq!(decode_client_frames(&c2s_wb.drain_raw()?)?.len(), 4);

        s2c_wb.push_raw(&encode_server_frame(true, 0, OPCODE_PING, &[4]))?;
        let wb_err = ws_wb.poll_message();
        assert!(matches!(
            wb_err,
            Err(WsError::Protocol {
                close_code: 1002,
                ..
            })
        ));
        assert!(ws_wb.is_fatal());
        assert!(matches!(
            ws_wb.poll_message(),
            Err(WsError::ConnectionFatal)
        ));

        // (b) [Ping x4, Pong, Ping] fails closed (1002 + fatal); Pong does NOT reset counter.
        let (mut ws_pong, _c2s_pong, s2c_pong) = open_mock_loopback_ws(def, &[])?;
        let mut with_pong = four.clone();
        with_pong.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PONG, b"unsol"));
        with_pong.extend_from_slice(&encode_server_frame(true, 0, OPCODE_PING, &[9]));
        s2c_pong.push_raw(&with_pong)?;
        assert_eq!(
            ws_pong.poll_message()?,
            Some(WsMessage::Pong(b"unsol".to_vec()))
        );
        assert!(!ws_pong.is_fatal());
        assert_eq!(ws_pong.auto_pongs_sent(), 4);
        let pong_err = ws_pong.poll_message();
        assert!(matches!(
            pong_err,
            Err(WsError::Protocol {
                close_code: 1002,
                ..
            })
        ));
        assert!(ws_pong.is_fatal());

        // (c) [Ping x4, Text("ok"), Ping x4] succeeds (and Binary also resets the counter).
        let (mut ws_ok, c2s_ok, s2c_ok) = open_mock_loopback_ws(def, &[])?;
        let mut ok_seq = four.clone();
        ok_seq.extend_from_slice(&encode_server_frame(true, 0, OPCODE_TEXT, b"ok"));
        ok_seq.extend_from_slice(&four);
        s2c_ok.push_raw(&ok_seq)?;
        assert_eq!(
            ws_ok.poll_message()?,
            Some(WsMessage::Text("ok".to_owned()))
        );
        assert_eq!(ws_ok.auto_pongs_sent(), 4);
        assert_eq!(ws_ok.poll_message()?, None);
        assert!(!ws_ok.is_fatal());
        assert_eq!(ws_ok.auto_pongs_sent(), 8);

        let mut bin_seq = encode_server_frame(true, 0, OPCODE_BINARY, b"bin");
        bin_seq.extend_from_slice(&four);
        s2c_ok.push_raw(&bin_seq)?;
        assert_eq!(
            ws_ok.poll_message()?,
            Some(WsMessage::Binary(b"bin".to_vec()))
        );
        assert_eq!(ws_ok.poll_message()?, None);
        assert!(!ws_ok.is_fatal());
        assert_eq!(ws_ok.auto_pongs_sent(), 12);
        assert_eq!(decode_client_frames(&c2s_ok.drain_raw()?)?.len(), 12);
        Ok(())
    }

    #[test]
    fn frames_after_peer_close_fail_closed_and_teardown_echo_is_nonfatal() -> TestResult {
        let def = WsLimits::default();
        let close_1000 = encode_server_frame(true, 0, OPCODE_CLOSE, &1000_u16.to_be_bytes());

        // (a) Close(1000) followed by Text("after-close") -> fails closed 1002 + fatal.
        let (mut ws_txt, c2s_txt, s2c_txt) = open_mock_loopback_ws(def, &[])?;
        let mut seq_txt = close_1000.clone();
        seq_txt.extend_from_slice(&encode_server_frame(true, 0, OPCODE_TEXT, b"after-close"));
        s2c_txt.push_raw(&seq_txt)?;
        assert_eq!(
            ws_txt.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: String::new()
            })
        );
        assert!(ws_txt.close_received());
        assert!(ws_txt.close_sent());
        assert!(!ws_txt.is_fatal());
        assert_eq!(decode_client_frames(&c2s_txt.drain_raw()?)?.len(), 1);
        assert!(matches!(
            ws_txt.poll_message(),
            Err(WsError::Protocol {
                close_code: 1002,
                ..
            })
        ));
        assert!(ws_txt.is_fatal());
        assert!(
            c2s_txt.drain_raw()?.is_empty(),
            "must not emit second Close"
        );
        assert!(matches!(
            ws_txt.poll_message(),
            Err(WsError::ConnectionFatal)
        ));

        // (b) Close(1000) followed by duplicate Close(1001) -> fails closed 1002 + fatal.
        let (mut ws_dup, c2s_dup, s2c_dup) = open_mock_loopback_ws(def, &[])?;
        s2c_dup.push_raw(&close_1000)?;
        assert_eq!(
            ws_dup.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: String::new()
            })
        );
        assert_eq!(decode_client_frames(&c2s_dup.drain_raw()?)?.len(), 1);
        s2c_dup.push_raw(&encode_server_frame(
            true,
            0,
            OPCODE_CLOSE,
            &1001_u16.to_be_bytes(),
        ))?;
        assert!(matches!(
            ws_dup.poll_message(),
            Err(WsError::Protocol {
                close_code: 1002,
                ..
            })
        ));
        assert!(ws_dup.is_fatal());
        assert!(
            c2s_dup.drain_raw()?.is_empty(),
            "must not emit second Close"
        );

        // (c) Close(1000) followed by Ping or Pong -> fails closed 1002 + fatal.
        for (op, label) in [(OPCODE_PING, "ping"), (OPCODE_PONG, "pong")] {
            let (mut ws_ctrl, _c2s_ctrl, s2c_ctrl) = open_mock_loopback_ws(def, &[])?;
            s2c_ctrl.push_raw(&close_1000)?;
            assert!(matches!(
                ws_ctrl.poll_message()?,
                Some(WsMessage::Close {
                    code: Some(1000),
                    ..
                })
            ));
            s2c_ctrl.push_raw(&encode_server_frame(true, 0, op, b"late"))?;
            let err = ws_ctrl.poll_message();
            assert!(
                matches!(
                    err,
                    Err(WsError::Protocol {
                        close_code: 1002,
                        ..
                    })
                ),
                "post-Close {label} must fail with 1002, got {err:?}"
            );
            assert!(ws_ctrl.is_fatal());
        }

        // (d) Simultaneous peer teardown when send_wire_buf is full must NOT latch fatal or
        // clobber clean EOF.
        let tight = WsLimits {
            max_frame_bytes: 16,
            max_message_bytes: 16,
            max_auto_pongs_per_poll: 0,
            ..WsLimits::default()
        };
        let (mut ws_full, c2s_full, s2c_full) = open_mock_loopback_ws(tight, &[])?;
        c2s_full.set_block_writes(true)?;
        // send_total_cap = (14 + 16) + 512 = 542 bytes; fill 4 * 131 + 16 = 540 bytes.
        for _ in 0..4 {
            ws_full.send_pong(&[0xAA; 125])?;
        }
        ws_full.send_pong(&[0xBB; 10])?;
        assert_eq!(ws_full.pending_write_bytes(), 540);
        c2s_full.set_block_writes(false)?;
        c2s_full.set_write_zero(true)?;
        s2c_full.push_raw(&close_1000)?;
        s2c_full.close()?;
        assert_eq!(
            ws_full.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: String::new()
            })
        );
        assert!(ws_full.close_received());
        assert!(!ws_full.close_sent());
        assert!(!ws_full.is_fatal());
        assert_eq!(ws_full.poll_message()?, None);
        assert!(!ws_full.is_fatal());

        // (e) Client-initiated send_close + peer Close emits only one Close and finishes cleanly.
        let (mut ws_cli, c2s_cli, s2c_cli) = open_mock_loopback_ws(def, &[])?;
        ws_cli.send_close(Some(1000), "bye")?;
        assert_eq!(decode_client_frames(&c2s_cli.drain_raw()?)?.len(), 1);
        s2c_cli.push_raw(&close_1000)?;
        s2c_cli.close()?;
        assert_eq!(
            ws_cli.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: String::new()
            })
        );
        assert!(c2s_cli.drain_raw()?.is_empty());
        assert_eq!(ws_cli.poll_message()?, None);
        assert!(!ws_cli.is_fatal());
        assert!(!ws_cli.has_pending_flush());
        Ok(())
    }

    #[test]
    fn tls13_peer_close_with_broken_pipe_echo_drains_clean_eof() -> TestResult {
        let pki = build_test_pki("close-bp.fss.local", 0x91);
        let (cli_end, srv_end, c2s, s2c) = mem_pipe_pair();
        let (mut ws, mut srv_tls) = std::thread::scope(
            |scope| -> Result<
                (PureRustWsClient<MemPipeEnd>, Tls13Stream<MemPipeEnd>),
                Box<dyn std::error::Error>,
            > {
                let chain = vec![pki.leaf_der.clone()];
                let sk = pki.leaf_sk.clone();
                let h = scope.spawn(move || -> Result<Tls13Stream<MemPipeEnd>, String> {
                    let mut ent = LabEntropy::from_seed([0x92; 32]);
                    let mut srv = Tls13Stream::accept_server_with_alpn(
                        srv_end,
                        &chain,
                        &sk,
                        &mut ent,
                        Some(b"http/1.1"),
                    )
                    .map_err(|e| e.to_string())?;
                    let mut req = Vec::new();
                    let mut tmp = [0_u8; 512];
                    while find_header_terminator(&req).is_none() {
                        let n = srv.read_application_data(&mut tmp).map_err(|e| e.to_string())?;
                        req.extend_from_slice(&tmp[..n]);
                    }
                    let key = extract_ws_key(&req)?;
                    let accept = compute_websocket_accept(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    srv.write_application_data(resp.as_bytes())
                        .map_err(|e| e.to_string())?;
                    Ok(srv)
                });
                let client = PureRustWsClient::connect_tls_with_entropy(
                    cli_end,
                    "close-bp.fss.local",
                    443,
                    "/v1/realtime",
                    &[],
                    &[],
                    &pki.trust,
                    pki.now_unix_secs,
                    WsLimits::default(),
                    Box::new(LabEntropy::from_seed([0x93; 32])),
                )?;
                let srv = h.join().map_err(|_| "server thread panicked")??;
                Ok((client, srv))
            },
        )?;

        assert!(!ws.has_pending_flush());
        srv_tls.write_application_data(&encode_server_frame(
            true,
            0,
            OPCODE_CLOSE,
            &1000_u16.to_be_bytes(),
        ))?;
        srv_tls.close_notify()?;

        c2s.set_nonblocking_unpaced()?;
        s2c.set_nonblocking_unpaced()?;
        c2s.set_write_broken_pipe(true)?;

        assert_eq!(
            ws.poll_message()?,
            Some(WsMessage::Close {
                code: Some(1000),
                reason: String::new(),
            })
        );
        assert!(ws.close_received());
        assert!(ws.close_sent());
        assert!(!ws.is_fatal());
        assert!(
            ws.transport_ref()
                .tls_stream()
                .is_some_and(Tls13Stream::is_fatal)
        );
        assert_eq!(ws.poll_message()?, None);
        assert!(!ws.is_fatal());
        drop(srv_tls);

        // Verify exact upfront allocation helper handles headers beyond 256 bytes and enforces cap.
        let big_val = "v".repeat(1024);
        let req = build_upgrade_request(
            "close-bp.fss.local",
            443,
            443,
            "/v1/realtime",
            "dGhlIHNhbXBsZSBub25jZQ==",
            &["realtime.v1", "fallback.v1"],
            &[("Authorization", &big_val)],
        )?;
        assert!(req.starts_with(b"GET /v1/realtime HTTP/1.1\r\n"));
        assert!(req.ends_with(b"\r\n\r\n"));
        let oversized = "x".repeat(MAX_OUTBOUND_HANDSHAKE_BYTES);
        assert!(matches!(
            build_upgrade_request(
                "close-bp.fss.local",
                443,
                443,
                "/v1/realtime",
                "dGhlIHNhbXBsZSBub25jZQ==",
                &[],
                &[("X-Big", &oversized)],
            ),
            Err(WsError::InvalidRequest(_))
        ));
        Ok(())
    }
}
