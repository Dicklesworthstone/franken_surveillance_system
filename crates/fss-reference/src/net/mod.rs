#![forbid(unsafe_code)]
//! Bounded, zero-`unsafe`, pure-Rust network boundary transports for Franken Surveillance System.
//!
//! Semantic plane: `"boundary"` (pure transport framing without cognition, decision, or effect
//! authority). Remote endpoints require verified RFC 8446 TLS 1.3; plaintext loopback is permitted
//! only on `127.0.0.1` or `::1` when explicitly opted in for a local sidecar.

/// Pure-Rust RFC 6455 WebSocket client over non-fatal staged [`crate::notify::tls13::Tls13Stream`].
pub mod websocket;

pub use websocket::{
    DEFAULT_CLOSE_DRAIN_TIMEOUT_MS, DEFAULT_MAX_AUTO_PONGS_PER_POLL, DEFAULT_MAX_FRAGMENTS,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HANDSHAKE_HEADER_BYTES, DEFAULT_MAX_MESSAGE_BYTES,
    DEFAULT_PING_INTERVAL_MS, DEFAULT_PONG_TIMEOUT_MS, ERR_OBSERVER_AUDIO_FORBIDDEN_001,
    ERR_OBSERVER_WS_PROTOCOL_001, MAX_CLOSE_DRAIN_TIMEOUT_MS, PureRustWsClient, WsError, WsLimits,
    WsMessage, WsTransport, assert_audio_egress_hard_off, compute_websocket_accept,
    is_valid_wire_close_code,
};
