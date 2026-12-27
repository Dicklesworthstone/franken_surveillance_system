#![forbid(unsafe_code)]
//! First-party pure-Rust full-duplex realtime WebSocket semantic observer drivers
//! (`openai.realtime.ws.v1` and `gemini.live.ws.v1`) layered over [`PureRustWsClient`] (`SSO-07`,
//! `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (boundary egress transport, Respan opt-out header gating,
//! scoped secret lease fencing, hard audio lock, and RFC 6455 framing adaptation only — zero
//! direct effect triggers, zero effect authority, and every completed [`ObserverBeatReceipt`] is
//! tagged [`ProvenanceClass::VendorClaimed`] (`PROV-006`) with all-false [`ObserverPlaneLocks`]).
//!
//! # Security & Hard-Audio-Lock Invariants
//! - **Text-only output, zero audio (`ADR-0017`):** config validation, `open_session`,
//!   `push_frame`, `update_questions`, and `poll_beat` enforce [`assert_audio_egress_hard_off`]
//!   (`AudioMode::HardOff && !audio_stages.remote_transfer`), surfacing
//!   [`ERR_OBSERVER_AUDIO_FORBIDDEN_001`]. Every outbound frame passes
//!   [`verify_zero_audio_payload`]; every inbound binary frame or JSON event referencing audio
//!   keys, audio event types, or `audio/*` MIME types is dropped immediately without logging,
//!   answered with WebSocket Close `1008` (`"audio_forbidden"`), wipes any resumption token, and
//!   latches the session closed and fatal.
//! - **Unforgeable redaction:** [`ObserverStreamSession::push_frame`] accepts only
//!   [`RedactedEgressFrame`], verifies `frame.mask_epoch() == expected_mask_epoch` (returning
//!   [`ObserverTransportError::MaskEpochStale`] on drift), and preserves metadata-free JPEG checks.
//! - **Query-stripped secret scopes & header-only auth:** [`canonical_realtime_secret_scope`]
//!   delegates to [`canonicalize_observer_endpoint_scope`] so `?model=...` never inflates vault
//!   scopes while embedded URL credentials (including Gemini `?key=` / percent-encoded variants)
//!   fail closed via [`reject_gemini_url_api_key`].
//! - **Respan privacy opt-out gating:** base64 `X-Data-Respan-Params` is emitted **strictly** when
//!   `is_respan_gateway && capabilities.supports_disable_log_header && !allow_provider_logging`,
//!   with no static `customer_identifier` and structurally forbidding `credential_override`.
//! - **No cross-epoch resumption leakage:** any server-supplied resumption token lives strictly
//!   inside [`Zeroizing<Option<String>>`] and is overwritten and cleared on every
//!   [`ObserverStreamSession::teardown`] (including `PrivacyMaskChanged` and
//!   `PolicyRevokedOrDeleted`), on every fatal or audio refusal, and on `Drop`.
//!
//! # Non-Claims
//! Reconnect backoff scheduling, region supervision, and encrypted transcript capsule persistence
//! remain owned by higher runtime layers (`fss-daemon`, `SSO-12`). Raw binary WebSocket media
//! frames and audio modalities are intentionally unsupported and refused fail-closed.

use core::fmt;
use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use fss_core::audio_governance::{AudioMode, AudioStageCapabilities, detect_audio_signature};
use fss_core::semantic_observer::{
    BoundQuestion, ObserverBeatReceipt, ObserverContractError, ObserverExecutionTier,
    ObserverLineage, ObserverPlaneLocks, ObserverResetReason, ProviderRetentionClass,
    QuestionContract, QuestionSpec, RateCard,
};
use fss_core::text_sanitize::{is_forbidden_control_or_format, reject_secret_in_endpoint};
use fss_core::{
    CaptureInterval, ClockBasis, ProvenanceClass, RegionTree, SensorId, TimestampNs, validate_id,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::network_zone::{NetworkEgressDecisionReceipt, NetworkZoneEnforcer};
use fss_vault::{
    EntropySource, MAX_ENDPOINT_SCOPE_LEN, OsEntropy, canonicalize_observer_endpoint_scope,
};
use zeroize::{Zeroize, Zeroizing};

use crate::net::websocket::{
    ERR_OBSERVER_AUDIO_FORBIDDEN_001, ERR_OBSERVER_WS_PROTOCOL_001, PureRustWsClient, WsError,
    WsLimits, WsMessage, WsTransport, assert_audio_egress_hard_off,
};
use crate::notify::encode_base64_std;
use crate::notify::x509::TlsTrustPolicy;

use super::dns::{
    MAX_OBSERVER_CONNECT_TIMEOUT_MS, ObserverDnsPolicy, ObserverZoneAuthParams,
    ValidatedObserverEndpoint,
};
use super::firewall::{RedactedEgressFrame, assert_no_metadata_markers};
use super::gemini::reject_gemini_url_api_key;
use super::http_pool::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001, ERR_OBSERVER_CREDITS_001,
    ERR_OBSERVER_UPSTREAM_AUTH_001, JsonVal, SecretHeader, UNTRUSTED_SCENE_TEXT_PREAMBLE,
    parse_json_bounded, push_json_string, redact_error_snippet_with_secret,
};
use super::openai_compat::{
    DirectSecretLease, ReceiptBuildInput, advance_explicit_unix_ns_at, assemble_beat_receipt,
    build_answers_json_schema, compute_lease_deadline, extract_safe_request_id,
    format_milli_decimal, mint_direct_secret_lease, parse_answers_object, validate_resolved_model,
};
use super::systemone::RespanPrivacyOptOut;
use super::{
    ERR_OBSERVER_EGRESS_DENIED_001, ObserverBeatRequest, ObserverSessionConfig,
    ObserverStreamSession, ObserverTransportError, ProviderCapabilities, StreamingSemanticObserver,
};

/// Stable versioned driver identifier for OpenAI Realtime WebSocket sessions (`SSO-07`).
pub const OPENAI_REALTIME_DRIVER_ID: &str = "openai.realtime.ws.v1";

/// Stable versioned driver identifier for Google Gemini Live WebSocket sessions (`SSO-07`).
pub const GEMINI_LIVE_DRIVER_ID: &str = "gemini.live.ws.v1";

/// Default `OpenAI-Beta` upgrade header value sent for [`RealtimeWsProtocol::OpenAiRealtime`].
pub const DEFAULT_OPENAI_BETA_HEADER: &str = "realtime=v1";

/// Default per-operation write/flush deadline budget in milliseconds (`10 s`).
pub const DEFAULT_REALTIME_IO_TIMEOUT_MS: u64 = 10_000;

/// Hard upper ceiling on [`RealtimeWsConfig::io_timeout_ms`] (`120 s`).
pub const MAX_REALTIME_IO_TIMEOUT_MS: u64 = 120_000;

/// Maximum unacknowledged redacted frames buffered in-flight per live session.
pub const MAX_PENDING_REALTIME_FRAMES: usize = 16;

/// Maximum UTF-8 byte length accepted for a server-issued session resumption token (`4 KiB`).
pub const MAX_REALTIME_RESUMPTION_TOKEN_BYTES: usize = 4096;

/// Maximum accumulated assistant text JSON bytes assembled for a single beat (`256 KiB`).
pub const MAX_REALTIME_TEXT_BUFFER_BYTES: usize = 256 * 1024;

/// Maximum non-terminal server events drained during one non-blocking `poll_beat` call.
const MAX_EVENTS_PER_POLL: usize = 64;

/// Maximum redacted diagnostic snippet bytes emitted inside transport errors.
const MAX_ERROR_SNIPPET_BYTES: usize = 200;

/// Maximum byte length of the optional `OpenAI-Beta` upgrade header value.
const MAX_BETA_HEADER_BYTES: usize = 128;

/// Wire close reason emitted when an inbound frame violates the hard audio lock (`ADR-0017`).
const AUDIO_FORBIDDEN_CLOSE_REASON: &str = "audio_forbidden";

/// Wire protocol spoken by [`RealtimeWsObserver`] and [`RealtimeWsSession`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RealtimeWsProtocol {
    /// OpenAI Realtime WebSocket API (direct OpenAI Realtime or via Respan gateway
    /// `/v1/realtime` and `/v1/live/sessions`).
    OpenAiRealtime,
    /// Google Gemini Live `BidiGenerateContent` WebSocket API (direct `x-goog-api-key` or via
    /// Respan gateway `Authorization: Bearer`).
    GeminiLive,
}

impl RealtimeWsProtocol {
    /// Returns the stable versioned driver identifier for this realtime WebSocket protocol.
    #[must_use]
    pub const fn driver_id(self) -> &'static str {
        match self {
            Self::OpenAiRealtime => OPENAI_REALTIME_DRIVER_ID,
            Self::GeminiLive => GEMINI_LIVE_DRIVER_ID,
        }
    }
}

impl ProviderCapabilities {
    /// Default text-locked streaming capability profile for OpenAI Realtime WebSocket endpoints.
    #[must_use]
    pub const fn openai_realtime_ws(is_respan_gateway: bool) -> Self {
        Self {
            supports_noul: true,
            supports_choice: true,
            supports_score: true,
            supports_number: true,
            supports_box2d: true,
            supports_heatmap2d: false,
            supports_images: true,
            supports_number_with_assets: true,
            supports_streaming_ws: true,
            supports_binary_ws_frames: false,
            supports_reasoning_budget_ms: false,
            supports_disable_log_header: is_respan_gateway,
            supports_token_logprobs: false,
            min_image_edge_px: 32,
            max_image_edge_px: 1024,
            max_images_per_request: 1,
        }
    }

    /// Default text-locked streaming capability profile for Gemini Live WebSocket endpoints.
    #[must_use]
    pub const fn gemini_live_ws(is_respan_gateway: bool) -> Self {
        Self::openai_realtime_ws(is_respan_gateway)
    }
}

/// Authentication mode for [`RealtimeWsObserver`].
#[derive(Clone, Eq, PartialEq)]
pub enum RealtimeWsAuthMode {
    /// Vault-leased credential (`<= 900 s` TTL, generation-fenced via [`DirectSecretLease`]).
    ///
    /// Sent as `Authorization: Bearer <token>` for [`RealtimeWsProtocol::OpenAiRealtime`] and
    /// Respan-proxied [`RealtimeWsProtocol::GeminiLive`], or `x-goog-api-key` for direct Gemini.
    VaultLease {
        /// Optional active leased credential (zeroized on drop or revocation).
        lease: Option<DirectSecretLease>,
        /// Monotonic authoritative vault generation fencing superseded leases.
        current_generation: u64,
    },
    /// Unauthenticated owner-hosted ON-LAN WebSocket sidecar.
    ///
    /// Strictly refused fail-closed with [`ObserverTransportError::EgressDenied`] on
    /// [`ObserverExecutionTier::ExternalCloudApi`] and `LocalPureRustFmpk`.
    NoneLocalLan,
}

impl fmt::Debug for RealtimeWsAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultLease {
                lease,
                current_generation,
            } => f
                .debug_struct("VaultLease")
                .field("lease", lease)
                .field("current_generation", current_generation)
                .finish(),
            Self::NoneLocalLan => f.write_str("NoneLocalLan"),
        }
    }
}

impl RealtimeWsAuthMode {
    /// Returns an empty [`Self::VaultLease`] slot awaiting secret installation.
    #[must_use]
    pub const fn vault_empty() -> Self {
        Self::VaultLease {
            lease: None,
            current_generation: 0,
        }
    }

    /// Wraps a validated [`DirectSecretLease`] initialized at its own generation.
    #[must_use]
    pub const fn vault_with_lease(lease: DirectSecretLease) -> Self {
        let current_generation = lease.leased_generation();
        Self::VaultLease {
            lease: Some(lease),
            current_generation,
        }
    }
}

/// Structured HTTP upgrade refusal classification returned by
/// [`classify_realtime_upgrade_http_error`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealtimeErrorClassification {
    /// Secret-free typed transport error for caller propagation.
    pub error: ObserverTransportError,
    /// Stable machine-readable error code (`ERR-OBSERVER-*` or transport code).
    pub error_code: &'static str,
    /// `true` iff the configured credential handle MUST be quarantined (`403`, or direct `401`).
    pub quarantine_observer_key: bool,
    /// `true` iff bounded retry with backoff is safe (`408`, `429`, `5xx`).
    pub retryable: bool,
}

/// Canonicalizes a realtime WebSocket endpoint URL into its query-stripped vault `SecretScope`
/// string (`"wss://host:port/path"` or loopback `"ws://127.0.0.1:port/path"`, `<= 256` bytes).
///
/// Screens the raw endpoint (including query string) for embedded credentials before stripping
/// benign query arguments such as `?model=gpt-realtime` via
/// [`canonicalize_observer_endpoint_scope`]. Refuses `http://` and `https://` URLs fail-closed.
///
/// # Errors
/// - [`ObserverTransportError::InvalidInput`] on embedded secrets (including Gemini `?key=`),
///   non-WebSocket schemes, malformed syntax, fragments, or over-length scopes (never echoing the
///   raw URL or secret).
/// - [`ObserverTransportError::EgressDenied`] on non-loopback plaintext `ws://` endpoints.
pub fn canonical_realtime_secret_scope(
    endpoint_url: &str,
) -> Result<String, ObserverTransportError> {
    if let Err(reason) = reject_secret_in_endpoint(endpoint_url) {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!("realtime WebSocket endpoint rejected: {reason}"),
        });
    }
    reject_gemini_url_api_key(endpoint_url)?;

    let (raw_scheme, _) =
        endpoint_url
            .split_once("://")
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail:
                    "realtime WebSocket endpoint must include an explicit wss:// or ws:// scheme"
                        .to_owned(),
            })?;
    let lower_scheme = raw_scheme.to_ascii_lowercase();
    if !matches!(lower_scheme.as_str(), "wss" | "ws") {
        return Err(ObserverTransportError::InvalidInput {
            detail: "realtime WebSocket endpoint scheme must be wss:// or loopback-only ws://"
                .to_owned(),
        });
    }

    let canonical = canonicalize_observer_endpoint_scope(endpoint_url).map_err(|err| {
        if lower_scheme == "ws" && err.to_string().contains("plaintext") {
            ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail:
                    "plaintext ws:// realtime endpoint is restricted to loopback 127.0.0.1 or [::1]"
                        .to_owned(),
            }
        } else {
            ObserverTransportError::InvalidInput {
                detail: "realtime WebSocket endpoint failed canonical scope validation".to_owned(),
            }
        }
    })?;

    if (!canonical.starts_with("wss://") && !canonical.starts_with("ws://"))
        || canonical.contains('?')
        || canonical.len() > MAX_ENDPOINT_SCOPE_LEN
    {
        return Err(ObserverTransportError::InvalidInput {
            detail:
                "canonical realtime WebSocket scope violated scheme, query-strip, or 256-byte bound"
                    .to_owned(),
        });
    }
    Ok(canonical)
}

/// Verifies that an outbound or staged media byte buffer carries zero forbidden audio MIME hints
/// and zero recognizable audio container or codec frame magic headers (`ADR-0017`).
///
/// Rejects `audio/*`, PCM, Opus, mu-law, and a-law MIME hints as well as (for any non-empty buffer
/// that does not validate as a metadata-free baseline JPEG via [`assert_no_metadata_markers`])
/// `RIFF....WAVE`, `OggS`, `fLaC`, `ID3`, `#!AMR`, MPEG/ADTS audio sync headers
/// (`0xFF` followed by `(b1 & 0xE0) == 0xE0`), `OpusHead`, ISO-BMFF `ftyp` audio brands/boxes, and
/// any additional match from [`detect_audio_signature`].
///
/// # Errors
/// Returns [`ObserverTransportError::EgressDenied`] tagged with
/// [`ERR_OBSERVER_AUDIO_FORBIDDEN_001`] if any audio MIME hint or byte signature matches.
pub fn verify_zero_audio_payload(
    bytes: &[u8],
    mime_hint: Option<&str>,
) -> Result<(), ObserverTransportError> {
    if let Some(mime) = mime_hint
        && is_forbidden_audio_mime(mime)
    {
        return Err(audio_forbidden_error(
            "payload rejected due to forbidden audio MIME type hint",
        ));
    }
    if bytes.is_empty() || assert_no_metadata_markers(bytes).is_ok() {
        return Ok(());
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Err(audio_forbidden_error("RIFF WAVE audio signature rejected"));
    }
    if bytes.starts_with(b"OggS") {
        return Err(audio_forbidden_error(
            "OggS audio container signature rejected",
        ));
    }
    if bytes.starts_with(b"fLaC") {
        return Err(audio_forbidden_error(
            "fLaC audio container signature rejected",
        ));
    }
    if bytes.starts_with(b"ID3") {
        return Err(audio_forbidden_error(
            "ID3 MPEG audio tag signature rejected",
        ));
    }
    if bytes.starts_with(b"#!AMR") {
        return Err(audio_forbidden_error(
            "AMR audio container signature rejected",
        ));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0 {
        return Err(audio_forbidden_error(
            "MPEG/ADTS audio sync header rejected",
        ));
    }
    if bytes.windows(8).any(|w| w == b"OpusHead") {
        return Err(audio_forbidden_error("OpusHead header signature rejected"));
    }
    if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && (matches!(&bytes[8..12], b"M4A " | b"M4B ")
            || bytes
                .windows(4)
                .any(|w| matches!(w, b"soun" | b"mp4a" | b"Opus" | b"ac-3" | b"ec-3")))
    {
        return Err(audio_forbidden_error(
            "ISO-BMFF audio container signature rejected",
        ));
    }
    if detect_audio_signature(bytes).is_some() {
        return Err(audio_forbidden_error(
            "audio container/codec signature rejected",
        ));
    }
    Ok(())
}

/// Classifies a non-`101` HTTP status returned during WebSocket upgrade, preserving the Round-5
/// split between Respan gateway `401` (upstream BYOK auth rejection, zero gateway-key quarantine)
/// and direct `401` / any `403` (credential quarantine).
#[must_use]
pub fn classify_realtime_upgrade_http_error(
    status: u16,
    is_respan_gateway: bool,
    reason: &str,
    active_secret: Option<&str>,
) -> RealtimeErrorClassification {
    let scrubbed = redact_error_snippet_with_secret(reason, MAX_ERROR_SNIPPET_BYTES, active_secret);
    let msg = if scrubbed.is_empty() {
        "upgrade rejected"
    } else {
        scrubbed.as_str()
    };
    match status {
        300..=399 => RealtimeErrorClassification {
            error: ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: format!(
                    "HTTP {status} WebSocket redirect refused fail-closed; redirects are forbidden"
                ),
            },
            error_code: ERR_OBSERVER_EGRESS_DENIED_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        400 => RealtimeErrorClassification {
            error: ObserverTransportError::CapabilityUnsupported {
                detail: format!("{ERR_OBSERVER_CAPABILITY_001}: HTTP 400: {msg}"),
            },
            error_code: ERR_OBSERVER_CAPABILITY_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        401 if is_respan_gateway => RealtimeErrorClassification {
            error: ObserverTransportError::UpstreamAuthRejected {
                detail: format!(
                    "{ERR_OBSERVER_UPSTREAM_AUTH_001}: HTTP 401 upstream BYOK key rejected: {msg}"
                ),
            },
            error_code: ERR_OBSERVER_UPSTREAM_AUTH_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        401 | 403 => RealtimeErrorClassification {
            error: ObserverTransportError::AuthRejected {
                detail: format!("{ERR_OBSERVER_AUTH_001}: HTTP {status} rejected: {msg}"),
            },
            error_code: ERR_OBSERVER_AUTH_001,
            quarantine_observer_key: true,
            retryable: false,
        },
        402 => RealtimeErrorClassification {
            error: ObserverTransportError::CreditsExhausted {
                detail: format!("{ERR_OBSERVER_CREDITS_001}: HTTP 402 credits exhausted: {msg}"),
            },
            error_code: ERR_OBSERVER_CREDITS_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        408 | 504 => RealtimeErrorClassification {
            error: ObserverTransportError::Timeout {
                detail: format!("HTTP {status} WebSocket upgrade timeout: {msg}"),
            },
            error_code: "observer_timeout",
            quarantine_observer_key: false,
            retryable: true,
        },
        429 => RealtimeErrorClassification {
            error: ObserverTransportError::RateLimited {
                retry_after_secs: None,
            },
            error_code: "observer_rate_limited",
            quarantine_observer_key: false,
            retryable: true,
        },
        500..=599 => RealtimeErrorClassification {
            error: ObserverTransportError::ServerError {
                status,
                detail: format!("HTTP {status} WebSocket upstream server error: {msg}"),
            },
            error_code: "observer_server_error",
            quarantine_observer_key: false,
            retryable: true,
        },
        _ => RealtimeErrorClassification {
            error: ObserverTransportError::ProtocolError {
                detail: format!(
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket upgrade rejected (HTTP {status}): {msg}"
                ),
            },
            error_code: ERR_OBSERVER_WS_PROTOCOL_001,
            quarantine_observer_key: false,
            retryable: false,
        },
    }
}

/// Validated immutable configuration for [`RealtimeWsObserver`].
#[derive(Clone, Eq, PartialEq)]
pub struct RealtimeWsConfig {
    /// Realtime WebSocket wire dialect (`OpenAiRealtime` or `GeminiLive`).
    pub protocol: RealtimeWsProtocol,
    /// `true` iff targeting a Respan gateway (controls `X-Data-Respan-Params` eligibility,
    /// Gemini gateway `Authorization: Bearer` routing, and split HTTP `401` BYOK mapping).
    pub is_respan_gateway: bool,
    /// Validated canonical WebSocket endpoint (`wss://` or loopback-only `ws://`).
    pub endpoint: ValidatedObserverEndpoint,
    /// Direct-only anti-SSRF DNS policy bound to this endpoint's execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Explicit TLS 1.3 X.509 trust policy (mandatory for `wss://` endpoints).
    pub tls_trust_policy: Option<TlsTrustPolicy>,
    /// Bounded RFC 6455 wire frame, message, header, and drain limits.
    pub ws_limits: WsLimits,
    /// Total TCP connect + TLS/WS upgrade timeout budget in milliseconds (`1..=30_000`).
    pub connect_timeout_ms: u32,
    /// Per-operation outbound send/flush timeout budget in milliseconds (`1..=120_000`).
    pub io_timeout_ms: u64,
    /// Vault-leased credential slot or ON-LAN-only unauthenticated mode.
    pub auth_mode: RealtimeWsAuthMode,
    /// Optional `OpenAI-Beta` upgrade header value (only valid for `OpenAiRealtime`).
    pub openai_beta_header: Option<String>,
    /// Channel audio governance mode (MUST be [`AudioMode::HardOff`]).
    pub audio_mode: AudioMode,
    /// Per-stage audio capability flags (`remote_transfer` MUST be `false`).
    pub audio_stages: AudioStageCapabilities,
    /// Immutable lineage template (`resolved_model` is validated against server updates).
    pub lineage_template: ObserverLineage,
    /// Declared capability profile (`supports_streaming_ws` true, binary WS frames false).
    pub capabilities: ProviderCapabilities,
    /// Respan gateway privacy opt-out settings (ignored and forbidden on non-Respan endpoints).
    pub privacy_opt_out: RespanPrivacyOptOut,
    /// Portable retention policy identifier (`validate_id`).
    pub retention_policy_id: String,
    /// Pricing rate card used to compute integer `cost_micro_usd`.
    pub rate_card: RateCard,
    /// Explicit initial Unix timestamp in nanoseconds (zero ambient wall clock).
    pub clock_unix_ns: TimestampNs,
    /// Test-only pre-resolved socket addresses still screened by `ObserverDnsPolicy`.
    #[cfg(test)]
    pub extra_resolved_addrs: Option<Vec<SocketAddr>>,
    /// Test-only loopback socket override enabling `ExternalCloudApi` TLS 1.3 tests with SNI.
    #[cfg(test)]
    pub(crate) loopback_test_addr: Option<SocketAddr>,
}

impl fmt::Debug for RealtimeWsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealtimeWsConfig")
            .field("protocol", &self.protocol)
            .field("is_respan_gateway", &self.is_respan_gateway)
            .field("endpoint", &self.endpoint)
            .field("dns_policy", &self.dns_policy)
            .field("has_tls_trust_policy", &self.tls_trust_policy.is_some())
            .field("ws_limits", &self.ws_limits)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .field("auth_mode", &self.auth_mode)
            .field("openai_beta_header", &self.openai_beta_header)
            .field("audio_mode", &self.audio_mode)
            .field("audio_stages", &self.audio_stages)
            .field("lineage_template", &self.lineage_template)
            .field("capabilities", &self.capabilities)
            .field("privacy_opt_out", &self.privacy_opt_out)
            .field("retention_policy_id", &self.retention_policy_id)
            .field("rate_card", &self.rate_card)
            .field("clock_unix_ns", &self.clock_unix_ns)
            .finish()
    }
}

impl RealtimeWsConfig {
    /// Attaches an explicit TLS 1.3 X.509 [`TlsTrustPolicy`] to this configuration.
    #[must_use]
    pub fn with_tls_trust(mut self, trust: TlsTrustPolicy) -> Self {
        self.tls_trust_policy = Some(trust);
        self
    }

    /// Sets or clears the optional `OpenAI-Beta` upgrade header (OpenAI Realtime only).
    #[must_use]
    pub fn with_openai_beta_header(mut self, value: Option<String>) -> Self {
        self.openai_beta_header = value;
        self
    }

    /// Test-only builder binding an exact loopback target address for `ExternalCloudApi` TLS 1.3
    /// loopback tests while preserving DNS hostname SNI/SAN verification.
    #[cfg(test)]
    #[must_use]
    pub fn with_loopback_test_addr(mut self, addr: SocketAddr) -> Self {
        self.loopback_test_addr = Some(addr);
        self
    }

    /// Validates hard audio lock, WebSocket scheme policy, tier isolation, auth mode, Respan
    /// privacy opt-out gating, TLS trust anchors, limits, lineage, and rate card fail-closed.
    ///
    /// # Errors
    /// Returns a secret-free [`ObserverTransportError`] on any invariant violation.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        enforce_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        self.dns_policy.validate_policy()?;
        if !self.endpoint.is_websocket() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "realtime WebSocket endpoint scheme must be wss:// or loopback-only ws://"
                    .to_owned(),
            });
        }
        if self.dns_policy.tier == ObserverExecutionTier::LocalPureRustFmpk {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "LocalPureRustFmpk tier prohibits realtime WebSocket observer egress"
                    .to_owned(),
            });
        }
        if self.endpoint.tier() != self.dns_policy.tier
            || self.lineage_template.tier != self.dns_policy.tier
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail:
                    "realtime WebSocket endpoint, lineage_template, and dns_policy tiers must match"
                        .to_owned(),
            });
        }
        if !self.endpoint.is_tls() {
            if self.is_respan_gateway
                || !(self.endpoint.is_plaintext_loopback()
                    && self.dns_policy.allow_insecure_loopback_sidecar
                    && self.dns_policy.tier == ObserverExecutionTier::OwnerHostedLanSidecar)
            {
                return Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: "plaintext ws:// egress requires OwnerHostedLanSidecar with allow_insecure_loopback_sidecar=true on 127.0.0.1 or [::1]"
                        .to_owned(),
                });
            }
        } else {
            let Some(trust) = &self.tls_trust_policy else {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "wss:// realtime observer endpoint requires an explicit TlsTrustPolicy"
                        .to_owned(),
                });
            };
            if trust.trusted_ca_certs_der.is_empty() && trust.pinned_leaf_spki_sha256.is_empty() {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "TlsTrustPolicy must include at least one CA certificate or SPKI pin"
                        .to_owned(),
                });
            }
        }
        if matches!(self.auth_mode, RealtimeWsAuthMode::NoneLocalLan)
            && self.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "NoneLocalLan auth mode is forbidden outside OwnerHostedLanSidecar"
                    .to_owned(),
            });
        }
        if self.is_respan_gateway && self.dns_policy.tier != ObserverExecutionTier::ExternalCloudApi
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "Respan gateway realtime endpoints require ExternalCloudApi tier"
                    .to_owned(),
            });
        }
        if !self.is_respan_gateway && self.capabilities.supports_disable_log_header {
            return Err(ObserverTransportError::InvalidInput {
                detail:
                    "non-Respan realtime endpoints must set supports_disable_log_header = false"
                        .to_owned(),
            });
        }
        if !self.is_respan_gateway && self.privacy_opt_out.ephemeral_epoch_customer_id.is_some() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "ephemeral_epoch_customer_id is permitted only on Respan gateway endpoints"
                    .to_owned(),
            });
        }
        self.privacy_opt_out.validate()?;
        if self.protocol == RealtimeWsProtocol::GeminiLive {
            reject_gemini_url_api_key(self.endpoint.path_and_query())?;
            if self.openai_beta_header.is_some() {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "openai_beta_header is valid only for OpenAiRealtime".to_owned(),
                });
            }
        }
        if let Some(beta) = &self.openai_beta_header
            && (beta.is_empty()
                || beta.len() > MAX_BETA_HEADER_BYTES
                || !beta.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "openai_beta_header must be 1..=128 graphic ASCII bytes".to_owned(),
            });
        }
        self.ws_limits
            .validated()
            .map_err(|err| ObserverTransportError::InvalidInput {
                detail: err.to_string(),
            })?;
        if self.connect_timeout_ms == 0 || self.connect_timeout_ms > MAX_OBSERVER_CONNECT_TIMEOUT_MS
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "connect_timeout_ms must be within 1..=30000".to_owned(),
            });
        }
        if self.io_timeout_ms == 0 || self.io_timeout_ms > MAX_REALTIME_IO_TIMEOUT_MS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "io_timeout_ms must be within 1..=120000".to_owned(),
            });
        }
        self.lineage_template.validate()?;
        self.capabilities.validate()?;
        if !self.capabilities.supports_streaming_ws {
            return Err(ObserverTransportError::InvalidInput {
                detail: "realtime WebSocket observer requires supports_streaming_ws = true"
                    .to_owned(),
            });
        }
        if self.capabilities.supports_binary_ws_frames {
            return Err(ObserverTransportError::InvalidInput {
                detail: "text-locked realtime WebSocket observer forbids supports_binary_ws_frames"
                    .to_owned(),
            });
        }
        self.rate_card.validate()?;
        validate_id(&self.retention_policy_id).map_err(|_| {
            ObserverTransportError::InvalidInput {
                detail: "realtime WebSocket retention_policy_id is invalid".to_owned(),
            }
        })?;
        Ok(())
    }
}

/// Optional [`NetworkZoneEnforcer`] admission bundle passed to
/// [`RealtimeWsObserver::open_session_with_zone_auth`].
pub struct RealtimeZoneAuth<'a> {
    /// Stateful zone enforcer certifying `NetworkZone::Model` + `RuntimeGrant::ModelInfer`.
    pub enforcer: &'a mut NetworkZoneEnforcer,
    /// Explicit authority context carrying the caller's grant closure.
    pub authority: &'a AuthorityCx,
    /// Structured-concurrency region tree validating active region ownership.
    pub tree: &'a RegionTree,
    /// Zone evaluation request metadata (origin zone, policy generation, pressure, correlation).
    pub params: ObserverZoneAuthParams<'a>,
}

/// Extracted validated credential metadata for one WebSocket upgrade handshake.
struct ResolvedUpgradeAuth {
    header: Option<SecretHeader>,
    raw_secret: Option<Zeroizing<String>>,
    leased_generation: Option<u64>,
    expires_at_ns: Option<TimestampNs>,
    lease_deadline: Option<Instant>,
}

/// Factory for text-locked, lease-fenced OpenAI Realtime and Gemini Live WebSocket sessions.
pub struct RealtimeWsObserver {
    config: RealtimeWsConfig,
    /// Per-instance secret lease storage (moved out of `config.auth_mode` on construction so a
    /// `401`/`403` during `open_session(&self, ...)` revokes and zeroizes the sole in-memory copy).
    active_lease: Mutex<Option<DirectSecretLease>>,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    max_elapsed_ns: AtomicU64,
    lease_deadline: Option<Instant>,
    /// Highest rejected vault lease generation (`0` means not quarantined).
    quarantined_generation: AtomicU64,
}

impl fmt::Debug for RealtimeWsObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let quarantined_generation = self.quarantined_generation.load(Ordering::Acquire);
        f.debug_struct("RealtimeWsObserver")
            .field("config", &self.config)
            .field("key_quarantined", &(quarantined_generation != 0))
            .field("quarantined_generation", &quarantined_generation)
            .finish()
    }
}

impl RealtimeWsObserver {
    /// Validates `config` and constructs a new [`RealtimeWsObserver`].
    ///
    /// # Errors
    /// Returns a secret-free [`ObserverTransportError`] if validation fails.
    pub fn new(mut config: RealtimeWsConfig) -> Result<Self, ObserverTransportError> {
        config.validate()?;
        let clock_anchor = Instant::now();
        let max_observed_unix_ns = config.clock_unix_ns;
        let initial_lease = match &mut config.auth_mode {
            RealtimeWsAuthMode::VaultLease { lease, .. } => lease.take(),
            RealtimeWsAuthMode::NoneLocalLan => None,
        };
        let lease_deadline = match &initial_lease {
            Some(active) if !active.is_revoked() => Some(compute_lease_deadline(
                clock_anchor,
                max_observed_unix_ns,
                active.expires_at_ns(),
            )),
            _ => None,
        };
        Ok(Self {
            config,
            active_lease: Mutex::new(initial_lease),
            clock_anchor,
            max_observed_unix_ns,
            max_elapsed_ns: AtomicU64::new(0),
            lease_deadline,
            quarantined_generation: AtomicU64::new(0),
        })
    }

    /// Borrows the validated immutable [`RealtimeWsConfig`].
    #[must_use]
    pub const fn config(&self) -> &RealtimeWsConfig {
        &self.config
    }

    /// Returns `true` iff this observer's credential handle has been quarantined (`403`, or `401`
    /// on a non-Respan direct endpoint).
    #[must_use]
    pub fn key_quarantined(&self) -> bool {
        self.quarantined_generation.load(Ordering::Acquire) != 0
    }

    fn quarantine_lease_generation(&self, failed_gen: u64) {
        if !matches!(self.config.auth_mode, RealtimeWsAuthMode::VaultLease { .. })
            || failed_gen == 0
        {
            return;
        }
        self.quarantined_generation
            .fetch_max(failed_gen, Ordering::AcqRel);
        let mut slot = self
            .active_lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(active) = slot.as_mut()
            && active.leased_generation() <= failed_gen
        {
            active.revoke();
        }
    }

    fn effective_unix_ns(&self, now_instant: Instant) -> TimestampNs {
        let elapsed_ns = u64::try_from(
            now_instant
                .saturating_duration_since(self.clock_anchor)
                .as_nanos(),
        )
        .unwrap_or(u64::MAX);
        let prev = self.max_elapsed_ns.fetch_max(elapsed_ns, Ordering::AcqRel);
        let clamped = elapsed_ns.max(prev);
        let mono_instant = self
            .clock_anchor
            .checked_add(Duration::from_nanos(clamped))
            .unwrap_or(now_instant);
        let advanced =
            advance_explicit_unix_ns_at(self.config.clock_unix_ns, self.clock_anchor, mono_instant);
        TimestampNs(advanced.0.max(self.max_observed_unix_ns.0))
    }

    /// Monotonically advances the explicit Unix clock reference without ever stepping backward.
    pub fn set_clock_unix_ns(&mut self, now_unix_ns: TimestampNs) {
        let now_instant = Instant::now();
        let prior = self.effective_unix_ns(now_instant);
        let next = TimestampNs(now_unix_ns.0.max(prior.0));
        self.max_observed_unix_ns = next;
        self.config.clock_unix_ns = next;
        self.clock_anchor = now_instant;
        self.max_elapsed_ns.store(0, Ordering::Release);
    }

    /// Returns the explicit Unix timestamp advanced monotonically since construction.
    #[must_use]
    pub fn current_unix_ns(&self) -> TimestampNs {
        self.effective_unix_ns(Instant::now())
    }

    /// Wraps `token` in a fresh bounded `900 s` [`DirectSecretLease`] at the next vault generation
    /// and installs it, clearing any prior key quarantine.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] on `NoneLocalLan` or invalid token bytes,
    /// or [`ObserverTransportError::LeaseExpired`] on expiry overflow.
    pub fn set_secret_token(
        &mut self,
        token: Zeroizing<String>,
    ) -> Result<(), ObserverTransportError> {
        let now = self.current_unix_ns();
        let current_gen = match &self.config.auth_mode {
            RealtimeWsAuthMode::VaultLease {
                current_generation, ..
            } => *current_generation,
            RealtimeWsAuthMode::NoneLocalLan => {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "cannot set secret token when auth_mode is NoneLocalLan".to_owned(),
                });
            }
        };
        let lease = mint_direct_secret_lease(token, current_gen, now)?;
        self.set_secret_lease(lease)
    }

    /// Installs an explicit caller-borrowed [`DirectSecretLease`], supporting both direct advance
    /// and two-step `rotate_secret_generation(N)` + `set_secret_lease(gen N)` recovery, and clears
    /// key quarantine whenever `lease.leased_generation()` strictly exceeds the quarantined
    /// generation.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] on `NoneLocalLan`, or
    /// [`ObserverTransportError::LeaseExpired`] if revoked, stale/replayed, or invalid at the
    /// monotonic Unix high-water mark.
    pub fn set_secret_lease(
        &mut self,
        lease: DirectSecretLease,
    ) -> Result<(), ObserverTransportError> {
        let now_instant = Instant::now();
        let effective_now = self.effective_unix_ns(now_instant);
        self.max_observed_unix_ns = effective_now;
        let RealtimeWsAuthMode::VaultLease {
            current_generation, ..
        } = &mut self.config.auth_mode
        else {
            return Err(ObserverTransportError::InvalidInput {
                detail: "cannot set secret lease when auth_mode is NoneLocalLan".to_owned(),
            });
        };
        if lease.is_revoked() {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "cannot install revoked observer secret lease".to_owned(),
            });
        }
        let new_gen = lease.leased_generation();
        let mut slot = self
            .active_lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let strictly_newer = new_gen > *current_generation;
        let slot_vacant_for_current = slot.as_ref().is_none_or(|existing| {
            existing.is_revoked() && existing.leased_generation() < *current_generation
        });
        let quarantined_gen = self.quarantined_generation.load(Ordering::Acquire);
        let clears_quarantine = new_gen > quarantined_gen;
        let allowed = clears_quarantine
            && (strictly_newer || (slot_vacant_for_current && new_gen >= *current_generation));
        if !allowed {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "observer secret lease generation must strictly advance current and quarantined generations"
                    .to_owned(),
            });
        }
        lease.validate_at(new_gen, effective_now)?;
        self.lease_deadline = Some(compute_lease_deadline(
            now_instant,
            effective_now,
            lease.expires_at_ns(),
        ));
        *current_generation = new_gen;
        *slot = Some(lease);
        if clears_quarantine && quarantined_gen != 0 {
            self.quarantined_generation.store(0, Ordering::Release);
        }
        Ok(())
    }

    /// Monotonically advances the authoritative secret generation and revokes any older lease.
    pub fn rotate_secret_generation(&mut self, new_generation: u64) {
        if let RealtimeWsAuthMode::VaultLease {
            current_generation, ..
        } = &mut self.config.auth_mode
        {
            if new_generation > *current_generation {
                *current_generation = new_generation;
            }
            let mut slot = self
                .active_lease
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(active) = slot.as_mut()
                && active.leased_generation() < *current_generation
            {
                active.revoke();
                self.lease_deadline = None;
            }
        }
    }

    /// Immediately revokes and zeroizes any cached secret lease held by this observer.
    pub fn clear_secret_token(&mut self) {
        if matches!(self.config.auth_mode, RealtimeWsAuthMode::VaultLease { .. }) {
            let mut slot = self
                .active_lease
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(active) = slot.as_mut() {
                active.revoke();
            }
        }
        self.lease_deadline = None;
    }

    /// Opens a streaming session with an explicit cancellation probe and [`EntropySource`].
    ///
    /// # Errors
    /// Returns a secret-free [`ObserverTransportError`] on hard-audio-lock refusal, lease expiry,
    /// quarantine, DNS/SSRF refusal, TLS/ALPN failure, HTTP upgrade rejection, or setup write error.
    pub fn open_session_with_entropy(
        &self,
        cfg: &ObserverSessionConfig,
        cancel: &dyn Fn() -> bool,
        entropy: Box<dyn EntropySource + Send>,
    ) -> Result<RealtimeWsSession, ObserverTransportError> {
        let (session, _) = self.open_session_inner(cfg, None, cancel, entropy)?;
        Ok(session)
    }

    /// Opens a streaming session after explicitly certifying the destination IP through
    /// [`ObserverDnsPolicy::authorize_with_zone_enforcer`] (`NetworkZone::Model` +
    /// `RuntimeGrant::ModelInfer`).
    ///
    /// # Errors
    /// Returns a secret-free [`ObserverTransportError`] if zone authorization or session setup fails.
    pub fn open_session_with_zone_auth(
        &self,
        cfg: &ObserverSessionConfig,
        zone_auth: RealtimeZoneAuth<'_>,
        cancel: &dyn Fn() -> bool,
        entropy: Box<dyn EntropySource + Send>,
    ) -> Result<(RealtimeWsSession, NetworkEgressDecisionReceipt), ObserverTransportError> {
        let (session, receipt) = self.open_session_inner(cfg, Some(zone_auth), cancel, entropy)?;
        let decision = receipt.ok_or_else(|| ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: "missing NetworkEgressDecisionReceipt after zone authorization".to_owned(),
        })?;
        Ok((session, decision))
    }

    fn open_session_inner(
        &self,
        cfg: &ObserverSessionConfig,
        zone_auth: Option<RealtimeZoneAuth<'_>>,
        cancel: &dyn Fn() -> bool,
        entropy: Box<dyn EntropySource + Send>,
    ) -> Result<(RealtimeWsSession, Option<NetworkEgressDecisionReceipt>), ObserverTransportError>
    {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "realtime WebSocket open_session cancelled before validation".to_owned(),
            });
        }
        enforce_audio_hard_off(self.config.audio_mode, &self.config.audio_stages)?;
        self.config.validate()?;
        if self.config.protocol == RealtimeWsProtocol::GeminiLive {
            reject_gemini_url_api_key(&cfg.endpoint_url)?;
        }
        cfg.validate()?;
        if cfg.is_respan_gateway != self.config.is_respan_gateway {
            return Err(ObserverTransportError::InvalidInput {
                detail: "session config is_respan_gateway mismatches driver configuration"
                    .to_owned(),
            });
        }
        if cfg.tier != self.config.dns_policy.tier
            || cfg.provider_id != self.config.lineage_template.provider_id
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "session config tier or provider_id mismatches driver configuration"
                    .to_owned(),
            });
        }
        if cfg.lineage.unpinned_lab_alias && !self.config.lineage_template.unpinned_lab_alias {
            return Err(ObserverTransportError::InvalidInput {
                detail: "session config cannot enable unpinned_lab_alias when driver lineage_template forbids it"
                    .to_owned(),
            });
        }
        if cfg.lineage.requested_model != self.config.lineage_template.requested_model {
            return Err(ObserverTransportError::InvalidInput {
                detail: "session config requested_model mismatches driver lineage_template"
                    .to_owned(),
            });
        }
        let session_scope = canonical_realtime_secret_scope(&cfg.endpoint_url)?;
        if session_scope != self.config.endpoint.canonical_scope() {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "session endpoint canonical scope mismatches validated driver endpoint"
                    .to_owned(),
            });
        }
        let endpoint = self
            .config
            .dns_policy
            .validate_endpoint(&cfg.endpoint_url)?;
        if !endpoint.is_websocket() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "session endpoint scheme must be wss:// or loopback-only ws://".to_owned(),
            });
        }
        validate_contract_for_capabilities(&cfg.question_contract, &self.config.capabilities)?;

        let now_instant = Instant::now();
        let now_unix_ns = self.effective_unix_ns(now_instant);
        let auth = self.resolve_upgrade_auth(now_instant, now_unix_ns)?;

        // Fail closed toward privacy: logging is allowed only when both configs explicitly opt in.
        let allow_logging =
            cfg.allow_provider_logging && self.config.privacy_opt_out.allow_provider_logging;
        let emit_respan_opt_out = self.config.is_respan_gateway
            && self.config.capabilities.supports_disable_log_header
            && !allow_logging;
        let effective_privacy = RespanPrivacyOptOut {
            allow_provider_logging: allow_logging,
            ephemeral_epoch_customer_id: self
                .config
                .privacy_opt_out
                .ephemeral_epoch_customer_id
                .clone(),
            contractual_zdr: self.config.privacy_opt_out.contractual_zdr,
        };
        let respan_header_b64 = if emit_respan_opt_out {
            effective_privacy.encode_header_base64_if_applicable(true)?
        } else {
            None
        };
        let retention_contract =
            effective_privacy.retention_class(self.config.dns_policy.tier, emit_respan_opt_out);

        let filtered_addrs = self.resolve_filtered_addrs(&endpoint, cancel)?;
        let (dial_addrs, zone_receipt) = if let Some(za) = zone_auth {
            let Some(&primary) = filtered_addrs.first() else {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "DNS resolution returned zero permitted addresses".to_owned(),
                });
            };
            let receipt = self.config.dns_policy.authorize_with_zone_enforcer(
                za.enforcer,
                za.authority,
                za.tree,
                &endpoint,
                primary.ip(),
                za.params,
            )?;
            (vec![primary], Some(receipt))
        } else {
            (filtered_addrs, None)
        };

        let total_budget = Duration::from_millis(u64::from(
            self.config.connect_timeout_ms.min(cfg.deadline_ms),
        ))
        .max(Duration::from_millis(1));
        let started = Instant::now();
        let (tcp, peer_addr) = ObserverDnsPolicy::connect_validated_tcp_cancellable(
            &dial_addrs,
            total_budget,
            cancel,
        )?;
        let _ = tcp.set_nodelay(true);
        let rem = total_budget
            .checked_sub(started.elapsed())
            .ok_or_else(|| ObserverTransportError::Timeout {
                detail: "realtime WebSocket handshake deadline expired after TCP connect"
                    .to_owned(),
            })?
            .max(Duration::from_millis(1));
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));

        let mut custom_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ref sh) = auth.header {
            let val = core::str::from_utf8(sh.value_bytes()).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "secret upgrade header is not valid ASCII".to_owned(),
                }
            })?;
            custom_headers.push((sh.name(), val));
        }
        if self.config.protocol == RealtimeWsProtocol::OpenAiRealtime
            && let Some(ref beta) = self.config.openai_beta_header
        {
            custom_headers.push(("OpenAI-Beta", beta.as_str()));
        }
        if let Some(ref b64) = respan_header_b64 {
            custom_headers.push(("X-Data-Respan-Params", b64.as_str()));
        }

        let limits = self.config.ws_limits.validated().map_err(|err| {
            ObserverTransportError::InvalidInput {
                detail: err.to_string(),
            }
        })?;
        let now_unix_secs =
            i64::try_from(now_unix_ns.0.div_euclid(1_000_000_000)).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "clock_unix_ns outside representable Unix seconds range".to_owned(),
                }
            })?;
        let ws_res = if endpoint.is_tls() {
            let Some(trust) = &self.config.tls_trust_policy else {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "wss:// realtime endpoint missing TlsTrustPolicy".to_owned(),
                });
            };
            PureRustWsClient::connect_tls_with_entropy(
                tcp,
                endpoint.host(),
                endpoint.port(),
                endpoint.path_and_query(),
                &custom_headers,
                &[],
                trust,
                now_unix_secs,
                limits,
                entropy,
            )
        } else {
            if self.config.is_respan_gateway
                || !(endpoint.is_plaintext_loopback()
                    && self.config.dns_policy.allow_insecure_loopback_sidecar
                    && self.config.dns_policy.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                    && peer_addr.ip().is_loopback())
            {
                return Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail:
                        "plaintext ws:// connection refused outside authorized loopback sidecar"
                            .to_owned(),
                });
            }
            let transport = WsTransport::plaintext_loopback(
                tcp,
                endpoint.host(),
                self.config.dns_policy.allow_insecure_loopback_sidecar,
            );
            match transport {
                Ok(t) => PureRustWsClient::handshake_over_transport(
                    t,
                    endpoint.host(),
                    endpoint.port(),
                    endpoint.path_and_query(),
                    &custom_headers,
                    &[],
                    true,
                    limits,
                    entropy,
                ),
                Err(err) => Err(err),
            }
        };
        drop(custom_headers);
        drop(auth.header);

        let active_secret_ref = auth.raw_secret.as_deref().map(String::as_str);
        let client = ws_res.map_err(|err| {
            if let WsError::HandshakeRejected {
                status: Some(status),
                reason,
            } = &err
            {
                let classified = classify_realtime_upgrade_http_error(
                    *status,
                    self.config.is_respan_gateway,
                    reason,
                    active_secret_ref,
                );
                if classified.quarantine_observer_key
                    && let Some(failed_gen) = auth.leased_generation
                {
                    self.quarantine_lease_generation(failed_gen);
                }
                return classified.error;
            }
            if cancel() {
                return ObserverTransportError::Cancelled {
                    detail: "realtime WebSocket handshake cancelled".to_owned(),
                };
            }
            map_ws_error(err, active_secret_ref)
        })?;

        let raw_tcp = client.transport_ref().inner_stream();
        let _ = raw_tcp.set_read_timeout(None);
        let _ = raw_tcp.set_write_timeout(None);
        raw_tcp
            .set_nonblocking(true)
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to place realtime WebSocket socket into non-blocking mode"
                    .to_owned(),
            })?;

        let mut session = RealtimeWsSession {
            protocol: self.config.protocol,
            is_respan_gateway: self.config.is_respan_gateway,
            audio_mode: self.config.audio_mode,
            audio_stages: self.config.audio_stages,
            client,
            io_timeout: Duration::from_millis(self.config.io_timeout_ms),
            close_drain_timeout: Duration::from_millis(limits.close_drain_timeout_ms.max(1)),
            max_inbound_message_bytes: limits.max_message_bytes,
            session_id: cfg.session_id.clone(),
            memory_epoch: cfg.memory_epoch,
            question_epoch: 1,
            question_contract: cfg.question_contract.clone(),
            next_beat_seq: 1,
            frames_in_memory_epoch: 0,
            bound_sensor_id: None,
            last_mask_epoch: None,
            pending_frames: VecDeque::new(),
            gemini_interrupt_consumed: false,
            text_accum: Zeroizing::new(String::new()),
            pending_usage: None,
            active_response_id: None,
            resumption_token: Zeroizing::new(None),
            active_secret: auth.raw_secret,
            lineage_template: cfg.lineage.clone(),
            resolved_model: cfg.lineage.resolved_model.clone(),
            capabilities: self.config.capabilities,
            rate_card: self.config.rate_card,
            opt_out_requested: emit_respan_opt_out,
            retention_contract,
            clock_base_unix_ns: now_unix_ns,
            clock_anchor: now_instant,
            max_observed_unix_ns: now_unix_ns,
            lease_expires_at_ns: auth.expires_at_ns,
            lease_deadline: auth.lease_deadline,
            last_provider_event_id: None,
            last_reset_reason: None,
            closed: false,
            fatal: false,
        };

        let setup_json = build_setup_message(
            session.protocol,
            &session.lineage_template.requested_model,
            &session.question_contract,
            session.question_epoch,
        )?;
        let setup_budget = total_budget
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(1));
        if let Err(err) = session.send_text_flushed_with_budget(&setup_json, setup_budget) {
            session.abort_closed(true);
            return Err(err);
        }
        Ok((session, zone_receipt))
    }

    fn resolve_upgrade_auth(
        &self,
        now_instant: Instant,
        now_unix_ns: TimestampNs,
    ) -> Result<ResolvedUpgradeAuth, ObserverTransportError> {
        match &self.config.auth_mode {
            RealtimeWsAuthMode::NoneLocalLan => {
                if self.config.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "NoneLocalLan auth mode is forbidden outside OwnerHostedLanSidecar"
                            .to_owned(),
                    });
                }
                Ok(ResolvedUpgradeAuth {
                    header: None,
                    raw_secret: None,
                    leased_generation: None,
                    expires_at_ns: None,
                    lease_deadline: None,
                })
            }
            RealtimeWsAuthMode::VaultLease {
                current_generation, ..
            } => {
                let quarantined_gen = self.quarantined_generation.load(Ordering::Acquire);
                if quarantined_gen != 0 {
                    return Err(ObserverTransportError::AuthRejected {
                        detail: format!(
                            "{ERR_OBSERVER_AUTH_001}: observer credential handle is quarantined at generation {quarantined_gen}; install a strictly newer secret lease"
                        ),
                    });
                }
                let guard = self.active_lease.lock().map_err(|_| {
                    ObserverTransportError::ProtocolError {
                        detail: format!(
                            "{ERR_OBSERVER_WS_PROTOCOL_001}: observer secret lease lock poisoned"
                        ),
                    }
                })?;
                let Some(active) = guard.as_ref() else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "no active observer secret lease installed for realtime WebSocket"
                            .to_owned(),
                    });
                };
                if self.lease_deadline.is_some_and(|dl| now_instant >= dl) {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "observer secret lease monotonic deadline expired".to_owned(),
                    });
                }
                active.validate_at(*current_generation, now_unix_ns)?;
                let use_bearer = self.config.protocol == RealtimeWsProtocol::OpenAiRealtime
                    || self.config.is_respan_gateway;
                let header = if use_bearer {
                    SecretHeader::bearer(active.as_str())?
                } else {
                    SecretHeader::new("x-goog-api-key", Zeroizing::new(active.as_str().to_owned()))?
                };
                let lease_deadline =
                    compute_lease_deadline(now_instant, now_unix_ns, active.expires_at_ns());
                Ok(ResolvedUpgradeAuth {
                    header: Some(header),
                    raw_secret: Some(Zeroizing::new(active.as_str().to_owned())),
                    leased_generation: Some(active.leased_generation()),
                    expires_at_ns: Some(active.expires_at_ns()),
                    lease_deadline: Some(lease_deadline),
                })
            }
        }
    }

    fn resolve_filtered_addrs(
        &self,
        endpoint: &ValidatedObserverEndpoint,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<SocketAddr>, ObserverTransportError> {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "realtime WebSocket open_session cancelled before DNS resolution"
                    .to_owned(),
            });
        }
        #[cfg(test)]
        if let Some(loopback) = self.config.loopback_test_addr {
            if !loopback.ip().is_loopback() {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "loopback_test_addr must be a loopback IP address".to_owned(),
                });
            }
            let port = if loopback.port() == 0 {
                endpoint.port()
            } else {
                loopback.port()
            };
            return Ok(vec![SocketAddr::new(loopback.ip(), port)]);
        }
        #[cfg(test)]
        if let Some(extra) = &self.config.extra_resolved_addrs {
            return self
                .config
                .dns_policy
                .filter_resolved_addrs(endpoint, extra);
        }
        if let Some(literal_ip) = endpoint.literal_ip() {
            return self
                .config
                .dns_policy
                .filter_resolved_addrs(endpoint, &[SocketAddr::new(literal_ip, endpoint.port())]);
        }
        let raw: Vec<SocketAddr> = (endpoint.host(), endpoint.port())
            .to_socket_addrs()
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "direct DNS lookup failed for realtime WebSocket endpoint".to_owned(),
            })?
            .collect();
        self.config.dns_policy.filter_resolved_addrs(endpoint, &raw)
    }
}

impl StreamingSemanticObserver for RealtimeWsObserver {
    type Session = RealtimeWsSession;

    fn driver_id(&self) -> &str {
        self.config.protocol.driver_id()
    }

    fn capabilities(&self) -> &ProviderCapabilities {
        &self.config.capabilities
    }

    fn open_session(
        &self,
        cfg: &ObserverSessionConfig,
    ) -> Result<Self::Session, ObserverTransportError> {
        self.open_session_with_entropy(cfg, &|| false, Box::new(OsEntropy::new()))
    }
}

/// Snapshot metadata retained strictly while awaiting the beat answering one pushed frame.
struct PendingFrameMeta {
    frame_anchor: u64,
    sensor_id: SensorId,
    question_epoch: u64,
    question_contract: QuestionContract,
    capture: CaptureInterval,
    capture_monotonic_ns: TimestampNs,
    pushed_at: Instant,
    frame: RedactedEgressFrame,
}

/// Cached usage counters received alongside incremental Gemini Live messages.
#[derive(Clone, Copy, Default)]
struct PendingUsage {
    input_tokens: u64,
    output_tokens: u64,
    reasoning_tokens: Option<u64>,
}

/// Active stateful, text-locked realtime WebSocket semantic observer session.
pub struct RealtimeWsSession {
    protocol: RealtimeWsProtocol,
    is_respan_gateway: bool,
    audio_mode: AudioMode,
    audio_stages: AudioStageCapabilities,
    client: PureRustWsClient<TcpStream>,
    io_timeout: Duration,
    close_drain_timeout: Duration,
    max_inbound_message_bytes: usize,
    session_id: String,
    memory_epoch: u64,
    question_epoch: u64,
    question_contract: QuestionContract,
    next_beat_seq: u64,
    frames_in_memory_epoch: u64,
    bound_sensor_id: Option<SensorId>,
    last_mask_epoch: Option<u64>,
    pending_frames: VecDeque<PendingFrameMeta>,
    gemini_interrupt_consumed: bool,
    text_accum: Zeroizing<String>,
    pending_usage: Option<PendingUsage>,
    active_response_id: Option<String>,
    resumption_token: Zeroizing<Option<String>>,
    active_secret: Option<Zeroizing<String>>,
    lineage_template: ObserverLineage,
    resolved_model: String,
    capabilities: ProviderCapabilities,
    rate_card: RateCard,
    opt_out_requested: bool,
    retention_contract: ProviderRetentionClass,
    clock_base_unix_ns: TimestampNs,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    lease_expires_at_ns: Option<TimestampNs>,
    lease_deadline: Option<Instant>,
    last_provider_event_id: Option<String>,
    last_reset_reason: Option<ObserverResetReason>,
    closed: bool,
    fatal: bool,
}

impl fmt::Debug for RealtimeWsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealtimeWsSession")
            .field("protocol", &self.protocol)
            .field("is_respan_gateway", &self.is_respan_gateway)
            .field("session_id", &self.session_id)
            .field("memory_epoch", &self.memory_epoch)
            .field("question_epoch", &self.question_epoch)
            .field("next_beat_seq", &self.next_beat_seq)
            .field("frames_in_memory_epoch", &self.frames_in_memory_epoch)
            .field("last_mask_epoch", &self.last_mask_epoch)
            .field("pending_frame_count", &self.pending_frames.len())
            .field("has_resumption_token", &self.resumption_token.is_some())
            .field("resolved_model", &self.resolved_model)
            .field("last_provider_event_id", &self.last_provider_event_id)
            .field("last_reset_reason", &self.last_reset_reason)
            .field("closed", &self.closed)
            .field("fatal", &self.fatal)
            .field("client", &self.client)
            .finish()
    }
}

impl Drop for RealtimeWsSession {
    fn drop(&mut self) {
        self.wipe_session_state();
    }
}

impl RealtimeWsSession {
    /// Returns the wire dialect bound to this live session.
    #[must_use]
    pub const fn protocol(&self) -> RealtimeWsProtocol {
        self.protocol
    }

    /// Returns the active monotonic `question_epoch`.
    #[must_use]
    pub const fn active_question_epoch(&self) -> u64 {
        self.question_epoch
    }

    /// Returns the `mask_epoch` of the most recently admitted redacted frame, if any.
    #[must_use]
    pub const fn last_mask_epoch(&self) -> Option<u64> {
        self.last_mask_epoch
    }

    /// Returns the number of pushed redacted frames awaiting completion receipts.
    #[must_use]
    pub fn pending_frame_count(&self) -> usize {
        self.pending_frames.len()
    }

    /// Returns `true` iff a zeroizing resumption token is currently retained in memory.
    #[must_use]
    pub fn has_resumption_token(&self) -> bool {
        self.resumption_token.is_some()
    }

    /// Returns `true` once this session has been closed via teardown, peer close, or failure.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns `true` if a fatal protocol, transport, or audio-lock violation poisoned this session.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        self.fatal || self.client.is_fatal()
    }

    /// Returns the most recent sanitized provider event or response identifier, if any.
    #[must_use]
    pub fn last_provider_event_id(&self) -> Option<&str> {
        self.last_provider_event_id.as_deref()
    }

    /// Returns the most recent [`ObserverResetReason`] passed to teardown, if closed locally.
    #[must_use]
    pub const fn last_reset_reason(&self) -> Option<ObserverResetReason> {
        self.last_reset_reason
    }

    /// Clones the underlying TCP socket handle so a supervisor mask-epoch barrier can abort
    /// in-flight reads/writes immediately via `Shutdown::Both`.
    #[must_use]
    pub fn clone_abort_socket(&self) -> Option<TcpStream> {
        if self.closed {
            return None;
        }
        self.client.transport_ref().inner_stream().try_clone().ok()
    }

    /// Monotonically advances this session's explicit Unix clock reference (never steps backward).
    pub fn set_clock_unix_ns(&mut self, now_unix_ns: TimestampNs) {
        let now_instant = Instant::now();
        let advanced =
            advance_explicit_unix_ns_at(self.clock_base_unix_ns, self.clock_anchor, now_instant);
        let prior = TimestampNs(advanced.0.max(self.max_observed_unix_ns.0));
        let next = TimestampNs(now_unix_ns.0.max(prior.0));
        self.max_observed_unix_ns = next;
        self.clock_base_unix_ns = next;
        self.clock_anchor = now_instant;
    }

    /// Alias for [`ObserverStreamSession::teardown`] sending protocol cancel signalling, WebSocket
    /// Close `1000`, TLS `close_notify`, and unconditionally wiping all resumption/frame state.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if queuing WebSocket Close `1000` failed with a
    /// non-retryable error (the session is still closed and wiped fail-closed).
    pub fn close_graceful(
        &mut self,
        reason: ObserverResetReason,
    ) -> Result<(), ObserverTransportError> {
        self.teardown(reason)
    }

    fn active_secret_ref(&self) -> Option<&str> {
        self.active_secret.as_deref().map(String::as_str)
    }

    fn wipe_session_state(&mut self) {
        Zeroize::zeroize(&mut *self.resumption_token);
        *self.resumption_token = None;
        self.text_accum.zeroize();
        self.text_accum.clear();
        self.active_secret = None;
        self.active_response_id = None;
        self.pending_frames.clear();
        self.gemini_interrupt_consumed = false;
        self.pending_usage = None;
        self.last_mask_epoch = None;
    }

    fn abort_closed(&mut self, fatal: bool) {
        self.closed = true;
        if fatal {
            self.fatal = true;
        }
        self.wipe_session_state();
    }

    fn ensure_active_and_lease_valid(&mut self) -> Result<(), ObserverTransportError> {
        enforce_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        if self.closed || self.is_fatal() {
            return Err(ObserverTransportError::ProtocolError {
                detail: format!(
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: realtime WebSocket session is closed"
                ),
            });
        }
        let now_instant = Instant::now();
        let advanced =
            advance_explicit_unix_ns_at(self.clock_base_unix_ns, self.clock_anchor, now_instant);
        let effective_now = TimestampNs(advanced.0.max(self.max_observed_unix_ns.0));
        self.max_observed_unix_ns = effective_now;
        if self.lease_deadline.is_some_and(|dl| now_instant >= dl)
            || self
                .lease_expires_at_ns
                .is_some_and(|exp| effective_now >= exp)
        {
            let _ = self.teardown(ObserverResetReason::SecretRotatedOrRevoked);
            return Err(ObserverTransportError::LeaseExpired {
                detail:
                    "realtime WebSocket secret lease expired; open a new session with a fresh lease"
                        .to_owned(),
            });
        }
        Ok(())
    }

    fn flush_until(&mut self, deadline: Instant) -> Result<(), WsError> {
        loop {
            match self.client.flush() {
                Ok(())
                    if self.client.pending_write_bytes() == 0
                        && !self.client.has_pending_flush() =>
                {
                    return Ok(());
                }
                Ok(()) => {}
                Err(err) if err.is_would_block_or_timeout() => {}
                Err(err) => return Err(err),
            }
            if Instant::now() >= deadline {
                return Err(WsError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out flushing outbound WebSocket frame",
                )));
            }
            std::thread::yield_now();
        }
    }

    fn send_text_flushed_with_budget(
        &mut self,
        payload: &str,
        budget: Duration,
    ) -> Result<(), ObserverTransportError> {
        let deadline = Instant::now() + budget;
        if self.client.pending_write_bytes() > 0 || self.client.has_pending_flush() {
            self.flush_until(deadline).map_err(|err| {
                let mapped = map_ws_error(err, self.active_secret_ref());
                if self.client.is_fatal() {
                    self.abort_closed(true);
                }
                mapped
            })?;
        }
        loop {
            match self.client.send_text(payload) {
                Ok(()) => break,
                Err(err) if err.is_would_block_or_timeout() => {
                    if Instant::now() >= deadline {
                        if self.client.is_fatal() {
                            self.abort_closed(true);
                        }
                        return Err(ObserverTransportError::Timeout {
                            detail:
                                "realtime WebSocket outbound buffer remained full past deadline"
                                    .to_owned(),
                        });
                    }
                    let _ = self.flush_until(deadline);
                }
                Err(err) => {
                    let mapped = map_ws_error(err, self.active_secret_ref());
                    self.abort_closed(true);
                    return Err(mapped);
                }
            }
        }
        // Once `send_text` succeeds, the frame is irreversibly queued in `send_wire_buf`.
        // Poison the session on ANY flush failure (including `TimedOut`), even if
        // `self.client.is_fatal()` is still `false`, so wire framing cannot drift ahead of state.
        self.flush_until(deadline).map_err(|err| {
            let mapped = map_ws_error(err, self.active_secret_ref());
            self.abort_closed(true);
            mapped
        })
    }

    fn send_text_flushed(&mut self, payload: &str) -> Result<(), ObserverTransportError> {
        self.send_text_flushed_with_budget(payload, self.io_timeout)
    }

    fn fail_with_close(
        &mut self,
        close_code: u16,
        close_reason: &str,
        err: ObserverTransportError,
    ) -> ObserverTransportError {
        if !self.fatal && !self.client.is_fatal() && !self.client.close_sent() {
            let deadline = Instant::now() + self.close_drain_timeout;
            let _ = self.client.send_close(Some(close_code), close_reason);
            let _ = self.flush_until(deadline);
            let _ = self.client.queue_tls_close_notify();
            let _ = self.flush_until(deadline);
        }
        self.abort_closed(true);
        err
    }

    fn fail_audio_forbidden(&mut self, detail: &'static str) -> ObserverTransportError {
        self.fail_with_close(
            1008,
            AUDIO_FORBIDDEN_CLOSE_REASON,
            audio_forbidden_error(detail),
        )
    }

    fn fail_protocol(&mut self, close_code: u16, detail: &'static str) -> ObserverTransportError {
        self.fail_with_close(
            close_code,
            "protocol_error",
            ObserverTransportError::ProtocolError {
                detail: format!("{ERR_OBSERVER_WS_PROTOCOL_001}: {detail}"),
            },
        )
    }

    fn record_resumption_token(&mut self, token: &str) -> Result<(), ObserverTransportError> {
        if token.is_empty()
            || token.len() > MAX_REALTIME_RESUMPTION_TOKEN_BYTES
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(self.fail_protocol(1002, "invalid session resumption token format"));
        }
        Zeroize::zeroize(&mut *self.resumption_token);
        *self.resumption_token = Some(token.to_owned());
        Ok(())
    }

    fn append_text_chunk(&mut self, chunk: &str) -> Result<(), ObserverTransportError> {
        if self.text_accum.len().saturating_add(chunk.len()) > MAX_REALTIME_TEXT_BUFFER_BYTES {
            return Err(self.fail_protocol(1009, "accumulated realtime text exceeds 256 KiB bound"));
        }
        self.text_accum.push_str(chunk);
        Ok(())
    }

    fn update_resolved_model(&mut self, raw: &str) -> Result<(), ObserverTransportError> {
        let normalized = if self.protocol == RealtimeWsProtocol::GeminiLive {
            raw.strip_prefix("models/")
                .filter(|s| !s.is_empty())
                .unwrap_or(raw)
        } else {
            raw
        };
        let validated = validate_resolved_model(normalized, &self.lineage_template)?;
        self.resolved_model = validated;
        Ok(())
    }

    fn handle_openai_event(
        &mut self,
        val: &JsonVal,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        let Some(event_type) = val.get("type").and_then(JsonVal::as_str) else {
            return Err(self.fail_protocol(1002, "OpenAI Realtime event missing string 'type'"));
        };
        if let Some(eid) = extract_safe_request_id(
            val.get("event_id").and_then(JsonVal::as_str),
            self.active_secret_ref(),
        ) {
            self.last_provider_event_id = Some(eid);
        }
        match event_type {
            "session.created" | "session.updated" => {
                if let Some(tok) = val
                    .get("resumption_token")
                    .or_else(|| val.get("session").and_then(|s| s.get("resumption_token")))
                    .and_then(JsonVal::as_str)
                {
                    self.record_resumption_token(tok)?;
                }
                if let Some(session_obj) = val.get("session") {
                    self.verify_text_only_modalities(session_obj.get("modalities"))?;
                    self.verify_text_only_modalities(session_obj.get("output_modalities"))?;
                    if let Some(model) = session_obj.get("model").and_then(JsonVal::as_str) {
                        self.update_resolved_model(model)?;
                    }
                }
                Ok(None)
            }
            "response.created" => {
                if let Some(resp) = val.get("response") {
                    self.verify_text_only_modalities(resp.get("modalities"))?;
                    self.verify_text_only_modalities(resp.get("output_modalities"))?;
                    self.active_response_id = extract_safe_request_id(
                        resp.get("id").and_then(JsonVal::as_str),
                        self.active_secret_ref(),
                    );
                    if let Some(model) = resp.get("model").and_then(JsonVal::as_str) {
                        self.update_resolved_model(model)?;
                    }
                }
                Ok(None)
            }
            "response.text.delta" | "response.output_text.delta" => {
                if let Some(delta) = val.get("delta").and_then(JsonVal::as_str) {
                    self.append_text_chunk(delta)?;
                }
                Ok(None)
            }
            "response.text.done" | "response.output_text.done" => {
                if self.text_accum.is_empty()
                    && let Some(text) = val.get("text").and_then(JsonVal::as_str)
                {
                    self.append_text_chunk(text)?;
                }
                Ok(None)
            }
            "response.done" => {
                self.active_response_id = None;
                let resp = val.get("response");
                if let Some(resp_obj) = resp {
                    self.verify_text_only_modalities(resp_obj.get("modalities"))?;
                    self.verify_text_only_modalities(resp_obj.get("output_modalities"))?;
                }
                if let Some(status) = resp.and_then(|r| r.get("status")).and_then(JsonVal::as_str) {
                    if status == "cancelled" {
                        self.text_accum.zeroize();
                        self.text_accum.clear();
                        let _ = self.pending_frames.pop_front();
                        return Ok(None);
                    }
                    if status == "failed" {
                        let raw_msg = resp
                            .and_then(|r| r.get("status_details"))
                            .and_then(|d| d.get("error"))
                            .and_then(|e| e.get("message"))
                            .and_then(JsonVal::as_str)
                            .unwrap_or("realtime response failed");
                        let code = resp
                            .and_then(|r| r.get("status_details"))
                            .and_then(|d| d.get("error"))
                            .and_then(|e| e.get("code"))
                            .and_then(JsonVal::as_str);
                        let err = classify_event_error(
                            code,
                            raw_msg,
                            self.is_respan_gateway,
                            self.active_secret_ref(),
                        );
                        return Err(self.fail_with_close(1011, "response_failed", err));
                    }
                }
                if let Some(model) = resp.and_then(|r| r.get("model")).and_then(JsonVal::as_str) {
                    self.update_resolved_model(model)?;
                }
                let log_id = extract_safe_request_id(
                    resp.and_then(|r| r.get("id")).and_then(JsonVal::as_str),
                    self.active_secret_ref(),
                )
                .or_else(|| self.last_provider_event_id.clone());
                let usage = resp.and_then(|r| r.get("usage"));
                let input_tokens = usage
                    .and_then(|u| u.get("input_tokens"))
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(0);
                let output_tokens = usage
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(0);
                let reasoning_tokens = usage
                    .and_then(|u| u.get("output_token_details"))
                    .and_then(|d| d.get("reasoning_tokens"))
                    .and_then(JsonVal::as_u64);
                let payload_text = if !self.text_accum.is_empty() {
                    let taken = Zeroizing::new((*self.text_accum).clone());
                    self.text_accum.zeroize();
                    self.text_accum.clear();
                    taken
                } else {
                    extract_openai_response_text(resp).ok_or_else(|| {
                        self.fail_protocol(1002, "OpenAI response.done lacked text JSON payload")
                    })?
                };
                self.finalize_beat(
                    &payload_text,
                    input_tokens,
                    output_tokens,
                    reasoning_tokens,
                    log_id,
                )
                .map(Some)
            }
            "error" => {
                let err_obj = val.get("error");
                let code = err_obj
                    .and_then(|e| e.get("code"))
                    .and_then(JsonVal::as_str);
                let msg = err_obj
                    .and_then(|e| e.get("message"))
                    .and_then(JsonVal::as_str)
                    .unwrap_or("provider realtime error");
                let err = classify_event_error(
                    code,
                    msg,
                    self.is_respan_gateway,
                    self.active_secret_ref(),
                );
                Err(self.fail_with_close(1011, "provider_error", err))
            }
            _ => Ok(None),
        }
    }

    fn verify_text_only_modalities(
        &mut self,
        field: Option<&JsonVal>,
    ) -> Result<(), ObserverTransportError> {
        let Some(value) = field else {
            return Ok(());
        };
        if value.is_null() {
            return Ok(());
        }
        let Some(items) = value.as_array() else {
            return Err(self.fail_audio_forbidden(
                "peer advertised non-array modality field on text-locked realtime session",
            ));
        };
        if items.is_empty() {
            return Err(self.fail_audio_forbidden(
                "peer advertised empty modality array on text-locked realtime session",
            ));
        }
        for item in items {
            let Some(tok) = item.as_str() else {
                return Err(self.fail_audio_forbidden(
                    "session modality entry must be a text string on text-locked realtime session",
                ));
            };
            if contains_ascii_case_insensitive(tok, "audio") {
                return Err(self.fail_audio_forbidden(
                    "peer advertised audio modality on text-locked realtime session",
                ));
            }
            if !tok.eq_ignore_ascii_case("text") {
                return Err(self.fail_audio_forbidden(
                    "peer advertised non-text output modality on text-locked session",
                ));
            }
        }
        Ok(())
    }

    fn handle_gemini_event(
        &mut self,
        val: &JsonVal,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        if let Some(err_obj) = val.get("error") {
            let code = err_obj
                .get("status")
                .and_then(JsonVal::as_str)
                .or_else(|| err_obj.get("code").and_then(JsonVal::as_str));
            let msg = err_obj
                .get("message")
                .and_then(JsonVal::as_str)
                .unwrap_or("Gemini Live server error");
            let err =
                classify_event_error(code, msg, self.is_respan_gateway, self.active_secret_ref());
            return Err(self.fail_with_close(1011, "provider_error", err));
        }
        if let Some(handle) = val
            .get("sessionResumptionUpdate")
            .and_then(|u| u.get("newHandle"))
            .and_then(JsonVal::as_str)
        {
            self.record_resumption_token(handle)?;
        }
        if let Some(model_ver) = val.get("modelVersion").and_then(JsonVal::as_str) {
            self.update_resolved_model(model_ver)?;
        }
        if let Some(usage) = val.get("usageMetadata") {
            self.pending_usage = Some(PendingUsage {
                input_tokens: usage
                    .get("promptTokenCount")
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(0),
                output_tokens: usage
                    .get("candidatesTokenCount")
                    .or_else(|| usage.get("responseTokenCount"))
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(0),
                reasoning_tokens: usage.get("thoughtsTokenCount").and_then(JsonVal::as_u64),
            });
        }
        let Some(sc) = val.get("serverContent") else {
            return Ok(None);
        };
        if sc.get("interrupted").and_then(JsonVal::as_bool) == Some(true) {
            self.text_accum.zeroize();
            self.text_accum.clear();
            self.pending_usage = None;
            if !self.gemini_interrupt_consumed {
                let _ = self.pending_frames.pop_front();
                self.gemini_interrupt_consumed = true;
            }
            return Ok(None);
        }
        if sc.get("modelTurn").is_some_and(|v| !v.is_null())
            || sc.get("turnComplete").and_then(JsonVal::as_bool) == Some(true)
        {
            self.gemini_interrupt_consumed = false;
        }
        if let Some(parts) = sc
            .get("modelTurn")
            .and_then(|mt| mt.get("parts"))
            .and_then(JsonVal::as_array)
        {
            for part in parts {
                if let Some(inline) = part.get("inlineData").or_else(|| part.get("inline_data")) {
                    let mime = inline
                        .get("mimeType")
                        .or_else(|| inline.get("mime_type"))
                        .and_then(JsonVal::as_str)
                        .unwrap_or("");
                    if is_forbidden_audio_mime(mime) {
                        return Err(self.fail_audio_forbidden(
                            "Gemini Live serverContent inlineData carried forbidden audio MIME",
                        ));
                    }
                    return Err(self.fail_protocol(
                        1002,
                        "Gemini Live inlineData media part rejected on text-locked session",
                    ));
                }
                if let Some(text) = part.get("text").and_then(JsonVal::as_str) {
                    self.append_text_chunk(text)?;
                }
            }
        }
        if sc.get("turnComplete").and_then(JsonVal::as_bool) == Some(true) {
            let taken = Zeroizing::new((*self.text_accum).clone());
            self.text_accum.zeroize();
            self.text_accum.clear();
            let usage = self.pending_usage.take().unwrap_or_default();
            let log_id = extract_safe_request_id(
                val.get("responseId").and_then(JsonVal::as_str),
                self.active_secret_ref(),
            );
            return self
                .finalize_beat(
                    &taken,
                    usage.input_tokens,
                    usage.output_tokens,
                    usage.reasoning_tokens,
                    log_id,
                )
                .map(Some);
        }
        Ok(None)
    }

    fn finalize_beat(
        &mut self,
        payload_text: &str,
        input_tokens: u64,
        output_tokens: u64,
        reasoning_tokens: Option<u64>,
        provider_log_id: Option<String>,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        let Some(meta) = self.pending_frames.pop_front() else {
            return Err(self.fail_protocol(
                1002,
                "received completed realtime beat with no pending redacted frame",
            ));
        };
        if payload_text.trim_ascii().is_empty() {
            return Err(self.fail_protocol(1002, "completed realtime beat payload was empty"));
        }
        let beat_seq = self.next_beat_seq;
        let next_seq = beat_seq.checked_add(1).ok_or_else(|| {
            self.fail_protocol(1002, "realtime session beat_seq overflowed u64::MAX")
        })?;
        let mut answers_val =
            parse_json_bounded(payload_text.as_bytes(), MAX_REALTIME_TEXT_BUFFER_BYTES)?;
        let elapsed = meta.pushed_at.elapsed();
        let elapsed_ns = i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX);
        let answered_monotonic_ns =
            TimestampNs(meta.capture_monotonic_ns.0.saturating_add(elapsed_ns));
        let provider_latency_ms = u32::try_from(elapsed.as_millis()).ok();

        let req = ObserverBeatRequest {
            sensor_id: meta.sensor_id,
            question_contract: meta.question_contract,
            frames: vec![meta.frame],
            structured_state_json: None,
            capture: meta.capture,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: meta.capture_monotonic_ns,
            reasoning_mode: None,
            reasoning_budget_ms: None,
            session_id: self.session_id.clone(),
            memory_epoch: self.memory_epoch,
            question_epoch: meta.question_epoch,
            beat_seq,
        };
        let parsed_answers_res = parse_answers_object(&req, &answers_val);
        zeroize_json_val(&mut answers_val);
        let parsed_answers = parsed_answers_res?;
        let resolved_model = validate_resolved_model(&self.resolved_model, &self.lineage_template)?;
        let mut receipt = assemble_beat_receipt(ReceiptBuildInput {
            req: &req,
            lineage_template: &self.lineage_template,
            resolved_model,
            parsed_answers,
            rate_card: &self.rate_card,
            input_tokens,
            output_tokens,
            reasoning_tokens,
            provider_latency_ms,
            provider_log_id,
            provider_logging_opt_out_requested: self.opt_out_requested,
            provider_cache_opt_out_requested: self.opt_out_requested,
            provider_retention_contract: self.retention_contract,
            answered_monotonic_ns,
        })?;
        receipt.stateful_memory_active = true;
        receipt.frame_anchor_start = meta.frame_anchor;
        receipt.frame_anchor_end = meta.frame_anchor;
        receipt.frames_in_memory_epoch = meta.frame_anchor;
        if receipt.provenance != ProvenanceClass::VendorClaimed {
            return Err(self.fail_with_close(
                1008,
                "provenance_violation",
                ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: "realtime WebSocket beat receipt must carry VendorClaimed (PROV-006)"
                        .to_owned(),
                },
            ));
        }
        receipt.plane_locks = ObserverPlaneLocks::all_locked();
        receipt.validate().map_err(map_remote_contract_error)?;
        self.next_beat_seq = next_seq;
        Ok(receipt)
    }
}

impl ObserverStreamSession for RealtimeWsSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn memory_epoch(&self) -> u64 {
        self.memory_epoch
    }

    fn push_frame(
        &mut self,
        frame: &RedactedEgressFrame,
        capture: CaptureInterval,
        capture_monotonic_ns: TimestampNs,
        expected_mask_epoch: u64,
    ) -> Result<(), ObserverTransportError> {
        self.ensure_active_and_lease_valid()?;
        frame.receipt().validate()?;
        if frame.mask_epoch() != expected_mask_epoch {
            return Err(ObserverTransportError::MaskEpochStale {
                expected: expected_mask_epoch,
                observed: frame.mask_epoch(),
            });
        }
        if capture.earliest > capture.latest {
            return Err(ObserverTransportError::InvalidInput {
                detail: "realtime frame capture interval is inverted".to_owned(),
            });
        }
        if !self.capabilities.supports_images {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "provider capabilities forbid image frame attachments".to_owned(),
            });
        }
        let min_edge = frame.width().min(frame.height());
        let max_edge = frame.width().max(frame.height());
        if min_edge < self.capabilities.min_image_edge_px
            || max_edge > self.capabilities.max_image_edge_px
        {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "redacted frame dimensions fall outside provider image edge bounds"
                    .to_owned(),
            });
        }
        if let Some(ref bound_sensor) = self.bound_sensor_id
            && frame.receipt().sensor_id != *bound_sensor
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "redacted egress frame sensor_id mismatches bound session sensor_id"
                    .to_owned(),
            });
        }
        if self.pending_frames.len() >= MAX_PENDING_REALTIME_FRAMES {
            return Err(ObserverTransportError::RateLimited {
                retry_after_secs: Some(1),
            });
        }
        let jpeg = frame.encoded_jpeg_bytes();
        if jpeg.is_empty() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "redacted egress frame JPEG payload is empty".to_owned(),
            });
        }
        verify_zero_audio_payload(jpeg, Some("image/jpeg"))?;
        assert_no_metadata_markers(jpeg)?;

        let frame_anchor = self.frames_in_memory_epoch.checked_add(1).ok_or_else(|| {
            ObserverTransportError::InvalidInput {
                detail: "frames_in_memory_epoch overflowed u64::MAX".to_owned(),
            }
        })?;
        let jpeg_b64 = Zeroizing::new(encode_base64_std(jpeg));
        match self.protocol {
            RealtimeWsProtocol::OpenAiRealtime => {
                let frame_ref = format!(
                    "frame:{}:{}:{frame_anchor}",
                    self.session_id, self.memory_epoch
                );
                let item_json = build_openai_item_create(
                    &frame_ref,
                    capture,
                    frame.mask_epoch(),
                    self.question_epoch,
                    &jpeg_b64,
                );
                self.send_text_flushed(&item_json)?;
                drop(item_json);
                let resp_create = r#"{"type":"response.create","response":{"modalities":["text"],"output_modalities":["text"],"store":false}}"#;
                if let Err(err) = self.send_text_flushed(resp_create) {
                    self.abort_closed(true);
                    return Err(err);
                }
            }
            RealtimeWsProtocol::GeminiLive => {
                let chunk_json = build_gemini_media_chunk(&jpeg_b64);
                self.send_text_flushed(&chunk_json)?;
            }
        }
        drop(jpeg_b64);

        let sensor_id = frame.receipt().sensor_id.clone();
        if self.bound_sensor_id.is_none() {
            self.bound_sensor_id = Some(sensor_id.clone());
        }
        self.frames_in_memory_epoch = frame_anchor;
        self.last_mask_epoch = Some(frame.mask_epoch());
        let was_empty = self.pending_frames.is_empty();
        self.pending_frames.push_back(PendingFrameMeta {
            frame_anchor,
            sensor_id,
            question_epoch: self.question_epoch,
            question_contract: self.question_contract.clone(),
            capture,
            capture_monotonic_ns,
            pushed_at: Instant::now(),
            frame: frame.clone(),
        });
        if was_empty {
            self.gemini_interrupt_consumed = false;
        }
        Ok(())
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        enforce_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        if self.is_fatal() {
            return Err(ObserverTransportError::ProtocolError {
                detail: format!(
                    "{ERR_OBSERVER_WS_PROTOCOL_001}: realtime WebSocket session is poisoned"
                ),
            });
        }
        if self.closed {
            return Ok(None);
        }
        self.ensure_active_and_lease_valid()?;

        for _ in 0..MAX_EVENTS_PER_POLL {
            let msg = match self.client.poll_message() {
                Ok(Some(m)) => m,
                Ok(None) => return Ok(None),
                Err(err) if err.is_would_block_or_timeout() => return Ok(None),
                Err(err) => {
                    let mapped = map_ws_error(err, self.active_secret_ref());
                    self.abort_closed(true);
                    return Err(mapped);
                }
            };
            match msg {
                WsMessage::Ping(_) | WsMessage::Pong(_) => {}
                WsMessage::Binary(mut bytes) => {
                    bytes.zeroize();
                    drop(bytes);
                    return Err(self.fail_audio_forbidden(
                        "unsolicited binary inbound WebSocket frame rejected under hard audio lock",
                    ));
                }
                WsMessage::Close { code, reason } => {
                    let mapped = map_peer_ws_close(code, &reason, self.active_secret_ref());
                    let is_err = mapped.is_err();
                    self.abort_closed(is_err);
                    return mapped.map(|()| None);
                }
                WsMessage::Text(raw_text) => {
                    let raw_text = Zeroizing::new(raw_text);
                    let Ok(mut val) =
                        parse_json_bounded(raw_text.as_bytes(), self.max_inbound_message_bytes)
                    else {
                        drop(raw_text);
                        return Err(self.fail_protocol(
                            1002,
                            "inbound realtime WebSocket text frame is not valid bounded JSON",
                        ));
                    };
                    if contains_forbidden_audio_json(&val) {
                        zeroize_json_val(&mut val);
                        drop(val);
                        drop(raw_text);
                        return Err(self.fail_audio_forbidden(
                            "inbound realtime JSON frame contained forbidden audio event, key, or MIME type",
                        ));
                    }
                    drop(raw_text);
                    let dispatch_res = match self.protocol {
                        RealtimeWsProtocol::OpenAiRealtime => self.handle_openai_event(&val),
                        RealtimeWsProtocol::GeminiLive => self.handle_gemini_event(&val),
                    };
                    zeroize_json_val(&mut val);
                    drop(val);
                    if let Some(receipt) = dispatch_res? {
                        return Ok(Some(receipt));
                    }
                }
            }
        }
        Ok(None)
    }

    fn update_questions(
        &mut self,
        contract: &QuestionContract,
        question_epoch: u64,
    ) -> Result<(), ObserverTransportError> {
        self.ensure_active_and_lease_valid()?;
        contract.validate()?;
        validate_contract_for_capabilities(contract, &self.capabilities)?;
        if question_epoch <= self.question_epoch {
            return Err(ObserverTransportError::InvalidInput {
                detail: format!(
                    "question_epoch must strictly advance (current={}, requested={question_epoch})",
                    self.question_epoch
                ),
            });
        }
        let update_json = build_question_update_message(self.protocol, contract, question_epoch)?;
        self.send_text_flushed(&update_json)?;
        self.question_contract = contract.clone();
        self.question_epoch = question_epoch;
        Ok(())
    }

    fn teardown(&mut self, reason: ObserverResetReason) -> Result<(), ObserverTransportError> {
        self.last_reset_reason = Some(reason);
        if self.closed {
            self.wipe_session_state();
            return Ok(());
        }
        self.closed = true;
        let mut close_err: Option<ObserverTransportError> = None;
        if !self.fatal && !self.client.is_fatal() && !self.client.close_sent() {
            let budget = self.close_drain_timeout;
            if self.protocol == RealtimeWsProtocol::OpenAiRealtime {
                let mut cancel = String::from(r#"{"type":"response.cancel""#);
                if let Some(ref resp_id) = self.active_response_id {
                    cancel.push_str(r#","response_id":"#);
                    push_json_string(&mut cancel, resp_id);
                }
                cancel.push('}');
                let _ = self.send_text_flushed_with_budget(&cancel, budget);
            }
            let deadline = Instant::now() + budget;
            if let Err(err) = self.client.send_close(Some(1000), reason.as_str())
                && !err.is_would_block_or_timeout()
            {
                close_err = Some(map_ws_error(err, self.active_secret_ref()));
            }
            let _ = self.flush_until(deadline);
            let _ = self.client.queue_tls_close_notify();
            let _ = self.flush_until(deadline);
        }
        self.wipe_session_state();
        match close_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn audio_forbidden_error(detail: &'static str) -> ObserverTransportError {
    ObserverTransportError::EgressDenied {
        zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
        detail: format!("{ERR_OBSERVER_AUDIO_FORBIDDEN_001}: {detail}"),
    }
}

fn enforce_audio_hard_off(
    mode: AudioMode,
    stages: &AudioStageCapabilities,
) -> Result<(), ObserverTransportError> {
    assert_audio_egress_hard_off(mode, stages).map_err(|_| {
        audio_forbidden_error(
            "realtime WebSocket observer requires AudioMode::HardOff and remote_transfer == false",
        )
    })
}

fn is_forbidden_audio_mime(raw: &str) -> bool {
    let lower = raw.trim_ascii().to_ascii_lowercase();
    if lower.starts_with("audio/")
        || lower.contains("mu-law")
        || lower.contains("a-law")
        || lower.contains("pcm")
        || lower.contains("opus")
        || lower.contains("mulaw")
        || lower.contains("ulaw")
        || lower.contains("alaw")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            matches!(
                tok,
                "audio"
                    | "l16"
                    | "wav"
                    | "wave"
                    | "flac"
                    | "ogg"
                    | "aac"
                    | "mp3"
                    | "amr"
                    | "vorbis"
                    | "g711"
                    | "g722"
            )
        })
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn normalize_audio_json_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.trim_ascii().chars() {
        if ch != '_' && ch != '-' {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn is_forbidden_audio_data_uri(raw: &str) -> bool {
    let trimmed = raw.trim_ascii();
    if trimmed.len() < 5
        || !trimmed.is_char_boundary(5)
        || !trimmed[..5].eq_ignore_ascii_case("data:")
    {
        return false;
    }
    let rest = &trimmed[5..];
    let end = rest.find([';', ',']).unwrap_or(rest.len());
    let media = rest[..end].trim_ascii();
    is_forbidden_audio_mime(media)
}

/// Returns `true` if a decoded inbound JSON tree references forbidden audio/transcript keys,
/// audio/transcription event `type` tags, audio MIME/content types, non-text or empty modality
/// declarations, or `data:` URIs carrying an audio media type (`ADR-0017`).
pub(super) fn contains_forbidden_audio_json(val: &JsonVal) -> bool {
    match val {
        JsonVal::Object(fields) => fields.iter().any(|(key, child)| {
            let norm = normalize_audio_json_key(key);
            if norm == "audio"
                || norm == "pcm"
                || norm == "pcm16"
                || norm.contains("audio")
                || norm.contains("transcript")
            {
                let allowed_null_config = child.is_null()
                    && matches!(
                        norm.as_str(),
                        "inputaudiotranscription"
                            | "inputaudionoisereduction"
                            | "inputaudioformat"
                            | "outputaudioformat"
                    );
                let allowed_zero_audio_tokens = norm == "audiotokens" && child.as_u64() == Some(0);
                if !allowed_null_config && !allowed_zero_audio_tokens {
                    return true;
                }
            }
            if norm == "type"
                && child.as_str().is_some_and(|t| {
                    contains_ascii_case_insensitive(t, "audio")
                        || contains_ascii_case_insensitive(t, "transcription")
                })
            {
                return true;
            }
            if (norm == "mimetype" || norm == "contenttype")
                && child.as_str().is_some_and(is_forbidden_audio_mime)
            {
                return true;
            }
            if matches!(
                norm.as_str(),
                "modalities" | "outputmodalities" | "responsemodalities"
            ) && !child.is_null()
            {
                let text_only = match child {
                    JsonVal::Array(items) => {
                        !items.is_empty()
                            && items.iter().all(|item| {
                                item.as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("text"))
                            })
                    }
                    _ => false,
                };
                if !text_only {
                    return true;
                }
            }
            contains_forbidden_audio_json(child)
        }),
        JsonVal::Array(items) => items.iter().any(contains_forbidden_audio_json),
        JsonVal::Str(s) => is_forbidden_audio_data_uri(s),
        JsonVal::Null | JsonVal::Bool(_) | JsonVal::Number(_) => false,
    }
}

/// Recursively zeroes string, raw-number, array, and object key/value storage inside `val` prior
/// to drop so rejected audio payloads and session resumption tokens do not linger in heap memory.
pub(super) fn zeroize_json_val(val: &mut JsonVal) {
    match val {
        JsonVal::Null => {}
        JsonVal::Bool(b) => {
            *b = false;
        }
        JsonVal::Number(raw) => raw.zeroize(),
        JsonVal::Str(s) => s.zeroize(),
        JsonVal::Array(items) => {
            for item in items.iter_mut() {
                zeroize_json_val(item);
            }
            items.clear();
        }
        JsonVal::Object(fields) => {
            for (key, child) in fields.iter_mut() {
                key.zeroize();
                zeroize_json_val(child);
            }
            fields.clear();
        }
    }
}

fn extract_openai_response_text(resp: Option<&JsonVal>) -> Option<Zeroizing<String>> {
    let output = resp?.get("output")?.as_array()?;
    let mut combined = Zeroizing::new(String::new());
    for item in output {
        let Some(content) = item.get("content").and_then(JsonVal::as_array) else {
            continue;
        };
        for part in content {
            let is_text = part
                .get("type")
                .and_then(JsonVal::as_str)
                .is_some_and(|t| matches!(t, "text" | "output_text"));
            if is_text && let Some(text) = part.get("text").and_then(JsonVal::as_str) {
                if combined.len().saturating_add(text.len()) > MAX_REALTIME_TEXT_BUFFER_BYTES {
                    return None;
                }
                combined.push_str(text);
            }
        }
    }
    if combined.is_empty() {
        None
    } else {
        Some(combined)
    }
}

fn build_realtime_instructions(
    contract: &QuestionContract,
    question_epoch: u64,
) -> Result<String, ObserverTransportError> {
    let schema = build_answers_json_schema(contract)?;
    let mut out = String::from(UNTRUSTED_SCENE_TEXT_PREAMBLE);
    out.push_str(
        " Respond strictly with compact UTF-8 JSON matching {\"answers\": {<question_id>: <answer>}} and text modality only. Contract: {\"contract_id\":",
    );
    push_json_string(&mut out, &contract.contract_id);
    out.push_str(",\"version\":");
    out.push_str(&contract.version.to_string());
    out.push_str(",\"question_epoch\":");
    out.push_str(&question_epoch.to_string());
    out.push_str(",\"questions\":{");
    for (idx, q) in contract.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(&mut out, &q.question_id);
        out.push(':');
        push_compact_question_spec(&mut out, q)?;
    }
    out.push_str("},\"schema\":");
    out.push_str(&schema);
    out.push('}');
    Ok(out)
}

fn push_compact_question_spec(
    out: &mut String,
    q: &BoundQuestion,
) -> Result<(), ObserverTransportError> {
    match &q.spec {
        QuestionSpec::Noul {
            instructions,
            true_criteria,
            false_criteria,
        } => {
            out.push_str(r#"{"type":"noul","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","true":"#);
            push_json_string(out, true_criteria);
            out.push_str(r#","false":"#);
            push_json_string(out, false_criteria);
            out.push('}');
        }
        QuestionSpec::Choice {
            instructions,
            criteria,
        } => {
            out.push_str(r#"{"type":"choice","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","options":["#);
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
            }
            out.push_str("]}");
        }
        QuestionSpec::Score {
            instructions,
            levels,
        } => {
            out.push_str(r#"{"type":"score","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","levels":["#);
            for (idx, lvl) in levels.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, lvl);
            }
            out.push_str("]}");
        }
        QuestionSpec::Number {
            instructions,
            unit,
            min_milli,
            max_milli,
        } => {
            out.push_str(r#"{"type":"number","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","unit":"#);
            push_json_string(out, unit);
            out.push_str(r#","min":"#);
            out.push_str(&format_milli_decimal(*min_milli));
            out.push_str(r#","max":"#);
            out.push_str(&format_milli_decimal(*max_milli));
            out.push('}');
        }
        QuestionSpec::Box2d {
            instructions,
            max_boxes,
        } => {
            out.push_str(r#"{"type":"box","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","max_boxes":"#);
            out.push_str(&max_boxes.to_string());
            out.push('}');
        }
        QuestionSpec::Heatmap2d { .. } => {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: realtime WebSocket driver does not support Heatmap2d"
                ),
            });
        }
    }
    Ok(())
}

fn build_openai_session_update(
    contract: &QuestionContract,
    question_epoch: u64,
) -> Result<String, ObserverTransportError> {
    let instructions = build_realtime_instructions(contract, question_epoch)?;
    let mut out = String::from(
        r#"{"type":"session.update","session":{"modalities":["text"],"output_modalities":["text"],"store":false,"input_audio_transcription":null,"instructions":"#,
    );
    push_json_string(&mut out, &instructions);
    out.push_str("}}");
    Ok(out)
}

fn build_setup_message(
    protocol: RealtimeWsProtocol,
    requested_model: &str,
    contract: &QuestionContract,
    question_epoch: u64,
) -> Result<String, ObserverTransportError> {
    match protocol {
        RealtimeWsProtocol::OpenAiRealtime => build_openai_session_update(contract, question_epoch),
        RealtimeWsProtocol::GeminiLive => {
            let instructions = build_realtime_instructions(contract, question_epoch)?;
            let model_name = if requested_model.starts_with("models/") {
                requested_model.to_owned()
            } else {
                format!("models/{requested_model}")
            };
            let mut out = String::from(r#"{"setup":{"model":"#);
            push_json_string(&mut out, &model_name);
            out.push_str(
                r#","generationConfig":{"responseModalities":["TEXT"],"temperature":0},"systemInstruction":{"parts":[{"text":"#,
            );
            push_json_string(&mut out, &instructions);
            out.push_str("}]}}}");
            Ok(out)
        }
    }
}

fn build_question_update_message(
    protocol: RealtimeWsProtocol,
    contract: &QuestionContract,
    question_epoch: u64,
) -> Result<String, ObserverTransportError> {
    match protocol {
        RealtimeWsProtocol::OpenAiRealtime => build_openai_session_update(contract, question_epoch),
        RealtimeWsProtocol::GeminiLive => {
            let instructions = build_realtime_instructions(contract, question_epoch)?;
            let mut out =
                String::from(r#"{"clientContent":{"turns":[{"role":"user","parts":[{"text":"#);
            push_json_string(&mut out, &instructions);
            out.push_str(r#"}]}],"turnComplete":false}}"#);
            Ok(out)
        }
    }
}

fn build_openai_item_create(
    frame_ref: &str,
    capture: CaptureInterval,
    mask_epoch: u64,
    question_epoch: u64,
    jpeg_b64: &str,
) -> Zeroizing<String> {
    let mut meta = String::from(r#"{"frame_ref":"#);
    push_json_string(&mut meta, frame_ref);
    meta.push_str(r#","capture_earliest_ns":"#);
    push_json_string(&mut meta, &capture.earliest.0.to_string());
    meta.push_str(r#","capture_latest_ns":"#);
    push_json_string(&mut meta, &capture.latest.0.to_string());
    meta.push_str(r#","mask_epoch":"#);
    meta.push_str(&mask_epoch.to_string());
    meta.push_str(r#","question_epoch":"#);
    meta.push_str(&question_epoch.to_string());
    meta.push('}');

    let mut out = Zeroizing::new(String::from(
        r#"{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"#,
    ));
    push_json_string(&mut out, &meta);
    out.push_str(r#"},{"type":"input_image","image_url":"data:image/jpeg;base64,"#);
    out.push_str(jpeg_b64);
    out.push_str(r#""}]}}"#);
    out
}

fn build_gemini_media_chunk(jpeg_b64: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from(
        r#"{"realtimeInput":{"mediaChunks":[{"mimeType":"image/jpeg","data":""#,
    ));
    out.push_str(jpeg_b64);
    out.push_str(r#""}]}}"#);
    out
}

fn validate_contract_for_capabilities(
    contract: &QuestionContract,
    caps: &ProviderCapabilities,
) -> Result<(), ObserverTransportError> {
    for q in &contract.questions {
        if !caps.supports_question_spec(&q.spec) {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: provider does not support question spec in contract"
                ),
            });
        }
        if caps.supports_images
            && matches!(q.spec, QuestionSpec::Number { .. })
            && !caps.supports_number_with_assets
        {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: provider forbids Number questions with image frames"
                ),
            });
        }
        if q.question_id.chars().any(is_forbidden_control_or_format) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "question_id contains forbidden control or format characters".to_owned(),
            });
        }
    }
    Ok(())
}

fn map_peer_ws_close(
    code: Option<u16>,
    reason: &str,
    active_secret: Option<&str>,
) -> Result<(), ObserverTransportError> {
    let scrubbed = redact_error_snippet_with_secret(reason, MAX_ERROR_SNIPPET_BYTES, active_secret);
    let safe = if scrubbed.is_empty() {
        "no reason provided"
    } else {
        scrubbed.as_str()
    };
    match code {
        Some(1000 | 1001) => Ok(()),
        Some(1008) => {
            let lower = safe.to_ascii_lowercase();
            if lower.contains("audio") {
                Err(audio_forbidden_error(
                    "peer closed WebSocket with 1008 policy violation (audio)",
                ))
            } else if lower.contains("auth")
                || lower.contains("token")
                || lower.contains("key")
                || lower.contains("unauthorized")
            {
                Err(ObserverTransportError::AuthRejected {
                    detail: format!("{ERR_OBSERVER_AUTH_001}: WebSocket close 1008: {safe}"),
                })
            } else {
                Err(ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: format!("WebSocket close 1008 policy violation: {safe}"),
                })
            }
        }
        Some(1011) => Err(ObserverTransportError::ServerError {
            status: 1011,
            detail: format!("WebSocket close 1011 internal server error: {safe}"),
        }),
        Some(1013) => Err(ObserverTransportError::RateLimited {
            retry_after_secs: None,
        }),
        other => Err(ObserverTransportError::ProtocolError {
            detail: format!("{ERR_OBSERVER_WS_PROTOCOL_001}: WebSocket closed ({other:?}): {safe}"),
        }),
    }
}

fn classify_event_error(
    code: Option<&str>,
    raw_msg: &str,
    is_respan_gateway: bool,
    active_secret: Option<&str>,
) -> ObserverTransportError {
    let scrubbed =
        redact_error_snippet_with_secret(raw_msg, MAX_ERROR_SNIPPET_BYTES, active_secret);
    let msg = if scrubbed.is_empty() {
        "provider realtime error"
    } else {
        scrubbed.as_str()
    };
    let lower_code = code.unwrap_or("").to_ascii_lowercase();
    if lower_code.contains("rate_limit") || lower_code == "resource_exhausted" {
        ObserverTransportError::RateLimited {
            retry_after_secs: None,
        }
    } else if lower_code.contains("quota") || lower_code == "activation_required" {
        ObserverTransportError::CreditsExhausted {
            detail: format!("{ERR_OBSERVER_CREDITS_001}: {msg}"),
        }
    } else if lower_code.contains("auth")
        || lower_code.contains("api_key")
        || lower_code == "unauthenticated"
    {
        if is_respan_gateway {
            ObserverTransportError::UpstreamAuthRejected {
                detail: format!("{ERR_OBSERVER_UPSTREAM_AUTH_001}: {msg}"),
            }
        } else {
            ObserverTransportError::AuthRejected {
                detail: format!("{ERR_OBSERVER_AUTH_001}: {msg}"),
            }
        }
    } else if lower_code == "internal" || lower_code == "server_error" {
        ObserverTransportError::ServerError {
            status: 500,
            detail: format!("realtime provider server error: {msg}"),
        }
    } else {
        ObserverTransportError::ProtocolError {
            detail: format!("{ERR_OBSERVER_WS_PROTOCOL_001}: {msg}"),
        }
    }
}

fn map_ws_error(err: WsError, active_secret: Option<&str>) -> ObserverTransportError {
    match err {
        WsError::AudioEgressForbidden => {
            audio_forbidden_error("WebSocket transport refused audio egress")
        }
        WsError::InsecurePlaintextRefused(reason) => ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!("insecure plaintext WebSocket refused: {reason}"),
        },
        WsError::InvalidRequest(reason) => ObserverTransportError::InvalidInput {
            detail: format!("invalid WebSocket request: {reason}"),
        },
        WsError::SecretInEndpoint(reason) => ObserverTransportError::InvalidInput {
            detail: format!("WebSocket endpoint secret rejected: {reason}"),
        },
        WsError::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut => {
            ObserverTransportError::Timeout {
                detail: "WebSocket transport timed out".to_owned(),
            }
        }
        WsError::Io(io_err) => ObserverTransportError::Io {
            kind: io_err.kind(),
            detail: format!("WebSocket transport I/O error: {:?}", io_err.kind()),
        },
        WsError::Tls(ref tls_err) if tls_err.is_timeout() => ObserverTransportError::Timeout {
            detail: "WebSocket TLS 1.3 transport timed out".to_owned(),
        },
        other => {
            let safe = redact_error_snippet_with_secret(
                &other.to_string(),
                MAX_ERROR_SNIPPET_BYTES,
                active_secret,
            );
            ObserverTransportError::ProtocolError { detail: safe }
        }
    }
}

fn map_remote_contract_error(err: ObserverContractError) -> ObserverTransportError {
    match err {
        ObserverContractError::UnpinnedModelAlias { .. } => {
            ObserverTransportError::StaleModelGeneration {
                detail: err.to_string(),
            }
        }
        other => ObserverTransportError::ProtocolError {
            detail: other.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

    use fss_core::ContentDigest;
    use fss_core::semantic_observer::{
        HeightProjectionModel, HypothesisTargetProjection, ObserverAnswerValue,
        TemporalSupportClass,
    };
    use fss_vault::LabEntropy;

    use crate::net::websocket::compute_websocket_accept;
    use crate::notify::tls13::Tls13Stream;

    use super::super::dns::DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS;
    use super::super::http_pool::test_support::LoopbackTlsFixture;
    use super::super::systemone::{
        DEFAULT_LAN_RETENTION_POLICY_ID, DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID,
        build_synthetic_probe_frame_280x280,
    };
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type SplitGate = (SyncSender<()>, Receiver<()>);

    const OPENAI_CANARY: &str = "TEST-CANARY-OPENAI-RT-KEY-1122";
    const GEMINI_CANARY: &str = "TEST-CANARY-GEMINI-LIVE-KEY-3344";
    const RESUME_CANARY_OPENAI: &str = "TEST-CANARY-RESUME-OPENAI-5566";
    const RESUME_CANARY_GEMINI: &str = "TEST-CANARY-RESUME-GEMINI-7788";
    const AUDIO_CANARY: &str = "TEST-CANARY-AUDIO-PCM-9900";

    struct SplitRecordTcp {
        inner: TcpStream,
        arm_rx: Receiver<SplitGate>,
    }

    impl Read for SplitRecordTcp {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for SplitRecordTcp {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !buf.is_empty()
                && let Ok((half_tx, release_rx)) = self.arm_rx.try_recv()
            {
                let split = (buf.len() / 2).clamp(1, 5);
                self.inner.write_all(&buf[..split])?;
                let _ = self.inner.flush();
                let _ = half_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                if split < buf.len() {
                    self.inner.write_all(&buf[split..])?;
                }
                return Ok(buf.len());
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    struct CapturedUpgrade {
        path_and_query: String,
        headers: Vec<(String, String)>,
    }

    impl CapturedUpgrade {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    fn tls_read_upgrade<S: Read + Write>(
        tls: &mut Tls13Stream<S>,
        wire_buf: &mut Vec<u8>,
    ) -> Result<CapturedUpgrade, String> {
        let mut scratch = [0_u8; 4096];
        let end = loop {
            if let Some(pos) = wire_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = tls
                .read_application_data(&mut scratch)
                .map_err(|e| format!("server read upgrade: {e}"))?;
            if n == 0 {
                return Err("EOF reading upgrade request".to_owned());
            }
            wire_buf.extend_from_slice(&scratch[..n]);
        };
        let head = core::str::from_utf8(&wire_buf[..end])
            .map_err(|_| "non-UTF-8 upgrade head".to_owned())?
            .to_owned();
        wire_buf.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let req_line = lines.next().ok_or("missing request line")?;
        let mut parts = req_line.split(' ');
        let _method = parts.next().ok_or("missing method")?;
        let path_and_query = parts.next().ok_or("missing target")?.to_owned();
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once(':').ok_or("malformed header line")?;
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
        Ok(CapturedUpgrade {
            path_and_query,
            headers,
        })
    }

    fn tls_read_exact_buf<S: Read + Write>(
        tls: &mut Tls13Stream<S>,
        buf: &mut Vec<u8>,
        need: usize,
    ) -> Result<(), String> {
        let mut scratch = [0_u8; 4096];
        while buf.len() < need {
            let n = tls
                .read_application_data(&mut scratch)
                .map_err(|e| format!("server read frame: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF reading client WS frame".to_owned());
            }
            buf.extend_from_slice(&scratch[..n]);
        }
        Ok(())
    }

    fn read_client_ws_frame<S: Read + Write>(
        tls: &mut Tls13Stream<S>,
        buf: &mut Vec<u8>,
    ) -> Result<(u8, Vec<u8>), String> {
        tls_read_exact_buf(tls, buf, 2)?;
        let opcode = buf[0] & 0x0F;
        if (buf[1] & 0x80) == 0 {
            return Err("client WS frame was not masked".to_owned());
        }
        let len_tag = buf[1] & 0x7F;
        let (hdr_len, payload_len) = match len_tag {
            0..=125 => (2_usize, usize::from(len_tag)),
            126 => {
                tls_read_exact_buf(tls, buf, 4)?;
                (4_usize, usize::from(u16::from_be_bytes([buf[2], buf[3]])))
            }
            _ => {
                tls_read_exact_buf(tls, buf, 10)?;
                let raw = u64::from_be_bytes([
                    buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
                ]);
                let parsed = usize::try_from(raw).map_err(|_| "frame len overflow".to_owned())?;
                (10_usize, parsed)
            }
        };
        if payload_len > 1024 * 1024 {
            return Err("client frame exceeded 1 MiB test cap".to_owned());
        }
        tls_read_exact_buf(tls, buf, hdr_len + 4 + payload_len)?;
        let mask = [
            buf[hdr_len],
            buf[hdr_len + 1],
            buf[hdr_len + 2],
            buf[hdr_len + 3],
        ];
        let mut out = Vec::new();
        for (idx, &byte) in buf[hdr_len + 4..hdr_len + 4 + payload_len]
            .iter()
            .enumerate()
        {
            out.push(byte ^ mask[idx & 3]);
        }
        buf.drain(..hdr_len + 4 + payload_len);
        Ok((opcode, out))
    }

    fn encode_server_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x80 | (opcode & 0x0F));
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

    fn encode_server_close_frame(code: u16, reason: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        encode_server_ws_frame(0x8, &payload)
    }

    fn decode_base64_std_test(input: &str) -> Result<Vec<u8>, String> {
        let (chunks, remainder) = input.as_bytes().as_chunks::<4>();
        if !remainder.is_empty() {
            return Err("invalid base64 length".to_owned());
        }
        let val = |ch: u8| -> Result<u8, String> {
            match ch {
                b'A'..=b'Z' => Ok(ch - b'A'),
                b'a'..=b'z' => Ok(ch - b'a' + 26),
                b'0'..=b'9' => Ok(ch - b'0' + 52),
                b'+' => Ok(62),
                b'/' => Ok(63),
                _ => Err("invalid base64 byte".to_owned()),
            }
        };
        let mut out = Vec::new();
        for chunk in chunks {
            let a = val(chunk[0])?;
            let c1 = val(chunk[1])?;
            out.push((a << 2) | (c1 >> 4));
            if chunk[2] != b'=' {
                let c2 = val(chunk[2])?;
                out.push((c1 << 4) | (c2 >> 2));
                if chunk[3] != b'=' {
                    let c3 = val(chunk[3])?;
                    out.push((c2 << 6) | c3);
                }
            }
        }
        Ok(out)
    }

    fn accept_ws_tls(
        listener: &TcpListener,
        fixture: &LoopbackTlsFixture,
        seed: u8,
        arm_rx: Receiver<SplitGate>,
    ) -> Result<(Tls13Stream<SplitRecordTcp>, CapturedUpgrade, Vec<u8>), String> {
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
        let wrapped = SplitRecordTcp { inner: tcp, arm_rx };
        let mut entropy = LabEntropy::from_seed([seed; 32]);
        let mut tls = Tls13Stream::accept_server_with_alpn(
            wrapped,
            &fixture.cert_chain_der,
            &fixture.leaf_sk,
            &mut entropy,
            Some(b"http/1.1"),
        )
        .map_err(|e| format!("server TLS accept: {e}"))?;
        let mut wire_buf = Vec::new();
        let upgrade = tls_read_upgrade(&mut tls, &mut wire_buf)?;
        Ok((tls, upgrade, wire_buf))
    }

    fn write_switching_protocols<S: Read + Write>(
        tls: &mut Tls13Stream<S>,
        upgrade: &CapturedUpgrade,
    ) -> Result<(), String> {
        let key = upgrade
            .header("sec-websocket-key")
            .ok_or("missing sec-websocket-key")?;
        let accept = compute_websocket_accept(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tls.write_application_data(resp.as_bytes())
            .map_err(|e| format!("write 101: {e}"))
    }

    fn poll_beat_until(
        session: &mut RealtimeWsSession,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match session.poll_beat()? {
                Some(receipt) => return Ok(Some(receipt)),
                None if session.is_closed() => return Ok(None),
                None => {
                    if Instant::now() >= deadline {
                        return Err(ObserverTransportError::Timeout {
                            detail: "test poll_beat_until deadline expired".to_owned(),
                        });
                    }
                    std::thread::yield_now();
                }
            }
        }
    }

    fn assert_secret_free_jsonl(line: &str, forbidden: &[&str]) -> TestResult {
        let _ = parse_json_bounded(line.as_bytes(), 8192)?;
        for token in forbidden {
            assert!(!token.is_empty());
            assert!(
                !line.contains(token),
                "forbidden secret or media token leaked into JSONL record"
            );
        }
        Ok(())
    }

    fn sample_contract(id: &str, version: u32, prompt: &str) -> Result<QuestionContract, String> {
        let contract = QuestionContract {
            contract_id: id.to_owned(),
            version,
            questions: vec![BoundQuestion {
                question_id: "q_gate".to_owned(),
                spec: QuestionSpec::Noul {
                    instructions: prompt.to_owned(),
                    true_criteria: "Both leaves meet flush.".to_owned(),
                    false_criteria: "A visible gap remains.".to_owned(),
                },
                temporal_support: TemporalSupportClass::SingleFrameObservable,
                target_projection: HypothesisTargetProjection::NoulYes,
                height_model: HeightProjectionModel::GroundContactSurface,
                supports_world: None,
                falsifier_hint: None,
                allow_abstain: true,
                calibration_key: None,
            }],
        };
        contract.validate().map_err(|e| e.to_string())?;
        Ok(contract)
    }

    fn sample_lineage(provider: &str, model: &str, family: &str) -> ObserverLineage {
        ObserverLineage {
            tier: ObserverExecutionTier::ExternalCloudApi,
            provider_id: provider.to_owned(),
            requested_model: model.to_owned(),
            resolved_model: model.to_owned(),
            model_family: family.to_owned(),
            backbone_family: "transformer".to_owned(),
            training_lineage: format!("{family}-live-v1"),
            preprocess_id: "preproc:280q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"realtime-ws-terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cloud_config(
        protocol: RealtimeWsProtocol,
        is_respan_gateway: bool,
        url: &str,
        provider: &str,
        model: &str,
        family: &str,
        secret: &str,
        fixture: &LoopbackTlsFixture,
        addr: SocketAddr,
    ) -> Result<(RealtimeWsConfig, ObserverSessionConfig), ObserverTransportError> {
        let dns_policy = ObserverDnsPolicy::cloud_default();
        let endpoint = dns_policy.validate_endpoint(url)?;
        let lineage = sample_lineage(provider, model, family);
        let lease = DirectSecretLease::new(
            Zeroizing::new(secret.to_owned()),
            1,
            fixture.now_unix_ns,
            TimestampNs(fixture.now_unix_ns.0 + 600_i128 * 1_000_000_000),
        )?;
        let capabilities = match protocol {
            RealtimeWsProtocol::OpenAiRealtime => {
                ProviderCapabilities::openai_realtime_ws(is_respan_gateway)
            }
            RealtimeWsProtocol::GeminiLive => {
                ProviderCapabilities::gemini_live_ws(is_respan_gateway)
            }
        };
        let cfg = RealtimeWsConfig {
            protocol,
            is_respan_gateway,
            endpoint,
            dns_policy,
            tls_trust_policy: Some(fixture.trust_policy.clone()),
            ws_limits: WsLimits::default(),
            connect_timeout_ms: DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS,
            io_timeout_ms: DEFAULT_REALTIME_IO_TIMEOUT_MS,
            auth_mode: RealtimeWsAuthMode::vault_with_lease(lease),
            openai_beta_header: (protocol == RealtimeWsProtocol::OpenAiRealtime)
                .then(|| DEFAULT_OPENAI_BETA_HEADER.to_owned()),
            audio_mode: AudioMode::HardOff,
            audio_stages: AudioStageCapabilities::all_off(),
            lineage_template: lineage.clone(),
            capabilities,
            privacy_opt_out: RespanPrivacyOptOut::default(),
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::PerToken {
                input_micro_usd_per_1m: 1_000_000,
                output_micro_usd_per_1m: 2_000_000,
            },
            clock_unix_ns: fixture.now_unix_ns,
            extra_resolved_addrs: None,
            loopback_test_addr: Some(addr),
        };
        let contract = sample_contract("qc:rt-gate:v1", 1, "Is the driveway gate latched?")
            .map_err(|detail| ObserverTransportError::InvalidInput { detail })?;
        let sess_cfg = ObserverSessionConfig {
            provider_id: provider.to_owned(),
            endpoint_url: url.to_owned(),
            tier: ObserverExecutionTier::ExternalCloudApi,
            lineage,
            question_contract: contract,
            session_id: "sess:rtws-01".to_owned(),
            memory_epoch: 1,
            allow_provider_logging: false,
            deadline_ms: 5_000,
            is_respan_gateway,
        };
        Ok((cfg, sess_cfg))
    }

    #[test]
    fn openai_realtime_tls13_lifecycle_respan_opt_out_and_mask_reset() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let url = "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12";
        let (cfg, sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            true,
            url,
            "respan",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            &fixture,
            addr,
        )?;
        let observer = RealtimeWsObserver::new(cfg.with_loopback_test_addr(addr))?;
        assert_eq!(observer.driver_id(), OPENAI_REALTIME_DRIVER_ID);

        let frame = build_synthetic_probe_frame_280x280()?;
        let jpeg_b64_prefix = encode_base64_std(frame.encoded_jpeg_bytes())
            .chars()
            .take(24)
            .collect::<String>();
        let contract_v2 =
            sample_contract("qc:rt-gate:v2", 2, "Is a delivery van visible at the gate?")?;
        let capture = CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?;
        let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);

        let (upgrade, client_frames, receipt, obs_dbg, sess_dbg) = std::thread::scope(
            |scope| -> Result<_, String> {
                let server = scope.spawn(move || {
                    let (mut tls, upg, mut buf) = accept_ws_tls(&listener, &fixture, 0x11, arm_rx)?;
                    write_switching_protocols(&mut tls, &upg)?;
                    let mut frames = Vec::new();
                    // 1: initial session.update
                    frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                    let ack = format!(
                        r#"{{"type":"session.updated","event_id":"evt_ack_1","session":{{"modalities":["text"],"output_modalities":["text"],"model":"gpt-realtime-2026-12","resumption_token":"{RESUME_CANARY_OPENAI}"}}}}"#
                    );
                    tls.write_application_data(&encode_server_ws_frame(0x1, ack.as_bytes()))
                        .map_err(|e| format!("write ack: {e}"))?;
                    // 2: conversation.item.create, 3: response.create, 4: updated session.update
                    for _ in 0..3 {
                        frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                    }
                    let d1 = r#"{"type":"response.output_text.delta","delta":"{\"answers\":{\"q_gate\":"}"#;
                    let d2 = r#"{"type":"response.output_text.delta","delta":"{\"type\":\"noul\",\"yes\":0.875,\"no\":0.125}}}"}"#;
                    let done = r#"{"type":"response.done","response":{"id":"resp_rt_1","status":"completed","model":"gpt-realtime-2026-12","usage":{"input_tokens":120,"output_tokens":24,"output_token_details":{"reasoning_tokens":6}}}}"#;
                    for msg in [d1, d2, done] {
                        tls.write_application_data(&encode_server_ws_frame(0x1, msg.as_bytes()))
                            .map_err(|e| format!("write beat event: {e}"))?;
                    }
                    // 5: response.cancel, 6: WS Close 1000
                    frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                    frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                    let _ = tls.close_notify();
                    Ok::<_, String>((upg, frames))
                });

                let mut session = observer
                    .open_session_with_entropy(
                        &sess_cfg,
                        &|| false,
                        Box::new(LabEntropy::from_seed([0x22; 32])),
                    )
                    .map_err(|e| format!("open_session: {e}"))?;
                session
                    .push_frame(&frame, capture, TimestampNs(15_000), 1)
                    .map_err(|e| format!("push_frame: {e}"))?;
                if session.update_questions(&contract_v2, 1).is_ok() {
                    return Err("expected non-advancing question_epoch refusal".to_owned());
                }
                session
                    .update_questions(&contract_v2, 2)
                    .map_err(|e| format!("update_questions: {e}"))?;
                let receipt = poll_beat_until(&mut session)
                    .map_err(|e| format!("poll_beat: {e}"))?
                    .ok_or("expected completed beat receipt")?;
                if !session.has_resumption_token() {
                    return Err("expected resumption token to be latched before reset".to_owned());
                }
                let obs_dbg = format!("{observer:?}");
                let sess_dbg = format!("{session:?}");
                session
                    .teardown(ObserverResetReason::PrivacyMaskChanged)
                    .map_err(|e| format!("teardown: {e}"))?;
                if session.has_resumption_token() || !session.is_closed() || session.is_fatal() {
                    return Err(
                        "teardown failed to close cleanly and wipe resumption token".to_owned()
                    );
                }
                if session
                    .push_frame(&frame, capture, TimestampNs(25_000), 1)
                    .is_ok()
                {
                    return Err("push_frame must fail after teardown".to_owned());
                }
                let (upg, frames) = server.join().map_err(|_| "server panicked".to_owned())??;
                Ok((upg, frames, receipt, obs_dbg, sess_dbg))
            },
        )?;

        assert_eq!(
            upgrade.path_and_query,
            "/v1/realtime?model=gpt-realtime-2026-12"
        );
        assert_eq!(
            upgrade.header("authorization"),
            Some(format!("Bearer {OPENAI_CANARY}").as_str())
        );
        assert_eq!(upgrade.header("openai-beta"), Some("realtime=v1"));
        let respan_b64 = upgrade
            .header("x-data-respan-params")
            .ok_or("missing X-Data-Respan-Params header")?;
        let respan_json = String::from_utf8(decode_base64_std_test(respan_b64)?)?;
        assert_eq!(respan_json, r#"{"disable_log":true,"cache_enabled":false}"#);
        assert!(!respan_json.contains("customer_identifier"));
        assert!(!respan_json.contains("credential_override"));

        let f_setup = core::str::from_utf8(&client_frames[0].1)?;
        assert!(f_setup.contains(r#""type":"session.update""#));
        assert!(f_setup.contains(r#""modalities":["text"]"#));
        assert!(f_setup.contains(r#""output_modalities":["text"]"#));
        assert!(f_setup.contains(r#""store":false"#));
        assert!(f_setup.contains(r#""input_audio_transcription":null"#));
        assert!(f_setup.contains("DATA FRAMING NOTICE"));

        let f_item = core::str::from_utf8(&client_frames[1].1)?;
        assert!(f_item.contains(r#""type":"conversation.item.create""#));
        assert!(f_item.contains("data:image/jpeg;base64,"));
        assert!(f_item.contains("frame_ref"));
        assert!(f_item.contains("capture_earliest_ns"));
        assert!(f_item.contains("mask_epoch"));

        let f_resp = core::str::from_utf8(&client_frames[2].1)?;
        assert!(f_resp.contains(r#""type":"response.create""#));
        assert!(f_resp.contains(r#""store":false"#));

        let f_upd = core::str::from_utf8(&client_frames[3].1)?;
        assert!(f_upd.contains("qc:rt-gate:v2"));
        assert!(f_upd.contains(r#"\"question_epoch\":2"#));
        assert!(f_upd.contains(r#""output_modalities":["text"]"#));
        assert!(f_upd.contains(r#""store":false"#));

        assert!(core::str::from_utf8(&client_frames[4].1)?.contains(r#""type":"response.cancel""#));
        assert_eq!(client_frames[5].0, 0x8);
        assert_eq!(
            u16::from_be_bytes([client_frames[5].1[0], client_frames[5].1[1]]),
            1000
        );

        assert_eq!(receipt.provenance, ProvenanceClass::VendorClaimed);
        assert_eq!(receipt.plane_locks, ObserverPlaneLocks::all_locked());
        assert_eq!(receipt.lineage.resolved_model, "gpt-realtime-2026-12");
        assert_eq!(
            receipt.source_frame_digest,
            frame.receipt().source_frame_digest
        );
        assert_eq!(
            receipt.redaction_receipt_digest,
            frame.receipt().receipt_digest()
        );
        assert_eq!(
            receipt.mask_binding_digest,
            frame.receipt().mask_binding_digest
        );
        assert!(receipt.stateful_memory_active);
        assert_eq!(receipt.input_tokens, 120);
        assert_eq!(receipt.output_tokens, 24);
        assert_eq!(receipt.reasoning_tokens, Some(6));
        assert_eq!(
            receipt.answers[0].value,
            ObserverAnswerValue::Noul {
                yes_ppm: 875_000,
                no_ppm: 125_000,
            }
        );

        let forbidden = [
            OPENAI_CANARY,
            RESUME_CANARY_OPENAI,
            jpeg_b64_prefix.as_str(),
        ];
        for tok in forbidden {
            assert!(!obs_dbg.contains(tok));
            assert!(!sess_dbg.contains(tok));
        }
        let jsonl = format!(
            r#"{{"test":"openai_realtime_tls13_lifecycle","driver":"{OPENAI_REALTIME_DRIVER_ID}","provenance":"{}","respan_opt_out":true,"close_code":1000,"resumption_wiped":true,"status":"pass"}}"#,
            receipt.provenance.id()
        );
        assert_secret_free_jsonl(&jsonl, &forbidden)?;
        Ok(())
    }

    #[test]
    fn gemini_live_tls13_lifecycle_and_direct_headers() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["generativelanguage.googleapis.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent?model=models/gemini-2.5-flash-2026-06";
        let (cfg, sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::GeminiLive,
            false,
            url,
            "google",
            "gemini-2.5-flash-2026-06",
            "gemini",
            GEMINI_CANARY,
            &fixture,
            addr,
        )?;
        let observer = RealtimeWsObserver::new(cfg)?;
        assert_eq!(observer.driver_id(), GEMINI_LIVE_DRIVER_ID);

        let frame = build_synthetic_probe_frame_280x280()?;
        let contract_v2 = sample_contract("qc:rt-gate:v2", 2, "Is the porch light illuminated?")?;
        let capture = CaptureInterval::new(TimestampNs(30_000), TimestampNs(40_000))?;
        let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);

        let (upgrade, client_frames, receipt) = std::thread::scope(|scope| -> Result<_, String> {
            let server = scope.spawn(move || {
                let (mut tls, upg, mut buf) = accept_ws_tls(&listener, &fixture, 0x33, arm_rx)?;
                write_switching_protocols(&mut tls, &upg)?;
                let mut frames = Vec::new();
                // 1: setup, 2: realtimeInput.mediaChunks, 3: clientContent update
                for _ in 0..3 {
                    frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                }
                let setup_ok = format!(
                    r#"{{"setupComplete":{{}},"sessionResumptionUpdate":{{"newHandle":"{RESUME_CANARY_GEMINI}"}}}}"#
                );
                let turn = r#"{"modelVersion":"models/gemini-2.5-flash-2026-06","usageMetadata":{"promptTokenCount":80,"candidatesTokenCount":18,"thoughtsTokenCount":4},"serverContent":{"modelTurn":{"parts":[{"text":"{\"answers\":{\"q_gate\":{\"type\":\"noul\",\"yes\":0.25,\"no\":0.75}}}"}]},"turnComplete":true}}"#;
                tls.write_application_data(&encode_server_ws_frame(0x1, setup_ok.as_bytes()))
                    .map_err(|e| format!("write setupComplete: {e}"))?;
                tls.write_application_data(&encode_server_ws_frame(0x1, turn.as_bytes()))
                    .map_err(|e| format!("write turn: {e}"))?;
                // 4: WS Close 1000
                frames.push(read_client_ws_frame(&mut tls, &mut buf)?);
                let _ = tls.close_notify();
                Ok::<_, String>((upg, frames))
            });

            let mut session = observer
                .open_session_with_entropy(
                    &sess_cfg,
                    &|| false,
                    Box::new(LabEntropy::from_seed([0x44; 32])),
                )
                .map_err(|e| format!("open_session: {e}"))?;
            session
                .push_frame(&frame, capture, TimestampNs(35_000), 1)
                .map_err(|e| format!("push_frame: {e}"))?;
            session
                .update_questions(&contract_v2, 2)
                .map_err(|e| format!("update_questions: {e}"))?;
            let receipt = poll_beat_until(&mut session)
                .map_err(|e| format!("poll_beat: {e}"))?
                .ok_or("expected Gemini beat receipt")?;
            if !session.has_resumption_token() {
                return Err("expected Gemini resumption handle before teardown".to_owned());
            }
            session
                .close_graceful(ObserverResetReason::PolicyRevokedOrDeleted)
                .map_err(|e| format!("close_graceful: {e}"))?;
            if session.has_resumption_token() || !session.is_closed() {
                return Err("Gemini teardown failed to clear resumption token".to_owned());
            }
            let (upg, frames) = server.join().map_err(|_| "server panicked".to_owned())??;
            Ok((upg, frames, receipt))
        })?;

        assert_eq!(upgrade.header("x-goog-api-key"), Some(GEMINI_CANARY));
        assert!(upgrade.header("authorization").is_none());
        assert!(upgrade.header("x-data-respan-params").is_none());
        assert!(!upgrade.path_and_query.contains("key="));

        let setup_txt = core::str::from_utf8(&client_frames[0].1)?;
        assert!(setup_txt.contains(r#""responseModalities":["TEXT"]"#));
        assert!(setup_txt.contains(r#""temperature":0"#));
        let media_txt = core::str::from_utf8(&client_frames[1].1)?;
        assert!(media_txt.contains(r#""mediaChunks":[{"mimeType":"image/jpeg","data":""#));
        assert!(!media_txt.contains("data:image/jpeg;base64,"));
        let upd_txt = core::str::from_utf8(&client_frames[2].1)?;
        assert!(upd_txt.contains(r#""clientContent""#));
        assert!(upd_txt.contains("qc:rt-gate:v2"));
        assert_eq!(client_frames[3].0, 0x8);
        assert_eq!(
            u16::from_be_bytes([client_frames[3].1[0], client_frames[3].1[1]]),
            1000
        );

        assert_eq!(receipt.provenance, ProvenanceClass::VendorClaimed);
        assert_eq!(receipt.plane_locks, ObserverPlaneLocks::all_locked());
        assert_eq!(receipt.lineage.resolved_model, "gemini-2.5-flash-2026-06");
        assert_eq!(receipt.input_tokens, 80);
        assert_eq!(receipt.output_tokens, 18);
        assert_eq!(receipt.reasoning_tokens, Some(4));

        let jsonl = format!(
            r#"{{"test":"gemini_live_tls13_lifecycle","driver":"{GEMINI_LIVE_DRIVER_ID}","provenance":"{}","direct_header":true,"respan_header_absent":true,"status":"pass"}}"#,
            receipt.provenance.id()
        );
        assert_secret_free_jsonl(&jsonl, &[GEMINI_CANARY, RESUME_CANARY_GEMINI])?;
        Ok(())
    }

    #[test]
    fn planted_negatives_audio_hard_off_and_inbound_audio_disconnect() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&[
            "gateway.respan.ai",
            "generativelanguage.googleapis.com",
        ]);
        let dummy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let (base_cfg, _) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            true,
            "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12",
            "respan",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            &fixture,
            dummy_addr,
        )?;
        for bad_mode in [
            AudioMode::ExplicitOptIn,
            AudioMode::RevokedHardOff,
            AudioMode::HardwareFaultNotObservable,
        ] {
            let mut bad = base_cfg.clone();
            bad.audio_mode = bad_mode;
            let err = bad.validate().err().ok_or("expected non-HardOff refusal")?;
            assert!(err.to_string().contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
        }
        let mut bad_stage = base_cfg;
        bad_stage.audio_stages.remote_transfer = true;
        let err = bad_stage
            .validate()
            .err()
            .ok_or("expected remote_transfer refusal")?;
        assert!(err.to_string().contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));

        for mime in [
            "audio/pcm",
            "audio/opus",
            "audio/L16;rate=24000",
            "pcm_s16le",
            "g711_alaw",
        ] {
            let e = verify_zero_audio_payload(b"ok", Some(mime))
                .err()
                .ok_or("expected audio MIME refusal")?;
            assert!(e.to_string().contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
        }
        for magic in [
            b"RIFF\x24\x00\x00\x00WAVEfmt ".as_slice(),
            b"OggS\x00\x02\x00\x00".as_slice(),
            b"fLaC\x00\x00\x00\x22".as_slice(),
            b"ID3\x03\x00\x00\x00".as_slice(),
            b"\xFF\xFB\x90\x00".as_slice(),
            b"\xFF\xF1\x50\x80\x00\x1F\xFC".as_slice(),
            b"xxOpusHead\x01\x02".as_slice(),
            b"#!AMR\n".as_slice(),
        ] {
            let e = verify_zero_audio_payload(magic, None)
                .err()
                .ok_or("expected audio magic refusal")?;
            assert!(e.to_string().contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
        }
        let frame = build_synthetic_probe_frame_280x280()?;
        verify_zero_audio_payload(frame.encoded_jpeg_bytes(), Some("image/jpeg"))?;

        for (protocol, is_respan, url, provider, model, family, key, inbound) in [
            (
                RealtimeWsProtocol::OpenAiRealtime,
                true,
                "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12",
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                encode_server_ws_frame(
                    0x1,
                    format!(r#"{{"type":"response.audio.delta","delta":"{AUDIO_CANARY}"}}"#)
                        .as_bytes(),
                ),
            ),
            (
                RealtimeWsProtocol::GeminiLive,
                false,
                "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent",
                "google",
                "gemini-2.5-flash-2026-06",
                "gemini",
                GEMINI_CANARY,
                encode_server_ws_frame(
                    0x1,
                    format!(
                        r#"{{"serverContent":{{"modelTurn":{{"parts":[{{"inlineData":{{"mimeType":"audio/pcm;rate=24000","data":"{AUDIO_CANARY}"}}}}]}}}}}}"#
                    )
                    .as_bytes(),
                ),
            ),
            (
                RealtimeWsProtocol::OpenAiRealtime,
                true,
                "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12",
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                encode_server_ws_frame(0x2, b"RIFF\x24\x00\x00\x00WAVEfmt "),
            ),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let (cfg, sess_cfg) = build_cloud_config(
                protocol, is_respan, url, provider, model, family, key, &fixture, addr,
            )?;
            let observer = RealtimeWsObserver::new(cfg)?;
            let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
            let fixture_ref = &fixture;
            let (err, close_frame) = std::thread::scope(|scope| -> Result<_, String> {
                let server = scope.spawn(move || {
                    let (mut tls, upg, mut buf) = accept_ws_tls(&listener, fixture_ref, 0x55, arm_rx)?;
                    write_switching_protocols(&mut tls, &upg)?;
                    let _setup = read_client_ws_frame(&mut tls, &mut buf)?;
                    tls.write_application_data(&inbound)
                        .map_err(|e| format!("write inbound audio: {e}"))?;
                    let close = read_client_ws_frame(&mut tls, &mut buf)?;
                    let _ = tls.close_notify();
                    Ok::<_, String>(close)
                });
                let mut session = observer
                    .open_session_with_entropy(
                        &sess_cfg,
                        &|| false,
                        Box::new(LabEntropy::from_seed([0x66; 32])),
                    )
                    .map_err(|e| format!("open: {e}"))?;
                let err = poll_beat_until(&mut session)
                    .err()
                    .ok_or("expected audio disconnect error")?;
                if !session.is_closed() || !session.is_fatal() || session.has_resumption_token() {
                    return Err("audio violation did not latch closed/fatal".to_owned());
                }
                let close = server.join().map_err(|_| "server panicked".to_owned())??;
                Ok((err, close))
            })?;
            assert!(matches!(
                err,
                ObserverTransportError::EgressDenied {
                    zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                    ..
                }
            ));
            assert!(!err.to_string().contains(AUDIO_CANARY));
            assert_eq!(close_frame.0, 0x8);
            assert_eq!(u16::from_be_bytes([close_frame.1[0], close_frame.1[1]]), 1008);
            assert_eq!(&close_frame.1[2..], AUDIO_FORBIDDEN_CLOSE_REASON.as_bytes());
        }

        for sample in [
            r#"{"type":"response.output_audio.delta"}"#,
            r#"{"type":"input_audio_buffer.committed"}"#,
            r#"{"audio":"x"}"#,
            r#"{"audio_data":"x"}"#,
            r#"{"audioData":"x"}"#,
            r#"{"pcm":"x"}"#,
        ] {
            let parsed = parse_json_bounded(sample.as_bytes(), 1024)?;
            assert!(contains_forbidden_audio_json(&parsed));
        }

        let jsonl = r#"{"test":"planted_negatives_audio_hard_off","error_code":"ERR-OBSERVER-AUDIO-FORBIDDEN-001","close_code":1008,"status":"pass"}"#;
        assert_secret_free_jsonl(jsonl, &[AUDIO_CANARY, OPENAI_CANARY, GEMINI_CANARY])?;
        Ok(())
    }

    #[test]
    fn planted_negatives_upgrade_http_errors_ws_close_codes_wouldblock_and_canary() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let url = "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime";
        let scope = canonical_realtime_secret_scope(url)?;
        assert_eq!(scope, "wss://gateway.respan.ai:443/v1/realtime");
        assert!(scope.len() <= MAX_ENDPOINT_SCOPE_LEN);
        assert!(!scope.contains("model="));

        for bad_url in [
            format!("wss://generativelanguage.googleapis.com/ws/Bidi?key={GEMINI_CANARY}"),
            format!("wss://generativelanguage.googleapis.com/ws/Bidi?%6bey={GEMINI_CANARY}"),
            "https://gateway.respan.ai/v1/realtime".to_owned(),
            "http://127.0.0.1:8080/v1/realtime".to_owned(),
            "ws://10.0.0.5:8080/v1/realtime".to_owned(),
        ] {
            let err = canonical_realtime_secret_scope(&bad_url)
                .err()
                .ok_or("expected scope rejection")?;
            assert!(!err.to_string().contains(GEMINI_CANARY));
        }

        // Loopback ws:// allowed strictly on OwnerHostedLanSidecar with opt-in enabled.
        let lan_policy =
            ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let lan_ep = lan_policy.validate_endpoint("ws://127.0.0.1:8090/v1/realtime")?;
        let mut lan_lineage = sample_lineage("lan-sidecar", "local-rt-2026-12", "local");
        lan_lineage.tier = ObserverExecutionTier::OwnerHostedLanSidecar;
        let lan_cfg = RealtimeWsConfig {
            protocol: RealtimeWsProtocol::OpenAiRealtime,
            is_respan_gateway: false,
            endpoint: lan_ep,
            dns_policy: lan_policy,
            tls_trust_policy: None,
            ws_limits: WsLimits::default(),
            connect_timeout_ms: DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS,
            io_timeout_ms: DEFAULT_REALTIME_IO_TIMEOUT_MS,
            auth_mode: RealtimeWsAuthMode::NoneLocalLan,
            openai_beta_header: None,
            audio_mode: AudioMode::HardOff,
            audio_stages: AudioStageCapabilities::all_off(),
            lineage_template: lan_lineage,
            capabilities: ProviderCapabilities::openai_realtime_ws(false),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
            extra_resolved_addrs: None,
            loopback_test_addr: None,
        };
        lan_cfg.validate()?;

        // HTTP upgrade 401 (Respan BYOK vs direct quarantine) and 403 quarantine.
        for (status_line, is_respan, expect_quarantine) in [
            ("401 Unauthorized", true, false),
            ("401 Unauthorized", false, true),
            ("403 Forbidden", true, true),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let (cfg, sess_cfg) = build_cloud_config(
                RealtimeWsProtocol::OpenAiRealtime,
                is_respan,
                url,
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                &fixture,
                addr,
            )?;
            let observer = RealtimeWsObserver::new(cfg)?;
            let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
            let fixture_ref = &fixture;
            let err = std::thread::scope(|scope| -> Result<ObserverTransportError, String> {
                let server = scope.spawn(move || {
                    let (mut tls, _upg, _buf) =
                        accept_ws_tls(&listener, fixture_ref, 0x71, arm_rx)?;
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    tls.write_application_data(resp.as_bytes())
                        .map_err(|e| format!("write err status: {e}"))?;
                    let _ = tls.close_notify();
                    Ok::<_, String>(())
                });
                let res = observer.open_session_with_entropy(
                    &sess_cfg,
                    &|| false,
                    Box::new(LabEntropy::from_seed([0x72; 32])),
                );
                server.join().map_err(|_| "server panicked".to_owned())??;
                res.err().ok_or("expected HTTP upgrade failure".to_owned())
            })?;
            if status_line.starts_with("401") && is_respan {
                assert!(matches!(
                    err,
                    ObserverTransportError::UpstreamAuthRejected { .. }
                ));
            } else {
                assert!(matches!(err, ObserverTransportError::AuthRejected { .. }));
            }
            assert_eq!(observer.key_quarantined(), expect_quarantine);
            assert!(!err.to_string().contains(OPENAI_CANARY));
        }

        // Additional status mappings + canary scrubbing.
        assert!(matches!(
            classify_realtime_upgrade_http_error(402, true, OPENAI_CANARY, Some(OPENAI_CANARY)).error,
            ObserverTransportError::CreditsExhausted { ref detail } if !detail.contains(OPENAI_CANARY)
        ));
        assert!(matches!(
            classify_realtime_upgrade_http_error(429, true, "slow down", None).error,
            ObserverTransportError::RateLimited { .. }
        ));
        assert!(matches!(
            classify_realtime_upgrade_http_error(504, true, "gateway timeout", None).error,
            ObserverTransportError::Timeout { .. }
        ));
        assert!(matches!(
            classify_realtime_upgrade_http_error(503, true, "unavailable", None).error,
            ObserverTransportError::ServerError { status: 503, .. }
        ));

        // NoneLocalLan refused on ExternalCloudApi + monotonic clock prevents lease resurrection.
        let (mut cloud_cfg, cloud_sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            false,
            url,
            "openai",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            &fixture,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        )?;
        let mut obs_clock = RealtimeWsObserver::new(cloud_cfg.clone())?;
        obs_clock.set_clock_unix_ns(TimestampNs(
            fixture.now_unix_ns.0 + 700_i128 * 1_000_000_000,
        ));
        obs_clock.set_clock_unix_ns(TimestampNs(fixture.now_unix_ns.0 + 10_i128 * 1_000_000_000));
        assert!(obs_clock.current_unix_ns().0 >= fixture.now_unix_ns.0 + 700_i128 * 1_000_000_000);
        assert!(matches!(
            obs_clock.open_session(&cloud_sess_cfg),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        cloud_cfg.auth_mode = RealtimeWsAuthMode::NoneLocalLan;
        assert!(matches!(
            cloud_cfg.validate(),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // WS close 1008 (canary scrubbed) and 1011 over loopback TLS 1.3.
        for (close_code, reason) in [
            (1008_u16, format!("auth rejected for {OPENAI_CANARY}")),
            (1011_u16, "internal error".to_owned()),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let (cfg, sess_cfg) = build_cloud_config(
                RealtimeWsProtocol::OpenAiRealtime,
                true,
                url,
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                &fixture,
                addr,
            )?;
            let observer = RealtimeWsObserver::new(cfg)?;
            let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
            let fixture_ref = &fixture;
            let close_err =
                std::thread::scope(|scope| -> Result<ObserverTransportError, String> {
                    let server = scope.spawn(move || {
                        let (mut tls, upg, mut buf) =
                            accept_ws_tls(&listener, fixture_ref, 0x81, arm_rx)?;
                        write_switching_protocols(&mut tls, &upg)?;
                        let _setup = read_client_ws_frame(&mut tls, &mut buf)?;
                        let frame_bytes = encode_server_close_frame(close_code, &reason);
                        tls.write_application_data(&frame_bytes)
                            .map_err(|e| format!("write close: {e}"))?;
                        let _ = tls.close_notify();
                        Ok::<_, String>(())
                    });
                    let mut session = observer
                        .open_session_with_entropy(
                            &sess_cfg,
                            &|| false,
                            Box::new(LabEntropy::from_seed([0x82; 32])),
                        )
                        .map_err(|e| format!("open: {e}"))?;
                    let err = poll_beat_until(&mut session)
                        .err()
                        .ok_or("expected close error")?;
                    server.join().map_err(|_| "server panicked".to_owned())??;
                    Ok(err)
                })?;
            if close_code == 1008 {
                assert!(matches!(
                    close_err,
                    ObserverTransportError::AuthRejected { .. }
                ));
            } else {
                assert!(matches!(
                    close_err,
                    ObserverTransportError::ServerError { status: 1011, .. }
                ));
            }
            assert!(!close_err.to_string().contains(OPENAI_CANARY));
            assert!(!format!("{close_err:?}").contains(OPENAI_CANARY));
        }
        assert!(matches!(
            map_peer_ws_close(Some(1013), "try later", None),
            Err(ObserverTransportError::RateLimited { .. })
        ));
        assert!(map_peer_ws_close(Some(1000), "bye", None).is_ok());

        // Mask epoch mismatch -> MaskEpochStale, plus mid-record TLS 1.3 WouldBlock resilience.
        let frame = build_synthetic_probe_frame_280x280()?;
        let jpeg_b64_prefix = encode_base64_std(frame.encoded_jpeg_bytes())
            .chars()
            .take(24)
            .collect::<String>();
        let capture = CaptureInterval::new(TimestampNs(50_000), TimestampNs(60_000))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let (cfg, sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            true,
            url,
            "respan",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            &fixture,
            addr,
        )?;
        let observer = RealtimeWsObserver::new(cfg)?;
        let (arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
        let (half_tx, half_rx) = sync_channel::<()>(1);
        let (release_tx, release_rx) = sync_channel::<()>(1);

        let (stale_err, receipt) = std::thread::scope(|scope| -> Result<_, String> {
            let server = scope.spawn(move || {
                let (mut tls, upg, mut buf) = accept_ws_tls(&listener, &fixture, 0x91, arm_rx)?;
                write_switching_protocols(&mut tls, &upg)?;
                for _ in 0..3 {
                    let _ = read_client_ws_frame(&mut tls, &mut buf)?;
                }
                let done = r#"{"type":"response.done","response":{"id":"resp_wb_1","status":"completed","model":"gpt-realtime-2026-12","output":[{"content":[{"type":"output_text","text":"{\"answers\":{\"q_gate\":{\"type\":\"noul\",\"yes\":0.5,\"no\":0.5}}}"}]}]}}"#;
                let wire = encode_server_ws_frame(0x1, done.as_bytes());
                let _ = arm_tx.send((half_tx, release_rx));
                tls.write_application_data(&wire)
                    .map_err(|e| format!("write split response.done: {e}"))?;
                let _cancel = read_client_ws_frame(&mut tls, &mut buf)?;
                let _close = read_client_ws_frame(&mut tls, &mut buf)?;
                let _ = tls.close_notify();
                Ok::<_, String>(())
            });
            let mut session = observer
                .open_session_with_entropy(
                    &sess_cfg,
                    &|| false,
                    Box::new(LabEntropy::from_seed([0x92; 32])),
                )
                .map_err(|e| format!("open: {e}"))?;
            let stale_err = session
                .push_frame(&frame, capture, TimestampNs(55_000), 2)
                .err()
                .ok_or("expected MaskEpochStale")?;
            session
                .push_frame(&frame, capture, TimestampNs(55_000), 1)
                .map_err(|e| format!("push_frame: {e}"))?;
            half_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "timed out awaiting partial TLS 1.3 record".to_owned())?;
            for _ in 0..2 {
                let polled = session
                    .poll_beat()
                    .map_err(|e| format!("mid-record WouldBlock failed session: {e}"))?;
                if polled.is_some() || session.is_fatal() || session.is_closed() {
                    return Err(
                        "mid-record WouldBlock poisoned or prematurely finished beat".to_owned(),
                    );
                }
            }
            let _ = release_tx.send(());
            let receipt = poll_beat_until(&mut session)
                .map_err(|e| format!("poll after release: {e}"))?
                .ok_or("expected beat receipt after releasing TLS record")?;
            let _ = session.teardown(ObserverResetReason::SessionClosed);
            server.join().map_err(|_| "server panicked".to_owned())??;
            Ok((stale_err, receipt))
        })?;

        assert_eq!(
            stale_err,
            ObserverTransportError::MaskEpochStale {
                expected: 2,
                observed: 1,
            }
        );
        assert_eq!(
            receipt.answers[0].value,
            ObserverAnswerValue::Noul {
                yes_ppm: 500_000,
                no_ppm: 500_000,
            }
        );
        let receipt_dbg = format!("{receipt:?}");
        let forbidden = [OPENAI_CANARY, GEMINI_CANARY, jpeg_b64_prefix.as_str()];
        for tok in forbidden {
            assert!(!receipt_dbg.contains(tok));
        }
        let jsonl = format!(
            r#"{{"test":"planted_negatives_upgrade_close_wouldblock","canonical_scope":"{scope}","wouldblock_nonfatal":true,"mask_epoch_enforced":true,"status":"pass"}}"#
        );
        assert_secret_free_jsonl(&jsonl, &forbidden)?;
        Ok(())
    }

    fn build_lan_ws_config(
        addr: SocketAddr,
        now_unix_ns: TimestampNs,
    ) -> Result<(RealtimeWsConfig, ObserverSessionConfig), ObserverTransportError> {
        let url = format!("ws://127.0.0.1:{}/v1/realtime", addr.port());
        let lan_policy =
            ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let lan_ep = lan_policy.validate_endpoint(&url)?;
        let mut lan_lineage = sample_lineage("lan-sidecar", "local-rt-2026-12", "local");
        lan_lineage.tier = ObserverExecutionTier::OwnerHostedLanSidecar;
        let cfg = RealtimeWsConfig {
            protocol: RealtimeWsProtocol::OpenAiRealtime,
            is_respan_gateway: false,
            endpoint: lan_ep,
            dns_policy: lan_policy,
            tls_trust_policy: None,
            ws_limits: WsLimits::default(),
            connect_timeout_ms: DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS,
            io_timeout_ms: DEFAULT_REALTIME_IO_TIMEOUT_MS,
            auth_mode: RealtimeWsAuthMode::NoneLocalLan,
            openai_beta_header: None,
            audio_mode: AudioMode::HardOff,
            audio_stages: AudioStageCapabilities::all_off(),
            lineage_template: lan_lineage.clone(),
            capabilities: ProviderCapabilities::openai_realtime_ws(false),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: now_unix_ns,
            extra_resolved_addrs: None,
            loopback_test_addr: None,
        };
        let contract = sample_contract("qc:rt-lan:v1", 1, "Is the driveway gate latched?")
            .map_err(|detail| ObserverTransportError::InvalidInput { detail })?;
        let sess_cfg = ObserverSessionConfig {
            provider_id: "lan-sidecar".to_owned(),
            endpoint_url: url,
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            lineage: lan_lineage,
            question_contract: contract,
            session_id: "sess:rtws-lan-01".to_owned(),
            memory_epoch: 1,
            allow_provider_logging: false,
            deadline_ms: 5_000,
            is_respan_gateway: false,
        };
        Ok((cfg, sess_cfg))
    }

    fn read_plain_http_upgrade(tcp: &mut TcpStream) -> Result<String, String> {
        let mut wire = Vec::new();
        let mut scratch = [0_u8; 2048];
        let end = loop {
            if let Some(pos) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = tcp
                .read(&mut scratch)
                .map_err(|e| format!("plain read: {e}"))?;
            if n == 0 {
                return Err("EOF reading plaintext upgrade request".to_owned());
            }
            wire.extend_from_slice(&scratch[..n]);
        };
        String::from_utf8(wire[..end].to_vec()).map_err(|_| "non-UTF-8 upgrade head".to_owned())
    }

    #[test]
    fn pass9_inbound_audio_json_modalities_and_zeroize() -> TestResult {
        for forbidden in [
            r#"{"audio":"x"}"#,
            r#"{"AUDIO":null}"#,
            r#"{"pcm":"AAAA"}"#,
            r#"{"pcm_16":"AAAA"}"#,
            r#"{"input-audio-format":"pcm16"}"#,
            r#"{"output_audio_format":"g711_ulaw"}"#,
            r#"{"inputTranscription":{"text":"hello"}}"#,
            r#"{" output_transcript ":"hello"}"#,
            r#"{"input_audio_transcription":{"model":"whisper-1"}}"#,
            r#"{"input_audio_noise_reduction":{"type":"near_field"}}"#,
            r#"{"usage":{"input_token_details":{"audio_tokens":1}}}"#,
            r#"{"usage":{"input_token_details":{"audio_tokens":0.0}}}"#,
            r#"{"usage":{"input_token_details":{"audio_tokens":-0}}}"#,
            r#"{"usage":{"input_token_details":{"audio_tokens":"0"}}}"#,
            r#"{"usage":{"input_token_details":{"audio_tokens":null}}}"#,
            r#"{"type":"conversation.item.transcription.completed"}"#,
            r#"{" TYPE ":"RESPONSE.AUDIO.DELTA"}"#,
            r#"{"Mime-Type":"audio/ogg"}"#,
            r#"{"Content_Type":"application/ogg"}"#,
            r#"{"url":"data:audio/wav;base64,UklGRg=="}"#,
            r#"{"url":"  DATA: audio/L16;rate=24000,AAAA "}"#,
            r#"{"modalities":"audio"}"#,
            r#"{"modalities":"text"}"#,
            r#"{"modalities":[]}"#,
            r#"{"output_modalities":["audio"]}"#,
            r#"{"responseModalities":["TEXT","AUDIO"]}"#,
            r#"{"type":"response.done","response":{"output_modalities":["audio"]}}"#,
            r#"{"type":"response.created","response":{"modalities":[]}}"#,
        ] {
            let mut parsed = parse_json_bounded(forbidden.as_bytes(), 2048)?;
            assert!(
                contains_forbidden_audio_json(&parsed),
                "expected forbidden audio JSON refusal for {forbidden}"
            );
            zeroize_json_val(&mut parsed);
            assert!(matches!(parsed, JsonVal::Object(ref fields) if fields.is_empty()));
        }

        for allowed in [
            r#"{"type":"session.updated","session":{"modalities":["text"],"output_modalities":["text"],"input_audio_transcription":null,"input_audio_noise_reduction":null,"input_audio_format":null,"output_audio_format":null}}"#,
            r#"{"type":"response.done","response":{"modalities":null,"output_modalities":["text"],"usage":{"input_tokens":10,"input_token_details":{"text_tokens":10,"audio_tokens":0}}}}"#,
            r#"{"generationConfig":{"responseModalities":["TEXT"]}}"#,
            r#"{"image_url":"data:image/jpeg;base64,/9j/4AAQ"}"#,
        ] {
            let parsed = parse_json_bounded(allowed.as_bytes(), 2048)?;
            assert!(
                !contains_forbidden_audio_json(&parsed),
                "unexpected audio JSON refusal for {allowed}"
            );
        }

        let mut secret_str = JsonVal::Str(RESUME_CANARY_OPENAI.to_owned());
        zeroize_json_val(&mut secret_str);
        assert!(matches!(secret_str, JsonVal::Str(ref s) if s.is_empty()));

        // Verify handle_openai_event invokes strict verify_text_only_modalities directly on
        // response.created and response.done even independently of poll_beat's pre-screen.
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let fixture_ref = &fixture;
        let url = "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12";
        for event_json in [
            r#"{"type":"response.created","response":{"modalities":"audio"}}"#,
            r#"{"type":"response.created","response":{"modalities":[]}}"#,
            r#"{"type":"response.done","response":{"output_modalities":["audio"]}}"#,
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let (cfg, sess_cfg) = build_cloud_config(
                RealtimeWsProtocol::OpenAiRealtime,
                true,
                url,
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                fixture_ref,
                addr,
            )?;
            let observer = RealtimeWsObserver::new(cfg)?;
            let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
            let mut ev = parse_json_bounded(event_json.as_bytes(), 1024)?;
            let err = std::thread::scope(|scope| -> Result<ObserverTransportError, String> {
                let server = scope.spawn(move || {
                    let (mut tls, upg, mut buf) =
                        accept_ws_tls(&listener, fixture_ref, 0xA3, arm_rx)?;
                    write_switching_protocols(&mut tls, &upg)?;
                    let _setup = read_client_ws_frame(&mut tls, &mut buf)?;
                    let _close = read_client_ws_frame(&mut tls, &mut buf)?;
                    let _ = tls.close_notify();
                    Ok::<_, String>(())
                });
                let mut session = observer
                    .open_session_with_entropy(
                        &sess_cfg,
                        &|| false,
                        Box::new(LabEntropy::from_seed([0xA4; 32])),
                    )
                    .map_err(|e| format!("open: {e}"))?;
                let err = session
                    .handle_openai_event(&ev)
                    .err()
                    .ok_or("expected modality refusal in handle_openai_event")?;
                if !session.is_closed() || !session.is_fatal() {
                    return Err("modality refusal did not poison session".to_owned());
                }
                server.join().map_err(|_| "server panicked".to_owned())??;
                Ok(err)
            })?;
            zeroize_json_val(&mut ev);
            assert!(matches!(
                err,
                ObserverTransportError::EgressDenied {
                    zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                    ..
                }
            ));
        }
        Ok(())
    }

    #[test]
    fn pass9_post_enqueue_flush_timeout_poisons_session() -> TestResult {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let now = TimestampNs(1_760_000_000_i128 * 1_000_000_000);
        let (cfg, sess_cfg) = build_lan_ws_config(addr, now)?;
        let observer = RealtimeWsObserver::new(cfg)?;
        let (release_tx, release_rx) = sync_channel::<()>(1);

        let (send_err, closed, fatal, client_fatal) = std::thread::scope(
            |scope| -> Result<_, String> {
                let server = scope.spawn(move || {
                    let (mut tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let head = read_plain_http_upgrade(&mut tcp)?;
                    let key = head
                        .split("\r\n")
                        .skip(1)
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_owned())
                        })
                        .ok_or("missing sec-websocket-key")?;
                    let accept = compute_websocket_accept(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    tcp.write_all(resp.as_bytes())
                        .map_err(|e| format!("write 101: {e}"))?;
                    tcp.flush().map_err(|e| format!("flush 101: {e}"))?;
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    Ok::<_, String>(())
                });

                let mut session = observer
                    .open_session_with_entropy(
                        &sess_cfg,
                        &|| false,
                        Box::new(LabEntropy::from_seed([0xA1; 32])),
                    )
                    .map_err(|e| format!("open_session: {e}"))?;
                let payload = "x".repeat(256 * 1024);
                let mut timed_out: Option<ObserverTransportError> = None;
                for _ in 0..256 {
                    if let Err(err) =
                        session.send_text_flushed_with_budget(&payload, Duration::from_millis(5))
                    {
                        timed_out = Some(err);
                        break;
                    }
                }
                let closed = session.is_closed();
                let fatal = session.is_fatal();
                let client_fatal = session.client.is_fatal();
                let _ = release_tx.send(());
                drop(session);
                server.join().map_err(|_| "server panicked".to_owned())??;
                Ok((timed_out, closed, fatal, client_fatal))
            },
        )?;

        assert!(matches!(
            send_err,
            Some(ObserverTransportError::Timeout { .. })
        ));
        assert!(closed);
        assert!(fatal);
        assert!(!client_fatal);
        Ok(())
    }

    #[test]
    fn pass9_quarantine_two_step_rotation_revocation_and_lan_exemption() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let fixture_ref = &fixture;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let url = "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12";
        let (cfg, sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            true,
            url,
            "respan",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            fixture_ref,
            addr,
        )?;
        let mut observer = RealtimeWsObserver::new(cfg)?;
        let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
        let observer_ref = &observer;
        let err = std::thread::scope(|scope| -> Result<ObserverTransportError, String> {
            let server = scope.spawn(move || {
                let (mut tls, _upg, _buf) = accept_ws_tls(&listener, fixture_ref, 0xA5, arm_rx)?;
                let resp =
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                tls.write_application_data(resp.as_bytes())
                    .map_err(|e| format!("write 403: {e}"))?;
                let _ = tls.close_notify();
                Ok::<_, String>(())
            });
            let res = observer_ref.open_session_with_entropy(
                &sess_cfg,
                &|| false,
                Box::new(LabEntropy::from_seed([0xA6; 32])),
            );
            server.join().map_err(|_| "server panicked".to_owned())??;
            res.err().ok_or("expected HTTP 403 rejection".to_owned())
        })?;
        assert!(matches!(err, ObserverTransportError::AuthRejected { .. }));
        assert!(observer.key_quarantined());
        assert_eq!(observer.quarantined_generation.load(Ordering::Acquire), 1);
        {
            let guard = observer
                .active_lease
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            assert!(
                guard
                    .as_ref()
                    .is_none_or(|lease| lease.is_revoked() && lease.as_str().is_empty())
            );
        }

        let expires = TimestampNs(fixture.now_unix_ns.0 + 600_i128 * 1_000_000_000);
        let replay_gen_1 = DirectSecretLease::new(
            Zeroizing::new("TEST-CANARY-REPLAY-GEN-1".to_owned()),
            1,
            fixture.now_unix_ns,
            expires,
        )?;
        assert!(matches!(
            observer.set_secret_lease(replay_gen_1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        observer.rotate_secret_generation(2);
        assert!(observer.key_quarantined());
        let fresh_gen_2 = DirectSecretLease::new(
            Zeroizing::new("TEST-CANARY-FRESH-GEN-2".to_owned()),
            2,
            fixture.now_unix_ns,
            expires,
        )?;
        observer.set_secret_lease(fresh_gen_2)?;
        assert!(!observer.key_quarantined());
        assert_eq!(observer.quarantined_generation.load(Ordering::Acquire), 0);

        // NoneLocalLan must never be quarantined on HTTP 401 and must permit subsequent dials.
        let lan_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let lan_addr = lan_listener.local_addr()?;
        let (lan_cfg, lan_sess_cfg) = build_lan_ws_config(lan_addr, fixture.now_unix_ns)?;
        let lan_observer = RealtimeWsObserver::new(lan_cfg)?;
        let lan_obs_ref = &lan_observer;
        std::thread::scope(|scope| -> Result<(), String> {
            let server = scope.spawn(move || {
                for _ in 0..2 {
                    let (mut tcp, _) = lan_listener.accept().map_err(|e| format!("accept: {e}"))?;
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = read_plain_http_upgrade(&mut tcp)?;
                    tcp.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .map_err(|e| format!("write 401: {e}"))?;
                    tcp.flush().map_err(|e| format!("flush 401: {e}"))?;
                }
                Ok::<_, String>(())
            });
            for seed in [0xA7_u8, 0xA8_u8] {
                let res = lan_obs_ref.open_session_with_entropy(
                    &lan_sess_cfg,
                    &|| false,
                    Box::new(LabEntropy::from_seed([seed; 32])),
                );
                if !matches!(res, Err(ObserverTransportError::AuthRejected { .. })) {
                    return Err("expected AuthRejected for LAN 401".to_owned());
                }
                if lan_obs_ref.key_quarantined() {
                    return Err("NoneLocalLan observer was erroneously quarantined".to_owned());
                }
            }
            server.join().map_err(|_| "server panicked".to_owned())??;
            Ok(())
        })?;
        assert_eq!(
            lan_observer.quarantined_generation.load(Ordering::Acquire),
            0
        );
        Ok(())
    }

    #[test]
    fn pass9_gemini_question_update_interrupted_pop_once_and_frame_anchor_epoch() -> TestResult {
        let contract_v2 = sample_contract("qc:rt-gate:v2", 2, "Is the porch light illuminated?")?;
        let upd = build_question_update_message(RealtimeWsProtocol::GeminiLive, &contract_v2, 2)?;
        assert!(upd.contains(r#""turnComplete":false"#));
        assert!(!upd.contains(r#""turnComplete":true"#));

        let fixture = LoopbackTlsFixture::for_dns_names(&["generativelanguage.googleapis.com"]);
        let fixture_ref = &fixture;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent?model=models/gemini-2.5-flash-2026-06";
        let (cfg, sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::GeminiLive,
            false,
            url,
            "google",
            "gemini-2.5-flash-2026-06",
            "gemini",
            GEMINI_CANARY,
            fixture_ref,
            addr,
        )?;
        let observer = RealtimeWsObserver::new(cfg)?;
        let frame = build_synthetic_probe_frame_280x280()?;
        let capture = CaptureInterval::new(TimestampNs(30_000), TimestampNs(40_000))?;
        let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);

        let (r2, pending_after_r2, r3, pending_after_r3, pending_after_f4_int) =
            std::thread::scope(|scope| -> Result<_, String> {
                let server = scope.spawn(move || {
                    let (mut tls, upg, mut buf) =
                        accept_ws_tls(&listener, fixture_ref, 0xB1, arm_rx)?;
                    write_switching_protocols(&mut tls, &upg)?;
                    for _ in 0..3 {
                        let _ = read_client_ws_frame(&mut tls, &mut buf)?;
                    }
                    let interrupted = r#"{"serverContent":{"interrupted":true}}"#;
                    let turn = r#"{"modelVersion":"models/gemini-2.5-flash-2026-06","usageMetadata":{"promptTokenCount":40,"candidatesTokenCount":10},"serverContent":{"modelTurn":{"parts":[{"text":"{\"answers\":{\"q_gate\":{\"type\":\"noul\",\"yes\":0.75,\"no\":0.25}}}"}]},"turnComplete":true}}"#;
                    for msg in [interrupted, interrupted, turn] {
                        tls.write_application_data(&encode_server_ws_frame(0x1, msg.as_bytes()))
                            .map_err(|e| format!("write frame: {e}"))?;
                    }
                    for _ in 0..2 {
                        let _ = read_client_ws_frame(&mut tls, &mut buf)?;
                    }
                    tls.write_application_data(&encode_server_ws_frame(0x1, turn.as_bytes()))
                        .map_err(|e| format!("write turn 3: {e}"))?;
                    let _close = read_client_ws_frame(&mut tls, &mut buf)?;
                    let _ = tls.close_notify();
                    Ok::<_, String>(())
                });

                let mut session = observer
                    .open_session_with_entropy(
                        &sess_cfg,
                        &|| false,
                        Box::new(LabEntropy::from_seed([0xB2; 32])),
                    )
                    .map_err(|e| format!("open_session: {e}"))?;
                session
                    .push_frame(&frame, capture, TimestampNs(35_000), 1)
                    .map_err(|e| format!("push f1: {e}"))?;
                session
                    .push_frame(&frame, capture, TimestampNs(36_000), 1)
                    .map_err(|e| format!("push f2: {e}"))?;
                let r2 = poll_beat_until(&mut session)
                    .map_err(|e| format!("poll r2: {e}"))?
                    .ok_or("expected receipt for frame 2")?;
                let pending_after_r2 = session.pending_frame_count();
                session
                    .push_frame(&frame, capture, TimestampNs(37_000), 1)
                    .map_err(|e| format!("push f3: {e}"))?;
                session
                    .push_frame(&frame, capture, TimestampNs(38_000), 1)
                    .map_err(|e| format!("push f4: {e}"))?;
                let r3 = poll_beat_until(&mut session)
                    .map_err(|e| format!("poll r3: {e}"))?
                    .ok_or("expected receipt for frame 3")?;
                let pending_after_r3 = session.pending_frame_count();
                let mut int_val =
                    parse_json_bounded(br#"{"serverContent":{"interrupted":true}}"#, 256)
                        .map_err(|e| format!("parse interrupted: {e}"))?;
                let _ = session
                    .handle_gemini_event(&int_val)
                    .map_err(|e| format!("handle interrupted f4: {e}"))?;
                zeroize_json_val(&mut int_val);
                let pending_after_f4_int = session.pending_frame_count();
                session
                    .close_graceful(ObserverResetReason::SessionClosed)
                    .map_err(|e| format!("close_graceful: {e}"))?;
                server.join().map_err(|_| "server panicked".to_owned())??;
                Ok((
                    r2,
                    pending_after_r2,
                    r3,
                    pending_after_r3,
                    pending_after_f4_int,
                ))
            })?;

        assert_eq!(r2.frame_anchor_start, 2);
        assert_eq!(r2.frame_anchor_end, 2);
        assert_eq!(r2.frames_in_memory_epoch, 2);
        assert_eq!(pending_after_r2, 0);
        assert_eq!(r3.frame_anchor_start, 3);
        assert_eq!(r3.frame_anchor_end, 3);
        assert_eq!(r3.frames_in_memory_epoch, 3);
        assert_eq!(pending_after_r3, 1);
        assert_eq!(pending_after_f4_int, 0);
        Ok(())
    }

    #[test]
    fn pass9_audio_byte_magic_screening_and_jpeg_gate() -> TestResult {
        verify_zero_audio_payload(b"", None)?;
        assert!(verify_zero_audio_payload(b"", Some("audio/pcm")).is_err());
        for sample in [
            b"\xFF\xFA\x90\x00".as_slice(),
            b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00".as_slice(),
            b"\x00\x00\x00\x18ftypM4B \x00\x00\x00\x00".as_slice(),
            b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00mp4a".as_slice(),
            b"offset-prefix-OpusHead\x01".as_slice(),
            b"\xFF\xD8\xFFOpusHead\x01".as_slice(),
        ] {
            let err = verify_zero_audio_payload(sample, None)
                .err()
                .ok_or("expected audio byte magic refusal")?;
            assert!(err.to_string().contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
        }
        let frame = build_synthetic_probe_frame_280x280()?;
        verify_zero_audio_payload(frame.encoded_jpeg_bytes(), Some("image/jpeg"))?;
        verify_zero_audio_payload(b"\xFF\xD8\xFF\xD9", Some("image/jpeg"))?;
        Ok(())
    }

    #[test]
    fn pass9_lineage_escalation_and_effective_retention_class() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let fixture_ref = &fixture;
        let url = "wss://gateway.respan.ai/v1/realtime?model=gpt-realtime-2026-12";
        let dummy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let (base_cfg, base_sess_cfg) = build_cloud_config(
            RealtimeWsProtocol::OpenAiRealtime,
            true,
            url,
            "respan",
            "gpt-realtime-2026-12",
            "gpt-realtime",
            OPENAI_CANARY,
            fixture_ref,
            dummy_addr,
        )?;
        let observer = RealtimeWsObserver::new(base_cfg)?;

        let mut unpinned_sess = base_sess_cfg.clone();
        unpinned_sess.lineage.unpinned_lab_alias = true;
        let unpinned_err = observer
            .open_session(&unpinned_sess)
            .err()
            .ok_or("expected unpinned_lab_alias escalation refusal")?;
        assert!(matches!(
            unpinned_err,
            ObserverTransportError::InvalidInput { .. }
        ));

        let mut wrong_model_sess = base_sess_cfg;
        wrong_model_sess.lineage.requested_model = "gpt-realtime-2027-01".to_owned();
        wrong_model_sess.lineage.resolved_model = "gpt-realtime-2027-01".to_owned();
        let model_err = observer
            .open_session(&wrong_model_sess)
            .err()
            .ok_or("expected requested_model mismatch refusal")?;
        assert!(matches!(
            model_err,
            ObserverTransportError::InvalidInput { .. }
        ));

        for (contractual_zdr, expected_retention) in [
            (false, ProviderRetentionClass::ExternalOptOutRequestedNoZdr),
            (true, ProviderRetentionClass::ExternalContractualZdr),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let (mut cfg, sess_cfg) = build_cloud_config(
                RealtimeWsProtocol::OpenAiRealtime,
                true,
                url,
                "respan",
                "gpt-realtime-2026-12",
                "gpt-realtime",
                OPENAI_CANARY,
                fixture_ref,
                addr,
            )?;
            cfg.privacy_opt_out.allow_provider_logging = true;
            cfg.privacy_opt_out.contractual_zdr = contractual_zdr;
            let obs = RealtimeWsObserver::new(cfg)?;
            let (_arm_tx, arm_rx) = sync_channel::<SplitGate>(1);
            let (opt_out_requested, retention_contract) =
                std::thread::scope(|scope| -> Result<_, String> {
                    let server = scope.spawn(move || {
                        let (mut tls, upg, mut buf) =
                            accept_ws_tls(&listener, fixture_ref, 0xC1, arm_rx)?;
                        write_switching_protocols(&mut tls, &upg)?;
                        for _ in 0..3 {
                            let _ = read_client_ws_frame(&mut tls, &mut buf)?;
                        }
                        let _ = tls.close_notify();
                        Ok::<_, String>(())
                    });
                    let mut session = obs
                        .open_session_with_entropy(
                            &sess_cfg,
                            &|| false,
                            Box::new(LabEntropy::from_seed([0xC2; 32])),
                        )
                        .map_err(|e| format!("open_session: {e}"))?;
                    let opt_out = session.opt_out_requested;
                    let retention = session.retention_contract;
                    session
                        .teardown(ObserverResetReason::SessionClosed)
                        .map_err(|e| format!("teardown: {e}"))?;
                    server.join().map_err(|_| "server panicked".to_owned())??;
                    Ok((opt_out, retention))
                })?;
            assert!(opt_out_requested);
            assert_eq!(retention_contract, expected_retention);
        }
        Ok(())
    }
}
