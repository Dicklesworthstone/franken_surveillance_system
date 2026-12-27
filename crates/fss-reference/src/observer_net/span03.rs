#![forbid(unsafe_code)]
//! Sealed Respan `span-03` streaming WebSocket observer slot and pluggable wire codec (`SSO-08`,
//! `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (transport boundary, DNS/SSRF admission, audio hard-off lock,
//! privacy opt-out header gating, and `PROV-006` receipt envelope verification — zero effect
//! authority and zero raw unmasked pixel egress).
//!
//! # Wire Status
//! The default [`PendingProductionSpan03Codec`] fails closed with
//! [`ObserverTransportError::WirePending`] (`driver_id = "respan.span03.ws.v1"`) before performing
//! DNS resolution, socket allocation, or writing a single byte on the wire. No production Respan
//! `span-03` wire JSON is speculated here; future finalized wire encodings (and internal
//! laboratory simulator codecs such as `observer_cognition::loopback::Span03LabSimCodec`) plug
//! cleanly into [`RespanSpan03Driver::with_codec`].

use core::fmt;
use core::fmt::Write as _;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use fss_core::audio_governance::{AudioMode, AudioStageCapabilities};
use fss_core::semantic_observer::{
    BoundQuestion, ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier,
    ObserverLineage, ObserverResetReason, ProviderRetentionClass, QuestionContract, QuestionSpec,
};
use fss_core::{
    CaptureInterval, ClockBasis, ContentDigest, ProvenanceClass, SensorId, TimestampNs,
};
use fss_vault::{EntropySource, constant_time_eq};
use zeroize::{Zeroize, Zeroizing};

use crate::net::websocket::{
    ERR_OBSERVER_AUDIO_FORBIDDEN_001, PureRustWsClient, WsError, WsLimits, WsMessage,
    assert_audio_egress_hard_off,
};
use crate::notify::x509::TlsTrustPolicy;

use super::dns::{ObserverDnsPolicy, ValidatedObserverEndpoint};
use super::firewall::{
    HARD_MAX_EGRESS_EDGE_PX, MIN_EGRESS_EDGE_PX, RedactedEgressFrame, assert_no_metadata_markers,
};
use super::http_pool::{SecretHeader, parse_json_bounded};
use super::realtime_ws::{
    contains_forbidden_audio_json, verify_zero_audio_payload, zeroize_json_val,
};
use super::systemone::RespanPrivacyOptOut;
use super::{
    ObserverSessionConfig, ObserverStreamSession, ObserverTransportError, ProviderCapabilities,
    StreamingSemanticObserver,
};

/// Stable versioned driver identifier for the sealed Respan `span-03` WebSocket observer slot.
pub const SPAN03_DRIVER_ID: &str = "respan.span03.ws.v1";

/// Machine-readable preview wire status reported by [`PendingProductionSpan03Codec`].
pub const SPAN03_WIRE_STATUS_PENDING: &str = "preview_wire_pending";

/// Respan privacy opt-out HTTP upgrade header emitted only on Respan gateways when logging opt-out
/// is active and `capabilities.supports_disable_log_header == true`.
pub const SPAN03_RESPAN_PARAMS_HEADER: &str = "X-Data-Respan-Params";

/// Prefix applied to fresh CSPRNG session identifiers minted by [`mint_fresh_span03_session_id`].
pub const SPAN03_SESSION_ID_PREFIX: &str = "s03:";

/// Default socket read-slice timeout in milliseconds for non-blocking `poll_beat` polling.
pub const DEFAULT_SPAN03_POLL_TIMEOUT_MS: u64 = 50;

/// Hard upper ceiling in milliseconds applied to the effective post-handshake `poll_beat` socket
/// read timeout (`5 s`).
pub const MAX_SPAN03_POLL_TIMEOUT_MS: u64 = 5_000;

/// Hard upper ceiling in milliseconds accepted for [`ObserverSessionConfig::deadline_ms`] (`120 s`).
pub const MAX_SPAN03_DEADLINE_MS: u32 = 120_000;

/// Maximum non-terminal inbound WebSocket messages processed per `poll_beat` call.
const MAX_EVENTS_PER_POLL: usize = 64;

/// Maximum unacknowledged redacted frames buffered in-flight in the FIFO pending receipt queue.
const MAX_PENDING_FRAMES: usize = 64;

/// Maximum time in milliseconds spent draining a peer WebSocket `Close` echo during teardown.
const MAX_TEARDOWN_DRAIN_MS: u64 = 250;

/// Maximum time in milliseconds spent attempting a best-effort policy-violation `Close` (`1008`)
/// flush before poisoning the session.
const POLICY_CLOSE_FLUSH_BUDGET_MS: u64 = 50;

/// RFC 6455 Close `1008` reason emitted when an inbound frame violates the hard audio lock.
const AUDIO_FORBIDDEN_CLOSE_REASON: &str = "audio_forbidden";

/// RFC 6455 Close `1008` reason emitted when an inbound binary frame arrives while
/// `capabilities.supports_binary_ws_frames` is `false`.
const BINARY_UNSUPPORTED_CLOSE_REASON: &str = "binary_frames_unsupported";

/// Returns the default declared capability profile for a full-featured `span-03` streaming slot.
#[must_use]
pub const fn span03_default_capabilities() -> ProviderCapabilities {
    ProviderCapabilities {
        supports_noul: true,
        supports_choice: true,
        supports_score: true,
        supports_number: true,
        supports_box2d: true,
        supports_heatmap2d: true,
        supports_images: true,
        supports_number_with_assets: true,
        supports_streaming_ws: true,
        supports_binary_ws_frames: false,
        supports_reasoning_budget_ms: false,
        supports_disable_log_header: true,
        supports_token_logprobs: false,
        min_image_edge_px: MIN_EGRESS_EDGE_PX,
        max_image_edge_px: HARD_MAX_EGRESS_EDGE_PX,
        max_images_per_request: 1,
    }
}

/// Mints a fresh CSPRNG session identifier formatted as `s03:<32 lowercase hex>`.
///
/// Rejects underlying entropy errors and degenerate all-zero 128-bit output fail-closed.
///
/// # Errors
/// Returns [`ObserverTransportError::ProtocolError`] if `entropy` fails or emits all zeros.
pub fn mint_fresh_span03_session_id(
    entropy: &mut dyn EntropySource,
) -> Result<String, ObserverTransportError> {
    let mut raw = Zeroizing::new([0_u8; 16]);
    entropy
        .fill_bytes(&mut *raw)
        .map_err(|_| ObserverTransportError::ProtocolError {
            detail: "entropy source failed while minting span-03 session_id".to_owned(),
        })?;
    if *raw == [0_u8; 16] {
        return Err(ObserverTransportError::ProtocolError {
            detail: "refused degenerate all-zero entropy for span-03 session_id".to_owned(),
        });
    }
    let mut out = String::with_capacity(SPAN03_SESSION_ID_PREFIX.len() + 32);
    out.push_str(SPAN03_SESSION_ID_PREFIX);
    for byte in raw.iter() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Returns `true` when `payload` carries recognizable audio container or elementary-stream magic
/// bytes, delegating directly to [`verify_zero_audio_payload`] as the single source of truth.
///
/// Empty payloads return `false`. Baseline JPEG (`0xFF 0xD8`) is strictly disjoint from MPEG/ADTS
/// sync (`0xFF 0xE0..=0xFF`).
#[must_use]
pub fn has_forbidden_audio_magic(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    verify_zero_audio_payload(payload, None).is_err()
}

/// Non-pixel digest and timing metadata retained for the most recently pushed redacted frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Span03LastFrameMeta {
    /// Stable sensor identifier owning the frame.
    pub sensor_id: SensorId,
    /// Canonical SHA-256 digest of the unredacted retained source frame.
    pub source_frame_digest: ContentDigest,
    /// Canonical SHA-256 digest of the [`super::firewall::PreEgressRedactionReceipt`].
    pub redaction_receipt_digest: ContentDigest,
    /// Canonical digest of the active privacy `MaskBinding`.
    pub mask_binding_digest: ContentDigest,
    /// Canonical digest of manifest `egress_extra_mask_rects`.
    pub egress_extra_mask_digest: ContentDigest,
    /// Canonical digest of sensor `osd_ignore_rects`.
    pub osd_ignore_digest: ContentDigest,
    /// Encoded redacted JPEG width in pixels.
    pub width: u32,
    /// Encoded redacted JPEG height in pixels.
    pub height: u32,
    /// Authoritative camera `mask_epoch` verified on push.
    pub mask_epoch: u64,
    /// Conservative source capture interval (`earliest <= latest`).
    pub capture: CaptureInterval,
    /// Host monotonic capture timestamp for lag calculation.
    pub capture_monotonic_ns: TimestampNs,
    /// 1-based monotonic frame counter within the active `memory_epoch`.
    pub frame_seq: u64,
}

/// Read-only session anchor passed into [`Span03WireCodec::decode_inbound_beat`].
#[derive(Debug)]
pub struct Span03DecodeContext<'a> {
    /// Fresh CSPRNG session identifier scoped to `memory_epoch`.
    pub session_id: &'a str,
    /// Active monotonic observer memory epoch.
    pub memory_epoch: u64,
    /// Active monotonic question-contract epoch within this session.
    pub question_epoch: u64,
    /// Next expected 1-based beat sequence number within `(session_id, memory_epoch)`.
    pub next_beat_seq: u64,
    /// Immutable backend model, license, and execution-tier lineage.
    pub lineage: &'a ObserverLineage,
    /// Active validated question contract for this session.
    pub question_contract: &'a QuestionContract,
    /// Digest and timestamp metadata for the most recently submitted redacted frame, if any.
    pub last_frame: Option<&'a Span03LastFrameMeta>,
    /// Explicit clock basis governing frame capture intervals.
    pub clock_basis: ClockBasis,
    /// `true` iff the Respan logging/cache opt-out header was emitted during WebSocket upgrade.
    pub opt_out_requested: bool,
    /// Declared retention posture bound to emitted receipts.
    pub retention_class: ProviderRetentionClass,
}

/// Pluggable wire framing codec for [`RespanSpan03Driver`].
///
/// Implementations encode already-redacted egress frames and decode inbound server payloads into
/// candidate [`ObserverBeatReceipt`] records (which [`RespanSpan03Session`] subsequently re-validates
/// against `PROV-006`, all-false plane locks, `session_id`, `memory_epoch`, and active questions).
pub trait Span03WireCodec {
    /// Returns the static identifier describing this codec's wire protocol.
    fn protocol_id(&self) -> &'static str;

    /// Returns `true` when this codec is an intentionally sealed placeholder awaiting a published
    /// vendor protocol specification (causing `open_session` to return `WirePending` immediately
    /// without DNS lookups or sockets).
    fn is_wire_pending(&self) -> bool {
        false
    }

    /// Returns optional `Sec-WebSocket-Protocol` subprotocol tokens offered during HTTP upgrade.
    fn subprotocols(&self) -> &'static [&'static str] {
        &[]
    }

    /// Serializes the initial session bootstrap text frame transmitted immediately after upgrade.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if encoding fails or the wire protocol is pending.
    fn encode_session_init(
        &self,
        cfg: &ObserverSessionConfig,
        privacy_opt_out: &RespanPrivacyOptOut,
        text_only_audio_hard_off: bool,
    ) -> Result<String, ObserverTransportError>;

    /// Serializes one already-redacted egress frame as binary or UTF-8 wire bytes (controlled by
    /// [`Self::is_binary_frames`]).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if encoding fails or the wire protocol is pending.
    fn encode_frame(
        &self,
        frame: &RedactedEgressFrame,
        capture: CaptureInterval,
        capture_monotonic_ns: TimestampNs,
        memory_epoch: u64,
        question_epoch: u64,
    ) -> Result<Vec<u8>, ObserverTransportError>;

    /// Returns `true` if [`Self::encode_frame`] returns raw binary WebSocket payloads rather than
    /// UTF-8 text payloads.
    fn is_binary_frames(&self) -> bool {
        false
    }

    /// Serializes a hot question-contract update for `question_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if encoding fails or the wire protocol is pending.
    fn encode_question_update(
        &self,
        contract: &QuestionContract,
        question_epoch: u64,
    ) -> Result<String, ObserverTransportError>;

    /// Serializes a graceful teardown signal bound to `reason` and `memory_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if encoding fails or the wire protocol is pending.
    fn encode_teardown(
        &self,
        reason: ObserverResetReason,
        memory_epoch: u64,
    ) -> Result<String, ObserverTransportError>;

    /// Decodes one complete inbound WebSocket data payload into an optional candidate
    /// [`ObserverBeatReceipt`] (`Ok(None)` skips benign non-beat protocol acknowledgements).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] on malformed payloads or pending wire codecs.
    fn decode_inbound_beat(
        &self,
        payload: &[u8],
        ctx: &Span03DecodeContext<'_>,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError>;
}

/// Default fail-closed `span-03` wire codec awaiting publication of the finalized production
/// Respan `span-03` WebSocket protocol.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PendingProductionSpan03Codec;

impl PendingProductionSpan03Codec {
    const fn pending_err() -> ObserverTransportError {
        ObserverTransportError::WirePending {
            driver_id: SPAN03_DRIVER_ID,
        }
    }
}

impl Span03WireCodec for PendingProductionSpan03Codec {
    fn protocol_id(&self) -> &'static str {
        SPAN03_WIRE_STATUS_PENDING
    }

    fn is_wire_pending(&self) -> bool {
        true
    }

    fn encode_session_init(
        &self,
        _cfg: &ObserverSessionConfig,
        _privacy_opt_out: &RespanPrivacyOptOut,
        _text_only_audio_hard_off: bool,
    ) -> Result<String, ObserverTransportError> {
        Err(Self::pending_err())
    }

    fn encode_frame(
        &self,
        _frame: &RedactedEgressFrame,
        _capture: CaptureInterval,
        _capture_monotonic_ns: TimestampNs,
        _memory_epoch: u64,
        _question_epoch: u64,
    ) -> Result<Vec<u8>, ObserverTransportError> {
        Err(Self::pending_err())
    }

    fn encode_question_update(
        &self,
        _contract: &QuestionContract,
        _question_epoch: u64,
    ) -> Result<String, ObserverTransportError> {
        Err(Self::pending_err())
    }

    fn encode_teardown(
        &self,
        _reason: ObserverResetReason,
        _memory_epoch: u64,
    ) -> Result<String, ObserverTransportError> {
        Err(Self::pending_err())
    }

    fn decode_inbound_beat(
        &self,
        _payload: &[u8],
        _ctx: &Span03DecodeContext<'_>,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        Err(Self::pending_err())
    }
}

/// Authentication posture for [`RespanSpan03Driver`].
///
/// Bearer tokens are stored inside [`Zeroizing<String>`], compared in constant time, and redacted
/// unconditionally in `fmt::Debug`.
#[derive(Eq)]
pub enum Span03AuthMode {
    /// Sends `Authorization: Bearer <token>` on the HTTP/1.1 WebSocket upgrade request.
    Bearer {
        /// Secret bearer credential wiped on drop.
        token: Zeroizing<String>,
    },
    /// Unauthenticated owner-hosted ON-LAN sidecar connection (refused fail-closed on
    /// [`ObserverExecutionTier::ExternalCloudApi`] and `LocalPureRustFmpk`).
    NoneLocalLan,
}

impl Span03AuthMode {
    /// Wraps a zeroizing bearer token into [`Self::Bearer`].
    #[must_use]
    pub const fn bearer(token: Zeroizing<String>) -> Self {
        Self::Bearer { token }
    }
}

impl Clone for Span03AuthMode {
    fn clone(&self) -> Self {
        match self {
            Self::Bearer { token } => Self::Bearer {
                token: Zeroizing::new((**token).clone()),
            },
            Self::NoneLocalLan => Self::NoneLocalLan,
        }
    }
}

impl PartialEq for Span03AuthMode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bearer { token: a }, Self::Bearer { token: b }) => {
                constant_time_eq(a.as_bytes(), b.as_bytes())
            }
            (Self::NoneLocalLan, Self::NoneLocalLan) => true,
            _ => false,
        }
    }
}

impl fmt::Debug for Span03AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer { .. } => f.write_str("Bearer([REDACTED])"),
            Self::NoneLocalLan => f.write_str("NoneLocalLan"),
        }
    }
}

/// Transport, trust, privacy, and audio hard-off configuration for [`RespanSpan03Driver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RespanSpan03Config {
    /// Direct-only anti-SSRF DNS policy bound to the target execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Explicit TLS 1.3 X.509 trust policy (mandatory for `wss://` endpoints).
    pub tls_trust_policy: Option<TlsTrustPolicy>,
    /// Upgrade authentication mode (`NoneLocalLan` is refused on `ExternalCloudApi`).
    pub auth_mode: Span03AuthMode,
    /// Declared backend capability bits validated against active contracts and frame geometry.
    pub capabilities: ProviderCapabilities,
    /// Respan logging opt-out settings (`ephemeral_epoch_customer_id` must remain `None`).
    pub privacy_opt_out: RespanPrivacyOptOut,
    /// Global audio governance mode (must remain [`AudioMode::HardOff`]).
    pub audio_mode: AudioMode,
    /// Audio stage capability bits (`remote_transfer` must remain `false`).
    pub audio_stages: AudioStageCapabilities,
    /// Bounded RFC 6455 frame, message, fragment, and ping-flood limits.
    pub ws_limits: WsLimits,
    /// Explicit caller-supplied Unix timestamp in seconds for X.509 validity verification.
    pub now_unix_secs: i64,
    /// Explicit clock basis attached to decoded receipts via [`Span03DecodeContext`].
    pub clock_basis: ClockBasis,
    /// Socket read-slice timeout in milliseconds applied after handshake for `poll_beat`.
    pub poll_timeout_ms: u64,
    #[cfg(test)]
    pub(crate) extra_resolved_addrs: Option<Vec<SocketAddr>>,
    #[cfg(test)]
    pub(crate) loopback_test_addr: Option<SocketAddr>,
}

impl RespanSpan03Config {
    /// Builds a fail-closed default cloud configuration pinned to `AudioMode::HardOff`,
    /// `AudioStageCapabilities::all_off()`, direct-only cloud DNS policy, and logging opt-out.
    #[must_use]
    pub fn cloud_default(
        tls_trust_policy: TlsTrustPolicy,
        auth_mode: Span03AuthMode,
        now_unix_secs: i64,
    ) -> Self {
        Self {
            dns_policy: ObserverDnsPolicy::cloud_default(),
            tls_trust_policy: Some(tls_trust_policy),
            auth_mode,
            capabilities: span03_default_capabilities(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            audio_mode: AudioMode::HardOff,
            audio_stages: AudioStageCapabilities::all_off(),
            ws_limits: WsLimits::default(),
            now_unix_secs,
            clock_basis: ClockBasis::HostMonotonic,
            poll_timeout_ms: DEFAULT_SPAN03_POLL_TIMEOUT_MS,
            #[cfg(test)]
            extra_resolved_addrs: None,
            #[cfg(test)]
            loopback_test_addr: None,
        }
    }

    /// Test-only helper pinning the TCP destination to a loopback socket while retaining DNS SNI.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_loopback_test_addr(mut self, addr: SocketAddr) -> Self {
        self.loopback_test_addr = Some(addr);
        self
    }

    fn resolve_auth_header(
        &self,
        tier: ObserverExecutionTier,
    ) -> Result<Option<SecretHeader>, ObserverTransportError> {
        match &self.auth_mode {
            Span03AuthMode::Bearer { token } => Ok(Some(SecretHeader::bearer(token)?)),
            Span03AuthMode::NoneLocalLan => {
                if tier == ObserverExecutionTier::OwnerHostedLanSidecar {
                    Ok(None)
                } else {
                    Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail:
                            "NoneLocalLan authentication is forbidden outside OwnerHostedLanSidecar"
                                .to_owned(),
                    })
                }
            }
        }
    }
}

/// Stateful streaming Respan `span-03` WebSocket observer factory (`respan.span03.ws.v1`).
///
/// Defaults to [`PendingProductionSpan03Codec`], refusing [`Self::open_session`] with
/// [`ObserverTransportError::WirePending`] before any network activity occurs.
#[derive(Clone, Debug)]
pub struct RespanSpan03Driver<C: Span03WireCodec = PendingProductionSpan03Codec> {
    config: RespanSpan03Config,
    codec: C,
}

impl RespanSpan03Driver<PendingProductionSpan03Codec> {
    /// Creates the default production driver wired to [`PendingProductionSpan03Codec`].
    #[must_use]
    pub const fn production(config: RespanSpan03Config) -> Self {
        Self {
            config,
            codec: PendingProductionSpan03Codec,
        }
    }
}

impl<C: Span03WireCodec + Clone> RespanSpan03Driver<C> {
    /// Creates a `span-03` driver using an explicit pluggable [`Span03WireCodec`].
    #[must_use]
    pub const fn with_codec(config: RespanSpan03Config, codec: C) -> Self {
        Self { config, codec }
    }

    /// Borrows the active [`RespanSpan03Config`].
    #[must_use]
    pub const fn config(&self) -> &RespanSpan03Config {
        &self.config
    }

    /// Borrows the installed [`Span03WireCodec`].
    #[must_use]
    pub const fn codec(&self) -> &C {
        &self.codec
    }

    /// Returns `true` iff the installed codec is still awaiting a finalized wire protocol.
    #[must_use]
    pub fn is_wire_pending(&self) -> bool {
        self.codec.is_wire_pending()
    }

    /// Opens a fresh streaming WebSocket session scoped to `cfg.session_id` and `cfg.memory_epoch`,
    /// checking `cancel` cooperatively before socket creation and handshake steps.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed (never echoing credentials or pixel bytes).
    pub fn open_session_cancellable(
        &self,
        cfg: &ObserverSessionConfig,
        cancel: &dyn Fn() -> bool,
    ) -> Result<RespanSpan03Session<TcpStream, C>, ObserverTransportError> {
        check_audio_hard_off(self.config.audio_mode, &self.config.audio_stages)?;
        if self.codec.is_wire_pending() {
            return Err(ObserverTransportError::WirePending {
                driver_id: SPAN03_DRIVER_ID,
            });
        }
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "span-03 session open cancelled before endpoint validation".to_owned(),
            });
        }

        cfg.validate()?;
        self.config.capabilities.validate()?;
        if self.codec.is_binary_frames() && !self.config.capabilities.supports_binary_ws_frames {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "span-03 binary wire codec requires capabilities.supports_binary_ws_frames == true"
                    .to_owned(),
            });
        }
        self.config.dns_policy.validate_policy()?;
        self.config.privacy_opt_out.validate()?;
        if cfg.tier != self.config.dns_policy.tier {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "session config tier mismatches span-03 dns_policy tier".to_owned(),
            });
        }
        if self
            .config
            .privacy_opt_out
            .ephemeral_epoch_customer_id
            .is_some()
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 forbids customer_identifier inside X-Data-Respan-Params"
                    .to_owned(),
            });
        }
        if self.config.poll_timeout_ms == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 poll_timeout_ms must be > 0".to_owned(),
            });
        }
        if cfg.deadline_ms > MAX_SPAN03_DEADLINE_MS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 session deadline_ms must be <= 120000 ms".to_owned(),
            });
        }
        validate_contract_capabilities(&cfg.question_contract, &self.config.capabilities)?;

        let auth_header = self.config.resolve_auth_header(cfg.tier)?;
        let (effective_privacy, emit_opt_out, retention_class) = resolve_privacy_posture(
            cfg.allow_provider_logging,
            &self.config.privacy_opt_out,
            cfg.is_respan_gateway,
            self.config.capabilities.supports_disable_log_header,
            cfg.tier,
        );
        let respan_params_b64 = if emit_opt_out {
            let encoded = effective_privacy
                .encode_header_base64_if_applicable(true)?
                .ok_or_else(|| ObserverTransportError::InvalidInput {
                    detail: "failed to construct Respan disable_log opt-out header".to_owned(),
                })?;
            Some(encoded)
        } else {
            None
        };

        let endpoint = self
            .config
            .dns_policy
            .validate_endpoint(&cfg.endpoint_url)?;
        if !endpoint.is_websocket() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 endpoint scheme must be wss (or loopback-only ws)".to_owned(),
            });
        }
        if cfg.is_respan_gateway
            && (cfg.tier != ObserverExecutionTier::ExternalCloudApi || !endpoint.is_tls())
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "is_respan_gateway requires ObserverExecutionTier::ExternalCloudApi over wss:// TLS"
                    .to_owned(),
            });
        }
        if endpoint.is_tls() {
            validate_tls_trust(self.config.tls_trust_policy.as_ref())?;
        }
        let init_payload = self
            .codec
            .encode_session_init(cfg, &effective_privacy, true)?;

        let started = Instant::now();
        let total_deadline = Duration::from_millis(u64::from(cfg.deadline_ms));
        let connect_addrs = self.resolve_connect_addrs(&endpoint)?;
        let connect_budget = remaining_open_budget(started, total_deadline, "TCP connect")?;
        let (tcp, _peer_addr) = ObserverDnsPolicy::connect_validated_tcp_cancellable(
            &connect_addrs,
            connect_budget,
            cancel,
        )?;
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "span-03 session open cancelled before WebSocket handshake".to_owned(),
            });
        }
        let handshake_budget =
            remaining_open_budget(started, total_deadline, "WebSocket handshake")?;
        tcp.set_read_timeout(Some(handshake_budget))
            .and_then(|()| tcp.set_write_timeout(Some(handshake_budget)))
            .and_then(|()| tcp.set_nodelay(true))
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to configure span-03 TCP socket timeouts".to_owned(),
            })?;
        let timeout_socket = tcp.try_clone().ok();

        let mut custom_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ref hdr) = auth_header {
            let val = core::str::from_utf8(hdr.value_bytes()).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "bearer header value must be valid UTF-8 ASCII".to_owned(),
                }
            })?;
            custom_headers.push((hdr.name(), val));
        }
        if let Some(ref params_b64) = respan_params_b64 {
            custom_headers.push((SPAN03_RESPAN_PARAMS_HEADER, params_b64.as_str()));
        }

        let ws_result = if endpoint.is_tls() {
            let trust = validate_tls_trust(self.config.tls_trust_policy.as_ref())?;
            PureRustWsClient::connect_tls(
                tcp,
                endpoint.host(),
                endpoint.port(),
                endpoint.path_and_query(),
                &custom_headers,
                self.codec.subprotocols(),
                trust,
                self.config.now_unix_secs,
                self.config.ws_limits,
            )
        } else {
            PureRustWsClient::connect_loopback_plaintext(
                tcp,
                endpoint.host(),
                endpoint.port(),
                endpoint.path_and_query(),
                &custom_headers,
                self.codec.subprotocols(),
                self.config.dns_policy.allow_insecure_loopback_sidecar
                    && endpoint.is_plaintext_loopback(),
                self.config.ws_limits,
            )
        };
        drop(custom_headers);
        drop(auth_header);

        let mut ws = ws_result.map_err(|err| map_ws_error(err, cfg.is_respan_gateway))?;
        let init_budget = remaining_open_budget(started, total_deadline, "session init send")?;
        ws.transport_ref()
            .inner_stream()
            .set_write_timeout(Some(init_budget))
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to configure span-03 init write timeout".to_owned(),
            })?;
        send_text_with_deadline(&mut ws, &init_payload, init_budget)
            .map_err(|err| map_ws_error(err, cfg.is_respan_gateway))?;

        let poll_timeout = Duration::from_millis(self.config.poll_timeout_ms.clamp(
            1,
            u64::from(cfg.deadline_ms).min(MAX_SPAN03_POLL_TIMEOUT_MS),
        ));
        ws.transport_ref()
            .inner_stream()
            .set_read_timeout(Some(poll_timeout))
            .and_then(|()| {
                ws.transport_ref()
                    .inner_stream()
                    .set_write_timeout(Some(total_deadline))
            })
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to apply span-03 post-handshake socket timeouts".to_owned(),
            })?;

        Ok(RespanSpan03Session {
            ws: Some(ws),
            timeout_socket,
            codec: self.codec.clone(),
            session_id: cfg.session_id.clone(),
            memory_epoch: cfg.memory_epoch,
            question_epoch: 1,
            next_beat_seq: 1,
            frames_pushed: 0,
            lineage: cfg.lineage.clone(),
            question_contract: cfg.question_contract.clone(),
            capabilities: self.config.capabilities,
            audio_mode: self.config.audio_mode,
            audio_stages: self.config.audio_stages,
            clock_basis: self.config.clock_basis,
            is_respan_gateway: cfg.is_respan_gateway,
            opt_out_requested: emit_opt_out,
            retention_class,
            write_timeout: total_deadline,
            bound_sensor_id: None,
            pending_frames: VecDeque::new(),
            closed: false,
            fatal: false,
        })
    }

    fn resolve_connect_addrs(
        &self,
        endpoint: &ValidatedObserverEndpoint,
    ) -> Result<Vec<SocketAddr>, ObserverTransportError> {
        #[cfg(test)]
        if let Some(loopback) = self.config.loopback_test_addr {
            if let Some(ref raw) = self.config.extra_resolved_addrs {
                let _ = self
                    .config
                    .dns_policy
                    .filter_resolved_addrs(endpoint, raw)?;
            }
            if !loopback.ip().is_loopback() {
                return Err(ObserverTransportError::DnsBlocked {
                    detail: "loopback_test_addr override must target loopback".to_owned(),
                });
            }
            return Ok(vec![loopback]);
        }
        #[cfg(test)]
        if let Some(ref raw) = self.config.extra_resolved_addrs {
            return self.config.dns_policy.filter_resolved_addrs(endpoint, raw);
        }
        if let Some(ip) = endpoint.literal_ip() {
            return self
                .config
                .dns_policy
                .filter_resolved_addrs(endpoint, &[SocketAddr::new(ip, endpoint.port())]);
        }
        let raw: Vec<SocketAddr> = (endpoint.host(), endpoint.port())
            .to_socket_addrs()
            .map_err(|err| ObserverTransportError::DnsBlocked {
                detail: format!("DNS resolution failed ({:?})", err.kind()),
            })?
            .collect();
        self.config.dns_policy.filter_resolved_addrs(endpoint, &raw)
    }
}

impl<C: Span03WireCodec + Clone> StreamingSemanticObserver for RespanSpan03Driver<C> {
    type Session = RespanSpan03Session<TcpStream, C>;

    fn driver_id(&self) -> &str {
        SPAN03_DRIVER_ID
    }

    fn capabilities(&self) -> &ProviderCapabilities {
        &self.config.capabilities
    }

    fn open_session(
        &self,
        cfg: &ObserverSessionConfig,
    ) -> Result<Self::Session, ObserverTransportError> {
        self.open_session_cancellable(cfg, &|| false)
    }
}

/// Active stateful `span-03` WebSocket observer session bound to one `(session_id, memory_epoch)`.
///
/// Retains **zero** resumption tokens or raw pixel buffers; [`ObserverStreamSession::teardown`]
/// sends best-effort close signalling, queues TLS `close_notify`, drops the underlying socket, and
/// clears [`Span03LastFrameMeta`] idempotently.
pub struct RespanSpan03Session<S: Read + Write, C: Span03WireCodec> {
    ws: Option<PureRustWsClient<S>>,
    timeout_socket: Option<TcpStream>,
    codec: C,
    session_id: String,
    memory_epoch: u64,
    question_epoch: u64,
    next_beat_seq: u64,
    frames_pushed: u64,
    lineage: ObserverLineage,
    question_contract: QuestionContract,
    capabilities: ProviderCapabilities,
    audio_mode: AudioMode,
    audio_stages: AudioStageCapabilities,
    clock_basis: ClockBasis,
    is_respan_gateway: bool,
    opt_out_requested: bool,
    retention_class: ProviderRetentionClass,
    write_timeout: Duration,
    bound_sensor_id: Option<SensorId>,
    pending_frames: VecDeque<Span03LastFrameMeta>,
    closed: bool,
    fatal: bool,
}

impl<S: Read + Write, C: Span03WireCodec> fmt::Debug for RespanSpan03Session<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RespanSpan03Session")
            .field("protocol_id", &self.codec.protocol_id())
            .field("session_id", &self.session_id)
            .field("memory_epoch", &self.memory_epoch)
            .field("question_epoch", &self.question_epoch)
            .field("next_beat_seq", &self.next_beat_seq)
            .field("frames_pushed", &self.frames_pushed)
            .field("pending_frames_len", &self.pending_frames.len())
            .field("opt_out_requested", &self.opt_out_requested)
            .field("closed", &self.closed)
            .field("fatal", &self.fatal)
            .finish()
    }
}

impl<S: Read + Write, C: Span03WireCodec> RespanSpan03Session<S, C> {
    /// Returns the active monotonic `question_epoch` within this session.
    #[must_use]
    pub const fn question_epoch(&self) -> u64 {
        self.question_epoch
    }

    /// Returns `true` once this session has been closed cleanly or torn down.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns `true` once a fatal transport, protocol, audio, or receipt error poisoned this
    /// session.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        self.fatal
    }

    /// Borrows metadata for the most recently pushed unacknowledged redacted frame (cleared once
    /// acknowledged, poisoned, or torn down).
    #[must_use]
    pub fn last_frame_meta(&self) -> Option<&Span03LastFrameMeta> {
        self.pending_frames.back()
    }

    /// Clones the underlying TCP socket handle, if backed by TCP and still open, so a
    /// supervisor mask-epoch barrier can invoke `TcpStream::shutdown(Shutdown::Both)` to
    /// unblock in-flight I/O during immediate privacy teardown.
    #[must_use]
    pub fn clone_abort_socket(&self) -> Option<TcpStream> {
        if self.closed || self.fatal || self.ws.is_none() {
            return None;
        }
        self.timeout_socket
            .as_ref()
            .and_then(|s| s.try_clone().ok())
    }

    fn require_open(&self) -> Result<(), ObserverTransportError> {
        if self.closed {
            return Err(ObserverTransportError::Io {
                kind: io::ErrorKind::NotConnected,
                detail: "span-03 session is already closed".to_owned(),
            });
        }
        if self.fatal || self.ws.is_none() {
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 session poisoned by prior fatal error".to_owned(),
            });
        }
        Ok(())
    }

    fn poison(&mut self) {
        self.fatal = true;
        self.pending_frames.clear();
        self.ws = None;
        self.timeout_socket = None;
    }

    fn close_policy_and_poison(&mut self, reason: &str) {
        if let Some(ws) = self.ws.as_mut() {
            let budget = Duration::from_millis(
                ws.limits()
                    .close_drain_timeout_ms
                    .clamp(1, POLICY_CLOSE_FLUSH_BUDGET_MS),
            );
            let started = Instant::now();
            let rem = remaining_drain_timeout(started, budget);
            apply_socket_timeout(self.timeout_socket.as_ref(), rem);
            if ws.send_close(Some(1008), reason).is_ok() {
                let rem = remaining_drain_timeout(started, budget);
                apply_socket_timeout(self.timeout_socket.as_ref(), rem);
                let _ = flush_with_deadline(ws, rem);
            }
        }
        self.poison();
    }

    fn decode_and_verify_receipt(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        let decode_res = {
            let ctx = Span03DecodeContext {
                session_id: &self.session_id,
                memory_epoch: self.memory_epoch,
                question_epoch: self.question_epoch,
                next_beat_seq: self.next_beat_seq,
                lineage: &self.lineage,
                question_contract: &self.question_contract,
                last_frame: self.pending_frames.front(),
                clock_basis: self.clock_basis,
                opt_out_requested: self.opt_out_requested,
                retention_class: self.retention_class,
            };
            self.codec.decode_inbound_beat(payload, &ctx)
        };
        let maybe_receipt = match decode_res {
            Ok(maybe) => maybe,
            Err(err) => {
                self.poison();
                return Err(err);
            }
        };
        let Some(receipt) = maybe_receipt else {
            return Ok(None);
        };
        let Some(expected_frame) = self.pending_frames.front() else {
            self.poison();
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 received unsolicited beat receipt with no pending frame"
                    .to_owned(),
            });
        };
        let verify_res = verify_streaming_receipt(
            &receipt,
            &ReceiptExpectations {
                session_id: &self.session_id,
                memory_epoch: self.memory_epoch,
                question_epoch: self.question_epoch,
                beat_seq: self.next_beat_seq,
                frame: expected_frame,
                active_contract: &self.question_contract,
            },
        );
        if let Err(err) = verify_res {
            self.poison();
            return Err(err);
        }
        let _ = self.pending_frames.pop_front();
        self.next_beat_seq = self.next_beat_seq.saturating_add(1);
        Ok(Some(receipt))
    }
}

impl<S: Read + Write, C: Span03WireCodec> ObserverStreamSession for RespanSpan03Session<S, C> {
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
        self.require_open()?;
        check_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        let is_binary = self.codec.is_binary_frames();
        if is_binary && !self.capabilities.supports_binary_ws_frames {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "span-03 binary wire codec requires capabilities.supports_binary_ws_frames == true"
                    .to_owned(),
            });
        }
        if capture.earliest > capture.latest {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 frame capture interval is inverted".to_owned(),
            });
        }
        let r = frame.receipt();
        r.validate()?;
        if let Some(ref bound_sensor) = self.bound_sensor_id
            && *bound_sensor != r.sensor_id
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "span-03 session is pinned to a single sensor_id".to_owned(),
            });
        }
        if self.pending_frames.len() >= MAX_PENDING_FRAMES {
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 pending in-flight frame queue reached MAX_PENDING_FRAMES (64)"
                    .to_owned(),
            });
        }
        if frame.mask_epoch() != expected_mask_epoch {
            return Err(ObserverTransportError::MaskEpochStale {
                expected: expected_mask_epoch,
                observed: frame.mask_epoch(),
            });
        }
        let min_edge = frame.width().min(frame.height());
        let max_edge = frame.width().max(frame.height());
        if !self.capabilities.supports_images
            || min_edge < self.capabilities.min_image_edge_px
            || max_edge > self.capabilities.max_image_edge_px
        {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "redacted frame dimensions violate span-03 capability bounds".to_owned(),
            });
        }
        let jpeg = frame.encoded_jpeg_bytes();
        assert_no_metadata_markers(jpeg)?;
        verify_zero_audio_payload(jpeg, Some("image/jpeg"))?;

        let wire_payload = Zeroizing::new(self.codec.encode_frame(
            frame,
            capture,
            capture_monotonic_ns,
            self.memory_epoch,
            self.question_epoch,
        )?);
        if is_binary {
            verify_outbound_binary_payload(wire_payload.as_slice(), jpeg)?;
        }
        let timeout = self.write_timeout;
        let is_gateway = self.is_respan_gateway;
        let send_res = if let Some(ws) = self.ws.as_mut() {
            if is_binary {
                send_binary_with_deadline(ws, wire_payload.as_slice(), timeout)
            } else {
                let text = core::str::from_utf8(wire_payload.as_slice()).map_err(|_| {
                    ObserverTransportError::ProtocolError {
                        detail: "span-03 text codec emitted non-UTF-8 frame payload".to_owned(),
                    }
                })?;
                send_text_with_deadline(ws, text, timeout)
            }
        } else {
            self.poison();
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 socket unexpectedly absent".to_owned(),
            });
        };
        if let Err(err) = send_res {
            self.poison();
            return Err(map_ws_error(err, is_gateway));
        }

        if self.bound_sensor_id.is_none() {
            self.bound_sensor_id = Some(r.sensor_id.clone());
        }
        self.frames_pushed = self.frames_pushed.saturating_add(1);
        self.pending_frames.push_back(Span03LastFrameMeta {
            sensor_id: r.sensor_id.clone(),
            source_frame_digest: r.source_frame_digest,
            redaction_receipt_digest: r.receipt_digest(),
            mask_binding_digest: r.mask_binding_digest,
            egress_extra_mask_digest: r.egress_extra_mask_digest,
            osd_ignore_digest: r.osd_ignore_digest,
            width: frame.width(),
            height: frame.height(),
            mask_epoch: frame.mask_epoch(),
            capture,
            capture_monotonic_ns,
            frame_seq: self.frames_pushed,
        });
        Ok(())
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        if self.closed {
            return Ok(None);
        }
        self.require_open()?;
        check_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        for _ in 0..MAX_EVENTS_PER_POLL {
            let polled = match self.ws.as_mut() {
                Some(ws) => ws.poll_message(),
                None => return Ok(None),
            };
            match polled {
                Ok(None) => return Ok(None),
                Ok(Some(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                Ok(Some(WsMessage::Close { code, .. })) => {
                    self.closed = true;
                    self.pending_frames.clear();
                    self.ws = None;
                    self.timeout_socket = None;
                    return map_close_code(code);
                }
                Ok(Some(WsMessage::Binary(mut payload))) => {
                    let is_audio = has_forbidden_audio_magic(&payload);
                    if !self.capabilities.supports_binary_ws_frames {
                        payload.zeroize();
                        let reason = if is_audio {
                            AUDIO_FORBIDDEN_CLOSE_REASON
                        } else {
                            BINARY_UNSUPPORTED_CLOSE_REASON
                        };
                        self.close_policy_and_poison(reason);
                        return Err(if is_audio {
                            audio_forbidden_error()
                        } else {
                            ObserverTransportError::CapabilityUnsupported {
                                detail: "inbound binary WebSocket frame rejected because supports_binary_ws_frames is false"
                                    .to_owned(),
                            }
                        });
                    }
                    if is_audio {
                        payload.zeroize();
                        self.close_policy_and_poison(AUDIO_FORBIDDEN_CLOSE_REASON);
                        return Err(audio_forbidden_error());
                    }
                    let decoded = self.decode_and_verify_receipt(&payload);
                    payload.zeroize();
                    if let Some(receipt) = decoded? {
                        return Ok(Some(receipt));
                    }
                }
                Ok(Some(WsMessage::Text(mut text))) => {
                    let max_json_bytes = self
                        .ws
                        .as_ref()
                        .map_or(0, |ws| ws.limits().max_message_bytes);
                    let has_forbidden_audio =
                        match parse_json_bounded(text.as_bytes(), max_json_bytes) {
                            Ok(mut val) => {
                                let hit = contains_forbidden_audio_json(&val);
                                zeroize_json_val(&mut val);
                                drop(val);
                                hit || contains_ascii_case_insensitive(&text, b"data:audio/")
                            }
                            Err(_) => contains_ascii_case_insensitive(&text, b"data:audio/"),
                        };
                    if has_forbidden_audio {
                        text.zeroize();
                        self.close_policy_and_poison(AUDIO_FORBIDDEN_CLOSE_REASON);
                        return Err(audio_forbidden_error());
                    }
                    let decoded = self.decode_and_verify_receipt(text.as_bytes());
                    text.zeroize();
                    if let Some(receipt) = decoded? {
                        return Ok(Some(receipt));
                    }
                }
                Err(err) if err.is_would_block_or_timeout() => return Ok(None),
                Err(err) => {
                    let is_gateway = self.is_respan_gateway;
                    self.poison();
                    return Err(map_ws_error(err, is_gateway));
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
        self.require_open()?;
        check_audio_hard_off(self.audio_mode, &self.audio_stages)?;
        contract.validate()?;
        if question_epoch <= self.question_epoch {
            return Err(ObserverTransportError::InvalidInput {
                detail: "span-03 question_epoch must strictly advance".to_owned(),
            });
        }
        validate_contract_capabilities(contract, &self.capabilities)?;
        let payload = self
            .codec
            .encode_question_update(contract, question_epoch)?;
        let timeout = self.write_timeout;
        let is_gateway = self.is_respan_gateway;
        let Some(ws) = self.ws.as_mut() else {
            self.poison();
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 socket unexpectedly absent".to_owned(),
            });
        };
        if let Err(err) = send_text_with_deadline(ws, &payload, timeout) {
            self.poison();
            return Err(map_ws_error(err, is_gateway));
        }
        self.question_contract = contract.clone();
        self.question_epoch = question_epoch;
        Ok(())
    }

    fn teardown(&mut self, reason: ObserverResetReason) -> Result<(), ObserverTransportError> {
        if self.closed {
            self.pending_frames.clear();
            self.ws = None;
            self.timeout_socket = None;
            return Ok(());
        }
        self.closed = true;
        self.pending_frames.clear();
        let Some(mut ws) = self.ws.take() else {
            self.timeout_socket = None;
            return Ok(());
        };
        let timeout_socket = self.timeout_socket.take();
        if self.fatal {
            drop(ws);
            drop(timeout_socket);
            return Ok(());
        }
        let drain_budget = Duration::from_millis(
            ws.limits()
                .close_drain_timeout_ms
                .clamp(1, MAX_TEARDOWN_DRAIN_MS),
        );
        let started = Instant::now();
        let rem = remaining_drain_timeout(started, drain_budget);
        apply_socket_timeout(timeout_socket.as_ref(), rem);
        if let Ok(teardown_msg) = self.codec.encode_teardown(reason, self.memory_epoch) {
            let _ = send_text_with_deadline(&mut ws, &teardown_msg, rem);
        }
        let rem = remaining_drain_timeout(started, drain_budget);
        apply_socket_timeout(timeout_socket.as_ref(), rem);
        let close_res = send_close_with_deadline(&mut ws, rem);
        if close_res.is_ok() {
            while !ws.close_received() && started.elapsed() < drain_budget {
                let rem = remaining_drain_timeout(started, drain_budget);
                apply_socket_timeout(timeout_socket.as_ref(), rem);
                match ws.poll_message() {
                    Ok(Some(WsMessage::Close { .. })) => break,
                    Ok(Some(_)) => continue,
                    Ok(None) if ws.close_received() => break,
                    Ok(None) => {
                        std::thread::yield_now();
                        continue;
                    }
                    Err(_) => break,
                }
            }
            let rem = remaining_drain_timeout(started, drain_budget);
            apply_socket_timeout(timeout_socket.as_ref(), rem);
            let _ = ws.queue_tls_close_notify();
            let _ = flush_with_deadline(&mut ws, rem);
        }
        drop(ws);
        drop(timeout_socket);
        close_res.map_err(|err| map_ws_error(err, self.is_respan_gateway))
    }
}

fn resolve_privacy_posture(
    session_allow_logging: bool,
    driver_privacy: &RespanPrivacyOptOut,
    is_respan_gateway: bool,
    supports_disable_log_header: bool,
    tier: ObserverExecutionTier,
) -> (RespanPrivacyOptOut, bool, ProviderRetentionClass) {
    let effective_allow_logging = session_allow_logging && driver_privacy.allow_provider_logging;
    let emit_opt_out = is_respan_gateway && supports_disable_log_header && !effective_allow_logging;
    let effective_privacy = RespanPrivacyOptOut {
        allow_provider_logging: effective_allow_logging,
        ephemeral_epoch_customer_id: None,
        contractual_zdr: driver_privacy.contractual_zdr,
    };
    let retention_class = effective_privacy.retention_class(tier, emit_opt_out);
    (effective_privacy, emit_opt_out, retention_class)
}

fn remaining_open_budget(
    started: Instant,
    total_deadline: Duration,
    stage: &'static str,
) -> Result<Duration, ObserverTransportError> {
    let elapsed = started.elapsed();
    if elapsed >= total_deadline {
        return Err(ObserverTransportError::Timeout {
            detail: format!("span-03 session open deadline expired before {stage}"),
        });
    }
    Ok(total_deadline
        .saturating_sub(elapsed)
        .max(Duration::from_millis(1)))
}

fn remaining_drain_timeout(started: Instant, budget: Duration) -> Duration {
    budget
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(1))
}

fn apply_socket_timeout(socket: Option<&TcpStream>, timeout: Duration) {
    if let Some(sock) = socket {
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn verify_outbound_binary_payload(
    wire_payload: &[u8],
    validated_jpeg: &[u8],
) -> Result<(), ObserverTransportError> {
    if let Some(start) = find_subslice(wire_payload, validated_jpeg) {
        let prefix = &wire_payload[..start];
        let suffix = &wire_payload[start.saturating_add(validated_jpeg.len())..];
        if !prefix.is_empty() {
            verify_zero_audio_payload(prefix, None)?;
        }
        if !suffix.is_empty() {
            verify_zero_audio_payload(suffix, None)?;
        }
        Ok(())
    } else {
        verify_zero_audio_payload(wire_payload, None)
    }
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn audio_forbidden_error() -> ObserverTransportError {
    ObserverTransportError::EgressDenied {
        zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
        detail: format!(
            "{ERR_OBSERVER_AUDIO_FORBIDDEN_001}: audio egress or inbound audio payload forbidden on span-03"
        ),
    }
}

fn check_audio_hard_off(
    mode: AudioMode,
    stages: &AudioStageCapabilities,
) -> Result<(), ObserverTransportError> {
    assert_audio_egress_hard_off(mode, stages).map_err(|_| audio_forbidden_error())
}

fn validate_tls_trust(
    trust: Option<&TlsTrustPolicy>,
) -> Result<&TlsTrustPolicy, ObserverTransportError> {
    let Some(policy) = trust else {
        return Err(ObserverTransportError::InvalidInput {
            detail: "wss:// span-03 endpoint requires an explicit TlsTrustPolicy".to_owned(),
        });
    };
    if policy.trusted_ca_certs_der.is_empty() && policy.pinned_leaf_spki_sha256.is_empty() {
        return Err(ObserverTransportError::InvalidInput {
            detail: "TlsTrustPolicy must specify at least one CA certificate or SPKI pin"
                .to_owned(),
        });
    }
    Ok(policy)
}

fn validate_contract_capabilities(
    contract: &QuestionContract,
    caps: &ProviderCapabilities,
) -> Result<(), ObserverTransportError> {
    for q in &contract.questions {
        if !caps.supports_question_spec(&q.spec) {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "span-03 capability profile does not support question spec variant"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

struct ReceiptExpectations<'a> {
    session_id: &'a str,
    memory_epoch: u64,
    question_epoch: u64,
    beat_seq: u64,
    frame: &'a Span03LastFrameMeta,
    active_contract: &'a QuestionContract,
}

fn verify_answer_matches_spec(
    question: &BoundQuestion,
    value: &ObserverAnswerValue,
) -> Result<(), ObserverTransportError> {
    let matches_variant = match (&question.spec, value) {
        (_, ObserverAnswerValue::Abstained { .. }) => {
            if !question.allow_abstain {
                return Err(ObserverTransportError::ProtocolError {
                    detail:
                        "span-03 beat receipt abstained on a question with allow_abstain == false"
                            .to_owned(),
                });
            }
            true
        }
        (QuestionSpec::Noul { .. }, ObserverAnswerValue::Noul { .. })
        | (QuestionSpec::Choice { .. }, ObserverAnswerValue::Choice { .. })
        | (QuestionSpec::Score { .. }, ObserverAnswerValue::Score { .. })
        | (QuestionSpec::Number { .. }, ObserverAnswerValue::Number { .. })
        | (QuestionSpec::Box2d { .. }, ObserverAnswerValue::Boxes2d { .. })
        | (QuestionSpec::Heatmap2d { .. }, ObserverAnswerValue::Heatmap2d(_)) => true,
        _ => false,
    };
    if !matches_variant {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt answer variant mismatches QuestionSpec".to_owned(),
        });
    }
    Ok(())
}

fn verify_streaming_receipt(
    receipt: &ObserverBeatReceipt,
    expected: &ReceiptExpectations<'_>,
) -> Result<(), ObserverTransportError> {
    receipt.validate()?;
    if receipt.provenance != ProvenanceClass::VendorClaimed {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt must carry VendorClaimed (PROV-006) provenance"
                .to_owned(),
        });
    }
    if !receipt.plane_locks.is_all_locked() {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt must keep all ObserverPlaneLocks false".to_owned(),
        });
    }
    if receipt.session_id != expected.session_id || receipt.memory_epoch != expected.memory_epoch {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt session_id or memory_epoch mismatch".to_owned(),
        });
    }
    if receipt.beat_seq != expected.beat_seq {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt beat_seq mismatch".to_owned(),
        });
    }
    if receipt.question_epoch != expected.question_epoch {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt question_epoch mismatch".to_owned(),
        });
    }
    if receipt.question_contract_digest != expected.active_contract.contract_digest() {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt question_contract_digest mismatch".to_owned(),
        });
    }
    if receipt.sensor_id != expected.frame.sensor_id {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt sensor_id mismatch".to_owned(),
        });
    }
    if receipt.source_frame_digest != expected.frame.source_frame_digest
        || receipt.redaction_receipt_digest != expected.frame.redaction_receipt_digest
        || receipt.mask_binding_digest != expected.frame.mask_binding_digest
        || receipt.egress_extra_mask_digest != expected.frame.egress_extra_mask_digest
        || receipt.osd_ignore_digest != expected.frame.osd_ignore_digest
    {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt custody or privacy-mask digest mismatch".to_owned(),
        });
    }
    let mut seen_ids = BTreeSet::new();
    for answer in &receipt.answers {
        if !seen_ids.insert(answer.question_id.as_str()) {
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 beat receipt contains duplicate question_id".to_owned(),
            });
        }
        let Some(question) = expected
            .active_contract
            .questions
            .iter()
            .find(|q| q.question_id == answer.question_id)
        else {
            return Err(ObserverTransportError::ProtocolError {
                detail: "span-03 beat receipt references unknown question_id".to_owned(),
            });
        };
        verify_answer_matches_spec(question, &answer.value)?;
    }
    if seen_ids.len() != expected.active_contract.questions.len()
        || expected
            .active_contract
            .questions
            .iter()
            .any(|q| !seen_ids.contains(q.question_id.as_str()))
    {
        return Err(ObserverTransportError::ProtocolError {
            detail: "span-03 beat receipt omitted one or more active contract questions".to_owned(),
        });
    }
    Ok(())
}

fn map_close_code(
    code: Option<u16>,
) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
    match code {
        None | Some(1000 | 1001) => Ok(None),
        Some(1008) => Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: "span-03 peer closed session with policy violation (1008)".to_owned(),
        }),
        Some(1011) => Err(ObserverTransportError::ServerError {
            status: 500,
            detail: "span-03 peer closed session with internal error (1011)".to_owned(),
        }),
        Some(1013) => Err(ObserverTransportError::RateLimited {
            retry_after_secs: None,
        }),
        Some(other) => Err(ObserverTransportError::ProtocolError {
            detail: format!("span-03 peer closed WebSocket unexpectedly (code {other})"),
        }),
    }
}

fn map_ws_error(err: WsError, is_respan_gateway: bool) -> ObserverTransportError {
    match err {
        WsError::AudioEgressForbidden => audio_forbidden_error(),
        WsError::InsecurePlaintextRefused(reason) => ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!("plaintext WebSocket refused: {reason}"),
        },
        WsError::InvalidRequest(reason) => ObserverTransportError::InvalidInput {
            detail: format!("invalid WebSocket request: {reason}"),
        },
        WsError::SecretInEndpoint(reason) => ObserverTransportError::InvalidInput {
            detail: format!("WebSocket endpoint rejected: {reason}"),
        },
        WsError::HandshakeRejected {
            status: Some(401), ..
        } => {
            if is_respan_gateway {
                ObserverTransportError::UpstreamAuthRejected {
                    detail: "Respan gateway WebSocket upgrade returned HTTP 401 (upstream auth)"
                        .to_owned(),
                }
            } else {
                ObserverTransportError::AuthRejected {
                    detail: "WebSocket upgrade returned HTTP 401".to_owned(),
                }
            }
        }
        WsError::HandshakeRejected {
            status: Some(402), ..
        } => ObserverTransportError::CreditsExhausted {
            detail: "WebSocket upgrade returned HTTP 402 (credits exhausted)".to_owned(),
        },
        WsError::HandshakeRejected {
            status: Some(403), ..
        } => ObserverTransportError::AuthRejected {
            detail: "WebSocket upgrade returned HTTP 403 (forbidden)".to_owned(),
        },
        WsError::HandshakeRejected {
            status: Some(400), ..
        } => ObserverTransportError::CapabilityUnsupported {
            detail: "WebSocket upgrade returned HTTP 400 (unsupported capability)".to_owned(),
        },
        WsError::HandshakeRejected {
            status: Some(429), ..
        } => ObserverTransportError::RateLimited {
            retry_after_secs: None,
        },
        WsError::HandshakeRejected {
            status: Some(408 | 504),
            ..
        } => ObserverTransportError::Timeout {
            detail: "WebSocket upgrade timed out at gateway".to_owned(),
        },
        WsError::HandshakeRejected {
            status: Some(status @ 500..=599),
            ..
        } => ObserverTransportError::ServerError {
            status,
            detail: format!("WebSocket upgrade failed with HTTP {status}"),
        },
        WsError::HandshakeRejected { status, reason } => ObserverTransportError::ProtocolError {
            detail: match status {
                Some(code) => format!("WebSocket upgrade rejected (HTTP {code}): {reason}"),
                None => format!("WebSocket upgrade rejected: {reason}"),
            },
        },
        WsError::Protocol { close_code, reason } => ObserverTransportError::ProtocolError {
            detail: format!("WebSocket protocol error ({close_code}): {reason}"),
        },
        WsError::UnsupportedAlpn => ObserverTransportError::ProtocolError {
            detail: "TLS 1.3 negotiated unsupported ALPN protocol".to_owned(),
        },
        WsError::Tls(tls_err) => {
            if tls_err.is_timeout() {
                ObserverTransportError::Timeout {
                    detail: "span-03 TLS 1.3 operation timed out".to_owned(),
                }
            } else {
                ObserverTransportError::ProtocolError {
                    detail: format!("span-03 TLS 1.3 error: {}", tls_err.error_code_or_label()),
                }
            }
        }
        WsError::Io(io_err) => {
            if matches!(io_err.kind(), io::ErrorKind::TimedOut) {
                ObserverTransportError::Timeout {
                    detail: "span-03 WebSocket I/O timed out".to_owned(),
                }
            } else {
                ObserverTransportError::Io {
                    kind: io_err.kind(),
                    detail: "span-03 WebSocket transport I/O failed".to_owned(),
                }
            }
        }
        WsError::EntropyFailed(reason) => ObserverTransportError::ProtocolError {
            detail: format!("span-03 entropy failure: {reason}"),
        },
        WsError::ConnectionFatal | WsError::CloseAlreadySent => {
            ObserverTransportError::ProtocolError {
                detail: "span-03 WebSocket stream is closed or fatal".to_owned(),
            }
        }
    }
}

trait TlsErrLabel {
    fn error_code_or_label(&self) -> &'static str;
}

impl TlsErrLabel for crate::notify::tls13::Tls13Error {
    fn error_code_or_label(&self) -> &'static str {
        match self.cert_error_code() {
            Some(code) => code,
            None => "tls13_transport_failure",
        }
    }
}

fn send_text_with_deadline<S: Read + Write>(
    ws: &mut PureRustWsClient<S>,
    text: &str,
    timeout: Duration,
) -> Result<(), WsError> {
    ws.send_text(text)?;
    flush_with_deadline(ws, timeout)
}

fn send_binary_with_deadline<S: Read + Write>(
    ws: &mut PureRustWsClient<S>,
    data: &[u8],
    timeout: Duration,
) -> Result<(), WsError> {
    ws.send_binary(data)?;
    flush_with_deadline(ws, timeout)
}

fn send_close_with_deadline<S: Read + Write>(
    ws: &mut PureRustWsClient<S>,
    timeout: Duration,
) -> Result<(), WsError> {
    ws.send_close(Some(1000), "")?;
    flush_with_deadline(ws, timeout)
}

fn flush_with_deadline<S: Read + Write>(
    ws: &mut PureRustWsClient<S>,
    timeout: Duration,
) -> Result<(), WsError> {
    let deadline = Instant::now() + timeout;
    while ws.pending_write_bytes() > 0 || ws.has_pending_flush() {
        match ws.flush() {
            Ok(()) if ws.pending_write_bytes() == 0 && !ws.has_pending_flush() => return Ok(()),
            Ok(()) => {
                if Instant::now() >= deadline {
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out flushing outbound WebSocket bytes",
                    )));
                }
                std::thread::yield_now();
            }
            Err(err)
                if err.is_would_block_or_timeout()
                    || matches!(&err, WsError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted) =>
            {
                if Instant::now() >= deadline {
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out flushing outbound WebSocket bytes",
                    )));
                }
                std::thread::yield_now();
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    use fss_core::KnowledgeState;
    use fss_core::semantic_observer::{
        BoundAnswer, HeightProjectionModel, HypothesisTargetProjection, ObserverPlaneLocks,
        TemporalSupportClass,
    };
    use fss_vault::{LabEntropy, SecretError};

    use crate::net::websocket::compute_websocket_accept;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct AllZeroEntropy;

    impl EntropySource for AllZeroEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), SecretError> {
            dest.fill(0);
            Ok(())
        }
    }

    fn sample_session_config(
        endpoint_url: String,
        tier: ObserverExecutionTier,
    ) -> TestResult<ObserverSessionConfig> {
        Ok(ObserverSessionConfig {
            provider_id: "respan".to_owned(),
            endpoint_url,
            tier,
            lineage: ObserverLineage {
                tier,
                provider_id: "respan".to_owned(),
                requested_model: "span-03-2026-12".to_owned(),
                resolved_model: "span-03-2026-12".to_owned(),
                model_family: "span".to_owned(),
                backbone_family: "gemma4".to_owned(),
                training_lineage: "respan-span-v3".to_owned(),
                preprocess_id: "preproc:512q72".to_owned(),
                license_id: "Commercial-API-ToS".to_owned(),
                license_approved: true,
                commercial_use_allowed: true,
                terms_digest: ContentDigest::sha256(b"terms-v1"),
                unpinned_lab_alias: false,
            },
            question_contract: QuestionContract {
                contract_id: "qc:span03-unit:v1".to_owned(),
                version: 1,
                questions: vec![BoundQuestion {
                    question_id: "q_person".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is a person visible near the entryway?".to_owned(),
                        true_criteria: "A person is clearly visible.".to_owned(),
                        false_criteria: "No person is visible.".to_owned(),
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NoulYes,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: true,
                    calibration_key: None,
                }],
            },
            session_id: "s03:0123456789abcdef0123456789abcdef".to_owned(),
            memory_epoch: 1,
            allow_provider_logging: false,
            deadline_ms: 2_000,
            is_respan_gateway: true,
        })
    }

    #[test]
    fn production_driver_returns_wire_pending_with_zero_wire_traffic() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let mut cfg = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::NoneLocalLan,
            1_796_791_610,
        );
        cfg.dns_policy = ObserverDnsPolicy::lan_sidecar_default();
        let driver = RespanSpan03Driver::production(cfg);
        assert!(driver.is_wire_pending());
        assert_eq!(driver.driver_id(), SPAN03_DRIVER_ID);
        assert_eq!(driver.codec().protocol_id(), SPAN03_WIRE_STATUS_PENDING);

        let session_cfg = sample_session_config(
            format!("wss://127.0.0.1:{}/v1/span03", addr.port()),
            ObserverExecutionTier::OwnerHostedLanSidecar,
        )?;
        let err = driver
            .open_session(&session_cfg)
            .err()
            .ok_or("expected WirePending refusal")?;
        assert_eq!(
            err,
            ObserverTransportError::WirePending {
                driver_id: SPAN03_DRIVER_ID,
            }
        );
        let accept = listener.accept();
        assert!(matches!(accept, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock));
        Ok(())
    }

    #[test]
    fn non_hard_off_audio_mode_and_remote_transfer_rejected() -> TestResult {
        let base_session = sample_session_config(
            "wss://gateway.respan.ai/v1/span03".to_owned(),
            ObserverExecutionTier::ExternalCloudApi,
        )?;

        let mut cfg_mode = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::bearer(Zeroizing::new("synthetic-token-value".to_owned())),
            1_796_791_610,
        );
        cfg_mode.audio_mode = AudioMode::ExplicitOptIn;
        let err_mode = RespanSpan03Driver::production(cfg_mode)
            .open_session(&base_session)
            .err()
            .ok_or("expected audio mode refusal")?;
        assert!(matches!(
            err_mode,
            ObserverTransportError::EgressDenied { .. }
        ));
        assert!(
            err_mode
                .to_string()
                .contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001)
        );

        let mut cfg_stage = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::bearer(Zeroizing::new("synthetic-token-value".to_owned())),
            1_796_791_610,
        );
        cfg_stage.audio_stages.remote_transfer = true;
        let err_stage = RespanSpan03Driver::production(cfg_stage)
            .open_session(&base_session)
            .err()
            .ok_or("expected audio remote_transfer refusal")?;
        assert!(
            err_stage
                .to_string()
                .contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001)
        );
        Ok(())
    }

    #[test]
    fn mint_fresh_span03_session_id_is_distinct_and_rejects_zeros() -> TestResult {
        let mut entropy = LabEntropy::from_seed([0x3c; 32]);
        let s1 = mint_fresh_span03_session_id(&mut entropy)?;
        let s2 = mint_fresh_span03_session_id(&mut entropy)?;
        assert_ne!(s1, s2);
        for s in [&s1, &s2] {
            let hex = s
                .strip_prefix(SPAN03_SESSION_ID_PREFIX)
                .ok_or("missing s03: prefix")?;
            assert_eq!(hex.len(), 32);
            assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
        let mut zeros = AllZeroEntropy;
        assert!(mint_fresh_span03_session_id(&mut zeros).is_err());
        Ok(())
    }

    #[test]
    fn audio_magic_and_cloud_auth_guard_behave_fail_closed() {
        assert!(has_forbidden_audio_magic(b"RIFF\x24\x00\x00\x00WAVEfmt "));
        assert!(has_forbidden_audio_magic(b"OggS\x00\x02"));
        assert!(has_forbidden_audio_magic(b"fLaC\x00\x00"));
        assert!(has_forbidden_audio_magic(b"ID3\x04\x00"));
        assert!(has_forbidden_audio_magic(b"OpusHead"));
        assert!(has_forbidden_audio_magic(b"#!AMR\n"));
        assert!(has_forbidden_audio_magic(b"\x00\x00\x00\x18ftypM4A "));
        assert!(!has_forbidden_audio_magic(b"\xff\xd8\xff\xe0\x00\x10JFIF"));

        let cfg = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::NoneLocalLan,
            1_796_791_610,
        );
        assert!(matches!(
            cfg.resolve_auth_header(ObserverExecutionTier::ExternalCloudApi),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        assert!(matches!(
            cfg.resolve_auth_header(ObserverExecutionTier::OwnerHostedLanSidecar),
            Ok(None)
        ));
    }

    #[derive(Clone)]
    struct StubOpenCodec {
        binary: bool,
    }

    impl Span03WireCodec for StubOpenCodec {
        fn protocol_id(&self) -> &'static str {
            "test-span03-stub/1"
        }

        fn is_binary_frames(&self) -> bool {
            self.binary
        }

        fn encode_session_init(
            &self,
            _cfg: &ObserverSessionConfig,
            _privacy_opt_out: &RespanPrivacyOptOut,
            _text_only_audio_hard_off: bool,
        ) -> Result<String, ObserverTransportError> {
            Ok(r#"{"type":"init"}"#.to_owned())
        }

        fn encode_frame(
            &self,
            _frame: &RedactedEgressFrame,
            _capture: CaptureInterval,
            _capture_monotonic_ns: TimestampNs,
            _memory_epoch: u64,
            _question_epoch: u64,
        ) -> Result<Vec<u8>, ObserverTransportError> {
            Ok(b"{}".to_vec())
        }

        fn encode_question_update(
            &self,
            _contract: &QuestionContract,
            _question_epoch: u64,
        ) -> Result<String, ObserverTransportError> {
            Ok(r#"{"type":"update"}"#.to_owned())
        }

        fn encode_teardown(
            &self,
            _reason: ObserverResetReason,
            _memory_epoch: u64,
        ) -> Result<String, ObserverTransportError> {
            Ok(r#"{"type":"teardown"}"#.to_owned())
        }

        fn decode_inbound_beat(
            &self,
            _payload: &[u8],
            _ctx: &Span03DecodeContext<'_>,
        ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
            Err(ObserverTransportError::ProtocolError {
                detail: "unexpected stub decode".to_owned(),
            })
        }
    }

    type LoopbackSession = (
        RespanSpan03Session<TcpStream, StubOpenCodec>,
        std::thread::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    );

    fn open_loopback_session_sending(
        opcode: u8,
        payload: &'static [u8],
    ) -> TestResult<LoopbackSession> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let handle = std::thread::spawn(
            move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let (mut stream, _) = listener.accept()?;
                let io_timeout = Some(Duration::from_secs(3));
                stream.set_read_timeout(io_timeout)?;
                stream.set_write_timeout(io_timeout)?;
                let mut req = Vec::new();
                let mut chunk = [0_u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk)?;
                    if n == 0 {
                        return Err("client closed before completing upgrade request".into());
                    }
                    req.extend_from_slice(&chunk[..n]);
                    if req.len() > 16 * 1024 {
                        return Err("upgrade request exceeded 16 KiB".into());
                    }
                }
                let req_text = core::str::from_utf8(&req)?;
                let key = req_text
                    .split("\r\n")
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("sec-websocket-key")
                            .then_some(value.trim())
                    })
                    .ok_or("missing Sec-WebSocket-Key header")?;
                let accept = compute_websocket_accept(key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes())?;
                let len_byte = u8::try_from(payload.len())?;
                if len_byte >= 126 {
                    return Err("test server helper supports payloads < 126 bytes".into());
                }
                let header = [0x80_u8 | opcode, len_byte];
                stream.write_all(&header)?;
                stream.write_all(payload)?;
                stream.flush()?;
                let mut drain = [0_u8; 256];
                loop {
                    match stream.read(&mut drain) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                Ok(())
            },
        );

        let mut cfg = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::NoneLocalLan,
            1_796_791_610,
        );
        cfg.dns_policy = ObserverDnsPolicy::lan_sidecar_default();
        cfg.dns_policy.allow_insecure_loopback_sidecar = true;
        cfg.tls_trust_policy = None;
        let driver = RespanSpan03Driver::with_codec(cfg, StubOpenCodec { binary: false });

        let mut session_cfg = sample_session_config(
            format!("ws://127.0.0.1:{}/v1/span03", addr.port()),
            ObserverExecutionTier::OwnerHostedLanSidecar,
        )?;
        session_cfg.is_respan_gateway = false;
        let session = driver.open_session(&session_cfg)?;
        Ok((session, handle))
    }

    fn poll_until_err<S: ObserverStreamSession>(
        session: &mut S,
    ) -> TestResult<ObserverTransportError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match session.poll_beat() {
                Ok(None) => std::thread::yield_now(),
                Ok(Some(_)) => return Err("expected error from poll_beat, got receipt".into()),
                Err(err) => return Ok(err),
            }
        }
        Err("timed out waiting for poll_beat refusal".into())
    }

    #[test]
    fn privacy_opt_out_uses_logical_and_and_respan_gateway_requires_cloud_tls() -> TestResult {
        for (session_allow, driver_allow, expected_allow, expected_opt_out, expected_retention) in [
            (
                false,
                false,
                false,
                true,
                ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
            ),
            (
                true,
                false,
                false,
                true,
                ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
            ),
            (
                false,
                true,
                false,
                true,
                ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
            ),
            (
                true,
                true,
                true,
                false,
                ProviderRetentionClass::ExternalLoggingEnabled,
            ),
        ] {
            let driver_privacy = RespanPrivacyOptOut {
                allow_provider_logging: driver_allow,
                ephemeral_epoch_customer_id: None,
                contractual_zdr: false,
            };
            let (effective, emit_opt_out, retention) = resolve_privacy_posture(
                session_allow,
                &driver_privacy,
                true,
                true,
                ObserverExecutionTier::ExternalCloudApi,
            );
            assert_eq!(effective.allow_provider_logging, expected_allow);
            assert_eq!(emit_opt_out, expected_opt_out);
            assert_eq!(retention, expected_retention);
        }

        let mut lan_cfg = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::NoneLocalLan,
            1_796_791_610,
        );
        lan_cfg.dns_policy = ObserverDnsPolicy::lan_sidecar_default();
        lan_cfg.dns_policy.allow_insecure_loopback_sidecar = true;
        let driver = RespanSpan03Driver::with_codec(lan_cfg, StubOpenCodec { binary: false });

        let lan_wss_session = sample_session_config(
            "wss://127.0.0.1:8443/v1/span03".to_owned(),
            ObserverExecutionTier::OwnerHostedLanSidecar,
        )?;
        let err_tier = driver
            .open_session(&lan_wss_session)
            .err()
            .ok_or("expected is_respan_gateway refusal off ExternalCloudApi")?;
        assert!(matches!(
            err_tier,
            ObserverTransportError::EgressDenied { .. }
        ));
        assert!(err_tier.to_string().contains("is_respan_gateway"));

        let lan_ws_session = sample_session_config(
            "ws://127.0.0.1:8080/v1/span03".to_owned(),
            ObserverExecutionTier::OwnerHostedLanSidecar,
        )?;
        let err_plaintext = driver
            .open_session(&lan_ws_session)
            .err()
            .ok_or("expected is_respan_gateway refusal on plaintext ws://")?;
        assert!(matches!(
            err_plaintext,
            ObserverTransportError::EgressDenied { .. }
        ));
        assert!(err_plaintext.to_string().contains("is_respan_gateway"));

        let cloud_cfg = RespanSpan03Config::cloud_default(
            TlsTrustPolicy::from_ca_certs_der(vec![vec![0x30, 0x03]]),
            Span03AuthMode::bearer(Zeroizing::new("synthetic-token-value".to_owned())),
            1_796_791_610,
        );
        let cloud_session = sample_session_config(
            "wss://gateway.respan.ai/v1/span03".to_owned(),
            ObserverExecutionTier::ExternalCloudApi,
        )?;
        let binary_driver =
            RespanSpan03Driver::with_codec(cloud_cfg.clone(), StubOpenCodec { binary: true });
        let err_binary = binary_driver
            .open_session(&cloud_session)
            .err()
            .ok_or("expected CapabilityUnsupported for binary codec")?;
        assert!(matches!(
            err_binary,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));

        let mut over_deadline = cloud_session;
        over_deadline.deadline_ms = MAX_SPAN03_DEADLINE_MS + 1;
        let text_driver =
            RespanSpan03Driver::with_codec(cloud_cfg, StubOpenCodec { binary: false });
        let err_deadline = text_driver
            .open_session(&over_deadline)
            .err()
            .ok_or("expected InvalidInput for oversized deadline_ms")?;
        assert!(matches!(
            err_deadline,
            ObserverTransportError::InvalidInput { .. }
        ));
        Ok(())
    }

    #[test]
    fn audio_magic_extended_and_error_zone_id() -> TestResult {
        assert!(!has_forbidden_audio_magic(b""));
        assert!(has_forbidden_audio_magic(b"\xff\xfa"));
        assert!(has_forbidden_audio_magic(b"\xff\xfa\x90\x00"));
        assert!(has_forbidden_audio_magic(b"\x01\x02\x03\x04OpusHead\x01"));
        assert!(has_forbidden_audio_magic(
            b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp4a"
        ));

        match audio_forbidden_error() {
            ObserverTransportError::EgressDenied {
                zone_error_id,
                detail,
            } => {
                assert_eq!(zone_error_id, Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
                assert!(detail.contains(ERR_OBSERVER_AUDIO_FORBIDDEN_001));
            }
            other => return Err(format!("unexpected error variant: {other:?}").into()),
        }

        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\xff\xd9";
        let mut with_benign_prefix = b"FRM1".to_vec();
        with_benign_prefix.extend_from_slice(jpeg);
        verify_outbound_binary_payload(&with_benign_prefix, jpeg)?;

        let mut with_audio_prefix = b"RIFF\x24\x00\x00\x00WAVEfmt ".to_vec();
        with_audio_prefix.extend_from_slice(jpeg);
        assert!(matches!(
            verify_outbound_binary_payload(&with_audio_prefix, jpeg),
            Err(ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                ..
            })
        ));

        let mut with_audio_suffix = jpeg.to_vec();
        with_audio_suffix.extend_from_slice(b"OggS\x00\x02");
        assert!(matches!(
            verify_outbound_binary_payload(&with_audio_suffix, jpeg),
            Err(ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn verify_streaming_receipt_enforces_sequence_epoch_digests_sensor_and_answers() -> TestResult {
        let session_cfg = sample_session_config(
            "wss://gateway.respan.ai/v1/span03".to_owned(),
            ObserverExecutionTier::ExternalCloudApi,
        )?;
        let cap = CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000))?;
        let meta = Span03LastFrameMeta {
            sensor_id: SensorId::parse("sensor:entry-1")?,
            source_frame_digest: ContentDigest::sha256(b"src-frame"),
            redaction_receipt_digest: ContentDigest::sha256(b"redaction-receipt"),
            mask_binding_digest: ContentDigest::sha256(b"mask-binding"),
            egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask"),
            osd_ignore_digest: ContentDigest::sha256(b"osd-ignore"),
            width: 64,
            height: 64,
            mask_epoch: 1,
            capture: cap,
            capture_monotonic_ns: TimestampNs(2_000),
            frame_seq: 1,
        };
        let expected = ReceiptExpectations {
            session_id: &session_cfg.session_id,
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
            frame: &meta,
            active_contract: &session_cfg.question_contract,
        };
        let base = ObserverBeatReceipt {
            session_id: session_cfg.session_id.clone(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
            sensor_id: meta.sensor_id.clone(),
            frame_anchor_start: 1,
            frame_anchor_end: 1,
            source_frame_digest: meta.source_frame_digest,
            redaction_receipt_digest: meta.redaction_receipt_digest,
            mask_binding_digest: meta.mask_binding_digest,
            egress_extra_mask_digest: meta.egress_extra_mask_digest,
            osd_ignore_digest: meta.osd_ignore_digest,
            question_contract_digest: session_cfg.question_contract.contract_digest(),
            lineage: session_cfg.lineage.clone(),
            provenance: ProvenanceClass::VendorClaimed,
            knowledge_state: KnowledgeState::Estimated,
            stateful_memory_active: true,
            frames_in_memory_epoch: 1,
            capture: cap,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(2_000),
            answered_monotonic_ns: TimestampNs(2_500),
            observation_lag_ns: 500,
            reasoning_budget_ms: None,
            provider_latency_ms: Some(1),
            provider_log_id: None,
            provider_logging_opt_out_requested: true,
            provider_cache_opt_out_requested: true,
            provider_retention_contract: ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
            cost_micro_usd: 0,
            input_tokens: 10,
            output_tokens: 2,
            reasoning_tokens: None,
            answers: vec![BoundAnswer {
                question_id: "q_person".to_owned(),
                value: ObserverAnswerValue::Noul {
                    yes_ppm: 750_000,
                    no_ppm: 250_000,
                },
            }],
            transcript_capsule_digest: None,
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        verify_streaming_receipt(&base, &expected)?;

        let tampered = ContentDigest::sha256(b"tampered");
        let other_sensor = SensorId::parse("sensor:other-cam")?;
        let mut mutations: Vec<ObserverBeatReceipt> = Vec::new();
        for mutate in [
            Box::new(|r: &mut ObserverBeatReceipt| r.beat_seq = 2)
                as Box<dyn Fn(&mut ObserverBeatReceipt)>,
            Box::new(|r: &mut ObserverBeatReceipt| r.question_epoch = 2),
            Box::new(move |r: &mut ObserverBeatReceipt| r.question_contract_digest = tampered),
            Box::new(move |r: &mut ObserverBeatReceipt| r.sensor_id = other_sensor.clone()),
            Box::new(move |r: &mut ObserverBeatReceipt| r.source_frame_digest = tampered),
            Box::new(move |r: &mut ObserverBeatReceipt| r.redaction_receipt_digest = tampered),
            Box::new(move |r: &mut ObserverBeatReceipt| r.mask_binding_digest = tampered),
            Box::new(move |r: &mut ObserverBeatReceipt| r.egress_extra_mask_digest = tampered),
            Box::new(move |r: &mut ObserverBeatReceipt| r.osd_ignore_digest = tampered),
            Box::new(|r: &mut ObserverBeatReceipt| r.answers.clear()),
            Box::new(|r: &mut ObserverBeatReceipt| {
                r.answers[0].value = ObserverAnswerValue::Boxes2d { boxes: Vec::new() };
            }),
        ] {
            let mut copy = base.clone();
            mutate(&mut copy);
            mutations.push(copy);
        }
        for bad in &mutations {
            assert!(matches!(
                verify_streaming_receipt(bad, &expected),
                Err(ObserverTransportError::ProtocolError { .. })
            ));
        }

        let mut no_abstain_contract = session_cfg.question_contract.clone();
        no_abstain_contract.questions[0].allow_abstain = false;
        let mut abstained = base;
        abstained.question_contract_digest = no_abstain_contract.contract_digest();
        abstained.answers[0].value = ObserverAnswerValue::Abstained {
            reason_code: "unsure".to_owned(),
        };
        let no_abstain_expected = ReceiptExpectations {
            session_id: &session_cfg.session_id,
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
            frame: &meta,
            active_contract: &no_abstain_contract,
        };
        assert!(matches!(
            verify_streaming_receipt(&abstained, &no_abstain_expected),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        Ok(())
    }

    #[test]
    fn inbound_audio_json_and_unsupported_binary_close_and_poison() -> TestResult {
        for audio_payload in [
            br#"{"serverContent":{"inputTranscription":{"text":"hi"}}}"#.as_slice(),
            br#"{"uri":"data:audio/pcm;base64,AAAA"}"#.as_slice(),
            b"not-json DATA:AUDIO/wav;base64,AAAA".as_slice(),
        ] {
            let (mut session, handle) = open_loopback_session_sending(0x1, audio_payload)?;
            let err = poll_until_err(&mut session)?;
            assert!(matches!(
                err,
                ObserverTransportError::EgressDenied {
                    zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                    ..
                }
            ));
            assert!(session.is_fatal());
            handle
                .join()
                .map_err(|_| "server thread panicked")?
                .map_err(|e| e.to_string())?;
        }

        let (mut bin_session, bin_handle) =
            open_loopback_session_sending(0x2, b"opaque-non-audio-bytes")?;
        let bin_err = poll_until_err(&mut bin_session)?;
        assert!(matches!(
            bin_err,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));
        assert!(bin_session.is_fatal());
        bin_handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| e.to_string())?;

        let (mut bin_audio_session, bin_audio_handle) =
            open_loopback_session_sending(0x2, b"RIFF\x24\x00\x00\x00WAVEfmt ")?;
        let bin_audio_err = poll_until_err(&mut bin_audio_session)?;
        assert!(matches!(
            bin_audio_err,
            ObserverTransportError::EgressDenied {
                zone_error_id: Some(ERR_OBSERVER_AUDIO_FORBIDDEN_001),
                ..
            }
        ));
        assert!(bin_audio_session.is_fatal());
        bin_audio_handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| e.to_string())?;

        let (mut bad_decode_session, bad_decode_handle) =
            open_loopback_session_sending(0x1, b"not-valid-json")?;
        let decode_err = poll_until_err(&mut bad_decode_session)?;
        assert!(matches!(
            decode_err,
            ObserverTransportError::ProtocolError { .. }
        ));
        assert!(bad_decode_session.is_fatal());
        bad_decode_handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}
