#![forbid(unsafe_code)]
//! Single-plane semantic observer network boundary, DNS/SSRF policy, ON-LAN pre-egress
//! media firewall, and shared driver traits (`SSO-04`, `ADR-0017`, `INV-017`, `INV-038`).
//!
//! Semantic plane: `"authority"` (boundary enforcement and admission contracts only — **zero**
//! direct effect triggers, **zero** effect authority, **zero** raw unmasked pixel egress).
//!
//! # Structural Invariants
//! 1. **Unforgeable pre-egress redaction:** [`ObserverBeatRequest`] and
//!    [`ObserverStreamSession::push_frame`] accept **only** [`RedactedEgressFrame`], whose fields
//!    are strictly private to [`firewall`]. No remote observer driver can ever accept raw pixel
//!    slices.
//! 2. **Zero Serde (`DEP-AUD-023` / `ADR-0015`):** all canonical records implement manual
//!    `fss_core::{CanonicalEncode, CanonicalDecode}`.
//! 3. **Secret-free diagnostics:** [`ObserverTransportError`] and `Debug` implementations never
//!    echo credentials, raw query strings, base64 image payloads, or pixel bytes.
//! 4. **Direct-only anti-SSRF egress:** [`ObserverDnsPolicy`] integrates directly with
//!    `fss_runtime::network_zone::NetworkZoneEnforcer` (`NetworkZone::Model`, admitting
//!    `RuntimeGrant::ModelInfer` per `ADR-0017` Option A) and ignores ambient proxy environment
//!    variables fail-closed.

use core::fmt;
use std::io;

use fss_core::semantic_observer::{
    ERR_OBSERVER_LEASE_EXPIRED_001, ObserverBeatReceipt, ObserverContractError,
    ObserverExecutionTier, ObserverLineage, ObserverResetReason, QuestionContract, QuestionSpec,
};
use fss_core::text_sanitize::{is_forbidden_control_or_format, reject_secret_in_endpoint};
use fss_core::{CaptureInterval, ClockBasis, KnowledgeState, SensorId, TimestampNs, validate_id};
use fss_runtime::network_zone::{
    ERR_NET_CANCELLED_001, ERR_NET_INVALID_INPUT_001, ERR_NET_SSRF_OR_DNS_PIN_001,
};

/// Direct Anthropic `/v1/messages` vision observer driver (`anthropic.messages.v1`, `SSO-06`).
pub mod anthropic;
/// Anti-SSRF DNS policy, endpoint canonicalization, and `NetworkZone::Model` enforcer integration.
pub mod dns;
/// ON-LAN pre-egress media firewall, private-field `RedactedEgressFrame`, 2x2 contact sheet,
/// and side-channel-safe post-response spatial clamping.
pub mod firewall;
/// Direct Google Gemini `:generateContent` vision observer driver (`gemini.vision.v1`, `SSO-06`).
pub mod gemini;
/// Bounded RFC 9112 HTTP/1.1 chunked keep-alive client pool and float-free JSON helpers (`SSO-06`).
pub mod http_pool;
/// Direct OpenAI-compatible, Ollama, `llama.cpp`, vLLM, and Responses API vision observer driver (`openai_compat.vision.v1`, `SSO-06`).
pub mod openai_compat;
/// Bidirectional Realtime WebSocket drivers (OpenAI Realtime, Gemini Live) with hard-off audio lock (`SSO-07`).
pub mod realtime_ws;
/// Pluggable `Span03WireCodec` trait and sealed production `RespanSpan03Driver` slot (`preview_wire_pending`, `SSO-08`).
pub mod span03;
/// Respan cloud and owner-hosted LAN System One stateless observer driver and synthetic probe (`SSO-06`).
pub mod systemone;

pub use dns::*;
pub use firewall::*;
pub use http_pool::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001, ERR_OBSERVER_CREDITS_001,
    ERR_OBSERVER_UPSTREAM_AUTH_001,
};

/// Stable registered error ID returned when `require_mask_policy` is enabled and a sensor has
/// `MaskBinding::NoPolicy` (`docs/STREAMING_SEMANTIC_OBSERVER_PLAN.md` §6.3, `SSO-04`).
pub const ERR_OBSERVER_MASK_REQUIRED_001: &str = "ERR-OBSERVER-MASK-REQUIRED-001";

/// Stable registered error ID returned when semantic observer outbound network egress is denied
/// by execution tier, plaintext policy, zone isolation, or privacy gate (`SSO-04`).
pub const ERR_OBSERVER_EGRESS_DENIED_001: &str = "ERR-OBSERVER-EGRESS-DENIED-001";

/// Canonical digest domain for [`PreEgressRedactionReceipt`]
/// (`SCHEMA-DOMAIN-OBSERVER-PRE-EGRESS-REDACTION-001`, `SSO-04`).
pub const OBSERVER_PRE_EGRESS_REDACTION_DOMAIN: &str = "fss.observer.pre_egress_redaction.v1";

/// Maximum permitted UTF-8 byte length of [`ObserverBeatRequest::structured_state_json`] (4 KiB),
/// bounding pixel-free adjudicator payloads such as `span-02` `AdjudicationState`.
pub const MAX_STRUCTURED_STATE_JSON_BYTES: usize = 4 * 1024;

/// Hard upper ceiling on [`RedactedEgressFrame`] entries carried in a single
/// [`ObserverBeatRequest`].
pub const MAX_OBSERVER_REQUEST_FRAMES: usize = 16;

/// Declared feature and media-geometry capabilities of a semantic observer backend.
///
/// Independent bits prevent doc-contradicted assumptions (for example, `span-02` refusing image
/// payloads with HTTP 400 or unstated `Number` support alongside image assets).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ProviderCapabilities {
    /// Supports binary [`QuestionSpec::Noul`] (`yes`/`no`) questions.
    pub supports_noul: bool,
    /// Supports closed categorical [`QuestionSpec::Choice`] (`2..=255` options) questions.
    pub supports_choice: bool,
    /// Supports ordered discrete [`QuestionSpec::Score`] (`2..=10` levels) questions.
    pub supports_score: bool,
    /// Supports scalar fixed-point [`QuestionSpec::Number`] questions.
    pub supports_number: bool,
    /// Supports 2D bounding-box [`QuestionSpec::Box2d`] localization questions.
    pub supports_box2d: bool,
    /// Supports 2D quantized attention [`QuestionSpec::Heatmap2d`] questions.
    pub supports_heatmap2d: bool,
    /// Supports redacted image frame payloads (`false` for text-only adjudicators).
    pub supports_images: bool,
    /// Supports [`QuestionSpec::Number`] questions in requests that also attach image assets.
    pub supports_number_with_assets: bool,
    /// Supports full-duplex streaming WebSocket sessions.
    pub supports_streaming_ws: bool,
    /// Supports raw binary WebSocket video frames (avoiding `+33%` base64 overhead).
    pub supports_binary_ws_frames: bool,
    /// Supports caller-specified anytime `reasoning_budget_ms` constraints.
    pub supports_reasoning_budget_ms: bool,
    /// Supports Respan privacy opt-out header (`X-Data-Respan-Params: disable_log`).
    pub supports_disable_log_header: bool,
    /// Exposes token-level log-probabilities for external probability calibration.
    pub supports_token_logprobs: bool,
    /// Inclusive minimum pixel edge accepted per image (e.g., `280` for `jev-*`).
    pub min_image_edge_px: u32,
    /// Inclusive maximum pixel edge accepted per image (e.g., `1568` for `jev-*`).
    pub max_image_edge_px: u32,
    /// Inclusive maximum redacted images accepted in a single stateless evaluation request.
    pub max_images_per_request: u8,
}

impl ProviderCapabilities {
    /// Validates internal image-edge and multiplicity consistency.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if edge bounds are inverted or if
    /// `supports_images` is `true` with zero edge/count limits.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        if self.min_image_edge_px > self.max_image_edge_px {
            return Err(ObserverTransportError::InvalidInput {
                detail: "provider min_image_edge_px must be <= max_image_edge_px".to_owned(),
            });
        }
        if self.supports_images && (self.min_image_edge_px == 0 || self.max_images_per_request == 0)
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "image-capable provider must declare min_image_edge_px >= 1 and max_images_per_request >= 1"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Returns `true` iff this capability profile declares support for `spec`.
    #[must_use]
    pub const fn supports_question_spec(&self, spec: &QuestionSpec) -> bool {
        match spec {
            QuestionSpec::Noul { .. } => self.supports_noul,
            QuestionSpec::Choice { .. } => self.supports_choice,
            QuestionSpec::Score { .. } => self.supports_score,
            QuestionSpec::Number { .. } => self.supports_number,
            QuestionSpec::Box2d { .. } => self.supports_box2d,
            QuestionSpec::Heatmap2d { .. } => self.supports_heatmap2d,
        }
    }
}

/// Per-request anytime reasoning mode override supplied on [`ObserverBeatRequest`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserverReasoningMode {
    /// Let the backend decide whether to spend reasoning tokens up to `reasoning_budget_ms`.
    Auto,
    /// Explicitly request reasoning up to `reasoning_budget_ms` (e.g., deep review / `number`).
    On,
    /// Disable optional backend reasoning for minimum latency.
    Off,
}

impl ObserverReasoningMode {
    /// Returns the wire spelling (`"auto"`, `"on"`, or `"off"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// Bounded stateless evaluation request passed to [`StatelessSemanticObserver::evaluate`].
///
/// Carries **only** [`RedactedEgressFrame`] handles — never raw pixel slices. Text-only
/// adjudicator calls (such as `span-02`) pass an empty `frames` vector alongside an optional
/// `structured_state_json` payload capped at [`MAX_STRUCTURED_STATE_JSON_BYTES`] (`4 KiB`).
#[derive(Clone, Eq, PartialEq)]
pub struct ObserverBeatRequest {
    /// Stable sensor identity bound to this beat request.
    pub sensor_id: SensorId,
    /// Validated, sanitized, operator-approved question contract (`1..=16` questions).
    pub question_contract: QuestionContract,
    /// Already-redacted egress frames (empty for text-only adjudicator calls).
    pub frames: Vec<RedactedEgressFrame>,
    /// Optional compact pixel-free structured state JSON (`<= 4 KiB`) for text-only adjudication.
    pub structured_state_json: Option<String>,
    /// Conservative source capture interval (`earliest <= latest`, `INV-004`).
    pub capture: CaptureInterval,
    /// Explicit clock basis governing `capture`.
    pub clock_basis: ClockBasis,
    /// Optional raw source media presentation timestamp in nanoseconds.
    pub source_media_pts_ns: Option<i128>,
    /// Host monotonic timestamp recorded at frame capture.
    pub capture_monotonic_ns: TimestampNs,
    /// Optional anytime reasoning mode override (`"auto"`, `"on"`, or `"off"`).
    pub reasoning_mode: Option<ObserverReasoningMode>,
    /// Optional anytime reasoning time budget in milliseconds.
    pub reasoning_budget_ms: Option<u32>,
    /// Fresh CSPRNG session identifier scoped to `memory_epoch`.
    pub session_id: String,
    /// Monotonic observer memory epoch incremented on every [`ObserverResetReason`].
    pub memory_epoch: u64,
    /// Monotonic question-contract epoch within the active session.
    pub question_epoch: u64,
    /// Monotonic beat sequence number within `(session_id, memory_epoch)`.
    pub beat_seq: u64,
}

impl fmt::Debug for ObserverBeatRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserverBeatRequest")
            .field("sensor_id", &self.sensor_id)
            .field("contract_id", &self.question_contract.contract_id)
            .field("question_count", &self.question_contract.questions.len())
            .field("frames", &self.frames)
            .field(
                "structured_state_json_bytes",
                &self.structured_state_json.as_ref().map(String::len),
            )
            .field("capture", &self.capture)
            .field("clock_basis", &self.clock_basis)
            .field("source_media_pts_ns", &self.source_media_pts_ns)
            .field("capture_monotonic_ns", &self.capture_monotonic_ns)
            .field("reasoning_mode", &self.reasoning_mode)
            .field("reasoning_budget_ms", &self.reasoning_budget_ms)
            .field("session_id", &self.session_id)
            .field("memory_epoch", &self.memory_epoch)
            .field("question_epoch", &self.question_epoch)
            .field("beat_seq", &self.beat_seq)
            .finish()
    }
}

impl ObserverBeatRequest {
    /// Validates request identifiers, question contract, capture interval, frame binding
    /// consistency, and `structured_state_json` byte cap (`<= 4 KiB`).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed on any invalid field, oversized JSON state,
    /// sensor mismatch, or mixed `mask_epoch` across attached frames.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        validate_id(&self.session_id).map_err(|_| ObserverTransportError::InvalidInput {
            detail: "observer beat request session_id is invalid".to_owned(),
        })?;
        self.question_contract.validate()?;
        if self.capture.earliest > self.capture.latest {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer beat request capture interval is inverted".to_owned(),
            });
        }
        if self.frames.len() > MAX_OBSERVER_REQUEST_FRAMES {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer beat request exceeds MAX_OBSERVER_REQUEST_FRAMES (16)".to_owned(),
            });
        }
        if let Some(first) = self.frames.first() {
            let expected_epoch = first.mask_epoch();
            let expected_binding = first.receipt().mask_binding_digest;
            let expected_extra = first.receipt().egress_extra_mask_digest;
            let expected_osd = first.receipt().osd_ignore_digest;
            for frame in &self.frames {
                frame.receipt().validate()?;
                if frame.receipt().sensor_id != self.sensor_id {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "redacted egress frame sensor_id mismatches request sensor_id"
                            .to_owned(),
                    });
                }
                if frame.mask_epoch() != expected_epoch {
                    return Err(ObserverTransportError::MaskEpochStale {
                        expected: expected_epoch,
                        observed: frame.mask_epoch(),
                    });
                }
                if frame.receipt().mask_binding_digest != expected_binding {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "frames in one request carry mismatched mask_binding_digest"
                            .to_owned(),
                    });
                }
                if frame.receipt().egress_extra_mask_digest != expected_extra {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "frames in one request carry mismatched egress_extra_mask_digest"
                            .to_owned(),
                    });
                }
                if frame.receipt().osd_ignore_digest != expected_osd {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "frames in one request carry mismatched osd_ignore_digest"
                            .to_owned(),
                    });
                }
            }
        }
        if let Some(state_json) = &self.structured_state_json {
            if state_json.is_empty() || state_json.len() > MAX_STRUCTURED_STATE_JSON_BYTES {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "structured_state_json length must be within 1..=4096 bytes".to_owned(),
                });
            }
            if state_json.chars().any(|ch| {
                ch == '\0'
                    || (is_forbidden_control_or_format(ch) && !matches!(ch, '\n' | '\r' | '\t'))
            }) {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "structured_state_json contains forbidden control or format characters"
                        .to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Validates this request against a target backend's declared [`ProviderCapabilities`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::CapabilityUnsupported`] if the backend cannot satisfy
    /// the request's image attachments, edge bounds, reasoning budget, or question schemas.
    pub fn validate_for_capabilities(
        &self,
        caps: &ProviderCapabilities,
    ) -> Result<(), ObserverTransportError> {
        self.validate()?;
        caps.validate()?;

        let has_images = !self.frames.is_empty();
        if has_images {
            if !caps.supports_images {
                return Err(ObserverTransportError::CapabilityUnsupported {
                    detail: "provider does not accept image frame attachments".to_owned(),
                });
            }
            if self.frames.len() > usize::from(caps.max_images_per_request) {
                return Err(ObserverTransportError::CapabilityUnsupported {
                    detail: "request frame count exceeds provider max_images_per_request"
                        .to_owned(),
                });
            }
            for frame in &self.frames {
                let min_edge = frame.width().min(frame.height());
                let max_edge = frame.width().max(frame.height());
                if min_edge < caps.min_image_edge_px || max_edge > caps.max_image_edge_px {
                    return Err(ObserverTransportError::CapabilityUnsupported {
                        detail: "redacted frame dimensions fall outside provider image edge bounds"
                            .to_owned(),
                    });
                }
            }
        }

        if self.reasoning_budget_ms.is_some() && !caps.supports_reasoning_budget_ms {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: "provider does not support reasoning_budget_ms".to_owned(),
            });
        }

        for q in &self.question_contract.questions {
            if !caps.supports_question_spec(&q.spec) {
                return Err(ObserverTransportError::CapabilityUnsupported {
                    detail: "provider does not support a question spec variant in contract"
                        .to_owned(),
                });
            }
            if has_images
                && matches!(q.spec, QuestionSpec::Number { .. })
                && !caps.supports_number_with_assets
            {
                return Err(ObserverTransportError::CapabilityUnsupported {
                    detail: "provider does not support Number questions combined with image assets"
                        .to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Immutable configuration used to open one streaming semantic observer session.
///
/// `allow_provider_logging` defaults to `false` (sending opt-out headers on Respan gateways);
/// callers must opt in explicitly before enabling remote logging.
#[derive(Clone, Eq, PartialEq)]
pub struct ObserverSessionConfig {
    /// Stable provider identifier matching `lineage.provider_id`.
    pub provider_id: String,
    /// Endpoint URL (validated secret-free via `reject_secret_in_endpoint`).
    pub endpoint_url: String,
    /// Execution boundary tier matching `lineage.tier`.
    pub tier: ObserverExecutionTier,
    /// Immutable model, license, and failure-domain lineage (`ADR-0004`).
    pub lineage: ObserverLineage,
    /// Initial validated question contract for the session (`1..=16` questions).
    pub question_contract: QuestionContract,
    /// Fresh CSPRNG session identifier bound to `memory_epoch`.
    pub session_id: String,
    /// Monotonic observer memory epoch for this session.
    pub memory_epoch: u64,
    /// Whether remote provider logging is allowed (default `false` — opt-out requested).
    pub allow_provider_logging: bool,
    /// Per-operation transport deadline in milliseconds (`> 0`).
    pub deadline_ms: u32,
    /// `true` iff `endpoint_url` targets a Respan gateway (governs HTTP `401` BYOK vs `403` key
    /// error classification per `docs/STREAMING_SEMANTIC_OBSERVER_PLAN.md` §8.2).
    pub is_respan_gateway: bool,
}

impl fmt::Debug for ObserverSessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = if reject_secret_in_endpoint(&self.endpoint_url).is_err() {
            "<redacted-endpoint>"
        } else {
            let base = self
                .endpoint_url
                .split_once(['?', '#'])
                .map_or(self.endpoint_url.as_str(), |(before, _)| before);
            let after_scheme = base
                .strip_prefix("//")
                .or_else(|| base.split_once("://").map(|(_, rest)| rest))
                .unwrap_or(base);
            let authority = after_scheme.split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains('%') {
                "<redacted-endpoint>"
            } else {
                base
            }
        };
        f.debug_struct("ObserverSessionConfig")
            .field("provider_id", &self.provider_id)
            .field("endpoint_base", &safe_endpoint)
            .field("has_query", &self.endpoint_url.contains('?'))
            .field("tier", &self.tier)
            .field("lineage", &self.lineage)
            .field("contract_id", &self.question_contract.contract_id)
            .field("session_id", &self.session_id)
            .field("memory_epoch", &self.memory_epoch)
            .field("allow_provider_logging", &self.allow_provider_logging)
            .field("deadline_ms", &self.deadline_ms)
            .field("is_respan_gateway", &self.is_respan_gateway)
            .finish()
    }
}

impl ObserverSessionConfig {
    /// Validates identifiers, lineage/tier consistency, question contract, deadline, and endpoint
    /// secret hygiene (without performing network I/O).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed on any mismatch or embedded credential.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        validate_id(&self.provider_id).map_err(|_| ObserverTransportError::InvalidInput {
            detail: "observer session config provider_id is invalid".to_owned(),
        })?;
        validate_id(&self.session_id).map_err(|_| ObserverTransportError::InvalidInput {
            detail: "observer session config session_id is invalid".to_owned(),
        })?;
        self.lineage.validate()?;
        if self.lineage.tier != self.tier {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer session config tier mismatches lineage.tier".to_owned(),
            });
        }
        if self.lineage.provider_id != self.provider_id {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer session config provider_id mismatches lineage.provider_id"
                    .to_owned(),
            });
        }
        self.question_contract.validate()?;
        if self.deadline_ms == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer session config deadline_ms must be > 0".to_owned(),
            });
        }
        if let Err(reason) = reject_secret_in_endpoint(&self.endpoint_url) {
            return Err(ObserverTransportError::InvalidInput {
                detail: format!("observer session endpoint rejected: {reason}"),
            });
        }
        Ok(())
    }
}

/// Secret-free typed error surface shared across the semantic observer media firewall, DNS/SSRF
/// policy, and all stateless/streaming transport drivers.
///
/// Variants NEVER echo API keys, bearer tokens, raw URL credentials, base64 blobs, or pixel bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverTransportError {
    /// Sensor lacks a retained privacy mask while `require_mask_policy == true`
    /// (`ERR-OBSERVER-MASK-REQUIRED-001`).
    MaskRequired {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Outbound egress refused by tier policy, plaintext restriction, binding mismatch, or
    /// `NetworkZoneEnforcer` (`ERR-OBSERVER-EGRESS-DENIED-001`).
    EgressDenied {
        /// Optional underlying `ERR-NET-*` error identity returned by `NetworkZoneEnforcer`
        /// (for example `ERR-NET-REMOTE-MODEL-PRIVACY-001`).
        zone_error_id: Option<&'static str>,
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Remaining unmasked area fell below `min_observable_area_ppm` (`KnowledgeState::Redacted` /
    /// `KSTATE-007`).
    PrivacyRedacted {
        /// Exact masked source-pixel union ratio in PPM (`0..=1_000_000`).
        masked_area_ppm: u32,
        /// Minimum required observable unmasked ratio in PPM (`1..=1_000_000`).
        min_observable_area_ppm: u32,
    },
    /// Source coverage or optical/custody gate refused egress (`KnowledgeState::NotObservable` /
    /// `KSTATE-006`).
    NotObservable {
        /// Static machine-readable reason label.
        reason: &'static str,
    },
    /// Malformed request, endpoint syntax, dimension, policy bound, or contract field.
    InvalidInput {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Endpoint hostname obfuscation, SSRF CIDR, split-horizon DNS rebinding, or empty resolution.
    DnsBlocked {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Direct provider key (`401`) or Respan gateway key (`403`) was rejected (quarantine handle;
    /// `SSO-06` binds `ERR-OBSERVER-AUTH-001`).
    AuthRejected {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Upstream BYOK provider key behind a Respan gateway returned `401` (`is_respan_gateway ==
    /// true`; trip model breaker without quarantining the Respan gateway key).
    UpstreamAuthRejected {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Account credits exhausted (`402` or `401 activation_required`; zero retry).
    CreditsExhausted {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Backend lacks a required schema, image edge range, or feature capability (`400`).
    CapabilityUnsupported {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Provider throttled the request (`429`); optionally carries clamped `Retry-After` seconds.
    RateLimited {
        /// Optional retry delay requested by the server, in seconds.
        retry_after_secs: Option<u64>,
    },
    /// Connect, TLS, read, or backend response deadline expired (`KnowledgeState::Indeterminate`).
    Timeout {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Scoped `fss-vault` observer secret lease expired, rotated, or was revoked
    /// (`ERR-OBSERVER-LEASE-EXPIRED-001`).
    LeaseExpired {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Frame or request carries a superseded `mask_epoch` (`KnowledgeState::Stale`).
    MaskEpochStale {
        /// Current authoritative `mask_epoch`.
        expected: u64,
        /// Superseded `mask_epoch` carried by the frame.
        observed: u64,
    },
    /// Upstream server transient `5xx` failure (e.g., `500`, `502`, `503`); retryable with backoff.
    ServerError {
        /// Raw HTTP `5xx` status code returned by the peer.
        status: u16,
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Model generation was an unpinned alias where a concrete pinned ID is required
    /// (`ERR-NET-STALE-GENERATION-001`).
    StaleModelGeneration {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Framing, codec marker, HTTP, WebSocket, or response-schema protocol violation.
    ProtocolError {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Driver slot is intentionally sealed awaiting published vendor wire protocol (e.g., `span-03`).
    WirePending {
        /// Static identifier of the sealed driver slot.
        driver_id: &'static str,
    },
    /// Explicit owner cancellation was observed before completion.
    Cancelled {
        /// Secret-free refusal detail.
        detail: String,
    },
    /// Underlying socket or transport I/O error (classified by `io::ErrorKind`, never raw data).
    Io {
        /// Standard I/O error category.
        kind: io::ErrorKind,
        /// Secret-free refusal detail.
        detail: String,
    },
}

impl ObserverTransportError {
    /// Returns the stable machine-readable error code for this refusal.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MaskRequired { .. } => ERR_OBSERVER_MASK_REQUIRED_001,
            Self::EgressDenied { .. } => ERR_OBSERVER_EGRESS_DENIED_001,
            Self::PrivacyRedacted { .. } | Self::MaskEpochStale { .. } => "ERR-PRIVACY-MASK-001",
            Self::NotObservable { .. } => "observer_not_observable",
            Self::InvalidInput { .. } => ERR_NET_INVALID_INPUT_001,
            Self::DnsBlocked { .. } => ERR_NET_SSRF_OR_DNS_PIN_001,
            Self::AuthRejected { .. } => ERR_OBSERVER_AUTH_001,
            Self::UpstreamAuthRejected { .. } => ERR_OBSERVER_UPSTREAM_AUTH_001,
            Self::CreditsExhausted { .. } => ERR_OBSERVER_CREDITS_001,
            Self::CapabilityUnsupported { .. } => ERR_OBSERVER_CAPABILITY_001,
            Self::RateLimited { .. } => "observer_rate_limited",
            Self::Timeout { .. } => "observer_timeout",
            Self::LeaseExpired { .. } => ERR_OBSERVER_LEASE_EXPIRED_001,
            Self::ServerError { .. } => "observer_server_error",
            Self::StaleModelGeneration { .. } => "ERR-NET-STALE-GENERATION-001",
            Self::ProtocolError { .. } => "observer_protocol_error",
            Self::WirePending { .. } => "observer_wire_pending",
            Self::Cancelled { .. } => ERR_NET_CANCELLED_001,
            Self::Io { .. } => "observer_io_error",
        }
    }

    /// Returns `true` iff retrying the same request after bounded backoff may safely succeed.
    ///
    /// Auth, credit, capability, privacy, SSRF, protocol, stale-epoch, lease-expiry, wire-pending,
    /// and cancellation refusals are strictly non-retryable unchanged.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::RateLimited { .. } | Self::Timeout { .. } | Self::ServerError { .. } => true,
            Self::Io { kind, .. } => matches!(
                kind,
                io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ),
            Self::MaskRequired { .. }
            | Self::EgressDenied { .. }
            | Self::PrivacyRedacted { .. }
            | Self::NotObservable { .. }
            | Self::InvalidInput { .. }
            | Self::DnsBlocked { .. }
            | Self::AuthRejected { .. }
            | Self::UpstreamAuthRejected { .. }
            | Self::CreditsExhausted { .. }
            | Self::CapabilityUnsupported { .. }
            | Self::LeaseExpired { .. }
            | Self::MaskEpochStale { .. }
            | Self::StaleModelGeneration { .. }
            | Self::ProtocolError { .. }
            | Self::WirePending { .. }
            | Self::Cancelled { .. } => false,
        }
    }

    /// Returns the orthogonal [`KnowledgeState`] corresponding to epistemic refusal variants.
    #[must_use]
    pub const fn knowledge_state(&self) -> Option<KnowledgeState> {
        match self {
            Self::PrivacyRedacted { .. } => Some(KnowledgeState::Redacted),
            Self::NotObservable { .. } => Some(KnowledgeState::NotObservable),
            Self::MaskEpochStale { .. } => Some(KnowledgeState::Stale),
            Self::Timeout { .. } | Self::ServerError { .. } => Some(KnowledgeState::Indeterminate),
            _ => None,
        }
    }
}

impl fmt::Display for ObserverTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaskRequired { detail } => {
                write!(f, "{ERR_OBSERVER_MASK_REQUIRED_001}: {detail}")
            }
            Self::EgressDenied {
                zone_error_id: Some(zone_id),
                detail,
            } => write!(f, "{ERR_OBSERVER_EGRESS_DENIED_001} ({zone_id}): {detail}"),
            Self::EgressDenied {
                zone_error_id: None,
                detail,
            } => write!(f, "{ERR_OBSERVER_EGRESS_DENIED_001}: {detail}"),
            Self::PrivacyRedacted {
                masked_area_ppm,
                min_observable_area_ppm,
            } => write!(
                f,
                "ERR-PRIVACY-MASK-001 ({}): masked_area_ppm={masked_area_ppm} leaves less than min_observable_area_ppm={min_observable_area_ppm}",
                KnowledgeState::Redacted.id()
            ),
            Self::NotObservable { reason } => write!(
                f,
                "observer not observable ({}): {reason}",
                KnowledgeState::NotObservable.id()
            ),
            Self::InvalidInput { detail } => {
                write!(f, "{ERR_NET_INVALID_INPUT_001}: {detail}")
            }
            Self::DnsBlocked { detail } => {
                write!(f, "{ERR_NET_SSRF_OR_DNS_PIN_001}: {detail}")
            }
            Self::AuthRejected { detail } => write!(f, "observer auth rejected: {detail}"),
            Self::UpstreamAuthRejected { detail } => {
                write!(f, "observer upstream BYOK auth rejected: {detail}")
            }
            Self::CreditsExhausted { detail } => write!(f, "observer credits exhausted: {detail}"),
            Self::CapabilityUnsupported { detail } => {
                write!(f, "observer capability unsupported: {detail}")
            }
            Self::RateLimited {
                retry_after_secs: Some(secs),
            } => write!(f, "observer rate limited (retry after {secs}s)"),
            Self::RateLimited {
                retry_after_secs: None,
            } => f.write_str("observer rate limited"),
            Self::Timeout { detail } => write!(
                f,
                "observer timeout ({}): {detail}",
                KnowledgeState::Indeterminate.id()
            ),
            Self::LeaseExpired { detail } => {
                write!(f, "{ERR_OBSERVER_LEASE_EXPIRED_001}: {detail}")
            }
            Self::MaskEpochStale { expected, observed } => write!(
                f,
                "observer mask_epoch stale ({}): expected {expected}, observed {observed}",
                KnowledgeState::Stale.id()
            ),
            Self::ServerError { status, detail } => write!(
                f,
                "observer upstream server error HTTP {status} ({}): {detail}",
                KnowledgeState::Indeterminate.id()
            ),
            Self::StaleModelGeneration { detail } => {
                write!(f, "ERR-NET-STALE-GENERATION-001: {detail}")
            }
            Self::ProtocolError { detail } => write!(f, "observer protocol error: {detail}"),
            Self::WirePending { driver_id } => {
                write!(f, "observer driver `{driver_id}` wire protocol is pending")
            }
            Self::Cancelled { detail } => write!(f, "{ERR_NET_CANCELLED_001}: {detail}"),
            Self::Io { kind, detail } => write!(f, "observer I/O error ({kind:?}): {detail}"),
        }
    }
}

impl std::error::Error for ObserverTransportError {}

impl From<ObserverContractError> for ObserverTransportError {
    fn from(value: ObserverContractError) -> Self {
        match value {
            ObserverContractError::UnpinnedModelAlias { .. } => Self::StaleModelGeneration {
                detail: value.to_string(),
            },
            other => Self::InvalidInput {
                detail: other.to_string(),
            },
        }
    }
}

/// Shared trait for stateless single-shot semantic observer drivers (`SSO-06`, `SSO-08`).
///
/// Implementations accept **only** [`ObserverBeatRequest`] (holding [`RedactedEgressFrame`]s,
/// never raw unmasked pixels) and produce derived [`ObserverBeatReceipt`] cognition records with
/// all-false `ObserverPlaneLocks`.
pub trait StatelessSemanticObserver {
    /// Returns the stable versioned driver identifier (e.g., `"respan.systemone.v1"`).
    fn driver_id(&self) -> &str;

    /// Returns the backend's declared feature and image-edge capability profile.
    fn capabilities(&self) -> &ProviderCapabilities;

    /// Evaluates one bounded request under an explicit synchronous cancellation probe.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed without ever echoing secrets or pixels.
    fn evaluate(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError>;
}

/// Active stateful streaming observer session bound to one `(session_id, memory_epoch)`
/// (`SSO-07`, `SSO-08`).
pub trait ObserverStreamSession {
    /// Returns the fresh CSPRNG session identifier allocated for the active `memory_epoch`.
    fn session_id(&self) -> &str;

    /// Returns the active monotonic `memory_epoch`.
    fn memory_epoch(&self) -> u64;

    /// Submits one already-redacted frame into the streaming session after confirming
    /// `frame.mask_epoch() == expected_mask_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::MaskEpochStale`] if `frame.mask_epoch()` differs from
    /// `expected_mask_epoch`, or another typed refusal on transport/protocol failure.
    fn push_frame(
        &mut self,
        frame: &RedactedEgressFrame,
        capture: CaptureInterval,
        capture_monotonic_ns: TimestampNs,
        expected_mask_epoch: u64,
    ) -> Result<(), ObserverTransportError>;

    /// Non-blocking poll for the next completed [`ObserverBeatReceipt`], if ready.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] on fatal session, auth, or protocol failure.
    fn poll_beat(&mut self) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError>;

    /// Hot-updates the active [`QuestionContract`] for subsequent beats at `question_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if the contract is invalid, unsupported, or rejected.
    fn update_questions(
        &mut self,
        contract: &QuestionContract,
        question_epoch: u64,
    ) -> Result<(), ObserverTransportError>;

    /// Tears down the remote session immediately for `reason` (`request -> drain -> finalize`),
    /// discarding buffered pre-roll or in-flight state bound to the superseded `memory_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] if clean close signalling could not be sent (the
    /// session must still enter a closed/unusable state fail-closed).
    fn teardown(&mut self, reason: ObserverResetReason) -> Result<(), ObserverTransportError>;
}

/// Shared factory trait for stateful streaming semantic observer drivers (`SSO-07`, `SSO-08`).
pub trait StreamingSemanticObserver {
    /// Concrete session type managed by this driver.
    type Session: ObserverStreamSession;

    /// Returns the stable versioned driver identifier (e.g., `"realtime.ws.v1"`).
    fn driver_id(&self) -> &str;

    /// Returns the backend's declared feature and image-edge capability profile.
    fn capabilities(&self) -> &ProviderCapabilities;

    /// Opens a fresh streaming session scoped to `cfg.session_id` and `cfg.memory_epoch`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed if endpoint policy, authority, TLS, or
    /// handshake validation fails.
    fn open_session(
        &self,
        cfg: &ObserverSessionConfig,
    ) -> Result<Self::Session, ObserverTransportError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::ContentDigest;
    use fss_core::semantic_observer::{
        BoundQuestion, HeightProjectionModel, HypothesisTargetProjection, TemporalSupportClass,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_contract() -> Result<QuestionContract, ObserverContractError> {
        let contract = QuestionContract {
            contract_id: "qc:front-entry:v1".to_owned(),
            version: 1,
            questions: vec![BoundQuestion {
                question_id: "q_gate".to_owned(),
                spec: QuestionSpec::Noul {
                    instructions: "Is the driveway gate fully latched?".to_owned(),
                    true_criteria: "Both leaves meet flush at the center post.".to_owned(),
                    false_criteria: "A visible gap remains between gate leaves.".to_owned(),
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
        contract.validate()?;
        Ok(contract)
    }

    fn sample_lineage(tier: ObserverExecutionTier) -> ObserverLineage {
        ObserverLineage {
            tier,
            provider_id: "respan".to_owned(),
            requested_model: "span-02-2026-12".to_owned(),
            resolved_model: "span-02-2026-12".to_owned(),
            model_family: "span".to_owned(),
            backbone_family: "gemma4".to_owned(),
            training_lineage: "respan-span-v2".to_owned(),
            preprocess_id: "preproc:512q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    #[test]
    fn error_codes_retryability_and_knowledge_states_are_consistent() {
        let mask_req = ObserverTransportError::MaskRequired {
            detail: "missing mask".to_owned(),
        };
        assert_eq!(mask_req.error_code(), ERR_OBSERVER_MASK_REQUIRED_001);
        assert!(!mask_req.is_retryable());
        assert_eq!(mask_req.knowledge_state(), None);

        let denied = ObserverTransportError::EgressDenied {
            zone_error_id: Some(fss_runtime::network_zone::ERR_NET_REMOTE_MODEL_PRIVACY_001),
            detail: "unapproved".to_owned(),
        };
        assert_eq!(denied.error_code(), ERR_OBSERVER_EGRESS_DENIED_001);
        assert!(!denied.is_retryable());
        assert!(
            denied
                .to_string()
                .contains("ERR-NET-REMOTE-MODEL-PRIVACY-001")
        );

        let redacted = ObserverTransportError::PrivacyRedacted {
            masked_area_ppm: 980_000,
            min_observable_area_ppm: 50_000,
        };
        assert!(!redacted.is_retryable());
        assert_eq!(redacted.knowledge_state(), Some(KnowledgeState::Redacted));
        assert!(redacted.to_string().contains("KSTATE-007"));

        let rate = ObserverTransportError::RateLimited {
            retry_after_secs: Some(12),
        };
        assert!(rate.is_retryable());
        assert!(rate.to_string().contains("12s"));

        let timeout = ObserverTransportError::Timeout {
            detail: "connect expired".to_owned(),
        };
        assert!(timeout.is_retryable());
        assert_eq!(
            timeout.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );

        let lease = ObserverTransportError::LeaseExpired {
            detail: "ttl reached".to_owned(),
        };
        assert_eq!(lease.error_code(), ERR_OBSERVER_LEASE_EXPIRED_001);
        assert!(!lease.is_retryable());

        let transient_io = ObserverTransportError::Io {
            kind: io::ErrorKind::ConnectionReset,
            detail: "reset".to_owned(),
        };
        assert!(transient_io.is_retryable());

        let perm_io = ObserverTransportError::Io {
            kind: io::ErrorKind::PermissionDenied,
            detail: "eacces".to_owned(),
        };
        assert!(!perm_io.is_retryable());
    }

    #[test]
    fn beat_request_enforces_4kib_structured_state_cap_and_redacts_debug() -> TestResult {
        let mut req = ObserverBeatRequest {
            sensor_id: SensorId::parse("sensor:front")?,
            question_contract: sample_contract()?,
            frames: Vec::new(),
            structured_state_json: Some("{\"world\":\"SYNTHETIC-CANARY-VALUE\"}".to_owned()),
            capture: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(150),
            reasoning_mode: None,
            reasoning_budget_ms: Some(250),
            session_id: "sess:abc123".to_owned(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
        };
        req.validate()?;
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SYNTHETIC-CANARY-VALUE"));

        req.structured_state_json = Some("a".repeat(MAX_STRUCTURED_STATE_JSON_BYTES));
        req.validate()?;

        req.structured_state_json = Some("a".repeat(MAX_STRUCTURED_STATE_JSON_BYTES + 1));
        assert!(matches!(
            req.validate(),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        Ok(())
    }

    #[test]
    fn session_config_rejects_embedded_secret_and_hides_query_in_debug() -> TestResult {
        let canary = "TEST-SECRET-CANARY-9999";
        let cfg = ObserverSessionConfig {
            provider_id: "respan".to_owned(),
            endpoint_url: format!("https://gateway.respan.ai/api/v1/systemone?api_key={canary}"),
            tier: ObserverExecutionTier::ExternalCloudApi,
            lineage: sample_lineage(ObserverExecutionTier::ExternalCloudApi),
            question_contract: sample_contract()?,
            session_id: "sess:s1".to_owned(),
            memory_epoch: 1,
            allow_provider_logging: false,
            deadline_ms: 5_000,
            is_respan_gateway: true,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(canary));
        assert!(dbg.contains("<redacted-endpoint>"));
        let err = cfg
            .validate()
            .err()
            .ok_or("expected embedded api_key rejection")?;
        assert!(!err.to_string().contains(canary));

        // Fragment secret (#token=CANARY) and percent-encoded authority (user:CANARY%40host)
        // must both be fully redacted in Debug output.
        for sensitive_url in [
            format!("https://gateway.respan.ai/api/v1/systemone#token={canary}"),
            format!("https://user:{canary}%40host/api/v1/systemone"),
            format!("user:{canary}%40host"),
        ] {
            let mut c = cfg.clone();
            c.endpoint_url = sensitive_url;
            let redacted_dbg = format!("{c:?}");
            assert!(!redacted_dbg.contains(canary));
            assert!(redacted_dbg.contains("<redacted-endpoint>"));
        }

        // Benign query string preserves base URL in Debug while stripping query parameters.
        let mut benign = cfg;
        benign.endpoint_url = "https://gateway.respan.ai/api/v1/systemone?model=span-03".to_owned();
        let benign_dbg = format!("{benign:?}");
        assert!(benign_dbg.contains("https://gateway.respan.ai/api/v1/systemone"));
        assert!(!benign_dbg.contains("model=span-03"));
        Ok(())
    }

    #[test]
    fn beat_request_rejects_mismatched_extra_mask_and_osd_ignore_digests() -> TestResult {
        use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};

        let sensor = SensorId::parse("sensor:front")?;
        let (sw, sh) = (64_u32, 64_u32);
        let rgb = vec![100_u8; (sw as usize) * (sh as usize) * 3];
        let src_digest = ContentDigest::sha256(&rgb);
        let mask_policy = PrivacyMaskPolicy::new(sensor.clone(), [sw, sh], &[[0, 0, 16, 16]])?;
        let mask_digest = mask_policy.digest();
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            policy: mask_policy,
            digest: mask_digest,
            generation: 1,
        }));

        let base_policy = EgressFirewallPolicy::default();
        let extra_policy = EgressFirewallPolicy {
            egress_extra_mask_rects: vec![PixelRect::new(16, 0, 16, 16)],
            ..EgressFirewallPolicy::default()
        };
        let osd_policy = EgressFirewallPolicy {
            osd_ignore_rects: vec![PixelRect::new(0, 48, 32, 16)],
            ..EgressFirewallPolicy::default()
        };

        let f_base_a = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &base_policy,
        )?;
        let f_base_b = f_base_a.clone();
        let f_extra = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &extra_policy,
        )?;
        let f_osd = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &osd_policy,
        )?;

        let mut req = ObserverBeatRequest {
            sensor_id: sensor,
            question_contract: sample_contract()?,
            frames: vec![f_base_a.clone(), f_base_b],
            structured_state_json: None,
            capture: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(150),
            reasoning_mode: None,
            reasoning_budget_ms: None,
            session_id: "sess:digest-check".to_owned(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
        };
        req.validate()?;

        req.frames = vec![f_base_a.clone(), f_extra];
        assert!(matches!(
            req.validate(),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        req.frames = vec![f_base_a, f_osd];
        assert!(matches!(
            req.validate(),
            Err(ObserverTransportError::EgressDenied { .. })
        ));
        Ok(())
    }
}
