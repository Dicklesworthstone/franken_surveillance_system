#![forbid(unsafe_code)]
//! Pure-Rust OpenAI-compatible stateless vision observer driver (`openai_compat.vision.v1`) over
//! [`ObserverHttpPool`], plus shared direct-endpoint lease, error-classification, schema, and
//! exact integer-PPM answer-parsing helpers reused by sibling direct drivers (`anthropic.rs`,
//! `gemini.rs`) (`SSO-06`, `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (boundary egress transport, lease fencing, structured-output wire
//! encoding, and fail-closed error classification only — produces derived `VendorClaimed`
//! (`PROV-006`) [`ObserverBeatReceipt`] cognition records with all-false [`ObserverPlaneLocks`]).
//!
//! # Supported API Variants & Structured Output Modes
//! - [`OpenAiApiVariant::ChatCompletions`] (`/v1/chat/completions`): supports OpenAI, `llama.cpp`,
//!   vLLM, SGLang, and TGI with `data:image/jpeg;base64,...` image parts, `temperature: 0`, and
//!   optional `"logprobs": true, "top_logprobs": 5` when `supports_token_logprobs == true`.
//! - [`OpenAiApiVariant::OllamaChat`] (`/api/chat`): emits raw base64 strings inside
//!   `messages[*].images` and `"stream": false`.
//! - [`OpenAiApiVariant::ResponsesApi`] (`/v1/responses`): **unconditionally emits
//!   `"store": false`** for privacy opt-out.
//! - [`StructuredOutputMode`]: `JsonSchema` (`response_format`), `OllamaFormat` (`format`),
//!   `GbnfGrammar` (`grammar`), and `GuidedJson` (`guided_json`).
//!
//! # Direct-Endpoint Security Rules (`is_respan_gateway == false`)
//! - **Never** emits `X-Data-Respan-Params` or `respan_params`.
//! - HTTP `401` and `403` **always** map to [`ObserverTransportError::AuthRejected`]
//!   (`ERR-OBSERVER-AUTH-001`) and set `key_quarantined = true`.
//! - [`OpenAiAuthMode::NoneLocalLan`] is **refused fail-closed** on
//!   [`ObserverExecutionTier::ExternalCloudApi`] (and `LocalPureRustFmpk`).
//! - Active bearer tokens are scrubbed from every error detail and wrapped inside [`Zeroizing`].

use core::fmt;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use fss_core::semantic_observer::{
    BoundAnswer, BoundQuestion, BoundingBox2dPpm, MAX_BOXES_PER_ANSWER, MAX_NUMBER_RAW_TEXT_BYTES,
    OBSERVER_PPM_SCALE, ObserverAnswerValue, ObserverBeatReceipt, ObserverContractError,
    ObserverExecutionTier, ObserverLineage, ObserverPlaneLocks, ProviderRetentionClass,
    QuestionContract, QuestionSpec, RateCard, compute_observation_lag_ns,
};
use fss_core::text_sanitize::{is_forbidden_control_or_format, is_strict_numeric_ascii};
use fss_core::{CanonicalEncoder, ContentDigest, KnowledgeState, TimestampNs, validate_id};
use fss_vault::{
    EntropySource, MAX_SECRET_LEASE_TTL_NS, OsEntropy, constant_time_eq, is_secret_lease_valid,
};
use zeroize::Zeroizing;

use crate::notify::encode_base64_std;

use super::dns::{ObserverDnsPolicy, ValidatedObserverEndpoint};
use super::http_pool::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001, ERR_OBSERVER_CREDITS_001, HttpHeader,
    HttpPoolConfig, HttpResponse, JsonVal, MAX_HTTP_IO_TIMEOUT_MS, ObserverHttpPool, SecretHeader,
    UNTRUSTED_SCENE_TEXT_PREAMBLE, parse_json_bounded, parse_json_decimal_to_milli,
    parse_json_probability_to_ppm, parse_retry_after_secs, push_json_string, push_json_val,
    redact_error_snippet_with_secret_truncated, sanitize_provider_log_id,
};
use super::systemone::{
    determine_boxes_use_permille_1000, estimated_cost_micro_usd, extract_box2d_raw_coords,
};
use super::{
    MAX_STRUCTURED_STATE_JSON_BYTES, ObserverBeatRequest, ObserverTransportError,
    ProviderCapabilities, StatelessSemanticObserver,
};

/// Stable versioned driver identifier for OpenAI-compatible direct/LAN vision endpoints (`SSO-06`).
pub const OPENAI_COMPAT_DRIVER_ID: &str = "openai_compat.vision.v1";

/// Default maximum completion/output tokens requested on stateless structured answers.
pub const DEFAULT_OPENAI_MAX_OUTPUT_TOKENS: u32 = 1024;

/// Hard upper bound on configurable `max_output_tokens` across direct stateless drivers.
pub const MAX_DIRECT_OUTPUT_TOKENS: u32 = 16_384;

/// Fixed `top_logprobs` count emitted on `ChatCompletions` when `supports_token_logprobs == true`.
pub const OPENAI_TOP_LOGPROBS_COUNT: u8 = 5;

/// Default structured-output schema name for JSON schema constrained decoding.
pub const OBSERVER_ANSWERS_SCHEMA_NAME: &str = "fss_observer_answers";

/// Maximum error response JSON body bytes inspected by [`classify_direct_http_error`].
const MAX_ERROR_BODY_PARSE_BYTES: usize = 64 * 1024;

/// Maximum redacted diagnostic snippet length emitted inside classified HTTP errors.
const MAX_ERROR_SNIPPET_BYTES: usize = 200;

/// Internal hash tags (intentionally non-`fss.*.vN` so no unregistered domain literal exists).
const TEXT_ONLY_SOURCE_TAG: &str = "fss-internal-observer-text-only-source-v1";
const TEXT_ONLY_REDACTION_TAG: &str = "fss-internal-observer-text-only-redaction-v1";
const TEXT_ONLY_MASK_TAG: &str = "fss-internal-observer-text-only-mask-v1";
const TEXT_ONLY_EXTRA_MASK_TAG: &str = "fss-internal-observer-text-only-extra-mask-v1";
const TEXT_ONLY_OSD_TAG: &str = "fss-internal-observer-text-only-osd-v1";
const MULTI_FRAME_SOURCE_TAG: &str = "fss-internal-observer-multi-frame-source-v1";
const MULTI_FRAME_REDACTION_TAG: &str = "fss-internal-observer-multi-frame-redaction-v1";

impl ProviderCapabilities {
    /// Default capability profile for direct OpenAI-compatible vision endpoints (`ChatCompletions`
    /// or `ResponsesApi`, `32..=2048` px, up to `4` images, zero Respan gateway opt-out headers).
    #[must_use]
    pub const fn openai_compat_vision() -> Self {
        Self {
            supports_noul: true,
            supports_choice: true,
            supports_score: true,
            supports_number: true,
            supports_box2d: true,
            supports_heatmap2d: false,
            supports_images: true,
            supports_number_with_assets: true,
            supports_streaming_ws: false,
            supports_binary_ws_frames: false,
            supports_reasoning_budget_ms: false,
            supports_disable_log_header: false,
            supports_token_logprobs: false,
            min_image_edge_px: 32,
            max_image_edge_px: 2048,
            max_images_per_request: 4,
        }
    }

    /// Default capability profile for owner-hosted ON-LAN Ollama / `llama.cpp` / vLLM sidecars.
    #[must_use]
    pub const fn ollama_lan_vision() -> Self {
        Self::openai_compat_vision()
    }
}

/// Time-fenced credential lease bounded by [`MAX_SECRET_LEASE_TTL_NS`] (`900 s`, `SSO-03`).
///
/// Mirrors [`super::systemone::SystemOneBearerLease`] (whose raw token accessor is private to
/// `systemone.rs`) so direct drivers share identical zeroizing, constant-time equality, TTL,
/// generation-fencing, and `[REDACTED]` `Debug` guarantees without modifying `systemone.rs`.
pub struct DirectSecretLease {
    secret: Zeroizing<String>,
    leased_generation: u64,
    issued_at_ns: TimestampNs,
    expires_at_ns: TimestampNs,
    revoked: bool,
}

impl Clone for DirectSecretLease {
    fn clone(&self) -> Self {
        Self {
            secret: Zeroizing::new((*self.secret).clone()),
            leased_generation: self.leased_generation,
            issued_at_ns: self.issued_at_ns,
            expires_at_ns: self.expires_at_ns,
            revoked: self.revoked,
        }
    }
}

impl PartialEq for DirectSecretLease {
    fn eq(&self, other: &Self) -> bool {
        self.leased_generation == other.leased_generation
            && self.issued_at_ns == other.issued_at_ns
            && self.expires_at_ns == other.expires_at_ns
            && self.revoked == other.revoked
            && constant_time_eq(self.secret.as_bytes(), other.secret.as_bytes())
    }
}

impl Eq for DirectSecretLease {}

impl fmt::Debug for DirectSecretLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectSecretLease")
            .field("secret", &"[REDACTED]")
            .field("leased_generation", &self.leased_generation)
            .field("issued_at_ns", &self.issued_at_ns)
            .field("expires_at_ns", &self.expires_at_ns)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl DirectSecretLease {
    /// Constructs and validates a vault-borrowed secret lease (`1 ns..=900 s` TTL).
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `secret` is empty, contains non-graphic ASCII
    ///   bytes (whitespace/CTLs), or `leased_generation == 0`.
    /// - [`ObserverTransportError::LeaseExpired`] (`ERR-OBSERVER-LEASE-EXPIRED-001`) if the lease
    ///   TTL is `<= 0` or exceeds `900 s`.
    pub fn new(
        secret: Zeroizing<String>,
        leased_generation: u64,
        issued_at_ns: TimestampNs,
        expires_at_ns: TimestampNs,
    ) -> Result<Self, ObserverTransportError> {
        if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer secret token must be non-empty graphic ASCII".to_owned(),
            });
        }
        if leased_generation == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "observer secret lease generation must be >= 1".to_owned(),
            });
        }
        let Some(ttl_ns) = expires_at_ns.0.checked_sub(issued_at_ns.0) else {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "observer secret lease TTL arithmetic overflow".to_owned(),
            });
        };
        if ttl_ns <= 0 || ttl_ns > i128::from(MAX_SECRET_LEASE_TTL_NS) {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "observer secret lease TTL must be within 1ns..=900s".to_owned(),
            });
        }
        Ok(Self {
            secret,
            leased_generation,
            issued_at_ns,
            expires_at_ns,
            revoked: false,
        })
    }

    /// Validates this lease against `current_generation` and explicit timestamp `now_ns` using
    /// [`fss_vault::is_secret_lease_valid`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::LeaseExpired`] (`ERR-OBSERVER-LEASE-EXPIRED-001`) when
    /// revoked, rotated, expired, not yet valid, or exceeding `900 s`.
    pub fn validate_at(
        &self,
        current_generation: u64,
        now_ns: TimestampNs,
    ) -> Result<(), ObserverTransportError> {
        if !is_secret_lease_valid(
            self.leased_generation,
            self.issued_at_ns,
            self.expires_at_ns,
            current_generation,
            self.revoked,
            now_ns,
        ) {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "observer secret lease expired, rotated, or revoked".to_owned(),
            });
        }
        Ok(())
    }

    /// Immediately revokes this lease and overwrites the in-memory secret with an empty container.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.secret = Zeroizing::new(String::new());
    }

    /// Returns the immutable vault generation carried by this lease.
    #[must_use]
    pub const fn leased_generation(&self) -> u64 {
        self.leased_generation
    }

    /// Returns the inclusive issuance timestamp in nanoseconds.
    #[must_use]
    pub const fn issued_at_ns(&self) -> TimestampNs {
        self.issued_at_ns
    }

    /// Returns the exclusive expiry timestamp in nanoseconds.
    #[must_use]
    pub const fn expires_at_ns(&self) -> TimestampNs {
        self.expires_at_ns
    }

    /// Returns `true` iff this lease has been explicitly revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub(crate) fn as_str(&self) -> &str {
        self.secret.as_str()
    }
}

/// Authentication posture for [`OpenAiCompatObserver`] (`openai_compat.vision.v1`).
#[derive(Clone, Eq, PartialEq)]
pub enum OpenAiAuthMode {
    /// Vault-leased `Authorization: Bearer <token>` subject to `<= 900 s` TTL and generation
    /// fencing via [`fss_vault::is_secret_lease_valid`].
    BearerVaultLease {
        /// Optional currently installed bearer secret lease.
        lease: Option<DirectSecretLease>,
        /// Authoritative active vault generation; advancing this fences older leases immediately.
        current_generation: u64,
    },
    /// Unauthenticated owner-hosted ON-LAN sidecar (Ollama, `llama.cpp`, vLLM, SGLang, TGI).
    ///
    /// **Refused fail-closed** with [`ObserverTransportError::EgressDenied`] on
    /// [`ObserverExecutionTier::ExternalCloudApi`] (and `LocalPureRustFmpk`).
    NoneLocalLan,
}

impl fmt::Debug for OpenAiAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BearerVaultLease {
                lease,
                current_generation,
            } => f
                .debug_struct("BearerVaultLease")
                .field("lease", lease)
                .field("current_generation", current_generation)
                .finish(),
            Self::NoneLocalLan => f.write_str("NoneLocalLan"),
        }
    }
}

impl OpenAiAuthMode {
    /// Convenience constructor for an empty [`Self::BearerVaultLease`] awaiting token injection.
    #[must_use]
    pub const fn bearer_empty() -> Self {
        Self::BearerVaultLease {
            lease: None,
            current_generation: 0,
        }
    }

    /// Convenience constructor wrapping an already-validated [`DirectSecretLease`].
    #[must_use]
    pub const fn bearer_with_lease(lease: DirectSecretLease) -> Self {
        let current_generation = lease.leased_generation();
        Self::BearerVaultLease {
            lease: Some(lease),
            current_generation,
        }
    }
}

/// Wire endpoint shape spoken by [`OpenAiCompatObserver`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OpenAiApiVariant {
    /// OpenAI `/v1/chat/completions` (also supported by `llama.cpp`, vLLM, SGLang, and TGI).
    #[default]
    ChatCompletions,
    /// Native Ollama `/api/chat` (`messages[*].images` raw base64, `"stream": false`).
    OllamaChat,
    /// OpenAI `/v1/responses` (**unconditionally emits `"store": false`**).
    ResponsesApi,
}

impl OpenAiApiVariant {
    /// Returns the conventional HTTP request path for this API variant.
    #[must_use]
    pub const fn default_path(self) -> &'static str {
        match self {
            Self::ChatCompletions => "/v1/chat/completions",
            Self::OllamaChat => "/api/chat",
            Self::ResponsesApi => "/v1/responses",
        }
    }
}

/// Structured-output wire constraint mechanism emitted by [`OpenAiCompatObserver`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StructuredOutputMode {
    /// OpenAI strict JSON Schema (`response_format` on `ChatCompletions`, `text.format` on
    /// `ResponsesApi`).
    #[default]
    JsonSchema,
    /// Ollama native structured output schema (`"format": { ... }`).
    OllamaFormat,
    /// `llama.cpp` server GBNF grammar string (`"grammar": "..."`).
    GbnfGrammar,
    /// vLLM / SGLang / TGI guided JSON schema (`"guided_json": { ... }`).
    GuidedJson,
}

/// Structured classification result returned by [`classify_direct_http_error`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectErrorClassification {
    /// Typed, secret-free transport error with active credentials scrubbed.
    pub error: ObserverTransportError,
    /// Stable registered error ID (`ERR-OBSERVER-*` or transport code).
    pub error_code: &'static str,
    /// `true` iff the credential handle MUST be quarantined (`401` and `403` on direct endpoints).
    pub quarantine_observer_key: bool,
    /// `true` iff retrying after bounded backoff is permitted (`408`, `429`, `5xx`).
    pub retryable: bool,
}

/// Validated configuration for [`OpenAiCompatObserver`] (`openai_compat.vision.v1`).
#[derive(Clone, Eq, PartialEq)]
pub struct OpenAiCompatConfig {
    /// Validated canonical observer endpoint (`https://` or loopback-only `http://`).
    pub endpoint: ValidatedObserverEndpoint,
    /// Direct-only anti-SSRF DNS policy bound to this endpoint's execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Keep-alive HTTP/1.1 pool bounds and TLS 1.3 trust policy.
    pub http_config: HttpPoolConfig,
    /// Vault-leased bearer authentication or LAN-only unauthenticated mode.
    pub auth_mode: OpenAiAuthMode,
    /// Wire API variant (`ChatCompletions`, `OllamaChat`, or `ResponsesApi`).
    pub api_variant: OpenAiApiVariant,
    /// Structured-output constraint encoding (`JsonSchema`, `OllamaFormat`, `GbnfGrammar`, `GuidedJson`).
    pub structured_output_mode: StructuredOutputMode,
    /// When `true` on [`OpenAiApiVariant::ChatCompletions`], emits `"logprobs": true, "top_logprobs": 5`.
    pub supports_token_logprobs: bool,
    /// Immutable lineage template (`resolved_model` is updated from concrete server responses).
    pub lineage_template: ObserverLineage,
    /// Declared feature and image-edge capability profile (`supports_disable_log_header` must be `false`).
    pub capabilities: ProviderCapabilities,
    /// Maximum completion/output tokens requested (`1..=16_384`).
    pub max_output_tokens: u32,
    /// Maximum concurrent in-flight requests (`>= 1`).
    pub max_inflight_requests: u16,
    /// Cold-start HTTP timeout in milliseconds applied to the first ON-LAN socket open.
    pub cold_start_timeout_ms: u64,
    /// Whether operator explicitly permitted provider-side logging (`false` by default).
    pub allow_provider_logging: bool,
    /// Whether this endpoint is covered by a signed contractual zero-data-retention agreement.
    pub contractual_zdr: bool,
    /// Portable retention policy identifier (`validate_id`).
    pub retention_policy_id: String,
    /// Rate card used to compute `cost_micro_usd`.
    ///
    /// [`RateCard::estimate_call_micro_usd`] does not add a *separate* marginal charge for
    /// `reasoning_tokens` (avoiding double-billing). On OpenAI Chat Completions and Responses APIs,
    /// `completion_tokens` / `output_tokens` already include (and invoice) `reasoning_tokens`, so
    /// passing those reported totals through matches OpenAI billing rather than under-billing live
    /// spend caps. By contrast, backends reporting disjoint reasoning counters (such as `span-02`,
    /// Ollama reasoning counters, or Gemini's separate `thoughtsTokenCount` beside
    /// `candidatesTokenCount`) record reasoning usage in `reasoning_tokens` for audit visibility
    /// without incurring a separate rate-card surcharge.
    pub rate_card: RateCard,
    /// Explicit initial Unix timestamp in nanoseconds (zero ambient `SystemTime::now()`).
    pub clock_unix_ns: TimestampNs,
}

impl fmt::Debug for OpenAiCompatConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatConfig")
            .field("endpoint", &self.endpoint)
            .field("dns_policy", &self.dns_policy)
            .field("auth_mode", &self.auth_mode)
            .field("api_variant", &self.api_variant)
            .field("structured_output_mode", &self.structured_output_mode)
            .field("supports_token_logprobs", &self.supports_token_logprobs)
            .field("lineage_template", &self.lineage_template)
            .field("capabilities", &self.capabilities)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("max_inflight_requests", &self.max_inflight_requests)
            .field("cold_start_timeout_ms", &self.cold_start_timeout_ms)
            .field("allow_provider_logging", &self.allow_provider_logging)
            .field("contractual_zdr", &self.contractual_zdr)
            .field("retention_policy_id", &self.retention_policy_id)
            .field("rate_card", &self.rate_card)
            .field("clock_unix_ns", &self.clock_unix_ns)
            .finish()
    }
}

impl OpenAiCompatConfig {
    /// Validates tier isolation, auth posture, capability flags, lineage, rate card, and bounds.
    ///
    /// # Errors
    /// - [`ObserverTransportError::EgressDenied`] if `NoneLocalLan` is configured outside
    ///   `OwnerHostedLanSidecar`, `tier == LocalPureRustFmpk`, or endpoint/lineage/policy tiers differ.
    /// - [`ObserverTransportError::InvalidInput`] if `supports_disable_log_header == true` (this
    ///   direct driver never emits `X-Data-Respan-Params`) or any bound/identifier is invalid.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        validate_direct_tier_and_common(
            &self.endpoint,
            &self.dns_policy,
            &self.http_config,
            &self.lineage_template,
            &self.capabilities,
            &self.rate_card,
            self.max_output_tokens,
            self.max_inflight_requests,
            self.cold_start_timeout_ms,
            &self.retention_policy_id,
            matches!(self.auth_mode, OpenAiAuthMode::NoneLocalLan),
            "openai_compat.vision.v1",
        )
    }
}

/// Stateless semantic observer driver for OpenAI-compatible, Ollama, `llama.cpp`, vLLM, SGLang,
/// and TGI endpoints (`driver_id = "openai_compat.vision.v1"`).
pub struct OpenAiCompatObserver {
    config: OpenAiCompatConfig,
    pool: ObserverHttpPool,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    lease_deadline: Option<Instant>,
    quarantined_generation: Option<u64>,
    last_request_id: Option<String>,
}

impl fmt::Debug for OpenAiCompatObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatObserver")
            .field("config", &self.config)
            .field("pool", &self.pool)
            .field("key_quarantined", &self.key_quarantined())
            .field("quarantined_generation", &self.quarantined_generation)
            .field("last_request_id", &self.last_request_id)
            .finish()
    }
}

impl OpenAiCompatObserver {
    /// Validates `config` and creates a new [`OpenAiCompatObserver`] over one [`ObserverHttpPool`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed if `config` or pool setup fails validation.
    pub fn new(mut config: OpenAiCompatConfig) -> Result<Self, ObserverTransportError> {
        config.validate()?;
        config.capabilities.supports_token_logprobs = config.supports_token_logprobs
            && matches!(config.api_variant, OpenAiApiVariant::ChatCompletions);
        let pool = ObserverHttpPool::new(
            config.endpoint.clone(),
            config.dns_policy,
            config.http_config.clone(),
        )?;
        let clock_anchor = Instant::now();
        let max_observed_unix_ns = config.clock_unix_ns;
        let lease_deadline = match &config.auth_mode {
            OpenAiAuthMode::BearerVaultLease {
                lease: Some(active),
                ..
            } if !active.is_revoked() => Some(compute_lease_deadline(
                clock_anchor,
                max_observed_unix_ns,
                active.expires_at_ns(),
            )),
            _ => None,
        };
        Ok(Self {
            config,
            pool,
            clock_anchor,
            max_observed_unix_ns,
            lease_deadline,
            quarantined_generation: None,
            last_request_id: None,
        })
    }

    /// Borrows the validated immutable configuration.
    #[must_use]
    pub const fn config(&self) -> &OpenAiCompatConfig {
        &self.config
    }

    fn effective_unix_ns(&self, now_instant: Instant) -> TimestampNs {
        let advanced =
            advance_explicit_unix_ns_at(self.config.clock_unix_ns, self.clock_anchor, now_instant);
        TimestampNs(advanced.0.max(self.max_observed_unix_ns.0))
    }

    fn observe_unix_ns(&mut self) -> (Instant, TimestampNs) {
        let now_instant = Instant::now();
        let effective = self.effective_unix_ns(now_instant);
        self.max_observed_unix_ns = effective;
        (now_instant, effective)
    }

    /// Advances the explicit Unix clock reference (`TimestampNs`, zero `SystemTime::now()`).
    ///
    /// Enforces a monotonic high-water mark (`max_observed_unix_ns`) so stepping the caller clock
    /// backward can never resurrect an expired lease or rewind [`Self::current_unix_ns`].
    pub fn set_clock_unix_ns(&mut self, now_unix_ns: TimestampNs) {
        let (now_instant, prior_effective) = self.observe_unix_ns();
        let next = TimestampNs(now_unix_ns.0.max(prior_effective.0));
        self.max_observed_unix_ns = next;
        self.config.clock_unix_ns = next;
        self.clock_anchor = now_instant;
    }

    /// Returns the explicit Unix timestamp advanced monotonically since `clock_anchor` and clamped
    /// below by `max_observed_unix_ns`.
    #[must_use]
    pub fn current_unix_ns(&self) -> TimestampNs {
        self.effective_unix_ns(Instant::now())
    }

    /// Installs a fresh bearer token in a bounded `900 s` lease starting at
    /// [`Self::current_unix_ns`], advancing generation strictly via `checked_add(1)`, refreshing
    /// the monotonic deadline, clearing any prior key quarantine, and dropping idle sockets.
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `auth_mode` is `NoneLocalLan`, generation
    ///   would overflow `u64::MAX`, or the token contains invalid bytes.
    /// - [`ObserverTransportError::LeaseExpired`] if expiry arithmetic overflows or validation fails.
    pub fn set_bearer_token(
        &mut self,
        token: Zeroizing<String>,
    ) -> Result<(), ObserverTransportError> {
        let (_, now) = self.observe_unix_ns();
        let current_gen = match &self.config.auth_mode {
            OpenAiAuthMode::BearerVaultLease {
                current_generation, ..
            } => *current_generation,
            OpenAiAuthMode::NoneLocalLan => {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "cannot set bearer token when auth_mode is NoneLocalLan".to_owned(),
                });
            }
        };
        let lease = mint_direct_secret_lease(token, current_gen, now)?;
        self.set_bearer_lease(lease)
    }

    /// Installs an explicit caller-borrowed [`DirectSecretLease`], requiring a non-revoked lease
    /// valid at the monotonic Unix high-water mark with a strictly newer generation (or matching
    /// `current_generation` when unquarantined and no lease for the current generation is present),
    /// clearing key quarantine only on a strictly newer valid lease, updating the monotonic
    /// deadline, and dropping all idle sockets.
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `auth_mode` is `NoneLocalLan`.
    /// - [`ObserverTransportError::LeaseExpired`] if the lease is revoked, stale/replayed, expired,
    ///   not yet valid, or exceeds `MAX_SECRET_LEASE_TTL_NS`.
    pub fn set_bearer_lease(
        &mut self,
        lease: DirectSecretLease,
    ) -> Result<(), ObserverTransportError> {
        let (now_instant, effective_now) = self.observe_unix_ns();
        match &mut self.config.auth_mode {
            OpenAiAuthMode::BearerVaultLease {
                lease: slot,
                current_generation,
            } => install_direct_secret_lease(
                slot,
                current_generation,
                &mut self.quarantined_generation,
                &mut self.lease_deadline,
                &mut self.pool,
                lease,
                now_instant,
                effective_now,
            ),
            OpenAiAuthMode::NoneLocalLan => Err(ObserverTransportError::InvalidInput {
                detail: "cannot set bearer lease when auth_mode is NoneLocalLan".to_owned(),
            }),
        }
    }

    /// Monotonically advances the authoritative secret generation (ignoring rollbacks where
    /// `new_generation <= current_generation`), revokes any cached lease from an older generation,
    /// and drops all idle pooled connections.
    pub fn rotate_secret_generation(&mut self, new_generation: u64) {
        if let OpenAiAuthMode::BearerVaultLease {
            lease: slot,
            current_generation,
        } = &mut self.config.auth_mode
        {
            rotate_direct_secret_generation(
                slot,
                current_generation,
                &mut self.lease_deadline,
                &mut self.pool,
                new_generation,
            );
        }
    }

    /// Immediately revokes and wipes any cached bearer token and drops all idle connections.
    pub fn clear_bearer_token(&mut self) {
        if let OpenAiAuthMode::BearerVaultLease { lease, .. } = &mut self.config.auth_mode
            && let Some(active) = lease.as_mut()
        {
            active.revoke();
        }
        self.lease_deadline = None;
        self.pool.clear_idle();
    }

    /// Returns `true` iff this driver's direct credential handle is quarantined (`401` or `403`).
    #[must_use]
    pub const fn key_quarantined(&self) -> bool {
        self.quarantined_generation.is_some()
    }

    /// Returns the most recent sanitized `x-request-id` response header value, if any.
    #[must_use]
    pub fn last_request_id(&self) -> Option<&str> {
        self.last_request_id.as_deref()
    }

    /// Returns the cumulative count of responses served over reused keep-alive sockets.
    #[must_use]
    pub const fn reused_connection_count(&self) -> u64 {
        self.pool.reused_connection_count()
    }

    /// Returns the cumulative count of fresh TCP/TLS connections opened by the pool.
    #[must_use]
    pub const fn total_connections_opened(&self) -> u64 {
        self.pool.total_connections_opened()
    }

    /// Sends best-effort TLS `close_notify` and drops all cached idle sockets.
    pub fn clear_idle_connections(&mut self) {
        self.pool.clear_idle();
    }

    /// Evaluates one bounded [`ObserverBeatRequest`] using an explicit [`EntropySource`].
    ///
    /// # Errors
    /// Returns secret-free [`ObserverTransportError`] fail-closed on any validation, lease,
    /// quarantine, network, redirect, HTTP error, or response-schema violation.
    pub fn evaluate_with_entropy(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "openai_compat evaluate cancelled before validation".to_owned(),
            });
        }
        self.config.validate()?;
        validate_stateless_beat_request(req, &self.config.capabilities, OPENAI_COMPAT_DRIVER_ID)?;

        let (now_instant, now_unix_ns) = self.observe_unix_ns();
        let (secret_headers, active_secret) = self.build_auth_headers(now_instant, now_unix_ns)?;
        let headers = vec![HttpHeader::new("Content-Type", "application/json")?];
        let body_bytes = self.build_request_body(req)?;
        let timeout_ms = effective_direct_timeout_ms(
            self.config.dns_policy.tier,
            self.pool.total_connections_opened(),
            self.config.http_config.io_timeout_ms,
            self.config.cold_start_timeout_ms,
        );

        let started = Instant::now();
        let resp = self.pool.send_request_with_timeout_and_entropy(
            "POST",
            self.config.endpoint.path_and_query(),
            &headers,
            &secret_headers,
            body_bytes.as_slice(),
            timeout_ms,
            now_unix_ns,
            cancel,
            entropy,
        )?;
        drop(body_bytes);

        let request_id = extract_safe_request_id(
            resp.header("x-request-id"),
            active_secret.as_deref().map(String::as_str),
        );
        self.last_request_id.clone_from(&request_id);

        if !(200..=299).contains(&resp.status) {
            let classified = classify_direct_http_error(
                resp.status,
                &resp.body,
                resp.header("retry-after"),
                active_secret.as_deref().map(String::as_str),
                false,
            );
            if classified.quarantine_observer_key {
                let (slot, current_gen) = match &mut self.config.auth_mode {
                    OpenAiAuthMode::BearerVaultLease {
                        lease,
                        current_generation,
                    } => (Some(lease), *current_generation),
                    OpenAiAuthMode::NoneLocalLan => (None, 0),
                };
                quarantine_direct_secret(
                    slot,
                    current_gen,
                    &mut self.quarantined_generation,
                    &mut self.lease_deadline,
                    &mut self.pool,
                );
            }
            return Err(classified.error);
        }

        let elapsed_ns = i128::try_from(started.elapsed().as_nanos()).unwrap_or(i128::MAX);
        let answered_monotonic_ns =
            TimestampNs(req.capture_monotonic_ns.0.saturating_add(elapsed_ns));
        self.parse_success_receipt(req, &resp, request_id, answered_monotonic_ns)
    }

    fn build_auth_headers(
        &self,
        now_instant: Instant,
        now_unix_ns: TimestampNs,
    ) -> Result<(Vec<SecretHeader>, Option<Zeroizing<String>>), ObserverTransportError> {
        if self.quarantined_generation.is_some() {
            return Err(ObserverTransportError::AuthRejected {
                detail: format!(
                    "{ERR_OBSERVER_AUTH_001}: observer credential handle is quarantined; rotate or replace lease before retrying"
                ),
            });
        }
        match &self.config.auth_mode {
            OpenAiAuthMode::NoneLocalLan => {
                if self.config.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail:
                            "OpenAiAuthMode::NoneLocalLan is forbidden outside OwnerHostedLanSidecar"
                                .to_owned(),
                    });
                }
                Ok((Vec::new(), None))
            }
            OpenAiAuthMode::BearerVaultLease {
                lease,
                current_generation,
            } => {
                let Some(active) = lease.as_ref() else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "no active openai_compat bearer vault lease is loaded".to_owned(),
                    });
                };
                active.validate_at(*current_generation, now_unix_ns)?;
                let Some(deadline) = self.lease_deadline else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "openai_compat bearer vault lease missing monotonic deadline"
                            .to_owned(),
                    });
                };
                if now_instant >= deadline {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "openai_compat bearer vault lease monotonic deadline expired"
                            .to_owned(),
                    });
                }
                let hdr = SecretHeader::bearer(active.as_str())?;
                Ok((vec![hdr], Some(Zeroizing::new(active.as_str().to_owned()))))
            }
        }
    }

    fn build_request_body(
        &self,
        req: &ObserverBeatRequest,
    ) -> Result<Zeroizing<Vec<u8>>, ObserverTransportError> {
        let prompt = build_user_prompt_text(req)?;
        let mut out = Zeroizing::new(String::new());
        out.push_str(r#"{"model":"#);
        push_json_string(&mut out, &self.config.lineage_template.requested_model);

        match self.config.api_variant {
            OpenAiApiVariant::ChatCompletions => {
                out.push_str(r#","temperature":0,"stream":false,"max_tokens":"#);
                out.push_str(&self.config.max_output_tokens.to_string());
                if self.config.supports_token_logprobs {
                    out.push_str(r#","logprobs":true,"top_logprobs":"#);
                    out.push_str(&OPENAI_TOP_LOGPROBS_COUNT.to_string());
                }
                out.push_str(r#","messages":[{"role":"system","content":"#);
                push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);
                out.push_str(r#"},{"role":"user","content":[{"type":"text","text":"#);
                push_json_string(&mut out, &prompt);
                out.push('}');
                for frame in &req.frames {
                    let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
                    out.push_str(
                        r#",{"type":"image_url","image_url":{"url":"data:image/jpeg;base64,"#,
                    );
                    out.push_str(&b64);
                    out.push_str(r#""}}"#);
                }
                out.push_str("]}]");
                push_structured_output_field(
                    &mut out,
                    self.config.api_variant,
                    self.config.structured_output_mode,
                    &req.question_contract,
                )?;
            }
            OpenAiApiVariant::OllamaChat => {
                out.push_str(r#","stream":false,"options":{"temperature":0,"num_predict":"#);
                out.push_str(&self.config.max_output_tokens.to_string());
                out.push_str(r#"},"messages":[{"role":"system","content":"#);
                push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);
                out.push_str(r#"},{"role":"user","content":"#);
                push_json_string(&mut out, &prompt);
                if !req.frames.is_empty() {
                    out.push_str(r#","images":["#);
                    for (idx, frame) in req.frames.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
                        push_json_string(&mut out, &b64);
                    }
                    out.push(']');
                }
                out.push_str("}]");
                push_structured_output_field(
                    &mut out,
                    self.config.api_variant,
                    self.config.structured_output_mode,
                    &req.question_contract,
                )?;
            }
            OpenAiApiVariant::ResponsesApi => {
                // Hard privacy invariant: OpenAI Responses API MUST unconditionally opt out of storage.
                out.push_str(
                    r#","store":false,"temperature":0,"stream":false,"max_output_tokens":"#,
                );
                out.push_str(&self.config.max_output_tokens.to_string());
                out.push_str(r#","instructions":"#);
                push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);
                out.push_str(r#","input":[{"role":"user","content":[{"type":"input_text","text":"#);
                push_json_string(&mut out, &prompt);
                out.push('}');
                for frame in &req.frames {
                    let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
                    out.push_str(r#",{"type":"input_image","image_url":"data:image/jpeg;base64,"#);
                    out.push_str(&b64);
                    out.push_str(r#""}"#);
                }
                out.push_str("]}]");
                push_structured_output_field(
                    &mut out,
                    self.config.api_variant,
                    self.config.structured_output_mode,
                    &req.question_contract,
                )?;
            }
        }

        out.push('}');
        Ok(Zeroizing::new(out.as_bytes().to_vec()))
    }

    fn parse_success_receipt(
        &self,
        req: &ObserverBeatRequest,
        resp: &HttpResponse,
        provider_log_id: Option<String>,
        answered_monotonic_ns: TimestampNs,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        let max_bytes = self.config.http_config.max_body_bytes;
        let root = parse_json_bounded(&resp.body, max_bytes)?;
        let raw_model = root.get("model").and_then(JsonVal::as_str).ok_or_else(|| {
            ObserverTransportError::ProtocolError {
                detail: "openai_compat response missing concrete 'model' string".to_owned(),
            }
        })?;
        let resolved_model = validate_resolved_model(raw_model, &self.config.lineage_template)?;

        let (payload_val, input_tokens, output_tokens, reasoning_tokens, provider_latency_ms) =
            match self.config.api_variant {
                OpenAiApiVariant::ChatCompletions => {
                    let payload = extract_chat_completions_payload(&root, max_bytes)?;
                    let (in_tok, out_tok, reason_tok) = extract_openai_usage(&root)?;
                    let lat = parse_processing_ms_header(resp);
                    (payload, in_tok, out_tok, reason_tok, lat)
                }
                OpenAiApiVariant::OllamaChat => {
                    let payload = extract_ollama_chat_payload(&root, max_bytes)?;
                    let (in_tok, out_tok, reason_tok) = extract_ollama_usage(&root)?;
                    let lat = match root.get("total_duration") {
                        None | Some(JsonVal::Null) => parse_processing_ms_header(resp),
                        Some(v) => {
                            let ns = v.as_u64().ok_or_else(|| {
                                ObserverTransportError::ProtocolError {
                                    detail:
                                        "ollama response total_duration must be non-negative integer"
                                            .to_owned(),
                                }
                            })?;
                            Some(u32::try_from(ns / 1_000_000).unwrap_or(u32::MAX))
                        }
                    };
                    (payload, in_tok, out_tok, reason_tok, lat)
                }
                OpenAiApiVariant::ResponsesApi => {
                    let payload = extract_responses_api_payload(&root, max_bytes)?;
                    let (in_tok, out_tok, reason_tok) = extract_openai_usage(&root)?;
                    let lat = parse_processing_ms_header(resp);
                    (payload, in_tok, out_tok, reason_tok, lat)
                }
            };

        let parsed_answers = parse_answers_object(req, &payload_val)?;
        let opt_out_requested = matches!(self.config.api_variant, OpenAiApiVariant::ResponsesApi)
            && self.config.dns_policy.tier == ObserverExecutionTier::ExternalCloudApi;
        let retention_class = direct_retention_class(
            self.config.dns_policy.tier,
            self.config.allow_provider_logging,
            self.config.contractual_zdr,
            opt_out_requested,
        );

        assemble_beat_receipt(ReceiptBuildInput {
            req,
            lineage_template: &self.config.lineage_template,
            resolved_model,
            parsed_answers,
            rate_card: &self.config.rate_card,
            input_tokens,
            output_tokens,
            reasoning_tokens,
            provider_latency_ms,
            provider_log_id,
            provider_logging_opt_out_requested: opt_out_requested,
            provider_cache_opt_out_requested: false,
            provider_retention_contract: retention_class,
            answered_monotonic_ns,
        })
    }
}

impl StatelessSemanticObserver for OpenAiCompatObserver {
    fn driver_id(&self) -> &str {
        OPENAI_COMPAT_DRIVER_ID
    }

    fn capabilities(&self) -> &ProviderCapabilities {
        &self.config.capabilities
    }

    fn evaluate(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        let mut entropy = OsEntropy::new();
        self.evaluate_with_entropy(req, cancel, &mut entropy)
    }
}

fn parse_processing_ms_header(resp: &HttpResponse) -> Option<u32> {
    let raw = resp.header("openai-processing-ms")?.trim_ascii();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<u64>().ok()?;
    Some(u32::try_from(val).unwrap_or(u32::MAX))
}

fn extract_chat_completions_payload(
    root: &JsonVal,
    max_bytes: usize,
) -> Result<JsonVal, ObserverTransportError> {
    let choices = root
        .get("choices")
        .and_then(JsonVal::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "chat completions response missing non-empty 'choices' array".to_owned(),
        })?;
    let msg = choices[0]
        .get("message")
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "chat completions choice[0] missing 'message' object".to_owned(),
        })?;
    let content = msg
        .get("content")
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "chat completions message missing 'content' field".to_owned(),
        })?;
    parse_message_content_json(content, max_bytes)
}

fn extract_ollama_chat_payload(
    root: &JsonVal,
    max_bytes: usize,
) -> Result<JsonVal, ObserverTransportError> {
    let msg = root
        .get("message")
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "ollama chat response missing 'message' object".to_owned(),
        })?;
    let content = msg
        .get("content")
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "ollama chat message missing 'content' field".to_owned(),
        })?;
    parse_message_content_json(content, max_bytes)
}

fn extract_responses_api_payload(
    root: &JsonVal,
    max_bytes: usize,
) -> Result<JsonVal, ObserverTransportError> {
    if let Some(text) = root
        .get("output_text")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
    {
        return parse_json_bounded(text.as_bytes(), max_bytes);
    }
    let output_items = root
        .get("output")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "responses API payload missing 'output' array or 'output_text'".to_owned(),
        })?;
    let mut joined = String::new();
    for item in output_items {
        if item.get("type").and_then(JsonVal::as_str) == Some("message")
            && let Some(parts) = item.get("content").and_then(JsonVal::as_array)
        {
            for part in parts {
                let ptype = part.get("type").and_then(JsonVal::as_str);
                if matches!(ptype, Some("output_text" | "text"))
                    && let Some(text) = part.get("text").and_then(JsonVal::as_str)
                {
                    if joined.len().saturating_add(text.len()) > max_bytes {
                        return Err(ObserverTransportError::ProtocolError {
                            detail: "responses API output text exceeds max_body_bytes".to_owned(),
                        });
                    }
                    joined.push_str(text);
                }
            }
        }
    }
    if joined.is_empty() {
        return Err(ObserverTransportError::ProtocolError {
            detail: "responses API output contained no message output_text payload".to_owned(),
        });
    }
    parse_json_bounded(joined.as_bytes(), max_bytes)
}

fn parse_message_content_json(
    content: &JsonVal,
    max_bytes: usize,
) -> Result<JsonVal, ObserverTransportError> {
    match content {
        JsonVal::Str(text) => parse_json_bounded(text.as_bytes(), max_bytes),
        JsonVal::Object(_) => Ok(content.clone()),
        JsonVal::Array(parts) => {
            let mut joined = String::new();
            for part in parts {
                if part.get("type").and_then(JsonVal::as_str) == Some("text")
                    && let Some(text) = part.get("text").and_then(JsonVal::as_str)
                {
                    if joined.len().saturating_add(text.len()) > max_bytes {
                        return Err(ObserverTransportError::ProtocolError {
                            detail: "message text parts exceed max_body_bytes".to_owned(),
                        });
                    }
                    joined.push_str(text);
                }
            }
            if joined.is_empty() {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "message content array contained no text parts".to_owned(),
                });
            }
            parse_json_bounded(joined.as_bytes(), max_bytes)
        }
        _ => Err(ObserverTransportError::ProtocolError {
            detail: "message content must be a JSON string, object, or text-part array".to_owned(),
        }),
    }
}

/// Extracts `(input_tokens, output_tokens, reasoning_tokens)` from OpenAI Chat Completions or
/// Responses API usage objects.
///
/// [`RateCard::estimate_call_micro_usd`] intentionally adds **no separate charge** for
/// `reasoning_tokens` so callers are never double-billed. OpenAI's own `completion_tokens` (Chat
/// Completions) and `output_tokens` (Responses API) already include — and invoice — reasoning
/// tokens, so passing the reported total through unchanged matches OpenAI billing rather than
/// under-billing live caps. Compare this with disjoint reasoning counters on `span-02`, Ollama,
/// and Gemini (where `thoughtsTokenCount` is reported outside `candidatesTokenCount` and carries
/// zero separate marginal charge in `RateCard::estimate_call_micro_usd`).
fn extract_openai_usage(root: &JsonVal) -> Result<(u64, u64, Option<u64>), ObserverTransportError> {
    let usage = root
        .get("usage")
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "openai_compat response missing 'usage' object".to_owned(),
        })?;
    let input_tokens = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "openai_compat usage missing non-negative prompt_tokens/input_tokens"
                .to_owned(),
        })?;
    // OpenAI reports `completion_tokens` / `output_tokens` inclusive of billed reasoning tokens;
    // keep the raw total because `RateCard::estimate_call_micro_usd` does not add `reasoning_tokens`.
    let output_tokens = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "openai_compat usage missing non-negative completion_tokens/output_tokens"
                .to_owned(),
        })?;
    let raw_reasoning = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .or_else(|| {
            usage
                .get("output_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
        })
        .or_else(|| usage.get("reasoning_tokens"));
    let reasoning_tokens = match raw_reasoning {
        None | Some(JsonVal::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "openai_compat reasoning_tokens must be a non-negative integer"
                        .to_owned(),
                })?,
        ),
    };
    Ok((input_tokens, output_tokens, reasoning_tokens))
}

fn extract_ollama_usage(root: &JsonVal) -> Result<(u64, u64, Option<u64>), ObserverTransportError> {
    if matches!(root.get("usage"), Some(JsonVal::Object(_))) {
        return extract_openai_usage(root);
    }
    let input_tokens = root
        .get("prompt_eval_count")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "ollama response missing non-negative prompt_eval_count".to_owned(),
        })?;
    let output_tokens = root
        .get("eval_count")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "ollama response missing non-negative eval_count".to_owned(),
        })?;
    Ok((input_tokens, output_tokens, None))
}

fn push_structured_output_field(
    out: &mut String,
    variant: OpenAiApiVariant,
    mode: StructuredOutputMode,
    contract: &QuestionContract,
) -> Result<(), ObserverTransportError> {
    match mode {
        StructuredOutputMode::JsonSchema => {
            let schema = build_answers_json_schema_with_mode(contract, true)?;
            match variant {
                OpenAiApiVariant::ResponsesApi => {
                    out.push_str(r#","text":{"format":{"type":"json_schema","name":"#);
                    push_json_string(out, OBSERVER_ANSWERS_SCHEMA_NAME);
                    out.push_str(r#","strict":true,"schema":"#);
                    out.push_str(&schema);
                    out.push_str("}}");
                }
                OpenAiApiVariant::ChatCompletions | OpenAiApiVariant::OllamaChat => {
                    out.push_str(
                        r#","response_format":{"type":"json_schema","json_schema":{"name":"#,
                    );
                    push_json_string(out, OBSERVER_ANSWERS_SCHEMA_NAME);
                    out.push_str(r#","strict":true,"schema":"#);
                    out.push_str(&schema);
                    out.push_str("}}");
                }
            }
        }
        StructuredOutputMode::OllamaFormat => {
            let schema = build_answers_json_schema(contract)?;
            out.push_str(r#","format":"#);
            out.push_str(&schema);
        }
        StructuredOutputMode::GbnfGrammar => {
            let grammar = build_answers_gbnf_grammar(contract);
            out.push_str(r#","grammar":"#);
            push_json_string(out, &grammar);
        }
        StructuredOutputMode::GuidedJson => {
            let schema = build_answers_json_schema(contract)?;
            out.push_str(r#","guided_json":"#);
            out.push_str(&schema);
        }
    }
    Ok(())
}

/// Generates a compact, bounded GBNF grammar constraining `llama.cpp` output to the exact
/// `{"answers": { "<qid>": ... }}` object declared in `contract`.
#[must_use]
pub fn build_answers_gbnf_grammar(contract: &QuestionContract) -> String {
    let mut g = String::new();
    g.push_str("root ::= \"{\" ws \"\\\"answers\\\"\" ws \":\" ws \"{\" ws ");
    for (idx, q) in contract.questions.iter().enumerate() {
        if idx > 0 {
            g.push_str("\",\" ws ");
        }
        g.push_str("\"\\\"");
        for ch in q.question_id.chars() {
            match ch {
                '"' => g.push_str("\\\\\\\""),
                '\\' => g.push_str("\\\\\\\\"),
                c if (c as u32) < 0x20 || c == '\x7f' => {
                    g.push_str(&format!("\\\\u{:04x}", c as u32));
                }
                c => g.push(c),
            }
        }
        g.push_str("\\\"\" ws \":\" ws answer-val ");
    }
    g.push_str("\"}\" ws \"}\" ws\n");
    g.push_str(
        "answer-val ::= \"{\" ws (pair (\",\" ws pair)*)? \"}\" ws\n\
         pair ::= string \":\" ws value\n\
         value ::= answer-val | array | string | number | \"true\" ws | \"false\" ws | \"null\" ws\n\
         array ::= \"[\" ws (value (\",\" ws value)*)? \"]\" ws\n\
         string ::= \"\\\"\" ([^\"\\\\\\x00-\\x1f] | \"\\\\\" [\"\\\\/bfnrt])* \"\\\"\" ws\n\
         number ::= \"-\"? ([0-9] | [1-9] [0-9]*) (\".\" [0-9]+)? ([eE] [+-]? [0-9]+)? ws\n\
         ws ::= [ \\t\\n\\r]*\n",
    );
    g
}

// ---------------------------------------------------------------------------
// Shared pub(crate) helpers reused by `openai_compat`, `anthropic`, `gemini`.
// ---------------------------------------------------------------------------

/// Classifies a non-`2xx` HTTP response from a **direct** (non-Respan) observer endpoint.
///
/// Direct endpoints (`is_respan_gateway == false`) **always** map both `401` and `403` to
/// [`ObserverTransportError::AuthRejected`] (`ERR-OBSERVER-AUTH-001`) with
/// `quarantine_observer_key = true`. Any verbatim occurrence of `active_secret` is scrubbed.
#[must_use]
pub fn classify_direct_http_error(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    active_secret: Option<&str>,
    treat_529_as_overloaded: bool,
) -> DirectErrorClassification {
    let (raw_msg, pre_truncated) = extract_provider_error_message(body);
    let safe_msg = redact_error_snippet_with_secret_truncated(
        &raw_msg,
        MAX_ERROR_SNIPPET_BYTES,
        active_secret,
        pre_truncated,
    );
    let msg = if safe_msg.is_empty() {
        "no detail provided".to_owned()
    } else {
        safe_msg
    };

    match status {
        300..=399 => DirectErrorClassification {
            error: ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: format!(
                    "HTTP {status} redirect refused fail-closed; direct observer never follows redirects"
                ),
            },
            error_code: super::ERR_OBSERVER_EGRESS_DENIED_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        400 => DirectErrorClassification {
            error: ObserverTransportError::CapabilityUnsupported {
                detail: format!("{ERR_OBSERVER_CAPABILITY_001}: HTTP 400: {msg}"),
            },
            error_code: ERR_OBSERVER_CAPABILITY_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        401 | 403 => DirectErrorClassification {
            error: ObserverTransportError::AuthRejected {
                detail: format!("{ERR_OBSERVER_AUTH_001}: HTTP {status} rejected: {msg}"),
            },
            error_code: ERR_OBSERVER_AUTH_001,
            quarantine_observer_key: true,
            retryable: false,
        },
        402 => DirectErrorClassification {
            error: ObserverTransportError::CreditsExhausted {
                detail: format!("{ERR_OBSERVER_CREDITS_001}: HTTP 402 credits exhausted: {msg}"),
            },
            error_code: ERR_OBSERVER_CREDITS_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        408 | 504 => DirectErrorClassification {
            error: ObserverTransportError::Timeout {
                detail: format!("HTTP {status} upstream timeout: {msg}"),
            },
            error_code: "observer_timeout",
            quarantine_observer_key: false,
            retryable: true,
        },
        429 => DirectErrorClassification {
            error: ObserverTransportError::RateLimited {
                retry_after_secs: parse_retry_after_secs(retry_after),
            },
            error_code: "observer_rate_limited",
            quarantine_observer_key: false,
            retryable: true,
        },
        529 if treat_529_as_overloaded => DirectErrorClassification {
            error: ObserverTransportError::RateLimited {
                retry_after_secs: parse_retry_after_secs(retry_after),
            },
            error_code: "observer_rate_limited",
            quarantine_observer_key: false,
            retryable: true,
        },
        500..=599 => DirectErrorClassification {
            error: ObserverTransportError::ServerError {
                status,
                detail: format!("HTTP {status} upstream server error: {msg}"),
            },
            error_code: "observer_server_error",
            quarantine_observer_key: false,
            retryable: true,
        },
        other => DirectErrorClassification {
            error: ObserverTransportError::ProtocolError {
                detail: format!("HTTP {other} unexpected error response: {msg}"),
            },
            error_code: "observer_protocol_error",
            quarantine_observer_key: false,
            retryable: false,
        },
    }
}

fn extract_provider_error_message(body: &[u8]) -> (Zeroizing<String>, bool) {
    if body.is_empty() {
        return (Zeroizing::new("empty error body".to_owned()), false);
    }
    let slice = &body[..body.len().min(MAX_ERROR_BODY_PARSE_BYTES)];
    if let Ok(json) = parse_json_bounded(slice, MAX_ERROR_BODY_PARSE_BYTES) {
        if let Some(err_val) = json.get("error") {
            if let Some(msg) = err_val.as_str() {
                return (Zeroizing::new(msg.to_owned()), false);
            }
            let kind = err_val
                .get("type")
                .or_else(|| err_val.get("status"))
                .and_then(JsonVal::as_str);
            let msg = err_val.get("message").and_then(JsonVal::as_str);
            let combined = match (kind, msg) {
                (Some(k), Some(m)) if !k.is_empty() && !m.is_empty() => format!("{k}: {m}"),
                (_, Some(m)) if !m.is_empty() => m.to_owned(),
                (Some(k), _) if !k.is_empty() => k.to_owned(),
                _ => "provider error response".to_owned(),
            };
            return (Zeroizing::new(combined), false);
        }
        if let Some(detail_val) = json.get("detail") {
            if let Some(text) = detail_val.as_str() {
                return (Zeroizing::new(text.to_owned()), false);
            }
            if let Some(msg) = detail_val
                .get("message")
                .or_else(|| detail_val.get("msg"))
                .and_then(JsonVal::as_str)
            {
                return (Zeroizing::new(msg.to_owned()), false);
            }
        }
    }
    let lossy = Zeroizing::new(String::from_utf8_lossy(slice).into_owned());
    let trimmed = lossy.trim_start_matches(|ch: char| {
        ch.is_whitespace() || ch.is_control() || is_forbidden_control_or_format(ch)
    });
    let mut end = trimmed.len().min(16_388);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let pre_truncated = body.len() > slice.len() || end < trimmed.len();
    (Zeroizing::new(trimmed[..end].to_owned()), pre_truncated)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_direct_tier_and_common(
    endpoint: &ValidatedObserverEndpoint,
    dns_policy: &ObserverDnsPolicy,
    http_config: &HttpPoolConfig,
    lineage_template: &ObserverLineage,
    capabilities: &ProviderCapabilities,
    rate_card: &RateCard,
    max_output_tokens: u32,
    max_inflight_requests: u16,
    cold_start_timeout_ms: u64,
    retention_policy_id: &str,
    is_none_local_lan: bool,
    driver_label: &str,
) -> Result<(), ObserverTransportError> {
    dns_policy.validate_policy()?;
    if !matches!(endpoint.scheme(), "https" | "http") {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!("{driver_label} endpoint scheme must be 'https' or 'http'"),
        });
    }
    if dns_policy.tier == ObserverExecutionTier::LocalPureRustFmpk {
        return Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!("LocalPureRustFmpk tier prohibits {driver_label} network driver"),
        });
    }
    if endpoint.tier() != dns_policy.tier || lineage_template.tier != dns_policy.tier {
        return Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!(
                "{driver_label} endpoint, lineage_template, and dns_policy tiers must match"
            ),
        });
    }
    if is_none_local_lan && dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
        return Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!(
                "NoneLocalLan auth mode is forbidden on ExternalCloudApi for {driver_label}"
            ),
        });
    }
    if capabilities.supports_disable_log_header {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!(
                "{driver_label} is a direct endpoint and must set supports_disable_log_header = false"
            ),
        });
    }
    if capabilities.supports_reasoning_budget_ms {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!(
                "{driver_label} does not support reasoning budgets and must set supports_reasoning_budget_ms = false"
            ),
        });
    }
    lineage_template.validate()?;
    capabilities.validate()?;
    http_config.validate(endpoint.is_tls())?;
    rate_card.validate()?;
    if max_output_tokens == 0 || max_output_tokens > MAX_DIRECT_OUTPUT_TOKENS {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!(
                "{driver_label} max_output_tokens must be within 1..={MAX_DIRECT_OUTPUT_TOKENS}"
            ),
        });
    }
    if max_inflight_requests == 0 {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!("{driver_label} max_inflight_requests must be >= 1"),
        });
    }
    if cold_start_timeout_ms == 0 || cold_start_timeout_ms > MAX_HTTP_IO_TIMEOUT_MS {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!(
                "{driver_label} cold_start_timeout_ms must be within 1..={MAX_HTTP_IO_TIMEOUT_MS}"
            ),
        });
    }
    validate_id(retention_policy_id).map_err(|_| ObserverTransportError::InvalidInput {
        detail: format!("{driver_label} retention_policy_id is invalid"),
    })?;
    Ok(())
}

pub(crate) fn validate_stateless_beat_request(
    req: &ObserverBeatRequest,
    capabilities: &ProviderCapabilities,
    driver_label: &str,
) -> Result<(), ObserverTransportError> {
    req.validate_for_capabilities(capabilities)?;
    if req.reasoning_budget_ms.is_some() || req.reasoning_mode.is_some() {
        return Err(ObserverTransportError::CapabilityUnsupported {
            detail: format!(
                "{driver_label} does not support per-request reasoning_budget_ms or reasoning_mode overrides"
            ),
        });
    }
    if req.frames.is_empty() && req.structured_state_json.is_none() {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!(
                "{driver_label} requires 1..=max_images_per_request redacted frames or structured_state_json"
            ),
        });
    }
    Ok(())
}

pub(crate) fn advance_explicit_unix_ns_at(
    base: TimestampNs,
    anchor: Instant,
    now_instant: Instant,
) -> TimestampNs {
    let elapsed_ns = i128::try_from(now_instant.saturating_duration_since(anchor).as_nanos())
        .unwrap_or(i128::MAX);
    TimestampNs(base.0.saturating_add(elapsed_ns))
}

pub(crate) fn compute_lease_deadline(
    now_instant: Instant,
    effective_now_ns: TimestampNs,
    expires_at_ns: TimestampNs,
) -> Instant {
    let remaining_ns = expires_at_ns.0.saturating_sub(effective_now_ns.0);
    if remaining_ns <= 0 {
        return now_instant;
    }
    let capped_ns = u64::try_from(remaining_ns.min(i128::from(MAX_SECRET_LEASE_TTL_NS)))
        .unwrap_or(MAX_SECRET_LEASE_TTL_NS);
    now_instant
        .checked_add(Duration::from_nanos(capped_ns))
        .unwrap_or(now_instant)
}

pub(crate) fn mint_direct_secret_lease(
    secret: Zeroizing<String>,
    current_generation: u64,
    now_unix_ns: TimestampNs,
) -> Result<DirectSecretLease, ObserverTransportError> {
    let next_gen =
        current_generation
            .checked_add(1)
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "observer secret lease generation overflow (u64::MAX)".to_owned(),
            })?;
    let expires = now_unix_ns
        .0
        .checked_add(i128::from(MAX_SECRET_LEASE_TTL_NS))
        .map(TimestampNs)
        .ok_or_else(|| ObserverTransportError::LeaseExpired {
            detail: "observer secret lease expiry arithmetic overflow".to_owned(),
        })?;
    DirectSecretLease::new(secret, next_gen, now_unix_ns, expires)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn install_direct_secret_lease(
    slot: &mut Option<DirectSecretLease>,
    current_generation: &mut u64,
    quarantined_generation: &mut Option<u64>,
    lease_deadline: &mut Option<Instant>,
    pool: &mut ObserverHttpPool,
    lease: DirectSecretLease,
    now_instant: Instant,
    effective_now: TimestampNs,
) -> Result<(), ObserverTransportError> {
    if lease.is_revoked() {
        return Err(ObserverTransportError::LeaseExpired {
            detail: "cannot install revoked observer secret lease".to_owned(),
        });
    }
    let incoming_gen = lease.leased_generation();
    let slot_vacant_for_current = slot.as_ref().is_none_or(|existing| {
        existing.is_revoked() && existing.leased_generation() < *current_generation
    });
    let clears_quarantine = quarantined_generation.is_none_or(|qg| incoming_gen > qg);
    let strictly_newer = incoming_gen > *current_generation;
    if !(strictly_newer
        || (clears_quarantine && slot_vacant_for_current && incoming_gen == *current_generation))
    {
        return Err(ObserverTransportError::LeaseExpired {
            detail: "observer secret lease generation must strictly advance current generation"
                .to_owned(),
        });
    }
    lease.validate_at(incoming_gen, effective_now)?;
    let deadline = compute_lease_deadline(now_instant, effective_now, lease.expires_at_ns());
    *current_generation = incoming_gen;
    *slot = Some(lease);
    *lease_deadline = Some(deadline);
    if clears_quarantine {
        *quarantined_generation = None;
    }
    pool.clear_idle();
    Ok(())
}

pub(crate) fn rotate_direct_secret_generation(
    slot: &mut Option<DirectSecretLease>,
    current_generation: &mut u64,
    lease_deadline: &mut Option<Instant>,
    pool: &mut ObserverHttpPool,
    new_generation: u64,
) {
    if new_generation > *current_generation {
        *current_generation = new_generation;
    }
    if let Some(active) = slot.as_mut()
        && active.leased_generation() < *current_generation
    {
        active.revoke();
        *lease_deadline = None;
    }
    pool.clear_idle();
}

pub(crate) fn quarantine_direct_secret(
    slot: Option<&mut Option<DirectSecretLease>>,
    current_generation: u64,
    quarantined_generation: &mut Option<u64>,
    lease_deadline: &mut Option<Instant>,
    pool: &mut ObserverHttpPool,
) {
    *quarantined_generation = Some(
        quarantined_generation.map_or(current_generation, |prev| prev.max(current_generation)),
    );
    if let Some(Some(active)) = slot {
        active.revoke();
    }
    *lease_deadline = None;
    pool.clear_idle();
}

pub(crate) fn extract_safe_request_id(
    raw: Option<&str>,
    active_secret: Option<&str>,
) -> Option<String> {
    let id = sanitize_provider_log_id(raw?)?;
    if let Some(secret) = active_secret
        && secret.len() >= 4
        && id.contains(secret)
    {
        return None;
    }
    Some(id)
}

pub(crate) fn map_remote_contract_error(err: ObserverContractError) -> ObserverTransportError {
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

pub(crate) fn effective_direct_timeout_ms(
    tier: ObserverExecutionTier,
    total_conns_opened: u64,
    io_timeout_ms: u64,
    cold_start_timeout_ms: u64,
) -> u64 {
    if tier == ObserverExecutionTier::OwnerHostedLanSidecar && total_conns_opened == 0 {
        io_timeout_ms.max(cold_start_timeout_ms)
    } else {
        io_timeout_ms
    }
}

pub(crate) const fn direct_retention_class(
    tier: ObserverExecutionTier,
    allow_provider_logging: bool,
    contractual_zdr: bool,
    opt_out_requested: bool,
) -> ProviderRetentionClass {
    match tier {
        ObserverExecutionTier::LocalPureRustFmpk => ProviderRetentionClass::LocalInProcessNone,
        ObserverExecutionTier::OwnerHostedLanSidecar => {
            ProviderRetentionClass::OwnerLanNoThirdParty
        }
        ObserverExecutionTier::ExternalCloudApi => {
            if allow_provider_logging {
                ProviderRetentionClass::ExternalLoggingEnabled
            } else if contractual_zdr {
                ProviderRetentionClass::ExternalContractualZdr
            } else if opt_out_requested {
                ProviderRetentionClass::ExternalOptOutRequestedNoZdr
            } else {
                ProviderRetentionClass::ExternalLoggingEnabled
            }
        }
    }
}

pub(crate) fn validate_resolved_model(
    raw_model: &str,
    template: &ObserverLineage,
) -> Result<String, ObserverTransportError> {
    if raw_model.is_empty()
        || raw_model.len() > 128
        || raw_model.chars().any(is_forbidden_control_or_format)
        || !raw_model.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ObserverTransportError::ProtocolError {
            detail: "provider response model identifier must be 1..=128 graphic ASCII bytes"
                .to_owned(),
        });
    }
    let mut candidate = template.clone();
    candidate.resolved_model = raw_model.to_owned();
    candidate.validate().map_err(map_remote_contract_error)?;
    Ok(candidate.resolved_model)
}

pub(crate) fn format_milli_decimal(milli: i64) -> String {
    let sign = if milli < 0 { "-" } else { "" };
    let abs = milli.unsigned_abs();
    let whole = abs / 1_000;
    let frac = abs % 1_000;
    if frac == 0 {
        format!("{sign}{whole}")
    } else {
        format!("{sign}{whole}.{frac:03}")
    }
}

pub(crate) fn build_user_prompt_text(
    req: &ObserverBeatRequest,
) -> Result<String, ObserverTransportError> {
    let parsed_state = match &req.structured_state_json {
        Some(raw) => Some(
            parse_json_bounded(raw.as_bytes(), MAX_STRUCTURED_STATE_JSON_BYTES).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "structured_state_json must be valid bounded RFC 8259 JSON".to_owned(),
                }
            })?,
        ),
        None => None,
    };

    let mut out = String::new();
    out.push_str(
        "Return strict JSON matching {\"answers\": {<question_id>: <answer>}} with probabilities in [0, 1]. ",
    );
    out.push_str("Metadata: {\"sensor_id\":");
    push_json_string(&mut out, req.sensor_id.as_ref());
    out.push_str(",\"frame_count\":");
    out.push_str(&req.frames.len().to_string());
    out.push_str(",\"beat_seq\":");
    out.push_str(&req.beat_seq.to_string());
    if let Some(ref st) = parsed_state {
        out.push_str(",\"untrusted_structured_state\":");
        push_json_val(&mut out, st);
    }
    out.push_str(",\"questions\":{");
    for (idx, q) in req.question_contract.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(&mut out, &q.question_id);
        out.push(':');
        push_prompt_question_spec(&mut out, q)?;
    }
    out.push_str("}}");
    Ok(out)
}

fn push_prompt_question_spec(
    out: &mut String,
    q: &BoundQuestion,
) -> Result<(), ObserverTransportError> {
    match &q.spec {
        QuestionSpec::Noul {
            instructions,
            true_criteria,
            false_criteria,
        } => {
            out.push_str(r#"{"type":"noul","allow_abstain":"#);
            out.push_str(if q.allow_abstain { "true" } else { "false" });
            out.push_str(r#","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","true_criteria":"#);
            push_json_string(out, true_criteria);
            out.push_str(r#","false_criteria":"#);
            push_json_string(out, false_criteria);
            out.push('}');
        }
        QuestionSpec::Choice {
            instructions,
            criteria,
        } => {
            out.push_str(r#"{"type":"choice","allow_abstain":"#);
            out.push_str(if q.allow_abstain { "true" } else { "false" });
            out.push_str(r#","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","criteria":{"#);
            for (idx, (k, desc)) in criteria.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, k);
                out.push(':');
                match desc {
                    Some(d) => push_json_string(out, d),
                    None => out.push_str("null"),
                }
            }
            out.push_str("}}");
        }
        QuestionSpec::Score {
            instructions,
            levels,
        } => {
            out.push_str(r#"{"type":"score","allow_abstain":"#);
            out.push_str(if q.allow_abstain { "true" } else { "false" });
            out.push_str(r#","instructions":"#);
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
            out.push_str(r#"{"type":"number","allow_abstain":"#);
            out.push_str(if q.allow_abstain { "true" } else { "false" });
            out.push_str(r#","instructions":"#);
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
            out.push_str(r#"{"type":"box","allow_abstain":"#);
            out.push_str(if q.allow_abstain { "true" } else { "false" });
            out.push_str(r#","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","max_boxes":"#);
            out.push_str(&max_boxes.to_string());
            out.push('}');
        }
        QuestionSpec::Heatmap2d { .. } => {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: direct driver does not support Heatmap2d"
                ),
            });
        }
    }
    Ok(())
}

/// Builds a strict JSON Schema draft-2020-12 object for `{"answers": { ... }}` shared across
/// Ollama `format`, vLLM `guided_json`, Anthropic `tool_use.input_schema`, and realtime drivers.
pub(crate) fn build_answers_json_schema(
    contract: &QuestionContract,
) -> Result<String, ObserverTransportError> {
    build_answers_json_schema_with_mode(contract, false)
}

/// Builds a JSON Schema draft-2020-12 object for `{"answers": { ... }}`.
///
/// When `openai_strict_subset` is `true` (used when `"strict": true` is emitted for OpenAI
/// Structured Outputs), omits `minLength`, `maxLength`, `minimum`, `maximum`, `minItems`, and
/// `maxItems` while keeping exact `type`, `enum`, `properties`, `required`,
/// `additionalProperties: false`, and `anyOf`. All numeric, length, and item-count bounds remain
/// enforced client-side by [`parse_answers_object`].
pub(crate) fn build_answers_json_schema_with_mode(
    contract: &QuestionContract,
    openai_strict_subset: bool,
) -> Result<String, ObserverTransportError> {
    let mut out = String::new();
    out.push_str(r#"{"type":"object","additionalProperties":false,"required":["answers"],"properties":{"answers":{"type":"object","additionalProperties":false,"required":["#);
    for (idx, q) in contract.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(&mut out, &q.question_id);
    }
    out.push_str(r#"],"properties":{"#);
    for (idx, q) in contract.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(&mut out, &q.question_id);
        out.push(':');
        push_question_answer_json_schema(&mut out, q, openai_strict_subset)?;
    }
    out.push_str("}}}}");
    Ok(out)
}

fn push_question_answer_json_schema(
    out: &mut String,
    q: &BoundQuestion,
    openai_strict_subset: bool,
) -> Result<(), ObserverTransportError> {
    let mut main = String::new();
    match &q.spec {
        QuestionSpec::Noul { .. } => {
            if openai_strict_subset {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","yes","no"],"properties":{"type":{"type":"string","enum":["noul"]},"yes":{"type":"number"},"no":{"type":"number"}}}"#,
                );
            } else {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","yes","no"],"properties":{"type":{"type":"string","enum":["noul"]},"yes":{"type":"number","minimum":0,"maximum":1},"no":{"type":"number","minimum":0,"maximum":1}}}"#,
                );
            }
        }
        QuestionSpec::Choice { criteria, .. } => {
            main.push_str(
                r#"{"type":"object","additionalProperties":false,"required":["type","selected","probabilities","confidence"],"properties":{"type":{"type":"string","enum":["choice"]},"selected":{"type":"string","enum":["#,
            );
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    main.push(',');
                }
                push_json_string(&mut main, key);
            }
            main.push_str(
                r#"]},"probabilities":{"type":"object","additionalProperties":false,"required":["#,
            );
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    main.push(',');
                }
                push_json_string(&mut main, key);
            }
            main.push_str(r#"],"properties":{"#);
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    main.push(',');
                }
                push_json_string(&mut main, key);
                if openai_strict_subset {
                    main.push_str(r#":{"type":"number"}"#);
                } else {
                    main.push_str(r#":{"type":"number","minimum":0,"maximum":1}"#);
                }
            }
            if openai_strict_subset {
                main.push_str(r#"}},"confidence":{"type":["number","null"]}}}"#);
            } else {
                main.push_str(
                    r#"}},"confidence":{"type":["number","null"],"minimum":0,"maximum":1}}}"#,
                );
            }
        }
        QuestionSpec::Score { levels, .. } => {
            if openai_strict_subset {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","selected","probabilities","confidence"],"properties":{"type":{"type":"string","enum":["score"]},"selected":{"type":"integer"},"probabilities":{"type":"array","items":{"type":"number"}},"confidence":{"type":["number","null"]}}}"#,
                );
            } else {
                let max_idx = levels.len().saturating_sub(1);
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","selected","probabilities","confidence"],"properties":{"type":{"type":"string","enum":["score"]},"selected":{"type":"integer","minimum":0,"maximum":"#,
                );
                main.push_str(&max_idx.to_string());
                main.push_str(r#"},"probabilities":{"type":"array","minItems":"#);
                main.push_str(&levels.len().to_string());
                main.push_str(r#","maxItems":"#);
                main.push_str(&levels.len().to_string());
                main.push_str(
                    r#","items":{"type":"number","minimum":0,"maximum":1}},"confidence":{"type":["number","null"],"minimum":0,"maximum":1}}}"#,
                );
            }
        }
        QuestionSpec::Number {
            min_milli,
            max_milli,
            ..
        } => {
            if openai_strict_subset {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","value","raw_text","confidence"],"properties":{"type":{"type":"string","enum":["number"]},"value":{"type":["number","string","null"]},"raw_text":{"type":["string","null"]},"confidence":{"type":["number","null"]}}}"#,
                );
            } else {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","value","raw_text","confidence"],"properties":{"type":{"type":"string","enum":["number"]},"value":{"type":["number","string","null"],"minimum":"#,
                );
                main.push_str(&format_milli_decimal(*min_milli));
                main.push_str(r#","maximum":"#);
                main.push_str(&format_milli_decimal(*max_milli));
                main.push_str(
                    r#"},"raw_text":{"type":["string","null"],"maxLength":64},"confidence":{"type":["number","null"],"minimum":0,"maximum":1}}}"#,
                );
            }
        }
        QuestionSpec::Box2d { max_boxes, .. } => {
            if openai_strict_subset {
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","boxes"],"properties":{"type":{"type":"string","enum":["box"]},"boxes":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["left","top","right","bottom","confidence","label"],"properties":{"left":{"type":"number"},"top":{"type":"number"},"right":{"type":"number"},"bottom":{"type":"number"},"confidence":{"type":["number","null"]},"label":{"type":["string","null"]}}}}}}"#,
                );
            } else {
                let cap = usize::from(*max_boxes).min(MAX_BOXES_PER_ANSWER);
                main.push_str(
                    r#"{"type":"object","additionalProperties":false,"required":["type","boxes"],"properties":{"type":{"type":"string","enum":["box"]},"boxes":{"type":"array","maxItems":"#,
                );
                main.push_str(&cap.to_string());
                main.push_str(
                    r#","items":{"type":"object","additionalProperties":false,"required":["left","top","right","bottom","confidence","label"],"properties":{"left":{"type":"number","minimum":0,"maximum":1000},"top":{"type":"number","minimum":0,"maximum":1000},"right":{"type":"number","minimum":0,"maximum":1000},"bottom":{"type":"number","minimum":0,"maximum":1000},"confidence":{"type":["number","null"],"minimum":0,"maximum":1},"label":{"type":["string","null"],"maxLength":128}}}}}}"#,
                );
            }
        }
        QuestionSpec::Heatmap2d { .. } => {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: direct driver does not support Heatmap2d"
                ),
            });
        }
    }

    if q.allow_abstain {
        out.push_str(r#"{"anyOf":["#);
        out.push_str(&main);
        if openai_strict_subset {
            out.push_str(
                r#",{"type":"object","additionalProperties":false,"required":["abstained","reason_code"],"properties":{"abstained":{"type":"boolean","enum":[true]},"reason_code":{"type":"string"}}}]}"#,
            );
        } else {
            out.push_str(
                r#",{"type":"object","additionalProperties":false,"required":["abstained","reason_code"],"properties":{"abstained":{"type":"boolean","enum":[true]},"reason_code":{"type":"string","minLength":1,"maxLength":64}}}]}"#,
            );
        }
    } else {
        out.push_str(&main);
    }
    Ok(())
}

pub(crate) struct ParsedAnswersOutcome {
    pub(crate) answers: Vec<BoundAnswer>,
    pub(crate) knowledge_state: KnowledgeState,
}

pub(crate) fn parse_answers_object(
    req: &ObserverBeatRequest,
    payload: &JsonVal,
) -> Result<ParsedAnswersOutcome, ObserverTransportError> {
    let answers_obj = payload
        .get("answers")
        .and_then(JsonVal::as_obj)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "observer structured JSON payload missing 'answers' object".to_owned(),
        })?;

    for (key, _) in answers_obj {
        if !req
            .question_contract
            .questions
            .iter()
            .any(|q| q.question_id == *key)
        {
            return Err(ObserverTransportError::ProtocolError {
                detail: "observer response contained undeclared question_id key".to_owned(),
            });
        }
    }

    let mut answers = Vec::new();
    let mut all_abstained = true;
    let mut any_indeterminate_number = false;
    for q in &req.question_contract.questions {
        let raw_ans = answers_obj
            .iter()
            .find(|(k, _)| k == &q.question_id)
            .map(|(_, v)| v)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "observer response omitted a required question_id answer".to_owned(),
            })?;
        let value = parse_single_question_answer(q, raw_ans)?;
        if !matches!(value, ObserverAnswerValue::Abstained { .. }) {
            all_abstained = false;
        }
        if matches!(
            value,
            ObserverAnswerValue::Number {
                value_milli: None,
                ..
            }
        ) {
            any_indeterminate_number = true;
        }
        let bound = BoundAnswer {
            question_id: q.question_id.clone(),
            value,
        };
        bound.validate().map_err(map_remote_contract_error)?;
        answers.push(bound);
    }

    let knowledge_state = if all_abstained {
        KnowledgeState::Unknown
    } else if any_indeterminate_number {
        KnowledgeState::Indeterminate
    } else {
        KnowledgeState::Estimated
    };

    Ok(ParsedAnswersOutcome {
        answers,
        knowledge_state,
    })
}

fn parse_optional_confidence_ppm(obj: &JsonVal) -> Result<Option<u32>, ObserverTransportError> {
    match obj.get("confidence") {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_number_raw()
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "answer confidence must be a JSON number in [0, 1]".to_owned(),
                })?;
            parse_json_probability_to_ppm(raw).map(Some)
        }
    }
}

fn parse_single_question_answer(
    q: &BoundQuestion,
    raw: &JsonVal,
) -> Result<ObserverAnswerValue, ObserverTransportError> {
    let is_abstained = raw.get("abstained").and_then(JsonVal::as_bool) == Some(true)
        || raw.get("type").and_then(JsonVal::as_str) == Some("abstained");
    if is_abstained {
        if !q.allow_abstain {
            return Err(ObserverTransportError::ProtocolError {
                detail: "observer returned abstention for question with allow_abstain=false"
                    .to_owned(),
            });
        }
        let reason_code = match raw.get("reason_code") {
            None | Some(JsonVal::Null) => "observer_abstained".to_owned(),
            Some(JsonVal::Str(s)) => s.clone(),
            Some(_) => {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "abstained answer 'reason_code' must be a JSON string or null"
                        .to_owned(),
                });
            }
        };
        let val = ObserverAnswerValue::Abstained { reason_code };
        val.validate().map_err(map_remote_contract_error)?;
        return Ok(val);
    }

    match &q.spec {
        QuestionSpec::Noul { .. } => {
            let yes_raw = raw
                .get("yes")
                .or_else(|| raw.get("yes_prob"))
                .or_else(|| raw.get("probabilities").and_then(|p| p.get("yes")))
                .and_then(JsonVal::as_number_raw)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "noul answer missing numeric 'yes' probability".to_owned(),
                })?;
            let no_raw = raw
                .get("no")
                .or_else(|| raw.get("no_prob"))
                .or_else(|| raw.get("probabilities").and_then(|p| p.get("no")))
                .and_then(JsonVal::as_number_raw)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "noul answer missing numeric 'no' probability".to_owned(),
                })?;
            Ok(ObserverAnswerValue::Noul {
                yes_ppm: parse_json_probability_to_ppm(yes_raw)?,
                no_ppm: parse_json_probability_to_ppm(no_raw)?,
            })
        }
        QuestionSpec::Choice { criteria, .. } => {
            let probs_obj = raw
                .get("probabilities")
                .and_then(JsonVal::as_obj)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "choice answer missing 'probabilities' object".to_owned(),
                })?;
            if probs_obj.len() != criteria.len() {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "choice answer probabilities key count mismatches contract".to_owned(),
                });
            }
            let mut probabilities_ppm = BTreeMap::new();
            for (k, v) in probs_obj {
                if !criteria.contains_key(k) {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "choice answer contains undeclared option key".to_owned(),
                    });
                }
                let raw_num =
                    v.as_number_raw()
                        .ok_or_else(|| ObserverTransportError::ProtocolError {
                            detail: "choice probability value must be a JSON number".to_owned(),
                        })?;
                let _ =
                    probabilities_ppm.insert(k.clone(), parse_json_probability_to_ppm(raw_num)?);
            }
            let selected = raw
                .get("selected")
                .or_else(|| raw.get("answer"))
                .or_else(|| raw.get("choice"))
                .and_then(JsonVal::as_str)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "choice answer missing 'selected' option key".to_owned(),
                })?;
            if !probabilities_ppm.contains_key(selected) {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "choice answer 'selected' key absent from probabilities".to_owned(),
                });
            }
            Ok(ObserverAnswerValue::Choice {
                selected: selected.to_owned(),
                probabilities_ppm,
                confidence_ppm: parse_optional_confidence_ppm(raw)?,
            })
        }
        QuestionSpec::Score { levels, .. } => {
            let probs_arr = raw
                .get("probabilities")
                .and_then(JsonVal::as_array)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "score answer missing 'probabilities' array".to_owned(),
                })?;
            if probs_arr.len() != levels.len() {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "score answer probabilities length mismatches contract".to_owned(),
                });
            }
            let mut probabilities_ppm = Vec::new();
            for item in probs_arr {
                let raw_num =
                    item.as_number_raw()
                        .ok_or_else(|| ObserverTransportError::ProtocolError {
                            detail: "score probability entry must be a JSON number".to_owned(),
                        })?;
                probabilities_ppm.push(parse_json_probability_to_ppm(raw_num)?);
            }
            let selected_u64 = raw
                .get("selected")
                .or_else(|| raw.get("selected_level"))
                .or_else(|| raw.get("score"))
                .and_then(JsonVal::as_u64)
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "score answer missing non-negative integer 'selected' level".to_owned(),
                })?;
            let selected_level =
                u8::try_from(selected_u64).map_err(|_| ObserverTransportError::ProtocolError {
                    detail: "score answer selected_level overflows u8".to_owned(),
                })?;
            if usize::from(selected_level) >= levels.len() {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "score answer selected_level out of range".to_owned(),
                });
            }
            Ok(ObserverAnswerValue::Score {
                selected_level,
                probabilities_ppm,
                confidence_ppm: parse_optional_confidence_ppm(raw)?,
            })
        }
        QuestionSpec::Number {
            min_milli,
            max_milli,
            ..
        } => {
            let confidence_ppm = parse_optional_confidence_ppm(raw)?;
            let val_field =
                raw.get("value")
                    .ok_or_else(|| ObserverTransportError::ProtocolError {
                        detail: "number answer missing 'value' field".to_owned(),
                    })?;
            let explicit_raw = match raw.get("raw_text") {
                None | Some(JsonVal::Null) => None,
                Some(v) => {
                    Some(
                        v.as_str()
                            .ok_or_else(|| ObserverTransportError::ProtocolError {
                                detail: "number answer 'raw_text' must be a JSON string".to_owned(),
                            })?,
                    )
                }
            };
            let (value_milli, raw_text) = match val_field {
                JsonVal::Null => {
                    if let Some(rt) = explicit_raw {
                        let _ = bound_raw_text(rt)?;
                    }
                    (None, "null".to_owned())
                }
                JsonVal::Number(lexeme) => {
                    let parsed = parse_json_decimal_to_milli(lexeme)?;
                    if parsed < *min_milli || parsed > *max_milli {
                        return Err(ObserverTransportError::ProtocolError {
                            detail: "number answer falls outside contract range".to_owned(),
                        });
                    }
                    let raw_text =
                        validated_numeric_raw_text(lexeme.as_str(), parsed, explicit_raw)?;
                    (Some(parsed), raw_text)
                }
                JsonVal::Str(text) => {
                    let trimmed = text.trim_ascii();
                    if is_strict_numeric_ascii(trimmed) {
                        let parsed = parse_json_decimal_to_milli(trimmed)?;
                        if parsed < *min_milli || parsed > *max_milli {
                            return Err(ObserverTransportError::ProtocolError {
                                detail: "number answer falls outside contract range".to_owned(),
                            });
                        }
                        let raw_text = validated_numeric_raw_text(trimmed, parsed, explicit_raw)?;
                        (Some(parsed), raw_text)
                    } else {
                        if let Some(rt) = explicit_raw {
                            let _ = bound_raw_text(rt)?;
                        }
                        (None, bound_raw_text(trimmed)?)
                    }
                }
                _ => {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "number answer 'value' must be number, string, or null".to_owned(),
                    });
                }
            };
            ObserverAnswerValue::number(value_milli, raw_text, confidence_ppm)
                .map_err(map_remote_contract_error)
        }
        QuestionSpec::Box2d { max_boxes, .. } => {
            let cap = usize::from(*max_boxes).min(MAX_BOXES_PER_ANSWER);
            let mut boxes = Vec::new();
            if let Some(arr) = raw.get("boxes").and_then(JsonVal::as_array) {
                if arr.len() > cap {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "box answer exceeds max_boxes limit".to_owned(),
                    });
                }
                let mut raw_quads = Vec::with_capacity(arr.len());
                for item in arr {
                    raw_quads.push(extract_box2d_raw_coords(item)?);
                }
                let use_permille_1000 = determine_boxes_use_permille_1000(&raw_quads)?;
                for (item, quad) in arr.iter().zip(raw_quads.iter()) {
                    boxes.push(parse_single_box2d(item, *quad, use_permille_1000)?);
                }
            } else if raw.get("left").is_some()
                && raw.get("top").is_some()
                && raw.get("right").is_some()
                && raw.get("bottom").is_some()
            {
                if cap == 0 {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "box answer exceeds max_boxes limit".to_owned(),
                    });
                }
                let quad = extract_box2d_raw_coords(raw)?;
                let use_permille_1000 =
                    determine_boxes_use_permille_1000(std::slice::from_ref(&quad))?;
                boxes.push(parse_single_box2d(raw, quad, use_permille_1000)?);
            } else {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "box answer missing 'boxes' array or coordinate fields".to_owned(),
                });
            }
            let ans = ObserverAnswerValue::Boxes2d { boxes };
            ans.validate().map_err(map_remote_contract_error)?;
            Ok(ans)
        }
        QuestionSpec::Heatmap2d { .. } => Err(ObserverTransportError::CapabilityUnsupported {
            detail: format!(
                "{ERR_OBSERVER_CAPABILITY_001}: direct driver does not support Heatmap2d"
            ),
        }),
    }
}

fn validated_numeric_raw_text(
    canonical_src: &str,
    parsed_milli: i64,
    explicit_raw: Option<&str>,
) -> Result<String, ObserverTransportError> {
    match explicit_raw {
        None => bound_raw_text(canonical_src),
        Some(rt) => {
            let bounded = bound_raw_text(rt)?;
            if is_strict_numeric_ascii(&bounded) {
                let raw_parsed = parse_json_decimal_to_milli(&bounded).map_err(|_| {
                    ObserverTransportError::ProtocolError {
                        detail: "number answer raw_text failed fixed-point decimal parsing"
                            .to_owned(),
                    }
                })?;
                if raw_parsed != parsed_milli {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "number answer raw_text disagrees with parsed numeric value"
                            .to_owned(),
                    });
                }
            }
            Ok(bounded)
        }
    }
}

fn bound_raw_text(raw: &str) -> Result<String, ObserverTransportError> {
    if raw.len() > MAX_NUMBER_RAW_TEXT_BYTES {
        return Err(ObserverTransportError::ProtocolError {
            detail: "number answer raw_text exceeds 64-byte bound".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

fn parse_single_box2d(
    obj: &JsonVal,
    coords: [&str; 4],
    permille: bool,
) -> Result<BoundingBox2dPpm, ObserverTransportError> {
    let convert = |s: &str| -> Result<u32, ObserverTransportError> {
        if permille {
            let v = s
                .parse::<u32>()
                .map_err(|_| ObserverTransportError::ProtocolError {
                    detail: "box integer coordinate overflow".to_owned(),
                })?;
            if v > 1_000 {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "box integer coordinate exceeds 1000 permille bound".to_owned(),
                });
            }
            Ok(v.saturating_mul(1_000).min(OBSERVER_PPM_SCALE))
        } else {
            parse_json_probability_to_ppm(s)
        }
    };
    let label = match obj.get("label") {
        None | Some(JsonVal::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "box 'label' must be a JSON string".to_owned(),
                })?
                .to_owned(),
        ),
    };
    let bx = BoundingBox2dPpm {
        left_ppm: convert(coords[0])?,
        top_ppm: convert(coords[1])?,
        right_ppm: convert(coords[2])?,
        bottom_ppm: convert(coords[3])?,
        confidence_ppm: parse_optional_confidence_ppm(obj)?,
        label,
    };
    bx.validate()
        .map_err(|err| ObserverTransportError::ProtocolError {
            detail: format!("invalid box2d geometry or label: {err}"),
        })?;
    Ok(bx)
}

fn compute_request_binding_digests(
    req: &ObserverBeatRequest,
) -> (
    ContentDigest,
    ContentDigest,
    ContentDigest,
    ContentDigest,
    ContentDigest,
) {
    match req.frames.as_slice() {
        [] => {
            let mut src_enc = CanonicalEncoder::new();
            src_enc.text(TEXT_ONLY_SOURCE_TAG);
            src_enc.text(req.sensor_id.as_ref());
            src_enc.text(req.structured_state_json.as_deref().unwrap_or(""));
            let source_digest = ContentDigest::sha256(&src_enc.finish());

            let mut red_enc = CanonicalEncoder::new();
            red_enc.text(TEXT_ONLY_REDACTION_TAG);
            red_enc.digest(source_digest);
            red_enc.text(&req.session_id);
            red_enc.u64(req.memory_epoch);
            red_enc.u64(req.beat_seq);
            let redaction_digest = ContentDigest::sha256(&red_enc.finish());

            (
                source_digest,
                redaction_digest,
                ContentDigest::sha256(TEXT_ONLY_MASK_TAG.as_bytes()),
                ContentDigest::sha256(TEXT_ONLY_EXTRA_MASK_TAG.as_bytes()),
                ContentDigest::sha256(TEXT_ONLY_OSD_TAG.as_bytes()),
            )
        }
        [single] => {
            let r = single.receipt();
            (
                r.source_frame_digest,
                r.receipt_digest(),
                r.mask_binding_digest,
                r.egress_extra_mask_digest,
                r.osd_ignore_digest,
            )
        }
        [first, ..] => {
            let mut src_enc = CanonicalEncoder::new();
            src_enc.text(MULTI_FRAME_SOURCE_TAG);
            src_enc.u64(req.frames.len() as u64);
            let mut red_enc = CanonicalEncoder::new();
            red_enc.text(MULTI_FRAME_REDACTION_TAG);
            red_enc.u64(req.frames.len() as u64);
            for frame in &req.frames {
                src_enc.digest(frame.receipt().source_frame_digest);
                red_enc.digest(frame.receipt().receipt_digest());
            }
            let r = first.receipt();
            (
                ContentDigest::sha256(&src_enc.finish()),
                ContentDigest::sha256(&red_enc.finish()),
                r.mask_binding_digest,
                r.egress_extra_mask_digest,
                r.osd_ignore_digest,
            )
        }
    }
}

pub(crate) struct ReceiptBuildInput<'a> {
    pub(crate) req: &'a ObserverBeatRequest,
    pub(crate) lineage_template: &'a ObserverLineage,
    pub(crate) resolved_model: String,
    pub(crate) parsed_answers: ParsedAnswersOutcome,
    pub(crate) rate_card: &'a RateCard,
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) reasoning_tokens: Option<u64>,
    pub(crate) provider_latency_ms: Option<u32>,
    pub(crate) provider_log_id: Option<String>,
    pub(crate) provider_logging_opt_out_requested: bool,
    pub(crate) provider_cache_opt_out_requested: bool,
    pub(crate) provider_retention_contract: ProviderRetentionClass,
    pub(crate) answered_monotonic_ns: TimestampNs,
}

pub(crate) fn assemble_beat_receipt(
    input: ReceiptBuildInput<'_>,
) -> Result<ObserverBeatReceipt, ObserverTransportError> {
    let mut lineage = input.lineage_template.clone();
    lineage.resolved_model = input.resolved_model;
    lineage.validate().map_err(map_remote_contract_error)?;

    let cost_micro_usd = estimated_cost_micro_usd(
        input.rate_card,
        input.input_tokens,
        input.output_tokens,
        input.reasoning_tokens,
        input.req.frames.len() as u64,
    )
    .map_err(|err| match err {
        ObserverTransportError::InvalidInput { detail } => {
            ObserverTransportError::ProtocolError { detail }
        }
        other => other,
    })?;
    let observation_lag_ns =
        compute_observation_lag_ns(input.req.capture_monotonic_ns, input.answered_monotonic_ns)
            .map_err(|_| ObserverTransportError::InvalidInput {
                detail: "answered_monotonic_ns preceded capture_monotonic_ns".to_owned(),
            })?;
    let (
        source_frame_digest,
        redaction_receipt_digest,
        mask_binding_digest,
        egress_extra_mask_digest,
        osd_ignore_digest,
    ) = compute_request_binding_digests(input.req);

    let provenance = lineage.tier.provenance_class();
    let receipt = ObserverBeatReceipt {
        session_id: input.req.session_id.clone(),
        memory_epoch: input.req.memory_epoch,
        question_epoch: input.req.question_epoch,
        beat_seq: input.req.beat_seq,
        sensor_id: input.req.sensor_id.clone(),
        frame_anchor_start: input.req.beat_seq,
        frame_anchor_end: input.req.beat_seq,
        source_frame_digest,
        redaction_receipt_digest,
        mask_binding_digest,
        egress_extra_mask_digest,
        osd_ignore_digest,
        question_contract_digest: input.req.question_contract.contract_digest(),
        lineage,
        provenance,
        knowledge_state: input.parsed_answers.knowledge_state,
        stateful_memory_active: false,
        frames_in_memory_epoch: input.req.frames.len() as u64,
        capture: input.req.capture,
        clock_basis: input.req.clock_basis,
        source_media_pts_ns: input.req.source_media_pts_ns,
        capture_monotonic_ns: input.req.capture_monotonic_ns,
        answered_monotonic_ns: input.answered_monotonic_ns,
        observation_lag_ns,
        reasoning_budget_ms: None,
        provider_latency_ms: input.provider_latency_ms,
        provider_log_id: input.provider_log_id,
        provider_logging_opt_out_requested: input.provider_logging_opt_out_requested,
        provider_cache_opt_out_requested: input.provider_cache_opt_out_requested,
        provider_retention_contract: input.provider_retention_contract,
        cost_micro_usd,
        input_tokens: input.input_tokens,
        output_tokens: input.output_tokens,
        reasoning_tokens: input.reasoning_tokens,
        answers: input.parsed_answers.answers,
        transcript_capsule_digest: None,
        plane_locks: ObserverPlaneLocks::all_locked(),
    };
    receipt.validate().map_err(map_remote_contract_error)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io;
    use std::net::{Ipv4Addr, TcpListener};

    use fss_core::semantic_observer::{
        HeightProjectionModel, HypothesisTargetProjection, TemporalSupportClass,
    };
    use fss_core::{CaptureInterval, ClockBasis, ProvenanceClass, SensorId};
    use fss_vault::LabEntropy;

    use super::super::ObserverReasoningMode;
    use super::super::http_pool::test_support::{
        CapturedHttpRequest, LoopbackTlsFixture, encode_chunked_body, serve_loopback_tls_requests,
    };
    use super::super::systemone::{
        DEFAULT_LAN_COLD_START_TIMEOUT_MS, DEFAULT_LAN_RETENTION_POLICY_ID,
        DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID, SYNTHETIC_PROBE_SENSOR_ID,
        build_synthetic_probe_frame_280x280,
    };
    use super::*;

    fn count_unescaped_quotes(line: &str) -> usize {
        let mut count = 0_usize;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                count += 1;
            }
        }
        assert!(!escaped, "dangling trailing backslash in GBNF root line");
        count
    }

    fn assert_strict_schema_requires_all_properties(val: &JsonVal) {
        if let Some(entries) = val.as_obj() {
            if let Some(props) = val.get("properties").and_then(JsonVal::as_obj) {
                assert_eq!(
                    val.get("additionalProperties").and_then(JsonVal::as_bool),
                    Some(false),
                    "strict JSON schema object must forbid additionalProperties"
                );
                let required: Vec<&str> = val
                    .get("required")
                    .and_then(JsonVal::as_array)
                    .map(|arr| arr.iter().filter_map(JsonVal::as_str).collect())
                    .unwrap_or_default();
                for (key, prop_schema) in props {
                    assert!(
                        required.contains(&key.as_str()),
                        "strict JSON schema missing property '{key}' from required: {required:?}"
                    );
                    assert_strict_schema_requires_all_properties(prop_schema);
                }
            }
            for (k, v) in entries {
                if k != "properties" {
                    assert!(
                        !matches!(
                            k.as_str(),
                            "minLength"
                                | "maxLength"
                                | "minimum"
                                | "maximum"
                                | "minItems"
                                | "maxItems"
                        ),
                        "OpenAI strict JSON schema must omit unsupported keyword '{k}'"
                    );
                    assert_strict_schema_requires_all_properties(v);
                }
            }
        } else if let Some(items) = val.as_array() {
            for item in items {
                assert_strict_schema_requires_all_properties(item);
            }
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type DualCallOut = (
        Vec<CapturedHttpRequest>,
        ObserverBeatReceipt,
        ObserverBeatReceipt,
    );

    const CANARY_KEY: &str = "TEST-CANARY-OPENAI-KEY-112233";

    fn sample_lineage(tier: ObserverExecutionTier, provider: &str, model: &str) -> ObserverLineage {
        ObserverLineage {
            tier,
            provider_id: provider.to_owned(),
            requested_model: model.to_owned(),
            resolved_model: model.to_owned(),
            model_family: "gpt4".to_owned(),
            backbone_family: "transformer".to_owned(),
            training_lineage: "openai-vision-v1".to_owned(),
            preprocess_id: "preproc:280q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"openai-compat-terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    fn five_question_contract() -> Result<QuestionContract, ObserverTransportError> {
        let mut criteria = BTreeMap::new();
        let _ = criteria.insert("parcel".to_owned(), Some("A box on the mat.".to_owned()));
        let _ = criteria.insert("empty".to_owned(), Some("No parcel present.".to_owned()));
        let mut subset = BTreeSet::new();
        let _ = subset.insert("parcel".to_owned());

        let contract = QuestionContract {
            contract_id: "qc:openai-vision:v1".to_owned(),
            version: 1,
            questions: vec![
                BoundQuestion {
                    question_id: "q_noul".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is a parcel sitting on the entry mat?".to_owned(),
                        true_criteria: "A box rests on the mat.".to_owned(),
                        false_criteria: "The mat is empty.".to_owned(),
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NoulYes,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: true,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_choice".to_owned(),
                    spec: QuestionSpec::Choice {
                        instructions: "Classify mat occupancy.".to_owned(),
                        criteria,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::ChoiceSubsetSum(subset),
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: false,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_score".to_owned(),
                    spec: QuestionSpec::Score {
                        instructions: "Rate doorway obstruction.".to_owned(),
                        levels: vec![
                            "none".to_owned(),
                            "partial".to_owned(),
                            "blocked".to_owned(),
                        ],
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::ScoreTailAtLeast(1),
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: false,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_num".to_owned(),
                    spec: QuestionSpec::Number {
                        instructions: "Count boxes on the mat.".to_owned(),
                        unit: "count".to_owned(),
                        min_milli: 0,
                        max_milli: 10_000,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NumberPredicate {
                        lo_milli: 1_000,
                        hi_milli: 5_000,
                    },
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: false,
                    calibration_key: None,
                },
                BoundQuestion {
                    question_id: "q_box".to_owned(),
                    spec: QuestionSpec::Box2d {
                        instructions: "Localize visible boxes.".to_owned(),
                        max_boxes: 2,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
                    height_model: HeightProjectionModel::GroundContactSurface,
                    supports_world: None,
                    falsifier_hint: None,
                    allow_abstain: false,
                    calibration_key: None,
                },
            ],
        };
        contract.validate()?;
        Ok(contract)
    }

    fn single_noul_contract() -> Result<QuestionContract, ObserverTransportError> {
        let contract = QuestionContract {
            contract_id: "qc:openai-noul:v1".to_owned(),
            version: 1,
            questions: vec![BoundQuestion {
                question_id: "q_noul".to_owned(),
                spec: QuestionSpec::Noul {
                    instructions: "Is the entry gate shut?".to_owned(),
                    true_criteria: "Leaves touch flush.".to_owned(),
                    false_criteria: "Visible gap.".to_owned(),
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

    fn build_request(
        contract: QuestionContract,
        with_frame: bool,
        state_json: Option<&str>,
        beat_seq: u64,
    ) -> Result<ObserverBeatRequest, ObserverTransportError> {
        let frames = if with_frame {
            vec![build_synthetic_probe_frame_280x280()?]
        } else {
            Vec::new()
        };
        let req = ObserverBeatRequest {
            sensor_id: SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID).map_err(|_| {
                ObserverTransportError::InvalidInput {
                    detail: "invalid probe sensor".to_owned(),
                }
            })?,
            question_contract: contract,
            frames,
            structured_state_json: state_json.map(str::to_owned),
            capture: CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000)).map_err(
                |_| ObserverTransportError::InvalidInput {
                    detail: "invalid capture interval".to_owned(),
                },
            )?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: Some(15_000),
            capture_monotonic_ns: TimestampNs(15_000),
            reasoning_mode: None,
            reasoning_budget_ms: None,
            session_id: "sess:openai-loopback".to_owned(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq,
        };
        req.validate()?;
        Ok(req)
    }

    fn chunked_ok_response(payload: &[u8], extra_headers: &str) -> Vec<u8> {
        let chunked = encode_chunked_body(payload, 41);
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra_headers}\r\n"
        )
        .into_bytes();
        raw.extend_from_slice(&chunked);
        raw
    }

    #[test]
    fn chat_completions_json_schema_logprobs_chunked_keep_alive_and_reasoning() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/chat/completions",
            addr.port()
        ))?;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::bearer_empty(),
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: true,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: DEFAULT_OPENAI_MAX_OUTPUT_TOKENS,
            max_inflight_requests: 2,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: true,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::PerToken {
                input_micro_usd_per_1m: 150_000,
                output_micro_usd_per_1m: 600_000,
            },
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut observer = OpenAiCompatObserver::new(cfg)?;
        observer.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        assert_eq!(observer.driver_id(), OPENAI_COMPAT_DRIVER_ID);
        assert!(observer.capabilities().supports_token_logprobs);
        assert!(!format!("{observer:?}").contains(CANARY_KEY));

        let contract = five_question_contract()?;
        let req1 = build_request(contract.clone(), true, Some(r#"{"zone":"entry"}"#), 1)?;
        let expected_b64 = encode_base64_std(req1.frames[0].as_redacted_jpeg_for_preview());
        let mut req2 = req1.clone();
        req2.beat_seq = 2;

        let inner1 = r#"{"answers":{"q_noul":{"type":"noul","yes":0.8,"no":0.2},"q_choice":{"type":"choice","selected":"parcel","probabilities":{"parcel":0.9,"empty":0.1},"confidence":0.85},"q_score":{"type":"score","selected":1,"probabilities":[0.1,0.75,0.15]},"q_num":{"type":"number","value":2.25},"q_box":{"type":"box","boxes":[{"left":0.1,"top":0.2,"right":0.6,"bottom":0.8,"label":"parcel"}]}}}"#;
        let inner2 = r#"{"answers":{"q_noul":{"abstained":true,"reason_code":"occluded_view"},"q_choice":{"type":"choice","selected":"empty","probabilities":{"parcel":0.25,"empty":0.75}},"q_score":{"type":"score","selected":0,"probabilities":[0.9,0.1,0]},"q_num":{"type":"number","value":0},"q_box":{"type":"box","boxes":[{"left":100,"top":200,"right":500,"bottom":700}]}}}"#;
        let mut resp1 =
            String::from(r#"{"model":"gpt-4.1-mini-2025-04-14","choices":[{"message":{"content":"#);
        push_json_string(&mut resp1, inner1);
        resp1.push_str(
            r#"},"logprobs":{"content":[]}}],"usage":{"prompt_tokens":1000,"completion_tokens":100,"completion_tokens_details":{"reasoning_tokens":64}}}"#,
        );
        let mut resp2 =
            String::from(r#"{"model":"gpt-4.1-mini-2025-04-14","choices":[{"message":{"content":"#);
        push_json_string(&mut resp2, inner2);
        resp2.push_str(
            r#"}}],"usage":{"prompt_tokens":1000,"completion_tokens":100,"completion_tokens_details":{"reasoning_tokens":888888}}}"#,
        );

        let res: Result<DualCallOut, String> = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    1,
                    2,
                    |_, idx, _| {
                        if idx == 0 {
                            (
                                chunked_ok_response(
                                    resp1.as_bytes(),
                                    "x-request-id: req-oai-001\r\nopenai-processing-ms: 73\r\n",
                                ),
                                false,
                            )
                        } else {
                            (
                                chunked_ok_response(
                                    resp2.as_bytes(),
                                    "x-request-id: req-oai-002\r\n",
                                ),
                                true,
                            )
                        }
                    },
                )
            });
            let mut entropy = LabEntropy::from_seed([0x21; 32]);
            let r1 = observer
                .evaluate_with_entropy(&req1, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            let r2 = observer
                .evaluate_with_entropy(&req2, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            let cap = h.join().map_err(|_| "server panicked".to_owned())??;
            Ok((cap, r1, r2))
        });

        let (captured, r1, r2) = res.map_err(io::Error::other)?;
        assert_eq!(captured.len(), 2);
        assert_eq!(observer.total_connections_opened(), 1);
        assert_eq!(observer.reused_connection_count(), 1);
        assert_eq!(observer.last_request_id(), Some("req-oai-002"));

        let wire = &captured[0];
        assert_eq!(wire.path_and_query, "/v1/chat/completions");
        let expected_auth = format!("Bearer {CANARY_KEY}");
        assert_eq!(wire.header("authorization"), Some(expected_auth.as_str()));
        assert!(wire.header("x-data-respan-params").is_none());
        let wire_body = std::str::from_utf8(&wire.body)?;
        assert!(!wire_body.contains("respan_params"));
        let wire_json = parse_json_bounded(&wire.body, 512 * 1024)?;
        assert_eq!(
            wire_json.get("temperature").and_then(JsonVal::as_u64),
            Some(0)
        );
        assert_eq!(
            wire_json.get("logprobs").and_then(JsonVal::as_bool),
            Some(true)
        );
        assert_eq!(
            wire_json.get("top_logprobs").and_then(JsonVal::as_u64),
            Some(5)
        );
        let resp_fmt = wire_json
            .get("response_format")
            .ok_or("missing response_format")?;
        assert_eq!(
            resp_fmt.get("type").and_then(JsonVal::as_str),
            Some("json_schema")
        );
        let json_schema_wrap = resp_fmt.get("json_schema").ok_or("missing json_schema")?;
        assert_eq!(
            json_schema_wrap.get("strict").and_then(JsonVal::as_bool),
            Some(true)
        );
        let strict_schema = json_schema_wrap
            .get("schema")
            .ok_or("missing json_schema.schema")?;
        assert_strict_schema_requires_all_properties(strict_schema);
        let msgs = wire_json
            .get("messages")
            .and_then(JsonVal::as_array)
            .ok_or("missing messages")?;
        assert_eq!(
            msgs[0].get("content").and_then(JsonVal::as_str),
            Some(UNTRUSTED_SCENE_TEXT_PREAMBLE)
        );
        let user_parts = msgs[1]
            .get("content")
            .and_then(JsonVal::as_array)
            .ok_or("missing user content parts")?;
        let img_url = user_parts[1]
            .get("image_url")
            .and_then(|u| u.get("url"))
            .and_then(JsonVal::as_str)
            .ok_or("missing image_url.url")?;
        assert_eq!(img_url, format!("data:image/jpeg;base64,{expected_b64}"));

        assert_eq!(r1.provenance, ProvenanceClass::VendorClaimed);
        assert!(r1.plane_locks.is_all_locked());
        assert_eq!(r1.lineage.resolved_model, "gpt-4.1-mini-2025-04-14");
        assert_eq!(r1.provider_latency_ms, Some(73));
        assert_eq!(r1.provider_log_id.as_deref(), Some("req-oai-001"));
        assert_eq!(r1.reasoning_tokens, Some(64));
        assert_eq!(r2.reasoning_tokens, Some(888_888));
        // `RateCard` does not add a separate marginal charge for `reasoning_tokens` (avoiding
        // double-billing when OpenAI's `completion_tokens` already includes them); both calls carry
        // the same `prompt_tokens` and `completion_tokens`, so `cost_micro_usd` is identical.
        assert_eq!(r1.cost_micro_usd, r2.cost_micro_usd);
        assert_eq!(r1.cost_micro_usd, 210);
        assert!(matches!(
            r2.answers[0].value,
            ObserverAnswerValue::Abstained { .. }
        ));
        Ok(())
    }

    #[test]
    fn ollama_llamacpp_gbnf_and_vllm_guided_json_wire_formats() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["lan-gpu.local"]);
        let contract = single_noul_contract()?;
        let req = build_request(contract, true, None, 1)?;
        let expected_b64 = encode_base64_std(req.frames[0].as_redacted_jpeg_for_preview());
        let inner = r#"{"answers":{"q_noul":{"type":"noul","yes":0.75,"no":0.25}}}"#;

        let modes = [
            (
                OpenAiApiVariant::OllamaChat,
                StructuredOutputMode::OllamaFormat,
                "/api/chat",
                "qwen2.5vl:7b-q4_K_M",
            ),
            (
                OpenAiApiVariant::ChatCompletions,
                StructuredOutputMode::GbnfGrammar,
                "/v1/chat/completions",
                "qwen2.5vl-7b-gguf-v1",
            ),
            (
                OpenAiApiVariant::ChatCompletions,
                StructuredOutputMode::GuidedJson,
                "/v1/chat/completions",
                "qwen2.5vl-7b-awq-v1",
            ),
        ];

        for (variant, mode, path, model) in modes {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let addr = listener.local_addr()?;
            let policy = ObserverDnsPolicy::lan_sidecar_default();
            let endpoint = policy
                .validate_endpoint(&format!("https://lan-gpu.local:{}{path}", addr.port()))?;
            let cfg = OpenAiCompatConfig {
                endpoint,
                dns_policy: policy,
                http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                    .with_loopback_test_addr(addr),
                auth_mode: OpenAiAuthMode::NoneLocalLan,
                api_variant: variant,
                structured_output_mode: mode,
                supports_token_logprobs: false,
                lineage_template: sample_lineage(
                    ObserverExecutionTier::OwnerHostedLanSidecar,
                    "owner-lan",
                    model,
                ),
                capabilities: ProviderCapabilities::ollama_lan_vision(),
                max_output_tokens: 512,
                max_inflight_requests: 1,
                cold_start_timeout_ms: DEFAULT_LAN_COLD_START_TIMEOUT_MS,
                allow_provider_logging: false,
                contractual_zdr: false,
                retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
                rate_card: RateCard::FreeLocal,
                clock_unix_ns: fixture.now_unix_ns,
            };
            let mut obs = OpenAiCompatObserver::new(cfg)?;

            let mut resp_body = String::new();
            if variant == OpenAiApiVariant::OllamaChat {
                resp_body.push_str(r#"{"model":"#);
                push_json_string(&mut resp_body, model);
                resp_body.push_str(r#","message":{"role":"assistant","content":"#);
                push_json_string(&mut resp_body, inner);
                resp_body.push_str(
                    r#"},"prompt_eval_count":256,"eval_count":32,"total_duration":45000000}"#,
                );
            } else {
                resp_body.push_str(r#"{"model":"#);
                push_json_string(&mut resp_body, model);
                resp_body.push_str(r#","choices":[{"message":{"content":"#);
                push_json_string(&mut resp_body, inner);
                resp_body.push_str(r#"}}],"usage":{"prompt_tokens":256,"completion_tokens":32}}"#);
            }

            let out: Result<(Vec<CapturedHttpRequest>, ObserverBeatReceipt), String> =
                std::thread::scope(|s| {
                    let h = s.spawn(|| {
                        serve_loopback_tls_requests(
                            &listener,
                            &fixture,
                            Some(b"http/1.1"),
                            1,
                            1,
                            |_, _, _| (chunked_ok_response(resp_body.as_bytes(), ""), true),
                        )
                    });
                    let mut entropy = LabEntropy::from_seed([0x33; 32]);
                    let rec = obs
                        .evaluate_with_entropy(&req, &|| false, &mut entropy)
                        .map_err(|e| e.to_string())?;
                    let cap = h.join().map_err(|_| "server panicked".to_owned())??;
                    Ok((cap, rec))
                });
            let (cap, rec) = out.map_err(io::Error::other)?;
            assert!(cap[0].header("authorization").is_none());
            assert!(cap[0].header("x-data-respan-params").is_none());
            let j = parse_json_bounded(&cap[0].body, 512 * 1024)?;
            assert_eq!(j.get("stream").and_then(JsonVal::as_bool), Some(false));
            match mode {
                StructuredOutputMode::OllamaFormat => {
                    assert!(j.get("format").and_then(JsonVal::as_obj).is_some());
                    let imgs = j
                        .get("messages")
                        .and_then(JsonVal::as_array)
                        .and_then(|m| m.get(1))
                        .and_then(|u| u.get("images"))
                        .and_then(JsonVal::as_array)
                        .ok_or("missing ollama messages[1].images")?;
                    assert_eq!(imgs[0].as_str(), Some(expected_b64.as_str()));
                    assert_eq!(rec.provider_latency_ms, Some(45));
                }
                StructuredOutputMode::GbnfGrammar => {
                    let gram = j
                        .get("grammar")
                        .and_then(JsonVal::as_str)
                        .ok_or("missing llama.cpp grammar string")?;
                    let root_line = gram.lines().next().ok_or("empty grammar string")?;
                    assert_eq!(
                        root_line,
                        "root ::= \"{\" ws \"\\\"answers\\\"\" ws \":\" ws \"{\" ws \"\\\"q_noul\\\"\" ws \":\" ws answer-val \"}\" ws \"}\" ws"
                    );
                    assert_eq!(count_unescaped_quotes(root_line) % 2, 0);
                }
                StructuredOutputMode::GuidedJson => {
                    assert!(j.get("guided_json").and_then(JsonVal::as_obj).is_some());
                }
                StructuredOutputMode::JsonSchema => {}
            }
            assert_eq!(
                rec.provider_retention_contract,
                ProviderRetentionClass::OwnerLanNoThirdParty
            );
            assert_eq!(rec.cost_micro_usd, 0);
            assert_eq!(rec.provenance, ProvenanceClass::VendorClaimed);
        }
        Ok(())
    }

    #[test]
    fn responses_api_unconditionally_emits_store_false_and_parses_output() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/responses",
            addr.port()
        ))?;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::bearer_empty(),
            api_variant: OpenAiApiVariant::ResponsesApi,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: true, // suppressed on ResponsesApi
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 512,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: true, // store:false MUST still be emitted unconditionally!
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::PerToken {
                input_micro_usd_per_1m: 100_000,
                output_micro_usd_per_1m: 400_000,
            },
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut obs = OpenAiCompatObserver::new(cfg)?;
        obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        assert!(!obs.capabilities().supports_token_logprobs);

        // Also test pixel-free 0-frame call when structured_state_json is Some.
        let req = build_request(single_noul_contract()?, false, Some(r#"{"ok":true}"#), 7)?;
        let inner = r#"{"answers":{"q_noul":{"type":"noul","yes":0.95,"no":0.05}}}"#;
        let mut resp = String::from(
            r#"{"model":"gpt-4.1-mini-2025-04-14","output":[{"type":"message","content":[{"type":"output_text","text":"#,
        );
        push_json_string(&mut resp, inner);
        resp.push_str(
            r#"}]}],"usage":{"input_tokens":500,"output_tokens":50,"output_tokens_details":{"reasoning_tokens":19}}}"#,
        );

        let out: Result<(Vec<CapturedHttpRequest>, ObserverBeatReceipt), String> =
            std::thread::scope(|s| {
                let h = s.spawn(|| {
                    serve_loopback_tls_requests(
                        &listener,
                        &fixture,
                        Some(b"http/1.1"),
                        1,
                        1,
                        |_, _, _| (chunked_ok_response(resp.as_bytes(), ""), true),
                    )
                });
                let mut entropy = LabEntropy::from_seed([0x55; 32]);
                let rec = obs
                    .evaluate_with_entropy(&req, &|| false, &mut entropy)
                    .map_err(|e| e.to_string())?;
                let cap = h.join().map_err(|_| "server panicked".to_owned())??;
                Ok((cap, rec))
            });
        let (cap, rec) = out.map_err(io::Error::other)?;
        assert_eq!(cap[0].path_and_query, "/v1/responses");
        assert!(cap[0].header("x-data-respan-params").is_none());
        let j = parse_json_bounded(&cap[0].body, 512 * 1024)?;
        assert_eq!(j.get("store").and_then(JsonVal::as_bool), Some(false));
        assert!(j.get("logprobs").is_none());
        assert_eq!(
            j.get("instructions").and_then(JsonVal::as_str),
            Some(UNTRUSTED_SCENE_TEXT_PREAMBLE)
        );
        assert_eq!(
            j.get("text")
                .and_then(|t| t.get("format"))
                .and_then(|f| f.get("type"))
                .and_then(JsonVal::as_str),
            Some("json_schema")
        );
        assert_eq!(rec.reasoning_tokens, Some(19));
        assert!(rec.provider_logging_opt_out_requested);
        assert_eq!(rec.frames_in_memory_epoch, 0);
        Ok(())
    }

    #[test]
    fn direct_401_quarantine_scrubs_canary_and_error_classification() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/chat/completions",
            addr.port()
        ))?;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::bearer_empty(),
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: false,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 256,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut obs = OpenAiCompatObserver::new(cfg)?;
        obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let req = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 1)?;

        let err_body = format!(
            r#"{{"error":{{"type":"invalid_request_error","code":"activation_required","message":"bad key {CANARY_KEY}"}}}}"#
        );
        let raw_401 = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        )
        .into_bytes();

        let err = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    1,
                    1,
                    |_, _, _| (raw_401.clone(), true),
                )
            });
            let mut entropy = LabEntropy::from_seed([0x66; 32]);
            let r = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            r
        })
        .err()
        .ok_or("expected HTTP 401 AuthRejected")?;

        assert!(matches!(err, ObserverTransportError::AuthRejected { .. }));
        assert!(err.to_string().contains(ERR_OBSERVER_AUTH_001));
        assert!(!err.to_string().contains(CANARY_KEY));
        assert!(!format!("{err:?}").contains(CANARY_KEY));
        assert!(!format!("{obs:?}").contains(CANARY_KEY));
        assert!(obs.key_quarantined());

        // Subsequent call refuses immediately without opening a socket.
        let opened_before = obs.total_connections_opened();
        let mut entropy = LabEntropy::from_seed([0x67; 32]);
        let second = obs
            .evaluate_with_entropy(&req, &|| false, &mut entropy)
            .err()
            .ok_or("expected quarantine refusal")?;
        assert!(matches!(
            second,
            ObserverTransportError::AuthRejected { .. }
        ));
        assert_eq!(obs.total_connections_opened(), opened_before);

        // Rotating token clears quarantine.
        obs.set_bearer_token(Zeroizing::new("TEST-FRESH-ROTATED-KEY-4455".to_owned()))?;
        assert!(!obs.key_quarantined());

        // Verify direct error matrix.
        let c403 = classify_direct_http_error(403, b"forbidden", None, Some(CANARY_KEY), false);
        assert!(c403.quarantine_observer_key);
        assert_eq!(c403.error_code, ERR_OBSERVER_AUTH_001);
        let c400 = classify_direct_http_error(400, b"bad schema", None, None, false);
        assert!(matches!(
            c400.error,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));
        let c402 = classify_direct_http_error(402, b"no credits", None, None, false);
        assert!(matches!(
            c402.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        let c429_hi = classify_direct_http_error(429, b"slow", Some("9999"), None, false);
        assert_eq!(
            c429_hi.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(300)
            }
        );
        let c429_lo = classify_direct_http_error(429, b"slow", Some("0"), None, false);
        assert_eq!(
            c429_lo.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(1)
            }
        );
        let c504 = classify_direct_http_error(504, b"timeout", None, None, false);
        assert_eq!(
            c504.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        let c302 = classify_direct_http_error(302, b"moved", None, None, false);
        assert!(matches!(
            c302.error,
            ObserverTransportError::EgressDenied { .. }
        ));
        Ok(())
    }

    #[test]
    fn none_local_lan_refused_on_cloud_and_302_redirect_refused() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/chat/completions",
            addr.port()
        ))?;
        let mut cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::NoneLocalLan,
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: false,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 256,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        assert!(matches!(
            OpenAiCompatObserver::new(cfg.clone()),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // Direct driver refuses supports_disable_log_header = true (never emits X-Data-Respan-Params).
        cfg.auth_mode = OpenAiAuthMode::bearer_empty();
        cfg.capabilities.supports_disable_log_header = true;
        assert!(matches!(
            OpenAiCompatObserver::new(cfg.clone()),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // 0 frames + None structured_state_json fails closed.
        cfg.capabilities.supports_disable_log_header = false;
        let mut obs = OpenAiCompatObserver::new(cfg)?;
        obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let empty_req = build_request(single_noul_contract()?, false, None, 1)?;
        let mut entropy = LabEntropy::from_seed([0x77; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&empty_req, &|| false, &mut entropy),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // 302 redirect over real TLS 1.3 fails closed without echoing Location.
        let req = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 2)?;
        let redir = format!(
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example/leak?secret={CANARY_KEY}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let redir_err = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    1,
                    1,
                    |_, _, _| (redir.clone(), true),
                )
            });
            let r = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            r
        })
        .err()
        .ok_or("expected 302 EgressDenied")?;
        assert!(matches!(
            redir_err,
            ObserverTransportError::EgressDenied { .. }
        ));
        assert!(!redir_err.to_string().contains("evil.example"));
        assert!(!redir_err.to_string().contains(CANARY_KEY));
        Ok(())
    }

    #[test]
    fn gbnf_grammar_escapes_quotes_backslashes_and_controls() -> TestResult {
        let mut contract = single_noul_contract()?;
        contract.questions[0].question_id = "q\"a\\b\nc\rd\te\x7f".to_owned();
        let gram = build_answers_gbnf_grammar(&contract);
        let root_line = gram.lines().next().ok_or("missing root line")?;
        assert_eq!(count_unescaped_quotes(root_line) % 2, 0);
        assert!(
            root_line.starts_with("root ::= \"{\" ws \"\\\"answers\\\"\" ws \":\" ws \"{\" ws ")
        );
        assert!(root_line.ends_with("\"}\" ws \"}\" ws"));
        assert!(root_line.contains("q\\\\\\\"a\\\\\\\\b\\\\u000ac\\\\u000dd\\\\u0009e\\\\u007f"));
        assert!(!root_line.bytes().any(|b| b < 0x20 || b == 0x7f));
        Ok(())
    }

    #[test]
    fn openai_lease_hardening_rollback_quarantine_and_clock_monotonicity() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/chat/completions",
            addr.port()
        ))?;
        let base_ns = fixture.now_unix_ns;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::bearer_empty(),
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: false,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 256,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: base_ns,
        };
        let mut obs = OpenAiCompatObserver::new(cfg.clone())?;
        let exp = TimestampNs(base_ns.0 + i128::from(MAX_SECRET_LEASE_TTL_NS));
        let lease_g2 =
            DirectSecretLease::new(Zeroizing::new("TEST-KEY-G2".to_owned()), 2, base_ns, exp)?;
        obs.set_bearer_lease(lease_g2.clone())?;

        // Same-generation and older-generation leases are rejected while active.
        let lease_g1 =
            DirectSecretLease::new(Zeroizing::new("TEST-KEY-G1".to_owned()), 1, base_ns, exp)?;
        assert!(matches!(
            obs.set_bearer_lease(lease_g1.clone()),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(matches!(
            obs.set_bearer_lease(lease_g2),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Revoked lease installation fails closed.
        let mut revoked_g3 =
            DirectSecretLease::new(Zeroizing::new("TEST-KEY-G3".to_owned()), 3, base_ns, exp)?;
        revoked_g3.revoke();
        assert!(matches!(
            obs.set_bearer_lease(revoked_g3),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // rotate_secret_generation ignores rollback and revokes cached older lease on advance.
        obs.rotate_secret_generation(1);
        assert!(matches!(
            obs.config().auth_mode,
            OpenAiAuthMode::BearerVaultLease {
                current_generation: 2,
                ..
            }
        ));
        obs.rotate_secret_generation(3);
        match &obs.config().auth_mode {
            OpenAiAuthMode::BearerVaultLease {
                lease,
                current_generation,
            } => {
                assert_eq!(*current_generation, 3);
                assert!(lease.as_ref().is_some_and(DirectSecretLease::is_revoked));
            }
            OpenAiAuthMode::NoneLocalLan => return Err("expected BearerVaultLease".into()),
        }

        // Unquarantined rotation accepts matching generation 3 lease.
        let lease_g3 =
            DirectSecretLease::new(Zeroizing::new("TEST-KEY-G3-OK".to_owned()), 3, base_ns, exp)?;
        obs.set_bearer_lease(lease_g3)?;

        // Trigger HTTP 401 quarantine: active lease is revoked and same/older leases cannot bypass.
        let req = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 1)?;
        let raw_401 =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny"
                .to_vec();
        let _ = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    1,
                    1,
                    |_, _, _| (raw_401.clone(), true),
                )
            });
            let mut entropy = LabEntropy::from_seed([0x71; 32]);
            let r = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            r
        });
        assert!(obs.key_quarantined());
        match &obs.config().auth_mode {
            OpenAiAuthMode::BearerVaultLease { lease, .. } => {
                assert!(lease.as_ref().is_some_and(DirectSecretLease::is_revoked));
            }
            OpenAiAuthMode::NoneLocalLan => return Err("expected BearerVaultLease".into()),
        }
        let replay_g3 = DirectSecretLease::new(
            Zeroizing::new("TEST-KEY-G3-REPLAY".to_owned()),
            3,
            base_ns,
            exp,
        )?;
        assert!(matches!(
            obs.set_bearer_lease(lease_g1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(matches!(
            obs.set_bearer_lease(replay_g3),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(obs.key_quarantined());

        // Strictly newer valid lease clears quarantine.
        let lease_g4 =
            DirectSecretLease::new(Zeroizing::new("TEST-KEY-G4".to_owned()), 4, base_ns, exp)?;
        obs.set_bearer_lease(lease_g4)?;
        assert!(!obs.key_quarantined());

        // Advancing clock past expiry and stepping backward cannot resurrect the expired lease.
        obs.set_clock_unix_ns(TimestampNs(exp.0 + 1_000));
        obs.set_clock_unix_ns(base_ns);
        let mut entropy = LabEntropy::from_seed([0x72; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&req, &|| false, &mut entropy),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Generation overflow at u64::MAX fails closed with InvalidInput.
        let mut max_cfg = cfg;
        max_cfg.auth_mode = OpenAiAuthMode::BearerVaultLease {
            lease: None,
            current_generation: u64::MAX,
        };
        let mut max_obs = OpenAiCompatObserver::new(max_cfg)?;
        assert!(matches!(
            max_obs.set_bearer_token(Zeroizing::new("TEST-KEY-OVERFLOW".to_owned())),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        Ok(())
    }

    #[test]
    fn non_json_error_trims_leading_whitespace_and_5xx_maps_server_error() {
        let padded = format!("{}{CANARY_KEY}", " ".repeat(495));
        let c500 =
            classify_direct_http_error(500, padded.as_bytes(), None, Some(CANARY_KEY), false);
        assert!(matches!(
            c500.error,
            ObserverTransportError::ServerError { status: 500, .. }
        ));
        assert_eq!(c500.error_code, "observer_server_error");
        assert!(c500.retryable);
        assert!(c500.error.is_retryable());
        assert_eq!(
            c500.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        let rendered = format!("{} {:?}", c500.error, c500.error);
        assert!(!rendered.contains(CANARY_KEY));
        assert!(!rendered.contains("TEST-CANARY-OPENA"));

        let ctl_padded = format!("{}{CANARY_KEY}", "\t\r\n\x00".repeat(200));
        let c502 =
            classify_direct_http_error(502, ctl_padded.as_bytes(), None, Some(CANARY_KEY), false);
        assert!(matches!(
            c502.error,
            ObserverTransportError::ServerError { status: 502, .. }
        ));
        assert!(!c502.error.to_string().contains(CANARY_KEY));
        assert!(!c502.error.to_string().contains("TEST-CANARY-OPENA"));

        for status in [503_u16, 529_u16] {
            let c = classify_direct_http_error(status, b"unavailable", None, None, false);
            assert!(matches!(
                c.error,
                ObserverTransportError::ServerError { status: s, .. } if s == status
            ));
            assert!(c.retryable);
            assert!(c.error.is_retryable());
        }
    }

    #[test]
    fn direct_reasoning_scheme_number_taint_and_parser_edge_cases() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let policy = ObserverDnsPolicy::cloud_default();
        let wss_ep = policy.validate_endpoint("wss://api.openai.com/v1/chat/completions")?;
        let lineage = sample_lineage(
            ObserverExecutionTier::ExternalCloudApi,
            "openai",
            "gpt-4.1-mini-2025-04-14",
        );
        let caps = ProviderCapabilities::openai_compat_vision();
        let http_cfg = HttpPoolConfig::with_tls_trust(fixture.trust_policy);

        // Non-HTTP(S) scheme rejected fail-closed.
        assert!(matches!(
            validate_direct_tier_and_common(
                &wss_ep,
                &policy,
                &http_cfg,
                &lineage,
                &caps,
                &RateCard::FreeLocal,
                256,
                1,
                10_000,
                DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID,
                false,
                OPENAI_COMPAT_DRIVER_ID,
            ),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // supports_reasoning_budget_ms = true rejected fail-closed on direct drivers.
        let https_ep = policy.validate_endpoint("https://api.openai.com/v1/chat/completions")?;
        let mut bad_caps = caps;
        bad_caps.supports_reasoning_budget_ms = true;
        assert!(matches!(
            validate_direct_tier_and_common(
                &https_ep,
                &policy,
                &http_cfg,
                &lineage,
                &bad_caps,
                &RateCard::FreeLocal,
                256,
                1,
                10_000,
                DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID,
                false,
                OPENAI_COMPAT_DRIVER_ID,
            ),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // Per-request reasoning_budget_ms or reasoning_mode returns CapabilityUnsupported.
        let mut req_budget = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 1)?;
        req_budget.reasoning_budget_ms = Some(250);
        assert!(matches!(
            validate_stateless_beat_request(&req_budget, &bad_caps, OPENAI_COMPAT_DRIVER_ID),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));
        let mut req_mode = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 1)?;
        req_mode.reasoning_mode = Some(ObserverReasoningMode::On);
        assert!(matches!(
            validate_stateless_beat_request(&req_mode, &caps, OPENAI_COMPAT_DRIVER_ID),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));

        // Number.raw_text tainting and consistency with parsed numeric value.
        let contract = five_question_contract()?;
        let num_q = &contract.questions[3];
        let null_spoof =
            parse_json_bounded(br#"{"type":"number","value":null,"raw_text":"42"}"#, 1024)?;
        assert!(matches!(
            parse_single_question_answer(num_q, &null_spoof)?,
            ObserverAnswerValue::Number {
                value_milli: None,
                ref raw_text,
                tainted: true,
                ..
            } if raw_text == "null"
        ));
        let non_num_spoof = parse_json_bounded(
            br#"{"type":"number","value":"approx 3","raw_text":"3"}"#,
            1024,
        )?;
        assert!(matches!(
            parse_single_question_answer(num_q, &non_num_spoof)?,
            ObserverAnswerValue::Number {
                value_milli: None,
                ref raw_text,
                tainted: true,
                ..
            } if raw_text == "approx 3"
        ));
        let diverge_num =
            parse_json_bounded(br#"{"type":"number","value":2.25,"raw_text":"9.99"}"#, 1024)?;
        assert!(matches!(
            parse_single_question_answer(num_q, &diverge_num),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        let diverge_str = parse_json_bounded(
            br#"{"type":"number","value":"2.25","raw_text":"9.99"}"#,
            1024,
        )?;
        assert!(matches!(
            parse_single_question_answer(num_q, &diverge_str),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        let match_num = parse_json_bounded(
            br#"{"type":"number","value":2.25,"raw_text":"2.250"}"#,
            1024,
        )?;
        assert!(matches!(
            parse_single_question_answer(num_q, &match_num)?,
            ObserverAnswerValue::Number {
                value_milli: Some(2_250),
                ref raw_text,
                tainted: false,
                ..
            } if raw_text == "2.250"
        ));

        // Abstained.reason_code rejects non-string/non-null and maps contract errors to ProtocolError.
        let noul_q = &contract.questions[0];
        let bad_reason_type = parse_json_bounded(br#"{"abstained":true,"reason_code":123}"#, 1024)?;
        assert!(matches!(
            parse_single_question_answer(noul_q, &bad_reason_type),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        let empty_reason = parse_json_bounded(br#"{"abstained":true,"reason_code":""}"#, 1024)?;
        assert!(matches!(
            parse_single_question_answer(noul_q, &empty_reason),
            Err(ObserverTransportError::ProtocolError { .. })
        ));

        // Unpinned resolved model alias preserves StaleModelGeneration.
        assert!(matches!(
            validate_resolved_model("gpt-4.1-mini-latest", &lineage),
            Err(ObserverTransportError::StaleModelGeneration { .. })
        ));

        // Ollama `"usage": null` falls back cleanly to prompt_eval_count / eval_count.
        let ollama_null_usage = parse_json_bounded(
            br#"{"usage":null,"prompt_eval_count":12,"eval_count":3}"#,
            1024,
        )?;
        assert_eq!(extract_ollama_usage(&ollama_null_usage)?, (12, 3, None));

        // Responses API empty `"output_text": ""` falls through to `output`.
        let responses_empty = parse_json_bounded(
            br#"{"output_text":"","output":[{"type":"message","content":[{"type":"output_text","text":"{\"ok\":true}"}]}]}"#,
            1024,
        )?;
        assert_eq!(
            responses_empty.get("output_text").and_then(JsonVal::as_str),
            Some("")
        );
        let extracted = extract_responses_api_payload(&responses_empty, 1024)?;
        assert_eq!(extracted.get("ok").and_then(JsonVal::as_bool), Some(true));

        // Request ID echoing active secret is scrubbed to None.
        let leaked_id = format!("req-{CANARY_KEY}-tail");
        assert_eq!(
            extract_safe_request_id(Some(&leaked_id), Some(CANARY_KEY)),
            None
        );
        assert_eq!(
            extract_safe_request_id(Some("req-clean-1"), Some(CANARY_KEY)).as_deref(),
            Some("req-clean-1")
        );
        Ok(())
    }

    #[test]
    fn openai_last_request_id_is_not_sticky_across_headerless_response() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.openai.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.openai.com:{}/v1/chat/completions",
            addr.port()
        ))?;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: OpenAiAuthMode::bearer_empty(),
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: false,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "openai",
                "gpt-4.1-mini-2025-04-14",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 256,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut obs = OpenAiCompatObserver::new(cfg)?;
        obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let req1 = build_request(single_noul_contract()?, false, Some(r#"{"k":1}"#), 1)?;
        let mut req2 = req1.clone();
        req2.beat_seq = 2;
        let body = r#"{"model":"gpt-4.1-mini-2025-04-14","choices":[{"message":{"content":"{\"answers\":{\"q_noul\":{\"type\":\"noul\",\"yes\":0.5,\"no\":0.5}}}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;

        let res: Result<(ObserverBeatReceipt, ObserverBeatReceipt, Option<String>), String> =
            std::thread::scope(|s| {
                let h = s.spawn(|| {
                    serve_loopback_tls_requests(
                        &listener,
                        &fixture,
                        Some(b"http/1.1"),
                        1,
                        2,
                        |_, idx, _| {
                            if idx == 0 {
                                (
                                    chunked_ok_response(
                                        body.as_bytes(),
                                        "x-request-id: req-first\r\n",
                                    ),
                                    false,
                                )
                            } else {
                                (chunked_ok_response(body.as_bytes(), ""), true)
                            }
                        },
                    )
                });
                let mut entropy = LabEntropy::from_seed([0x73; 32]);
                let r1 = obs
                    .evaluate_with_entropy(&req1, &|| false, &mut entropy)
                    .map_err(|e| e.to_string())?;
                let first_seen = obs.last_request_id().map(str::to_owned);
                let r2 = obs
                    .evaluate_with_entropy(&req2, &|| false, &mut entropy)
                    .map_err(|e| e.to_string())?;
                let _ = h.join().map_err(|_| "server panicked".to_owned())??;
                Ok((r1, r2, first_seen))
            });
        let (r1, r2, first_seen) = res.map_err(io::Error::other)?;
        assert_eq!(first_seen.as_deref(), Some("req-first"));
        assert_eq!(r1.provider_log_id.as_deref(), Some("req-first"));
        assert_eq!(r2.provider_log_id, None);
        assert_eq!(obs.last_request_id(), None);
        Ok(())
    }

    #[test]
    fn pass8_redaction_two_step_rotation_box_scale_and_strict_schema_regressions() -> TestResult {
        // [A-H1] Pre-truncation seam redaction at 1,033 bytes and 65,542 bytes.
        let canary = "secret_canary_value_99";
        let body_1033 = format!("x{}{canary}", "\n".repeat(1010));
        assert_eq!(body_1033.len(), 1033);
        let c_1033 =
            classify_direct_http_error(500, body_1033.as_bytes(), None, Some(canary), false);
        assert!(!c_1033.error.to_string().contains("secret_canary"));

        let body_65542 = format!("{}{canary}", " ".repeat(65_520));
        assert_eq!(body_65542.len(), 65_542);
        let c_65542 =
            classify_direct_http_error(500, body_65542.as_bytes(), None, Some(canary), false);
        assert!(!c_65542.error.to_string().contains("secret_canary"));

        // [A-H2] + [A-M3] Two-step rotation works both unquarantined and after quarantine.
        let policy = ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let endpoint = policy.validate_endpoint("http://127.0.0.1:18082/v1/chat/completions")?;
        let base_ns = TimestampNs(1_760_000_000_000_000_000);
        let exp = TimestampNs(base_ns.0 + 60_000_000_000);
        let lease_g1 =
            DirectSecretLease::new(Zeroizing::new("TEST-OAI-G1".to_owned()), 1, base_ns, exp)?;
        let lease_g2 =
            DirectSecretLease::new(Zeroizing::new("TEST-OAI-G2".to_owned()), 2, base_ns, exp)?;
        let cfg = OpenAiCompatConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::default(),
            auth_mode: OpenAiAuthMode::BearerVaultLease {
                lease: Some(lease_g1.clone()),
                current_generation: 1,
            },
            api_variant: OpenAiApiVariant::ChatCompletions,
            structured_output_mode: StructuredOutputMode::JsonSchema,
            supports_token_logprobs: false,
            lineage_template: sample_lineage(
                ObserverExecutionTier::OwnerHostedLanSidecar,
                "vllm",
                "qwen2.5vl-7b-v1",
            ),
            capabilities: ProviderCapabilities::openai_compat_vision(),
            max_output_tokens: 256,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: base_ns,
        };

        let mut unq = OpenAiCompatObserver::new(cfg.clone())?;
        unq.rotate_secret_generation(2);
        unq.set_bearer_lease(lease_g2.clone())?;
        assert!(!unq.key_quarantined());

        let mut qobs = OpenAiCompatObserver::new(cfg)?;
        let (slot, cur_gen) = match &mut qobs.config.auth_mode {
            OpenAiAuthMode::BearerVaultLease {
                lease,
                current_generation,
            } => (Some(lease), *current_generation),
            OpenAiAuthMode::NoneLocalLan => return Err("expected BearerVaultLease".into()),
        };
        quarantine_direct_secret(
            slot,
            cur_gen,
            &mut qobs.quarantined_generation,
            &mut qobs.lease_deadline,
            &mut qobs.pool,
        );
        qobs.rotate_secret_generation(2);
        assert!(qobs.key_quarantined());
        assert!(matches!(
            qobs.set_bearer_lease(lease_g1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(qobs.key_quarantined());
        qobs.set_bearer_lease(lease_g2.clone())?;
        assert!(!qobs.key_quarantined());
        qobs.clear_bearer_token();
        assert!(matches!(
            qobs.set_bearer_lease(lease_g2),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // [A-M5] Array-wide Box2d coordinate scaling matches systemone.rs.
        let mut full_contract = five_question_contract()?;
        full_contract.questions[0].allow_abstain = true;
        let box_q = &full_contract.questions[4];
        let uniform_permille = parse_json_bounded(
            br#"{"boxes":[{"left":0,"top":0,"right":1,"bottom":1},{"left":100,"top":200,"right":300,"bottom":400}]}"#,
            512,
        )?;
        assert_eq!(
            parse_single_question_answer(box_q, &uniform_permille)?,
            ObserverAnswerValue::Boxes2d {
                boxes: vec![
                    BoundingBox2dPpm {
                        left_ppm: 0,
                        top_ppm: 0,
                        right_ppm: 1_000,
                        bottom_ppm: 1_000,
                        confidence_ppm: None,
                        label: None,
                    },
                    BoundingBox2dPpm {
                        left_ppm: 100_000,
                        top_ppm: 200_000,
                        right_ppm: 300_000,
                        bottom_ppm: 400_000,
                        confidence_ppm: None,
                        label: None,
                    },
                ],
            }
        );
        let mixed_scale = parse_json_bounded(
            br#"{"boxes":[{"left":0.1,"top":0.2,"right":0.5,"bottom":0.6},{"left":100,"top":200,"right":300,"bottom":400}]}"#,
            512,
        )?;
        assert!(matches!(
            parse_single_question_answer(box_q, &mixed_scale),
            Err(ObserverTransportError::ProtocolError { .. })
        ));

        // [A-M7] OpenAI strict subset omits the 6 unsupported keywords while full mode retains them.
        let strict_raw = build_answers_json_schema_with_mode(&full_contract, true)?;
        let full_raw = build_answers_json_schema(&full_contract)?;
        let strict_val = parse_json_bounded(strict_raw.as_bytes(), 64 * 1024)?;
        assert_strict_schema_requires_all_properties(&strict_val);
        let _full_val = parse_json_bounded(full_raw.as_bytes(), 64 * 1024)?;
        for kw in [
            "\"minLength\"",
            "\"maxLength\"",
            "\"minimum\"",
            "\"maximum\"",
            "\"minItems\"",
            "\"maxItems\"",
        ] {
            assert!(
                !strict_raw.contains(kw),
                "strict schema unexpectedly contained {kw}"
            );
            assert!(
                full_raw.contains(kw),
                "full schema missing expected constraint {kw}"
            );
        }
        Ok(())
    }
}
