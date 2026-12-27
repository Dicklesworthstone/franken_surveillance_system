#![forbid(unsafe_code)]
//! Pure-Rust direct Anthropic Messages stateless semantic observer driver
//! (`anthropic.messages.v1`) over [`ObserverHttpPool`] (`SSO-06`, `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (boundary egress transport, `x-api-key` vault-lease fencing,
//! `anthropic-version` validation, `tool_use` structured output encoding, and direct-endpoint
//! error classification only — produces derived `VendorClaimed` (`PROV-006`)
//! [`ObserverBeatReceipt`] cognition records with all-false [`ObserverPlaneLocks`]).
//!
//! # Wire Contract (`POST /v1/messages`)
//! - **Auth header:** [`SecretHeader`] `"x-api-key"` inside [`Zeroizing`] — **never**
//!   `Authorization: Bearer`, **never** a URL query string, **never** `X-Data-Respan-Params`.
//! - **Version header:** `"anthropic-version"` (default `"2023-06-01"`, validated printable ASCII).
//! - **Body:** top-level `"system"` string carrying [`UNTRUSTED_SCENE_TEXT_PREAMBLE`], `"messages"`
//!   with `user` content blocks using
//!   `{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"<raw base64>"}}`,
//!   and `"tools"` + `"tool_choice":{"type":"tool","name":"fss_observer_answers"}`.
//! - **Response:** extracts the unique `content[*]` block where
//!   `type == "tool_use" && name == "fss_observer_answers"` -> `input`, concrete `model`,
//!   `usage.{input_tokens, output_tokens}`, and optional sanitized `request-id` header.
//! - **Errors:** `401`/`403 -> AuthRejected` (`ERR-OBSERVER-AUTH-001`, `key_quarantined = true`),
//!   `400 -> CapabilityUnsupported`, `402 -> CreditsExhausted`, `429 -> RateLimited` clamped
//!   `[1, 300]`, `408|504 -> Timeout` (`Indeterminate`), `529 -> RateLimited` (retryable
//!   overloaded), `3xx -> EgressDenied`. Active `x-api-key` is scrubbed from every error.

use core::fmt;
use std::time::Instant;

use fss_core::TimestampNs;
use fss_core::semantic_observer::{
    ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage, RateCard,
};
use fss_core::text_sanitize::reject_secret_in_endpoint;
use fss_vault::{EntropySource, OsEntropy};
use zeroize::Zeroizing;

use crate::notify::encode_base64_std;

use super::dns::{ObserverDnsPolicy, ValidatedObserverEndpoint};
use super::http_pool::{
    ERR_OBSERVER_AUTH_001, HttpHeader, HttpPoolConfig, HttpResponse, JsonVal, ObserverHttpPool,
    SecretHeader, UNTRUSTED_SCENE_TEXT_PREAMBLE, parse_json_bounded, push_json_string,
};
use super::openai_compat::{
    DirectErrorClassification, DirectSecretLease, OBSERVER_ANSWERS_SCHEMA_NAME, ReceiptBuildInput,
    advance_explicit_unix_ns_at, assemble_beat_receipt, build_answers_json_schema,
    build_user_prompt_text, classify_direct_http_error, compute_lease_deadline,
    direct_retention_class, effective_direct_timeout_ms, extract_safe_request_id,
    install_direct_secret_lease, mint_direct_secret_lease, parse_answers_object,
    quarantine_direct_secret, rotate_direct_secret_generation, validate_direct_tier_and_common,
    validate_resolved_model, validate_stateless_beat_request,
};
use super::{
    ObserverBeatRequest, ObserverTransportError, ProviderCapabilities, StatelessSemanticObserver,
};

/// Stable versioned driver identifier for direct Anthropic `/v1/messages` endpoints (`SSO-06`).
pub const ANTHROPIC_DRIVER_ID: &str = "anthropic.messages.v1";

/// Default `anthropic-version` HTTP request header value.
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// Tool identifier forced via `tool_choice` for structured observer answer extraction.
pub const ANTHROPIC_OBSERVER_TOOL_NAME: &str = OBSERVER_ANSWERS_SCHEMA_NAME;

/// Default maximum output tokens requested on Anthropic `/v1/messages` calls.
pub const DEFAULT_ANTHROPIC_MAX_TOKENS: u32 = 1024;

/// Maximum permitted ASCII byte length of the `anthropic-version` request header value.
const MAX_ANTHROPIC_VERSION_BYTES: usize = 32;

impl ProviderCapabilities {
    /// Default capability profile for direct Anthropic Messages vision endpoints
    /// (`32..=1568` px per edge, up to `4` redacted JPEG images, `tool_use` structured output).
    #[must_use]
    pub const fn anthropic_messages() -> Self {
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
            max_image_edge_px: 1568,
            max_images_per_request: 4,
        }
    }
}

/// Authentication posture for [`AnthropicObserver`] (`anthropic.messages.v1`).
///
/// Always transmits vault-leased credentials via the `"x-api-key"` [`SecretHeader`] — **never**
/// `Authorization: Bearer` or URL query parameters.
#[derive(Clone, Eq, PartialEq)]
pub enum AnthropicAuthMode {
    /// Vault-leased `x-api-key` credential bounded by `<= 900 s` TTL and generation fencing.
    ApiKeyVaultLease {
        /// Optional currently installed API key lease.
        lease: Option<DirectSecretLease>,
        /// Authoritative active vault generation; advancing this fences older leases immediately.
        current_generation: u64,
    },
    /// Unauthenticated owner-hosted ON-LAN Messages-compatible proxy/sidecar.
    ///
    /// **Refused fail-closed** with [`ObserverTransportError::EgressDenied`] on
    /// [`ObserverExecutionTier::ExternalCloudApi`] (and `LocalPureRustFmpk`).
    NoneLocalLan,
}

impl fmt::Debug for AnthropicAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKeyVaultLease {
                lease,
                current_generation,
            } => f
                .debug_struct("ApiKeyVaultLease")
                .field("lease", lease)
                .field("current_generation", current_generation)
                .finish(),
            Self::NoneLocalLan => f.write_str("NoneLocalLan"),
        }
    }
}

impl AnthropicAuthMode {
    /// Convenience constructor for an empty [`Self::ApiKeyVaultLease`] awaiting key injection.
    #[must_use]
    pub const fn api_key_empty() -> Self {
        Self::ApiKeyVaultLease {
            lease: None,
            current_generation: 0,
        }
    }

    /// Convenience constructor wrapping an already-validated [`DirectSecretLease`].
    #[must_use]
    pub const fn api_key_with_lease(lease: DirectSecretLease) -> Self {
        let current_generation = lease.leased_generation();
        Self::ApiKeyVaultLease {
            lease: Some(lease),
            current_generation,
        }
    }
}

/// Validates an `anthropic-version` header string (`1..=32` graphic printable ASCII bytes, zero
/// whitespace, CR/LF, or NUL).
///
/// # Errors
/// Returns [`ObserverTransportError::InvalidInput`] fail-closed if `version` is invalid.
pub fn validate_anthropic_version(version: &str) -> Result<(), ObserverTransportError> {
    if version.is_empty()
        || version.len() > MAX_ANTHROPIC_VERSION_BYTES
        || !version.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ObserverTransportError::InvalidInput {
            detail:
                "anthropic-version header must be 1..=32 printable ASCII bytes without whitespace"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Classifies a non-`2xx` HTTP response from Anthropic `/v1/messages` (direct endpoint, treating
/// `529` overloaded as retryable [`ObserverTransportError::RateLimited`]).
#[must_use]
pub fn classify_anthropic_http_error(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    active_api_key: Option<&str>,
) -> DirectErrorClassification {
    classify_direct_http_error(status, body, retry_after, active_api_key, true)
}

/// Validated configuration for [`AnthropicObserver`] (`anthropic.messages.v1`).
#[derive(Clone, Eq, PartialEq)]
pub struct AnthropicConfig {
    /// Validated canonical observer endpoint (typically `https://api.anthropic.com/v1/messages`).
    pub endpoint: ValidatedObserverEndpoint,
    /// Direct-only anti-SSRF DNS policy bound to this endpoint's execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Keep-alive HTTP/1.1 pool bounds and TLS 1.3 trust policy.
    pub http_config: HttpPoolConfig,
    /// Vault-leased `x-api-key` authentication or LAN-only unauthenticated mode.
    pub auth_mode: AnthropicAuthMode,
    /// Validated `anthropic-version` header string (default [`DEFAULT_ANTHROPIC_VERSION`]).
    pub anthropic_version: String,
    /// Immutable lineage template (`resolved_model` is updated from concrete server responses).
    pub lineage_template: ObserverLineage,
    /// Declared feature and image-edge capability profile (`supports_disable_log_header == false`).
    pub capabilities: ProviderCapabilities,
    /// Maximum output tokens requested (`1..=16_384`).
    pub max_tokens: u32,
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
    /// Rate card used to compute `cost_micro_usd` (`reasoning_tokens` are never billed).
    pub rate_card: RateCard,
    /// Explicit initial Unix timestamp in nanoseconds (zero ambient `SystemTime::now()`).
    pub clock_unix_ns: TimestampNs,
}

impl fmt::Debug for AnthropicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicConfig")
            .field("endpoint", &self.endpoint)
            .field("dns_policy", &self.dns_policy)
            .field("auth_mode", &self.auth_mode)
            .field("anthropic_version", &self.anthropic_version)
            .field("lineage_template", &self.lineage_template)
            .field("capabilities", &self.capabilities)
            .field("max_tokens", &self.max_tokens)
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

impl AnthropicConfig {
    /// Validates tier isolation, auth posture, `anthropic-version`, endpoint query hygiene,
    /// capabilities, lineage, rate card, and timeout bounds fail-closed.
    ///
    /// # Errors
    /// - [`ObserverTransportError::EgressDenied`] if `NoneLocalLan` is configured on
    ///   `ExternalCloudApi`, `tier == LocalPureRustFmpk`, or tiers mismatch.
    /// - [`ObserverTransportError::InvalidInput`] on invalid `anthropic-version`, embedded query
    ///   credential, `supports_disable_log_header == true`, or out-of-range bounds.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        validate_anthropic_version(&self.anthropic_version)?;
        let probe_url = format!("https://example.invalid{}", self.endpoint.path_and_query());
        if reject_secret_in_endpoint(&probe_url).is_err() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "anthropic endpoint query must never carry API keys or credentials"
                    .to_owned(),
            });
        }
        validate_direct_tier_and_common(
            &self.endpoint,
            &self.dns_policy,
            &self.http_config,
            &self.lineage_template,
            &self.capabilities,
            &self.rate_card,
            self.max_tokens,
            self.max_inflight_requests,
            self.cold_start_timeout_ms,
            &self.retention_policy_id,
            matches!(self.auth_mode, AnthropicAuthMode::NoneLocalLan),
            ANTHROPIC_DRIVER_ID,
        )
    }
}

/// Stateless semantic observer driver for direct Anthropic `/v1/messages` endpoints
/// (`driver_id = "anthropic.messages.v1"`).
pub struct AnthropicObserver {
    config: AnthropicConfig,
    pool: ObserverHttpPool,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    lease_deadline: Option<Instant>,
    quarantined_generation: Option<u64>,
    last_request_id: Option<String>,
}

impl fmt::Debug for AnthropicObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicObserver")
            .field("config", &self.config)
            .field("pool", &self.pool)
            .field("key_quarantined", &self.key_quarantined())
            .field("quarantined_generation", &self.quarantined_generation)
            .field("last_request_id", &self.last_request_id)
            .finish()
    }
}

impl AnthropicObserver {
    /// Validates `config` and constructs a new [`AnthropicObserver`] bound to one single-host
    /// [`ObserverHttpPool`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed if `config` or pool setup fails validation.
    pub fn new(config: AnthropicConfig) -> Result<Self, ObserverTransportError> {
        config.validate()?;
        let pool = ObserverHttpPool::new(
            config.endpoint.clone(),
            config.dns_policy,
            config.http_config.clone(),
        )?;
        let clock_anchor = Instant::now();
        let max_observed_unix_ns = config.clock_unix_ns;
        let lease_deadline = match &config.auth_mode {
            AnthropicAuthMode::ApiKeyVaultLease {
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
    pub const fn config(&self) -> &AnthropicConfig {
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

    /// Installs a fresh `x-api-key` value inside a bounded `900 s` lease starting at
    /// [`Self::current_unix_ns`], advances generation strictly via `checked_add(1)`, refreshes the
    /// monotonic deadline, clears any prior key quarantine state, and drops idle sockets.
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `auth_mode` is `NoneLocalLan`, generation
    ///   would overflow `u64::MAX`, or `key` contains whitespace/control/non-ASCII bytes.
    /// - [`ObserverTransportError::LeaseExpired`] if expiry arithmetic overflows or validation fails.
    pub fn set_api_key(&mut self, key: Zeroizing<String>) -> Result<(), ObserverTransportError> {
        let (_, now) = self.observe_unix_ns();
        let current_gen = match &self.config.auth_mode {
            AnthropicAuthMode::ApiKeyVaultLease {
                current_generation, ..
            } => *current_generation,
            AnthropicAuthMode::NoneLocalLan => {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "cannot set x-api-key when auth_mode is NoneLocalLan".to_owned(),
                });
            }
        };
        let lease = mint_direct_secret_lease(key, current_gen, now)?;
        self.set_api_key_lease(lease)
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
    pub fn set_api_key_lease(
        &mut self,
        lease: DirectSecretLease,
    ) -> Result<(), ObserverTransportError> {
        let (now_instant, effective_now) = self.observe_unix_ns();
        match &mut self.config.auth_mode {
            AnthropicAuthMode::ApiKeyVaultLease {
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
            AnthropicAuthMode::NoneLocalLan => Err(ObserverTransportError::InvalidInput {
                detail: "cannot set x-api-key lease when auth_mode is NoneLocalLan".to_owned(),
            }),
        }
    }

    /// Monotonically advances the authoritative secret generation (ignoring rollbacks where
    /// `new_generation <= current_generation`), revokes any cached lease from an older generation,
    /// and drops all idle pooled connections.
    pub fn rotate_secret_generation(&mut self, new_generation: u64) {
        if let AnthropicAuthMode::ApiKeyVaultLease {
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

    /// Immediately revokes and wipes any cached `x-api-key` and drops all idle connections.
    pub fn clear_api_key(&mut self) {
        if let AnthropicAuthMode::ApiKeyVaultLease { lease, .. } = &mut self.config.auth_mode
            && let Some(active) = lease.as_mut()
        {
            active.revoke();
        }
        self.lease_deadline = None;
        self.pool.clear_idle();
    }

    /// Returns `true` iff this driver's `x-api-key` credential handle is quarantined (`401`/`403`).
    #[must_use]
    pub const fn key_quarantined(&self) -> bool {
        self.quarantined_generation.is_some()
    }

    /// Returns the most recent sanitized `request-id` response header value, if any.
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
    /// quarantine, network, redirect, HTTP error, or `tool_use` response violation.
    pub fn evaluate_with_entropy(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "anthropic evaluate cancelled before validation".to_owned(),
            });
        }
        self.config.validate()?;
        validate_stateless_beat_request(req, &self.config.capabilities, ANTHROPIC_DRIVER_ID)?;

        let (now_instant, now_unix_ns) = self.observe_unix_ns();
        let (secret_headers, active_key) = self.build_auth_headers(now_instant, now_unix_ns)?;
        let headers = vec![
            HttpHeader::new("Content-Type", "application/json")?,
            HttpHeader::new("anthropic-version", self.config.anthropic_version.as_str())?,
        ];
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
            resp.header("request-id"),
            active_key.as_deref().map(String::as_str),
        );
        self.last_request_id.clone_from(&request_id);

        if !(200..=299).contains(&resp.status) {
            let classified = classify_anthropic_http_error(
                resp.status,
                &resp.body,
                resp.header("retry-after"),
                active_key.as_deref().map(String::as_str),
            );
            if classified.quarantine_observer_key {
                let (slot, current_gen) = match &mut self.config.auth_mode {
                    AnthropicAuthMode::ApiKeyVaultLease {
                        lease,
                        current_generation,
                    } => (Some(lease), *current_generation),
                    AnthropicAuthMode::NoneLocalLan => (None, 0),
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
                    "{ERR_OBSERVER_AUTH_001}: anthropic x-api-key handle is quarantined; rotate or replace lease before retrying"
                ),
            });
        }
        match &self.config.auth_mode {
            AnthropicAuthMode::NoneLocalLan => {
                if self.config.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail:
                            "AnthropicAuthMode::NoneLocalLan is forbidden outside OwnerHostedLanSidecar"
                                .to_owned(),
                    });
                }
                Ok((Vec::new(), None))
            }
            AnthropicAuthMode::ApiKeyVaultLease {
                lease,
                current_generation,
            } => {
                let Some(active) = lease.as_ref() else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "no active anthropic x-api-key vault lease is loaded".to_owned(),
                    });
                };
                active.validate_at(*current_generation, now_unix_ns)?;
                let Some(deadline) = self.lease_deadline else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "anthropic x-api-key vault lease missing monotonic deadline"
                            .to_owned(),
                    });
                };
                if now_instant >= deadline {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "anthropic x-api-key vault lease monotonic deadline expired"
                            .to_owned(),
                    });
                }
                // Direct Anthropic uses `x-api-key` exclusively — NEVER `Authorization: Bearer`.
                let hdr =
                    SecretHeader::new("x-api-key", Zeroizing::new(active.as_str().to_owned()))?;
                Ok((vec![hdr], Some(Zeroizing::new(active.as_str().to_owned()))))
            }
        }
    }

    fn build_request_body(
        &self,
        req: &ObserverBeatRequest,
    ) -> Result<Zeroizing<Vec<u8>>, ObserverTransportError> {
        let prompt = build_user_prompt_text(req)?;
        let input_schema = build_answers_json_schema(&req.question_contract)?;

        let mut out = Zeroizing::new(String::new());
        out.push_str(r#"{"model":"#);
        push_json_string(&mut out, &self.config.lineage_template.requested_model);
        out.push_str(r#","max_tokens":"#);
        out.push_str(&self.config.max_tokens.to_string());
        out.push_str(r#","temperature":0,"stream":false,"system":"#);
        push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);

        out.push_str(r#","tools":[{"name":"#);
        push_json_string(&mut out, ANTHROPIC_OBSERVER_TOOL_NAME);
        out.push_str(
            r#","description":"Record structured closed-form semantic observer answers with exact probabilities in [0, 1].","input_schema":"#,
        );
        out.push_str(&input_schema);
        out.push_str(r#"}],"tool_choice":{"type":"tool","name":"#);
        push_json_string(&mut out, ANTHROPIC_OBSERVER_TOOL_NAME);
        out.push_str(r#"},"messages":[{"role":"user","content":["#);

        let mut wrote_block = false;
        for frame in &req.frames {
            if wrote_block {
                out.push(',');
            }
            let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
            out.push_str(
                r#"{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"#,
            );
            push_json_string(&mut out, &b64);
            out.push_str("}}");
            wrote_block = true;
        }
        if wrote_block {
            out.push(',');
        }
        out.push_str(r#"{"type":"text","text":"#);
        push_json_string(&mut out, &prompt);
        out.push_str("}]}]}");

        Ok(Zeroizing::new(out.as_bytes().to_vec()))
    }

    fn parse_success_receipt(
        &self,
        req: &ObserverBeatRequest,
        resp: &HttpResponse,
        provider_log_id: Option<String>,
        answered_monotonic_ns: TimestampNs,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        let root = parse_json_bounded(&resp.body, self.config.http_config.max_body_bytes)?;
        let raw_model = root.get("model").and_then(JsonVal::as_str).ok_or_else(|| {
            ObserverTransportError::ProtocolError {
                detail: "anthropic response missing concrete 'model' string".to_owned(),
            }
        })?;
        let resolved_model = validate_resolved_model(raw_model, &self.config.lineage_template)?;

        let content = root
            .get("content")
            .and_then(JsonVal::as_array)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "anthropic response missing 'content' block array".to_owned(),
            })?;

        let mut tool_input: Option<&JsonVal> = None;
        for block in content {
            if block.get("type").and_then(JsonVal::as_str) == Some("tool_use") {
                if block.get("name").and_then(JsonVal::as_str) != Some(ANTHROPIC_OBSERVER_TOOL_NAME)
                {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "anthropic response returned unsolicited tool_use block for unexpected tool"
                            .to_owned(),
                    });
                }
                if tool_input.is_some() {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "anthropic response returned duplicate fss_observer_answers tool_use blocks"
                            .to_owned(),
                    });
                }
                let input =
                    block
                        .get("input")
                        .ok_or_else(|| ObserverTransportError::ProtocolError {
                            detail: "anthropic tool_use block missing 'input' object".to_owned(),
                        })?;
                if input.as_obj().is_none() {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "anthropic tool_use 'input' must be a JSON object".to_owned(),
                    });
                }
                tool_input = Some(input);
            }
        }
        let payload = tool_input.ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "anthropic response missing fss_observer_answers tool_use content block"
                .to_owned(),
        })?;

        let usage = root
            .get("usage")
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "anthropic response missing 'usage' object".to_owned(),
            })?;
        let input_tokens = usage
            .get("input_tokens")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "anthropic usage missing non-negative input_tokens".to_owned(),
            })?;
        let output_tokens = usage
            .get("output_tokens")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "anthropic usage missing non-negative output_tokens".to_owned(),
            })?;
        let reasoning_tokens = match usage.get("reasoning_tokens") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .ok_or_else(|| ObserverTransportError::ProtocolError {
                        detail: "anthropic usage.reasoning_tokens must be a non-negative integer"
                            .to_owned(),
                    })?,
            ),
        };

        let parsed_answers = parse_answers_object(req, payload)?;
        let retention_class = direct_retention_class(
            self.config.dns_policy.tier,
            self.config.allow_provider_logging,
            self.config.contractual_zdr,
            false,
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
            provider_latency_ms: None,
            provider_log_id,
            provider_logging_opt_out_requested: false,
            provider_cache_opt_out_requested: false,
            provider_retention_contract: retention_class,
            answered_monotonic_ns,
        })
    }
}

impl StatelessSemanticObserver for AnthropicObserver {
    fn driver_id(&self) -> &str {
        ANTHROPIC_DRIVER_ID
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::net::{Ipv4Addr, TcpListener};

    use fss_core::semantic_observer::{
        BoundQuestion, HeightProjectionModel, HypothesisTargetProjection, ObserverAnswerValue,
        ProviderRetentionClass, QuestionContract, QuestionSpec, TemporalSupportClass,
    };
    use fss_core::{
        CaptureInterval, ClockBasis, ContentDigest, KnowledgeState, ProvenanceClass, SensorId,
    };
    use fss_vault::{LabEntropy, MAX_SECRET_LEASE_TTL_NS};

    use super::super::http_pool::test_support::{
        CapturedHttpRequest, LoopbackTlsFixture, encode_chunked_body, serve_loopback_tls_requests,
    };
    use super::super::systemone::{
        DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID, SYNTHETIC_PROBE_SENSOR_ID,
        build_synthetic_probe_frame_280x280,
    };
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type DualCallOut = (
        Vec<CapturedHttpRequest>,
        ObserverBeatReceipt,
        ObserverBeatReceipt,
    );

    const CANARY_KEY: &str = "TEST-CANARY-ANTHROPIC-KEY-445566";

    fn sample_lineage(tier: ObserverExecutionTier) -> ObserverLineage {
        ObserverLineage {
            tier,
            provider_id: "anthropic".to_owned(),
            requested_model: "claude-sonnet-4-20250514".to_owned(),
            resolved_model: "claude-sonnet-4-20250514".to_owned(),
            model_family: "claude4".to_owned(),
            backbone_family: "claude".to_owned(),
            training_lineage: "anthropic-claude-v4".to_owned(),
            preprocess_id: "preproc:280q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"anthropic-terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    fn five_question_contract() -> Result<QuestionContract, ObserverTransportError> {
        let mut criteria = BTreeMap::new();
        let _ = criteria.insert("person".to_owned(), Some("Person visible.".to_owned()));
        let _ = criteria.insert("none".to_owned(), Some("No person visible.".to_owned()));
        let mut subset = BTreeSet::new();
        let _ = subset.insert("person".to_owned());

        let contract = QuestionContract {
            contract_id: "qc:anthropic-vision:v1".to_owned(),
            version: 1,
            questions: vec![
                BoundQuestion {
                    question_id: "q_noul".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is the side door ajar?".to_owned(),
                        true_criteria: "Visible gap between door and jamb.".to_owned(),
                        false_criteria: "Door sits flush in frame.".to_owned(),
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
                        instructions: "Classify doorway presence.".to_owned(),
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
                        instructions: "Rate lighting visibility.".to_owned(),
                        levels: vec!["poor".to_owned(), "fair".to_owned(), "clear".to_owned()],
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
                        instructions: "Count visible packages.".to_owned(),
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
                        instructions: "Localize visible doorway region.".to_owned(),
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

    fn build_request(
        with_frame: bool,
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
                    detail: "invalid sensor".to_owned(),
                }
            })?,
            question_contract: five_question_contract()?,
            frames,
            structured_state_json: Some(r#"{"zone":"side_door"}"#.to_owned()),
            capture: CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000)).map_err(
                |_| ObserverTransportError::InvalidInput {
                    detail: "invalid capture".to_owned(),
                },
            )?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(15_000),
            reasoning_mode: None,
            reasoning_budget_ms: None,
            session_id: "sess:anthropic-loopback".to_owned(),
            memory_epoch: 2,
            question_epoch: 1,
            beat_seq,
        };
        req.validate()?;
        Ok(req)
    }

    fn base_config(
        fixture: &LoopbackTlsFixture,
        addr: std::net::SocketAddr,
        auth_mode: AnthropicAuthMode,
    ) -> Result<AnthropicConfig, ObserverTransportError> {
        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://api.anthropic.com:{}/v1/messages",
            addr.port()
        ))?;
        Ok(AnthropicConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode,
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            lineage_template: sample_lineage(ObserverExecutionTier::ExternalCloudApi),
            capabilities: ProviderCapabilities::anthropic_messages(),
            max_tokens: DEFAULT_ANTHROPIC_MAX_TOKENS,
            max_inflight_requests: 2,
            cold_start_timeout_ms: 10_000,
            allow_provider_logging: false,
            contractual_zdr: true,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::PerToken {
                input_micro_usd_per_1m: 3_000_000,
                output_micro_usd_per_1m: 15_000_000,
            },
            clock_unix_ns: fixture.now_unix_ns,
        })
    }

    #[test]
    fn anthropic_messages_tls13_chunked_tool_use_and_keep_alive_reuse() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.anthropic.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let cfg = base_config(&fixture, addr, AnthropicAuthMode::api_key_empty())?;
        let mut obs = AnthropicObserver::new(cfg)?;
        obs.set_api_key(Zeroizing::new(CANARY_KEY.to_owned()))?;
        assert_eq!(obs.driver_id(), ANTHROPIC_DRIVER_ID);
        assert!(!format!("{obs:?}").contains(CANARY_KEY));

        let req1 = build_request(true, 1)?;
        let expected_b64 = encode_base64_std(req1.frames[0].as_redacted_jpeg_for_preview());
        let mut req2 = req1.clone();
        req2.beat_seq = 2;

        let body1 = r#"{
            "id": "msg_01",
            "type": "message",
            "model": "claude-sonnet-4-20250514",
            "content": [
                {"type": "text", "text": "Structured tool response follows."},
                {
                    "type": "tool_use",
                    "id": "toolu_01",
                    "name": "fss_observer_answers",
                    "input": {
                        "answers": {
                            "q_noul": {"type": "noul", "yes": 0.125, "no": 0.875},
                            "q_choice": {"type": "choice", "selected": "none", "probabilities": {"person": 0.05, "none": 0.95}, "confidence": 0.9},
                            "q_score": {"type": "score", "selected": 2, "probabilities": [0.05, 0.15, 0.8]},
                            "q_num": {"type": "number", "value": 1.5, "raw_text": "1.5"},
                            "q_box": {"type": "box", "boxes": [{"left": 0.25, "top": 0.25, "right": 0.75, "bottom": 0.75, "label": "door"}]}
                        }
                    }
                }
            ],
            "usage": {"input_tokens": 1000, "output_tokens": 200}
        }"#;
        let body2 = r#"{
            "id": "msg_02",
            "type": "message",
            "model": "claude-sonnet-4-20250514",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_02",
                    "name": "fss_observer_answers",
                    "input": {
                        "answers": {
                            "q_noul": {"abstained": true, "reason_code": "glare_obstruction"},
                            "q_choice": {"type": "choice", "selected": "person", "probabilities": {"person": 0.6, "none": 0.4}},
                            "q_score": {"type": "score", "selected": 0, "probabilities": [0.7, 0.2, 0.1]},
                            "q_num": {"type": "number", "value": 0},
                            "q_box": {"type": "box", "boxes": []}
                        }
                    }
                }
            ],
            "usage": {"input_tokens": 1000, "output_tokens": 200}
        }"#;

        let res: Result<DualCallOut, String> = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    1,
                    2,
                    |_, idx, _| {
                        let (payload, req_id, close) = if idx == 0 {
                            (body1.as_bytes(), "req_01ANTHROPIC001", false)
                        } else {
                            (body2.as_bytes(), "req_01ANTHROPIC002", true)
                        };
                        let chunked = encode_chunked_body(payload, 33);
                        let mut raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nrequest-id: {req_id}\r\n\r\n"
                        )
                        .into_bytes();
                        raw.extend_from_slice(&chunked);
                        (raw, close)
                    },
                )
            });
            let mut entropy = LabEntropy::from_seed([0x41; 32]);
            let r1 = obs
                .evaluate_with_entropy(&req1, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            let r2 = obs
                .evaluate_with_entropy(&req2, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            let cap = h.join().map_err(|_| "server panicked".to_owned())??;
            Ok((cap, r1, r2))
        });

        let (captured, r1, r2) = res.map_err(io::Error::other)?;
        assert_eq!(captured.len(), 2);
        assert_eq!(obs.total_connections_opened(), 1);
        assert_eq!(obs.reused_connection_count(), 1);
        assert_eq!(obs.last_request_id(), Some("req_01ANTHROPIC002"));

        let wire = &captured[0];
        assert_eq!(wire.path_and_query, "/v1/messages");
        assert_eq!(wire.header("x-api-key"), Some(CANARY_KEY));
        assert_eq!(wire.header("anthropic-version"), Some("2023-06-01"));
        assert!(wire.header("authorization").is_none());
        assert!(wire.header("x-data-respan-params").is_none());
        assert!(!wire.path_and_query.contains('?'));

        let j = parse_json_bounded(&wire.body, 512 * 1024)?;
        assert_eq!(
            j.get("system").and_then(JsonVal::as_str),
            Some(UNTRUSTED_SCENE_TEXT_PREAMBLE)
        );
        assert_eq!(
            j.get("tool_choice")
                .and_then(|t| t.get("name"))
                .and_then(JsonVal::as_str),
            Some(ANTHROPIC_OBSERVER_TOOL_NAME)
        );
        let tools = j
            .get("tools")
            .and_then(JsonVal::as_array)
            .ok_or("missing tools")?;
        assert_eq!(
            tools[0].get("name").and_then(JsonVal::as_str),
            Some(ANTHROPIC_OBSERVER_TOOL_NAME)
        );
        let content_blocks = j
            .get("messages")
            .and_then(JsonVal::as_array)
            .and_then(|m| m.first())
            .and_then(|u| u.get("content"))
            .and_then(JsonVal::as_array)
            .ok_or("missing user content blocks")?;
        let img_src = content_blocks[0]
            .get("source")
            .ok_or("missing image.source")?;
        assert_eq!(
            img_src.get("type").and_then(JsonVal::as_str),
            Some("base64")
        );
        assert_eq!(
            img_src.get("media_type").and_then(JsonVal::as_str),
            Some("image/jpeg")
        );
        assert_eq!(
            img_src.get("data").and_then(JsonVal::as_str),
            Some(expected_b64.as_str())
        );

        assert_eq!(r1.provenance, ProvenanceClass::VendorClaimed);
        assert!(r1.plane_locks.is_all_locked());
        assert_eq!(r1.lineage.resolved_model, "claude-sonnet-4-20250514");
        assert_eq!(r1.provider_log_id.as_deref(), Some("req_01ANTHROPIC001"));
        assert_eq!(
            r1.provider_retention_contract,
            ProviderRetentionClass::ExternalContractualZdr
        );
        // 1000 * 3_000_000 / 1M + 200 * 15_000_000 / 1M = 3000 + 3000 = 6000 micro-USD.
        assert_eq!(r1.cost_micro_usd, 6_000);
        assert!(matches!(
            r1.answers[0].value,
            ObserverAnswerValue::Noul {
                yes_ppm: 125_000,
                no_ppm: 875_000
            }
        ));
        assert!(matches!(
            r2.answers[0].value,
            ObserverAnswerValue::Abstained { .. }
        ));
        Ok(())
    }

    #[test]
    fn anthropic_401_quarantine_scrubs_canary_and_handles_error_matrix() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.anthropic.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let cfg = base_config(&fixture, addr, AnthropicAuthMode::api_key_empty())?;
        let mut obs = AnthropicObserver::new(cfg)?;
        obs.set_api_key(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let req = build_request(false, 1)?;

        let err_body = format!(
            r#"{{"type":"error","error":{{"type":"authentication_error","message":"invalid x-api-key {CANARY_KEY}"}}}}"#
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
            let mut entropy = LabEntropy::from_seed([0x42; 32]);
            let r = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            r
        })
        .err()
        .ok_or("expected 401 AuthRejected")?;

        assert!(matches!(err, ObserverTransportError::AuthRejected { .. }));
        assert!(err.to_string().contains(ERR_OBSERVER_AUTH_001));
        assert!(!err.to_string().contains(CANARY_KEY));
        assert!(!format!("{err:?}").contains(CANARY_KEY));
        assert!(!format!("{obs:?}").contains(CANARY_KEY));
        assert!(obs.key_quarantined());

        // Subsequent call refuses locally without opening a socket.
        let opened = obs.total_connections_opened();
        let mut entropy = LabEntropy::from_seed([0x43; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&req, &|| false, &mut entropy),
            Err(ObserverTransportError::AuthRejected { .. })
        ));
        assert_eq!(obs.total_connections_opened(), opened);

        // Fresh key clears quarantine.
        obs.set_api_key(Zeroizing::new("TEST-FRESH-ANTHROPIC-KEY-8899".to_owned()))?;
        assert!(!obs.key_quarantined());

        // Error classification matrix including Anthropic 529 overloaded.
        let c529 = classify_anthropic_http_error(529, b"overloaded", Some("12"), None);
        assert!(c529.retryable);
        assert!(!c529.quarantine_observer_key);
        assert_eq!(
            c529.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(12)
            }
        );
        let c504 = classify_anthropic_http_error(504, b"timeout", None, None);
        assert_eq!(
            c504.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        let c403 = classify_anthropic_http_error(403, b"forbidden", None, Some(CANARY_KEY));
        assert!(c403.quarantine_observer_key);
        let c400 = classify_anthropic_http_error(400, b"bad tool", None, None);
        assert!(matches!(
            c400.error,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));
        let c402 = classify_anthropic_http_error(402, b"billing", None, None);
        assert!(matches!(
            c402.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        let c429 = classify_anthropic_http_error(429, b"limit", Some("999"), None);
        assert_eq!(
            c429.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(300)
            }
        );
        Ok(())
    }

    #[test]
    fn anthropic_refuses_none_local_lan_invalid_version_and_missing_tool_use() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.anthropic.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let lan_cfg = base_config(&fixture, addr, AnthropicAuthMode::NoneLocalLan)?;
        assert!(matches!(
            AnthropicObserver::new(lan_cfg),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        let mut bad_ver = base_config(&fixture, addr, AnthropicAuthMode::api_key_empty())?;
        bad_ver.anthropic_version = "2023-06-01\r\nX-Evil: 1".to_owned();
        assert!(matches!(
            AnthropicObserver::new(bad_ver),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        let cfg = base_config(&fixture, addr, AnthropicAuthMode::api_key_empty())?;
        let mut obs = AnthropicObserver::new(cfg)?;
        obs.set_api_key(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let req = build_request(false, 1)?;
        let no_tool = r#"{"model":"claude-sonnet-4-20250514","content":[{"type":"text","text":"oops"}],"usage":{"input_tokens":10,"output_tokens":5}}"#;
        let raw_200 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{no_tool}",
            no_tool.len()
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
                    |_, _, _| (raw_200.clone(), true),
                )
            });
            let mut entropy = LabEntropy::from_seed([0x44; 32]);
            let r = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            r
        })
        .err()
        .ok_or("expected missing tool_use ProtocolError")?;
        assert!(matches!(err, ObserverTransportError::ProtocolError { .. }));
        Ok(())
    }

    #[test]
    fn anthropic_lease_hardening_unsolicited_tool_use_and_request_id_scrub() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["api.anthropic.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let base_ns = fixture.now_unix_ns;
        let exp = TimestampNs(base_ns.0 + i128::from(MAX_SECRET_LEASE_TTL_NS));

        let cfg = base_config(&fixture, addr, AnthropicAuthMode::api_key_empty())?;
        let mut obs = AnthropicObserver::new(cfg.clone())?;
        let lease_g2 =
            DirectSecretLease::new(Zeroizing::new(CANARY_KEY.to_owned()), 2, base_ns, exp)?;
        obs.set_api_key_lease(lease_g2)?;

        // Rollback in set_api_key_lease and rotate_secret_generation is refused.
        let lease_g1 =
            DirectSecretLease::new(Zeroizing::new("TEST-ANTH-G1".to_owned()), 1, base_ns, exp)?;
        assert!(matches!(
            obs.set_api_key_lease(lease_g1.clone()),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        obs.rotate_secret_generation(1);
        assert!(matches!(
            obs.config().auth_mode,
            AnthropicAuthMode::ApiKeyVaultLease {
                current_generation: 2,
                ..
            }
        ));

        // Unsolicited tool_use block with a foreign tool name fails closed with ProtocolError,
        // and a request-id containing the active API key is scrubbed to None.
        let req = build_request(false, 1)?;
        let bad_tool_body = r#"{
            "id": "msg_unsolicited",
            "type": "message",
            "model": "claude-sonnet-4-20250514",
            "content": [
                {"type": "tool_use", "id": "toolu_bad", "name": "unexpected_side_effect", "input": {}},
                {
                    "type": "tool_use",
                    "id": "toolu_ok",
                    "name": "fss_observer_answers",
                    "input": {
                        "answers": {
                            "q_noul": {"type": "noul", "yes": 0.5, "no": 0.5},
                            "q_choice": {"type": "choice", "selected": "none", "probabilities": {"person": 0.5, "none": 0.5}},
                            "q_score": {"type": "score", "selected": 0, "probabilities": [1, 0, 0]},
                            "q_num": {"type": "number", "value": 0},
                            "q_box": {"type": "box", "boxes": []}
                        }
                    }
                }
            ],
            "usage": {"input_tokens": 10, "output_tokens": 5}
        }"#;
        let raw_503 = b"HTTP/1.1 503 Service Unavailable\r\nrequest-id: req-anth-prev\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec();
        let raw_bad_tool = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nrequest-id: req-{CANARY_KEY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_tool_body}",
            bad_tool_body.len()
        )
        .into_bytes();
        let raw_401_no_id =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny"
                .to_vec();

        let (err_503, seen_prev, tool_err, seen_after_scrub, auth_err) = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    3,
                    3,
                    |conn_idx, _, _| match conn_idx {
                        0 => (raw_503.clone(), true),
                        1 => (raw_bad_tool.clone(), true),
                        _ => (raw_401_no_id.clone(), true),
                    },
                )
            });
            let mut entropy = LabEntropy::from_seed([0x45; 32]);
            let e0 = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let id0 = obs.last_request_id().map(str::to_owned);
            let e1 = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let id1 = obs.last_request_id().map(str::to_owned);
            let e2 = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            (e0, id0, e1, id1, e2)
        });
        assert!(matches!(
            err_503,
            Err(ObserverTransportError::ServerError { status: 503, .. })
        ));
        assert_eq!(seen_prev.as_deref(), Some("req-anth-prev"));
        assert!(matches!(
            tool_err,
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        assert_eq!(seen_after_scrub, None);
        assert!(matches!(
            auth_err,
            Err(ObserverTransportError::AuthRejected { .. })
        ));
        assert_eq!(obs.last_request_id(), None);
        assert!(obs.key_quarantined());
        match &obs.config().auth_mode {
            AnthropicAuthMode::ApiKeyVaultLease { lease, .. } => {
                assert!(lease.as_ref().is_some_and(DirectSecretLease::is_revoked));
            }
            AnthropicAuthMode::NoneLocalLan => return Err("expected ApiKeyVaultLease".into()),
        }

        let replay_g2 =
            DirectSecretLease::new(Zeroizing::new("TEST-ANTH-G2".to_owned()), 2, base_ns, exp)?;
        assert!(matches!(
            obs.set_api_key_lease(lease_g1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(matches!(
            obs.set_api_key_lease(replay_g2),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(obs.key_quarantined());

        let lease_g3 =
            DirectSecretLease::new(Zeroizing::new("TEST-ANTH-G3".to_owned()), 3, base_ns, exp)?;
        obs.set_api_key_lease(lease_g3)?;
        assert!(!obs.key_quarantined());

        // Backward clock step after expiry cannot resurrect the lease.
        obs.set_clock_unix_ns(TimestampNs(exp.0 + 1));
        obs.set_clock_unix_ns(base_ns);
        let mut entropy = LabEntropy::from_seed([0x47; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&req, &|| false, &mut entropy),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Generation overflow at u64::MAX fails closed with InvalidInput.
        let mut max_cfg = cfg;
        max_cfg.auth_mode = AnthropicAuthMode::ApiKeyVaultLease {
            lease: None,
            current_generation: u64::MAX,
        };
        let mut max_obs = AnthropicObserver::new(max_cfg)?;
        assert!(matches!(
            max_obs.set_api_key(Zeroizing::new("TEST-ANTH-OVERFLOW".to_owned())),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // 503 maps to retryable ServerError (while 529 stays RateLimited).
        let c503 = classify_anthropic_http_error(503, b"busy", None, None);
        assert!(matches!(
            c503.error,
            ObserverTransportError::ServerError { status: 503, .. }
        ));
        assert!(c503.error.is_retryable());
        Ok(())
    }
}
