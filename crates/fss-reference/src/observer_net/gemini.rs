#![forbid(unsafe_code)]
//! Pure-Rust direct Google Gemini `:generateContent` stateless semantic observer driver
//! (`gemini.vision.v1`) over [`ObserverHttpPool`] (`SSO-06`, `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (boundary egress transport, `x-goog-api-key` vault-lease fencing,
//! structural `?key=`/`&key=` URL prohibition, `responseSchema` structured output encoding, and
//! direct-endpoint error classification only — produces derived `VendorClaimed` (`PROV-006`)
//! [`ObserverBeatReceipt`] cognition records with all-false [`ObserverPlaneLocks`]).
//!
//! # Wire Contract (`POST /v1beta/models/<model>:generateContent`)
//! - **Auth header:** [`SecretHeader`] `"x-goog-api-key"` inside [`Zeroizing`].
//! - **Zero query-string API keys:** `?key=` / `&key=` (and percent-encoded or uppercase variants)
//!   are **structurally forbidden** and rejected fail-closed in [`validate_gemini_endpoint`],
//!   [`GeminiObserver::new`], and [`GeminiObserver::evaluate_with_entropy`] via both
//!   [`reject_secret_in_endpoint`] and an explicit case-insensitive `key=` query scan without ever
//!   echoing the credential canary.
//! - **Body:** `systemInstruction` carrying [`UNTRUSTED_SCENE_TEXT_PREAMBLE`], `contents[0].parts`
//!   with `{"inlineData":{"mimeType":"image/jpeg","data":"<raw base64>"}}` + text prompt, and
//!   `generationConfig:{"temperature":0,"responseMimeType":"application/json","responseSchema":{...}}`.
//! - **Response:** extracts non-thought `candidates[0].content.parts[*].text` JSON payload,
//!   `modelVersion` (falling back to pinned `lineage_template.resolved_model`), and
//!   `usageMetadata.{promptTokenCount, candidatesTokenCount, thoughtsTokenCount}` with
//!   `thoughtsTokenCount` recorded as **unbilled** `reasoning_tokens`.
//! - **Errors:** `401`/`403 -> AuthRejected` (`ERR-OBSERVER-AUTH-001`, `key_quarantined = true`),
//!   `400 -> CapabilityUnsupported`, `402 -> CreditsExhausted`, `429 -> RateLimited` clamped
//!   `[1, 300]`, `408|504 -> Timeout` (`Indeterminate`), `3xx -> EgressDenied`. Active
//!   `x-goog-api-key` is scrubbed from every error.

use core::fmt;
use std::time::Instant;

use fss_core::TimestampNs;
use fss_core::semantic_observer::{
    BoundQuestion, MAX_BOXES_PER_ANSWER, ObserverBeatReceipt, ObserverExecutionTier,
    ObserverLineage, QuestionContract, QuestionSpec, RateCard,
};
use fss_core::text_sanitize::reject_secret_in_endpoint;
use fss_vault::{EntropySource, OsEntropy};
use zeroize::Zeroizing;

use crate::notify::encode_base64_std;

use super::dns::{ObserverDnsPolicy, ValidatedObserverEndpoint};
use super::http_pool::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001, HttpHeader, HttpPoolConfig, HttpResponse,
    JsonVal, ObserverHttpPool, SecretHeader, UNTRUSTED_SCENE_TEXT_PREAMBLE, parse_json_bounded,
    push_json_string,
};
use super::openai_compat::{
    DirectErrorClassification, DirectSecretLease, ReceiptBuildInput, advance_explicit_unix_ns_at,
    assemble_beat_receipt, build_user_prompt_text, classify_direct_http_error,
    compute_lease_deadline, direct_retention_class, effective_direct_timeout_ms,
    extract_safe_request_id, format_milli_decimal, install_direct_secret_lease,
    mint_direct_secret_lease, parse_answers_object, quarantine_direct_secret,
    rotate_direct_secret_generation, validate_direct_tier_and_common, validate_resolved_model,
    validate_stateless_beat_request,
};
use super::{
    ObserverBeatRequest, ObserverTransportError, ProviderCapabilities, StatelessSemanticObserver,
};

/// Stable versioned driver identifier for direct Gemini `:generateContent` endpoints (`SSO-06`).
pub const GEMINI_DRIVER_ID: &str = "gemini.vision.v1";

/// Default maximum output tokens requested via `generationConfig.maxOutputTokens`.
pub const DEFAULT_GEMINI_MAX_OUTPUT_TOKENS: u32 = 1024;

/// Maximum iterative percent-decode passes applied when scanning query strings for `key=`.
const MAX_QUERY_DECODE_PASSES: usize = 4;

impl ProviderCapabilities {
    /// Default capability profile for direct Google Gemini `:generateContent` vision endpoints
    /// (`32..=2048` px per edge, up to `4` redacted JPEG images, OpenAPI `responseSchema`).
    #[must_use]
    pub const fn gemini_vision() -> Self {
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
}

/// Authentication posture for [`GeminiObserver`] (`gemini.vision.v1`).
///
/// Always transmits vault-leased credentials via the `"x-goog-api-key"` [`SecretHeader`] —
/// **never** `?key=` or `&key=` in the endpoint URL!
#[derive(Clone, Eq, PartialEq)]
pub enum GeminiAuthMode {
    /// Vault-leased `x-goog-api-key` credential bounded by `<= 900 s` TTL and generation fencing.
    ApiKeyVaultLease {
        /// Optional currently installed API key lease.
        lease: Option<DirectSecretLease>,
        /// Authoritative active vault generation; advancing this fences older leases immediately.
        current_generation: u64,
    },
    /// Unauthenticated owner-hosted ON-LAN Gemini-compatible proxy/sidecar.
    ///
    /// **Refused fail-closed** with [`ObserverTransportError::EgressDenied`] on
    /// [`ObserverExecutionTier::ExternalCloudApi`] (and `LocalPureRustFmpk`).
    NoneLocalLan,
}

impl fmt::Debug for GeminiAuthMode {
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

impl GeminiAuthMode {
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

/// Structurally forbids `?key=` / `&key=` (case-insensitive, across nested percent-encoding) and
/// any other embedded URL secret without ever echoing the raw URL or credential canary.
///
/// # Errors
/// Returns [`ObserverTransportError::InvalidInput`] with a strictly static secret-free message.
pub fn reject_gemini_url_api_key(url_or_path: &str) -> Result<(), ObserverTransportError> {
    let probe = if url_or_path.starts_with('/') && !url_or_path.starts_with("//") {
        format!("https://example.invalid{url_or_path}")
    } else if url_or_path.starts_with("//") {
        return Err(ObserverTransportError::InvalidInput {
            detail: "gemini endpoint forbids scheme-relative URLs; use an explicit https:// URL and x-goog-api-key header"
                .to_owned(),
        });
    } else {
        url_or_path.to_owned()
    };
    if reject_secret_in_endpoint(&probe).is_err() {
        return Err(ObserverTransportError::InvalidInput {
            detail: "gemini endpoint must never embed credentials or ?key= query parameters; use x-goog-api-key header"
                .to_owned(),
        });
    }

    let scan_target = if let Some((_, rest)) = url_or_path.split_once("://") {
        let authority = rest
            .split_once(['/', '?', '#'])
            .map_or(rest, |(auth, _)| auth);
        if authority.contains('@') || authority.contains('%') {
            return Err(ObserverTransportError::InvalidInput {
                detail: "gemini endpoint authority must never contain userinfo or percent-encoding; use x-goog-api-key header"
                    .to_owned(),
            });
        }
        rest
    } else {
        url_or_path
    };

    let mut current = scan_target.to_owned();
    for pass in 0..=MAX_QUERY_DECODE_PASSES {
        for segment in current.split(['?', '&', ';', '/', '#']) {
            if let Some((raw_k, _)) = segment.split_once('=') {
                let norm = raw_k
                    .replace('+', " ")
                    .trim()
                    .to_ascii_lowercase()
                    .replace('-', "_");
                if matches!(
                    norm.as_str(),
                    "key"
                        | "api_key"
                        | "apikey"
                        | "x_api_key"
                        | "x_goog_api_key"
                        | "token"
                        | "access_token"
                        | "id_token"
                        | "oauth_token"
                        | "auth"
                        | "auth_token"
                        | "secret"
                        | "client_secret"
                        | "password"
                        | "passwd"
                        | "pwd"
                        | "sig"
                        | "signature"
                ) {
                    return Err(ObserverTransportError::InvalidInput {
                        detail:
                            "gemini endpoint forbids credential parameters in URL path or query; use x-goog-api-key header"
                                .to_owned(),
                    });
                }
            }
        }
        let decoded = percent_decode_once_ascii(&current);
        if decoded == current {
            break;
        }
        if pass == MAX_QUERY_DECODE_PASSES {
            return Err(ObserverTransportError::InvalidInput {
                detail: "gemini endpoint exceeded maximum percent-decoding depth".to_owned(),
            });
        }
        current = decoded;
    }
    Ok(())
}

fn validate_gemini_base_path(path_and_query: &str) -> Result<(), ObserverTransportError> {
    let base_path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    if !base_path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(ObserverTransportError::InvalidInput {
            detail: "gemini.vision.v1 endpoint path contains disallowed characters; only [A-Za-z0-9._:/-] is permitted before '?'"
                .to_owned(),
        });
    }
    if !base_path.ends_with(":generateContent") {
        return Err(ObserverTransportError::InvalidInput {
            detail: "gemini.vision.v1 endpoint path must end with ':generateContent'".to_owned(),
        });
    }
    Ok(())
}

fn percent_decode_once_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validates a raw Gemini `:generateContent` endpoint URL against `policy` and structurally
/// refuses any `?key=` / `&key=` query parameter without echoing the canary.
///
/// # Errors
/// Returns [`ObserverTransportError`] fail-closed if the URL carries an embedded secret, fails
/// DNS/tier validation, or does not target a `:generateContent` path.
pub fn validate_gemini_endpoint(
    policy: &ObserverDnsPolicy,
    raw_url: &str,
) -> Result<ValidatedObserverEndpoint, ObserverTransportError> {
    reject_gemini_url_api_key(raw_url)?;
    let endpoint = policy.validate_endpoint(raw_url)?;
    if !matches!(endpoint.scheme(), "https" | "http") {
        return Err(ObserverTransportError::InvalidInput {
            detail: "gemini.vision.v1 endpoint scheme must be 'https' or 'http'".to_owned(),
        });
    }
    reject_gemini_url_api_key(endpoint.path_and_query())?;
    validate_gemini_base_path(endpoint.path_and_query())?;
    Ok(endpoint)
}

/// Classifies a non-`2xx` HTTP response from Gemini `:generateContent` (direct endpoint).
#[must_use]
pub fn classify_gemini_http_error(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    active_api_key: Option<&str>,
) -> DirectErrorClassification {
    classify_direct_http_error(status, body, retry_after, active_api_key, false)
}

/// Validated configuration for [`GeminiObserver`] (`gemini.vision.v1`).
#[derive(Clone, Eq, PartialEq)]
pub struct GeminiConfig {
    /// Validated canonical `:generateContent` endpoint (strictly free of `?key=`/`&key=`).
    pub endpoint: ValidatedObserverEndpoint,
    /// Direct-only anti-SSRF DNS policy bound to this endpoint's execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Keep-alive HTTP/1.1 pool bounds and TLS 1.3 trust policy.
    pub http_config: HttpPoolConfig,
    /// Vault-leased `x-goog-api-key` authentication or LAN-only unauthenticated mode.
    pub auth_mode: GeminiAuthMode,
    /// Immutable lineage template (`resolved_model` updated from concrete `modelVersion`).
    pub lineage_template: ObserverLineage,
    /// Declared feature and image-edge capability profile (`supports_disable_log_header == false`).
    pub capabilities: ProviderCapabilities,
    /// Maximum output tokens (`generationConfig.maxOutputTokens`, `1..=16_384`).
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
    /// Rate card used to compute `cost_micro_usd` (`thoughtsTokenCount` is never billed).
    pub rate_card: RateCard,
    /// Explicit initial Unix timestamp in nanoseconds (zero ambient `SystemTime::now()`).
    pub clock_unix_ns: TimestampNs,
}

impl fmt::Debug for GeminiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiConfig")
            .field("endpoint", &self.endpoint)
            .field("dns_policy", &self.dns_policy)
            .field("auth_mode", &self.auth_mode)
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

impl GeminiConfig {
    /// Validates URL secret hygiene (including explicit `?key=`/`&key=` prohibition),
    /// `:generateContent` path suffix, tier isolation, auth posture, lineage, capabilities,
    /// rate card, and timeout bounds fail-closed.
    ///
    /// # Errors
    /// Returns secret-free [`ObserverTransportError`] on any violation.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        reject_gemini_url_api_key(self.endpoint.path_and_query())?;
        validate_gemini_base_path(self.endpoint.path_and_query())?;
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
            matches!(self.auth_mode, GeminiAuthMode::NoneLocalLan),
            GEMINI_DRIVER_ID,
        )
    }
}

/// Stateless semantic observer driver for direct Google Gemini `:generateContent` endpoints
/// (`driver_id = "gemini.vision.v1"`).
pub struct GeminiObserver {
    config: GeminiConfig,
    pool: ObserverHttpPool,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    lease_deadline: Option<Instant>,
    quarantined_generation: Option<u64>,
    last_request_id: Option<String>,
}

impl fmt::Debug for GeminiObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiObserver")
            .field("config", &self.config)
            .field("pool", &self.pool)
            .field("key_quarantined", &self.key_quarantined())
            .field("quarantined_generation", &self.quarantined_generation)
            .field("last_request_id", &self.last_request_id)
            .finish()
    }
}

impl GeminiObserver {
    /// Validates `config` (including `?key=` prohibition) and creates a new [`GeminiObserver`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed on any validation failure without echoing
    /// credentials or URL query secrets.
    pub fn new(config: GeminiConfig) -> Result<Self, ObserverTransportError> {
        reject_gemini_url_api_key(config.endpoint.path_and_query())?;
        config.validate()?;
        let pool = ObserverHttpPool::new(
            config.endpoint.clone(),
            config.dns_policy,
            config.http_config.clone(),
        )?;
        let clock_anchor = Instant::now();
        let max_observed_unix_ns = config.clock_unix_ns;
        let lease_deadline = match &config.auth_mode {
            GeminiAuthMode::ApiKeyVaultLease {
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
    pub const fn config(&self) -> &GeminiConfig {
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

    /// Installs a fresh `x-goog-api-key` value inside a bounded `900 s` lease starting at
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
            GeminiAuthMode::ApiKeyVaultLease {
                current_generation, ..
            } => *current_generation,
            GeminiAuthMode::NoneLocalLan => {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "cannot set x-goog-api-key when auth_mode is NoneLocalLan".to_owned(),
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
            GeminiAuthMode::ApiKeyVaultLease {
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
            GeminiAuthMode::NoneLocalLan => Err(ObserverTransportError::InvalidInput {
                detail: "cannot set x-goog-api-key lease when auth_mode is NoneLocalLan".to_owned(),
            }),
        }
    }

    /// Monotonically advances the authoritative secret generation (ignoring rollbacks where
    /// `new_generation <= current_generation`), revokes any cached lease from an older generation,
    /// and drops all idle pooled connections.
    pub fn rotate_secret_generation(&mut self, new_generation: u64) {
        if let GeminiAuthMode::ApiKeyVaultLease {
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

    /// Immediately revokes and wipes any cached `x-goog-api-key` and drops all idle connections.
    pub fn clear_api_key(&mut self) {
        if let GeminiAuthMode::ApiKeyVaultLease { lease, .. } = &mut self.config.auth_mode
            && let Some(active) = lease.as_mut()
        {
            active.revoke();
        }
        self.lease_deadline = None;
        self.pool.clear_idle();
    }

    /// Returns `true` iff this driver's `x-goog-api-key` credential handle is quarantined
    /// (`401` or `403`).
    #[must_use]
    pub const fn key_quarantined(&self) -> bool {
        self.quarantined_generation.is_some()
    }

    /// Returns the most recent sanitized request identifier response header value, if any.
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
    /// Returns secret-free [`ObserverTransportError`] fail-closed on any validation, `?key=` URL
    /// violation, lease expiry, quarantine, network, redirect, HTTP error, or schema mismatch.
    pub fn evaluate_with_entropy(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "gemini evaluate cancelled before validation".to_owned(),
            });
        }
        reject_gemini_url_api_key(self.config.endpoint.path_and_query())?;
        self.config.validate()?;
        validate_stateless_beat_request(req, &self.config.capabilities, GEMINI_DRIVER_ID)?;

        let (now_instant, now_unix_ns) = self.observe_unix_ns();
        let (secret_headers, active_key) = self.build_auth_headers(now_instant, now_unix_ns)?;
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
            resp.header("x-goog-request-id")
                .or_else(|| resp.header("x-request-id")),
            active_key.as_deref().map(String::as_str),
        );
        self.last_request_id.clone_from(&request_id);

        if !(200..=299).contains(&resp.status) {
            let classified = classify_gemini_http_error(
                resp.status,
                &resp.body,
                resp.header("retry-after"),
                active_key.as_deref().map(String::as_str),
            );
            if classified.quarantine_observer_key {
                let (slot, current_gen) = match &mut self.config.auth_mode {
                    GeminiAuthMode::ApiKeyVaultLease {
                        lease,
                        current_generation,
                    } => (Some(lease), *current_generation),
                    GeminiAuthMode::NoneLocalLan => (None, 0),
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
                    "{ERR_OBSERVER_AUTH_001}: gemini x-goog-api-key handle is quarantined; rotate or replace lease before retrying"
                ),
            });
        }
        match &self.config.auth_mode {
            GeminiAuthMode::NoneLocalLan => {
                if self.config.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail:
                            "GeminiAuthMode::NoneLocalLan is forbidden outside OwnerHostedLanSidecar"
                                .to_owned(),
                    });
                }
                Ok((Vec::new(), None))
            }
            GeminiAuthMode::ApiKeyVaultLease {
                lease,
                current_generation,
            } => {
                let Some(active) = lease.as_ref() else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "no active gemini x-goog-api-key vault lease is loaded".to_owned(),
                    });
                };
                active.validate_at(*current_generation, now_unix_ns)?;
                let Some(deadline) = self.lease_deadline else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "gemini x-goog-api-key vault lease missing monotonic deadline"
                            .to_owned(),
                    });
                };
                if now_instant >= deadline {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "gemini x-goog-api-key vault lease monotonic deadline expired"
                            .to_owned(),
                    });
                }
                // Direct Gemini authenticates strictly via `x-goog-api-key` — NEVER `?key=`.
                let hdr = SecretHeader::new(
                    "x-goog-api-key",
                    Zeroizing::new(active.as_str().to_owned()),
                )?;
                Ok((vec![hdr], Some(Zeroizing::new(active.as_str().to_owned()))))
            }
        }
    }

    fn build_request_body(
        &self,
        req: &ObserverBeatRequest,
    ) -> Result<Zeroizing<Vec<u8>>, ObserverTransportError> {
        let prompt = build_user_prompt_text(req)?;
        let response_schema = build_gemini_response_schema(&req.question_contract)?;

        let mut out = Zeroizing::new(String::new());
        out.push_str(r#"{"systemInstruction":{"parts":[{"text":"#);
        push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);
        out.push_str(r#"}]},"contents":[{"role":"user","parts":["#);

        let mut wrote_part = false;
        for frame in &req.frames {
            if wrote_part {
                out.push(',');
            }
            let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
            out.push_str(r#"{"inlineData":{"mimeType":"image/jpeg","data":"#);
            push_json_string(&mut out, &b64);
            out.push_str("}}");
            wrote_part = true;
        }
        if wrote_part {
            out.push(',');
        }
        out.push_str(r#"{"text":"#);
        push_json_string(&mut out, &prompt);
        out.push_str(r#"}]}],"generationConfig":{"temperature":0,"maxOutputTokens":"#);
        out.push_str(&self.config.max_output_tokens.to_string());
        out.push_str(r#","responseMimeType":"application/json","responseSchema":"#);
        out.push_str(&response_schema);
        out.push_str("}}");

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

        let raw_model = match root.get("modelVersion") {
            Some(JsonVal::Str(mv)) => mv.as_str(),
            None | Some(JsonVal::Null) => self.config.lineage_template.resolved_model.as_str(),
            Some(_) => {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "gemini response 'modelVersion' must be a JSON string".to_owned(),
                });
            }
        };
        let resolved_model = validate_resolved_model(raw_model, &self.config.lineage_template)?;

        let candidates = root
            .get("candidates")
            .and_then(JsonVal::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "gemini response missing non-empty 'candidates' array".to_owned(),
            })?;
        let parts = candidates[0]
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(JsonVal::as_array)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "gemini candidate[0] missing content.parts array".to_owned(),
            })?;

        let mut joined = String::new();
        for part in parts {
            // Skip internal thinking-prose parts so only final JSON output parts are parsed.
            if part.get("thought").and_then(JsonVal::as_bool) == Some(true) {
                continue;
            }
            if let Some(text) = part.get("text").and_then(JsonVal::as_str) {
                if joined.len().saturating_add(text.len()) > max_bytes {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "gemini candidate text parts exceed max_body_bytes".to_owned(),
                    });
                }
                joined.push_str(text);
            }
        }
        if joined.is_empty() {
            return Err(ObserverTransportError::ProtocolError {
                detail: "gemini candidate[0].content.parts contained no output text".to_owned(),
            });
        }
        let payload = parse_json_bounded(joined.as_bytes(), max_bytes)?;

        let usage =
            root.get("usageMetadata")
                .ok_or_else(|| ObserverTransportError::ProtocolError {
                    detail: "gemini response missing 'usageMetadata' object".to_owned(),
                })?;
        let input_tokens = usage
            .get("promptTokenCount")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "gemini usageMetadata missing non-negative promptTokenCount".to_owned(),
            })?;
        let output_tokens = usage
            .get("candidatesTokenCount")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "gemini usageMetadata missing non-negative candidatesTokenCount".to_owned(),
            })?;
        let reasoning_tokens = match usage.get("thoughtsTokenCount") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                ObserverTransportError::ProtocolError {
                    detail: "gemini usageMetadata.thoughtsTokenCount must be non-negative integer"
                        .to_owned(),
                }
            })?),
        };

        let parsed_answers = parse_answers_object(req, &payload)?;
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

impl StatelessSemanticObserver for GeminiObserver {
    fn driver_id(&self) -> &str {
        GEMINI_DRIVER_ID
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

/// Builds a compact Gemini OpenAPI-3.0-subset `generationConfig.responseSchema` for
/// `{"answers": { "<question_id>": ... }}` (omitting unsupported `additionalProperties`/`anyOf`).
///
/// # Errors
/// Returns [`ObserverTransportError::CapabilityUnsupported`] on `QuestionSpec::Heatmap2d`.
pub fn build_gemini_response_schema(
    contract: &QuestionContract,
) -> Result<String, ObserverTransportError> {
    let mut out = String::new();
    out.push_str(r#"{"type":"OBJECT","required":["answers"],"properties":{"answers":{"type":"OBJECT","required":["#);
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
        push_gemini_question_schema(&mut out, q)?;
    }
    out.push_str("}}}}");
    Ok(out)
}

fn push_gemini_question_schema(
    out: &mut String,
    q: &BoundQuestion,
) -> Result<(), ObserverTransportError> {
    let abstain_props = if q.allow_abstain {
        r#","abstained":{"type":"BOOLEAN","nullable":true},"reason_code":{"type":"STRING","nullable":true}"#
    } else {
        ""
    };
    match &q.spec {
        QuestionSpec::Noul { .. } => {
            out.push_str(r#"{"type":"OBJECT","properties":{"type":{"type":"STRING"},"yes":{"type":"NUMBER","nullable":true},"no":{"type":"NUMBER","nullable":true}"#);
            out.push_str(abstain_props);
            out.push_str("}}");
        }
        QuestionSpec::Choice { criteria, .. } => {
            out.push_str(r#"{"type":"OBJECT","properties":{"type":{"type":"STRING"},"selected":{"type":"STRING","nullable":true,"enum":["#);
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
            }
            out.push_str(r#"]},"probabilities":{"type":"OBJECT","nullable":true,"properties":{"#);
            for (idx, key) in criteria.keys().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
                out.push_str(r#":{"type":"NUMBER"}"#);
            }
            out.push_str(r#"}},"confidence":{"type":"NUMBER","nullable":true}"#);
            out.push_str(abstain_props);
            out.push_str("}}");
        }
        QuestionSpec::Score { levels, .. } => {
            out.push_str(r#"{"type":"OBJECT","properties":{"type":{"type":"STRING"},"selected":{"type":"INTEGER","nullable":true},"probabilities":{"type":"ARRAY","nullable":true,"minItems":"#);
            out.push_str(&levels.len().to_string());
            out.push_str(r#","maxItems":"#);
            out.push_str(&levels.len().to_string());
            out.push_str(
                r#","items":{"type":"NUMBER"}},"confidence":{"type":"NUMBER","nullable":true}"#,
            );
            out.push_str(abstain_props);
            out.push_str("}}");
        }
        QuestionSpec::Number {
            min_milli,
            max_milli,
            ..
        } => {
            out.push_str(r#"{"type":"OBJECT","properties":{"type":{"type":"STRING"},"value":{"type":"NUMBER","nullable":true,"minimum":"#);
            out.push_str(&format_milli_decimal(*min_milli));
            out.push_str(r#","maximum":"#);
            out.push_str(&format_milli_decimal(*max_milli));
            out.push_str(r#"},"raw_text":{"type":"STRING","nullable":true},"confidence":{"type":"NUMBER","nullable":true}"#);
            out.push_str(abstain_props);
            out.push_str("}}");
        }
        QuestionSpec::Box2d { max_boxes, .. } => {
            let cap = usize::from(*max_boxes).min(MAX_BOXES_PER_ANSWER);
            out.push_str(r#"{"type":"OBJECT","properties":{"type":{"type":"STRING"},"boxes":{"type":"ARRAY","nullable":true,"maxItems":"#);
            out.push_str(&cap.to_string());
            out.push_str(r#","items":{"type":"OBJECT","required":["left","top","right","bottom"],"properties":{"left":{"type":"NUMBER"},"top":{"type":"NUMBER"},"right":{"type":"NUMBER"},"bottom":{"type":"NUMBER"},"confidence":{"type":"NUMBER","nullable":true},"label":{"type":"STRING","nullable":true}}}}"#);
            out.push_str(abstain_props);
            out.push_str("}}");
        }
        QuestionSpec::Heatmap2d { .. } => {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: gemini.vision.v1 does not support Heatmap2d"
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::net::{Ipv4Addr, TcpListener};

    use fss_core::semantic_observer::{
        HeightProjectionModel, HypothesisTargetProjection, ObserverAnswerValue,
        ProviderRetentionClass, TemporalSupportClass,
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

    const CANARY_KEY: &str = "TEST-CANARY-GEMINI-KEY-778899";
    const GEMINI_PATH: &str = "/v1beta/models/gemini-2.5-flash-001:generateContent";

    fn sample_lineage(tier: ObserverExecutionTier) -> ObserverLineage {
        ObserverLineage {
            tier,
            provider_id: "google".to_owned(),
            requested_model: "gemini-2.5-flash-001".to_owned(),
            resolved_model: "gemini-2.5-flash-001".to_owned(),
            model_family: "gemini25".to_owned(),
            backbone_family: "gemini".to_owned(),
            training_lineage: "google-gemini-v25".to_owned(),
            preprocess_id: "preproc:280q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"gemini-terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    fn five_question_contract() -> Result<QuestionContract, ObserverTransportError> {
        let mut criteria = BTreeMap::new();
        let _ = criteria.insert("vehicle".to_owned(), Some("Car parked.".to_owned()));
        let _ = criteria.insert("clear".to_owned(), Some("Driveway clear.".to_owned()));
        let mut subset = BTreeSet::new();
        let _ = subset.insert("vehicle".to_owned());

        let contract = QuestionContract {
            contract_id: "qc:gemini-vision:v1".to_owned(),
            version: 1,
            questions: vec![
                BoundQuestion {
                    question_id: "q_noul".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is the garage bay open?".to_owned(),
                        true_criteria: "Garage door raised.".to_owned(),
                        false_criteria: "Garage door shut.".to_owned(),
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
                        instructions: "Classify driveway state.".to_owned(),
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
                        instructions: "Rate rain occlusion level.".to_owned(),
                        levels: vec!["none".to_owned(), "light".to_owned(), "heavy".to_owned()],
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
                        instructions: "Count parked vehicles.".to_owned(),
                        unit: "count".to_owned(),
                        min_milli: 0,
                        max_milli: 10_000,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NumberPredicate {
                        lo_milli: 1_000,
                        hi_milli: 4_000,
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
                        instructions: "Localize visible vehicle.".to_owned(),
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
            structured_state_json: Some(r#"{"zone":"driveway"}"#.to_owned()),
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
            session_id: "sess:gemini-loopback".to_owned(),
            memory_epoch: 4,
            question_epoch: 1,
            beat_seq,
        };
        req.validate()?;
        Ok(req)
    }

    fn base_config(
        fixture: &LoopbackTlsFixture,
        addr: std::net::SocketAddr,
        auth_mode: GeminiAuthMode,
    ) -> Result<GeminiConfig, ObserverTransportError> {
        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = validate_gemini_endpoint(
            &policy,
            &format!(
                "https://generativelanguage.googleapis.com:{}{GEMINI_PATH}",
                addr.port()
            ),
        )?;
        Ok(GeminiConfig {
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode,
            lineage_template: sample_lineage(ObserverExecutionTier::ExternalCloudApi),
            capabilities: ProviderCapabilities::gemini_vision(),
            max_output_tokens: DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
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
        })
    }

    #[test]
    fn gemini_generate_content_tls13_chunked_inline_data_thoughts_unbilled_and_keep_alive()
    -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["generativelanguage.googleapis.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let cfg = base_config(&fixture, addr, GeminiAuthMode::api_key_empty())?;
        let mut obs = GeminiObserver::new(cfg)?;
        obs.set_api_key(Zeroizing::new(CANARY_KEY.to_owned()))?;
        assert_eq!(obs.driver_id(), GEMINI_DRIVER_ID);
        assert!(!format!("{obs:?}").contains(CANARY_KEY));

        let req1 = build_request(true, 1)?;
        let expected_b64 = encode_base64_std(req1.frames[0].as_redacted_jpeg_for_preview());
        let mut req2 = req1.clone();
        req2.beat_seq = 2;

        let inner1 = r#"{"answers":{"q_noul":{"type":"noul","yes":0.9,"no":0.1},"q_choice":{"type":"choice","selected":"vehicle","probabilities":{"vehicle":0.85,"clear":0.15},"confidence":0.8},"q_score":{"type":"score","selected":0,"probabilities":[0.95,0.05,0]},"q_num":{"type":"number","value":1},"q_box":{"type":"box","boxes":[{"left":150,"top":300,"right":750,"bottom":850,"label":"car"}]}}}"#;
        let inner2 = r#"{"answers":{"q_noul":{"abstained":true,"reason_code": "heavy_fog"},"q_choice":{"type":"choice","selected":"clear","probabilities":{"vehicle":0.1,"clear":0.9}},"q_score":{"type":"score","selected":2,"probabilities":[0,0.2,0.8]},"q_num":{"type":"number","value":0},"q_box":{"type":"box","boxes":[]}}}"#;

        let mut body1 = String::from(
            r#"{"modelVersion":"gemini-2.5-flash-001","candidates":[{"content":{"parts":[{"text":"#,
        );
        push_json_string(&mut body1, inner1);
        body1.push_str(
            r#"}]}}],"usageMetadata":{"promptTokenCount":2000,"candidatesTokenCount":100,"thoughtsTokenCount":128}}"#,
        );
        // Second call omits `modelVersion` (falls back to pinned template), includes a `thought: true`
        // reasoning part that MUST be skipped, and huge `thoughtsTokenCount` (unbilled!).
        let mut body2 = String::from(
            r#"{"candidates":[{"content":{"parts":[{"thought":true,"text":"internal scratchpad"},{"text":"#,
        );
        push_json_string(&mut body2, inner2);
        body2.push_str(
            r#"}]}}],"usageMetadata":{"promptTokenCount":2000,"candidatesTokenCount":100,"thoughtsTokenCount":999999}}"#,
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
                        let (payload, req_id, close) = if idx == 0 {
                            (body1.as_bytes(), "goog-req-001", false)
                        } else {
                            (body2.as_bytes(), "goog-req-002", true)
                        };
                        let chunked = encode_chunked_body(payload, 37);
                        let mut raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nx-goog-request-id: {req_id}\r\n\r\n"
                        )
                        .into_bytes();
                        raw.extend_from_slice(&chunked);
                        (raw, close)
                    },
                )
            });
            let mut entropy = LabEntropy::from_seed([0x81; 32]);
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
        assert_eq!(obs.last_request_id(), Some("goog-req-002"));

        let wire = &captured[0];
        assert_eq!(wire.path_and_query, GEMINI_PATH);
        assert!(!wire.path_and_query.to_ascii_lowercase().contains("key="));
        assert!(!wire.path_and_query.contains(CANARY_KEY));
        assert_eq!(wire.header("x-goog-api-key"), Some(CANARY_KEY));
        assert!(wire.header("authorization").is_none());
        assert!(wire.header("x-data-respan-params").is_none());

        let j = parse_json_bounded(&wire.body, 512 * 1024)?;
        let sys_text = j
            .get("systemInstruction")
            .and_then(|s| s.get("parts"))
            .and_then(JsonVal::as_array)
            .and_then(|p| p.first())
            .and_then(|t| t.get("text"))
            .and_then(JsonVal::as_str);
        assert_eq!(sys_text, Some(UNTRUSTED_SCENE_TEXT_PREAMBLE));

        let inline = j
            .get("contents")
            .and_then(JsonVal::as_array)
            .and_then(|c| c.first())
            .and_then(|u| u.get("parts"))
            .and_then(JsonVal::as_array)
            .and_then(|p| p.first())
            .and_then(|img| img.get("inlineData"))
            .ok_or("missing inlineData part")?;
        assert_eq!(
            inline.get("mimeType").and_then(JsonVal::as_str),
            Some("image/jpeg")
        );
        assert_eq!(
            inline.get("data").and_then(JsonVal::as_str),
            Some(expected_b64.as_str())
        );

        let gcfg = j
            .get("generationConfig")
            .ok_or("missing generationConfig")?;
        assert_eq!(gcfg.get("temperature").and_then(JsonVal::as_u64), Some(0));
        assert_eq!(
            gcfg.get("responseMimeType").and_then(JsonVal::as_str),
            Some("application/json")
        );
        assert_eq!(
            gcfg.get("responseSchema")
                .and_then(|s| s.get("type"))
                .and_then(JsonVal::as_str),
            Some("OBJECT")
        );

        assert_eq!(r1.provenance, ProvenanceClass::VendorClaimed);
        assert!(r1.plane_locks.is_all_locked());
        assert_eq!(r1.lineage.resolved_model, "gemini-2.5-flash-001");
        assert_eq!(r2.lineage.resolved_model, "gemini-2.5-flash-001");
        assert_eq!(r1.provider_log_id.as_deref(), Some("goog-req-001"));
        assert_eq!(
            r1.provider_retention_contract,
            ProviderRetentionClass::ExternalContractualZdr
        );
        assert_eq!(r1.reasoning_tokens, Some(128));
        assert_eq!(r2.reasoning_tokens, Some(999_999));
        // `thoughtsTokenCount` is strictly unbilled: 2000*150k/1M + 100*600k/1M = 300 + 60 = 360.
        assert_eq!(r1.cost_micro_usd, 360);
        assert_eq!(r2.cost_micro_usd, 360);
        assert!(matches!(
            r2.answers[0].value,
            ObserverAnswerValue::Abstained { .. }
        ));
        Ok(())
    }

    #[test]
    fn gemini_rejects_query_key_variants_without_canary_echo() -> TestResult {
        let policy = ObserverDnsPolicy::cloud_default();
        let bad_urls = [
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}?key={CANARY_KEY}"),
            format!(
                "https://generativelanguage.googleapis.com{GEMINI_PATH}?alt=json&key={CANARY_KEY}"
            ),
            format!(
                "https://generativelanguage.googleapis.com{GEMINI_PATH}?alt=json&KEY={CANARY_KEY}"
            ),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}?%6bey={CANARY_KEY}"),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}?api_key={CANARY_KEY}"),
            format!(
                "https://generativelanguage.googleapis.com{GEMINI_PATH}?alt=json;key={CANARY_KEY}"
            ),
        ];
        for bad in &bad_urls {
            let direct_err = reject_gemini_url_api_key(bad)
                .err()
                .ok_or("expected reject_gemini_url_api_key failure")?;
            assert!(matches!(
                direct_err,
                ObserverTransportError::InvalidInput { .. }
            ));
            assert!(!direct_err.to_string().contains(CANARY_KEY));
            assert!(!format!("{direct_err:?}").contains(CANARY_KEY));

            let ep_err = validate_gemini_endpoint(&policy, bad)
                .err()
                .ok_or("expected validate_gemini_endpoint failure")?;
            assert!(matches!(
                ep_err,
                ObserverTransportError::InvalidInput { .. }
            ));
            assert!(!ep_err.to_string().contains(CANARY_KEY));
            assert!(!format!("{ep_err:?}").contains(CANARY_KEY));
        }

        // Encoded delimiter, matrix parameter, nested encoding, and scheme-relative URL variants.
        let encoded_bad = [
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}%3f%6bey=DUMMY"),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}%3fkey%3dDUMMY"),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}%253fkey=DUMMY"),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}%3bkey=DUMMY"),
            format!("https://generativelanguage.googleapis.com{GEMINI_PATH}%25252525253fkey=DUMMY"),
            "/v1beta/models;%6bey=DUMMY/gemini-2.5-flash-001:generateContent".to_owned(),
            format!("//user:DUMMY@generativelanguage.googleapis.com{GEMINI_PATH}"),
        ];
        for bad in &encoded_bad {
            let direct_err = reject_gemini_url_api_key(bad).err().ok_or(
                "expected reject_gemini_url_api_key failure for encoded/scheme-relative URL",
            )?;
            assert!(matches!(
                direct_err,
                ObserverTransportError::InvalidInput { .. }
            ));
            assert!(!direct_err.to_string().contains("DUMMY"));
            assert!(!format!("{direct_err:?}").contains("DUMMY"));

            let ep_err = validate_gemini_endpoint(&policy, bad).err().ok_or(
                "expected validate_gemini_endpoint failure for encoded/scheme-relative URL",
            )?;
            assert!(matches!(
                ep_err,
                ObserverTransportError::InvalidInput { .. }
            ));
            assert!(!ep_err.to_string().contains("DUMMY"));
            assert!(!format!("{ep_err:?}").contains("DUMMY"));
        }

        // Disallow `%`, `;`, `&`, and `=` in the path portion even without a recognized key name.
        for bad_path in [
            "https://generativelanguage.googleapis.com/v1beta/models%20x/gemini-2.5-flash-001:generateContent",
            "https://generativelanguage.googleapis.com/v1beta/models;v=1/gemini-2.5-flash-001:generateContent",
            "https://generativelanguage.googleapis.com/v1beta/models&x=1/gemini-2.5-flash-001:generateContent",
            "https://generativelanguage.googleapis.com/v1beta/models/a=b:generateContent",
        ] {
            assert!(matches!(
                validate_gemini_endpoint(&policy, bad_path),
                Err(ObserverTransportError::InvalidInput { .. })
            ));
        }

        // Reject non-HTTP(S) scheme.
        assert!(matches!(
            validate_gemini_endpoint(
                &policy,
                &format!("wss://generativelanguage.googleapis.com{GEMINI_PATH}"),
            ),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // Reject endpoint missing `:generateContent` suffix.
        let wrong_path = validate_gemini_endpoint(
            &policy,
            "https://generativelanguage.googleapis.com/v1beta/models",
        );
        assert!(matches!(
            wrong_path,
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        Ok(())
    }

    #[test]
    fn gemini_401_quarantine_scrubs_canary_and_handles_errors_and_302() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["generativelanguage.googleapis.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        // Refuse NoneLocalLan on ExternalCloudApi.
        let lan_cfg = base_config(&fixture, addr, GeminiAuthMode::NoneLocalLan)?;
        assert!(matches!(
            GeminiObserver::new(lan_cfg),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        let cfg = base_config(&fixture, addr, GeminiAuthMode::api_key_empty())?;
        let mut obs = GeminiObserver::new(cfg)?;
        obs.set_api_key(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let req = build_request(false, 1)?;

        let err_body = format!(
            r#"{{"error":{{"code":401,"message":"API key not valid: {CANARY_KEY}","status":"UNAUTHENTICATED"}}}}"#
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
            let mut entropy = LabEntropy::from_seed([0x82; 32]);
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
        let mut entropy = LabEntropy::from_seed([0x83; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&req, &|| false, &mut entropy),
            Err(ObserverTransportError::AuthRejected { .. })
        ));
        assert_eq!(obs.total_connections_opened(), opened);

        // Fresh key clears quarantine; 302 redirect fails closed.
        obs.set_api_key(Zeroizing::new("TEST-FRESH-GEMINI-KEY-9900".to_owned()))?;
        assert!(!obs.key_quarantined());

        let redir = b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let rerr = std::thread::scope(|s| {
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
        assert!(matches!(rerr, ObserverTransportError::EgressDenied { .. }));
        assert!(!rerr.to_string().contains("evil.example"));

        // Direct error matrix.
        let c403 = classify_gemini_http_error(403, b"permission denied", None, Some(CANARY_KEY));
        assert!(c403.quarantine_observer_key);
        let c400 = classify_gemini_http_error(400, b"invalid argument", None, None);
        assert!(matches!(
            c400.error,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));
        let c429 = classify_gemini_http_error(429, b"quota", Some("600"), None);
        assert_eq!(
            c429.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(300)
            }
        );
        let c504 = classify_gemini_http_error(504, b"deadline", None, None);
        assert_eq!(
            c504.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        Ok(())
    }

    #[test]
    fn gemini_lease_hardening_and_request_id_scrub() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["generativelanguage.googleapis.com"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let base_ns = fixture.now_unix_ns;
        let exp = TimestampNs(base_ns.0 + i128::from(MAX_SECRET_LEASE_TTL_NS));

        let cfg = base_config(&fixture, addr, GeminiAuthMode::api_key_empty())?;
        let mut obs = GeminiObserver::new(cfg.clone())?;
        let lease_g2 =
            DirectSecretLease::new(Zeroizing::new(CANARY_KEY.to_owned()), 2, base_ns, exp)?;
        obs.set_api_key_lease(lease_g2)?;

        let lease_g1 =
            DirectSecretLease::new(Zeroizing::new("TEST-GEM-G1".to_owned()), 1, base_ns, exp)?;
        assert!(matches!(
            obs.set_api_key_lease(lease_g1.clone()),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        obs.rotate_secret_generation(1);
        assert!(matches!(
            obs.config().auth_mode,
            GeminiAuthMode::ApiKeyVaultLease {
                current_generation: 2,
                ..
            }
        ));

        // Headered 502 sets last_request_id; secret-bearing 503 scrubs it; headerless 401 clears
        // it unconditionally, quarantines, and revokes the lease in memory.
        let req = build_request(false, 1)?;
        let raw_502 = b"HTTP/1.1 502 Bad Gateway\r\nx-goog-request-id: goog-prev\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad".to_vec();
        let raw_503_leak = format!(
            "HTTP/1.1 503 Service Unavailable\r\nx-goog-request-id: goog-{CANARY_KEY}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
        )
        .into_bytes();
        let raw_401 =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny"
                .to_vec();
        let (seen_prev, seen_scrub) = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    3,
                    3,
                    |conn_idx, _, _| match conn_idx {
                        0 => (raw_502.clone(), true),
                        1 => (raw_503_leak.clone(), true),
                        _ => (raw_401.clone(), true),
                    },
                )
            });
            let mut entropy = LabEntropy::from_seed([0x84; 32]);
            let _ = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let id0 = obs.last_request_id().map(str::to_owned);
            let _ = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let id1 = obs.last_request_id().map(str::to_owned);
            let _ = obs.evaluate_with_entropy(&req, &|| false, &mut entropy);
            let _ = h.join();
            (id0, id1)
        });
        assert_eq!(seen_prev.as_deref(), Some("goog-prev"));
        assert_eq!(seen_scrub, None);
        assert!(obs.key_quarantined());
        assert_eq!(obs.last_request_id(), None);
        match &obs.config().auth_mode {
            GeminiAuthMode::ApiKeyVaultLease { lease, .. } => {
                assert!(lease.as_ref().is_some_and(DirectSecretLease::is_revoked));
            }
            GeminiAuthMode::NoneLocalLan => return Err("expected ApiKeyVaultLease".into()),
        }

        let replay_g2 =
            DirectSecretLease::new(Zeroizing::new("TEST-GEM-G2".to_owned()), 2, base_ns, exp)?;
        assert!(matches!(
            obs.set_api_key_lease(lease_g1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(matches!(
            obs.set_api_key_lease(replay_g2),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(obs.key_quarantined());

        // Strictly newer valid lease clears quarantine; backward clock step cannot resurrect expired lease.
        let lease_g3 =
            DirectSecretLease::new(Zeroizing::new("TEST-GEM-G3".to_owned()), 3, base_ns, exp)?;
        obs.set_api_key_lease(lease_g3)?;
        assert!(!obs.key_quarantined());

        obs.set_clock_unix_ns(TimestampNs(exp.0 + 1));
        obs.set_clock_unix_ns(base_ns);
        let mut entropy = LabEntropy::from_seed([0x85; 32]);
        assert!(matches!(
            obs.evaluate_with_entropy(&req, &|| false, &mut entropy),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Generation overflow at u64::MAX fails closed with InvalidInput.
        let mut max_cfg = cfg;
        max_cfg.auth_mode = GeminiAuthMode::ApiKeyVaultLease {
            lease: None,
            current_generation: u64::MAX,
        };
        let mut max_obs = GeminiObserver::new(max_cfg)?;
        assert!(matches!(
            max_obs.set_api_key(Zeroizing::new("TEST-GEM-OVERFLOW".to_owned())),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // 502 maps to retryable ServerError.
        let c502 = classify_gemini_http_error(502, b"bad gateway", None, None);
        assert!(matches!(
            c502.error,
            ObserverTransportError::ServerError { status: 502, .. }
        ));
        assert!(c502.error.is_retryable());
        Ok(())
    }
}
