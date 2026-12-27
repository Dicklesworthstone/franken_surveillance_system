#![forbid(unsafe_code)]
//! Pure-Rust System One stateless semantic observer drivers (`respan.systemone.v1` and
//! `lan.systemone.v1`) over [`ObserverHttpPool`] (`SSO-06`, `ADR-0017`, `DEP-AUD-023`).
//!
//! Semantic plane: `"authority"` (boundary egress transport, Respan privacy opt-out, lease
//! fencing, and dual-shape error classification only — produces derived `VendorClaimed`
//! [`ObserverBeatReceipt`] cognition records with all-false [`ObserverPlaneLocks`]).
//!
//! # Supported Backends
//! - **`respan.systemone.v1` (`is_respan_gateway == true`):** Respan gateway endpoints
//!   (`POST https://gateway.respan.ai/api/v1/systemone`,
//!   `POST https://api.respan.ai/api/v1/decisions`, or Enterprise `--base-url`). Supports both
//!   text-only `span-02` adjudication (`SSO-11`) and TypeSafe `jev-*` vision models (raw base64
//!   `assets` referenced from `state`, `280..=1568` px, plus `box` localization). Emits Respan
//!   privacy opt-out in **both** base64 `X-Data-Respan-Params` and JSON body `respan_params` when
//!   `capabilities.supports_disable_log_header == true` and `!allow_provider_logging`, omitting
//!   `customer_identifier` by default and **structurally forbidding `credential_override`**.
//! - **`lan.systemone.v1` (`is_respan_gateway == false`):** owner-hosted ON-LAN `dllm-server`
//!   sidecar (`GET /health`, `POST /v1/systemone`). Never emits `X-Data-Respan-Params` or
//!   `respan_params`. Supports optional [`SystemOneAuthMode::NoneLocalLan`] strictly on
//!   [`ObserverExecutionTier::OwnerHostedLanSidecar`] (refused fail-closed on
//!   [`ObserverExecutionTier::ExternalCloudApi`]).
//!
//! # Split HTTP `401` vs `403` Lock (Round-5)
//! - `401` with `code == "activation_required"` -> `CreditsExhausted` (`ERR-OBSERVER-CREDITS-001`,
//!   `quarantine_observer_key = false`).
//! - `401` (other) when `is_respan_gateway == true` -> `UpstreamAuthRejected`
//!   (`ERR-OBSERVER-UPSTREAM-AUTH-001`, **`quarantine_observer_key = false`** — BYOK upstream key
//!   rejected; never quarantine the Respan gateway key!).
//! - `401` (other) when `is_respan_gateway == false` -> `AuthRejected` (`ERR-OBSERVER-AUTH-001`,
//!   **`quarantine_observer_key = true`** — direct/LAN key rejected).
//! - `403` -> `AuthRejected` (`ERR-OBSERVER-AUTH-001`, **`quarantine_observer_key = true`**).

use core::fmt;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use fss_core::semantic_observer::{
    BoundAnswer, BoundQuestion, BoundingBox2dPpm, HeightProjectionModel,
    HypothesisTargetProjection, MAX_BOXES_PER_ANSWER, MAX_NUMBER_RAW_TEXT_BYTES,
    OBSERVER_PPM_SCALE, ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier,
    ObserverLineage, ObserverPlaneLocks, ProviderRetentionClass, QuestionContract, QuestionSpec,
    RateCard, TemporalSupportClass, compute_observation_lag_ns,
};
use fss_core::text_sanitize::{is_forbidden_control_or_format, is_strict_numeric_ascii};
use fss_core::{
    CanonicalEncoder, CaptureInterval, ClockBasis, ContentDigest, KnowledgeState, SensorId,
    TimestampNs, validate_id,
};
use fss_vault::{
    EntropySource, MAX_SECRET_LEASE_TTL_NS, OsEntropy, constant_time_eq, is_secret_lease_valid,
};
use zeroize::Zeroizing;

use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};
use crate::notify::encode_base64_std;

use super::dns::{ObserverDnsPolicy, ValidatedObserverEndpoint};
use super::firewall::{
    DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES, EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate,
    RedactedEgressFrame, assert_no_metadata_markers,
};
use super::http_pool::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001, ERR_OBSERVER_CREDITS_001,
    ERR_OBSERVER_UPSTREAM_AUTH_001, HttpHeader, HttpPoolConfig, HttpResponse, JsonVal,
    MAX_HTTP_IO_TIMEOUT_MS, ObserverHttpPool, SecretHeader, UNTRUSTED_SCENE_TEXT_PREAMBLE,
    parse_json_bounded, parse_json_decimal_to_milli, parse_json_probability_to_ppm,
    parse_retry_after_secs, push_json_string, push_json_val,
    redact_error_snippet_with_secret_truncated, sanitize_provider_log_id,
};
use super::openai_compat::map_remote_contract_error;
use super::{
    MAX_STRUCTURED_STATE_JSON_BYTES, ObserverBeatRequest, ObserverReasoningMode,
    ObserverTransportError, ProviderCapabilities, StatelessSemanticObserver,
};

/// Stable versioned driver identifier for Respan-hosted System One endpoints (`SSO-06`).
pub const SYSTEMONE_RESPAN_DRIVER_ID: &str = "respan.systemone.v1";

/// Stable versioned driver identifier for owner-hosted ON-LAN System One `dllm-server` sidecars.
pub const SYSTEMONE_LAN_DRIVER_ID: &str = "lan.systemone.v1";

/// Realtime/daemon upper clamp on System One `reasoning.budget_ms` (`15 s`, never `600 s`).
pub const DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS: u32 = 15_000;

/// Hard upper bound on non-daemon System One `reasoning.budget_ms` (`600 s`).
pub const MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS: u32 = 600_000;

/// Default cold-start HTTP timeout for owner-hosted `lan.systemone.v1` sidecars (`30 s`).
pub const DEFAULT_LAN_COLD_START_TIMEOUT_MS: u64 = 30_000;

/// Default retention policy identifier when Respan provider logging opt-out is active.
pub const DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID: &str = "ret:zero-provider-retention:v1";

/// Default retention policy identifier when operator explicitly opted into provider logging.
pub const DEFAULT_PROVIDER_LOGGED_RETENTION_POLICY_ID: &str = "ret:provider-logged:v1";

/// Default retention policy identifier for owner-hosted ON-LAN sidecars.
pub const DEFAULT_LAN_RETENTION_POLICY_ID: &str = "ret:owner-lan-no-third-party:v1";

/// Width and height in pixels of the synthetic geometric capability-probe frame (`280x280`).
pub const SYNTHETIC_PROBE_FRAME_EDGE_PX: u32 = 280;

/// Stable synthetic sensor ID bound to [`build_synthetic_probe_frame_280x280`].
pub const SYNTHETIC_PROBE_SENSOR_ID: &str = "sensor:synthetic-probe-280x280";

/// Inclusive minimum byte length of [`RespanPrivacyOptOut::ephemeral_epoch_customer_id`].
pub const MIN_EPHEMERAL_CUSTOMER_ID_BYTES: usize = 8;

/// Inclusive maximum byte length of [`RespanPrivacyOptOut::ephemeral_epoch_customer_id`].
pub const MAX_EPHEMERAL_CUSTOMER_ID_BYTES: usize = 64;

/// Maximum error response JSON body bytes inspected by [`classify_systemone_http_error`].
const MAX_ERROR_BODY_PARSE_BYTES: usize = 64 * 1024;

/// Maximum redacted diagnostic snippet length emitted inside classified HTTP errors.
const MAX_ERROR_SNIPPET_BYTES: usize = 200;

/// Internal computation hash tags (intentionally non-`fss.*.vN` so no unregistered canonical
/// domain literal is introduced).
const TEXT_ONLY_SOURCE_TAG: &str = "fss-internal-observer-text-only-source-v1";
const TEXT_ONLY_REDACTION_TAG: &str = "fss-internal-observer-text-only-redaction-v1";
const TEXT_ONLY_MASK_TAG: &str = "fss-internal-observer-text-only-mask-v1";
const TEXT_ONLY_EXTRA_MASK_TAG: &str = "fss-internal-observer-text-only-extra-mask-v1";
const TEXT_ONLY_OSD_TAG: &str = "fss-internal-observer-text-only-osd-v1";
const MULTI_FRAME_SOURCE_TAG: &str = "fss-internal-observer-multi-frame-source-v1";
const MULTI_FRAME_REDACTION_TAG: &str = "fss-internal-observer-multi-frame-redaction-v1";

impl ProviderCapabilities {
    /// Conservative capability profile for Respan-hosted `span-02` text-only adjudicator.
    ///
    /// Declares `supports_images = false` and `max_images_per_request = 0` so accidental image
    /// attachments fail closed locally before hitting HTTP `400`.
    #[must_use]
    pub const fn respan_span02() -> Self {
        Self {
            supports_noul: true,
            supports_choice: true,
            supports_score: true,
            supports_number: true,
            supports_box2d: false,
            supports_heatmap2d: false,
            supports_images: false,
            supports_number_with_assets: false,
            supports_streaming_ws: false,
            supports_binary_ws_frames: false,
            supports_reasoning_budget_ms: true,
            supports_disable_log_header: true,
            supports_token_logprobs: false,
            min_image_edge_px: 0,
            max_image_edge_px: 0,
            max_images_per_request: 0,
        }
    }

    /// Default capability profile for Respan-hosted TypeSafe `jev-*` vision models
    /// (`280..=1568` px per edge, raw base64 `assets`, `box` localization, up to 4 frames).
    ///
    /// Leaves `supports_number_with_assets = false` conservatively until verified via
    /// [`SystemOneObserver::probe_capabilities`].
    #[must_use]
    pub const fn respan_jev() -> Self {
        Self {
            supports_noul: true,
            supports_choice: true,
            supports_score: true,
            supports_number: true,
            supports_box2d: true,
            supports_heatmap2d: false,
            supports_images: true,
            supports_number_with_assets: false,
            supports_streaming_ws: false,
            supports_binary_ws_frames: false,
            supports_reasoning_budget_ms: true,
            supports_disable_log_header: true,
            supports_token_logprobs: false,
            min_image_edge_px: 280,
            max_image_edge_px: 1568,
            max_images_per_request: 4,
        }
    }

    /// Default capability profile for owner-hosted ON-LAN `span-02` `dllm-server` sidecars.
    ///
    /// Declares `supports_disable_log_header = false` so Respan-specific privacy headers and
    /// `respan_params` are **never** emitted to local LAN servers.
    #[must_use]
    pub const fn lan_span02_sidecar() -> Self {
        Self {
            supports_noul: true,
            supports_choice: true,
            supports_score: true,
            supports_number: true,
            supports_box2d: false,
            supports_heatmap2d: false,
            supports_images: false,
            supports_number_with_assets: false,
            supports_streaming_ws: false,
            supports_binary_ws_frames: false,
            supports_reasoning_budget_ms: true,
            supports_disable_log_header: false,
            supports_token_logprobs: false,
            min_image_edge_px: 0,
            max_image_edge_px: 0,
            max_images_per_request: 0,
        }
    }
}

/// Time-fenced bearer token lease bounded by [`MAX_SECRET_LEASE_TTL_NS`] (`900 s`, `SSO-03`).
///
/// The raw secret lives strictly inside [`Zeroizing<String>`], compares in constant time, and is
/// unconditionally redacted in `fmt::Debug`.
pub struct SystemOneBearerLease {
    token: Zeroizing<String>,
    leased_generation: u64,
    issued_at_ns: TimestampNs,
    expires_at_ns: TimestampNs,
    revoked: bool,
}

impl Clone for SystemOneBearerLease {
    fn clone(&self) -> Self {
        Self {
            token: Zeroizing::new((*self.token).clone()),
            leased_generation: self.leased_generation,
            issued_at_ns: self.issued_at_ns,
            expires_at_ns: self.expires_at_ns,
            revoked: self.revoked,
        }
    }
}

impl PartialEq for SystemOneBearerLease {
    fn eq(&self, other: &Self) -> bool {
        self.leased_generation == other.leased_generation
            && self.issued_at_ns == other.issued_at_ns
            && self.expires_at_ns == other.expires_at_ns
            && self.revoked == other.revoked
            && constant_time_eq(self.token.as_bytes(), other.token.as_bytes())
    }
}

impl Eq for SystemOneBearerLease {}

impl fmt::Debug for SystemOneBearerLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemOneBearerLease")
            .field("token", &"[REDACTED]")
            .field("leased_generation", &self.leased_generation)
            .field("issued_at_ns", &self.issued_at_ns)
            .field("expires_at_ns", &self.expires_at_ns)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl SystemOneBearerLease {
    /// Constructs and validates a vault-borrowed bearer token lease (`ttl <= 900 s`).
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `token` is empty or contains whitespace/CTLs,
    ///   or if `leased_generation == 0`.
    /// - [`ObserverTransportError::LeaseExpired`] (`ERR-OBSERVER-LEASE-EXPIRED-001`) if
    ///   `expires_at_ns <= issued_at_ns` or `expires_at_ns - issued_at_ns > 900 s`.
    pub fn new(
        token: Zeroizing<String>,
        leased_generation: u64,
        issued_at_ns: TimestampNs,
        expires_at_ns: TimestampNs,
    ) -> Result<Self, ObserverTransportError> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOne bearer token must be non-empty graphic ASCII".to_owned(),
            });
        }
        if leased_generation == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOne bearer lease generation must be >= 1".to_owned(),
            });
        }
        let Some(ttl_ns) = expires_at_ns.0.checked_sub(issued_at_ns.0) else {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "SystemOne bearer lease TTL arithmetic overflow".to_owned(),
            });
        };
        if ttl_ns <= 0 || ttl_ns > i128::from(MAX_SECRET_LEASE_TTL_NS) {
            return Err(ObserverTransportError::LeaseExpired {
                detail: "SystemOne bearer lease TTL must be within 1ns..=900s".to_owned(),
            });
        }
        Ok(Self {
            token,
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
    /// Returns [`ObserverTransportError::LeaseExpired`] (`ERR-OBSERVER-LEASE-EXPIRED-001`) if
    /// revoked, rotated, expired, not yet valid, or exceeding `900 s` TTL.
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
                detail: "SystemOne bearer secret lease expired, rotated, or revoked".to_owned(),
            });
        }
        Ok(())
    }

    /// Immediately revokes this lease and wipes the in-memory secret token.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.token = Zeroizing::new(String::new());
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

    fn as_str(&self) -> &str {
        self.token.as_str()
    }
}

/// Authentication posture for a System One semantic observer endpoint (`SSO-06`).
#[derive(Clone, Eq, PartialEq)]
pub enum SystemOneAuthMode {
    /// Vault-leased `Authorization: Bearer <token>` subject to `<= 900 s` TTL and generation
    /// fencing via [`fss_vault::is_secret_lease_valid`].
    BearerVaultLease {
        /// Optional currently installed bearer lease (may be updated via
        /// [`SystemOneObserver::set_bearer_lease`] or [`SystemOneObserver::set_bearer_token`]).
        lease: Option<SystemOneBearerLease>,
        /// Authoritative active vault generation; bumping this immediately fences older leases.
        current_generation: u64,
    },
    /// Unauthenticated owner-hosted ON-LAN sidecar (`dllm-server`).
    ///
    /// **Refused fail-closed** with [`ObserverTransportError::EgressDenied`] on
    /// [`ObserverExecutionTier::ExternalCloudApi`] (and `LocalPureRustFmpk`).
    NoneLocalLan,
}

impl fmt::Debug for SystemOneAuthMode {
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

impl SystemOneAuthMode {
    /// Convenience constructor for an empty [`Self::BearerVaultLease`] awaiting token injection.
    #[must_use]
    pub const fn bearer_empty() -> Self {
        Self::BearerVaultLease {
            lease: None,
            current_generation: 0,
        }
    }

    /// Convenience constructor wrapping an already-validated [`SystemOneBearerLease`].
    #[must_use]
    pub const fn bearer_with_lease(lease: SystemOneBearerLease) -> Self {
        let generation = lease.leased_generation();
        Self::BearerVaultLease {
            lease: Some(lease),
            current_generation: generation,
        }
    }
}

/// Respan gateway privacy opt-out settings (`docs/STREAMING_SEMANTIC_OBSERVER_PLAN.md` §8.3).
///
/// Structurally omits `credential_override` so secret keys can **never** be serialized into
/// `X-Data-Respan-Params` or JSON body `respan_params`. Emits parameters **only** when
/// `capabilities.supports_disable_log_header == true` (never to `lan.systemone.v1` or
/// non-Respan hosts).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RespanPrivacyOptOut {
    /// Whether remote Respan gateway logging is explicitly enabled (`false` by default -> opt out).
    pub allow_provider_logging: bool,
    /// Optional opaque ephemeral per-`memory_epoch` CSPRNG customer identifier
    /// (`[a-zA-Z0-9:_-]{8..=64}`). Omitted (`None`) by default to prevent cross-epoch linkage.
    pub ephemeral_epoch_customer_id: Option<String>,
    /// Whether this endpoint is covered by a signed contractual zero-data-retention (ZDR)
    /// agreement (`false` by default; `disable_log: true` alone is `ExternalOptOutRequestedNoZdr`).
    pub contractual_zdr: bool,
}

impl RespanPrivacyOptOut {
    /// Validates `ephemeral_epoch_customer_id` syntax when present.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if out of `8..=64` bytes or containing
    /// characters outside `[a-zA-Z0-9:_-]`.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        if let Some(cid) = &self.ephemeral_epoch_customer_id {
            if !(MIN_EPHEMERAL_CUSTOMER_ID_BYTES..=MAX_EPHEMERAL_CUSTOMER_ID_BYTES)
                .contains(&cid.len())
            {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "ephemeral_epoch_customer_id must be within 8..=64 ASCII bytes"
                        .to_owned(),
                });
            }
            if !cid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
            {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "ephemeral_epoch_customer_id may contain only [a-zA-Z0-9:_-]"
                        .to_owned(),
                });
            }
            if cid.eq_ignore_ascii_case("credential_override") {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "ephemeral_epoch_customer_id must not use reserved identifier"
                        .to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Encodes the compact JSON `respan_params` payload when `supports_disable_log_header` is
    /// `true`, returning `Ok(None)` for non-Respan / LAN hosts or when no fields apply.
    ///
    /// When `!allow_provider_logging && supports_disable_log_header`, emits exact
    /// `{"disable_log":true,"cache_enabled":false}` (plus `"customer_identifier"` strictly when
    /// `ephemeral_epoch_customer_id` is `Some`). Never emits `"credential_override"`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if `self` fails validation.
    pub fn encode_json_if_applicable(
        &self,
        supports_disable_log_header: bool,
    ) -> Result<Option<String>, ObserverTransportError> {
        self.validate()?;
        if !supports_disable_log_header {
            return Ok(None);
        }
        let mut out = String::new();
        let mut wrote_field = false;
        out.push('{');
        if !self.allow_provider_logging {
            out.push_str(r#""disable_log":true,"cache_enabled":false"#);
            wrote_field = true;
        }
        if let Some(cid) = &self.ephemeral_epoch_customer_id {
            if wrote_field {
                out.push(',');
            }
            out.push_str(r#""customer_identifier":"#);
            push_json_string(&mut out, cid);
            wrote_field = true;
        }
        out.push('}');
        if wrote_field { Ok(Some(out)) } else { Ok(None) }
    }

    /// Encodes the base64 `X-Data-Respan-Params` header value matching
    /// [`Self::encode_json_if_applicable`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if `self` fails validation.
    pub fn encode_header_base64_if_applicable(
        &self,
        supports_disable_log_header: bool,
    ) -> Result<Option<String>, ObserverTransportError> {
        Ok(self
            .encode_json_if_applicable(supports_disable_log_header)?
            .map(|json| encode_base64_std(json.as_bytes())))
    }

    /// Maps this privacy posture, execution tier, and whether opt-out was actually emitted on the
    /// wire (`is_respan_gateway && supports_disable_log_header && !allow_provider_logging`) to the
    /// honest canonical [`ProviderRetentionClass`].
    #[must_use]
    pub const fn retention_class(
        &self,
        tier: ObserverExecutionTier,
        opt_out_requested: bool,
    ) -> ProviderRetentionClass {
        match tier {
            ObserverExecutionTier::LocalPureRustFmpk => ProviderRetentionClass::LocalInProcessNone,
            ObserverExecutionTier::OwnerHostedLanSidecar => {
                ProviderRetentionClass::OwnerLanNoThirdParty
            }
            ObserverExecutionTier::ExternalCloudApi => {
                if self.allow_provider_logging {
                    ProviderRetentionClass::ExternalLoggingEnabled
                } else if self.contractual_zdr {
                    ProviderRetentionClass::ExternalContractualZdr
                } else if opt_out_requested {
                    ProviderRetentionClass::ExternalOptOutRequestedNoZdr
                } else {
                    ProviderRetentionClass::ExternalLoggingEnabled
                }
            }
        }
    }
}

/// System One internal reasoning execution mode (`reasoning.mode`).
///
/// Note: on `span-02`, [`Self::Auto`] answers [`QuestionSpec::Number`] questions **without**
/// thinking; select [`Self::On`] when step-by-step reasoning is required for numeric questions.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SystemOneReasoningMode {
    /// Model decides whether to spend thinking tokens (`"auto"`).
    #[default]
    Auto,
    /// Explicitly enable internal unbilled thinking tokens (`"on"`).
    On,
    /// Explicitly disable internal thinking tokens (`"off"`).
    Off,
}

impl SystemOneReasoningMode {
    /// Returns the wire spelling for `reasoning.mode`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// Validated configuration for [`SystemOneObserver`] (`respan.systemone.v1` or `lan.systemone.v1`).
#[derive(Clone, Eq, PartialEq)]
pub struct SystemOneConfig {
    /// Versioned driver identifier (`"respan.systemone.v1"` or `"lan.systemone.v1"`).
    pub driver_id: String,
    /// `true` iff targeting a Respan gateway (governs split `401` BYOK vs direct `401` handling).
    pub is_respan_gateway: bool,
    /// Validated canonical observer endpoint (`https://` or loopback-only `http://`).
    pub endpoint: ValidatedObserverEndpoint,
    /// Direct-only anti-SSRF DNS policy bound to this endpoint's execution tier.
    pub dns_policy: ObserverDnsPolicy,
    /// Keep-alive HTTP/1.1 pool bounds and TLS 1.3 trust policy.
    pub http_config: HttpPoolConfig,
    /// Vault-leased bearer authentication or LAN-only unauthenticated mode.
    pub auth_mode: SystemOneAuthMode,
    /// Immutable lineage template (`resolved_model` is updated from concrete server responses).
    pub lineage_template: ObserverLineage,
    /// Independent feature and image-edge capability bits.
    pub capabilities: ProviderCapabilities,
    /// Respan privacy opt-out settings (emitted strictly when `supports_disable_log_header`).
    pub privacy_opt_out: RespanPrivacyOptOut,
    /// System One `reasoning.mode` (`auto`, `on`, or `off`).
    pub reasoning_mode: SystemOneReasoningMode,
    /// Optional default `reasoning.budget_ms` (clamped `<= 15_000 ms` on the wire).
    pub default_reasoning_budget_ms: Option<u32>,
    /// Maximum concurrent in-flight requests allowed for this backend (`>= 1`; default `1` on LAN).
    pub max_inflight_requests: u16,
    /// Initial cold-start HTTP timeout in milliseconds (default `30_000 ms` on LAN).
    pub cold_start_timeout_ms: u64,
    /// When `true`, encode frames as raw base64 `assets: { "frame_0": { ... } }` keyed in `state`;
    /// when `false`, encode as `images: ["data:image/jpeg;base64,..."]` when supported.
    pub use_assets_mode: bool,
    /// Whether `QuestionSpec::Number` is permitted alongside image `assets` (refused fail-closed
    /// with `CapabilityUnsupported` when `false`).
    pub supports_number_with_assets: bool,
    /// Portable retention policy identifier (defaults to `"ret:zero-provider-retention:v1"`).
    pub retention_policy_id: String,
    /// Rate card used to compute `cost_micro_usd` (`reasoning_tokens` are **never** billed).
    pub rate_card: RateCard,
    /// Explicit initial Unix timestamp in nanoseconds used for TLS X.509 certificate validity and
    /// bearer secret lease TTL enforcement (zero ambient `SystemTime::now()`).
    pub clock_unix_ns: TimestampNs,
}

impl fmt::Debug for SystemOneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemOneConfig")
            .field("driver_id", &self.driver_id)
            .field("is_respan_gateway", &self.is_respan_gateway)
            .field("endpoint", &self.endpoint)
            .field("dns_policy", &self.dns_policy)
            .field("auth_mode", &self.auth_mode)
            .field("lineage_template", &self.lineage_template)
            .field("capabilities", &self.capabilities)
            .field("privacy_opt_out", &self.privacy_opt_out)
            .field("reasoning_mode", &self.reasoning_mode)
            .field(
                "default_reasoning_budget_ms",
                &self.default_reasoning_budget_ms,
            )
            .field("max_inflight_requests", &self.max_inflight_requests)
            .field("cold_start_timeout_ms", &self.cold_start_timeout_ms)
            .field("use_assets_mode", &self.use_assets_mode)
            .field(
                "supports_number_with_assets",
                &self.supports_number_with_assets,
            )
            .field("retention_policy_id", &self.retention_policy_id)
            .field("rate_card", &self.rate_card)
            .field("clock_unix_ns", &self.clock_unix_ns)
            .finish()
    }
}

impl SystemOneConfig {
    /// Validates every tier, auth, driver, privacy, capability, lineage, and timeout invariant
    /// fail-closed.
    ///
    /// # Errors
    /// - [`ObserverTransportError::EgressDenied`] when `NoneLocalLan` is configured for
    ///   `ExternalCloudApi`, or `tier == LocalPureRustFmpk`, or tier mismatches occur.
    /// - [`ObserverTransportError::InvalidInput`] on unsupported `driver_id`, invalid lineage /
    ///   unpinned alias, inconsistent LAN gateway flags, or out-of-range numeric bounds.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        if self.driver_id != SYSTEMONE_RESPAN_DRIVER_ID && self.driver_id != SYSTEMONE_LAN_DRIVER_ID
        {
            return Err(ObserverTransportError::InvalidInput {
                detail:
                    "SystemOneConfig driver_id must be 'respan.systemone.v1' or 'lan.systemone.v1'"
                        .to_owned(),
            });
        }
        self.dns_policy.validate_policy()?;
        if self.dns_policy.tier == ObserverExecutionTier::LocalPureRustFmpk {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "LocalPureRustFmpk tier prohibits SystemOne network drivers".to_owned(),
            });
        }
        if self.endpoint.tier() != self.dns_policy.tier
            || self.lineage_template.tier != self.dns_policy.tier
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail:
                    "SystemOneConfig endpoint, lineage_template, and dns_policy tiers must match"
                        .to_owned(),
            });
        }
        if matches!(self.auth_mode, SystemOneAuthMode::NoneLocalLan)
            && self.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail:
                    "SystemOneAuthMode::NoneLocalLan is forbidden on ExternalCloudApi endpoints"
                        .to_owned(),
            });
        }
        if self.driver_id == SYSTEMONE_LAN_DRIVER_ID {
            if self.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                return Err(ObserverTransportError::InvalidInput {
                    detail:
                        "lan.systemone.v1 requires ObserverExecutionTier::OwnerHostedLanSidecar"
                            .to_owned(),
                });
            }
            if self.is_respan_gateway {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "lan.systemone.v1 must set is_respan_gateway = false".to_owned(),
                });
            }
        } else if self.driver_id == SYSTEMONE_RESPAN_DRIVER_ID
            && self.dns_policy.tier != ObserverExecutionTier::ExternalCloudApi
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "respan.systemone.v1 requires ObserverExecutionTier::ExternalCloudApi"
                    .to_owned(),
            });
        }
        if self.capabilities.supports_disable_log_header && !self.is_respan_gateway {
            return Err(ObserverTransportError::InvalidInput {
                detail: "supports_disable_log_header requires is_respan_gateway = true".to_owned(),
            });
        }
        self.lineage_template.validate()?;
        self.capabilities.validate()?;
        if self.supports_number_with_assets != self.capabilities.supports_number_with_assets {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOneConfig supports_number_with_assets must match capabilities.supports_number_with_assets"
                    .to_owned(),
            });
        }
        self.privacy_opt_out.validate()?;
        self.http_config.validate(self.endpoint.is_tls())?;
        self.rate_card.validate()?;
        if self.max_inflight_requests == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOneConfig max_inflight_requests must be >= 1".to_owned(),
            });
        }
        if self.cold_start_timeout_ms == 0 || self.cold_start_timeout_ms > MAX_HTTP_IO_TIMEOUT_MS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOneConfig cold_start_timeout_ms must be within 1..=120000"
                    .to_owned(),
            });
        }
        validate_id(&self.retention_policy_id).map_err(|_| {
            ObserverTransportError::InvalidInput {
                detail: "SystemOneConfig retention_policy_id is invalid".to_owned(),
            }
        })?;
        Ok(())
    }

    /// Computes the clamped realtime `reasoning.budget_ms` (`<= 15_000 ms`) when reasoning budgets
    /// are supported by [`Self::capabilities`] and [`Self::reasoning_mode`] is not
    /// [`SystemOneReasoningMode::Off`].
    #[must_use]
    pub fn effective_reasoning_budget_ms(&self, req_budget_ms: Option<u32>) -> Option<u32> {
        if !self.capabilities.supports_reasoning_budget_ms
            || self.reasoning_mode == SystemOneReasoningMode::Off
        {
            return None;
        }
        req_budget_ms
            .or(self.default_reasoning_budget_ms)
            .map(|ms| ms.min(DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS))
    }

    /// Builds a recommended default retention policy ID matching `privacy_opt_out` and `tier`.
    #[must_use]
    pub const fn default_retention_policy_id(
        tier: ObserverExecutionTier,
        allow_provider_logging: bool,
    ) -> &'static str {
        match tier {
            ObserverExecutionTier::OwnerHostedLanSidecar => DEFAULT_LAN_RETENTION_POLICY_ID,
            ObserverExecutionTier::ExternalCloudApi | ObserverExecutionTier::LocalPureRustFmpk => {
                if allow_provider_logging {
                    DEFAULT_PROVIDER_LOGGED_RETENTION_POLICY_ID
                } else {
                    DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID
                }
            }
        }
    }
}

/// Structured result returned by [`classify_systemone_http_error`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemOneErrorClassification {
    /// Typed, secret-free transport error.
    pub error: ObserverTransportError,
    /// Stable registered error ID (`ERR-OBSERVER-*` or transport code).
    pub error_code: &'static str,
    /// `true` iff the caller's own credential handle must be quarantined (`403` anywhere, or
    /// non-`activation_required` `401` when `is_respan_gateway == false`).
    pub quarantine_observer_key: bool,
    /// `true` iff transient retry after bounded backoff is permitted (`408`, `429`, `5xx`).
    pub retryable: bool,
}

/// Extracts `(code, message, pre_truncated)` from either OpenAI `GatewayError`
/// (`{"error":{"message","code","type"}}`), FastAPI (`{"detail":"..."}` / array or object
/// `detail`), or top-level `{"code","message"}` bodies.
fn extract_dual_shape_error_fields(body: &[u8]) -> (Option<String>, Zeroizing<String>, bool) {
    if body.is_empty() {
        return (None, Zeroizing::new("empty error body".to_owned()), false);
    }
    let slice = &body[..body.len().min(MAX_ERROR_BODY_PARSE_BYTES)];
    if let Ok(json) = parse_json_bounded(slice, MAX_ERROR_BODY_PARSE_BYTES) {
        let top_code = json
            .get("code")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        // Shape 1: OpenAI / Respan GatewayError `{"error": { "message", "code", "type" }}`.
        if let Some(err_val) = json.get("error") {
            if let Some(msg) = err_val.as_str() {
                return (top_code, Zeroizing::new(msg.to_owned()), false);
            }
            let code = err_val
                .get("code")
                .and_then(JsonVal::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(top_code);
            let err_type = err_val.get("type").and_then(JsonVal::as_str);
            let msg = err_val.get("message").and_then(JsonVal::as_str);
            let combined = match (msg, err_type) {
                (Some(m), Some(t)) if !m.is_empty() && !t.is_empty() => format!("{t}: {m}"),
                (Some(m), _) if !m.is_empty() => m.to_owned(),
                (_, Some(t)) if !t.is_empty() => t.to_owned(),
                _ => code
                    .clone()
                    .unwrap_or_else(|| "gateway error response".to_owned()),
            };
            return (code, Zeroizing::new(combined), false);
        }
        // Shape 2: FastAPI `{"detail": "..."}` or `{"detail": [{"msg"|"message": "..."}, ...]}` or object.
        if let Some(detail_val) = json.get("detail") {
            if let Some(text) = detail_val.as_str() {
                return (top_code, Zeroizing::new(text.to_owned()), false);
            }
            if let Some(items) = detail_val.as_array() {
                let mut parts: Vec<String> = Vec::new();
                let mut item_code: Option<String> = None;
                for item in items.iter().take(3) {
                    if item_code.is_none() {
                        item_code = item
                            .get("code")
                            .and_then(JsonVal::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                    if let Some(msg) = item
                        .get("msg")
                        .or_else(|| item.get("message"))
                        .and_then(JsonVal::as_str)
                    {
                        parts.push(msg.to_owned());
                    } else if let Some(text) = item.as_str() {
                        parts.push(text.to_owned());
                    }
                }
                if !parts.is_empty() {
                    return (
                        item_code.or(top_code),
                        Zeroizing::new(parts.join("; ")),
                        false,
                    );
                }
                if let Some(code) = item_code {
                    return (Some(code.clone()), Zeroizing::new(code), false);
                }
            }
            if detail_val.as_obj().is_some() {
                let code = detail_val
                    .get("code")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or(top_code);
                let msg = detail_val
                    .get("message")
                    .or_else(|| detail_val.get("msg"))
                    .and_then(JsonVal::as_str)
                    .unwrap_or("request detail error");
                return (code, Zeroizing::new(msg.to_owned()), false);
            }
        }
        // Shape 3: flat top-level `{"code": "...", "message": "..."}` object.
        let top_msg = json
            .get("message")
            .or_else(|| json.get("msg"))
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty());
        if top_code.is_some() || top_msg.is_some() {
            let combined = top_msg
                .map(str::to_owned)
                .or_else(|| top_code.clone())
                .unwrap_or_else(|| "error response".to_owned());
            return (top_code, Zeroizing::new(combined), false);
        }
    }
    // Trim leading whitespace and control/format characters BEFORE bounding the preview slice so
    // leading padding cannot split an echoed secret across the truncation seam. Signal
    // `pre_truncated` whenever `body` was sliced before redaction so trailing partial-secret
    // prefixes are scrubbed even when the trimmed text fits within the 16 KiB scan window.
    let lossy = Zeroizing::new(String::from_utf8_lossy(slice).into_owned());
    let trimmed = lossy.trim_start_matches(|ch: char| {
        ch.is_control() || is_forbidden_control_or_format(ch) || ch.is_whitespace()
    });
    let mut end = trimmed.len().min(16_388);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let pre_truncated = body.len() > slice.len() || end < trimmed.len();
    (
        None,
        Zeroizing::new(trimmed[..end].to_owned()),
        pre_truncated,
    )
}

/// Classifies a non-`2xx` HTTP response from a System One endpoint across both FastAPI
/// `{"detail": ...}` and OpenAI `GatewayError` `{"error": ...}` response bodies.
///
/// Redacts control characters, bearer tokens, API-key prefixes, and URL credentials from error
/// detail strings.
#[must_use]
pub fn classify_systemone_http_error(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    is_respan_gateway: bool,
) -> SystemOneErrorClassification {
    classify_systemone_http_error_with_secret(status, body, retry_after, is_respan_gateway, None)
}

fn classify_systemone_http_error_with_secret(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    is_respan_gateway: bool,
    active_secret: Option<&str>,
) -> SystemOneErrorClassification {
    let (code, raw_msg, pre_truncated) = extract_dual_shape_error_fields(body);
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
        400 => SystemOneErrorClassification {
            error: ObserverTransportError::CapabilityUnsupported {
                detail: format!("{ERR_OBSERVER_CAPABILITY_001}: HTTP 400: {msg}"),
            },
            error_code: ERR_OBSERVER_CAPABILITY_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        401 => {
            if code
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("activation_required"))
            {
                SystemOneErrorClassification {
                    error: ObserverTransportError::CreditsExhausted {
                        detail: format!(
                            "{ERR_OBSERVER_CREDITS_001}: HTTP 401 activation_required: {msg}"
                        ),
                    },
                    error_code: ERR_OBSERVER_CREDITS_001,
                    quarantine_observer_key: false,
                    retryable: false,
                }
            } else if is_respan_gateway {
                // Round-5 lock: 401 (other) via Respan gateway is upstream BYOK auth rejection.
                // NEVER quarantine the Respan gateway credential handle!
                SystemOneErrorClassification {
                    error: ObserverTransportError::UpstreamAuthRejected {
                        detail: format!(
                            "{ERR_OBSERVER_UPSTREAM_AUTH_001}: HTTP 401 upstream BYOK key rejected: {msg}"
                        ),
                    },
                    error_code: ERR_OBSERVER_UPSTREAM_AUTH_001,
                    quarantine_observer_key: false,
                    retryable: false,
                }
            } else {
                SystemOneErrorClassification {
                    error: ObserverTransportError::AuthRejected {
                        detail: format!("{ERR_OBSERVER_AUTH_001}: HTTP 401 unauthorized: {msg}"),
                    },
                    error_code: ERR_OBSERVER_AUTH_001,
                    quarantine_observer_key: true,
                    retryable: false,
                }
            }
        }
        402 => SystemOneErrorClassification {
            error: ObserverTransportError::CreditsExhausted {
                detail: format!("{ERR_OBSERVER_CREDITS_001}: HTTP 402 credits exhausted: {msg}"),
            },
            error_code: ERR_OBSERVER_CREDITS_001,
            quarantine_observer_key: false,
            retryable: false,
        },
        403 => SystemOneErrorClassification {
            error: ObserverTransportError::AuthRejected {
                detail: format!("{ERR_OBSERVER_AUTH_001}: HTTP 403 forbidden: {msg}"),
            },
            error_code: ERR_OBSERVER_AUTH_001,
            quarantine_observer_key: true,
            retryable: false,
        },
        408 | 504 => SystemOneErrorClassification {
            error: ObserverTransportError::Timeout {
                detail: format!("HTTP {status} upstream timeout: {msg}"),
            },
            error_code: "observer_timeout",
            quarantine_observer_key: false,
            retryable: true,
        },
        429 => SystemOneErrorClassification {
            error: ObserverTransportError::RateLimited {
                retry_after_secs: parse_retry_after_secs(retry_after),
            },
            error_code: "observer_rate_limited",
            quarantine_observer_key: false,
            retryable: true,
        },
        500..=599 => SystemOneErrorClassification {
            error: ObserverTransportError::ServerError {
                status,
                detail: format!("HTTP {status} upstream server error: {msg}"),
            },
            error_code: "observer_server_error",
            quarantine_observer_key: false,
            retryable: true,
        },
        other => SystemOneErrorClassification {
            error: ObserverTransportError::ProtocolError {
                detail: format!("HTTP {other} unexpected error response: {msg}"),
            },
            error_code: "observer_protocol_error",
            quarantine_observer_key: false,
            retryable: false,
        },
    }
}

/// Computes exact ceiling integer call cost in micro-USD using [`RateCard::estimate_call_micro_usd`].
///
/// Internal `reasoning_tokens` are explicitly accepted for audit visibility and are **never
/// billed** (`0` micro-USD marginal charge).
///
/// # Errors
/// Returns [`ObserverTransportError::InvalidInput`] if `rate_card` is invalid or overflows `u64`.
pub fn estimated_cost_micro_usd(
    rate_card: &RateCard,
    input_tokens: u64,
    output_tokens: u64,
    reasoning_tokens: Option<u64>,
    frames: u64,
) -> Result<u64, ObserverTransportError> {
    rate_card
        .estimate_call_micro_usd(input_tokens, output_tokens, reasoning_tokens, frames, 0)
        .map_err(ObserverTransportError::from)
}

/// Generates a deterministic, pure-in-memory synthetic geometric `280x280` RGB image (dark
/// background, centered light square, inner border, and solid corner privacy mask) passed through
/// [`EgressMediaGate::prepare`] for `fss observer probe --allow-live-probe`.
///
/// **Never reads any camera stream or disk file**, and verifies zero JPEG `APPn`/`COM` metadata
/// markers via [`assert_no_metadata_markers`].
///
/// # Errors
/// Returns [`ObserverTransportError`] if encoding or metadata verification fails.
pub fn build_synthetic_probe_frame_280x280() -> Result<RedactedEgressFrame, ObserverTransportError>
{
    let edge = SYNTHETIC_PROBE_FRAME_EDGE_PX;
    let edge_usize = edge as usize;
    let sensor_id = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID).map_err(|_| {
        ObserverTransportError::InvalidInput {
            detail: "synthetic probe sensor_id invalid".to_owned(),
        }
    })?;

    let mut rgb = Zeroizing::new(vec![0_u8; edge_usize * edge_usize * 3]);
    for y in 0..edge_usize {
        for x in 0..edge_usize {
            let color: [u8; 3] = if (96..184).contains(&x) && (96..184).contains(&y) {
                if x == 96 || x == 183 || y == 96 || y == 183 {
                    [120, 128, 136]
                } else {
                    [210, 214, 220]
                }
            } else if (x == 140 || y == 140) && (64..216).contains(&x) && (64..216).contains(&y) {
                [72, 80, 90]
            } else {
                [28, 32, 38]
            };
            let idx = (y * edge_usize + x) * 3;
            rgb[idx] = color[0];
            rgb[idx + 1] = color[1];
            rgb[idx + 2] = color[2];
        }
    }

    let source_digest = ContentDigest::sha256(rgb.as_slice());
    let mask_policy = PrivacyMaskPolicy::new(sensor_id.clone(), [edge, edge], &[[0, 0, 32, 32]])
        .map_err(|_| ObserverTransportError::InvalidInput {
            detail: "failed building synthetic probe privacy mask policy".to_owned(),
        })?;
    let mask_digest = mask_policy.digest();
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        policy: mask_policy,
        digest: mask_digest,
        generation: 1,
    }));
    let fw_policy = EgressFirewallPolicy {
        require_mask_policy: true,
        max_egress_edge_px: edge,
        min_image_edge_px: edge,
        max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
        ..EgressFirewallPolicy::default()
    };

    let frame = EgressMediaGate::prepare(
        sensor_id,
        rgb.as_slice(),
        edge,
        edge,
        source_digest,
        EgressCoverageGate::PrivacyMasked,
        &binding,
        1,
        &fw_policy,
    )?;
    assert_no_metadata_markers(frame.as_redacted_jpeg_for_preview())?;
    Ok(frame)
}

/// Secret-free capability probe summary produced by [`SystemOneObserver::probe_capabilities`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemOneProbeReport {
    /// Stable driver identifier (`"respan.systemone.v1"` or `"lan.systemone.v1"`).
    pub driver_id: String,
    /// Canonical query-stripped endpoint scope (never carries credentials).
    pub endpoint_scope: String,
    /// `true` iff live network probes were explicitly permitted and executed.
    pub live_probed: bool,
    /// Negotiated TLS 1.3 ALPN protocol token (e.g., `Some("http/1.1")`), if observed.
    pub tls_alpn: Option<String>,
    /// Concrete server-returned model identifier (e.g., `Some("jev-1.14.0")`), if observed.
    pub resolved_model: Option<String>,
    /// Effective capability profile combining configured defaults with any observed probe bits.
    pub capabilities: ProviderCapabilities,
    /// Observed support for image attachments using the synthetic `280x280` probe frame.
    pub supports_images_observed: Option<bool>,
    /// Observed support for raw base64 `assets` mode keyed in `state`.
    pub supports_assets_observed: Option<bool>,
    /// Observed support for `type: "box"` 2D localization over synthetic probe imagery.
    pub supports_box_observed: Option<bool>,
    /// Observed support for `QuestionSpec::Number` paired with image `assets`.
    pub supports_number_with_assets_observed: Option<bool>,
    /// Observed support for anytime `reasoning.budget_ms`.
    pub supports_reasoning_budget_observed: Option<bool>,
    /// Sanitized `X-Respan-Log-Id` observed during live probing, if any.
    pub respan_log_id: Option<String>,
    /// `true` iff the observer's credential handle is quarantined after this probe.
    pub key_quarantined: bool,
    /// Secret-free human/machine diagnostic summary.
    pub diagnostic: String,
}

fn compute_monotonic_lease_deadline(
    now_instant: Instant,
    effective_now_ns: TimestampNs,
    expires_at_ns: TimestampNs,
) -> Instant {
    let rem_ns = expires_at_ns
        .0
        .saturating_sub(effective_now_ns.0)
        .clamp(0, i128::from(MAX_SECRET_LEASE_TTL_NS));
    let rem_dur = Duration::from_nanos(u64::try_from(rem_ns).unwrap_or(MAX_SECRET_LEASE_TTL_NS));
    now_instant.checked_add(rem_dur).unwrap_or(now_instant)
}

/// Stateless semantic observer driver supporting both `respan.systemone.v1` and `lan.systemone.v1`.
pub struct SystemOneObserver {
    config: SystemOneConfig,
    pool: ObserverHttpPool,
    clock_anchor: Instant,
    max_observed_unix_ns: TimestampNs,
    lease_installed_deadline: Option<Instant>,
    quarantined_generation: Option<u64>,
    max_reasoning_budget_ms: u32,
    last_log_id: Option<String>,
}

impl fmt::Debug for SystemOneObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemOneObserver")
            .field("config", &self.config)
            .field("pool", &self.pool)
            .field("key_quarantined", &self.key_quarantined())
            .field("quarantined_generation", &self.quarantined_generation)
            .field("max_reasoning_budget_ms", &self.max_reasoning_budget_ms)
            .field("last_log_id", &self.last_log_id)
            .finish()
    }
}

impl SystemOneObserver {
    /// Validates `config` and constructs a new [`SystemOneObserver`] bound to one single-host
    /// [`ObserverHttpPool`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed if `config` or pool setup fails validation.
    pub fn new(config: SystemOneConfig) -> Result<Self, ObserverTransportError> {
        config.validate()?;
        let pool = ObserverHttpPool::new(
            config.endpoint.clone(),
            config.dns_policy,
            config.http_config.clone(),
        )?;
        let now_instant = Instant::now();
        let max_observed_unix_ns = config.clock_unix_ns;
        let lease_installed_deadline = match &config.auth_mode {
            SystemOneAuthMode::BearerVaultLease {
                lease: Some(initial),
                ..
            } => Some(compute_monotonic_lease_deadline(
                now_instant,
                max_observed_unix_ns,
                initial.expires_at_ns(),
            )),
            _ => None,
        };
        Ok(Self {
            config,
            pool,
            clock_anchor: now_instant,
            max_observed_unix_ns,
            lease_installed_deadline,
            quarantined_generation: None,
            max_reasoning_budget_ms: DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS,
            last_log_id: None,
        })
    }

    /// Overrides the fail-closed upper bound enforced on `reasoning.budget_ms` (defaulting to
    /// [`DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS`], allowed range
    /// `1..=MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS`).
    ///
    /// When the effective `reasoning.mode` is not `"off"`, any per-request `reasoning_budget_ms`
    /// exceeding this ceiling fails closed locally with
    /// [`ObserverTransportError::CapabilityUnsupported`] before sending an HTTP request.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if `max_ms == 0` or
    /// `max_ms > MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS`.
    pub fn with_max_reasoning_budget_ms(
        mut self,
        max_ms: u32,
    ) -> Result<Self, ObserverTransportError> {
        if max_ms == 0 || max_ms > MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS {
            return Err(ObserverTransportError::InvalidInput {
                detail: format!(
                    "SystemOneObserver max_reasoning_budget_ms must be within 1..={MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS}"
                ),
            });
        }
        self.max_reasoning_budget_ms = max_ms;
        Ok(self)
    }

    /// Returns the configured fail-closed ceiling on `reasoning.budget_ms`.
    #[must_use]
    pub const fn max_reasoning_budget_ms(&self) -> u32 {
        self.max_reasoning_budget_ms
    }

    fn effective_reasoning_mode_str(
        &self,
        req_mode: Option<ObserverReasoningMode>,
    ) -> &'static str {
        req_mode.map_or(
            self.config.reasoning_mode.as_str(),
            ObserverReasoningMode::as_str,
        )
    }

    fn resolve_effective_reasoning_budget(
        &self,
        req: &ObserverBeatRequest,
    ) -> Result<Option<u32>, ObserverTransportError> {
        let effective_mode = self.effective_reasoning_mode_str(req.reasoning_mode);
        if !self.config.capabilities.supports_reasoning_budget_ms || effective_mode == "off" {
            return Ok(None);
        }
        if let Some(req_ms) = req.reasoning_budget_ms {
            if req_ms > self.max_reasoning_budget_ms {
                return Err(ObserverTransportError::CapabilityUnsupported {
                    detail: format!(
                        "{ERR_OBSERVER_CAPABILITY_001}: requested reasoning_budget_ms ({req_ms}) exceeds configured max_reasoning_budget_ms ({})",
                        self.max_reasoning_budget_ms
                    ),
                });
            }
            return Ok(Some(req_ms));
        }
        Ok(self
            .config
            .default_reasoning_budget_ms
            .map(|ms| ms.min(self.max_reasoning_budget_ms)))
    }

    /// Borrows the validated immutable observer configuration.
    #[must_use]
    pub const fn config(&self) -> &SystemOneConfig {
        &self.config
    }

    /// Updates the explicit Unix clock reference (`TimestampNs`, zero ambient `SystemTime::now()`).
    ///
    /// Enforces a monotonic high-water mark so stepping `now_unix_ns` backward cannot resurrect an
    /// expired bearer lease or extend real-world lease TTL past [`MAX_SECRET_LEASE_TTL_NS`].
    pub fn set_clock_unix_ns(&mut self, now_unix_ns: TimestampNs) {
        let prior = self.current_unix_ns();
        let effective = TimestampNs(prior.0.max(self.max_observed_unix_ns.0).max(now_unix_ns.0));
        self.max_observed_unix_ns = effective;
        self.config.clock_unix_ns = effective;
        self.clock_anchor = Instant::now();
    }

    /// Returns the explicit Unix timestamp advanced monotonically since `clock_anchor`, never
    /// regressing below the highest observed timestamp.
    #[must_use]
    pub fn current_unix_ns(&self) -> TimestampNs {
        let elapsed_ns =
            i128::try_from(self.clock_anchor.elapsed().as_nanos()).unwrap_or(i128::MAX);
        let candidate = self.config.clock_unix_ns.0.saturating_add(elapsed_ns);
        TimestampNs(candidate.max(self.max_observed_unix_ns.0))
    }

    /// Installs a fresh bearer token wrapped in a bounded `900 s` ([`MAX_SECRET_LEASE_TTL_NS`])
    /// lease starting at [`Self::current_unix_ns`], advances the generation strictly, clears any
    /// prior key quarantine state, and flushes idle keep-alive sockets.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if the driver uses `NoneLocalLan`, the
    /// generation counter reached `u64::MAX`, timestamp arithmetic overflows, or the token is
    /// empty / contains whitespace or control bytes.
    pub fn set_bearer_token(
        &mut self,
        token: Zeroizing<String>,
    ) -> Result<(), ObserverTransportError> {
        let now = self.current_unix_ns();
        let next_gen = match &self.config.auth_mode {
            SystemOneAuthMode::BearerVaultLease {
                current_generation, ..
            } => current_generation.checked_add(1).ok_or_else(|| {
                ObserverTransportError::InvalidInput {
                    detail: "SystemOne bearer lease generation counter exhausted (u64::MAX)"
                        .to_owned(),
                }
            })?,
            SystemOneAuthMode::NoneLocalLan => {
                return Err(ObserverTransportError::InvalidInput {
                    detail: "cannot set bearer token when auth_mode is NoneLocalLan".to_owned(),
                });
            }
        };
        let expires = now
            .0
            .checked_add(i128::from(MAX_SECRET_LEASE_TTL_NS))
            .map(TimestampNs)
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "SystemOne bearer lease expiry timestamp overflow".to_owned(),
            })?;
        let lease = SystemOneBearerLease::new(token, next_gen, now, expires)?;
        self.set_bearer_lease(lease)
    }

    /// Installs an explicit caller-borrowed [`SystemOneBearerLease`] strictly after verifying
    /// monotonic generation advancement and validity at the monotonic Unix clock high-water mark,
    /// clearing any prior quarantine only for a strictly newer valid generation, and dropping idle
    /// keep-alive sockets.
    ///
    /// # Errors
    /// - [`ObserverTransportError::InvalidInput`] if `auth_mode` is `NoneLocalLan`.
    /// - [`ObserverTransportError::LeaseExpired`] if the lease generation regresses or fails to
    ///   strictly advance past an installed/quarantined generation, or if the lease is already
    ///   revoked, expired, not yet valid, or exceeds [`MAX_SECRET_LEASE_TTL_NS`].
    pub fn set_bearer_lease(
        &mut self,
        lease: SystemOneBearerLease,
    ) -> Result<(), ObserverTransportError> {
        let now_instant = Instant::now();
        let effective_now = self.current_unix_ns();
        self.max_observed_unix_ns = TimestampNs(self.max_observed_unix_ns.0.max(effective_now.0));
        match &mut self.config.auth_mode {
            SystemOneAuthMode::BearerVaultLease {
                lease: slot,
                current_generation,
            } => {
                if lease.is_revoked() {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "cannot install revoked SystemOne bearer secret lease".to_owned(),
                    });
                }
                let incoming_gen = lease.leased_generation();
                let slot_vacant_for_current = slot.as_ref().is_none_or(|existing| {
                    existing.is_revoked() && existing.leased_generation() < *current_generation
                });
                let clears_quarantine = self
                    .quarantined_generation
                    .is_none_or(|qg| incoming_gen > qg);
                let strictly_newer = incoming_gen > *current_generation;
                if !(strictly_newer
                    || (clears_quarantine
                        && slot_vacant_for_current
                        && incoming_gen == *current_generation))
                {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "SystemOne bearer lease generation must strictly advance past active or quarantined generation"
                            .to_owned(),
                    });
                }
                lease.validate_at(incoming_gen, effective_now)?;
                let deadline = compute_monotonic_lease_deadline(
                    now_instant,
                    effective_now,
                    lease.expires_at_ns(),
                );
                *current_generation = incoming_gen;
                *slot = Some(lease);
                self.lease_installed_deadline = Some(deadline);
                if clears_quarantine {
                    self.quarantined_generation = None;
                }
                self.pool.clear_idle();
                Ok(())
            }
            SystemOneAuthMode::NoneLocalLan => Err(ObserverTransportError::InvalidInput {
                detail: "cannot set bearer lease when auth_mode is NoneLocalLan".to_owned(),
            }),
        }
    }

    /// Monotonically advances the authoritative secret generation (ignoring regressions), revokes
    /// any cached lease from an older generation, and drops all idle keep-alive sockets.
    pub fn rotate_secret_generation(&mut self, new_generation: u64) {
        if let SystemOneAuthMode::BearerVaultLease {
            lease,
            current_generation,
        } = &mut self.config.auth_mode
        {
            if new_generation > *current_generation {
                *current_generation = new_generation;
            }
            if let Some(active) = lease.as_mut()
                && active.leased_generation() < *current_generation
            {
                active.revoke();
                self.lease_installed_deadline = None;
            }
            self.pool.clear_idle();
        }
    }

    /// Immediately revokes and zeroizes any cached bearer token and drops idle connections.
    pub fn clear_bearer_token(&mut self) {
        if let SystemOneAuthMode::BearerVaultLease { lease, .. } = &mut self.config.auth_mode
            && let Some(active) = lease.as_mut()
        {
            active.revoke();
        }
        self.lease_installed_deadline = None;
        self.pool.clear_idle();
    }

    fn quarantine_active_credential(&mut self) {
        let quarantined_gen = match &mut self.config.auth_mode {
            SystemOneAuthMode::BearerVaultLease {
                lease,
                current_generation,
            } => {
                if let Some(active) = lease.as_mut() {
                    active.revoke();
                }
                *current_generation
            }
            SystemOneAuthMode::NoneLocalLan => 0,
        };
        self.quarantined_generation = Some(
            self.quarantined_generation
                .map_or(quarantined_gen, |prev| prev.max(quarantined_gen)),
        );
        self.lease_installed_deadline = None;
        self.pool.clear_idle();
    }

    fn capture_respan_log_id(
        &mut self,
        resp: &HttpResponse,
        active_secret: Option<&str>,
    ) -> Option<String> {
        let log_id = if self.config.is_respan_gateway {
            resp.header("x-respan-log-id")
                .and_then(sanitize_provider_log_id)
                .filter(|id| match active_secret {
                    Some(secret) if secret.len() >= 4 => !id.contains(secret),
                    _ => true,
                })
        } else {
            None
        };
        self.last_log_id = log_id.clone();
        log_id
    }

    /// Returns `true` iff this observer's own credential handle was quarantined (`403` anywhere,
    /// or non-`activation_required` `401` on a non-Respan direct/LAN endpoint).
    #[must_use]
    pub const fn key_quarantined(&self) -> bool {
        self.quarantined_generation.is_some()
    }

    /// Returns the most recent sanitized `X-Respan-Log-Id` response header value, if any.
    #[must_use]
    pub fn last_log_id(&self) -> Option<&str> {
        self.last_log_id.as_deref()
    }

    /// Returns the cumulative count of HTTP responses served over reused keep-alive sockets.
    #[must_use]
    pub const fn reused_connection_count(&self) -> u64 {
        self.pool.reused_connection_count()
    }

    /// Returns the cumulative count of fresh TCP/TLS connections opened by the underlying pool.
    #[must_use]
    pub const fn total_connections_opened(&self) -> u64 {
        self.pool.total_connections_opened()
    }

    /// Drops and best-effort closes all idle keep-alive connections in the underlying pool.
    pub fn clear_idle_connections(&mut self) {
        self.pool.clear_idle();
    }

    /// Issues `GET /health` against an owner-hosted `lan.systemone.v1` sidecar (never emits
    /// `X-Data-Respan-Params` or `respan_params`).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] fail-closed if the endpoint returns non-`2xx`, rejects
    /// auth, redirects, times out, or is cancelled.
    pub fn check_lan_health(
        &mut self,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), ObserverTransportError> {
        let mut entropy = OsEntropy::new();
        self.check_lan_health_with_entropy(cancel, &mut entropy)
    }

    /// Deterministic entropy variant of [`Self::check_lan_health`] for tests/laboratories.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] on health failure.
    pub fn check_lan_health_with_entropy(
        &mut self,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<(), ObserverTransportError> {
        self.config.validate()?;
        if self.config.driver_id != SYSTEMONE_LAN_DRIVER_ID {
            return Err(ObserverTransportError::InvalidInput {
                detail: "check_lan_health requires driver_id == 'lan.systemone.v1'".to_owned(),
            });
        }
        let now_unix_ns = self.current_unix_ns();
        let (secret_headers, active_secret) = self.build_auth_headers(now_unix_ns)?;
        let timeout_ms = self.effective_io_timeout_ms();
        let resp = self.pool.send_request_with_timeout_and_entropy(
            "GET",
            "/health",
            &[],
            &secret_headers,
            b"",
            timeout_ms,
            now_unix_ns,
            cancel,
            entropy,
        )?;
        let _ = self.capture_respan_log_id(&resp, active_secret.as_deref().map(String::as_str));
        if (200..=299).contains(&resp.status) {
            return Ok(());
        }
        let classified = classify_systemone_http_error_with_secret(
            resp.status,
            &resp.body,
            resp.header("retry-after"),
            self.config.is_respan_gateway,
            active_secret.as_deref().map(String::as_str),
        );
        if classified.quarantine_observer_key {
            self.quarantine_active_credential();
        }
        Err(classified.error)
    }

    /// Evaluates one bounded [`ObserverBeatRequest`] using an explicit [`EntropySource`] for
    /// deterministic TLS 1.3 laboratory replay and loopback unit tests.
    ///
    /// # Errors
    /// Returns secret-free [`ObserverTransportError`] fail-closed on any validation, lease,
    /// capability, network, HTTP error, or response-schema refusal.
    pub fn evaluate_with_entropy(
        &mut self,
        req: &ObserverBeatRequest,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "SystemOne evaluate cancelled before validation".to_owned(),
            });
        }
        self.config.validate()?;
        req.validate_for_capabilities(&self.config.capabilities)?;

        let has_images = !req.frames.is_empty();
        if !has_images && req.structured_state_json.is_none() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "SystemOne request requires at least one redacted frame or structured_state_json"
                    .to_owned(),
            });
        }
        if self.config.use_assets_mode
            && has_images
            && !self.config.supports_number_with_assets
            && req
                .question_contract
                .questions
                .iter()
                .any(|q| matches!(q.spec, QuestionSpec::Number { .. }))
        {
            return Err(ObserverTransportError::CapabilityUnsupported {
                detail: format!(
                    "{ERR_OBSERVER_CAPABILITY_001}: Number questions are disabled alongside image assets"
                ),
            });
        }

        let effective_budget_ms = self.resolve_effective_reasoning_budget(req)?;
        let now_unix_ns = self.current_unix_ns();
        let (secret_headers, active_secret) = self.build_auth_headers(now_unix_ns)?;

        let started = Instant::now();
        let (headers, body_bytes) = self.build_request_wire(req, effective_budget_ms)?;
        let timeout_ms = self.effective_io_timeout_ms();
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

        let log_id =
            self.capture_respan_log_id(&resp, active_secret.as_deref().map(String::as_str));

        if !(200..=299).contains(&resp.status) {
            let classified = classify_systemone_http_error_with_secret(
                resp.status,
                &resp.body,
                resp.header("retry-after"),
                self.config.is_respan_gateway,
                active_secret.as_deref().map(String::as_str),
            );
            if classified.quarantine_observer_key {
                self.quarantine_active_credential();
            }
            return Err(classified.error);
        }

        let elapsed_ns = i128::try_from(started.elapsed().as_nanos()).unwrap_or(i128::MAX);
        let answered_monotonic_ns =
            TimestampNs(req.capture_monotonic_ns.0.saturating_add(elapsed_ns));
        self.parse_success_receipt(
            req,
            &resp,
            effective_budget_ms,
            log_id,
            answered_monotonic_ns,
        )
    }

    /// Probes backend capabilities offline (`allow_live == false`, zero network I/O) or via tiny
    /// synthetic geometric requests (`allow_live == true`, using
    /// [`build_synthetic_probe_frame_280x280`] — **never** any live camera or disk file!).
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] on auth, credit, lease, SSRF, redirect, or cancel
    /// failures. HTTP `400` capability refusals are recorded honestly as `Some(false)` bits.
    pub fn probe_capabilities(
        &mut self,
        allow_live: bool,
        cancel: &dyn Fn() -> bool,
    ) -> Result<SystemOneProbeReport, ObserverTransportError> {
        let mut entropy = OsEntropy::new();
        self.probe_capabilities_with_entropy(allow_live, cancel, &mut entropy)
    }

    /// Deterministic entropy variant of [`Self::probe_capabilities`] for tests/laboratories.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError`] on fatal auth, credit, lease, SSRF, redirect, or cancel
    /// failures.
    pub fn probe_capabilities_with_entropy(
        &mut self,
        allow_live: bool,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<SystemOneProbeReport, ObserverTransportError> {
        self.config.validate()?;
        let mut report = SystemOneProbeReport {
            driver_id: self.config.driver_id.clone(),
            endpoint_scope: self.config.endpoint.canonical_scope().to_owned(),
            live_probed: false,
            tls_alpn: None,
            resolved_model: None,
            capabilities: self.config.capabilities,
            supports_images_observed: None,
            supports_assets_observed: None,
            supports_box_observed: None,
            supports_number_with_assets_observed: None,
            supports_reasoning_budget_observed: None,
            respan_log_id: None,
            key_quarantined: self.key_quarantined(),
            diagnostic:
                "offline capability summary (pass allow_live=true to run synthetic geometric probe)"
                    .to_owned(),
        };
        if !allow_live {
            return Ok(report);
        }
        if cancel() {
            return Err(ObserverTransportError::Cancelled {
                detail: "SystemOne capability probe cancelled".to_owned(),
            });
        }

        report.live_probed = true;
        let sensor_id = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID).map_err(|_| {
            ObserverTransportError::InvalidInput {
                detail: "synthetic probe sensor_id invalid".to_owned(),
            }
        })?;
        let text_contract = build_probe_noul_contract("qc:probe-text:v1")?;
        let text_budget = if self.config.capabilities.supports_reasoning_budget_ms {
            Some(250_u32.min(self.max_reasoning_budget_ms))
        } else {
            None
        };
        let mut text_req = build_probe_request(
            sensor_id.clone(),
            text_contract,
            Vec::new(),
            Some(r#"{"probe":"synthetic_text_only"}"#.to_owned()),
            text_budget,
            1,
        )?;
        if text_budget.is_some() && self.config.reasoning_mode == SystemOneReasoningMode::Off {
            text_req.reasoning_mode = Some(ObserverReasoningMode::Auto);
        }

        match self.send_raw_probe(&text_req, text_budget, cancel, entropy) {
            Ok((model, alpn, log_id)) => {
                report.resolved_model = Some(model);
                report.tls_alpn = alpn;
                if log_id.is_some() {
                    report.respan_log_id = log_id;
                }
                if text_budget.is_some() {
                    report.supports_reasoning_budget_observed = Some(true);
                }
            }
            Err(ObserverTransportError::CapabilityUnsupported { .. }) if text_budget.is_some() => {
                report.supports_reasoning_budget_observed = Some(false);
                report.capabilities.supports_reasoning_budget_ms = false;
                text_req.reasoning_budget_ms = None;
                text_req.beat_seq = 2;
                let (model, alpn, log_id) =
                    self.send_raw_probe(&text_req, None, cancel, entropy)?;
                report.resolved_model = Some(model);
                report.tls_alpn = alpn;
                if log_id.is_some() {
                    report.respan_log_id = log_id;
                }
            }
            Err(err) => return Err(err),
        }

        let mut skipped_image_probe_edge_bounds = false;
        if self.config.capabilities.supports_images {
            if self.config.capabilities.min_image_edge_px <= SYNTHETIC_PROBE_FRAME_EDGE_PX
                && SYNTHETIC_PROBE_FRAME_EDGE_PX <= self.config.capabilities.max_image_edge_px
            {
                let synth_frame = build_synthetic_probe_frame_280x280()?;
                let img_contract = build_probe_noul_contract("qc:probe-image:v1")?;
                let img_req = build_probe_request(
                    sensor_id.clone(),
                    img_contract,
                    vec![synth_frame.clone()],
                    None,
                    None,
                    3,
                )?;
                match self.send_raw_probe(&img_req, None, cancel, entropy) {
                    Ok((model, alpn, log_id)) => {
                        report.resolved_model = Some(model);
                        if report.tls_alpn.is_none() {
                            report.tls_alpn = alpn;
                        }
                        if log_id.is_some() {
                            report.respan_log_id = log_id;
                        }
                        report.supports_images_observed = Some(true);
                        report.supports_assets_observed =
                            self.config.use_assets_mode.then_some(true);
                    }
                    Err(ObserverTransportError::CapabilityUnsupported { .. }) => {
                        report.supports_images_observed = Some(false);
                        report.supports_assets_observed =
                            self.config.use_assets_mode.then_some(false);
                        report.capabilities.supports_images = false;
                        report.capabilities.max_images_per_request = 0;
                        report.capabilities.min_image_edge_px = 0;
                        report.capabilities.max_image_edge_px = 0;
                    }
                    Err(err) => return Err(err),
                }

                if report.supports_images_observed == Some(true)
                    && self.config.capabilities.supports_box2d
                {
                    let box_contract = build_probe_box_contract()?;
                    let box_req = build_probe_request(
                        sensor_id.clone(),
                        box_contract,
                        vec![synth_frame.clone()],
                        None,
                        None,
                        4,
                    )?;
                    match self.send_raw_probe(&box_req, None, cancel, entropy) {
                        Ok((_, _, log_id)) => {
                            if log_id.is_some() {
                                report.respan_log_id = log_id;
                            }
                            report.supports_box_observed = Some(true);
                        }
                        Err(ObserverTransportError::CapabilityUnsupported { .. }) => {
                            report.supports_box_observed = Some(false);
                            report.capabilities.supports_box2d = false;
                        }
                        Err(err) => return Err(err),
                    }
                }

                if report.supports_images_observed == Some(true)
                    && self.config.use_assets_mode
                    && self.config.capabilities.supports_number
                {
                    let num_contract = build_probe_number_contract()?;
                    let num_req = build_probe_request(
                        sensor_id,
                        num_contract,
                        vec![synth_frame],
                        None,
                        None,
                        5,
                    )?;
                    match self.send_raw_probe(&num_req, None, cancel, entropy) {
                        Ok((_, _, log_id)) => {
                            if log_id.is_some() {
                                report.respan_log_id = log_id;
                            }
                            report.supports_number_with_assets_observed = Some(true);
                            report.capabilities.supports_number_with_assets = true;
                        }
                        Err(ObserverTransportError::CapabilityUnsupported { .. }) => {
                            report.supports_number_with_assets_observed = Some(false);
                            report.capabilities.supports_number_with_assets = false;
                        }
                        Err(err) => return Err(err),
                    }
                }
            } else {
                skipped_image_probe_edge_bounds = true;
            }
        }

        report.key_quarantined = self.key_quarantined();
        report.diagnostic = if skipped_image_probe_edge_bounds {
            "live probe completed (280x280 synthetic image probe skipped: outside declared image edge bounds)"
                .to_owned()
        } else {
            "live synthetic geometric probe completed".to_owned()
        };
        Ok(report)
    }

    fn send_raw_probe(
        &mut self,
        req: &ObserverBeatRequest,
        budget_ms: Option<u32>,
        cancel: &dyn Fn() -> bool,
        entropy: &mut dyn EntropySource,
    ) -> Result<(String, Option<String>, Option<String>), ObserverTransportError> {
        let now_unix_ns = self.current_unix_ns();
        let (secret_headers, active_secret) = self.build_auth_headers(now_unix_ns)?;
        let (headers, body_bytes) = self.build_request_wire(req, budget_ms)?;
        let timeout_ms = self.effective_io_timeout_ms();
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

        let log_id =
            self.capture_respan_log_id(&resp, active_secret.as_deref().map(String::as_str));
        if !(200..=299).contains(&resp.status) {
            let classified = classify_systemone_http_error_with_secret(
                resp.status,
                &resp.body,
                resp.header("retry-after"),
                self.config.is_respan_gateway,
                active_secret.as_deref().map(String::as_str),
            );
            if classified.quarantine_observer_key {
                self.quarantine_active_credential();
            }
            return Err(classified.error);
        }

        let json = parse_json_bounded(&resp.body, self.config.http_config.max_body_bytes)?;
        let model = extract_and_validate_resolved_model(&json, &self.config.lineage_template)?;
        let _validated_answers = parse_and_validate_answers(req, &json)?;
        Ok((model, resp.negotiated_alpn, log_id))
    }

    fn effective_io_timeout_ms(&self) -> u64 {
        if self.config.driver_id == SYSTEMONE_LAN_DRIVER_ID
            && self.pool.total_connections_opened() == 0
        {
            self.config
                .http_config
                .io_timeout_ms
                .max(self.config.cold_start_timeout_ms)
        } else {
            self.config.http_config.io_timeout_ms
        }
    }

    fn build_auth_headers(
        &self,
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
            SystemOneAuthMode::NoneLocalLan => {
                if self.config.dns_policy.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "SystemOneAuthMode::NoneLocalLan is forbidden outside OwnerHostedLanSidecar"
                            .to_owned(),
                    });
                }
                Ok((Vec::new(), None))
            }
            SystemOneAuthMode::BearerVaultLease {
                lease,
                current_generation,
            } => {
                let Some(active) = lease.as_ref() else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "no active SystemOne bearer vault lease is loaded".to_owned(),
                    });
                };
                let Some(deadline) = self.lease_installed_deadline else {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail: "SystemOne bearer secret lease missing monotonic deadline"
                            .to_owned(),
                    });
                };
                if Instant::now() >= deadline {
                    return Err(ObserverTransportError::LeaseExpired {
                        detail:
                            "SystemOne bearer secret lease monotonic wall-clock deadline expired"
                                .to_owned(),
                    });
                }
                active.validate_at(*current_generation, now_unix_ns)?;
                let hdr = SecretHeader::bearer(active.as_str())?;
                Ok((vec![hdr], Some(Zeroizing::new(active.as_str().to_owned()))))
            }
        }
    }

    fn build_request_wire(
        &self,
        req: &ObserverBeatRequest,
        effective_budget_ms: Option<u32>,
    ) -> Result<(Vec<HttpHeader>, Zeroizing<Vec<u8>>), ObserverTransportError> {
        let supports_opt_out =
            self.config.is_respan_gateway && self.config.capabilities.supports_disable_log_header;
        let respan_params_json = self
            .config
            .privacy_opt_out
            .encode_json_if_applicable(supports_opt_out)?;

        let mut headers = vec![HttpHeader::new("Content-Type", "application/json")?];
        if let Some(ref params_json) = respan_params_json {
            let encoded = encode_base64_std(params_json.as_bytes());
            headers.push(HttpHeader::new("X-Data-Respan-Params", encoded)?);
        }

        let parsed_state = match &req.structured_state_json {
            Some(raw) => Some(
                parse_json_bounded(raw.as_bytes(), MAX_STRUCTURED_STATE_JSON_BYTES).map_err(
                    |_| ObserverTransportError::InvalidInput {
                        detail: "structured_state_json must be valid bounded RFC 8259 JSON"
                            .to_owned(),
                    },
                )?,
            ),
            None => None,
        };

        let mut out = Zeroizing::new(String::new());
        out.push_str(r#"{"model":"#);
        push_json_string(&mut out, &self.config.lineage_template.requested_model);
        out.push_str(r#","stream":false,"instructions":"#);
        push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);

        // Structured state block (explicitly framing untrusted scene data & referencing assets).
        out.push_str(r#","state":{"preamble":"#);
        push_json_string(&mut out, UNTRUSTED_SCENE_TEXT_PREAMBLE);
        out.push_str(r#","sensor_id":"#);
        push_json_string(&mut out, req.sensor_id.as_ref());
        out.push_str(r#","session_id":"#);
        push_json_string(&mut out, &req.session_id);
        out.push_str(r#","memory_epoch":"#);
        out.push_str(&req.memory_epoch.to_string());
        out.push_str(r#","question_epoch":"#);
        out.push_str(&req.question_epoch.to_string());
        out.push_str(r#","beat_seq":"#);
        out.push_str(&req.beat_seq.to_string());
        if self.config.use_assets_mode && !req.frames.is_empty() {
            out.push_str(r#","asset_refs":["#);
            for idx in 0..req.frames.len() {
                if idx > 0 {
                    out.push(',');
                }
                let key = format!("frame_{idx}");
                push_json_string(&mut out, &key);
            }
            out.push(']');
        }
        if let Some(ref st_val) = parsed_state {
            out.push_str(r#","structured_state":"#);
            push_json_val(&mut out, st_val);
        }
        out.push('}');

        // Redacted egress image attachments (raw base64 `assets` or `images` data URIs).
        if !req.frames.is_empty() {
            if self.config.use_assets_mode {
                out.push_str(r#","assets":{"#);
                for (idx, frame) in req.frames.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    let key = format!("frame_{idx}");
                    push_json_string(&mut out, &key);
                    out.push_str(r#":{"type":"image","format":"jpeg","data_base64":"#);
                    let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
                    push_json_string(&mut out, &b64);
                    out.push('}');
                }
                out.push('}');
            } else {
                out.push_str(r#","images":["#);
                for (idx, frame) in req.frames.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    let b64 = Zeroizing::new(encode_base64_std(frame.encoded_jpeg_bytes()));
                    out.push_str(r#""data:image/jpeg;base64,"#);
                    out.push_str(&b64);
                    out.push('"');
                }
                out.push(']');
            }
        }

        // Typed closed questions map.
        out.push_str(r#","questions":{"#);
        for (idx, q) in req.question_contract.questions.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_string(&mut out, &q.question_id);
            out.push(':');
            encode_question_spec_json(&mut out, &q.spec)?;
        }
        out.push('}');

        // Reasoning settings.
        let reasoning_mode = self.effective_reasoning_mode_str(req.reasoning_mode);
        let wire_budget_ms = if reasoning_mode == "off" {
            None
        } else {
            effective_budget_ms
        };
        out.push_str(r#","reasoning":{"mode":"#);
        push_json_string(&mut out, reasoning_mode);
        if let Some(budget_ms) = wire_budget_ms {
            out.push_str(r#","budget_ms":"#);
            out.push_str(&budget_ms.to_string());
        }
        out.push('}');

        // Respan privacy opt-out mirror inside JSON body (NEVER sent to LAN / non-Respan hosts).
        if let Some(params_json) = respan_params_json {
            out.push_str(r#","respan_params":"#);
            out.push_str(&params_json);
        }

        out.push('}');
        let bytes = Zeroizing::new(out.as_bytes().to_vec());
        Ok((headers, bytes))
    }

    fn parse_success_receipt(
        &self,
        req: &ObserverBeatRequest,
        resp: &HttpResponse,
        effective_budget_ms: Option<u32>,
        provider_log_id: Option<String>,
        answered_monotonic_ns: TimestampNs,
    ) -> Result<ObserverBeatReceipt, ObserverTransportError> {
        let root = parse_json_bounded(&resp.body, self.config.http_config.max_body_bytes)?;
        let resolved_model =
            extract_and_validate_resolved_model(&root, &self.config.lineage_template)?;

        let mut lineage = self.config.lineage_template.clone();
        lineage.resolved_model = resolved_model;
        lineage.validate().map_err(map_remote_contract_error)?;

        let answers = parse_and_validate_answers(req, &root)?;
        let all_abstained = answers
            .iter()
            .all(|a| matches!(a.value, ObserverAnswerValue::Abstained { .. }));
        let any_indeterminate_number = answers.iter().any(|a| {
            matches!(
                a.value,
                ObserverAnswerValue::Number {
                    value_milli: None,
                    ..
                }
            )
        });

        let usage = root
            .get("usage")
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "SystemOne response missing 'usage' object".to_owned(),
            })?;
        let input_tokens = usage
            .get("input_tokens")
            .or_else(|| usage.get("prompt_tokens"))
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "SystemOne response usage missing non-negative input_tokens".to_owned(),
            })?;
        // Explicit `output_tokens: 0` is normal for choice/noul/score decisions.
        let output_tokens = usage
            .get("output_tokens")
            .or_else(|| usage.get("completion_tokens"))
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "SystemOne response usage missing non-negative output_tokens".to_owned(),
            })?;
        let reasoning_tokens = match usage.get("reasoning_tokens") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                ObserverTransportError::ProtocolError {
                    detail:
                        "SystemOne response usage.reasoning_tokens must be non-negative integer"
                            .to_owned(),
                }
            })?),
        };
        let provider_latency_ms = match usage.get("latency_ms").or_else(|| root.get("latency_ms")) {
            None | Some(JsonVal::Null) => None,
            Some(v) => {
                let raw_ms = v
                    .as_u64()
                    .ok_or_else(|| ObserverTransportError::ProtocolError {
                        detail: "SystemOne response latency_ms must be non-negative integer"
                            .to_owned(),
                    })?;
                Some(u32::try_from(raw_ms).unwrap_or(u32::MAX))
            }
        };

        let cost_micro_usd = estimated_cost_micro_usd(
            &self.config.rate_card,
            input_tokens,
            output_tokens,
            reasoning_tokens,
            req.frames.len() as u64,
        )
        .map_err(|err| match err {
            ObserverTransportError::InvalidInput { detail } => {
                ObserverTransportError::ProtocolError { detail }
            }
            other => other,
        })?;

        let observation_lag_ns =
            compute_observation_lag_ns(req.capture_monotonic_ns, answered_monotonic_ns).map_err(
                |_| ObserverTransportError::InvalidInput {
                    detail: "answered_monotonic_ns preceded capture_monotonic_ns".to_owned(),
                },
            )?;

        let (
            source_frame_digest,
            redaction_receipt_digest,
            mask_binding_digest,
            egress_extra_mask_digest,
            osd_ignore_digest,
        ) = compute_request_binding_digests(req);

        let knowledge_state = if all_abstained {
            KnowledgeState::Unknown
        } else if any_indeterminate_number {
            KnowledgeState::Indeterminate
        } else {
            KnowledgeState::Estimated
        };

        let opt_out_requested = self.config.is_respan_gateway
            && self.config.capabilities.supports_disable_log_header
            && !self.config.privacy_opt_out.allow_provider_logging;
        let retention_class = self
            .config
            .privacy_opt_out
            .retention_class(lineage.tier, opt_out_requested);

        let provenance = lineage.tier.provenance_class();
        let receipt = ObserverBeatReceipt {
            session_id: req.session_id.clone(),
            memory_epoch: req.memory_epoch,
            question_epoch: req.question_epoch,
            beat_seq: req.beat_seq,
            sensor_id: req.sensor_id.clone(),
            frame_anchor_start: req.beat_seq,
            frame_anchor_end: req.beat_seq,
            source_frame_digest,
            redaction_receipt_digest,
            mask_binding_digest,
            egress_extra_mask_digest,
            osd_ignore_digest,
            question_contract_digest: req.question_contract.contract_digest(),
            lineage,
            provenance,
            knowledge_state,
            stateful_memory_active: false,
            frames_in_memory_epoch: req.frames.len() as u64,
            capture: req.capture,
            clock_basis: req.clock_basis,
            source_media_pts_ns: req.source_media_pts_ns,
            capture_monotonic_ns: req.capture_monotonic_ns,
            answered_monotonic_ns,
            observation_lag_ns,
            reasoning_budget_ms: effective_budget_ms,
            provider_latency_ms,
            provider_log_id,
            provider_logging_opt_out_requested: opt_out_requested,
            provider_cache_opt_out_requested: opt_out_requested,
            provider_retention_contract: retention_class,
            cost_micro_usd,
            input_tokens,
            output_tokens,
            reasoning_tokens,
            answers,
            transcript_capsule_digest: None,
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        receipt.validate().map_err(map_remote_contract_error)?;
        Ok(receipt)
    }
}

impl StatelessSemanticObserver for SystemOneObserver {
    fn driver_id(&self) -> &str {
        &self.config.driver_id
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

fn format_milli_decimal(milli: i64) -> String {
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

fn encode_question_spec_json(
    out: &mut String,
    spec: &QuestionSpec,
) -> Result<(), ObserverTransportError> {
    match spec {
        QuestionSpec::Noul {
            instructions,
            true_criteria,
            false_criteria,
        } => {
            out.push_str(r#"{"type":"noul","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","true_criteria":"#);
            push_json_string(out, true_criteria);
            out.push_str(r#","false_criteria":"#);
            push_json_string(out, false_criteria);
            out.push('}');
            Ok(())
        }
        QuestionSpec::Choice {
            instructions,
            criteria,
        } => {
            out.push_str(r#"{"type":"choice","instructions":"#);
            push_json_string(out, instructions);
            out.push_str(r#","criteria":{"#);
            for (idx, (key, desc)) in criteria.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
                out.push(':');
                match desc {
                    Some(d) => push_json_string(out, d),
                    None => out.push_str("null"),
                }
            }
            out.push_str("}}");
            Ok(())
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
            Ok(())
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
            out.push_str(r#","max_tokens":32}"#);
            Ok(())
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
            Ok(())
        }
        QuestionSpec::Heatmap2d { .. } => Err(ObserverTransportError::CapabilityUnsupported {
            detail: format!(
                "{ERR_OBSERVER_CAPABILITY_001}: SystemOne wire driver does not support Heatmap2d"
            ),
        }),
    }
}

fn extract_and_validate_resolved_model(
    root: &JsonVal,
    template: &ObserverLineage,
) -> Result<String, ObserverTransportError> {
    let raw_model = root.get("model").and_then(JsonVal::as_str).ok_or_else(|| {
        ObserverTransportError::ProtocolError {
            detail: "SystemOne response missing concrete 'model' string".to_owned(),
        }
    })?;
    if raw_model.is_empty()
        || raw_model.len() > 128
        || raw_model.chars().any(is_forbidden_control_or_format)
        || !raw_model.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ObserverTransportError::ProtocolError {
            detail: "SystemOne response 'model' must be 1..=128 graphic ASCII bytes".to_owned(),
        });
    }
    let mut candidate = template.clone();
    candidate.resolved_model = raw_model.to_owned();
    candidate.validate().map_err(map_remote_contract_error)?;
    Ok(candidate.resolved_model)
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

fn parse_and_validate_answers(
    req: &ObserverBeatRequest,
    root: &JsonVal,
) -> Result<Vec<BoundAnswer>, ObserverTransportError> {
    let answers_obj = root
        .get("answers")
        .or_else(|| root.get("decisions"))
        .or_else(|| root.get("results"))
        .and_then(JsonVal::as_obj)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "SystemOne response missing 'answers' object".to_owned(),
        })?;

    // Reject unsolicited answer keys not declared in req.question_contract.
    for (key, _) in answers_obj {
        if !req
            .question_contract
            .questions
            .iter()
            .any(|q| q.question_id == *key)
        {
            return Err(ObserverTransportError::ProtocolError {
                detail: "SystemOne response contained undeclared question_id key".to_owned(),
            });
        }
    }

    let mut answers = Vec::new();
    for q in &req.question_contract.questions {
        let raw_ans = answers_obj
            .iter()
            .find(|(k, _)| k == &q.question_id)
            .map(|(_, v)| v)
            .ok_or_else(|| ObserverTransportError::ProtocolError {
                detail: "SystemOne response omitted a required question_id answer".to_owned(),
            })?;
        let value = parse_question_answer(q, raw_ans)?;
        let bound = BoundAnswer {
            question_id: q.question_id.clone(),
            value,
        };
        bound.validate().map_err(map_remote_contract_error)?;
        answers.push(bound);
    }
    Ok(answers)
}

fn parse_question_answer(
    q: &BoundQuestion,
    raw: &JsonVal,
) -> Result<ObserverAnswerValue, ObserverTransportError> {
    // Explicit abstention check (never collapsed to absence!).
    let is_abstained = raw.get("abstained").and_then(JsonVal::as_bool) == Some(true)
        || raw.get("type").and_then(JsonVal::as_str) == Some("abstained");
    if is_abstained {
        if !q.allow_abstain {
            return Err(ObserverTransportError::ProtocolError {
                detail: "SystemOne returned abstention for question with allow_abstain=false"
                    .to_owned(),
            });
        }
        let reason_code = match raw.get("reason_code") {
            None | Some(JsonVal::Null) => "observer_abstained".to_owned(),
            Some(JsonVal::Str(s)) => s.clone(),
            Some(_) => {
                return Err(ObserverTransportError::ProtocolError {
                    detail:
                        "SystemOne abstained answer 'reason_code' must be a JSON string or null"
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
            let yes_ppm = parse_json_probability_to_ppm(yes_raw)?;
            let no_ppm = parse_json_probability_to_ppm(no_raw)?;
            Ok(ObserverAnswerValue::Noul { yes_ppm, no_ppm })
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
                    detail: "choice answer probabilities key count mismatches QuestionSpec::Choice"
                        .to_owned(),
                });
            }
            let mut probabilities_ppm = BTreeMap::new();
            for (k, v) in probs_obj {
                if !criteria.contains_key(k) {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "choice answer contains key absent from QuestionSpec::Choice"
                            .to_owned(),
                    });
                }
                let raw_num =
                    v.as_number_raw()
                        .ok_or_else(|| ObserverTransportError::ProtocolError {
                            detail: "choice answer probability value must be a JSON number"
                                .to_owned(),
                        })?;
                let ppm = parse_json_probability_to_ppm(raw_num)?;
                let _ = probabilities_ppm.insert(k.clone(), ppm);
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
            let confidence_ppm = parse_optional_confidence_ppm(raw)?;
            Ok(ObserverAnswerValue::Choice {
                selected: selected.to_owned(),
                probabilities_ppm,
                confidence_ppm,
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
                    detail: "score answer probabilities length mismatches QuestionSpec::Score"
                        .to_owned(),
                });
            }
            let mut probabilities_ppm = Vec::new();
            for item in probs_arr {
                let raw_num =
                    item.as_number_raw()
                        .ok_or_else(|| ObserverTransportError::ProtocolError {
                            detail: "score answer probability entry must be a JSON number"
                                .to_owned(),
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
            let confidence_ppm = parse_optional_confidence_ppm(raw)?;
            Ok(ObserverAnswerValue::Score {
                selected_level,
                probabilities_ppm,
                confidence_ppm,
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
            let explicit_raw_text = match raw.get("raw_text") {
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
            let answer = match val_field {
                JsonVal::Null => {
                    // Never allow numeric `raw_text` to spoof an untainted reading for `null`.
                    let raw_text = match explicit_raw_text {
                        Some(explicit) if !is_strict_numeric_ascii(explicit) => {
                            bound_number_raw_text(explicit)?
                        }
                        _ => "null".to_owned(),
                    };
                    ObserverAnswerValue::Number {
                        value_milli: None,
                        raw_text,
                        tainted: true,
                        confidence_ppm,
                    }
                }
                JsonVal::Number(lexeme) => {
                    let parsed = parse_json_decimal_to_milli(lexeme)?;
                    if parsed < *min_milli || parsed > *max_milli {
                        return Err(ObserverTransportError::ProtocolError {
                            detail: "number answer falls outside QuestionSpec::Number range"
                                .to_owned(),
                        });
                    }
                    let (raw_text, tainted) =
                        resolve_numeric_raw_text(lexeme.as_str(), parsed, explicit_raw_text)?;
                    ObserverAnswerValue::Number {
                        value_milli: Some(parsed),
                        raw_text,
                        tainted,
                        confidence_ppm,
                    }
                }
                JsonVal::Str(text) => {
                    let trimmed = text.trim_ascii();
                    if is_strict_numeric_ascii(trimmed) {
                        let parsed = parse_json_decimal_to_milli(trimmed)?;
                        if parsed < *min_milli || parsed > *max_milli {
                            return Err(ObserverTransportError::ProtocolError {
                                detail: "number answer falls outside QuestionSpec::Number range"
                                    .to_owned(),
                            });
                        }
                        let (raw_text, tainted) =
                            resolve_numeric_raw_text(trimmed, parsed, explicit_raw_text)?;
                        ObserverAnswerValue::Number {
                            value_milli: Some(parsed),
                            raw_text,
                            tainted,
                            confidence_ppm,
                        }
                    } else {
                        // Ignore `explicit_raw_text` when `value` is non-numeric so a numeric
                        // raw_text cannot clear taint on unparseable model output.
                        ObserverAnswerValue::Number {
                            value_milli: None,
                            raw_text: bound_number_raw_text(trimmed)?,
                            tainted: true,
                            confidence_ppm,
                        }
                    }
                }
                _ => {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "number answer 'value' must be number, string, or null".to_owned(),
                    });
                }
            };
            answer.validate().map_err(map_remote_contract_error)?;
            Ok(answer)
        }
        QuestionSpec::Box2d { max_boxes, .. } => {
            let cap = usize::from(*max_boxes).min(MAX_BOXES_PER_ANSWER);
            let mut boxes = Vec::new();
            if let Some(arr) = raw.get("boxes").and_then(JsonVal::as_array) {
                if arr.len() > cap {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "box answer exceeds QuestionSpec::Box2d max_boxes limit".to_owned(),
                    });
                }
                let mut raw_quads = Vec::new();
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
                    detail: "box answer missing 'boxes' array or {left,top,right,bottom} fields"
                        .to_owned(),
                });
            }
            let ans = ObserverAnswerValue::Boxes2d { boxes };
            ans.validate().map_err(map_remote_contract_error)?;
            Ok(ans)
        }
        QuestionSpec::Heatmap2d { .. } => Err(ObserverTransportError::CapabilityUnsupported {
            detail: format!(
                "{ERR_OBSERVER_CAPABILITY_001}: SystemOne wire driver does not support Heatmap2d"
            ),
        }),
    }
}

fn resolve_numeric_raw_text(
    default_lexeme: &str,
    parsed_milli: i64,
    explicit_raw_text: Option<&str>,
) -> Result<(String, bool), ObserverTransportError> {
    let bounded = bound_number_raw_text(explicit_raw_text.unwrap_or(default_lexeme))?;
    if is_strict_numeric_ascii(&bounded) {
        if explicit_raw_text.is_some() && parse_json_decimal_to_milli(&bounded)? != parsed_milli {
            return Err(ObserverTransportError::ProtocolError {
                detail: "number answer raw_text disagrees with parsed numeric value".to_owned(),
            });
        }
        Ok((bounded, false))
    } else {
        Ok((bounded, true))
    }
}

fn bound_number_raw_text(raw: &str) -> Result<String, ObserverTransportError> {
    if raw.len() > MAX_NUMBER_RAW_TEXT_BYTES {
        return Err(ObserverTransportError::ProtocolError {
            detail: "number answer raw_text exceeds 64-byte bound".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

pub(crate) fn extract_box2d_raw_coords(obj: &JsonVal) -> Result<[&str; 4], ObserverTransportError> {
    let left_raw = obj
        .get("left")
        .and_then(JsonVal::as_number_raw)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "box missing numeric 'left' coordinate".to_owned(),
        })?;
    let top_raw = obj
        .get("top")
        .and_then(JsonVal::as_number_raw)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "box missing numeric 'top' coordinate".to_owned(),
        })?;
    let right_raw = obj
        .get("right")
        .and_then(JsonVal::as_number_raw)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "box missing numeric 'right' coordinate".to_owned(),
        })?;
    let bottom_raw = obj
        .get("bottom")
        .and_then(JsonVal::as_number_raw)
        .ok_or_else(|| ObserverTransportError::ProtocolError {
            detail: "box missing numeric 'bottom' coordinate".to_owned(),
        })?;
    Ok([left_raw, top_raw, right_raw, bottom_raw])
}

/// Decides normalized `[0, 1]` (`false`) versus integer `0..=1000` permille (`true`) uniformly
/// across an entire `boxes` array so coordinates in one answer never switch scales per box.
pub(crate) fn determine_boxes_use_permille_1000(
    all_raw_coords: &[[&str; 4]],
) -> Result<bool, ObserverTransportError> {
    let mut any_non_plain_int = false;
    let mut any_gt_one_int = false;
    for raw_coords in all_raw_coords {
        for &s in raw_coords {
            let is_plain_int = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            if !is_plain_int {
                any_non_plain_int = true;
            } else {
                let v = s
                    .parse::<u32>()
                    .map_err(|_| ObserverTransportError::ProtocolError {
                        detail: "box integer coordinate overflow".to_owned(),
                    })?;
                if v > 1 {
                    if v > 1_000 {
                        return Err(ObserverTransportError::ProtocolError {
                            detail: "box integer coordinate exceeds 1000 permille bound".to_owned(),
                        });
                    }
                    any_gt_one_int = true;
                }
            }
        }
    }
    if any_non_plain_int {
        if any_gt_one_int {
            return Err(ObserverTransportError::ProtocolError {
                detail:
                    "box array mixes fractional/exponent normalized coordinates with values > 1"
                        .to_owned(),
            });
        }
        Ok(false)
    } else {
        Ok(any_gt_one_int)
    }
}

/// Parses one `BoundingBox2dPpm` object using the array-wide coordinate scale decided by
/// [`determine_boxes_use_permille_1000`], preserving exact float-free PPM bounds
/// (`left < right <= 1_000_000`, `top < bottom <= 1_000_000`).
fn parse_single_box2d(
    obj: &JsonVal,
    raw_coords: [&str; 4],
    use_permille_1000: bool,
) -> Result<BoundingBox2dPpm, ObserverTransportError> {
    let [left_raw, top_raw, right_raw, bottom_raw] = raw_coords;
    let convert = |s: &str| -> Result<u32, ObserverTransportError> {
        if use_permille_1000 {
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

    let left_ppm = convert(left_raw)?;
    let top_ppm = convert(top_raw)?;
    let right_ppm = convert(right_raw)?;
    let bottom_ppm = convert(bottom_raw)?;
    let confidence_ppm = parse_optional_confidence_ppm(obj)?;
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
        left_ppm,
        top_ppm,
        right_ppm,
        bottom_ppm,
        confidence_ppm,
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

fn build_probe_noul_contract(
    contract_id: &str,
) -> Result<QuestionContract, ObserverTransportError> {
    let contract = QuestionContract {
        contract_id: contract_id.to_owned(),
        version: 1,
        questions: vec![BoundQuestion {
            question_id: "q_probe_noul".to_owned(),
            spec: QuestionSpec::Noul {
                instructions: "Is a centered bright square present in the synthetic probe?"
                    .to_owned(),
                true_criteria: "A bright square is visible near the center.".to_owned(),
                false_criteria: "No bright square is visible near the center.".to_owned(),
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

fn build_probe_box_contract() -> Result<QuestionContract, ObserverTransportError> {
    let contract = QuestionContract {
        contract_id: "qc:probe-box:v1".to_owned(),
        version: 1,
        questions: vec![BoundQuestion {
            question_id: "q_probe_box".to_owned(),
            spec: QuestionSpec::Box2d {
                instructions: "Locate the centered bright square.".to_owned(),
                max_boxes: 2,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NonNumericAdvisoryOnly,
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

fn build_probe_number_contract() -> Result<QuestionContract, ObserverTransportError> {
    let contract = QuestionContract {
        contract_id: "qc:probe-number:v1".to_owned(),
        version: 1,
        questions: vec![BoundQuestion {
            question_id: "q_probe_num".to_owned(),
            spec: QuestionSpec::Number {
                instructions: "Count bright squares in the synthetic probe frame.".to_owned(),
                unit: "count".to_owned(),
                min_milli: 0,
                max_milli: 10_000,
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NumberPredicate {
                lo_milli: 1_000,
                hi_milli: 1_000,
            },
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

fn build_probe_request(
    sensor_id: SensorId,
    question_contract: QuestionContract,
    frames: Vec<RedactedEgressFrame>,
    structured_state_json: Option<String>,
    reasoning_budget_ms: Option<u32>,
    beat_seq: u64,
) -> Result<ObserverBeatRequest, ObserverTransportError> {
    let capture = CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000)).map_err(|_| {
        ObserverTransportError::InvalidInput {
            detail: "synthetic probe capture interval invalid".to_owned(),
        }
    })?;
    let req = ObserverBeatRequest {
        sensor_id,
        question_contract,
        frames,
        structured_state_json,
        capture,
        clock_basis: ClockBasis::HostMonotonic,
        source_media_pts_ns: None,
        capture_monotonic_ns: TimestampNs(1_500),
        reasoning_mode: None,
        reasoning_budget_ms,
        session_id: "sess:synthetic-probe".to_owned(),
        memory_epoch: 1,
        question_epoch: 1,
        beat_seq,
    };
    req.validate()?;
    Ok(req)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io;
    use std::net::{Ipv4Addr, TcpListener};

    use fss_core::ProvenanceClass;
    use fss_vault::LabEntropy;

    use super::super::http_pool::test_support::{
        LoopbackTlsFixture, TEST_TLS_NOW_UNIX_NS, decode_base64_std_for_test, encode_chunked_body,
        serve_loopback_plain_requests, serve_loopback_tls_requests,
    };
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CANARY_KEY: &str = "TEST-CANARY-OBSERVER-KEY-998877";

    fn sample_lineage(tier: ObserverExecutionTier, model: &str) -> ObserverLineage {
        ObserverLineage {
            tier,
            provider_id: if tier == ObserverExecutionTier::ExternalCloudApi {
                "respan".to_owned()
            } else {
                "owner-lan".to_owned()
            },
            requested_model: model.to_owned(),
            resolved_model: model.to_owned(),
            model_family: "systemone".to_owned(),
            backbone_family: "gemma4".to_owned(),
            training_lineage: "respan-systemone-v1".to_owned(),
            preprocess_id: "preproc:280q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"systemone-terms-v1"),
            unpinned_lab_alias: false,
        }
    }

    fn full_five_question_contract() -> Result<QuestionContract, ObserverTransportError> {
        let mut choice_criteria = BTreeMap::new();
        let _ = choice_criteria.insert(
            "parcel".to_owned(),
            Some("A box or package on the porch.".to_owned()),
        );
        let _ = choice_criteria.insert("empty".to_owned(), Some("No parcel present.".to_owned()));
        let mut subset = BTreeSet::new();
        let _ = subset.insert("parcel".to_owned());

        let contract = QuestionContract {
            contract_id: "qc:jev-full:v1".to_owned(),
            version: 1,
            questions: vec![
                BoundQuestion {
                    question_id: "q_noul".to_owned(),
                    spec: QuestionSpec::Noul {
                        instructions: "Is a parcel sitting on the entry mat?".to_owned(),
                        true_criteria: "A cardboard box rests on the mat.".to_owned(),
                        false_criteria: "The mat surface is completely empty.".to_owned(),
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
                        instructions: "Classify the entry mat occupancy.".to_owned(),
                        criteria: choice_criteria,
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
                        instructions: "Rate doorway obstruction severity.".to_owned(),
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
                        instructions: "Count visible boxes on the entry mat.".to_owned(),
                        unit: "count".to_owned(),
                        min_milli: 0,
                        max_milli: 20_000,
                    },
                    temporal_support: TemporalSupportClass::SingleFrameObservable,
                    target_projection: HypothesisTargetProjection::NumberPredicate {
                        lo_milli: 1_000,
                        hi_milli: 10_000,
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
                        instructions: "Localize each visible parcel box.".to_owned(),
                        max_boxes: 4,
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

    #[test]
    fn respan_systemone_tls13_chunked_keep_alive_jev_assets_and_opt_out() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://gateway.respan.ai:{}/api/v1/systemone",
            addr.port()
        ))?;

        let mut caps = ProviderCapabilities::respan_jev();
        caps.supports_number_with_assets = true;

        let rate_card = RateCard::PerToken {
            input_micro_usd_per_1m: 100_000,  // $0.10 / 1M input
            output_micro_usd_per_1m: 400_000, // $0.40 / 1M output
        };
        let cfg = SystemOneConfig {
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID.to_owned(),
            is_respan_gateway: true,
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: SystemOneAuthMode::bearer_empty(),
            lineage_template: sample_lineage(ObserverExecutionTier::ExternalCloudApi, "jev-1.14.0"),
            capabilities: caps,
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::On,
            default_reasoning_budget_ms: Some(99_999), // clamped to 15_000
            max_inflight_requests: 2,
            cold_start_timeout_ms: 10_000,
            use_assets_mode: true,
            supports_number_with_assets: true,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card,
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut observer = SystemOneObserver::new(cfg)?;
        observer.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        assert!(!format!("{observer:?}").contains(CANARY_KEY));

        let synth_frame = build_synthetic_probe_frame_280x280()?;
        let expected_b64 = encode_base64_std(synth_frame.as_redacted_jpeg_for_preview());
        let contract = full_five_question_contract()?;
        let sensor = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID)?;
        let req1 = ObserverBeatRequest {
            sensor_id: sensor.clone(),
            question_contract: contract.clone(),
            frames: vec![synth_frame.clone()],
            structured_state_json: Some(r#"{"zone":"entry"}"#.to_owned()),
            capture: CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: Some(15_000),
            capture_monotonic_ns: TimestampNs(15_000),
            reasoning_mode: None,
            reasoning_budget_ms: None, // inherits default_reasoning_budget_ms (99_999), clamped to 15_000
            session_id: "sess:jev-loopback-1".to_owned(),
            memory_epoch: 3,
            question_epoch: 1,
            beat_seq: 1,
        };
        let mut req2 = req1.clone();
        req2.beat_seq = 2;

        // First call returns fractional [0.0, 1.0] box; second returns integer [0..=1000] box.
        let body_call_1 = r#"{
            "model": "jev-1.14.0",
            "answers": {
                "q_noul": {"type": "noul", "yes": 0.875, "no": 0.125},
                "q_choice": {"type": "choice", "selected": "parcel", "probabilities": {"parcel": 0.90, "empty": 0.10}, "confidence": 0.80},
                "q_score": {"type": "score", "selected": 1, "probabilities": [0.10, 0.70, 0.20], "confidence": 0.65},
                "q_num": {"type": "number", "value": 2.5, "raw_text": "2.5", "confidence": 0.92},
                "q_box": {"type": "box", "boxes": [{"left": 0.2, "top": 0.25, "right": 0.75, "bottom": 0.8, "confidence": 0.91, "label": "parcel"}]}
            },
            "usage": {"input_tokens": 2000, "output_tokens": 0, "reasoning_tokens": 412, "latency_ms": 145}
        }"#;
        let body_call_2 = r#"{
            "model": "jev-1.14.0",
            "answers": {
                "q_noul": {"type": "noul", "yes": 0.5, "no": 0.5},
                "q_choice": {"type": "choice", "selected": "empty", "probabilities": {"parcel": 0.4, "empty": 0.6}},
                "q_score": {"type": "score", "selected": 0, "probabilities": [0.8, 0.15, 0.05]},
                "q_num": {"type": "number", "value": 0},
                "q_box": {"left": 100, "top": 200, "right": 600, "bottom": 800, "confidence": 0.88}
            },
            "usage": {"prompt_tokens": 2000, "output_tokens": 0, "reasoning_tokens": 999999, "latency_ms": 88}
        }"#;

        let captured_res: Result<(Vec<_>, ObserverBeatReceipt, ObserverBeatReceipt), String> =
            std::thread::scope(|s| {
                let handle = s.spawn(|| {
                    serve_loopback_tls_requests(
                        &listener,
                        &fixture,
                        Some(b"http/1.1"),
                        1,
                        2,
                        |_, req_idx, _| {
                            let (payload, log_hdr, close) = if req_idx == 0 {
                                (body_call_1.as_bytes(), "respan-log-001", false)
                            } else {
                                (body_call_2.as_bytes(), "respan-log-002", true)
                            };
                            let chunked = encode_chunked_body(payload, 37);
                            let mut raw = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nx-respan-log-id: {log_hdr}\r\n\r\n"
                            )
                            .into_bytes();
                            raw.extend_from_slice(&chunked);
                            (raw, close)
                        },
                    )
                });

                let mut entropy = LabEntropy::from_seed([0x44; 32]);
                let rec1 = observer
                    .evaluate_with_entropy(&req1, &|| false, &mut entropy)
                    .map_err(|e| e.to_string())?;
                let rec2 = observer
                    .evaluate_with_entropy(&req2, &|| false, &mut entropy)
                    .map_err(|e| e.to_string())?;
                let captured = handle
                    .join()
                    .map_err(|_| "server thread panicked".to_owned())??;
                Ok((captured, rec1, rec2))
            });

        let (captured, rec1, rec2) = captured_res.map_err(io::Error::other)?;
        assert_eq!(captured.len(), 2);
        assert_eq!(observer.total_connections_opened(), 1);
        assert!(observer.reused_connection_count() >= 1);
        assert_eq!(observer.last_log_id(), Some("respan-log-002"));

        // Verify X-Data-Respan-Params header & body respan_params match exact opt-out contract.
        let req_wire = &captured[0];
        let hdr_b64 = req_wire
            .header("x-data-respan-params")
            .ok_or("missing X-Data-Respan-Params header")?;
        let hdr_decoded = decode_base64_std_for_test(hdr_b64).map_err(io::Error::other)?;
        let hdr_json = std::str::from_utf8(&hdr_decoded)?;
        assert_eq!(hdr_json, r#"{"disable_log":true,"cache_enabled":false}"#);
        assert!(!hdr_json.contains("customer_identifier"));
        assert!(!hdr_json.contains("credential_override"));

        let req_body_str = std::str::from_utf8(&req_wire.body)?;
        assert!(!req_body_str.contains("customer_identifier"));
        assert!(!req_body_str.contains("credential_override"));
        assert!(req_body_str.contains(UNTRUSTED_SCENE_TEXT_PREAMBLE));

        let req_json = parse_json_bounded(&req_wire.body, 512 * 1024)?;
        let body_rp = req_json
            .get("respan_params")
            .ok_or("missing body respan_params")?;
        assert_eq!(
            body_rp.get("disable_log").and_then(JsonVal::as_bool),
            Some(true)
        );
        assert_eq!(
            body_rp.get("cache_enabled").and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            req_json
                .get("reasoning")
                .and_then(|r| r.get("budget_ms"))
                .and_then(JsonVal::as_u64),
            Some(u64::from(DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS))
        );

        // Verify raw base64 assets (NOT data URI) keyed in state.asset_refs.
        let asset_b64 = req_json
            .get("assets")
            .and_then(|a| a.get("frame_0"))
            .and_then(|f| f.get("data_base64"))
            .and_then(JsonVal::as_str)
            .ok_or("missing assets.frame_0.data_base64")?;
        assert!(!asset_b64.starts_with("data:"));
        assert_eq!(asset_b64, expected_b64);
        assert_eq!(
            req_json
                .get("state")
                .and_then(|st| st.get("asset_refs"))
                .and_then(JsonVal::as_array)
                .and_then(|a| a.first())
                .and_then(JsonVal::as_str),
            Some("frame_0")
        );

        // Verify receipt 1 fields, concrete model, lowercase log ID, unbilled reasoning_tokens, answers.
        assert_eq!(rec1.lineage.resolved_model, "jev-1.14.0");
        assert_eq!(rec1.provenance, ProvenanceClass::VendorClaimed);
        assert!(rec1.plane_locks.is_all_locked());
        assert_eq!(rec1.provider_log_id.as_deref(), Some("respan-log-001"));
        assert!(rec1.provider_logging_opt_out_requested);
        assert!(rec1.provider_cache_opt_out_requested);
        assert_eq!(
            rec1.provider_retention_contract,
            ProviderRetentionClass::ExternalOptOutRequestedNoZdr
        );
        assert_eq!(rec1.input_tokens, 2000);
        assert_eq!(rec1.output_tokens, 0);
        assert_eq!(rec1.reasoning_tokens, Some(412));
        assert_eq!(rec1.provider_latency_ms, Some(145));
        assert_eq!(rec2.reasoning_tokens, Some(999_999));
        // Unbilled reasoning tokens: 412 vs 999_999 yield IDENTICAL micro-USD cost!
        let cost_zero_reasoning = estimated_cost_micro_usd(&rate_card, 2000, 0, Some(0), 1)?;
        assert_eq!(rec1.cost_micro_usd, cost_zero_reasoning);
        assert_eq!(rec2.cost_micro_usd, cost_zero_reasoning);
        assert_eq!(rec1.cost_micro_usd, 200); // 2000 * 100_000 / 1_000_000 = 200

        assert_eq!(
            rec1.answers[0].value,
            ObserverAnswerValue::Noul {
                yes_ppm: 875_000,
                no_ppm: 125_000,
            }
        );
        assert!(matches!(
            rec1.answers[3].value,
            ObserverAnswerValue::Number {
                value_milli: Some(2_500),
                tainted: false,
                confidence_ppm: Some(920_000),
                ..
            }
        ));
        assert_eq!(
            rec1.answers[4].value,
            ObserverAnswerValue::Boxes2d {
                boxes: vec![BoundingBox2dPpm {
                    left_ppm: 200_000,
                    top_ppm: 250_000,
                    right_ppm: 750_000,
                    bottom_ppm: 800_000,
                    confidence_ppm: Some(910_000),
                    label: Some("parcel".to_owned()),
                }],
            }
        );
        // Receipt 2 verified 0..=1000 integer permille box parsing!
        assert_eq!(
            rec2.answers[4].value,
            ObserverAnswerValue::Boxes2d {
                boxes: vec![BoundingBox2dPpm {
                    left_ppm: 100_000,
                    top_ppm: 200_000,
                    right_ppm: 600_000,
                    bottom_ppm: 800_000,
                    confidence_ppm: Some(880_000),
                    label: None,
                }],
            }
        );

        // Canary absent from receipt Debug & synthetic JSONL event representation.
        let jsonl_event = format!(
            r#"{{"driver":"{}","model":"{}","log_id":"{}","cost_micro_usd":{}}}"#,
            observer.driver_id(),
            rec1.lineage.resolved_model,
            rec1.provider_log_id.as_deref().unwrap_or(""),
            rec1.cost_micro_usd
        );
        assert!(!jsonl_event.contains(CANARY_KEY));
        assert!(!format!("{rec1:?}").contains(CANARY_KEY));
        Ok(())
    }

    #[test]
    fn lan_systemone_plaintext_loopback_omits_respan_headers_and_checks_health() -> TestResult {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let endpoint =
            policy.validate_endpoint(&format!("http://127.0.0.1:{}/v1/systemone", addr.port()))?;

        let cfg = SystemOneConfig {
            driver_id: SYSTEMONE_LAN_DRIVER_ID.to_owned(),
            is_respan_gateway: false,
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::default(),
            auth_mode: SystemOneAuthMode::NoneLocalLan,
            lineage_template: sample_lineage(
                ObserverExecutionTier::OwnerHostedLanSidecar,
                "span-02-local-v1",
            ),
            capabilities: ProviderCapabilities::lan_span02_sidecar(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::Auto,
            default_reasoning_budget_ms: Some(500),
            max_inflight_requests: 1,
            cold_start_timeout_ms: DEFAULT_LAN_COLD_START_TIMEOUT_MS,
            use_assets_mode: false,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: TEST_TLS_NOW_UNIX_NS,
        };
        let mut observer = SystemOneObserver::new(cfg)?;
        let sensor = SensorId::parse("sensor:porch-lan")?;
        let text_req = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:lan-adj:v1")?,
            Vec::new(),
            Some(r#"{"track_count":1,"gate":"closed"}"#.to_owned()),
            None,
            1,
        )?;

        let lan_resp_body = r#"{
            "model": "span-02-local-v1",
            "answers": {"q_probe_noul": {"yes": 0.1, "no": 0.9}},
            "usage": {"input_tokens": 120, "output_tokens": 0, "reasoning_tokens": 64, "latency_ms": 33}
        }"#;

        let res: Result<(Vec<_>, ObserverBeatReceipt), String> = std::thread::scope(|s| {
            let handle = s.spawn(|| {
                serve_loopback_plain_requests(&listener, 1, 2, |_, idx, req| {
                    if idx == 0 {
                        assert_eq!(req.method, "GET");
                        assert_eq!(req.path_and_query, "/health");
                        let b = br#"{"status":"ok"}"#;
                        (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                b.len(),
                                std::str::from_utf8(b).unwrap_or("")
                            )
                            .into_bytes(),
                            false,
                        )
                    } else {
                        (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{lan_resp_body}",
                                lan_resp_body.len()
                            )
                            .into_bytes(),
                            true,
                        )
                    }
                })
            });
            observer
                .check_lan_health(&|| false)
                .map_err(|e| e.to_string())?;
            let receipt = observer
                .evaluate(&text_req, &|| false)
                .map_err(|e| e.to_string())?;
            let captured = handle
                .join()
                .map_err(|_| "LAN server thread panicked".to_owned())??;
            Ok((captured, receipt))
        });

        let (captured, receipt) = res.map_err(io::Error::other)?;
        assert_eq!(captured.len(), 2);
        for req in &captured {
            assert!(req.header("x-data-respan-params").is_none());
            assert!(req.header("authorization").is_none());
        }
        let post_body = std::str::from_utf8(&captured[1].body)?;
        assert!(!post_body.contains("respan_params"));
        assert!(!post_body.contains("credential_override"));
        assert_eq!(receipt.cost_micro_usd, 0);
        assert!(!receipt.provider_logging_opt_out_requested);
        assert_eq!(
            receipt.provider_retention_contract,
            ProviderRetentionClass::OwnerLanNoThirdParty
        );
        assert_eq!(observer.reused_connection_count(), 1);
        Ok(())
    }

    #[test]
    fn planted_http_error_classifications_and_quarantine_locks() -> TestResult {
        // 400 FastAPI -> CapabilityUnsupported, 0 retry, no quarantine
        let c400 = classify_systemone_http_error(
            400,
            br#"{"detail":"span-02 does not accept images"}"#,
            None,
            true,
        );
        assert!(matches!(
            c400.error,
            ObserverTransportError::CapabilityUnsupported { .. }
        ));
        assert_eq!(c400.error_code, ERR_OBSERVER_CAPABILITY_001);
        assert!(!c400.error.is_retryable());
        assert!(!c400.retryable);
        assert!(!c400.quarantine_observer_key);

        // 401 activation_required -> CreditsExhausted, no quarantine
        let c401_act = classify_systemone_http_error(
            401,
            br#"{"error":{"code":"activation_required","message":"add credits"}}"#,
            None,
            true,
        );
        assert!(matches!(
            c401_act.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        assert_eq!(c401_act.error_code, ERR_OBSERVER_CREDITS_001);
        assert!(!c401_act.quarantine_observer_key);

        // 401 BYOK via Respan gateway (is_respan_gateway == true) -> UpstreamAuthRejected, NO quarantine!
        let c401_byok = classify_systemone_http_error(
            401,
            br#"{"error":{"code":"invalid_api_key","message":"upstream rejected"}}"#,
            None,
            true,
        );
        assert!(matches!(
            c401_byok.error,
            ObserverTransportError::UpstreamAuthRejected { .. }
        ));
        assert_eq!(c401_byok.error_code, ERR_OBSERVER_UPSTREAM_AUTH_001);
        assert!(!c401_byok.quarantine_observer_key);

        // 401 direct / LAN (is_respan_gateway == false) -> AuthRejected, QUARANTINE!
        let c401_direct = classify_systemone_http_error(
            401,
            br#"{"error":{"code":"invalid_api_key","message":"direct rejected"}}"#,
            None,
            false,
        );
        assert!(matches!(
            c401_direct.error,
            ObserverTransportError::AuthRejected { .. }
        ));
        assert_eq!(c401_direct.error_code, ERR_OBSERVER_AUTH_001);
        assert!(c401_direct.quarantine_observer_key);

        // 403 OpenAI GatewayError -> AuthRejected, QUARANTINE!
        let c403 = classify_systemone_http_error_with_secret(
            403,
            format!(r#"{{"error":{{"type":"auth_error","message":"invalid key: {CANARY_KEY}"}}}}"#)
                .as_bytes(),
            None,
            true,
            Some(CANARY_KEY),
        );
        assert!(matches!(
            c403.error,
            ObserverTransportError::AuthRejected { .. }
        ));
        assert_eq!(c403.error_code, ERR_OBSERVER_AUTH_001);
        assert!(c403.quarantine_observer_key);
        assert!(!c403.error.to_string().contains(CANARY_KEY));
        assert!(!format!("{c403:?}").contains(CANARY_KEY));

        // 402 -> CreditsExhausted
        let c402 = classify_systemone_http_error(
            402,
            br#"{"error":{"message":"no balance"}}"#,
            None,
            true,
        );
        assert!(matches!(
            c402.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        assert_eq!(c402.error_code, ERR_OBSERVER_CREDITS_001);
        assert!(!c402.quarantine_observer_key);

        // 429 Retry-After clamped [1, 300]
        let c429_hi = classify_systemone_http_error(429, b"{}", Some("9999"), true);
        assert_eq!(
            c429_hi.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(300)
            }
        );
        assert!(c429_hi.retryable);
        assert!(!c429_hi.quarantine_observer_key);

        let c429_lo = classify_systemone_http_error(429, b"{}", Some("0"), true);
        assert_eq!(
            c429_lo.error,
            ObserverTransportError::RateLimited {
                retry_after_secs: Some(1)
            }
        );

        // 504 -> Timeout (KnowledgeState::Indeterminate)
        let c504 = classify_systemone_http_error(504, br#"{"detail":"timed out"}"#, None, true);
        assert!(matches!(c504.error, ObserverTransportError::Timeout { .. }));
        assert_eq!(
            c504.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        assert!(!c504.quarantine_observer_key);
        assert!(c504.retryable);
        Ok(())
    }

    #[test]
    fn none_local_lan_on_cloud_and_capability_and_lease_negatives_fail_closed() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint("https://gateway.respan.ai/api/v1/systemone")?;

        // NoneLocalLan on ExternalCloudApi MUST fail closed with EgressDenied!
        let bad_cfg = SystemOneConfig {
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID.to_owned(),
            is_respan_gateway: true,
            endpoint: endpoint.clone(),
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone()),
            auth_mode: SystemOneAuthMode::NoneLocalLan,
            lineage_template: sample_lineage(
                ObserverExecutionTier::ExternalCloudApi,
                "span-02-2026-12",
            ),
            capabilities: ProviderCapabilities::respan_span02(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::Auto,
            default_reasoning_budget_ms: None,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            use_assets_mode: false,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        assert!(matches!(
            SystemOneObserver::new(bad_cfg.clone()),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // span-02 rejects image frame attachments with CapabilityUnsupported!
        let mut span02_cfg = bad_cfg;
        span02_cfg.auth_mode = SystemOneAuthMode::bearer_empty();
        let mut span02 = SystemOneObserver::new(span02_cfg.clone())?;
        span02.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let synth = build_synthetic_probe_frame_280x280()?;
        let sensor = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID)?;
        let img_req = build_probe_request(
            sensor.clone(),
            build_probe_noul_contract("qc:img:v1")?,
            vec![synth.clone()],
            None,
            None,
            1,
        )?;
        assert!(matches!(
            span02.evaluate(&img_req, &|| false),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));

        // jev-* rejects Number with image assets when supports_number_with_assets == false!
        let mut jev_cfg = span02_cfg;
        jev_cfg.capabilities = ProviderCapabilities::respan_jev();
        jev_cfg.use_assets_mode = true;
        jev_cfg.supports_number_with_assets = false;
        let mut jev = SystemOneObserver::new(jev_cfg)?;
        jev.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;
        let num_req = build_probe_request(
            sensor.clone(),
            build_probe_number_contract()?,
            vec![synth],
            None,
            None,
            1,
        )?;
        assert!(matches!(
            jev.evaluate(&num_req, &|| false),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));

        // Lease > 900s rejected fail-closed with LeaseExpired!
        let over_ttl = TimestampNs(fixture.now_unix_ns.0 + i128::from(MAX_SECRET_LEASE_TTL_NS) + 1);
        assert!(matches!(
            SystemOneBearerLease::new(
                Zeroizing::new(CANARY_KEY.to_owned()),
                1,
                fixture.now_unix_ns,
                over_ttl
            ),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Generation rotation fences cached lease immediately!
        jev.rotate_secret_generation(99);
        let text_req = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:txt:v1")?,
            Vec::new(),
            Some(r#"{"ok":true}"#.to_owned()),
            None,
            2,
        )?;
        assert!(matches!(
            jev.evaluate(&text_req, &|| false),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Unpinned alias rejected unless unpinned_lab_alias == true.
        let bad_alias = sample_lineage(ObserverExecutionTier::ExternalCloudApi, "jev-preview");
        assert!(bad_alias.validate().is_err());

        // Ephemeral customer_id validation & opt-in serialization (never credential_override).
        let mut opt = RespanPrivacyOptOut {
            allow_provider_logging: false,
            ephemeral_epoch_customer_id: Some("short".to_owned()),
            contractual_zdr: false,
        };
        assert!(opt.validate().is_err());
        opt.ephemeral_epoch_customer_id = Some("ep:a1b2c3d4e5f6".to_owned());
        let encoded = opt
            .encode_json_if_applicable(true)?
            .ok_or("expected encoded respan_params")?;
        assert_eq!(
            encoded,
            r#"{"disable_log":true,"cache_enabled":false,"customer_identifier":"ep:a1b2c3d4e5f6"}"#
        );
        assert_eq!(opt.encode_json_if_applicable(false)?, None);
        Ok(())
    }

    #[test]
    fn loopback_tls_quarantine_and_probe_and_redirect_never_leak_canary() -> TestResult {
        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::cloud_default();
        let endpoint = policy.validate_endpoint(&format!(
            "https://gateway.respan.ai:{}/api/v1/systemone",
            addr.port()
        ))?;
        let cfg = SystemOneConfig {
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID.to_owned(),
            is_respan_gateway: true,
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
                .with_loopback_test_addr(addr),
            auth_mode: SystemOneAuthMode::bearer_empty(),
            lineage_template: sample_lineage(ObserverExecutionTier::ExternalCloudApi, "jev-1.14.0"),
            capabilities: ProviderCapabilities::respan_jev(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::Auto,
            default_reasoning_budget_ms: None,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            use_assets_mode: true,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        let mut observer = SystemOneObserver::new(cfg)?;
        observer.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;

        // Offline probe executes zero network I/O and never leaks canary.
        let offline = observer.probe_capabilities(false, &|| false)?;
        assert!(!offline.live_probed);
        assert!(!format!("{offline:?}").contains(CANARY_KEY));

        let sensor = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID)?;
        let text_req = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:err:v1")?,
            Vec::new(),
            Some(r#"{"check":1}"#.to_owned()),
            None,
            1,
        )?;

        let err_401_byok = br#"{"error":{"code":"invalid_api_key","message":"upstream rejected"}}"#;
        let err_403_echo = format!(
            r#"{{"error":{{"code":"forbidden","message":"bad respan key {CANARY_KEY}"}}}}"#
        );
        let ok_probe = br#"{"model":"jev-1.14.0","answers":{"q_probe_noul":{"yes":0.9,"no":0.1}},"usage":{"input_tokens":50,"output_tokens":0}}"#;
        let bad_400_img = br#"{"detail":"images rejected in this test profile"}"#;

        let res: Result<(), String> = std::thread::scope(|s| {
            let handle = s.spawn(|| {
                serve_loopback_tls_requests(
                    &listener,
                    &fixture,
                    Some(b"http/1.1"),
                    2,
                    5,
                    |conn_idx, req_idx, _| {
                        match (conn_idx, req_idx) {
                            // 1: 401 BYOK -> must NOT quarantine Respan key
                            (0, 0) => (
                                format!(
                                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{}",
                                    err_401_byok.len(),
                                    std::str::from_utf8(err_401_byok).unwrap_or("")
                                )
                                .into_bytes(),
                                false,
                            ),
                            // 2: live probe text-only -> 200 OK
                            (0, 1) => (
                                format!(
                                    "HTTP/1.1 200 OK\r\nx-respan-log-id: probe-log-1\r\nContent-Length: {}\r\n\r\n{}",
                                    ok_probe.len(),
                                    std::str::from_utf8(ok_probe).unwrap_or("")
                                )
                                .into_bytes(),
                                false,
                            ),
                            // 3: live probe image -> 400 CapabilityUnsupported -> recorded as Some(false)
                            (0, 2) => (
                                format!(
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{}",
                                    bad_400_img.len(),
                                    std::str::from_utf8(bad_400_img).unwrap_or("")
                                )
                                .into_bytes(),
                                false,
                            ),
                            // 4: 302 redirect -> EgressDenied (drops connection!)
                            (0, 3) => (
                                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\n\r\n"
                                    .to_vec(),
                                true,
                            ),
                            // 5: 403 GatewayError echoing canary -> AuthRejected + quarantine + canary scrubbed!
                            _ => (
                                format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{err_403_echo}",
                                    err_403_echo.len()
                                )
                                .into_bytes(),
                                true,
                            ),
                        }
                    },
                )
            });

            let mut entropy = LabEntropy::from_seed([0x77; 32]);
            let r1 = observer.evaluate_with_entropy(&text_req, &|| false, &mut entropy);
            assert!(matches!(
                r1,
                Err(ObserverTransportError::UpstreamAuthRejected { .. })
            ));
            assert!(!observer.key_quarantined());

            let probe = observer
                .probe_capabilities_with_entropy(true, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            assert!(probe.live_probed);
            assert_eq!(probe.resolved_model.as_deref(), Some("jev-1.14.0"));
            assert_eq!(probe.tls_alpn.as_deref(), Some("http/1.1"));
            assert_eq!(probe.supports_images_observed, Some(false));
            assert_eq!(probe.supports_reasoning_budget_observed, Some(true));
            assert_eq!(probe.respan_log_id.as_deref(), Some("probe-log-1"));
            assert!(!probe.key_quarantined);
            assert!(!format!("{probe:?}").contains(CANARY_KEY));

            let r_redir = observer.evaluate_with_entropy(&text_req, &|| false, &mut entropy);
            assert!(matches!(
                r_redir,
                Err(ObserverTransportError::EgressDenied { .. })
            ));
            assert!(!observer.key_quarantined());

            let r_403 = observer.evaluate_with_entropy(&text_req, &|| false, &mut entropy);
            assert!(matches!(
                r_403,
                Err(ObserverTransportError::AuthRejected { .. })
            ));
            assert!(observer.key_quarantined());
            if let Err(err) = r_403 {
                assert!(!err.to_string().contains(CANARY_KEY));
                assert!(!format!("{err:?}").contains(CANARY_KEY));
            }
            // Subsequent evaluate refuses locally while quarantined (zero extra socket call).
            let r_blocked = observer.evaluate_with_entropy(&text_req, &|| false, &mut entropy);
            assert!(matches!(
                r_blocked,
                Err(ObserverTransportError::AuthRejected { .. })
            ));

            let _ = handle
                .join()
                .map_err(|_| "server thread panicked".to_owned())??;
            Ok(())
        });
        res.map_err(io::Error::other)?;
        Ok(())
    }

    #[test]
    fn synthetic_probe_frame_is_280x280_metadata_free_jpeg() -> TestResult {
        let frame = build_synthetic_probe_frame_280x280()?;
        assert_eq!(frame.width(), 280);
        assert_eq!(frame.height(), 280);
        assert!(frame.encoded_byte_len() > 100);
        assert_no_metadata_markers(frame.as_redacted_jpeg_for_preview())?;
        assert!(frame.receipt().masked_area_ppm > 0);
        Ok(())
    }

    #[test]
    fn direct_401_quarantines_key_and_tainted_number_and_abstention_preserve_epistemics()
    -> TestResult {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;

        let policy = ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let endpoint =
            policy.validate_endpoint(&format!("http://127.0.0.1:{}/v1/systemone", addr.port()))?;
        let cfg = SystemOneConfig {
            driver_id: SYSTEMONE_LAN_DRIVER_ID.to_owned(),
            is_respan_gateway: false,
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::default(),
            auth_mode: SystemOneAuthMode::bearer_empty(),
            lineage_template: sample_lineage(
                ObserverExecutionTier::OwnerHostedLanSidecar,
                "span-02-local-v1",
            ),
            capabilities: ProviderCapabilities::lan_span02_sidecar(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::On,
            default_reasoning_budget_ms: None,
            max_inflight_requests: 1,
            cold_start_timeout_ms: DEFAULT_LAN_COLD_START_TIMEOUT_MS,
            use_assets_mode: false,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: TEST_TLS_NOW_UNIX_NS,
        };
        let mut observer = SystemOneObserver::new(cfg)?;
        observer.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;

        let sensor = SensorId::parse("sensor:porch-direct")?;
        let num_req = build_probe_request(
            sensor.clone(),
            build_probe_number_contract()?,
            Vec::new(),
            Some(r#"{"counts":"unclear"}"#.to_owned()),
            None,
            1,
        )?;
        let noul_req = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:abs:v1")?,
            Vec::new(),
            Some(r#"{"occluded":true}"#.to_owned()),
            None,
            2,
        )?;

        let tainted_body = r#"{"model":"span-02-local-v1","answers":{"q_probe_num":{"value":"approx three"}},"usage":{"input_tokens":10,"output_tokens":3}}"#;
        let abstain_body = r#"{"model":"span-02-local-v1","answers":{"q_probe_noul":{"abstained":true,"reason_code":"scene_occluded"}},"usage":{"input_tokens":10,"output_tokens":0}}"#;
        let err_401_body = format!(
            r#"{{"error":{{"code":"invalid_api_key","message":"rejected Bearer {CANARY_KEY}"}}}}"#
        );

        let res: Result<(ObserverBeatReceipt, ObserverBeatReceipt), String> = std::thread::scope(
            |s| {
                let handle = s.spawn(|| {
                    serve_loopback_plain_requests(&listener, 1, 3, |_, idx, _| match idx {
                        0 => (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{tainted_body}",
                                tainted_body.len()
                            )
                            .into_bytes(),
                            false,
                        ),
                        1 => (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{abstain_body}",
                                abstain_body.len()
                            )
                            .into_bytes(),
                            false,
                        ),
                        _ => (
                            format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{err_401_body}",
                                err_401_body.len()
                            )
                            .into_bytes(),
                            true,
                        ),
                    })
                });

                let rec_tainted = observer
                    .evaluate(&num_req, &|| false)
                    .map_err(|e| e.to_string())?;
                let rec_abstain = observer
                    .evaluate(&noul_req, &|| false)
                    .map_err(|e| e.to_string())?;
                let err_401 = observer.evaluate(&noul_req, &|| false);
                assert!(matches!(
                    err_401,
                    Err(ObserverTransportError::AuthRejected { .. })
                ));
                assert!(observer.key_quarantined());
                if let Err(err) = err_401 {
                    assert!(!err.to_string().contains(CANARY_KEY));
                }
                let _ = handle
                    .join()
                    .map_err(|_| "server thread panicked".to_owned())??;
                Ok((rec_tainted, rec_abstain))
            },
        );

        let (rec_tainted, rec_abstain) = res.map_err(io::Error::other)?;
        assert_eq!(rec_tainted.knowledge_state, KnowledgeState::Indeterminate);
        assert!(matches!(
            rec_tainted.answers[0].value,
            ObserverAnswerValue::Number {
                value_milli: None,
                tainted: true,
                ..
            }
        ));
        assert_eq!(rec_tainted.answers[0].value.display_safe_raw_text(), None);

        assert_eq!(rec_abstain.knowledge_state, KnowledgeState::Unknown);
        assert_eq!(
            rec_abstain.answers[0].value,
            ObserverAnswerValue::Abstained {
                reason_code: "scene_occluded".to_owned(),
            }
        );

        // Verify clearing the bearer token keeps Debug secret-free and removes active token.
        observer.clear_bearer_token();
        assert!(!format!("{observer:?}").contains(CANARY_KEY));
        Ok(())
    }

    #[test]
    fn pass7_reasoning_override_config_guards_errors_leases_answers_and_log_id() -> TestResult {
        use std::net::SocketAddr;

        let fixture = LoopbackTlsFixture::for_dns_names(&["gateway.respan.ai"]);
        let cloud_policy = ObserverDnsPolicy::cloud_default();
        let cloud_ep =
            cloud_policy.validate_endpoint("https://gateway.respan.ai/api/v1/systemone")?;
        let lan_policy =
            ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let lan_ep = lan_policy.validate_endpoint("http://127.0.0.1:18080/v1/systemone")?;

        let base_cloud_cfg = SystemOneConfig {
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID.to_owned(),
            is_respan_gateway: true,
            endpoint: cloud_ep.clone(),
            dns_policy: cloud_policy,
            http_config: HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone()),
            auth_mode: SystemOneAuthMode::bearer_empty(),
            lineage_template: sample_lineage(ObserverExecutionTier::ExternalCloudApi, "jev-1.14.0"),
            capabilities: ProviderCapabilities::respan_jev(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::Auto,
            default_reasoning_budget_ms: None,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            use_assets_mode: true,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_ZERO_PROVIDER_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };

        // Driver-to-tier binding, is_respan_gateway header gate, and supports_number_with_assets sync.
        let mut wrong_lan_tier = base_cloud_cfg.clone();
        wrong_lan_tier.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
        wrong_lan_tier.is_respan_gateway = false;
        wrong_lan_tier.capabilities.supports_disable_log_header = false;
        assert!(matches!(
            wrong_lan_tier.validate(),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        let wrong_respan_tier = SystemOneConfig {
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID.to_owned(),
            is_respan_gateway: false,
            endpoint: lan_ep,
            dns_policy: lan_policy,
            http_config: HttpPoolConfig::default(),
            auth_mode: SystemOneAuthMode::NoneLocalLan,
            lineage_template: sample_lineage(
                ObserverExecutionTier::OwnerHostedLanSidecar,
                "span-02-local-v1",
            ),
            capabilities: ProviderCapabilities::lan_span02_sidecar(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::Auto,
            default_reasoning_budget_ms: None,
            max_inflight_requests: 1,
            cold_start_timeout_ms: 10_000,
            use_assets_mode: false,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: fixture.now_unix_ns,
        };
        assert!(matches!(
            wrong_respan_tier.validate(),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        let mut bad_opt_out = base_cloud_cfg.clone();
        bad_opt_out.is_respan_gateway = false;
        assert!(matches!(
            bad_opt_out.validate(),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        let mut split_brain = base_cloud_cfg.clone();
        split_brain.supports_number_with_assets = true;
        assert!(matches!(
            split_brain.validate(),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // Honest provider_retention_contract when opt-out was NOT emitted on the wire.
        let opt = RespanPrivacyOptOut::default();
        assert_eq!(
            opt.retention_class(ObserverExecutionTier::ExternalCloudApi, false),
            ProviderRetentionClass::ExternalLoggingEnabled
        );
        assert_eq!(
            opt.retention_class(ObserverExecutionTier::ExternalCloudApi, true),
            ProviderRetentionClass::ExternalOptOutRequestedNoZdr
        );

        // Per-request ObserverReasoningMode override vs config default fallback.
        let mut obs = SystemOneObserver::new(base_cloud_cfg.clone())?;
        let sensor = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID)?;
        let mut req = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:reason:v1")?,
            Vec::new(),
            Some(r#"{"k":1}"#.to_owned()),
            None,
            1,
        )?;
        for (override_mode, expected) in [
            (None, "auto"),
            (Some(ObserverReasoningMode::On), "on"),
            (Some(ObserverReasoningMode::Off), "off"),
            (Some(ObserverReasoningMode::Auto), "auto"),
        ] {
            req.reasoning_mode = override_mode;
            let (_, wire) = obs.build_request_wire(&req, None)?;
            let doc = parse_json_bounded(&wire, 64 * 1024)?;
            assert_eq!(
                doc.get("reasoning")
                    .and_then(|r| r.get("mode"))
                    .and_then(JsonVal::as_str),
                Some(expected)
            );
        }

        // check_lan_health refuses non-LAN driver_id before any network I/O.
        assert!(matches!(
            obs.check_lan_health(&|| false),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // Dual-shape error extraction fallbacks, 5xx -> retryable ServerError, and padded non-JSON scrub.
        let top_detail = classify_systemone_http_error(
            401,
            br#"{"code":"activation_required","detail":"please activate"}"#,
            None,
            true,
        );
        assert!(matches!(
            top_detail.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        let arr_detail = classify_systemone_http_error(
            400,
            br#"{"code":"bad_schema","detail":[{"message":"field missing"}]}"#,
            None,
            true,
        );
        assert!(arr_detail.error.to_string().contains("field missing"));
        let flat_err = classify_systemone_http_error(
            401,
            br#"{"code":"activation_required","message":"top level"}"#,
            None,
            true,
        );
        assert!(matches!(
            flat_err.error,
            ObserverTransportError::CreditsExhausted { .. }
        ));
        let c503 = classify_systemone_http_error(503, br#"{"detail":"overloaded"}"#, None, true);
        assert!(matches!(
            c503.error,
            ObserverTransportError::ServerError { status: 503, .. }
        ));
        assert!(c503.error.is_retryable());
        assert_eq!(
            c503.error.knowledge_state(),
            Some(KnowledgeState::Indeterminate)
        );
        assert_eq!(c503.error_code, "observer_server_error");

        let padded_body = format!("{}{CANARY_KEY}", " \n\t".repeat(500));
        let c500_padded = classify_systemone_http_error_with_secret(
            500,
            padded_body.as_bytes(),
            None,
            true,
            Some(CANARY_KEY),
        );
        assert!(!c500_padded.error.to_string().contains(CANARY_KEY));

        // Monotonic clock high-water mark, strict generation advancement, and quarantine safety.
        let t0 = fixture.now_unix_ns;
        let lease1 = SystemOneBearerLease::new(
            Zeroizing::new(CANARY_KEY.to_owned()),
            2,
            t0,
            TimestampNs(t0.0 + 60_000_000_000),
        )?;
        obs.set_bearer_lease(lease1.clone())?;
        // Same generation rejected while occupied.
        assert!(matches!(
            obs.set_bearer_lease(lease1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        // Stepping forward expires the lease; stepping backward cannot resurrect it.
        obs.set_clock_unix_ns(TimestampNs(t0.0 + 120_000_000_000));
        obs.set_clock_unix_ns(t0);
        assert!(obs.current_unix_ns().0 >= t0.0 + 120_000_000_000);
        let now_after = obs.current_unix_ns();
        assert!(matches!(
            obs.build_auth_headers(now_after),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        // Quarantined key rejects same generation and expired newer lease; accepts valid newer lease.
        obs.quarantine_active_credential();
        let expired_gen3 = SystemOneBearerLease::new(
            Zeroizing::new("TEST-NEW-KEY-GEN3".to_owned()),
            3,
            t0,
            TimestampNs(t0.0 + 10_000_000_000),
        )?;
        assert!(matches!(
            obs.set_bearer_lease(expired_gen3),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(obs.key_quarantined());
        let valid_gen3 = SystemOneBearerLease::new(
            Zeroizing::new("TEST-NEW-KEY-GEN3".to_owned()),
            3,
            now_after,
            TimestampNs(now_after.0 + 60_000_000_000),
        )?;
        obs.set_bearer_lease(valid_gen3)?;
        assert!(!obs.key_quarantined());
        // Generation rotation ignores regression.
        obs.rotate_secret_generation(1);
        assert!(obs.build_auth_headers(obs.current_unix_ns()).is_ok());

        // u64::MAX generation overflow fails closed with InvalidInput.
        let mut max_gen_cfg = base_cloud_cfg.clone();
        max_gen_cfg.auth_mode = SystemOneAuthMode::BearerVaultLease {
            lease: None,
            current_generation: u64::MAX,
        };
        let mut max_gen_obs = SystemOneObserver::new(max_gen_cfg)?;
        assert!(matches!(
            max_gen_obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned())),
            Err(ObserverTransportError::InvalidInput { .. })
        ));

        // x-respan-log-id overwrites cleanly on headerless response and rejects echoed secret.
        let dummy_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let make_resp = |hdrs: Vec<(String, String)>| HttpResponse {
            status: 200,
            headers: hdrs,
            body: Vec::new(),
            peer_addr: dummy_peer,
            reused_connection: false,
            negotiated_alpn: None,
        };
        assert_eq!(
            obs.capture_respan_log_id(
                &make_resp(vec![("x-respan-log-id".to_owned(), "log-1".to_owned())]),
                Some(CANARY_KEY),
            )
            .as_deref(),
            Some("log-1")
        );
        assert_eq!(
            obs.capture_respan_log_id(&make_resp(Vec::new()), Some(CANARY_KEY)),
            None
        );
        assert_eq!(obs.last_log_id(), None);
        assert_eq!(
            obs.capture_respan_log_id(
                &make_resp(vec![(
                    "x-respan-log-id".to_owned(),
                    format!("prefix-{CANARY_KEY}-suffix"),
                )]),
                Some(CANARY_KEY),
            ),
            None
        );

        // Number tainting & value/raw_text consistency.
        let num_q = &build_probe_number_contract()?.questions[0];
        let null_spoof = parse_json_bounded(br#"{"value":null,"raw_text":"42"}"#, 256)?;
        assert_eq!(
            parse_question_answer(num_q, &null_spoof)?,
            ObserverAnswerValue::Number {
                value_milli: None,
                raw_text: "null".to_owned(),
                tainted: true,
                confidence_ppm: None,
            }
        );
        let str_spoof = parse_json_bounded(br#"{"value":"approx 3","raw_text":"3"}"#, 256)?;
        assert_eq!(
            parse_question_answer(num_q, &str_spoof)?,
            ObserverAnswerValue::Number {
                value_milli: None,
                raw_text: "approx 3".to_owned(),
                tainted: true,
                confidence_ppm: None,
            }
        );
        let mismatch = parse_json_bounded(br#"{"value":2.5,"raw_text":"9.9"}"#, 256)?;
        assert!(matches!(
            parse_question_answer(num_q, &mismatch),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        let matching = parse_json_bounded(br#"{"value":2.5,"raw_text":"2.50"}"#, 256)?;
        assert_eq!(
            parse_question_answer(num_q, &matching)?,
            ObserverAnswerValue::Number {
                value_milli: Some(2_500),
                raw_text: "2.50".to_owned(),
                tainted: false,
                confidence_ppm: None,
            }
        );
        let tainted_rt = parse_json_bounded(br#"{"value":2.5,"raw_text":"about 2.5"}"#, 256)?;
        assert_eq!(
            parse_question_answer(num_q, &tainted_rt)?,
            ObserverAnswerValue::Number {
                value_milli: Some(2_500),
                raw_text: "about 2.5".to_owned(),
                tainted: true,
                confidence_ppm: None,
            }
        );

        // Array-wide Box2d scale detection.
        let box_q = &build_probe_box_contract()?.questions[0];
        let uniform_permille = parse_json_bounded(
            br#"{"boxes":[{"left":0,"top":0,"right":1,"bottom":1},{"left":100,"top":200,"right":600,"bottom":800}]}"#,
            512,
        )?;
        assert_eq!(
            parse_question_answer(box_q, &uniform_permille)?,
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
                        right_ppm: 600_000,
                        bottom_ppm: 800_000,
                        confidence_ppm: None,
                        label: None,
                    },
                ],
            }
        );
        let mixed_scale = parse_json_bounded(
            br#"{"boxes":[{"left":0.1,"top":0.2,"right":0.5,"bottom":0.6},{"left":100,"top":200,"right":600,"bottom":800}]}"#,
            512,
        )?;
        assert!(matches!(
            parse_question_answer(box_q, &mixed_scale),
            Err(ObserverTransportError::ProtocolError { .. })
        ));

        // Probe rejects answerless 200 OK and skips 280x280 image probe outside edge range.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let mut probe_cfg = base_cloud_cfg;
        probe_cfg.endpoint = cloud_policy.validate_endpoint(&format!(
            "https://gateway.respan.ai:{}/api/v1/systemone",
            addr.port()
        ))?;
        probe_cfg.http_config = HttpPoolConfig::with_tls_trust(fixture.trust_policy.clone())
            .with_loopback_test_addr(addr);
        probe_cfg.use_assets_mode = false;
        probe_cfg.capabilities.min_image_edge_px = 512;
        let mut probe_obs = SystemOneObserver::new(probe_cfg)?;
        probe_obs.set_bearer_token(Zeroizing::new(CANARY_KEY.to_owned()))?;

        let probe_res: Result<SystemOneProbeReport, String> = std::thread::scope(|s| {
            let handle = s.spawn(|| {
                serve_loopback_tls_requests(&listener, &fixture, Some(b"http/1.1"), 1, 2, |_, idx, _| {
                    let body = if idx == 0 {
                        r#"{"model":"jev-1.14.0"}"#
                    } else {
                        r#"{"model":"jev-1.14.0","answers":{"q_probe_noul":{"yes":0.8,"no":0.2}}}"#
                    };
                    (
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes(),
                        idx == 1,
                    )
                })
            });
            let mut entropy = LabEntropy::from_seed([0x55; 32]);
            let missing_ans =
                probe_obs.probe_capabilities_with_entropy(true, &|| false, &mut entropy);
            assert!(matches!(
                missing_ans,
                Err(ObserverTransportError::ProtocolError { .. })
            ));
            let report = probe_obs
                .probe_capabilities_with_entropy(true, &|| false, &mut entropy)
                .map_err(|e| e.to_string())?;
            let _ = handle
                .join()
                .map_err(|_| "probe server thread panicked".to_owned())??;
            Ok(report)
        });
        let report = probe_res.map_err(io::Error::other)?;
        assert_eq!(report.supports_images_observed, None);
        assert_eq!(report.supports_assets_observed, None);
        assert_eq!(report.supports_reasoning_budget_observed, Some(true));
        Ok(())
    }

    #[test]
    fn pass8_redaction_rotation_budget_and_contract_regressions() -> TestResult {
        let canary = "secret_canary_value_99";
        let body_1033 = format!("x{}{canary}", "\n".repeat(1010));
        assert_eq!(body_1033.len(), 1033);
        let c_1033 = classify_systemone_http_error_with_secret(
            500,
            body_1033.as_bytes(),
            None,
            true,
            Some(canary),
        );
        assert!(!c_1033.error.to_string().contains("secret_canary"));

        let body_65542 = format!("{}{canary}", " ".repeat(65_520));
        assert_eq!(body_65542.len(), 65_542);
        let c_65542 = classify_systemone_http_error_with_secret(
            500,
            body_65542.as_bytes(),
            None,
            true,
            Some(canary),
        );
        assert!(!c_65542.error.to_string().contains("secret_canary"));

        // FastAPI array detail containing only `code` surfaces that code.
        let (arr_code, arr_msg, arr_trunc) =
            extract_dual_shape_error_fields(br#"{"detail":[{"code":"activation_required"}]}"#);
        assert_eq!(arr_code.as_deref(), Some("activation_required"));
        assert_eq!(arr_msg.as_str(), "activation_required");
        assert!(!arr_trunc);

        // Two-step rotation: unquarantined and quarantined recovery plus replay rejection.
        let policy = ObserverDnsPolicy::lan_sidecar_default().with_insecure_loopback_sidecar(true);
        let endpoint = policy.validate_endpoint("http://127.0.0.1:18081/v1/systemone")?;
        let t0 = TEST_TLS_NOW_UNIX_NS;
        let exp = TimestampNs(t0.0 + 60_000_000_000);
        let cfg = SystemOneConfig {
            driver_id: SYSTEMONE_LAN_DRIVER_ID.to_owned(),
            is_respan_gateway: false,
            endpoint,
            dns_policy: policy,
            http_config: HttpPoolConfig::default(),
            auth_mode: SystemOneAuthMode::BearerVaultLease {
                lease: Some(SystemOneBearerLease::new(
                    Zeroizing::new("TEST-SYS1-G1".to_owned()),
                    1,
                    t0,
                    exp,
                )?),
                current_generation: 1,
            },
            lineage_template: sample_lineage(
                ObserverExecutionTier::OwnerHostedLanSidecar,
                "span-02-local-v1",
            ),
            capabilities: ProviderCapabilities::lan_span02_sidecar(),
            privacy_opt_out: RespanPrivacyOptOut::default(),
            reasoning_mode: SystemOneReasoningMode::On,
            default_reasoning_budget_ms: Some(99_999),
            max_inflight_requests: 1,
            cold_start_timeout_ms: DEFAULT_LAN_COLD_START_TIMEOUT_MS,
            use_assets_mode: false,
            supports_number_with_assets: false,
            retention_policy_id: DEFAULT_LAN_RETENTION_POLICY_ID.to_owned(),
            rate_card: RateCard::FreeLocal,
            clock_unix_ns: t0,
        };
        let lease_g1 =
            SystemOneBearerLease::new(Zeroizing::new("TEST-SYS1-G1".to_owned()), 1, t0, exp)?;
        let lease_g2 =
            SystemOneBearerLease::new(Zeroizing::new("TEST-SYS1-G2".to_owned()), 2, t0, exp)?;

        // (a) Unquarantined gen-1 -> rotate(2) -> set_bearer_lease(gen-2) succeeds.
        let mut unq = SystemOneObserver::new(cfg.clone())?;
        unq.rotate_secret_generation(2);
        unq.set_bearer_lease(lease_g2.clone())?;
        assert!(!unq.key_quarantined());

        // (b) Quarantined at gen-1 -> rotate(2) -> stays quarantined, rejects gen-1, accepts gen-2.
        let mut qobs = SystemOneObserver::new(cfg.clone())?;
        qobs.quarantine_active_credential();
        qobs.rotate_secret_generation(2);
        assert!(qobs.key_quarantined());
        assert!(matches!(
            qobs.set_bearer_lease(lease_g1),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));
        assert!(qobs.key_quarantined());
        qobs.set_bearer_lease(lease_g2.clone())?;
        assert!(!qobs.key_quarantined());

        // Replay of gen-2 after clear_bearer_token() stays rejected.
        qobs.clear_bearer_token();
        assert!(matches!(
            qobs.set_bearer_lease(lease_g2),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // Missing monotonic lease deadline fails closed.
        let mut no_deadline = SystemOneObserver::new(cfg.clone())?;
        no_deadline.lease_installed_deadline = None;
        assert!(matches!(
            no_deadline.build_auth_headers(t0),
            Err(ObserverTransportError::LeaseExpired { .. })
        ));

        // [B-H5] max_reasoning_budget_ms validation and fail-closed refusal before HTTP I/O.
        assert!(matches!(
            SystemOneObserver::new(cfg.clone())?.with_max_reasoning_budget_ms(0),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        assert!(matches!(
            SystemOneObserver::new(cfg.clone())?
                .with_max_reasoning_budget_ms(MAX_SYSTEMONE_NON_DAEMON_BUDGET_MS + 1),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        let mut budget_obs = SystemOneObserver::new(cfg.clone())?;
        assert_eq!(
            budget_obs.max_reasoning_budget_ms(),
            DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS
        );
        let sensor = SensorId::parse(SYNTHETIC_PROBE_SENSOR_ID)?;
        let mut over_req = build_probe_request(
            sensor.clone(),
            build_probe_noul_contract("qc:budget:v1")?,
            Vec::new(),
            Some(r#"{"k":1}"#.to_owned()),
            Some(DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS + 1),
            1,
        )?;
        assert!(matches!(
            budget_obs.evaluate(&over_req, &|| false),
            Err(ObserverTransportError::CapabilityUnsupported { .. })
        ));
        assert_eq!(budget_obs.total_connections_opened(), 0);

        let raised_obs =
            SystemOneObserver::new(cfg.clone())?.with_max_reasoning_budget_ms(60_000)?;
        assert_eq!(raised_obs.max_reasoning_budget_ms(), 60_000);
        assert_eq!(
            raised_obs.resolve_effective_reasoning_budget(&over_req)?,
            Some(DEFAULT_SYSTEMONE_REALTIME_MAX_BUDGET_MS + 1)
        );

        // [A-M4] Effective mode "off" clears budget_ms on both resolution and wire JSON.
        over_req.reasoning_mode = Some(ObserverReasoningMode::Off);
        assert_eq!(
            budget_obs.resolve_effective_reasoning_budget(&over_req)?,
            None
        );
        let (_, wire_off) = budget_obs.build_request_wire(&over_req, Some(500))?;
        let wire_off_json = parse_json_bounded(&wire_off, 64 * 1024)?;
        assert_eq!(
            wire_off_json
                .get("reasoning")
                .and_then(|r| r.get("mode"))
                .and_then(JsonVal::as_str),
            Some("off")
        );
        assert!(
            wire_off_json
                .get("reasoning")
                .and_then(|r| r.get("budget_ms"))
                .is_none()
        );
        let mut off_cfg = cfg.clone();
        off_cfg.reasoning_mode = SystemOneReasoningMode::Off;
        assert_eq!(off_cfg.effective_reasoning_budget_ms(Some(500)), None);
        let off_obs = SystemOneObserver::new(off_cfg)?;
        let mut override_on = build_probe_request(
            sensor,
            build_probe_noul_contract("qc:budget-on:v1")?,
            Vec::new(),
            Some(r#"{"k":1}"#.to_owned()),
            Some(750),
            2,
        )?;
        override_on.reasoning_mode = Some(ObserverReasoningMode::On);
        assert_eq!(
            off_obs.resolve_effective_reasoning_budget(&override_on)?,
            Some(750)
        );

        // [A-M4] probe_capabilities overrides config Off -> Auto when probing reasoning budget.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let mut probe_off_cfg = cfg;
        probe_off_cfg.endpoint = probe_off_cfg
            .dns_policy
            .validate_endpoint(&format!("http://127.0.0.1:{}/v1/systemone", addr.port()))?;
        probe_off_cfg.reasoning_mode = SystemOneReasoningMode::Off;
        probe_off_cfg.capabilities.supports_images = false;
        let mut probe_off_obs = SystemOneObserver::new(probe_off_cfg)?;
        let captured_body: Result<Vec<u8>, String> = std::thread::scope(|s| {
            let h = s.spawn(|| {
                serve_loopback_plain_requests(&listener, 1, 1, |_, _, _| {
                    let body = r#"{"model":"span-02-local-v1","answers":{"q_probe_noul":{"yes":0.6,"no":0.4}}}"#;
                    (
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes(),
                        true,
                    )
                })
            });
            let rep = probe_off_obs
                .probe_capabilities(true, &|| false)
                .map_err(|e| e.to_string())?;
            assert_eq!(rep.supports_reasoning_budget_observed, Some(true));
            let reqs = h.join().map_err(|_| "server panicked".to_owned())??;
            Ok(reqs[0].body.clone())
        });
        let probe_json = parse_json_bounded(&captured_body.map_err(io::Error::other)?, 64 * 1024)?;
        assert_eq!(
            probe_json
                .get("reasoning")
                .and_then(|r| r.get("mode"))
                .and_then(JsonVal::as_str),
            Some("auto")
        );
        assert_eq!(
            probe_json
                .get("reasoning")
                .and_then(|r| r.get("budget_ms"))
                .and_then(JsonVal::as_u64),
            Some(250)
        );

        // [A-L11] Non-string, non-null abstention reason_code fails closed with ProtocolError.
        let noul_q = &build_probe_noul_contract("qc:abs-type:v1")?.questions[0];
        let bad_reason = parse_json_bounded(br#"{"abstained":true,"reason_code":42}"#, 256)?;
        assert!(matches!(
            parse_question_answer(noul_q, &bad_reason),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        Ok(())
    }
}
