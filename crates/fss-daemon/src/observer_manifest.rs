#![forbid(unsafe_code)]
//! Zero-Serde manifest parsing, validation, canonical encoding, file-permission checking, and
//! tightening-only hot-reload gating for streaming semantic observers (`SSO-10`).
//!
//! Semantic plane: `"authority"`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::path::Path;

use fss_core::json_input::Value;
use fss_core::semantic_observer::{ObserverExecutionTier, RateCard, is_unpinned_model_alias};
use fss_core::text_sanitize::is_forbidden_control_or_format;
use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, SensorId, validate_id};
use fss_vault::SecretId;

use crate::error::DaemonError;
use crate::manifest::reject_secret_in_endpoint;
use crate::manifest_parse::{
    opt_bool, opt_text, opt_u8, opt_u64, reject_forbidden_secret_keys, req_text,
};

/// Hard ceiling in milliseconds on any per-operation daemon semantic observer deadline (`15 s`).
pub const MAX_DAEMON_OBSERVER_DEADLINE_MS: u32 = 15_000;
/// Hard ceiling in milliseconds on any daemon anytime `reasoning_budget_ms` request (`15 s`).
pub const MAX_DAEMON_REASONING_BUDGET_MS: u32 = 15_000;
/// Default site-wide observer egress token-bucket rate in kilobits per second (`3_000 kbps`).
pub const DEFAULT_MAX_EGRESS_KBPS: u32 = 3_000;
/// Default percentage of each monetary cap reserved strictly for `high_loss` cameras (`20%`).
pub const DEFAULT_HIGH_LOSS_RESERVE_PCT: u8 = 20;
/// Default idle quiesce timeout in seconds before closing a burst observer session (`30 s`).
pub const DEFAULT_IDLE_QUIESCE_SECS: u32 = 30;
/// Lower bound in seconds for configured or adaptively decayed idle quiesce timeouts (`10 s`).
pub const MIN_IDLE_QUIESCE_SECS: u32 = 10;
/// Upper bound in seconds for configured idle quiesce timeouts (`300 s`).
pub const MAX_IDLE_QUIESCE_SECS: u32 = 300;
/// Default anti-flap minimum dwell duration in seconds before failing back to an earlier provider.
pub const DEFAULT_MIN_DWELL_FAILBACK_SECS: u64 = 120;
/// Default maximum source PTS discontinuity before clearing stateful pre-roll memory (`10 s`).
pub const DEFAULT_MAX_GAP_FOR_MEMORY_NS: i128 = 10_000_000_000;
/// Default target egress sampling cadence in milli-Hz (`1_000` = 1.0 FPS).
pub const DEFAULT_TARGET_FPS_MILLIHZ: u32 = 1_000;
/// Upper bound on target egress sampling cadence in milli-Hz (`10_000` = 10.0 FPS).
pub const MAX_TARGET_FPS_MILLIHZ: u32 = 10_000;
/// Default heartbeat sampling interval in milliseconds (`30 s`).
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 30_000;
/// Minimum heartbeat sampling interval in milliseconds (`100 ms`).
pub const MIN_HEARTBEAT_INTERVAL_MS: u64 = 100;
/// Default bounded pre-roll ring frame capacity (`8` frames).
pub const DEFAULT_PRE_ROLL_MAX_FRAMES: usize = 8;
/// Hard upper bound on bounded pre-roll ring frame capacity (`64` frames).
pub const MAX_PRE_ROLL_FRAMES: usize = 64;
/// Default per-frame pre-roll RGB byte allowance (`64 KiB`).
pub const DEFAULT_PRE_ROLL_FRAME_BUDGET_BYTES: usize = 64 * 1024;
/// Default per-operation provider deadline in milliseconds (`5 s`).
pub const DEFAULT_DAEMON_OBSERVER_DEADLINE_MS: u32 = 5_000;
/// Hard upper bound on declared observer provider records in one site manifest (`64`).
pub const MAX_OBSERVER_PROVIDERS: usize = 64;
/// Hard upper bound on declared observer watch contracts in one site manifest (`64`).
pub const MAX_OBSERVER_WATCH_CONTRACTS: usize = 64;
/// Hard upper bound on additional manifest mask digests attached to one watch contract (`64`).
pub const MAX_EXTRA_MASK_DIGESTS: usize = 64;
/// Hard upper bound on per-camera daily monetary cap overrides (`256`).
pub const MAX_PER_CAMERA_DAILY_CAPS: usize = 256;

const MAX_FIELD_IDENTIFIER_BYTES: usize = 128;
const MAX_CA_BUNDLE_PATH_BYTES: usize = 1_024;
const MINUTES_PER_DAY: u16 = 1_440;
const MIN_UTC_OFFSET_MINUTES: i16 = -720;
const MAX_UTC_OFFSET_MINUTES: i16 = 840;
const NS_PER_MINUTE: i128 = 60_i128 * 1_000_000_000;

// Internal framing tags intentionally avoid the registered `fss.*.vN` canonical-domain syntax.
const OBSERVER_CONFIG_CANONICAL_TAG: &str = "observer_site_config_v1";
const EXTRA_MASK_DIGESTS_TAG: &str = "fss-internal-observer-extra-mask-digests-v1";
const EMPTY_OSD_IGNORE_TAG: &str = "fss-internal-observer-osd-ignore-empty-v1";
const PROVIDER_PRICING_TAG: &str = "observer_provider_pricing_v1";

const PROVIDER_ALLOWED_KEYS: &[&str] = &[
    "provider_id",
    "driver_id",
    "endpoint",
    "model",
    "tier",
    "secret_ref",
    "tls_ca_bundle_path",
    "allow_provider_logging",
    "is_respan_gateway",
    "prefer_binary_ws",
    "deadline_ms",
    "reasoning_budget_ms",
    "revoked",
    "pricing",
];

const PRICING_ALLOWED_KEYS: &[&str] = &[
    "pricing_id",
    "valid_from_ns",
    "valid_until_ns",
    "rate_card",
];

const BUDGET_ALLOWED_KEYS: &[&str] = &[
    "session_cap_micro_usd",
    "daily_cap_micro_usd",
    "monthly_cap_micro_usd",
    "high_loss_reserve_pct",
    "per_camera_daily_caps_micro_usd",
    "max_egress_kbps",
];

const SCHEDULE_ALLOWED_KEYS: &[&str] = &[
    "window",
    "start_minute",
    "end_minute",
    "utc_offset_minutes",
];

const WATCH_CONTRACT_ALLOWED_KEYS: &[&str] = &[
    "contract_id",
    "sensor_id",
    "mode",
    "provider_chain",
    "allow_tier_escalation_to_cloud",
    "min_dwell_before_failback_secs",
    "target_fps_millihz",
    "heartbeat_interval_ms",
    "idle_quiesce_secs",
    "max_gap_for_memory_ns",
    "pre_roll_max_frames",
    "pre_roll_max_bytes",
    "pre_roll_frame_budget_bytes",
    "schedule",
    "extra_mask_digests",
    "osd_ignore_digest",
    "high_loss",
    "revoked",
    "rights_lease_expires_at_ns",
];

/// Closed operating-mode ladder ordered strictly by ascending egress exposure rank (`0..=4`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ObserverOperatingMode {
    /// No remote frames leave the host; strictly local execution (`rank = 0`, default).
    #[default]
    LocalOnly = 0,
    /// Remote observer engages only while an explicit operator investigation is active (`rank = 1`).
    InvestigationOnDemand = 1,
    /// Idle frames stay unencoded in the bounded pre-roll ring until motion/detection wakes burst egress (`rank = 2`).
    MotionTriggeredBurst = 2,
    /// Sends sparse frames spaced by `heartbeat_interval_ms` (`rank = 3`).
    HeartbeatSampled = 3,
    /// Streams frames continuously paced at `target_fps_millihz` (`rank = 4`).
    ContinuousAlwaysOn = 4,
}

impl ObserverOperatingMode {
    /// Returns the canonical lowercase snake_case schema string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::InvestigationOnDemand => "investigation_on_demand",
            Self::MotionTriggeredBurst => "motion_triggered_burst",
            Self::HeartbeatSampled => "heartbeat_sampled",
            Self::ContinuousAlwaysOn => "continuous_always_on",
        }
    }

    /// Parses a canonical lowercase snake_case operating mode, failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, DaemonError> {
        match raw {
            "local_only" => Ok(Self::LocalOnly),
            "investigation_on_demand" => Ok(Self::InvestigationOnDemand),
            "motion_triggered_burst" => Ok(Self::MotionTriggeredBurst),
            "heartbeat_sampled" => Ok(Self::HeartbeatSampled),
            "continuous_always_on" => Ok(Self::ContinuousAlwaysOn),
            other => Err(DaemonError::InvalidManifest {
                detail: format!("unknown observer operating mode `{other}`"),
            }),
        }
    }

    /// Returns the monotonic exposure rank (`0` = `LocalOnly` through `4` = `ContinuousAlwaysOn`).
    #[must_use]
    pub const fn exposure_rank(&self) -> u8 {
        *self as u8
    }
}

/// Recurring daily active wall-clock window in local fixed-offset minutes (`[start, end)`).
///
/// Overnight wrap-around windows where `start_minute > end_minute` (for example `22:00-06:00`) are
/// supported directly via Euclidean modulo arithmetic with zero floating-point math.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DailyScheduleWindow {
    /// Inclusive start minute since local midnight (`0..1440`).
    pub start_minute: u16,
    /// Exclusive end minute since local midnight (`0..1440`; must differ from `start_minute`).
    pub end_minute: u16,
    /// Fixed offset from UTC in minutes (`-720..=840`).
    pub utc_offset_minutes: i16,
}

impl DailyScheduleWindow {
    /// Parses a daily window formatted strictly as `"HH:MM-HH:MM"` with fixed `utc_offset_minutes`.
    pub fn parse(spec: &str, utc_offset_minutes: i16) -> Result<Self, DaemonError> {
        let Some((start_raw, end_raw)) = spec.split_once('-') else {
            return Err(DaemonError::InvalidManifest {
                detail: "schedule window must use `HH:MM-HH:MM` syntax".to_owned(),
            });
        };
        let window = Self {
            start_minute: parse_hhmm(start_raw)?,
            end_minute: parse_hhmm(end_raw)?,
            utc_offset_minutes,
        };
        window.validate()?;
        Ok(window)
    }

    /// Validates minute bounds, UTC offset range, and non-degenerate `start_minute != end_minute`.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.start_minute >= MINUTES_PER_DAY || self.end_minute >= MINUTES_PER_DAY {
            return Err(DaemonError::InvalidManifest {
                detail: "schedule start_minute and end_minute must be in 0..1440".to_owned(),
            });
        }
        if self.start_minute == self.end_minute {
            return Err(DaemonError::InvalidManifest {
                detail: "schedule start_minute and end_minute must differ; omit schedule for 24h windows"
                    .to_owned(),
            });
        }
        if !(MIN_UTC_OFFSET_MINUTES..=MAX_UTC_OFFSET_MINUTES).contains(&self.utc_offset_minutes) {
            return Err(DaemonError::InvalidManifest {
                detail: "schedule utc_offset_minutes must be within -720..=840".to_owned(),
            });
        }
        Ok(())
    }

    /// Returns `true` iff `now_ns` (Unix nanoseconds) falls inside this recurring daily window.
    ///
    /// Invalid windows fail closed (`false`).
    #[must_use]
    pub fn is_active_at_unix_ns(&self, now_ns: i128) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let total_minutes = now_ns.div_euclid(NS_PER_MINUTE);
        let local_minute = (total_minutes + i128::from(self.utc_offset_minutes))
            .rem_euclid(i128::from(MINUTES_PER_DAY));
        match u16::try_from(local_minute) {
            Ok(minute) => self.is_active_local_minute(minute),
            Err(_) => false,
        }
    }

    /// Returns `true` iff every UTC minute active in `self` is also active in `prior`.
    ///
    /// Invalid windows fail closed (`false`).
    #[must_use]
    pub fn is_narrower_or_equal(&self, prior: &Self) -> bool {
        if self.validate().is_err() || prior.validate().is_err() {
            return false;
        }
        if self == prior {
            return true;
        }
        (0..MINUTES_PER_DAY).all(|utc_minute| {
            !self.is_active_utc_minute(utc_minute) || prior.is_active_utc_minute(utc_minute)
        })
    }

    #[must_use]
    fn is_active_utc_minute(&self, utc_minute: u16) -> bool {
        let shifted = (i32::from(utc_minute) + i32::from(self.utc_offset_minutes))
            .rem_euclid(i32::from(MINUTES_PER_DAY));
        match u16::try_from(shifted) {
            Ok(local) => self.is_active_local_minute(local),
            Err(_) => false,
        }
    }

    #[must_use]
    const fn is_active_local_minute(&self, minute: u16) -> bool {
        if self.start_minute < self.end_minute {
            minute >= self.start_minute && minute < self.end_minute
        } else if self.start_minute > self.end_minute {
            minute >= self.start_minute || minute < self.end_minute
        } else {
            false
        }
    }
}

/// Operator-declared marginal request price, bound to the containing provider and a finite
/// validity interval. This identifies the supplied terms; it does not discover vendor prices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverProviderPricing {
    /// Stable identifier for the operator's dated pricing declaration.
    pub pricing_id: String,
    /// Inclusive UTC/host-clock lower bound in nanoseconds.
    pub valid_from_ns: u64,
    /// Exclusive UTC/host-clock upper bound in nanoseconds.
    pub valid_until_ns: u64,
    /// Exact one-frame request charge. Token, hourly and session-floor cards remain unsupported.
    pub rate_card: RateCard,
}

impl ObserverProviderPricing {
    /// Validates finite dates and a rate whose single-frame maximum is knowable before I/O.
    pub fn validate(&self, location: &str) -> Result<(), DaemonError> {
        validate_ascii_graphic(
            &self.pricing_id,
            MAX_FIELD_IDENTIFIER_BYTES,
            &format!("{location}.pricing_id"),
        )?;
        if self.valid_from_ns >= self.valid_until_ns {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location} requires valid_from_ns < valid_until_ns"),
            });
        }
        match self.rate_card {
            RateCard::FreeLocal
            | RateCard::PerFrame { min_billable_session_secs: 0, .. } => Ok(()),
            _ => Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.rate_card requires free_local or per_frame with a zero session minimum; token and hourly cards have no admitted request bound"
                ),
            }),
        }
    }

    /// Exact upper bound for the single-frame stateless request admitted by the live producer.
    pub fn request_cost_bound(&self, now_ns: i128) -> Result<u64, &'static str> {
        self.validate("observer pricing").map_err(|_| "observer_remote_price_invalid")?;
        if now_ns < i128::from(self.valid_from_ns) {
            return Err("observer_price_not_yet_valid");
        }
        if now_ns >= i128::from(self.valid_until_ns) {
            return Err("observer_price_expired");
        }
        match self.rate_card {
            RateCard::FreeLocal => Ok(0),
            RateCard::PerFrame { micro_usd_per_frame, min_billable_session_secs: 0 } => {
                Ok(micro_usd_per_frame)
            }
            _ => Err("observer_cost_bound_required"),
        }
    }

    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.pricing_id);
        encoder.u64(self.valid_from_ns);
        encoder.u64(self.valid_until_ns);
        self.rate_card.encode_canonical(encoder);
    }
}

/// Secret-free manifest declaration for one semantic observer provider backend.
#[derive(Clone, Eq, PartialEq)]
pub struct ObserverProviderEntry {
    /// Stable unique identifier referenced by watch contract `provider_chain`s.
    pub provider_id: String,
    /// Versioned transport driver identifier (for example `"respan.span03.ws.v1"`).
    pub driver_id: String,
    /// Endpoint URL/descriptor (validated free of inline userinfo and credential query params).
    pub endpoint: String,
    /// Pinned immutable model identifier (mutable aliases such as `latest` / `*-preview` refused).
    pub model: String,
    /// Execution boundary tier governing egress eligibility and provenance class.
    pub tier: ObserverExecutionTier,
    /// Optional opaque `fss-vault` scope/alias (never raw credential material; required for cloud).
    pub secret_ref: Option<String>,
    /// Optional filesystem path to an explicit PEM/DER CA trust bundle.
    pub tls_ca_bundle_path: Option<String>,
    /// Explicit opt-in permitting provider-side request logging (defaults to `false`).
    pub allow_provider_logging: bool,
    /// `true` iff `endpoint` targets a Respan gateway (`X-Data-Respan-Params` opt-out header).
    pub is_respan_gateway: bool,
    /// Prefer binary WebSocket video frames when supported by the backend (defaults to `true`).
    pub prefer_binary_ws: bool,
    /// Per-operation deadline in milliseconds (`1..=15_000`).
    pub deadline_ms: u32,
    /// Optional anytime reasoning budget cap in milliseconds (`0..=15_000`).
    pub reasoning_budget_ms: u32,
    /// Revocation tombstone; once `true`, hot reload refuses flipping back to `false`.
    pub revoked: bool,
    /// Optional dated operator price for an owner-hosted LAN provider. Missing means unpriced.
    pub pricing: Option<ObserverProviderPricing>,
}

impl fmt::Debug for ObserverProviderEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = sanitize_endpoint_for_debug(&self.endpoint);
        f.debug_struct("ObserverProviderEntry")
            .field("provider_id", &self.provider_id)
            .field("driver_id", &self.driver_id)
            .field("endpoint", &safe_endpoint)
            .field("model", &self.model)
            .field("tier", &self.tier)
            .field("has_secret_ref", &self.secret_ref.is_some())
            .field("has_tls_ca_bundle_path", &self.tls_ca_bundle_path.is_some())
            .field("allow_provider_logging", &self.allow_provider_logging)
            .field("is_respan_gateway", &self.is_respan_gateway)
            .field("prefer_binary_ws", &self.prefer_binary_ws)
            .field("deadline_ms", &self.deadline_ms)
            .field("reasoning_budget_ms", &self.reasoning_budget_ms)
            .field("revoked", &self.revoked)
            .field("pricing", &self.pricing)
            .finish()
    }
}

impl ObserverProviderEntry {
    /// Validates identifier hygiene, secret-free endpoint, Respan gateway tier/TLS binding,
    /// pinned model string, canonical vault `SecretId` `secret_ref` syntax (required for cloud
    /// providers), and hard deadline ceilings.
    pub fn validate(&self, location: &str) -> Result<(), DaemonError> {
        validate_id(&self.provider_id).map_err(|_| DaemonError::InvalidManifest {
            detail: format!("{location}.provider_id is invalid"),
        })?;
        validate_ascii_graphic(
            &self.driver_id,
            MAX_FIELD_IDENTIFIER_BYTES,
            &format!("{location}.driver_id"),
        )?;
        reject_secret_in_endpoint(&self.endpoint, &format!("{location}.endpoint"))?;
        if self.is_respan_gateway
            && (self.tier != ObserverExecutionTier::ExternalCloudApi
                || (!self.endpoint.starts_with("wss://") && !self.endpoint.starts_with("https://")))
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.is_respan_gateway requires tier `external_cloud_api` and a `wss://` or `https://` endpoint"
                ),
            });
        }
        validate_ascii_graphic(
            &self.model,
            MAX_FIELD_IDENTIFIER_BYTES,
            &format!("{location}.model"),
        )?;
        if is_unpinned_model_alias(&self.model) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.model refuses unpinned mutable alias; pin a concrete model generation"
                ),
            });
        }
        match &self.secret_ref {
            Some(secret_ref) => {
                let _ = SecretId::parse(secret_ref.as_str())?;
            }
            None if self.tier == ObserverExecutionTier::ExternalCloudApi => {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{location}.secret_ref is required for external_cloud_api providers"
                    ),
                });
            }
            None => {}
        }
        if let Some(ca_path) = &self.tls_ca_bundle_path
            && (ca_path.is_empty()
                || ca_path.len() > MAX_CA_BUNDLE_PATH_BYTES
                || ca_path
                    .chars()
                    .any(|ch| ch.is_control() || is_forbidden_control_or_format(ch)))
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.tls_ca_bundle_path must be a non-empty safe path"),
            });
        }
        if !(1..=MAX_DAEMON_OBSERVER_DEADLINE_MS).contains(&self.deadline_ms) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.deadline_ms must be in 1..={MAX_DAEMON_OBSERVER_DEADLINE_MS}"
                ),
            });
        }
        if let Some(pricing) = &self.pricing {
            if self.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.pricing is supported only for owner_hosted_lan_sidecar"),
                });
            }
            pricing.validate(&format!("{location}.pricing"))?;
        }
        if self.reasoning_budget_ms > MAX_DAEMON_REASONING_BUDGET_MS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.reasoning_budget_ms must be in 0..={MAX_DAEMON_REASONING_BUDGET_MS}"
                ),
            });
        }
        Ok(())
    }
}

/// Site-wide monetary caps (in integer micro-USD), high-loss reserve slice, and egress bitrate cap.
///
/// A monetary cap equal to `0` indicates no cap is configured on that pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverBudgetConfig {
    /// Maximum billable spend per session in micro-USD (`0` = uncapped).
    pub session_cap_micro_usd: u64,
    /// Maximum billable site-wide spend per UTC day in micro-USD (`0` = uncapped).
    pub daily_cap_micro_usd: u64,
    /// Maximum billable site-wide spend per UTC calendar month in micro-USD (`0` = uncapped).
    pub monthly_cap_micro_usd: u64,
    /// Percentage (`0..=100`, default `20`) of each monetary cap reserved for `high_loss` work.
    pub high_loss_reserve_pct: u8,
    /// Optional per-camera UTC daily cap overrides keyed by canonical sensor ID string.
    pub per_camera_daily_caps_micro_usd: BTreeMap<String, u64>,
    /// Site-wide egress token-bucket rate limit in kilobits per second (`>= 1`, default `3_000`).
    pub max_egress_kbps: u32,
}

impl Default for ObserverBudgetConfig {
    fn default() -> Self {
        Self {
            session_cap_micro_usd: 0,
            daily_cap_micro_usd: 0,
            monthly_cap_micro_usd: 0,
            high_loss_reserve_pct: DEFAULT_HIGH_LOSS_RESERVE_PCT,
            per_camera_daily_caps_micro_usd: BTreeMap::new(),
            max_egress_kbps: DEFAULT_MAX_EGRESS_KBPS,
        }
    }
}

impl ObserverBudgetConfig {
    /// Returns `true` when `monthly_cap_micro_usd > 0` and `30 * daily_cap > monthly_cap`.
    #[must_use]
    pub const fn daily_exceeds_monthly_warning(&self) -> bool {
        self.monthly_cap_micro_usd > 0
            && self.daily_cap_micro_usd.saturating_mul(30) > self.monthly_cap_micro_usd
    }

    /// Validates percentage, bandwidth floor, and per-camera cap map keys.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.high_loss_reserve_pct > 100 {
            return Err(DaemonError::InvalidManifest {
                detail: "observer_budget.high_loss_reserve_pct must be in 0..=100".to_owned(),
            });
        }
        if self.max_egress_kbps == 0 {
            return Err(DaemonError::InvalidManifest {
                detail: "observer_budget.max_egress_kbps must be >= 1".to_owned(),
            });
        }
        if self.per_camera_daily_caps_micro_usd.len() > MAX_PER_CAMERA_DAILY_CAPS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "observer_budget.per_camera_daily_caps_micro_usd exceeds maximum {MAX_PER_CAMERA_DAILY_CAPS}"
                ),
            });
        }
        for sensor_id in self.per_camera_daily_caps_micro_usd.keys() {
            SensorId::parse(sensor_id)?;
        }
        Ok(())
    }
}

/// Per-camera semantic observer watch contract declaring mode, failover chain, pacing, bounds,
/// optional recurring schedule, mask digests, high-loss priority, and footage-rights expiry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverWatchContractEntry {
    /// Stable unique contract identifier.
    pub contract_id: String,
    /// Canonical camera sensor identifier governed by this contract.
    pub sensor_id: String,
    /// Active operating mode (defaults to [`ObserverOperatingMode::LocalOnly`]).
    pub mode: ObserverOperatingMode,
    /// Ordered failover sequence of provider IDs referencing [`ObserverSiteConfig::providers`].
    pub provider_chain: Vec<String>,
    /// Explicit authorization to fail over from local/LAN providers into `ExternalCloudApi` (default `false`).
    pub allow_tier_escalation_to_cloud: bool,
    /// Minimum dwell duration in seconds before failing back to an earlier provider (default `120`).
    pub min_dwell_before_failback_secs: u64,
    /// Target egress sampling rate in milli-Hz (`1..=10_000`, default `1_000`).
    pub target_fps_millihz: u32,
    /// Minimum spacing in milliseconds for [`ObserverOperatingMode::HeartbeatSampled`] (`>= 100`).
    pub heartbeat_interval_ms: u64,
    /// Idle session quiesce window in seconds (`10..=300`, default `30`).
    pub idle_quiesce_secs: u32,
    /// Maximum source PTS discontinuity in nanoseconds before clearing pre-roll memory (`>= 1`).
    pub max_gap_for_memory_ns: i128,
    /// Maximum raw masked downscaled frames retained in the lazy pre-roll ring (`0..=64`).
    pub pre_roll_max_frames: usize,
    /// Maximum cumulative bytes retained in the lazy pre-roll ring.
    pub pre_roll_max_bytes: usize,
    /// Declared per-frame RGB byte allowance for validating `pre_roll_max_bytes`.
    pub pre_roll_frame_budget_bytes: usize,
    /// Optional recurring daily schedule window (`None` permits all 24 hours).
    pub schedule: Option<DailyScheduleWindow>,
    /// Sorted, deduplicated digests of extra egress masks layered atop canonical `MaskBinding`.
    pub extra_mask_digests: Vec<ContentDigest>,
    /// Canonical digest representing the sensor's caller-supplied OSD ignore regions.
    pub osd_ignore_digest: ContentDigest,
    /// `true` iff this camera guards a high-loss possible world eligible for the budget reserve.
    pub high_loss: bool,
    /// Revocation tombstone; once `true`, hot reload refuses flipping back to `false`.
    pub revoked: bool,
    /// Optional Unix-nanosecond footage-rights lease expiration (`now_ns >= expiry` halts egress).
    ///
    /// Matches `FootageRightsVerdictLeasePayload.expires_at_unix_ns: u64` identically.
    pub rights_lease_expires_at_ns: Option<u64>,
}

impl ObserverWatchContractEntry {
    /// Returns the deterministic placeholder digest used when `osd_ignore_digest` is omitted.
    #[must_use]
    pub fn empty_osd_ignore_digest() -> ContentDigest {
        ContentDigest::sha256(EMPTY_OSD_IGNORE_TAG.as_bytes())
    }

    /// Computes an order-independent canonical SHA-256 digest across `extra_mask_digests`.
    #[must_use]
    pub fn canonical_extra_mask_digest(&self) -> ContentDigest {
        let mut sorted = self.extra_mask_digests.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let mut enc = CanonicalEncoder::new();
        enc.text(EXTRA_MASK_DIGESTS_TAG);
        enc.u64(sorted.len() as u64);
        for digest in sorted {
            enc.digest(digest);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Validates contract identifiers, provider references, bounds, schedule, and mask digests.
    pub fn validate(
        &self,
        known_providers: &BTreeSet<&str>,
        location: &str,
    ) -> Result<(), DaemonError> {
        validate_id(&self.contract_id).map_err(|_| DaemonError::InvalidManifest {
            detail: format!("{location}.contract_id is invalid"),
        })?;
        SensorId::parse(&self.sensor_id)?;
        if self.provider_chain.len() > MAX_OBSERVER_PROVIDERS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.provider_chain exceeds maximum length {MAX_OBSERVER_PROVIDERS}"
                ),
            });
        }
        if !self.revoked && self.mode != ObserverOperatingMode::LocalOnly && self.provider_chain.is_empty() {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.provider_chain must be non-empty when mode is `{}` and contract is active",
                    self.mode.as_str()
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for pid in &self.provider_chain {
            if !seen.insert(pid.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.provider_chain contains duplicate provider `{pid}`"),
                });
            }
            if !known_providers.contains(pid.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("{location}.provider_chain references unknown provider `{pid}`"),
                });
            }
        }
        if !(1..=MAX_TARGET_FPS_MILLIHZ).contains(&self.target_fps_millihz) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.target_fps_millihz must be in 1..={MAX_TARGET_FPS_MILLIHZ}"
                ),
            });
        }
        if self.heartbeat_interval_ms < MIN_HEARTBEAT_INTERVAL_MS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.heartbeat_interval_ms must be >= {MIN_HEARTBEAT_INTERVAL_MS}"
                ),
            });
        }
        if !(MIN_IDLE_QUIESCE_SECS..=MAX_IDLE_QUIESCE_SECS).contains(&self.idle_quiesce_secs) {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.idle_quiesce_secs must be in {MIN_IDLE_QUIESCE_SECS}..={MAX_IDLE_QUIESCE_SECS}"
                ),
            });
        }
        if self.max_gap_for_memory_ns <= 0 {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.max_gap_for_memory_ns must be >= 1"),
            });
        }
        if self.pre_roll_max_frames > MAX_PRE_ROLL_FRAMES {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.pre_roll_max_frames must be in 0..={MAX_PRE_ROLL_FRAMES}"),
            });
        }
        if self.pre_roll_max_frames > 0 {
            if self.pre_roll_frame_budget_bytes == 0 {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{location}.pre_roll_frame_budget_bytes must be >= 1 when pre_roll_max_frames > 0"
                    ),
                });
            }
            let max_consistent = self
                .pre_roll_max_frames
                .checked_mul(self.pre_roll_frame_budget_bytes)
                .ok_or_else(|| DaemonError::InvalidManifest {
                    detail: format!("{location} pre-roll byte budget overflows usize"),
                })?;
            if self.pre_roll_max_bytes < self.pre_roll_frame_budget_bytes
                || self.pre_roll_max_bytes > max_consistent
            {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "{location}.pre_roll_max_bytes must be within pre_roll_frame_budget_bytes..=(pre_roll_max_frames * pre_roll_frame_budget_bytes)"
                    ),
                });
            }
        }
        if let Some(schedule) = &self.schedule {
            schedule.validate()?;
        }
        if self.extra_mask_digests.len() > MAX_EXTRA_MASK_DIGESTS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "{location}.extra_mask_digests exceeds maximum length {MAX_EXTRA_MASK_DIGESTS}"
                ),
            });
        }
        if self.extra_mask_digests.iter().any(|d| d.is_laboratory()) {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.extra_mask_digests cannot contain laboratory digests"),
            });
        }
        if self.osd_ignore_digest.is_laboratory() {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{location}.osd_ignore_digest cannot be a laboratory digest"),
            });
        }
        Ok(())
    }
}

/// Optional semantic-observer extension attached to `SiteManifest`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObserverSiteConfig {
    /// Declared observer backend providers (`0..=64`).
    pub providers: Vec<ObserverProviderEntry>,
    /// Site-wide monetary caps, reserve percentage, and egress bitrate limit.
    pub budget: ObserverBudgetConfig,
    /// Per-camera observer watch contracts (`0..=64`).
    pub watch_contracts: Vec<ObserverWatchContractEntry>,
}

impl ObserverSiteConfig {
    /// Looks up a declared provider entry by exact `provider_id`.
    #[must_use]
    pub fn provider(&self, provider_id: &str) -> Option<&ObserverProviderEntry> {
        self.providers.iter().find(|p| p.provider_id == provider_id)
    }

    /// Validates provider uniqueness, budget settings, and all watch-contract invariants.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.providers.len() > MAX_OBSERVER_PROVIDERS {
            return Err(DaemonError::InvalidManifest {
                detail: format!("semantic_observers exceeds maximum length {MAX_OBSERVER_PROVIDERS}"),
            });
        }
        if self.watch_contracts.len() > MAX_OBSERVER_WATCH_CONTRACTS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "watch_contracts exceeds maximum length {MAX_OBSERVER_WATCH_CONTRACTS}"
                ),
            });
        }
        let mut provider_ids = BTreeSet::new();
        for (idx, provider) in self.providers.iter().enumerate() {
            let loc = format!("semantic_observers[{idx}]");
            provider.validate(&loc)?;
            if !provider_ids.insert(provider.provider_id.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("duplicate observer provider_id `{}`", provider.provider_id),
                });
            }
        }
        self.budget.validate()?;
        let mut contract_ids = BTreeSet::new();
        let mut sensor_ids = BTreeSet::new();
        for (idx, contract) in self.watch_contracts.iter().enumerate() {
            let loc = format!("watch_contracts[{idx}]");
            contract.validate(&provider_ids, &loc)?;
            if !contract_ids.insert(contract.contract_id.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("duplicate observer contract_id `{}`", contract.contract_id),
                });
            }
            if !sensor_ids.insert(contract.sensor_id.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "duplicate observer watch contract for sensor `{}`",
                        contract.sensor_id
                    ),
                });
            }
        }
        Ok(())
    }

    /// Appends a deterministic canonical encoding of this observer section to `encoder`.
    ///
    /// Call only from `SiteManifest::digest()` when observer configuration is `Some`; never fold
    /// into `encode_calibration_basis()`.
    pub fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(OBSERVER_CONFIG_CANONICAL_TAG);
        encoder.u64(self.providers.len() as u64);
        for p in &self.providers {
            encoder.text(&p.provider_id);
            encoder.text(&p.driver_id);
            encoder.text(&p.endpoint);
            encoder.text(&p.model);
            p.tier.encode_canonical(encoder);
            encode_opt_text(encoder, p.secret_ref.as_deref());
            encode_opt_text(encoder, p.tls_ca_bundle_path.as_deref());
            encoder.bool(p.allow_provider_logging);
            encoder.bool(p.is_respan_gateway);
            encoder.bool(p.prefer_binary_ws);
            encoder.u32(p.deadline_ms);
            encoder.u32(p.reasoning_budget_ms);
            encoder.bool(p.revoked);
        }
        encoder.u64(self.budget.session_cap_micro_usd);
        encoder.u64(self.budget.daily_cap_micro_usd);
        encoder.u64(self.budget.monthly_cap_micro_usd);
        encoder.u8(self.budget.high_loss_reserve_pct);
        encoder.u64(self.budget.per_camera_daily_caps_micro_usd.len() as u64);
        for (sensor_id, &cap) in &self.budget.per_camera_daily_caps_micro_usd {
            encoder.text(sensor_id);
            encoder.u64(cap);
        }
        encoder.u32(self.budget.max_egress_kbps);
        encoder.u64(self.watch_contracts.len() as u64);
        for wc in &self.watch_contracts {
            encoder.text(&wc.contract_id);
            encoder.text(&wc.sensor_id);
            encoder.text(wc.mode.as_str());
            encoder.u64(wc.provider_chain.len() as u64);
            for pid in &wc.provider_chain {
                encoder.text(pid);
            }
            encoder.bool(wc.allow_tier_escalation_to_cloud);
            encoder.u64(wc.min_dwell_before_failback_secs);
            encoder.u32(wc.target_fps_millihz);
            encoder.u64(wc.heartbeat_interval_ms);
            encoder.u32(wc.idle_quiesce_secs);
            encoder.i128(wc.max_gap_for_memory_ns);
            encoder.u64(wc.pre_roll_max_frames as u64);
            encoder.u64(wc.pre_roll_max_bytes as u64);
            encoder.u64(wc.pre_roll_frame_budget_bytes as u64);
            match &wc.schedule {
                Some(sched) => {
                    encoder.bool(true);
                    encoder.u32(u32::from(sched.start_minute));
                    encoder.u32(u32::from(sched.end_minute));
                    encoder.u32(u32::from(u16::from_be_bytes(
                        sched.utc_offset_minutes.to_be_bytes(),
                    )));
                }
                None => encoder.bool(false),
            }
            let mut masks = wc.extra_mask_digests.clone();
            masks.sort_unstable();
            masks.dedup();
            encoder.u64(masks.len() as u64);
            for digest in masks {
                encoder.digest(digest);
            }
            encoder.digest(wc.osd_ignore_digest);
            encoder.bool(wc.high_loss);
            encoder.bool(wc.revoked);
            match wc.rights_lease_expires_at_ns {
                Some(expiry) => {
                    encoder.bool(true);
                    encoder.u64(expiry);
                }
                None => encoder.bool(false),
            }
        }
        // Preserve historical manifest digests when no price extension is declared.
        // A priced provider binds its exact dated terms into the manifest identity.
        let priced = self.providers.iter().filter(|provider| provider.pricing.is_some()).count();
        if priced > 0 {
            encoder.text(PROVIDER_PRICING_TAG);
            encoder.u64(priced as u64);
            for provider in &self.providers {
                if let Some(pricing) = &provider.pricing {
                    encoder.text(&provider.provider_id);
                    pricing.encode_canonical(encoder);
                }
            }
        }
    }

    /// Returns `true` iff at least one active, non-`LocalOnly` watch contract can reach a
    /// non-revoked LAN sidecar or external cloud provider under its `provider_chain` and
    /// `allow_tier_escalation_to_cloud` setting.
    #[must_use]
    pub fn has_any_remote_camera(&self) -> bool {
        self.watch_contracts.iter().any(|wc| {
            if wc.revoked || wc.mode == ObserverOperatingMode::LocalOnly {
                return false;
            }
            let primary_is_non_cloud = wc
                .provider_chain
                .first()
                .and_then(|pid| self.provider(pid))
                .is_some_and(|provider| provider.tier != ObserverExecutionTier::ExternalCloudApi);
            wc.provider_chain.iter().enumerate().any(|(idx, pid)| {
                self.provider(pid).is_some_and(|provider| {
                    if provider.revoked || provider.tier == ObserverExecutionTier::LocalPureRustFmpk
                    {
                        return false;
                    }
                    !(idx > 0
                        && provider.tier == ObserverExecutionTier::ExternalCloudApi
                        && !wc.allow_tier_escalation_to_cloud
                        && primary_is_non_cloud)
                })
            })
        })
    }
}

/// Parses optional `"semantic_observers"`, `"observer_budget"`, and `"watch_contracts"` fields
/// from a decoded `site.json` root object.
///
/// Returns `Ok(None)` when none of those three keys are present (or all are JSON `null`). Rejects
/// unknown keys and forbidden secret keys fail-closed.
pub fn parse_observer_site_config_from_object(
    root_fields: &BTreeMap<String, Value>,
) -> Result<Option<ObserverSiteConfig>, DaemonError> {
    let raw_providers = root_fields.get("semantic_observers").filter(|v| !matches!(v, Value::Null));
    let raw_budget = root_fields.get("observer_budget").filter(|v| !matches!(v, Value::Null));
    let raw_contracts = root_fields.get("watch_contracts").filter(|v| !matches!(v, Value::Null));
    if raw_providers.is_none() && raw_budget.is_none() && raw_contracts.is_none() {
        return Ok(None);
    }

    let providers = match raw_providers {
        None => Vec::new(),
        Some(val) => {
            let arr = val.array().ok_or_else(|| DaemonError::InvalidManifest {
                detail: "semantic_observers must be a JSON array".to_owned(),
            })?;
            if arr.len() > MAX_OBSERVER_PROVIDERS {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "semantic_observers exceeds maximum length {MAX_OBSERVER_PROVIDERS}"
                    ),
                });
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                out.push(parse_provider_entry(item, idx)?);
            }
            out
        }
    };

    let budget = match raw_budget {
        None => ObserverBudgetConfig::default(),
        Some(val) => parse_budget_config(val)?,
    };

    let watch_contracts = match raw_contracts {
        None => Vec::new(),
        Some(val) => {
            let arr = val.array().ok_or_else(|| DaemonError::InvalidManifest {
                detail: "watch_contracts must be a JSON array".to_owned(),
            })?;
            if arr.len() > MAX_OBSERVER_WATCH_CONTRACTS {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "watch_contracts exceeds maximum length {MAX_OBSERVER_WATCH_CONTRACTS}"
                    ),
                });
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                out.push(parse_watch_contract_entry(item, idx)?);
            }
            out
        }
    };

    let config = ObserverSiteConfig {
        providers,
        budget,
        watch_contracts,
    };
    config.validate()?;
    Ok(Some(config))
}

/// Checks whether transitioning observer config from `current` to `candidate` widens privilege,
/// budget, cadence, schedule, mask removal, or provider surface.
///
/// Returns `None` when the transition is identical or strictly tightening/revoking; otherwise
/// returns the static name of the first field requiring a drained daemon restart.
#[must_use]
pub fn restart_required_observer_field(
    current: Option<&ObserverSiteConfig>,
    candidate: Option<&ObserverSiteConfig>,
) -> Option<&'static str> {
    match (current, candidate) {
        (None, None) | (Some(_), None) => None,
        (None, Some(_)) => Some("semantic_observers"),
        (Some(cur), Some(cand)) => {
            if let Some(field) = restart_required_providers(cur, cand) {
                return Some(field);
            }
            if let Some(field) = restart_required_budget(&cur.budget, &cand.budget) {
                return Some(field);
            }
            restart_required_contracts(&cur.watch_contracts, &cand.watch_contracts)
        }
    }
}

/// Validates descriptor metadata for an already-opened site manifest file, ensuring it is a
/// regular non-symlink file and, on Unix, carries no special mode bits (setuid, setgid, sticky),
/// group-write bit, or world access bits (`mode & 0o7027 == 0`, allowing e.g. `0600`, `0640`,
/// `0400`, `0440`) and is owned by the calling process's effective UID.
pub(crate) fn check_manifest_metadata(meta: &Metadata) -> Result<(), DaemonError> {
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DaemonError::InvalidManifest {
            detail: "site manifest must be a regular non-symlink file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o7027 != 0 {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "site manifest file mode {mode:04o} allows special, group-write, or world access; restrict to 0600 or 0640"
                ),
            });
        }
        let expected_uid = current_effective_uid()?;
        let owner_uid = meta.uid();
        if owner_uid != expected_uid {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "site manifest owner uid {owner_uid} does not match process effective uid {expected_uid}"
                ),
            });
        }
    }
    Ok(())
}

/// Opens a site manifest file using `O_NOFOLLOW | O_NONBLOCK`, runs `fstat` on the opened
/// descriptor, verifies `meta.is_file()`, and on Unix rejects special, group-write, or world mode
/// bits (`mode & 0o7027 != 0`) as well as ownership mismatch against the current effective UID.
pub fn open_manifest_file_checked(path: &Path) -> Result<File, DaemonError> {
    let file = crate::standing_alerts::open_regular_nofollow(path)
        .map_err(|err| DaemonError::io("open_observer_manifest", err))?;
    let meta = file
        .metadata()
        .map_err(|err| DaemonError::io("stat_observer_manifest", err))?;
    check_manifest_metadata(&meta)?;
    Ok(file)
}

/// Verifies via `O_NOFOLLOW | O_NONBLOCK` open and descriptor `fstat` that a site manifest path is
/// a regular non-symlink file and, on Unix, carries no special, group-write, or world permission
/// bits (`mode & 0o7027 == 0`, accepting e.g. `0600`, `0640`, `0400`, `0440`) and is owned by the
/// calling process's effective UID.
pub fn check_manifest_file_permissions(path: &Path) -> Result<(), DaemonError> {
    open_manifest_file_checked(path).map(|_| ())
}

#[cfg(all(
    unix,
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    )
))]
fn current_effective_uid() -> Result<u32, DaemonError> {
    let (stream, _peer) = std::os::unix::net::UnixStream::pair()
        .map_err(|err| DaemonError::io("observer_manifest_euid", err))?;
    let async_stream = asupersync::net::unix::stream::UnixStream::from_std(stream)
        .map_err(|err| DaemonError::io("observer_manifest_euid", err))?;
    let cred = async_stream
        .peer_cred()
        .map_err(|err| DaemonError::io("observer_manifest_euid", err))?;
    if cred.uid == u32::MAX {
        return Err(DaemonError::InvalidManifest {
            detail: "kernel reported invalid sentinel effective uid".to_owned(),
        });
    }
    Ok(cred.uid)
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    ))
))]
fn current_effective_uid() -> Result<u32, DaemonError> {
    Err(DaemonError::InvalidManifest {
        detail: "kernel Unix effective uid verification is unavailable on this platform".to_owned(),
    })
}

fn restart_required_providers(
    cur: &ObserverSiteConfig,
    cand: &ObserverSiteConfig,
) -> Option<&'static str> {
    let cur_map: BTreeMap<&str, &ObserverProviderEntry> = cur
        .providers
        .iter()
        .map(|p| (p.provider_id.as_str(), p))
        .collect();
    let cand_map: BTreeMap<&str, &ObserverProviderEntry> = cand
        .providers
        .iter()
        .map(|p| (p.provider_id.as_str(), p))
        .collect();

    for (pid, next) in &cand_map {
        let Some(prev) = cur_map.get(pid) else {
            return Some("semantic_observers");
        };
        for (widened, field) in [
            (prev.driver_id != next.driver_id, "semantic_observers.driver_id"),
            (prev.endpoint != next.endpoint, "semantic_observers.endpoint"),
            (prev.model != next.model, "semantic_observers.model"),
            (prev.pricing != next.pricing, "semantic_observers.pricing"),
            (prev.tier != next.tier, "semantic_observers.tier"),
            (prev.secret_ref != next.secret_ref, "semantic_observers.secret_ref"),
            (
                prev.tls_ca_bundle_path != next.tls_ca_bundle_path,
                "semantic_observers.tls_ca_bundle_path",
            ),
            (
                prev.is_respan_gateway != next.is_respan_gateway,
                "semantic_observers.is_respan_gateway",
            ),
            (
                prev.prefer_binary_ws != next.prefer_binary_ws,
                "semantic_observers.prefer_binary_ws",
            ),
            (
                !prev.allow_provider_logging && next.allow_provider_logging,
                "semantic_observers.allow_provider_logging",
            ),
            (
                next.deadline_ms > prev.deadline_ms,
                "semantic_observers.deadline_ms",
            ),
            (
                next.reasoning_budget_ms > prev.reasoning_budget_ms,
                "semantic_observers.reasoning_budget_ms",
            ),
            (prev.revoked && !next.revoked, "semantic_observers.revoked"),
        ] {
            if widened {
                return Some(field);
            }
        }
    }

    // Stay consistent with `ObserverWatchContractEntry::validate`, which rejects dangling provider
    // references on both active and revoked tombstoned contracts.
    for pid in cur_map.keys() {
        if !cand_map.contains_key(pid)
            && cand
                .watch_contracts
                .iter()
                .any(|wc| wc.provider_chain.iter().any(|r| r.as_str() == *pid))
        {
            return Some("semantic_observers");
        }
    }
    None
}

fn restart_required_budget(
    cur: &ObserverBudgetConfig,
    cand: &ObserverBudgetConfig,
) -> Option<&'static str> {
    if cap_widened(cur.session_cap_micro_usd, cand.session_cap_micro_usd) {
        return Some("observer_budget.session_cap_micro_usd");
    }
    if cap_widened(cur.daily_cap_micro_usd, cand.daily_cap_micro_usd) {
        return Some("observer_budget.daily_cap_micro_usd");
    }
    if cap_widened(cur.monthly_cap_micro_usd, cand.monthly_cap_micro_usd) {
        return Some("observer_budget.monthly_cap_micro_usd");
    }
    if cand.high_loss_reserve_pct < cur.high_loss_reserve_pct {
        return Some("observer_budget.high_loss_reserve_pct");
    }
    if cand.max_egress_kbps > cur.max_egress_kbps {
        return Some("observer_budget.max_egress_kbps");
    }
    for (sensor_id, &cur_cap) in &cur.per_camera_daily_caps_micro_usd {
        match cand.per_camera_daily_caps_micro_usd.get(sensor_id) {
            None => return Some("observer_budget.per_camera_daily_caps_micro_usd"),
            Some(&cand_cap) if cap_widened(cur_cap, cand_cap) => {
                return Some("observer_budget.per_camera_daily_caps_micro_usd");
            }
            Some(_) => {}
        }
    }
    None
}

fn restart_required_contracts(
    cur: &[ObserverWatchContractEntry],
    cand: &[ObserverWatchContractEntry],
) -> Option<&'static str> {
    let cur_map: BTreeMap<&str, &ObserverWatchContractEntry> = cur
        .iter()
        .map(|wc| (wc.contract_id.as_str(), wc))
        .collect();
    for next in cand {
        let Some(prev) = cur_map.get(next.contract_id.as_str()) else {
            return Some("watch_contracts");
        };
        let schedule_widened = match (&prev.schedule, &next.schedule) {
            (None, None) | (None, Some(_)) => false,
            (Some(_), None) => true,
            (Some(old_sched), Some(new_sched)) => !new_sched.is_narrower_or_equal(old_sched),
        };
        let mask_removed = !prev
            .extra_mask_digests
            .iter()
            .all(|digest| next.extra_mask_digests.contains(digest));
        let rights_extended = match (prev.rights_lease_expires_at_ns, next.rights_lease_expires_at_ns) {
            (None, None) | (None, Some(_)) => false,
            (Some(_), None) => true,
            (Some(old_exp), Some(new_exp)) => new_exp > old_exp,
        };
        for (widened, field) in [
            (prev.sensor_id != next.sensor_id, "watch_contracts.sensor_id"),
            (
                prev.provider_chain != next.provider_chain,
                "watch_contracts.provider_chain",
            ),
            (
                prev.osd_ignore_digest != next.osd_ignore_digest,
                "watch_contracts.osd_ignore_digest",
            ),
            (prev.high_loss != next.high_loss, "watch_contracts.high_loss"),
            (
                !prev.allow_tier_escalation_to_cloud && next.allow_tier_escalation_to_cloud,
                "watch_contracts.allow_tier_escalation_to_cloud",
            ),
            (prev.revoked && !next.revoked, "watch_contracts.revoked"),
            (
                next.mode.exposure_rank() > prev.mode.exposure_rank(),
                "watch_contracts.mode",
            ),
            (schedule_widened, "watch_contracts.schedule"),
            (mask_removed, "watch_contracts.extra_mask_digests"),
            (
                next.target_fps_millihz > prev.target_fps_millihz,
                "watch_contracts.target_fps_millihz",
            ),
            (
                next.heartbeat_interval_ms < prev.heartbeat_interval_ms,
                "watch_contracts.heartbeat_interval_ms",
            ),
            (
                next.idle_quiesce_secs > prev.idle_quiesce_secs,
                "watch_contracts.idle_quiesce_secs",
            ),
            (
                next.max_gap_for_memory_ns > prev.max_gap_for_memory_ns,
                "watch_contracts.max_gap_for_memory_ns",
            ),
            (
                next.pre_roll_max_frames > prev.pre_roll_max_frames,
                "watch_contracts.pre_roll_max_frames",
            ),
            (
                next.pre_roll_max_bytes > prev.pre_roll_max_bytes,
                "watch_contracts.pre_roll_max_bytes",
            ),
            (
                next.pre_roll_frame_budget_bytes > prev.pre_roll_frame_budget_bytes,
                "watch_contracts.pre_roll_frame_budget_bytes",
            ),
            (
                next.min_dwell_before_failback_secs < prev.min_dwell_before_failback_secs,
                "watch_contracts.min_dwell_before_failback_secs",
            ),
            (rights_extended, "watch_contracts.rights_lease_expires_at_ns"),
        ] {
            if widened {
                return Some(field);
            }
        }
    }
    None
}

#[must_use]
const fn cap_widened(current: u64, candidate: u64) -> bool {
    match (current, candidate) {
        (0, _) => false,
        (_, 0) => true,
        (cur, cand) => cand > cur,
    }
}

fn parse_provider_entry(value: &Value, idx: usize) -> Result<ObserverProviderEntry, DaemonError> {
    let loc = format!("semantic_observers[{idx}]");
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc} must be a JSON object"),
    })?;
    reject_forbidden_secret_keys(obj, &loc)?;
    reject_unknown_keys(obj, PROVIDER_ALLOWED_KEYS, &loc)?;

    let provider_id = req_text(obj, "provider_id")?.to_owned();
    let driver_id = req_text(obj, "driver_id")?.to_owned();
    let endpoint = req_text(obj, "endpoint")?.to_owned();
    reject_secret_in_endpoint(&endpoint, &format!("{loc}.endpoint"))?;
    let model = req_text(obj, "model")?.to_owned();
    let tier = parse_execution_tier(req_text(obj, "tier")?)?;
    let secret_ref = opt_text(obj, "secret_ref")?.map(ToOwned::to_owned);
    let tls_ca_bundle_path = opt_text(obj, "tls_ca_bundle_path")?.map(ToOwned::to_owned);
    let allow_provider_logging = opt_bool(obj, "allow_provider_logging")?.unwrap_or(false);
    let is_respan_gateway = opt_bool(obj, "is_respan_gateway")?.unwrap_or(false);
    let prefer_binary_ws = opt_bool(obj, "prefer_binary_ws")?.unwrap_or(true);
    let deadline_ms = opt_u32(obj, "deadline_ms")?.unwrap_or(DEFAULT_DAEMON_OBSERVER_DEADLINE_MS);
    let reasoning_budget_ms = opt_u32(obj, "reasoning_budget_ms")?.unwrap_or(0);
    let revoked = opt_bool(obj, "revoked")?.unwrap_or(false);
    let pricing = obj.get("pricing").filter(|value| !matches!(value, Value::Null))
        .map(|value| parse_provider_pricing(value, &format!("{loc}.pricing")))
        .transpose()?;

    let entry = ObserverProviderEntry {
        provider_id,
        driver_id,
        endpoint,
        model,
        tier,
        secret_ref,
        tls_ca_bundle_path,
        allow_provider_logging,
        is_respan_gateway,
        prefer_binary_ws,
        deadline_ms,
        reasoning_budget_ms,
        revoked,
        pricing,
    };
    entry.validate(&loc)?;
    Ok(entry)
}

fn parse_provider_pricing(value: &Value, location: &str) -> Result<ObserverProviderPricing, DaemonError> {
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{location} must be a JSON object"),
    })?;
    reject_forbidden_secret_keys(obj, location)?;
    reject_unknown_keys(obj, PRICING_ALLOWED_KEYS, location)?;
    let required_u64 = |fields: &BTreeMap<String, Value>, key: &str| {
        opt_u64(fields, key)?.ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("{location}.{key} is required"),
        })
    };
    let rate = obj.get("rate_card").and_then(Value::object)
        .ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("{location}.rate_card must be a JSON object"),
        })?;
    reject_forbidden_secret_keys(rate, &format!("{location}.rate_card"))?;
    let rate_card = match req_text(rate, "kind")? {
        "free_local" => {
            reject_unknown_keys(rate, &["kind"], &format!("{location}.rate_card"))?;
            RateCard::FreeLocal
        }
        "per_frame" => {
            reject_unknown_keys(
                rate,
                &["kind", "micro_usd_per_frame", "min_billable_session_secs"],
                &format!("{location}.rate_card"),
            )?;
            let minimum = required_u64(rate, "min_billable_session_secs")?;
            let min_billable_session_secs = u32::try_from(minimum)
                .map_err(|_| DaemonError::InvalidManifest {
                    detail: format!("{location}.rate_card.min_billable_session_secs exceeds u32"),
                })?;
            RateCard::PerFrame {
                micro_usd_per_frame: required_u64(rate, "micro_usd_per_frame")?,
                min_billable_session_secs,
            }
        }
        _ => return Err(DaemonError::InvalidManifest {
            detail: format!("{location}.rate_card.kind has no supported exact request bound"),
        }),
    };
    let pricing = ObserverProviderPricing {
        pricing_id: req_text(obj, "pricing_id")?.to_owned(),
        valid_from_ns: required_u64(obj, "valid_from_ns")?,
        valid_until_ns: required_u64(obj, "valid_until_ns")?,
        rate_card,
    };
    pricing.validate(location)?;
    Ok(pricing)
}

fn parse_budget_config(value: &Value) -> Result<ObserverBudgetConfig, DaemonError> {
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: "observer_budget must be a JSON object".to_owned(),
    })?;
    reject_forbidden_secret_keys(obj, "observer_budget")?;
    reject_unknown_keys(obj, BUDGET_ALLOWED_KEYS, "observer_budget")?;

    let mut per_camera_daily_caps_micro_usd = BTreeMap::new();
    if let Some(raw_map) = obj
        .get("per_camera_daily_caps_micro_usd")
        .filter(|v| !matches!(v, Value::Null))
    {
        let map_obj = raw_map.object().ok_or_else(|| DaemonError::InvalidManifest {
            detail: "observer_budget.per_camera_daily_caps_micro_usd must be a JSON object"
                .to_owned(),
        })?;
        if map_obj.len() > MAX_PER_CAMERA_DAILY_CAPS {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "observer_budget.per_camera_daily_caps_micro_usd exceeds maximum {MAX_PER_CAMERA_DAILY_CAPS}"
                ),
            });
        }
        for (sensor_id, cap_val) in map_obj {
            let n = cap_val.integer().ok_or_else(|| DaemonError::InvalidManifest {
                detail: format!(
                    "observer_budget.per_camera_daily_caps_micro_usd.`{sensor_id}` must be an integer"
                ),
            })?;
            let cap = u64::try_from(n).map_err(|_| DaemonError::InvalidManifest {
                detail: format!(
                    "observer_budget.per_camera_daily_caps_micro_usd.`{sensor_id}` out of u64 range"
                ),
            })?;
            per_camera_daily_caps_micro_usd.insert(sensor_id.clone(), cap);
        }
    }

    let cfg = ObserverBudgetConfig {
        session_cap_micro_usd: opt_u64(obj, "session_cap_micro_usd")?.unwrap_or(0),
        daily_cap_micro_usd: opt_u64(obj, "daily_cap_micro_usd")?.unwrap_or(0),
        monthly_cap_micro_usd: opt_u64(obj, "monthly_cap_micro_usd")?.unwrap_or(0),
        high_loss_reserve_pct: opt_u8(obj, "high_loss_reserve_pct")?
            .unwrap_or(DEFAULT_HIGH_LOSS_RESERVE_PCT),
        per_camera_daily_caps_micro_usd,
        max_egress_kbps: opt_u32(obj, "max_egress_kbps")?.unwrap_or(DEFAULT_MAX_EGRESS_KBPS),
    };
    cfg.validate()?;
    Ok(cfg)
}

fn parse_watch_contract_entry(
    value: &Value,
    idx: usize,
) -> Result<ObserverWatchContractEntry, DaemonError> {
    let loc = format!("watch_contracts[{idx}]");
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc} must be a JSON object"),
    })?;
    reject_forbidden_secret_keys(obj, &loc)?;
    reject_unknown_keys(obj, WATCH_CONTRACT_ALLOWED_KEYS, &loc)?;

    let contract_id = req_text(obj, "contract_id")?.to_owned();
    let sensor_id = req_text(obj, "sensor_id")?.to_owned();
    let mode = match opt_text(obj, "mode")? {
        Some(raw) => ObserverOperatingMode::parse(raw)?,
        None => ObserverOperatingMode::LocalOnly,
    };
    let provider_chain = parse_string_vec(obj, "provider_chain", &loc, MAX_OBSERVER_PROVIDERS)?;
    let allow_tier_escalation_to_cloud =
        opt_bool(obj, "allow_tier_escalation_to_cloud")?.unwrap_or(false);
    let min_dwell_before_failback_secs =
        opt_u64(obj, "min_dwell_before_failback_secs")?.unwrap_or(DEFAULT_MIN_DWELL_FAILBACK_SECS);
    let target_fps_millihz = opt_u32(obj, "target_fps_millihz")?.unwrap_or(DEFAULT_TARGET_FPS_MILLIHZ);
    let heartbeat_interval_ms =
        opt_u64(obj, "heartbeat_interval_ms")?.unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_MS);
    let idle_quiesce_secs = opt_u32(obj, "idle_quiesce_secs")?.unwrap_or(DEFAULT_IDLE_QUIESCE_SECS);
    let max_gap_for_memory_ns =
        opt_i128(obj, "max_gap_for_memory_ns")?.unwrap_or(DEFAULT_MAX_GAP_FOR_MEMORY_NS);
    let pre_roll_max_frames =
        opt_usize(obj, "pre_roll_max_frames")?.unwrap_or(DEFAULT_PRE_ROLL_MAX_FRAMES);
    let pre_roll_frame_budget_bytes = opt_usize(obj, "pre_roll_frame_budget_bytes")?
        .unwrap_or(DEFAULT_PRE_ROLL_FRAME_BUDGET_BYTES);
    let pre_roll_max_bytes = match opt_usize(obj, "pre_roll_max_bytes")? {
        Some(explicit) => explicit,
        None => pre_roll_max_frames
            .checked_mul(pre_roll_frame_budget_bytes)
            .ok_or_else(|| DaemonError::InvalidManifest {
                detail: format!("{loc} default pre_roll_max_bytes overflows usize"),
            })?,
    };
    let schedule = match obj.get("schedule").filter(|v| !matches!(v, Value::Null)) {
        None => None,
        Some(val) => Some(parse_schedule_window(val, &format!("{loc}.schedule"))?),
    };
    let mut extra_mask_digests = parse_digest_vec(obj, "extra_mask_digests", &loc)?;
    extra_mask_digests.sort_unstable();
    extra_mask_digests.dedup();
    let osd_ignore_digest = match opt_text(obj, "osd_ignore_digest")? {
        Some(raw) => ContentDigest::parse(raw)?,
        None => ObserverWatchContractEntry::empty_osd_ignore_digest(),
    };
    let high_loss = opt_bool(obj, "high_loss")?.unwrap_or(false);
    let revoked = opt_bool(obj, "revoked")?.unwrap_or(false);
    let rights_lease_expires_at_ns = opt_u64(obj, "rights_lease_expires_at_ns")?;

    Ok(ObserverWatchContractEntry {
        contract_id,
        sensor_id,
        mode,
        provider_chain,
        allow_tier_escalation_to_cloud,
        min_dwell_before_failback_secs,
        target_fps_millihz,
        heartbeat_interval_ms,
        idle_quiesce_secs,
        max_gap_for_memory_ns,
        pre_roll_max_frames,
        pre_roll_max_bytes,
        pre_roll_frame_budget_bytes,
        schedule,
        extra_mask_digests,
        osd_ignore_digest,
        high_loss,
        revoked,
        rights_lease_expires_at_ns,
    })
}

fn parse_schedule_window(value: &Value, loc: &str) -> Result<DailyScheduleWindow, DaemonError> {
    if let Some(spec) = value.text() {
        return DailyScheduleWindow::parse(spec, 0);
    }
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc} must be an `HH:MM-HH:MM` string or JSON object"),
    })?;
    reject_forbidden_secret_keys(obj, loc)?;
    reject_unknown_keys(obj, SCHEDULE_ALLOWED_KEYS, loc)?;
    let utc_offset_minutes = opt_i16(obj, "utc_offset_minutes")?.unwrap_or(0);
    if let Some(spec) = opt_text(obj, "window")? {
        if obj.get("start_minute").is_some_and(|v| !matches!(v, Value::Null))
            || obj.get("end_minute").is_some_and(|v| !matches!(v, Value::Null))
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!("{loc} cannot specify both `window` and `start_minute`/`end_minute`"),
            });
        }
        return DailyScheduleWindow::parse(spec, utc_offset_minutes);
    }
    let start_minute = opt_u16(obj, "start_minute")?.ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc} requires either `window` or integer `start_minute`/`end_minute`"),
    })?;
    let end_minute = opt_u16(obj, "end_minute")?.ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc} requires integer `end_minute`"),
    })?;
    let window = DailyScheduleWindow {
        start_minute,
        end_minute,
        utc_offset_minutes,
    };
    window.validate()?;
    Ok(window)
}

fn parse_execution_tier(raw: &str) -> Result<ObserverExecutionTier, DaemonError> {
    match raw {
        "local_pure_rust_fmpk" => Ok(ObserverExecutionTier::LocalPureRustFmpk),
        "owner_hosted_lan_sidecar" => Ok(ObserverExecutionTier::OwnerHostedLanSidecar),
        "external_cloud_api" => Ok(ObserverExecutionTier::ExternalCloudApi),
        other => Err(DaemonError::InvalidManifest {
            detail: format!(
                "unknown observer execution tier `{other}`; expected `local_pure_rust_fmpk`, `owner_hosted_lan_sidecar`, or `external_cloud_api`"
            ),
        }),
    }
}

fn parse_hhmm(raw: &str) -> Result<u16, DaemonError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return Err(DaemonError::InvalidManifest {
            detail: "schedule endpoint must use exact 24-hour `HH:MM` format".to_owned(),
        });
    }
    let hour = u16::from(bytes[0] - b'0') * 10 + u16::from(bytes[1] - b'0');
    let minute = u16::from(bytes[3] - b'0') * 10 + u16::from(bytes[4] - b'0');
    if hour >= 24 || minute >= 60 {
        return Err(DaemonError::InvalidManifest {
            detail: "schedule `HH:MM` value out of range (00:00..=23:59)".to_owned(),
        });
    }
    Ok(hour * 60 + minute)
}

fn parse_string_vec(
    obj: &BTreeMap<String, Value>,
    key: &str,
    loc: &str,
    max_len: usize,
) -> Result<Vec<String>, DaemonError> {
    let Some(val) = obj.get(key).filter(|v| !matches!(v, Value::Null)) else {
        return Ok(Vec::new());
    };
    let arr = val.array().ok_or_else(|| DaemonError::InvalidManifest {
        detail: format!("{loc}.{key} must be a JSON array of strings"),
    })?;
    if arr.len() > max_len {
        return Err(DaemonError::InvalidManifest {
            detail: format!("{loc}.{key} exceeds maximum length {max_len}"),
        });
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let text = item.text().ok_or_else(|| DaemonError::InvalidManifest {
            detail: format!("every entry in {loc}.{key} must be a string"),
        })?;
        out.push(text.to_owned());
    }
    Ok(out)
}

fn parse_digest_vec(
    obj: &BTreeMap<String, Value>,
    key: &str,
    loc: &str,
) -> Result<Vec<ContentDigest>, DaemonError> {
    let raw = parse_string_vec(obj, key, loc, MAX_EXTRA_MASK_DIGESTS)?;
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(ContentDigest::parse(&item)?);
    }
    Ok(out)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    loc: &str,
) -> Result<(), DaemonError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(DaemonError::InvalidManifest {
                detail: format!("unknown field `{loc}.{key}`"),
            });
        }
    }
    Ok(())
}

fn validate_ascii_graphic(value: &str, max_len: usize, field: &str) -> Result<(), DaemonError> {
    if value.is_empty()
        || value.len() > max_len
        || value.chars().any(is_forbidden_control_or_format)
        || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(DaemonError::InvalidManifest {
            detail: format!("{field} must be 1..={max_len} printable ASCII graphic bytes"),
        });
    }
    Ok(())
}

fn sanitize_endpoint_for_debug(endpoint: &str) -> &str {
    if reject_secret_in_endpoint(endpoint, "endpoint").is_err() {
        return "<redacted-endpoint>";
    }
    let base = endpoint
        .split_once(['?', '#'])
        .map_or(endpoint, |(before, _)| before);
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
}

fn encode_opt_text(encoder: &mut CanonicalEncoder, value: Option<&str>) {
    match value {
        Some(text) => {
            encoder.bool(true);
            encoder.text(text);
        }
        None => encoder.bool(false),
    }
}

fn opt_u32(obj: &BTreeMap<String, Value>, key: &str) -> Result<Option<u32>, DaemonError> {
    opt_u64(obj, key)?
        .map(|v| {
            u32::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("field `{key}` out of u32 range"),
            })
        })
        .transpose()
}

fn opt_u16(obj: &BTreeMap<String, Value>, key: &str) -> Result<Option<u16>, DaemonError> {
    opt_u64(obj, key)?
        .map(|v| {
            u16::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("field `{key}` out of u16 range"),
            })
        })
        .transpose()
}

fn opt_usize(obj: &BTreeMap<String, Value>, key: &str) -> Result<Option<usize>, DaemonError> {
    opt_u64(obj, key)?
        .map(|v| {
            usize::try_from(v).map_err(|_| DaemonError::InvalidManifest {
                detail: format!("field `{key}` out of usize range"),
            })
        })
        .transpose()
}

fn opt_i16(obj: &BTreeMap<String, Value>, key: &str) -> Result<Option<i16>, DaemonError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let n = val.integer().ok_or_else(|| DaemonError::InvalidManifest {
                detail: format!("field `{key}` must be a canonical integer"),
            })?;
            i16::try_from(n)
                .map(Some)
                .map_err(|_| DaemonError::InvalidManifest {
                    detail: format!("field `{key}` out of i16 range"),
                })
        }
    }
}

fn opt_i128(obj: &BTreeMap<String, Value>, key: &str) -> Result<Option<i128>, DaemonError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .integer()
            .map(Some)
            .ok_or_else(|| DaemonError::InvalidManifest {
                detail: format!("field `{key}` must be a canonical integer"),
            }),
    }
}


#[cfg(test)]
mod pricing_tests {
    use super::*;
    use fss_core::json_input;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn parse_pricing(pricing: &str) -> TestResult<ObserverSiteConfig> {
        let json = format!(r#"{{
            "semantic_observers": [{{
                "provider_id":"priced-lan", "driver_id":"lan.systemone.v1",
                "endpoint":"https://127.0.0.1:9443/v1/eval",
                "model":"owner-model-2026-12", "tier":"owner_hosted_lan_sidecar",
                "pricing":{pricing}
            }}]
        }}"#);
        let value = json_input::parse(&json)?;
        parse_observer_site_config_from_object(value.object().ok_or("object")?)?
            .ok_or_else(|| "observer config missing".into())
    }

    fn canonical(config: &ObserverSiteConfig) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        config.encode_canonical(&mut encoder);
        encoder.finish()
    }

    #[test]
    fn observer_pricing_requires_exact_dated_terms_and_preserves_unpriced_encoding() -> TestResult {
        let unpriced = parse_pricing("null")?;
        let base_bytes = canonical(&unpriced);
        let priced = parse_pricing(r#"{
            "pricing_id":"owner-2026-12","valid_from_ns":10,"valid_until_ns":20,
            "rate_card":{"kind":"per_frame","micro_usd_per_frame":27,"min_billable_session_secs":0}
        }"#)?;
        let price = priced.providers[0].pricing.as_ref().ok_or("price")?;
        assert_eq!(price.request_cost_bound(9), Err("observer_price_not_yet_valid"));
        assert_eq!(price.request_cost_bound(10), Ok(27));
        assert_eq!(price.request_cost_bound(19), Ok(27));
        assert_eq!(price.request_cost_bound(20), Err("observer_price_expired"));
        let priced_bytes = canonical(&priced);
        assert!(priced_bytes.starts_with(&base_bytes));
        assert_ne!(priced_bytes, base_bytes);
        assert_eq!(
            restart_required_observer_field(Some(&unpriced), Some(&priced)),
            Some("semantic_observers.pricing"),
        );
        for change in 0..4 {
            let mut changed = priced.clone();
            let price = changed.providers[0].pricing.as_mut().ok_or("price")?;
            match change {
                0 => price.pricing_id = "different-terms".to_owned(),
                1 => price.valid_from_ns += 1,
                2 => price.valid_until_ns -= 1,
                _ => price.rate_card = RateCard::FreeLocal,
            }
            assert_ne!(canonical(&changed), priced_bytes);
            assert_eq!(
                restart_required_observer_field(Some(&priced), Some(&changed)),
                Some("semantic_observers.pricing"),
            );
        }
        let mut removed = priced.clone();
        removed.providers[0].pricing = None;
        assert_eq!(canonical(&removed), base_bytes);
        assert_eq!(
            restart_required_observer_field(Some(&priced), Some(&removed)),
            Some("semantic_observers.pricing"),
        );
        Ok(())
    }

    #[test]
    fn observer_pricing_refuses_unbounded_rates_unknown_fields_and_wrong_tiers() -> TestResult {
        for rate in [
            r#"{"kind":"per_token","input_micro_usd_per_1m":1,"output_micro_usd_per_1m":1}"#,
            r#"{"kind":"per_stream_hour","micro_usd_per_hour":1,"reference_fps_milli":1000}"#,
            r#"{"kind":"per_frame","micro_usd_per_frame":27,"min_billable_session_secs":1}"#,
            r#"{"kind":"per_frame","micro_usd_per_frame":27}"#,
            r#"{"kind":"per_frame","micro_usd_per_frame":-1,"min_billable_session_secs":0}"#,
            r#"{"kind":"per_frame","micro_usd_per_frame":27.5,"min_billable_session_secs":0}"#,
            r#"{"kind":"per_frame","micro_usd_per_frame":18446744073709551616,"min_billable_session_secs":0}"#,
            r#"{"kind":"free_local","inferred_discount":true}"#,
        ] {
            let pricing = format!(r#"{{
                "pricing_id":"owner","valid_from_ns":10,"valid_until_ns":20,"rate_card":{rate}
            }}"#);
            assert!(parse_pricing(&pricing).is_err(), "{rate}");
        }
        for pricing in [
            r#"{"pricing_id":"owner","valid_from_ns":20,"valid_until_ns":20,"rate_card":{"kind":"free_local"}}"#,
            r#"{"pricing_id":"owner","valid_from_ns":21,"valid_until_ns":20,"rate_card":{"kind":"free_local"}}"#,
            r#"{"pricing_id":"owner","valid_from_ns":10,"rate_card":{"kind":"free_local"}}"#,
            r#"{"pricing_id":"","valid_from_ns":10,"valid_until_ns":20,"rate_card":{"kind":"free_local"}}"#,
            r#"{"pricing_id":"owner","valid_from_ns":-1,"valid_until_ns":20,"rate_card":{"kind":"free_local"}}"#,
            r#"{"pricing_id":"owner","valid_from_ns":10,"valid_until_ns":20,"rate_card":{"kind":"free_local"},"api_key":"refused"}"#,
        ] {
            assert!(parse_pricing(pricing).is_err());
        }
        let valid = parse_pricing(r#"{
            "pricing_id":"owner","valid_from_ns":10,"valid_until_ns":20,
            "rate_card":{"kind":"free_local"}
        }"#)?;
        assert_eq!(
            valid.providers[0].pricing.as_ref().ok_or("price")?.request_cost_bound(10),
            Ok(0),
        );
        for tier in [
            ObserverExecutionTier::LocalPureRustFmpk,
            ObserverExecutionTier::ExternalCloudApi,
        ] {
            let mut invalid = valid.clone();
            invalid.providers[0].tier = tier;
            invalid.providers[0].secret_ref = Some("secret:observer:pricing-test".to_owned());
            assert!(invalid.validate().is_err());
        }
        Ok(())
    }
}
