#![forbid(unsafe_code)]
//! Non-blocking streaming semantic observer session manager, deterministic worker core, monotonic
//! monetary budget ledger, lazy zeroizing pre-roll ring, site-wide egress shaper, and mask-epoch
//! abort barrier (`SSO-10`).
//!
//! Semantic plane: `"authority"`.
//!
//! All concurrency uses bounded `std::sync::mpsc::sync_channel` queues and Asupersync-owned
//! [`ScopedWorkerGroup`] workers with cooperative cancellation (`WorkerCancelToken`). When no
//! permitted local or remote provider is configured, zero background workers are spawned.
//! `LocalOnly` contracts may use a verified in-process model but can never reach a remote tier. All arithmetic is strictly integer/fixed-point (zero `f32`/`f64`, zero `serde`, zero
//! `SystemTime`, and zero global locks).

use core::fmt;
use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fss_core::audio_governance::{AudioMode, AudioStageCapabilities};
use fss_core::semantic_observer::{
    BoundQuestion, ERR_OBSERVER_LEASE_EXPIRED_001, HeightProjectionModel,
    HypothesisTargetProjection, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
    ObserverResetReason, QuestionContract, QuestionSpec, RateCard, TemporalSupportClass,
};
use fss_core::{
    BudgetVector, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    CaptureInterval, ClockBasis, ContentDigest, RegionId, SensorId, TimestampNs,
};
use fss_ipc::{
    ERR_OBSERVER_BUDGET_EXCEEDED_001, MAX_IPC_OBSERVER_AUDIT_RECORDS, MAX_IPC_OBSERVER_CAMERAS,
    ObserverCameraStatusSnapshot, ObserverEgressAuditRecord, ObserverStatusSnapshot,
};
use fss_reference::ingest::privacy_mask::{MaskBinding, binding_digest};
use fss_reference::net::websocket::WsLimits;
use fss_reference::notify::x509::TlsTrustPolicy;
use fss_reference::observer_cognition::local_fmpk::{LOCAL_FMPK_DRIVER_ID, LocalFmpkObserver};
use fss_reference::observer_net::anthropic::{
    ANTHROPIC_DRIVER_ID, AnthropicAuthMode, AnthropicConfig, AnthropicObserver,
    DEFAULT_ANTHROPIC_VERSION,
};
use fss_reference::observer_net::dns::ObserverDnsPolicy;
use fss_reference::observer_net::firewall::{
    EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate, RedactedEgressFrame,
};
use fss_reference::observer_net::gemini::{
    DEFAULT_GEMINI_MAX_OUTPUT_TOKENS, GEMINI_DRIVER_ID, GeminiAuthMode, GeminiConfig,
    GeminiObserver, reject_gemini_url_api_key, validate_gemini_endpoint,
};
use fss_reference::observer_net::http_pool::HttpPoolConfig;
use fss_reference::observer_net::openai_compat::{
    DirectSecretLease, OPENAI_COMPAT_DRIVER_ID, OpenAiApiVariant, OpenAiAuthMode,
    OpenAiCompatConfig, OpenAiCompatObserver, StructuredOutputMode,
};
use fss_reference::observer_net::realtime_ws::{
    GEMINI_LIVE_DRIVER_ID, OPENAI_REALTIME_DRIVER_ID, RealtimeWsAuthMode, RealtimeWsConfig,
    RealtimeWsObserver, RealtimeWsProtocol, RealtimeWsSession,
};
use fss_reference::observer_net::span03::{
    PendingProductionSpan03Codec, RespanSpan03Config, RespanSpan03Driver, RespanSpan03Session,
    SPAN03_DRIVER_ID, SPAN03_WIRE_STATUS_PENDING, Span03AuthMode, Span03WireCodec,
};
use fss_reference::observer_net::systemone::{
    RespanPrivacyOptOut, SYSTEMONE_LAN_DRIVER_ID, SYSTEMONE_RESPAN_DRIVER_ID, SystemOneAuthMode,
    SystemOneBearerLease, SystemOneConfig, SystemOneObserver, SystemOneReasoningMode,
};
use fss_reference::observer_net::{
    ERR_OBSERVER_AUTH_001, ERR_OBSERVER_EGRESS_DENIED_001, ERR_OBSERVER_MASK_REQUIRED_001,
    ObserverBeatRequest, ObserverSessionConfig, ObserverStreamSession, ObserverTransportError,
    ProviderCapabilities, StatelessSemanticObserver,
};
use fss_runtime::asupersync_ops::{ScopedWorkerGroup, WorkerCancelToken, WorkerGroupBounds};
use fss_vault::OsEntropy;
use zeroize::{Zeroize, Zeroizing};

use crate::error::DaemonError;
use crate::observer_manifest::{
    DEFAULT_MAX_EGRESS_KBPS, MAX_DAEMON_OBSERVER_DEADLINE_MS, MAX_DAEMON_REASONING_BUDGET_MS,
    MAX_OBSERVER_PROVIDERS, MAX_PER_CAMERA_DAILY_CAPS, MAX_PRE_ROLL_FRAMES, MIN_IDLE_QUIESCE_SECS,
    ObserverBudgetConfig, ObserverOperatingMode, ObserverProviderEntry, ObserverSiteConfig,
    ObserverWatchContractEntry,
};
use crate::sensor::BackoffSchedule;
use crate::storage::SourceCustodyToken;

#[path = "observer_producer.rs"]
mod producer;
pub use producer::{ObserverProducerDisposition, ObserverProducerStatus};
pub(crate) use producer::ProductionObserverTicket;
use producer::ObserverProducerState;

/// Bounded command queue capacity between [`ObserverSessionManager`] callers and the worker core.
pub const DEFAULT_CMD_CHANNEL_BOUND: usize = 32;
/// Bounded outbound event queue capacity drained non-blockingly per supervisor tick.
pub const DEFAULT_EVENT_CHANNEL_BOUND: usize = 64;
/// Maximum number of [`ObserverSupervisorEvent`] entries drained per call to
/// [`ObserverSessionManager::drain_events_nonblocking`].
pub const MAX_OBSERVER_EVENTS_PER_TICK: usize = 32;
/// Maximum drain timeout in milliseconds when shutting down the observer worker group (`1.5 s`).
pub const MAX_DAEMON_WS_DRAIN_MS: u64 = 1_500;
/// Hard TTL upper bound in nanoseconds for scoped `fss-vault` observer secret leases (`900 s`).
pub const MAX_OBSERVER_LEASE_TTL_NS: i128 = 900_i128 * 1_000_000_000;
/// Relative state filename holding the monotonic atomic monetary budget ledger.
pub const OBSERVER_BUDGET_FILENAME: &str = "observer_budget.bin";
/// Relative state filename holding the bounded egress audit record tail.
pub const OBSERVER_AUDIT_FILENAME: &str = "observer_egress_audit.bin";

const BUDGET_MAGIC: &[u8; 4] = b"FSOB";
const AUDIT_MAGIC: &[u8; 4] = b"FSOA";
const STATE_FORMAT_VERSION: u16 = 1;
const STATE_HEADER_LEN: usize = 4 + 2 + 4;
const STATE_CHECKSUM_LEN: usize = 32;
const MAX_OBSERVER_STATE_FILE_BYTES: usize = 1024 * 1024;
const STATE_SUBDIR: &str = "state";
const SESSION_ID_PREFIX: &str = "obs:";
const MAX_SEEN_SESSION_IDS: usize = 1_024;
const MAX_PENDING_RESETS_PER_CAMERA: usize = 16;
const MAX_PRIORITY_EVENTS: usize = 64;
const MAX_IPC_ERROR_ID_BYTES: usize = 128;
const MAX_COMMANDS_PER_STEP: usize = 64;
const MAX_BEATS_PER_CAMERA_PER_STEP: usize = 8;
const MAX_RECENT_WAKES: usize = 8;
const WAKE_STORM_WINDOW_NS: i128 = 60_i128 * 1_000_000_000;
const NS_PER_SEC: i128 = 1_000_000_000;
const NS_PER_MS: i128 = 1_000_000;
const NS_PER_DAY: i128 = 86_400_i128 * NS_PER_SEC;
const DEFAULT_RECONNECT_MIN_MS: u64 = 250;
const DEFAULT_RECONNECT_MAX_MS: u64 = 30_000;
const WORKER_IDLE_SLEEP: Duration = Duration::from_millis(5);
const WORKER_CANCEL_SLICE: Duration = Duration::from_millis(2);
const MAX_TEMP_CREATE_ATTEMPTS: u32 = 32;

// Internal framing tags intentionally avoid registered `fss.*.vN` canonical-domain syntax.
const BUDGET_CHECKSUM_TAG: &[u8] = b"fss-internal-observer-budget-state-v1";
const AUDIT_CHECKSUM_TAG: &[u8] = b"fss-internal-observer-egress-audit-v1";

/// Five-rung monetary conservation ladder driven by exact integer cross-multiplication.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ObserverBudgetRung {
    /// `< 70%` of every active monetary cap (`100%` target cadence).
    #[default]
    Rung0Nominal = 0,
    /// `70%..85%` of worst active monetary cap (`75%` target cadence).
    Rung1Conserve75 = 1,
    /// `85%..95%` of worst active monetary cap (`50%` target cadence).
    Rung2Conserve50 = 2,
    /// `95%..100%` of worst active monetary cap (`50%` cadence, `high_loss` traffic only).
    Rung3HighLossReserve = 3,
    /// `>= 100%` of any active monetary cap (`0%` cadence; forced local-only fallback).
    Rung4LocalOnly = 4,
}

impl ObserverBudgetRung {
    /// Returns the numeric rung index (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the canonical snapshot label string.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Rung0Nominal => "nominal_100pct",
            Self::Rung1Conserve75 => "conserve_75pct",
            Self::Rung2Conserve50 => "conserve_50pct",
            Self::Rung3HighLossReserve => "high_loss_only",
            Self::Rung4LocalOnly => "local_only",
        }
    }

    /// Returns the integer percentage (`0..=100`) scaling `target_fps_millihz`.
    #[must_use]
    pub const fn fps_scale_pct(self) -> u8 {
        match self {
            Self::Rung0Nominal => 100,
            Self::Rung1Conserve75 => 75,
            Self::Rung2Conserve50 | Self::Rung3HighLossReserve => 50,
            Self::Rung4LocalOnly => 0,
        }
    }
}

/// Billing source classification passed to [`ObserverMonetaryBudget::record_charge`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ObserverChargeKind {
    /// Continuous, burst, heartbeat, or investigation streaming beat/frame charge.
    StreamBeat,
    /// Periodic stateless drift cross-check call.
    DriftCheck,
    /// Optional single-shot advisory adjudication call (for example `span-02`).
    Span02Adjudication,
}

/// Persisted snapshot of the daemon's monotonic observer monetary counters (`observer_budget.bin`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PersistedObserverBudget {
    /// Cumulative billable micro-USD spend tracked for the session pool.
    pub session_spend_micro_usd: u64,
    /// Monotonic UTC day ordinal (`unix_ns.div_euclid(86_400s)`).
    pub daily_day_index: i64,
    /// Cumulative billable micro-USD spend during `daily_day_index`.
    pub daily_spend_micro_usd: u64,
    /// Monotonic proleptic Gregorian UTC month index (`year * 12 + (month - 1)`).
    pub monthly_ym_index: i32,
    /// Cumulative billable micro-USD spend during `monthly_ym_index`.
    pub monthly_spend_micro_usd: u64,
    /// Per-camera UTC daily spend keyed by canonical sensor ID string.
    pub per_camera_daily_spend: BTreeMap<String, u64>,
    /// Cumulative remote frames transmitted across restarts.
    pub total_frames_sent: u64,
    /// Cumulative frames admitted by active watch contracts across restarts.
    pub total_frames_admitted: u64,
    /// Cumulative remote payload bytes sent across restarts.
    pub total_bytes_sent: u64,
    /// Cumulative masked frames sent (canonical mask policy or extra manifest mask active).
    pub total_masked_frames_sent: u64,
    /// Cumulative remote frames dispatched with provider-logging opt-out requested.
    pub total_opt_out_frames_sent: u64,
    /// Cumulative unbilled reasoning tokens observed (strictly excluded from monetary spend).
    pub unbilled_reasoning_tokens: u64,
}

impl PersistedObserverBudget {
    /// Evaluates the active five-rung ladder against `cfg` using exact `u128` cross-multiplication.
    #[must_use]
    pub fn current_rung(&self, cfg: &ObserverBudgetConfig) -> ObserverBudgetRung {
        compute_budget_rung(
            self.session_spend_micro_usd,
            self.daily_spend_micro_usd,
            self.monthly_spend_micro_usd,
            cfg,
        )
    }
}

/// Live monotonic observer monetary budget tracker and sibling [`BudgetVector`] accumulator.
///
/// Unbilled reasoning tokens are accounted solely in `unbilled_reasoning_tokens` and never add
/// micro-USD spend or billable `BudgetVector::tokens`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ObserverMonetaryBudget {
    /// Cumulative billable micro-USD spend tracked for the session pool.
    pub session_spend_micro_usd: u64,
    /// Monotonic UTC day ordinal (`unix_ns.div_euclid(86_400s)`).
    pub daily_day_index: i64,
    /// Cumulative billable micro-USD spend during `daily_day_index`.
    pub daily_spend_micro_usd: u64,
    /// Monotonic proleptic Gregorian UTC month index (`year * 12 + (month - 1)`).
    pub monthly_ym_index: i32,
    /// Cumulative billable micro-USD spend during `monthly_ym_index`.
    pub monthly_spend_micro_usd: u64,
    /// Per-camera UTC daily spend keyed by canonical sensor ID string.
    pub per_camera_daily_spend: BTreeMap<String, u64>,
    /// Cumulative remote frames transmitted.
    pub total_frames_sent: u64,
    /// Cumulative frames admitted by active watch contracts.
    pub total_frames_admitted: u64,
    /// Cumulative remote payload bytes sent.
    pub total_bytes_sent: u64,
    /// Cumulative masked frames sent.
    pub total_masked_frames_sent: u64,
    /// Cumulative remote frames transmitted with logging opt-out requested.
    pub total_opt_out_frames_sent: u64,
    /// Cumulative unbilled reasoning tokens observed (never charged to spend or `tokens`).
    pub unbilled_reasoning_tokens: u64,
    /// Sibling 11-dimension integer resource usage accumulator (zero floating-point writes).
    pub budget_vector: BudgetVector,
}

impl ObserverMonetaryBudget {
    /// Constructs a zeroed ledger anchored at the UTC day and month containing `now_ns`.
    #[must_use]
    pub fn new_at(now_ns: i128) -> Self {
        let day = utc_day_index(now_ns);
        Self {
            daily_day_index: day,
            monthly_ym_index: utc_ym_index(day),
            budget_vector: BudgetVector::ZERO,
            ..Self::default()
        }
    }

    /// Loads `state_dir/observer_budget.bin` fail-closed, or initializes a fresh ledger at `now_ns`
    /// if the file does not yet exist.
    pub fn load_or_init(state_dir: &Path, now_ns: i128) -> Result<Self, DaemonError> {
        let path = state_dir.join(OBSERVER_BUDGET_FILENAME);
        let Some(persisted) = read_persisted_budget_file(&path)? else {
            return Ok(Self::new_at(now_ns));
        };
        let mut live = Self::from_persisted(persisted);
        live.rollover_if_advanced(now_ns);
        Ok(live)
    }

    /// Atomically persists the budget ledger to `state_dir/observer_budget.bin` (`0600` on Unix)
    /// using a sibling temporary file, `sync_all`, and rename.
    pub fn save_atomic(&self, state_dir: &Path) -> Result<(), DaemonError> {
        if self.per_camera_daily_spend.len() > MAX_PER_CAMERA_DAILY_CAPS {
            return Err(DaemonError::InvalidConfig {
                detail: format!(
                    "observer_budget.bin per-camera map length {} exceeds bound {MAX_PER_CAMERA_DAILY_CAPS}",
                    self.per_camera_daily_spend.len()
                ),
            });
        }
        let mut enc = CanonicalEncoder::new();
        enc.u64(self.session_spend_micro_usd);
        enc.u64(u64::from_be_bytes(self.daily_day_index.to_be_bytes()));
        enc.u64(self.daily_spend_micro_usd);
        enc.u32(u32::from_be_bytes(self.monthly_ym_index.to_be_bytes()));
        enc.u64(self.monthly_spend_micro_usd);
        enc.u64(self.per_camera_daily_spend.len() as u64);
        for (sensor_id, &spend) in &self.per_camera_daily_spend {
            enc.text(sensor_id);
            enc.u64(spend);
        }
        enc.u64(self.total_frames_sent);
        enc.u64(self.total_frames_admitted);
        enc.u64(self.total_bytes_sent);
        enc.u64(self.total_masked_frames_sent);
        enc.u64(self.total_opt_out_frames_sent);
        enc.u64(self.unbilled_reasoning_tokens);
        let framed = frame_state_record(BUDGET_MAGIC, BUDGET_CHECKSUM_TAG, &enc.finish())?;
        write_atomic_file(state_dir, OBSERVER_BUDGET_FILENAME, &framed)
    }

    /// Returns a cloned [`PersistedObserverBudget`] view of this ledger.
    #[must_use]
    pub fn to_persisted(&self) -> PersistedObserverBudget {
        PersistedObserverBudget {
            session_spend_micro_usd: self.session_spend_micro_usd,
            daily_day_index: self.daily_day_index,
            daily_spend_micro_usd: self.daily_spend_micro_usd,
            monthly_ym_index: self.monthly_ym_index,
            monthly_spend_micro_usd: self.monthly_spend_micro_usd,
            per_camera_daily_spend: self.per_camera_daily_spend.clone(),
            total_frames_sent: self.total_frames_sent,
            total_frames_admitted: self.total_frames_admitted,
            total_bytes_sent: self.total_bytes_sent,
            total_masked_frames_sent: self.total_masked_frames_sent,
            total_opt_out_frames_sent: self.total_opt_out_frames_sent,
            unbilled_reasoning_tokens: self.unbilled_reasoning_tokens,
        }
    }

    fn from_persisted(p: PersistedObserverBudget) -> Self {
        Self {
            session_spend_micro_usd: p.session_spend_micro_usd,
            daily_day_index: p.daily_day_index,
            daily_spend_micro_usd: p.daily_spend_micro_usd,
            monthly_ym_index: p.monthly_ym_index,
            monthly_spend_micro_usd: p.monthly_spend_micro_usd,
            per_camera_daily_spend: p.per_camera_daily_spend,
            total_frames_sent: p.total_frames_sent,
            total_frames_admitted: p.total_frames_admitted,
            total_bytes_sent: p.total_bytes_sent,
            total_masked_frames_sent: p.total_masked_frames_sent,
            total_opt_out_frames_sent: p.total_opt_out_frames_sent,
            unbilled_reasoning_tokens: p.unbilled_reasoning_tokens,
            budget_vector: BudgetVector::ZERO,
        }
    }

    /// Rolls UTC day and month spend buckets forward strictly monotonically (ignoring backward
    /// clock skew so caps can never be reset by stepping the clock backward).
    pub fn rollover_if_advanced(&mut self, now_ns: i128) {
        let day = utc_day_index(now_ns);
        if day > self.daily_day_index {
            self.daily_day_index = day;
            self.daily_spend_micro_usd = 0;
            self.per_camera_daily_spend.clear();
        }
        let ym = utc_ym_index(day);
        if ym > self.monthly_ym_index {
            self.monthly_ym_index = ym;
            self.monthly_spend_micro_usd = 0;
        }
    }

    /// Computes the active conservation rung (`0..=4`) across all non-zero configured pools.
    #[must_use]
    pub fn current_rung(&self, cfg: &ObserverBudgetConfig) -> ObserverBudgetRung {
        compute_budget_rung(
            self.session_spend_micro_usd,
            self.daily_spend_micro_usd,
            self.monthly_spend_micro_usd,
            cfg,
        )
    }

    /// Checks whether `estimated_cost_micro_usd` is admitted for `sensor_id` without breaching any
    /// active cap, per-camera daily quota, or the protected `high_loss_reserve_pct` slice.
    pub fn admit_spend(
        &self,
        cfg: &ObserverBudgetConfig,
        sensor_id: &str,
        estimated_cost_micro_usd: u64,
        high_loss: bool,
    ) -> Result<ObserverBudgetRung, &'static str> {
        let rung = self.current_rung(cfg);
        if rung == ObserverBudgetRung::Rung4LocalOnly {
            return Err(ERR_OBSERVER_BUDGET_EXCEEDED_001);
        }
        if !high_loss && rung == ObserverBudgetRung::Rung3HighLossReserve {
            return Err(ERR_OBSERVER_BUDGET_EXCEEDED_001);
        }
        let non_reserve_pct = 100_u8.saturating_sub(cfg.high_loss_reserve_pct);
        for (spend, cap) in [
            (self.session_spend_micro_usd, cfg.session_cap_micro_usd),
            (self.daily_spend_micro_usd, cfg.daily_cap_micro_usd),
            (self.monthly_spend_micro_usd, cfg.monthly_cap_micro_usd),
        ] {
            if cap == 0 {
                continue;
            }
            let projected = spend
                .checked_add(estimated_cost_micro_usd)
                .ok_or(ERR_OBSERVER_BUDGET_EXCEEDED_001)?;
            if projected > cap {
                return Err(ERR_OBSERVER_BUDGET_EXCEEDED_001);
            }
            if !high_loss
                && cfg.high_loss_reserve_pct > 0
                && ratio_exceeds_pct(projected, cap, non_reserve_pct)
            {
                return Err(ERR_OBSERVER_BUDGET_EXCEEDED_001);
            }
        }
        if let Some(&cam_cap) = cfg.per_camera_daily_caps_micro_usd.get(sensor_id)
            && cam_cap > 0
        {
            let cam_spend = self
                .per_camera_daily_spend
                .get(sensor_id)
                .copied()
                .unwrap_or(0);
            let projected = cam_spend
                .checked_add(estimated_cost_micro_usd)
                .ok_or(ERR_OBSERVER_BUDGET_EXCEEDED_001)?;
            if projected > cam_cap {
                return Err(ERR_OBSERVER_BUDGET_EXCEEDED_001);
            }
        }
        Ok(rung)
    }

    /// Records a monotonic charge or committed request maximum and updates `budget_vector`.
    /// Ambiguous request reservations remain debited; these counters are conservative budget
    /// consumption, not a claim that a provider confirmed billing.
    ///
    /// `reasoning_tokens_unbilled` is tracked separately for observability and **never** billed
    /// to any micro-USD pool or `budget_vector.tokens`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_charge(
        &mut self,
        _cfg: &ObserverBudgetConfig,
        now_ns: i128,
        sensor_id: &str,
        _kind: ObserverChargeKind,
        billable_micro_usd: u64,
        billable_tokens: u64,
        reasoning_tokens_unbilled: u64,
        network_bytes: u64,
    ) {
        self.rollover_if_advanced(now_ns);
        self.session_spend_micro_usd = self
            .session_spend_micro_usd
            .saturating_add(billable_micro_usd);
        self.daily_spend_micro_usd = self.daily_spend_micro_usd.saturating_add(billable_micro_usd);
        self.monthly_spend_micro_usd = self
            .monthly_spend_micro_usd
            .saturating_add(billable_micro_usd);
        if billable_micro_usd > 0 {
            if let Some(entry) = self.per_camera_daily_spend.get_mut(sensor_id) {
                *entry = entry.saturating_add(billable_micro_usd);
            } else if self.per_camera_daily_spend.len() < MAX_PER_CAMERA_DAILY_CAPS {
                self.per_camera_daily_spend
                    .insert(sensor_id.to_owned(), billable_micro_usd);
            }
        }
        self.unbilled_reasoning_tokens = self
            .unbilled_reasoning_tokens
            .saturating_add(reasoning_tokens_unbilled);
        self.budget_vector.tokens = self.budget_vector.tokens.saturating_add(billable_tokens);
        self.budget_vector.network_bytes = self
            .budget_vector
            .network_bytes
            .saturating_add(network_bytes);
        self.budget_vector.bytes = self.budget_vector.bytes.saturating_add(network_bytes);
        self.budget_vector.model_calls = self.budget_vector.model_calls.saturating_add(1);
    }

    /// Increments the cumulative admitted-frame counter.
    pub fn record_frame_admitted(&mut self) {
        self.total_frames_admitted = self.total_frames_admitted.saturating_add(1);
    }

    /// Increments cumulative outbound frame, byte, masked-frame, and opt-out counters.
    pub fn record_egress_frame(&mut self, bytes_sent: u64, masked: bool, opt_out: bool) {
        self.total_frames_sent = self.total_frames_sent.saturating_add(1);
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(bytes_sent);
        if masked {
            self.total_masked_frames_sent = self.total_masked_frames_sent.saturating_add(1);
        }
        if opt_out {
            self.total_opt_out_frames_sent = self.total_opt_out_frames_sent.saturating_add(1);
        }
    }

    /// Returns the UTC daily spend accrued for `sensor_id` in micro-USD.
    #[must_use]
    pub fn camera_daily_spend(&self, sensor_id: &str) -> u64 {
        self.per_camera_daily_spend
            .get(sensor_id)
            .copied()
            .unwrap_or(0)
    }
}

/// Reads `<deployment_root>/state/observer_budget.bin` offline for read-only CLI inspection.
///
/// Returns `Ok(None)` if the file does not exist and fails closed on symlinks, oversized files,
/// corrupt headers, or SHA-256 checksum mismatches.
pub fn load_offline_observer_budget(
    root: &Path,
) -> Result<Option<PersistedObserverBudget>, DaemonError> {
    let path = root.join(STATE_SUBDIR).join(OBSERVER_BUDGET_FILENAME);
    read_persisted_budget_file(&path)
}

/// Reads `<deployment_root>/state/observer_egress_audit.bin` offline, optionally retaining only
/// records with `timestamp_ns >= since_unix_ns`.
pub fn load_offline_observer_egress_audit(
    root: &Path,
    since_unix_ns: Option<i128>,
) -> Result<Vec<ObserverEgressAuditRecord>, DaemonError> {
    let path = root.join(STATE_SUBDIR).join(OBSERVER_AUDIT_FILENAME);
    let mut records: Vec<ObserverEgressAuditRecord> = read_egress_audit_file(&path)?.into();
    if let Some(since) = since_unix_ns {
        records.retain(|rec| rec.timestamp_ns >= since);
    }
    Ok(records)
}

/// Six-tuple identity tag for a buffered raw masked downscaled pre-roll frame.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PreRollSlotKey {
    /// Canonical `MaskBinding` digest active when the frame was masked.
    pub mask_binding_digest: ContentDigest,
    /// Canonical digest of extra manifest egress masks.
    pub egress_extra_mask_digest: ContentDigest,
    /// Canonical digest of caller-supplied OSD ignore rectangles.
    pub osd_ignore_digest: ContentDigest,
    /// Source decoded frame dimensions `(width, height)`.
    pub source_dims: (u32, u32),
    /// Monotonic source stream generation ordinal.
    pub stream_generation: u64,
    /// Original retained source frame sequence within `stream_generation`.
    pub source_frame_sequence: u64,
    /// Content digest of the retained source frame.
    pub source_frame_digest: ContentDigest,
}

type StreamInvariantTuple = (ContentDigest, ContentDigest, ContentDigest, (u32, u32), u64);

impl PreRollSlotKey {
    /// Returns the five stream/mask invariants whose change invalidates the entire pre-roll ring.
    #[must_use]
    pub const fn stream_invariants(&self) -> StreamInvariantTuple {
        (
            self.mask_binding_digest,
            self.egress_extra_mask_digest,
            self.osd_ignore_digest,
            self.source_dims,
            self.stream_generation,
        )
    }
}

/// Unencoded masked downscaled RGB frame retained inside [`PreRollFrameRing`] until burst wake.
#[derive(Eq, PartialEq)]
pub struct PreRollRawSlot {
    // Present only for the production masked-perception handoff.
    production_ticket: Option<ProductionObserverTicket>,
    /// Mask, geometry, generation, and exact source frame identity.
    pub key: PreRollSlotKey,
    /// Host-monotonic source custody timestamp in nanoseconds (the legacy field name is kept).
    /// Original media PTS remains a separate property of the retained source.
    pub pts_ns: i128,
    /// Authoritative camera `mask_epoch` observed when masking the frame.
    pub mask_epoch: u64,
    /// Masked downscaled RGB pixel buffer scrubbed on drop or eviction.
    pub masked_downscaled_rgb: Zeroizing<Vec<u8>>,
    /// Requests provider-logging opt-out when this slot is flushed.
    pub opt_out_requested: bool,
    /// Estimated billable egress cost in integer micro-USD recorded when this slot entered pre-roll.
    pub estimated_cost_micro_usd: u64,
}

impl fmt::Debug for PreRollRawSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreRollRawSlot")
            .field("key", &self.key)
            .field("pts_ns", &self.pts_ns)
            .field("mask_epoch", &self.mask_epoch)
            .field("rgb_len", &self.masked_downscaled_rgb.len())
            .field("opt_out_requested", &self.opt_out_requested)
            .field("estimated_cost_micro_usd", &self.estimated_cost_micro_usd)
            .finish()
    }
}

enum PreRollPushReject {
    DuplicatePts(PreRollRawSlot),
    OverCapacity(PreRollRawSlot),
}

/// Bounded zeroizing FIFO ring of masked downscaled RGB frames invalidated immediately on any
/// change in its 5-tuple stream/mask invariants or any PTS gap exceeding `max_gap_for_memory_ns`.
pub struct PreRollFrameRing {
    max_frames: usize,
    max_bytes: usize,
    max_gap_for_memory_ns: i128,
    current_bytes: usize,
    active_invariants: Option<StreamInvariantTuple>,
    last_pts_ns: Option<i128>,
    slots: VecDeque<PreRollRawSlot>,
}

impl PreRollFrameRing {
    /// Creates an empty bounded pre-roll ring.
    #[must_use]
    pub fn new(max_frames: usize, max_bytes: usize, max_gap_for_memory_ns: i128) -> Self {
        Self {
            max_frames,
            max_bytes,
            max_gap_for_memory_ns: max_gap_for_memory_ns.max(1),
            current_bytes: 0,
            active_invariants: None,
            last_pts_ns: None,
            slots: VecDeque::with_capacity(max_frames.min(MAX_PRE_ROLL_FRAMES)),
        }
    }

    /// Returns the number of currently buffered frames.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` when no frames are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Returns total buffered RGB byte count.
    #[must_use]
    pub const fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    /// Inserts `slot`, clearing and zeroizing prior contents first whenever any of the five
    /// stream/mask invariants changes, `pts_ns` steps backward, or the PTS delta exceeds
    /// `max_gap_for_memory_ns` (even if `slot` itself is over capacity). Evicts and zeroizes
    /// oldest frames to stay within bounds.
    ///
    /// Returns `false` (zeroizing `slot`) when `slot.pts_ns` duplicates the newest retained
    /// frame timestamp, `max_frames == 0`, or `slot` alone exceeds `max_bytes`.
    pub fn push(&mut self, slot: PreRollRawSlot) -> bool {
        // Keep one ticketed idle frame: the second camera reservation remains available
        // for a fresh sample or motion wake. Half the site budget stays available for wakes.
        if let Some(ticket) = &slot.production_ticket {
            if !ticket.may_retain_preroll() { ticket.note_shed(); return false; }
            while let Some(index) = self.slots.iter().position(|old| old.production_ticket.is_some()) {
                if let Some(mut old) = self.slots.remove(index) {
                    self.current_bytes = self.current_bytes.saturating_sub(old.masked_downscaled_rgb.len());
                    if let Some(ticket) = &old.production_ticket { ticket.note_shed(); }
                    old.masked_downscaled_rgb.zeroize();
                }
            }
        }
        match self.push_checked(slot) {
            Ok(()) => true,
            Err(PreRollPushReject::DuplicatePts(mut rejected) | PreRollPushReject::OverCapacity(mut rejected)) => {
                if let Some(ticket) = &rejected.production_ticket { ticket.note_shed(); }
                rejected.masked_downscaled_rgb.zeroize();
                false
            }
        }
    }

    fn push_checked(&mut self, slot: PreRollRawSlot) -> Result<(), PreRollPushReject> {
        let inv = slot.key.stream_invariants();
        let max_gap = u128::try_from(self.max_gap_for_memory_ns).unwrap_or(0);
        if self.active_invariants.is_some_and(|cur| cur != inv) {
            self.clear_and_zeroize();
        } else if let Some(prev_pts) = self.last_pts_ns {
            if slot.pts_ns == prev_pts {
                return Err(PreRollPushReject::DuplicatePts(slot));
            }
            if slot.pts_ns < prev_pts || slot.pts_ns.abs_diff(prev_pts) > max_gap {
                self.clear_and_zeroize();
            }
        }
        let slot_len = slot.masked_downscaled_rgb.len();
        if self.max_frames == 0 || slot_len > self.max_bytes {
            return Err(PreRollPushReject::OverCapacity(slot));
        }
        while self.slots.len() >= self.max_frames
            || self.current_bytes.saturating_add(slot_len) > self.max_bytes
        {
            if let Some(mut evicted) = self.slots.pop_front() {
                self.current_bytes = self
                    .current_bytes
                    .saturating_sub(evicted.masked_downscaled_rgb.len());
                evicted.masked_downscaled_rgb.zeroize();
            } else {
                break;
            }
        }
        self.current_bytes = self.current_bytes.saturating_add(slot_len);
        self.active_invariants = Some(inv);
        self.last_pts_ns = Some(slot.pts_ns);
        self.slots.push_back(slot);
        Ok(())
    }

    /// Drains buffered slots oldest-first on burst wake, discarding and zeroizing any duplicate
    /// frame whose `pts_ns <= last_sent_frame_pts_ns`.
    pub fn drain_for_wake(&mut self, last_sent_frame_pts_ns: Option<i128>) -> Vec<PreRollRawSlot> {
        let mut out = Vec::with_capacity(self.slots.len());
        while let Some(mut slot) = self.slots.pop_front() {
            if last_sent_frame_pts_ns.is_some_and(|last| slot.pts_ns <= last) {
                slot.masked_downscaled_rgb.zeroize();
            } else {
                out.push(slot);
            }
        }
        self.current_bytes = 0;
        self.active_invariants = None;
        self.last_pts_ns = None;
        out
    }

    /// Immediately clears all retained slots and overwrites every pixel buffer with zeros.
    pub fn clear_and_zeroize(&mut self) {
        while let Some(mut slot) = self.slots.pop_front() {
            slot.masked_downscaled_rgb.zeroize();
        }
        self.current_bytes = 0;
        self.active_invariants = None;
        self.last_pts_ns = None;
    }

    /// Applies updated ring capacity and gap bounds, zeroizing any prefix preceding a PTS gap
    /// exceeding the tightened `max_gap_for_memory_ns` as well as oldest overflow frames.
    pub fn reconfigure(&mut self, max_frames: usize, max_bytes: usize, max_gap_for_memory_ns: i128) {
        self.max_frames = max_frames;
        self.max_bytes = max_bytes;
        self.max_gap_for_memory_ns = max_gap_for_memory_ns.max(1);
        if self.max_frames == 0 || self.max_bytes == 0 {
            self.clear_and_zeroize();
            return;
        }
        let max_gap = u128::try_from(self.max_gap_for_memory_ns).unwrap_or(0);
        if self.slots.len() >= 2 {
            let mut drop_prefix_len = 0_usize;
            for idx in (1..self.slots.len()).rev() {
                let prev_pts = self.slots[idx - 1].pts_ns;
                let cur_pts = self.slots[idx].pts_ns;
                if cur_pts <= prev_pts || cur_pts.abs_diff(prev_pts) > max_gap {
                    drop_prefix_len = idx;
                    break;
                }
            }
            for _ in 0..drop_prefix_len {
                if let Some(mut evicted) = self.slots.pop_front() {
                    self.current_bytes = self
                        .current_bytes
                        .saturating_sub(evicted.masked_downscaled_rgb.len());
                    evicted.masked_downscaled_rgb.zeroize();
                }
            }
        }
        while self.slots.len() > self.max_frames || self.current_bytes > self.max_bytes {
            if let Some(mut evicted) = self.slots.pop_front() {
                self.current_bytes = self
                    .current_bytes
                    .saturating_sub(evicted.masked_downscaled_rgb.len());
                evicted.masked_downscaled_rgb.zeroize();
            } else {
                break;
            }
        }
        if self.slots.is_empty() {
            self.active_invariants = None;
            self.last_pts_ns = None;
        } else {
            self.last_pts_ns = self.slots.back().map(|s| s.pts_ns);
        }
    }
}

impl Drop for PreRollFrameRing {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

/// Pure-integer site-wide egress token bucket metered in bits with 1-second burst capacity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressTokenBucket {
    rate_bps: u64,
    capacity_bits: u64,
    tokens_bits: u64,
    last_refill_ns: i128,
}

impl EgressTokenBucket {
    /// Creates a full token bucket configured for `max_egress_kbps` (`>= 1`).
    #[must_use]
    pub fn new(max_egress_kbps: u32, now_ns: i128) -> Self {
        let rate_bps = u64::from(max_egress_kbps.max(1)).saturating_mul(1_000);
        let capacity_bits = rate_bps.max(1_000);
        Self {
            rate_bps,
            capacity_bits,
            tokens_bits: capacity_bits,
            last_refill_ns: now_ns,
        }
    }

    /// Updates `max_egress_kbps` live and clamps buffered burst tokens to the new capacity.
    pub fn set_max_egress_kbps(&mut self, max_egress_kbps: u32) {
        self.rate_bps = u64::from(max_egress_kbps.max(1)).saturating_mul(1_000);
        self.capacity_bits = self.rate_bps.max(1_000);
        self.tokens_bits = self.tokens_bits.min(self.capacity_bits);
    }

    /// Returns currently available tokens in bits without refilling.
    #[must_use]
    pub const fn tokens_bits(&self) -> u64 {
        self.tokens_bits
    }

    /// Monotonically refills tokens when `now_ns > last_refill_ns` using overflow-safe `u128` math.
    pub fn refill(&mut self, now_ns: i128) {
        if now_ns <= self.last_refill_ns {
            return;
        }
        let elapsed_ns = now_ns.abs_diff(self.last_refill_ns);
        let rate = u128::from(self.rate_bps);
        let added = elapsed_ns.saturating_mul(rate) / 1_000_000_000_u128;
        if added == 0 {
            return;
        }
        let added_u64 = u64::try_from(added).unwrap_or(u64::MAX);
        self.tokens_bits = self.tokens_bits.saturating_add(added_u64).min(self.capacity_bits);
        if self.tokens_bits >= self.capacity_bits {
            self.last_refill_ns = now_ns;
        } else {
            let consumed_ns = added.saturating_mul(1_000_000_000_u128).div_ceil(rate);
            let step = i128::try_from(consumed_ns).unwrap_or(i128::MAX);
            self.last_refill_ns = self.last_refill_ns.saturating_add(step).min(now_ns);
        }
    }

    /// Attempts to debit `bytes * 8` bits after refilling at `now_ns`.
    pub fn try_consume_bytes(&mut self, bytes: u64, now_ns: i128) -> bool {
        self.refill(now_ns);
        let Some(needed_bits) = bytes.checked_mul(8) else {
            return false;
        };
        if self.tokens_bits >= needed_bits {
            self.tokens_bits -= needed_bits;
            true
        } else {
            false
        }
    }

    /// Minimum spacing in nanoseconds when flushing buffered pre-roll frames (`<= 2 * target_fps`).
    #[must_use]
    pub fn min_preroll_interval_ns(target_fps_millihz: u32) -> i128 {
        let denom = u128::from(target_fps_millihz).saturating_mul(2).max(1);
        let interval = (1_000_000_000_000_u128 / denom).max(1);
        i128::try_from(interval).unwrap_or(i128::MAX)
    }

    /// Drops and zeroizes oldest pre-roll slots from `queue` until the front slot fits inside the
    /// refilled bucket (or `queue` becomes empty), returning the number of decimated frames.
    pub fn decimate_oldest_preroll(
        &mut self,
        queue: &mut VecDeque<PreRollRawSlot>,
        now_ns: i128,
        estimated_bytes: impl Fn(&PreRollRawSlot) -> u64,
    ) -> u64 {
        self.refill(now_ns);
        let mut dropped = 0_u64;
        while let Some(front) = queue.front() {
            let fits = estimated_bytes(front)
                .checked_mul(8)
                .is_some_and(|bits| bits <= self.tokens_bits);
            if fits {
                break;
            }
            if let Some(mut evicted) = queue.pop_front() {
                evicted.masked_downscaled_rgb.zeroize();
                dropped = dropped.saturating_add(1);
            }
        }
        dropped
    }
}

/// Per-camera abortable cloned [`TcpStream`] slot allowing synchronous shutdown outside the worker.
#[derive(Clone, Default)]
pub struct AbortableSocketSlot {
    active_tcp: Arc<Mutex<Option<TcpStream>>>,
}

impl fmt::Debug for AbortableSocketSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_socket = self
            .active_tcp
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        f.debug_struct("AbortableSocketSlot")
            .field("has_socket", &has_socket)
            .finish()
    }
}

impl AbortableSocketSlot {
    /// Registers or clears the active TCP handle bound to a camera's open observer session.
    pub fn register(&self, stream: Option<TcpStream>) {
        if let Ok(mut guard) = self.active_tcp.lock() {
            *guard = stream;
        }
    }

    /// Detaches any registered TCP handle without shutting it down.
    pub fn clear(&self) {
        self.register(None);
    }

    /// Detaches the active TCP handle and calls `Shutdown::Both` to wake blocked socket I/O.
    pub fn abort(&self) {
        let taken = self.active_tcp.lock().ok().and_then(|mut guard| guard.take());
        if let Some(stream) = taken {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// Per-camera atomic `mask_epoch` generation fence paired with an [`AbortableSocketSlot`].
#[derive(Clone, Debug)]
pub struct MaskEpochBarrier {
    mask_epoch: Arc<AtomicU64>,
    socket: AbortableSocketSlot,
}

impl Default for MaskEpochBarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl MaskEpochBarrier {
    /// Initializes a barrier starting at `mask_epoch = 1` with no attached socket.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mask_epoch: Arc::new(AtomicU64::new(1)),
            socket: AbortableSocketSlot::default(),
        }
    }

    /// Atomically increments `mask_epoch` (`SeqCst`), aborts any registered TCP socket via
    /// `Shutdown::Both`, and returns the new epoch.
    pub fn bump_and_abort(&self) -> u64 {
        let next = self.bump_epoch();
        self.abort_socket();
        next
    }

    fn bump_epoch(&self) -> u64 {
        self.mask_epoch.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    fn abort_socket(&self) {
        self.socket.abort();
    }

    /// Reads the current authoritative `mask_epoch` (`SeqCst`).
    #[must_use]
    pub fn load_epoch(&self) -> u64 {
        self.mask_epoch.load(Ordering::SeqCst)
    }

    /// Registers a cloned abort handle for the camera's active transport socket.
    pub fn register_socket(&self, stream: Option<TcpStream>) {
        self.socket.register(stream);
    }

    /// Clears the registered socket handle after normal session close.
    pub fn clear_socket(&self) {
        self.socket.clear();
    }
}

/// Ordered failover state machine enforcing anti-escalation to cloud and failback dwell hysteresis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderChainState {
    /// Ordered candidate provider identifiers from highest to lowest preference.
    pub provider_ids: Vec<String>,
    /// Index of the currently selected provider within `provider_ids`.
    pub active_idx: usize,
    /// Monotonic timestamp of the most recent failover or failback transition.
    pub last_switch_ns: Option<i128>,
    /// Minimum dwell time in nanoseconds required before failing back to an earlier provider.
    pub min_dwell_before_failback_ns: i128,
    /// Explicit consent allowing failover from local/LAN tiers to `ExternalCloudApi`.
    pub allow_tier_escalation_to_cloud: bool,
    /// Cleared to `false` on every provider transition until downstream re-verifies calibration.
    pub calibration_rechecked: bool,
    primary_tier: Option<ObserverExecutionTier>,
}

impl ProviderChainState {
    /// Constructs a chain pinned to index `0`.
    #[must_use]
    pub fn new(
        provider_ids: Vec<String>,
        min_dwell_before_failback_secs: u64,
        allow_tier_escalation_to_cloud: bool,
    ) -> Self {
        Self {
            provider_ids,
            active_idx: 0,
            last_switch_ns: None,
            min_dwell_before_failback_ns: i128::from(min_dwell_before_failback_secs)
                .saturating_mul(NS_PER_SEC),
            allow_tier_escalation_to_cloud,
            calibration_rechecked: true,
            primary_tier: None,
        }
    }

    /// Returns the currently selected `provider_id`, if any.
    #[must_use]
    pub fn active_provider_id(&self) -> Option<&str> {
        self.provider_ids.get(self.active_idx).map(String::as_str)
    }

    /// Advances to the next non-revoked, non-quarantined provider in `provider_ids`, failing
    /// closed against selecting `ExternalCloudApi` unless `allow_tier_escalation_to_cloud` is
    /// `true` or both the current and primary baseline tiers are verified as `ExternalCloudApi`.
    pub fn failover(
        &mut self,
        providers: &[ObserverProviderEntry],
        quarantined: &BTreeSet<String>,
        now_ns: i128,
    ) -> Option<&str> {
        let cur_tier = self.resolve_tier(providers, self.active_idx);
        if self.primary_tier.is_none() {
            self.primary_tier = self.resolve_tier(providers, 0);
        }
        let baseline_tier = self.primary_tier.or(cur_tier);
        for idx in (self.active_idx + 1)..self.provider_ids.len() {
            let pid = &self.provider_ids[idx];
            if quarantined.contains(pid) {
                continue;
            }
            let Some(cand) = providers.iter().find(|p| p.provider_id == *pid) else {
                continue;
            };
            if cand.revoked {
                continue;
            }
            if !self.allow_tier_escalation_to_cloud
                && cand.tier == ObserverExecutionTier::ExternalCloudApi
                && (!matches!(cur_tier, Some(ObserverExecutionTier::ExternalCloudApi))
                    || !matches!(baseline_tier, Some(ObserverExecutionTier::ExternalCloudApi)))
            {
                continue;
            }
            self.active_idx = idx;
            self.last_switch_ns = Some(now_ns);
            self.calibration_rechecked = false;
            return self.provider_ids.get(idx).map(String::as_str);
        }
        None
    }

    /// Returns to the earliest non-revoked, non-quarantined preferred provider once
    /// `min_dwell_before_failback_ns` has elapsed since the previous switch, failing closed
    /// against `ExternalCloudApi` when the baseline tier is non-cloud or unresolved.
    pub fn maybe_failback(
        &mut self,
        providers: &[ObserverProviderEntry],
        quarantined: &BTreeSet<String>,
        now_ns: i128,
    ) -> Option<&str> {
        if self.active_idx == 0 {
            return None;
        }
        let switched_at = self.last_switch_ns?;
        if now_ns.saturating_sub(switched_at) < self.min_dwell_before_failback_ns {
            return None;
        }
        let baseline_tier = self.primary_tier.or_else(|| self.resolve_tier(providers, 0));
        for idx in 0..self.active_idx {
            let pid = &self.provider_ids[idx];
            if quarantined.contains(pid) {
                continue;
            }
            let Some(cand) = providers.iter().find(|p| p.provider_id == *pid) else {
                continue;
            };
            if cand.revoked {
                continue;
            }
            if !self.allow_tier_escalation_to_cloud
                && cand.tier == ObserverExecutionTier::ExternalCloudApi
                && !matches!(baseline_tier, Some(ObserverExecutionTier::ExternalCloudApi))
            {
                continue;
            }
            self.active_idx = idx;
            self.last_switch_ns = Some(now_ns);
            self.calibration_rechecked = false;
            return self.provider_ids.get(idx).map(String::as_str);
        }
        None
    }

    fn resolve_tier(
        &self,
        providers: &[ObserverProviderEntry],
        idx: usize,
    ) -> Option<ObserverExecutionTier> {
        let pid = self.provider_ids.get(idx)?;
        providers.iter().find(|p| p.provider_id == *pid).map(|p| p.tier)
    }
}

/// Time-bounded (`<= 900 s`) vault secret lease scoped to one observer provider.
///
/// Secret bytes reside solely inside [`Zeroizing<Vec<u8>>`], are unconditionally redacted by
/// `fmt::Debug`, and are wiped on revoke or `Drop`.
#[derive(Clone, Eq, PartialEq)]
pub struct ObserverWorkerLease {
    secret_bytes: Zeroizing<Vec<u8>>,
    /// Monotonic vault secret generation number.
    pub generation: u64,
    /// Timestamp (nanoseconds) when the lease was issued.
    pub issued_at_ns: i128,
    /// Hard expiration timestamp (clamped to `issued_at_ns + MAX_OBSERVER_LEASE_TTL_NS`).
    pub expires_at_ns: i128,
}

impl fmt::Debug for ObserverWorkerLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserverWorkerLease")
            .field("secret_bytes", &"[REDACTED]")
            .field("secret_len", &self.secret_bytes.len())
            .field("generation", &self.generation)
            .field("issued_at_ns", &self.issued_at_ns)
            .field("expires_at_ns", &self.expires_at_ns)
            .finish()
    }
}

impl ObserverWorkerLease {
    /// Builds a lease whose TTL is strictly clamped to `0..=MAX_OBSERVER_LEASE_TTL_NS`.
    #[must_use]
    pub fn new(
        secret_bytes: Zeroizing<Vec<u8>>,
        generation: u64,
        issued_at_ns: i128,
        ttl_ns: i128,
    ) -> Self {
        let clamped_ttl = ttl_ns.clamp(0, MAX_OBSERVER_LEASE_TTL_NS);
        Self {
            secret_bytes,
            generation,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(clamped_ttl),
        }
    }

    /// Borrows the raw leased secret bytes for constructing an immediate outbound auth header.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        self.secret_bytes.as_slice()
    }

    /// Returns `true` when `now_ns` precedes `issued_at_ns`, has reached `expires_at_ns`, or the
    /// secret buffer is empty.
    #[must_use]
    pub fn is_expired(&self, now_ns: i128) -> bool {
        now_ns < self.issued_at_ns || now_ns >= self.expires_at_ns || self.secret_bytes.is_empty()
    }

    /// Immediately overwrites and empties the leased secret buffer and expires the lease.
    pub fn revoke_and_zeroize(&mut self) {
        self.secret_bytes.zeroize();
        self.secret_bytes.clear();
        self.expires_at_ns = self.issued_at_ns;
    }
}

impl Drop for ObserverWorkerLease {
    fn drop(&mut self) {
        self.revoke_and_zeroize();
    }
}

/// Raw masked downscaled camera frame submitted non-blockingly to [`ObserverSessionManager`].
///
/// `estimated_cost_micro_usd` is verified against the budget ladder before encoding and debited
/// monotonically upon successful frame transmission so restarts cannot bypass caps.
pub struct ObserverFrameInput {
    /// Camera sensor identifier matching a configured watch contract.
    pub sensor_id: SensorId,
    /// Host-monotonic source custody timestamp in nanoseconds (the legacy field name is kept).
    /// Original media PTS remains a separate property of the retained source.
    pub pts_ns: i128,
    /// Mask, geometry, generation, source sequence, and source-frame digest key.
    pub key: PreRollSlotKey,
    /// Camera `mask_epoch` bound when the caller applied privacy redaction.
    pub mask_epoch: u64,
    /// Masked downscaled RGB pixels wiped on drop/eviction.
    pub masked_downscaled_rgb: Zeroizing<Vec<u8>>,
    /// Signals a motion/detector wake triggering burst drain in `MotionTriggeredBurst` mode.
    pub motion_or_detection_wake: bool,
    /// Signals an active operator investigation authorizing egress in `InvestigationOnDemand`.
    pub investigation_active: bool,
    /// Requests provider-logging opt-out on transmission.
    pub opt_out_requested: bool,
    /// Estimated billable egress cost in integer micro-USD.
    pub estimated_cost_micro_usd: u64,
}

impl fmt::Debug for ObserverFrameInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserverFrameInput")
            .field("sensor_id", &self.sensor_id)
            .field("pts_ns", &self.pts_ns)
            .field("key", &self.key)
            .field("mask_epoch", &self.mask_epoch)
            .field("rgb_len", &self.masked_downscaled_rgb.len())
            .field("motion_or_detection_wake", &self.motion_or_detection_wake)
            .field("investigation_active", &self.investigation_active)
            .field("opt_out_requested", &self.opt_out_requested)
            .field("estimated_cost_micro_usd", &self.estimated_cost_micro_usd)
            .finish()
    }
}

/// Lazily encoded egress JPEG payload emitted strictly when a frame is cleared for transmission.
pub struct ObserverEncodedPayload {
    /// Metadata-stripped baseline JPEG payload bytes scrubbed on drop.
    pub jpeg_bytes: Zeroizing<Vec<u8>>,
    /// Optional unforgeable [`RedactedEgressFrame`] required by `fss-reference` transport drivers.
    pub redacted_frame: Option<RedactedEgressFrame>,
    /// Indicates provider-logging opt-out should be marked on this outbound frame.
    pub opt_out_requested: bool,
}

impl ObserverEncodedPayload {
    /// Returns the payload byte count counted against the egress shaper.
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.redacted_frame
            .as_ref()
            .map_or(self.jpeg_bytes.len(), RedactedEgressFrame::encoded_byte_len)
    }

    /// Scrubs owned JPEG bytes in place and drops any attached [`RedactedEgressFrame`].
    pub fn zeroize_payload(&mut self) {
        self.jpeg_bytes.zeroize();
        self.jpeg_bytes.clear();
        self.redacted_frame = None;
    }
}

impl fmt::Debug for ObserverEncodedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserverEncodedPayload")
            .field("jpeg_len", &self.jpeg_bytes.len())
            .field("has_redacted_frame", &self.redacted_frame.is_some())
            .field("opt_out_requested", &self.opt_out_requested)
            .finish()
    }
}

/// Deferred pre-egress frame encoder invoked **only** immediately before outbound transmit.
pub trait ObserverLazyEncoder: Send + 'static {
    /// Encodes a single masked downscaled slot into an outbound JPEG payload.
    fn encode(&mut self, slot: &PreRollRawSlot) -> Result<ObserverEncodedPayload, String>;

    /// Encodes a single masked downscaled slot bound to `sensor_id` into an outbound JPEG payload.
    ///
    /// Defaults to [`Self::encode`] for sensor-agnostic encoders and test closures; production
    /// [`LiveObserverLazyEncoder`] uses `sensor_id` to look up the camera's authoritative
    /// [`MaskBinding`] and [`EgressFirewallPolicy`] before invoking [`EgressMediaGate::prepare`].
    fn encode_for_sensor(
        &mut self,
        _sensor_id: &str,
        slot: &PreRollRawSlot,
    ) -> Result<ObserverEncodedPayload, String> {
        self.encode(slot)
    }
}

impl<F> ObserverLazyEncoder for F
where
    F: FnMut(&PreRollRawSlot) -> Result<ObserverEncodedPayload, String> + Send + 'static,
{
    fn encode(&mut self, slot: &PreRollRawSlot) -> Result<ObserverEncodedPayload, String> {
        self(slot)
    }
}

/// Fail-closed default encoder used by [`ObserverSessionManager::start_default`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultFailClosedLazyEncoder;

impl ObserverLazyEncoder for DefaultFailClosedLazyEncoder {
    fn encode(&mut self, _slot: &PreRollRawSlot) -> Result<ObserverEncodedPayload, String> {
        Err("no_observer_egress_encoder_configured".to_owned())
    }
}

/// Per-camera privacy mask binding, egress firewall policy, and coverage gate driving
/// [`LiveObserverLazyEncoder`].
#[derive(Clone, Debug)]
pub struct LiveCameraRedactionBinding {
    /// Authoritative retained privacy mask binding for the sensor.
    pub mask_binding: MaskBinding,
    /// Deterministic ON-LAN pre-egress redaction, downscale, and JPEG policy.
    pub policy: EgressFirewallPolicy,
    /// Current coverage/privacy admission state for the sensor.
    pub coverage: EgressCoverageGate,
}

impl LiveCameraRedactionBinding {
    /// Constructs a binding from an authoritative [`MaskBinding`] and [`EgressFirewallPolicy`],
    /// choosing `EgressCoverageGate::PrivacyMasked` when a retained policy is present and
    /// `EgressCoverageGate::Covered` otherwise.
    #[must_use]
    pub const fn new(mask_binding: MaskBinding, policy: EgressFirewallPolicy) -> Self {
        let coverage = match &mask_binding {
            MaskBinding::Policy(_) => EgressCoverageGate::PrivacyMasked,
            MaskBinding::NoPolicy => EgressCoverageGate::Covered,
        };
        Self {
            mask_binding,
            policy,
            coverage,
        }
    }
}

/// Shared synchronized registry mapping `sensor_id -> LiveCameraRedactionBinding` so
/// [`ObserverSessionManager`] privacy updates and refusals immediately govern
/// [`LiveObserverLazyEncoder`].
#[derive(Clone, Debug, Default)]
pub struct LiveCameraRedactionRegistry {
    bindings: Arc<Mutex<BTreeMap<String, LiveCameraRedactionBinding>>>,
}

impl LiveCameraRedactionRegistry {
    /// Creates an empty registry (every sensor fails closed until a privacy binding is registered).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates the complete [`LiveCameraRedactionBinding`] for `sensor_id`.
    pub fn set_binding(&self, sensor_id: impl Into<String>, binding: LiveCameraRedactionBinding) {
        if let Ok(mut guard) = self.bindings.lock() {
            guard.insert(sensor_id.into(), binding);
        }
    }

    /// Updates the authoritative [`MaskBinding`] for `sensor_id`, preserving any custom
    /// [`EgressFirewallPolicy`] previously installed for that sensor (or defaulting to
    /// `EgressFirewallPolicy::default()`, which enforces `require_mask_policy = true`).
    pub fn update_mask_binding(&self, sensor_id: &str, mask_binding: MaskBinding) {
        if let Ok(mut guard) = self.bindings.lock() {
            let coverage = match &mask_binding {
                MaskBinding::Policy(_) => EgressCoverageGate::PrivacyMasked,
                MaskBinding::NoPolicy => EgressCoverageGate::Covered,
            };
            if let Some(entry) = guard.get_mut(sensor_id) {
                entry.mask_binding = mask_binding;
                entry.coverage = coverage;
            } else {
                guard.insert(
                    sensor_id.to_owned(),
                    LiveCameraRedactionBinding {
                        mask_binding,
                        policy: EgressFirewallPolicy::default(),
                        coverage,
                    },
                );
            }
        }
    }

    /// Forces `sensor_id` into fail-closed [`EgressCoverageGate::PrivacyRefusal`] so queued frames
    /// cannot be redacted or emitted while a privacy refusal is active.
    pub fn mark_privacy_refusal(&self, sensor_id: &str) {
        if let Ok(mut guard) = self.bindings.lock()
            && let Some(entry) = guard.get_mut(sensor_id)
        {
            entry.coverage = EgressCoverageGate::PrivacyRefusal;
        }
    }

    /// Returns a cloned snapshot of `sensor_id`'s current redaction binding, if registered.
    #[must_use]
    pub fn get(&self, sensor_id: &str) -> Option<LiveCameraRedactionBinding> {
        self.bindings
            .lock()
            .ok()
            .and_then(|guard| guard.get(sensor_id).cloned())
    }
}

/// Production deferred pre-egress encoder backed by [`EgressMediaGate::prepare`].
///
/// Produces unforgeable, metadata-stripped baseline JPEG [`RedactedEgressFrame`] handles strictly
/// after verifying that the slot's `(mask_binding_digest, egress_extra_mask_digest,
/// osd_ignore_digest)` match the sensor's active [`LiveCameraRedactionBinding`].
#[derive(Clone, Debug)]
pub struct LiveObserverLazyEncoder {
    registry: LiveCameraRedactionRegistry,
}

impl LiveObserverLazyEncoder {
    /// Constructs a [`LiveObserverLazyEncoder`] reading per-camera bindings from `registry`.
    #[must_use]
    pub const fn new(registry: LiveCameraRedactionRegistry) -> Self {
        Self { registry }
    }

    /// Borrows the underlying shared [`LiveCameraRedactionRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &LiveCameraRedactionRegistry {
        &self.registry
    }
}

impl ObserverLazyEncoder for LiveObserverLazyEncoder {
    fn encode(&mut self, _slot: &PreRollRawSlot) -> Result<ObserverEncodedPayload, String> {
        Err("observer_sensor_id_required_for_redaction".to_owned())
    }

    fn encode_for_sensor(
        &mut self,
        sensor_id: &str,
        slot: &PreRollRawSlot,
    ) -> Result<ObserverEncodedPayload, String> {
        let sid = SensorId::parse(sensor_id).map_err(|_| "invalid_sensor_id".to_owned())?;
        let binding = self
            .registry
            .get(sensor_id)
            .ok_or_else(|| ERR_OBSERVER_MASK_REQUIRED_001.to_owned())?;
        if slot.production_ticket.as_ref().is_some_and(|ticket|
            !ticket.is_current_now() || !ticket.redaction_matches(&binding))
            || binding.mask_binding.digest() != slot.key.mask_binding_digest
            || binding.policy.egress_extra_mask_digest() != slot.key.egress_extra_mask_digest
            || binding.policy.osd_ignore_digest() != slot.key.osd_ignore_digest
        {
            return Err("observer_mask_binding_mismatch".to_owned());
        }
        let redacted = EgressMediaGate::prepare(
            sid,
            slot.masked_downscaled_rgb.as_slice(),
            slot.key.source_dims.0,
            slot.key.source_dims.1,
            slot.key.source_frame_digest,
            binding.coverage,
            &binding.mask_binding,
            slot.mask_epoch,
            &binding.policy,
        )
        .map_err(|err| err.error_code().to_owned())?;
        let jpeg_bytes = Zeroizing::new(redacted.as_redacted_jpeg_for_preview().to_vec());
        Ok(ObserverEncodedPayload {
            jpeg_bytes,
            redacted_frame: Some(redacted),
            opt_out_requested: slot.opt_out_requested,
        })
    }
}

/// Process-local retained-source custody accompanying a stateless observer result.
///
/// The private storage token stays revocable while a result waits in a backend, worker
/// event queue or retention drain. It is never encoded into an observer receipt or archive.
/// Only an admitted production ticket can supply this envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverResultCustody {
    token: SourceCustodyToken,
    sensor_id: SensorId,
    key: PreRollSlotKey,
    captured_at_ns: i128,
}

impl ObserverResultCustody {
    fn from_slot(sensor_id: SensorId, slot: &PreRollRawSlot) -> Option<Self> {
        let ticket = slot.production_ticket.as_ref()?;
        Some(Self {
            token: ticket.source_custody(),
            sensor_id,
            key: slot.key,
            captured_at_ns: slot.pts_ns,
        })
    }

    /// Whether the originating storage owner's source/privacy fence is still current.
    /// This does not independently establish receipt identity or grant media access.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.token.is_current()
    }

    fn matches_receipt(&self, receipt: &ObserverBeatReceipt) -> bool {
        self.is_current()
            && receipt.sensor_id == self.sensor_id
            && receipt.source_frame_digest == self.key.source_frame_digest
            && receipt.frame_anchor_start == self.key.source_frame_sequence
            && receipt.frame_anchor_end == self.key.source_frame_sequence
            && receipt.mask_binding_digest == self.key.mask_binding_digest
            && receipt.egress_extra_mask_digest == self.key.egress_extra_mask_digest
            && receipt.osd_ignore_digest == self.key.osd_ignore_digest
            && receipt.capture_monotonic_ns.0 == self.captured_at_ns
            && receipt.clock_basis == ClockBasis::HostMonotonic
            && !receipt.stateful_memory_active
            && receipt.frames_in_memory_epoch == 1
    }
}

/// Inbound beat envelope polled from an [`ObserverBackendSession`] prior to 5-tuple verification.
///
/// Any positive `billable_micro_usd` is recorded monotonically when the beat passes epoch filtering;
/// `reasoning_tokens_unbilled` is tracked separately and never billed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverInboundBeat {
    /// Session identifier claimed by the inbound beat.
    pub session_id: String,
    /// Memory epoch claimed by the inbound beat.
    pub memory_epoch: u64,
    /// Canonical `MaskBinding` digest claimed by the inbound beat.
    pub mask_binding_digest: ContentDigest,
    /// Canonical extra egress mask digest claimed by the inbound beat.
    pub egress_extra_mask_digest: ContentDigest,
    /// Canonical OSD ignore digest claimed by the inbound beat.
    pub osd_ignore_digest: ContentDigest,
    /// Additional post-beat billable cost in micro-USD.
    pub billable_micro_usd: u64,
    /// Billable input/visible output tokens attributed to this beat.
    pub billable_tokens: u64,
    /// Unbilled reasoning tokens reported alongside this beat (strictly excluded from spend).
    pub reasoning_tokens_unbilled: u64,
    /// Optional validated canonical [`ObserverBeatReceipt`].
    pub receipt: Option<ObserverBeatReceipt>,
    /// Process-local revocable source custody; required for production-admitted input.
    /// None denotes the explicit nonproduction/raw test API, never retained-source authority.
    pub source_custody: Option<ObserverResultCustody>,
}

impl ObserverInboundBeat {
    fn source_custody_is_current(&self, required: bool) -> bool {
        match &self.source_custody {
            Some(custody) => self.receipt.as_ref()
                .is_some_and(|receipt| custody.matches_receipt(receipt)),
            None => !required,
        }
    }
}

/// Typed, secret-free transport failure surface returned by [`ObserverBackendSession`] and
/// [`ObserverBackendFactory`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverBackendError {
    /// Provider or gateway rejected credentials (`403` Respan gateway key / unauthorized).
    Unauthorized403,
    /// Scoped vault secret lease expired or was revoked.
    LeaseExpired,
    /// Retryable transient network/server condition (code/label must remain secret-free).
    Transient(String),
    /// Non-retryable protocol, wire-pending, or configuration error (secret-free).
    Fatal(String),
    /// Camera `mask_epoch` advanced before bytes reached the wire.
    StaleMaskEpoch,
}

/// Single open streaming observer transport session owned exclusively by the worker core.
pub trait ObserverBackendSession: Send {
    /// Returns the session identifier bound when opening this session.
    fn session_id(&self) -> &str;

    /// Returns an optional cloned TCP socket handle aborted via `Shutdown::Both` on mask reset or shutdown.
    fn abort_handle(&self) -> Option<TcpStream>;

    /// Transmits one lazily encoded redacted frame after confirming `expected_epoch == mask_barrier.load_epoch()`.
    ///
    /// Returns the number of payload bytes transmitted on success.
    fn push_encoded(
        &mut self,
        slot: &PreRollRawSlot,
        payload: ObserverEncodedPayload,
        mask_barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError>;

    /// Non-blocking poll for the next inbound beat, returning `Ok(None)` when none is ready.
    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError>;

    /// Performs bounded graceful teardown signaling `reason` within `drain_ms`.
    fn close_graceful(&mut self, reason: ObserverResetReason, drain_ms: u64);
}

/// Factory opening fresh [`ObserverBackendSession`] instances for a selected provider entry.
pub trait ObserverBackendFactory: Send + 'static {
    /// Advances the explicit host clock floor used by live sessions.
    fn advance_clock(&mut self, _now_ns: i128) {}

    /// Revalidates production model readiness and the current provider's cost after failover.
    /// Test/injected factories may keep the explicitly supplied frame estimate.
    fn frame_cost_bound(
        &self,
        _provider: &ObserverProviderEntry,
    ) -> Result<Option<u64>, ObserverBackendError> {
        Ok(None)
    }

    /// Opens a fresh transport session strictly scoped to `(session_id, memory_epoch)`, polling
    /// `cancel` cooperatively across connection and handshake boundaries.
    #[allow(clippy::too_many_arguments)]
    fn open_session(
        &mut self,
        provider: &ObserverProviderEntry,
        sensor_id: &str,
        session_id: &str,
        memory_epoch: u64,
        lease: Option<&ObserverWorkerLease>,
        deadline_ms: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError>;
}

/// Default fail-closed factory honoring sealed `respan.span03.ws.v1` `preview_wire_pending`
/// posture without initiating DNS lookups or opening sockets.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultObserverBackendFactory;

impl ObserverBackendFactory for DefaultObserverBackendFactory {
    fn open_session(
        &mut self,
        provider: &ObserverProviderEntry,
        _sensor_id: &str,
        _session_id: &str,
        _memory_epoch: u64,
        _lease: Option<&ObserverWorkerLease>,
        _deadline_ms: u32,
        _cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
        if provider.driver_id == SPAN03_DRIVER_ID {
            return Err(ObserverBackendError::Fatal(format!(
                "{SPAN03_DRIVER_ID}:{SPAN03_WIRE_STATUS_PENDING}"
            )));
        }
        Err(ObserverBackendError::Fatal(
            "no_remote_backend_configured".to_owned(),
        ))
    }
}

/// Adapter exposing [`RespanSpan03Driver`] behind the worker core's [`ObserverBackendFactory`].
pub struct Span03BackendAdapter<C: Span03WireCodec + Clone + Send + 'static> {
    base_config: RespanSpan03Config,
    codec: C,
    lineage: ObserverLineage,
    question_contract: QuestionContract,
    provider_overrides: BTreeMap<String, (RespanSpan03Config, ObserverLineage)>,
}

/// Sealed production alias backed by [`PendingProductionSpan03Codec`].
pub type ProductionSpan03Adapter = Span03BackendAdapter<PendingProductionSpan03Codec>;

impl<C: Span03WireCodec + Clone + Send + 'static> Span03BackendAdapter<C> {
    /// Constructs an adapter from explicit TLS/DNS driver settings, pluggable codec, pinned
    /// lineage, and validated question contract.
    #[must_use]
    pub const fn new(
        base_config: RespanSpan03Config,
        codec: C,
        lineage: ObserverLineage,
        question_contract: QuestionContract,
    ) -> Self {
        Self {
            base_config,
            codec,
            lineage,
            question_contract,
            provider_overrides: BTreeMap::new(),
        }
    }

    /// Registers a per-`provider_id` driver configuration and pinned [`ObserverLineage`] override.
    #[must_use]
    pub fn with_provider_override(
        mut self,
        provider_id: impl Into<String>,
        config: RespanSpan03Config,
        lineage: ObserverLineage,
    ) -> Self {
        self.provider_overrides
            .insert(provider_id.into(), (config, lineage));
        self
    }
}

/// Active [`RespanSpan03Session`] wrapped as an [`ObserverBackendSession`].
pub struct Span03SessionAdapter<C: Span03WireCodec + Send + 'static> {
    inner: RespanSpan03Session<TcpStream, C>,
}

impl<C: Span03WireCodec + Clone + Send + 'static> ObserverBackendFactory for Span03BackendAdapter<C> {
    fn open_session(
        &mut self,
        provider: &ObserverProviderEntry,
        _sensor_id: &str,
        session_id: &str,
        memory_epoch: u64,
        lease: Option<&ObserverWorkerLease>,
        deadline_ms: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
        let (selected_cfg, selected_lineage) =
            match self.provider_overrides.get(&provider.provider_id) {
                Some((cfg, lineage)) => (cfg, lineage),
                None => (&self.base_config, &self.lineage),
            };
        if provider.provider_id != selected_lineage.provider_id
            || provider.tier != selected_lineage.tier
            || provider.model != selected_lineage.requested_model
        {
            return Err(ObserverBackendError::Fatal(
                "observer_provider_lineage_mismatch".to_owned(),
            ));
        }
        let mut driver_cfg = selected_cfg.clone();
        driver_cfg.auth_mode = match lease {
            Some(active_lease) => {
                let raw = core::str::from_utf8(active_lease.secret_bytes())
                    .map_err(|_| ObserverBackendError::Fatal("observer_lease_non_utf8".to_owned()))?;
                Span03AuthMode::bearer(Zeroizing::new(raw.to_owned()))
            }
            None => Span03AuthMode::NoneLocalLan,
        };
        let session_cfg = ObserverSessionConfig {
            provider_id: provider.provider_id.clone(),
            endpoint_url: provider.endpoint.clone(),
            tier: provider.tier,
            lineage: selected_lineage.clone(),
            question_contract: self.question_contract.clone(),
            session_id: session_id.to_owned(),
            memory_epoch,
            allow_provider_logging: provider.allow_provider_logging,
            deadline_ms: deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS),
            is_respan_gateway: provider.is_respan_gateway,
        };
        let driver = RespanSpan03Driver::with_codec(driver_cfg, self.codec.clone());
        let inner = driver
            .open_session_cancellable(&session_cfg, cancel)
            .map_err(map_transport_error)?;
        Ok(Box::new(Span03SessionAdapter { inner }))
    }
}

impl<C: Span03WireCodec + Send + 'static> ObserverBackendSession for Span03SessionAdapter<C> {
    fn session_id(&self) -> &str {
        self.inner.session_id()
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        self.inner.clone_abort_socket()
    }

    /// Note: `RespanSpan03Session` enforces its open-time deadline clamped to
    /// `1..=MAX_DAEMON_OBSERVER_DEADLINE_MS` (`15_000 ms`). Tightening a provider's `deadline_ms`
    /// on live manifest reload tears down any open session in `apply_config_reload` so the
    /// reopened session immediately binds the shorter deadline.
    fn push_encoded(
        &mut self,
        slot: &PreRollRawSlot,
        mut payload: ObserverEncodedPayload,
        mask_barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        _deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError> {
        let Some(frame) = payload.redacted_frame.take() else {
            payload.zeroize_payload();
            return Err(ObserverBackendError::Fatal(
                "redacted_egress_frame_required".to_owned(),
            ));
        };
        let receipt = frame.receipt();
        if expected_epoch != mask_barrier.load_epoch()
            || frame.mask_epoch() != expected_epoch
            || receipt.mask_binding_digest != slot.key.mask_binding_digest
            || receipt.egress_extra_mask_digest != slot.key.egress_extra_mask_digest
            || receipt.osd_ignore_digest != slot.key.osd_ignore_digest
            || receipt.source_frame_digest != slot.key.source_frame_digest
        {
            payload.zeroize_payload();
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        let ts = TimestampNs(slot.pts_ns);
        let capture = CaptureInterval::new(ts, ts)
            .map_err(|_| ObserverBackendError::Fatal("invalid_capture_interval".to_owned()))?;
        let sent_bytes = frame.encoded_byte_len() as u64;
        self.inner
            .push_frame(&frame, capture, ts, expected_epoch)
            .map_err(map_transport_error)?;
        payload.zeroize_payload();
        Ok(sent_bytes)
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
        let Some(receipt) = self.inner.poll_beat().map_err(map_transport_error)? else {
            return Ok(None);
        };
        Ok(Some(ObserverInboundBeat {
            session_id: receipt.session_id.clone(),
            memory_epoch: receipt.memory_epoch,
            mask_binding_digest: receipt.mask_binding_digest,
            egress_extra_mask_digest: receipt.egress_extra_mask_digest,
            osd_ignore_digest: receipt.osd_ignore_digest,
            billable_micro_usd: receipt.cost_micro_usd,
            billable_tokens: receipt.input_tokens.saturating_add(receipt.output_tokens),
            reasoning_tokens_unbilled: receipt.reasoning_tokens.unwrap_or(0),
            receipt: Some(receipt),
            source_custody: None,
        }))
    }

    fn close_graceful(&mut self, reason: ObserverResetReason, drain_ms: u64) {
        if drain_ms == 0
            && let Some(sock) = self.inner.clone_abort_socket()
        {
            let _ = sock.shutdown(Shutdown::Both);
        }
        let _ = self.inner.teardown(reason);
    }
}

const MAX_OBSERVER_CA_BUNDLE_BYTES: usize = 256 * 1024;
const DEFAULT_LIVE_MAX_OUTPUT_TOKENS: u32 = 1_024;

/// Builds a deterministic, schema-validated default [`QuestionContract`] used when a live
/// observer session opens without a per-sensor contract override.
#[must_use]
pub fn default_live_question_contract() -> QuestionContract {
    QuestionContract {
        contract_id: "qc:daemon-live-activity:v1".to_owned(),
        version: 1,
        questions: vec![BoundQuestion {
            question_id: "q_activity".to_owned(),
            spec: QuestionSpec::Noul {
                instructions: "Is a person or vehicle currently visible in the unmasked scene?"
                    .to_owned(),
                true_criteria: "At least one person or vehicle is visible in the unmasked area."
                    .to_owned(),
                false_criteria: "No person or vehicle is visible in the unmasked area.".to_owned(),
            },
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: HypothesisTargetProjection::NoulYes,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: true,
            calibration_key: None,
        }],
    }
}

fn default_local_question_contract(
    observer: &LocalFmpkObserver,
) -> Result<QuestionContract, ObserverBackendError> {
    let label = observer.labels().iter()
        .find(|label| label.eq_ignore_ascii_case("person"))
        .or_else(|| observer.labels().first())
        .ok_or_else(|| ObserverBackendError::Fatal("local_fmpk_empty_vocabulary".to_owned()))?;
    let mut contract = default_live_question_contract();
    contract.contract_id = "qc:daemon-local-object:v1".to_owned();
    contract.questions[0].spec = QuestionSpec::Noul {
        instructions: format!("Is there a {label}?"),
        true_criteria: String::new(),
        false_criteria: String::new(),
    };
    contract.validate().map_err(|_| {
        ObserverBackendError::Fatal("local_fmpk_question_invalid".to_owned())
    })?;
    Ok(contract)
}

/// Configuration for [`LiveObserverBackendFactory`] wiring real pure-Rust `SSO-06`/`SSO-07`
/// observer drivers into `fss-daemon` while keeping `respan.span03.ws.v1` honestly capability-gated.
#[derive(Clone, Debug)]
pub struct LiveObserverBackendConfig {
    /// Explicit initial Unix timestamp in nanoseconds (zero ambient `SystemTime::now()`).
    pub initial_clock_unix_ns: i128,
    /// Default validated [`QuestionContract`] bound when a sensor has no explicit override.
    pub default_question_contract: QuestionContract,
    /// Per-sensor [`QuestionContract`] overrides keyed by `sensor_id`.
    pub sensor_question_contracts: BTreeMap<String, QuestionContract>,
    /// Optional explicit [`TlsTrustPolicy`] overrides keyed by `provider_id`.
    pub tls_trust_overrides: BTreeMap<String, TlsTrustPolicy>,
    /// Optional explicit [`ObserverLineage`] overrides keyed by `provider_id`.
    pub lineage_overrides: BTreeMap<String, ObserverLineage>,
    /// Optional explicit [`ProviderCapabilities`] overrides keyed by `provider_id`.
    pub capability_overrides: BTreeMap<String, ProviderCapabilities>,
    /// Explicit pricing keyed by provider. Remote providers without a rate card are refused.
    pub rate_cards: BTreeMap<String, RateCard>,
    /// Verified in-process Tier-0 [`LocalFmpkObserver`] instances keyed by `provider_id`
    /// (`local.fmpk.v1`, `$0/mo` offline observer).
    pub local_fmpk_observers: BTreeMap<String, LocalFmpkObserver>,
    /// Explicit opt-in permitting plaintext loopback `http://`/`ws://` strictly on
    /// `OwnerHostedLanSidecar` (`127.0.0.1` / `[::1]`). Defaults to `false`.
    pub allow_insecure_loopback_sidecar: bool,
}

impl LiveObserverBackendConfig {
    /// Constructs a fail-closed default configuration anchored to `initial_clock_unix_ns`.
    #[must_use]
    pub fn for_clock(initial_clock_unix_ns: i128) -> Self {
        Self {
            initial_clock_unix_ns,
            default_question_contract: default_live_question_contract(),
            sensor_question_contracts: BTreeMap::new(),
            tls_trust_overrides: BTreeMap::new(),
            lineage_overrides: BTreeMap::new(),
            capability_overrides: BTreeMap::new(),
            rate_cards: BTreeMap::new(),
            local_fmpk_observers: BTreeMap::new(),
            allow_insecure_loopback_sidecar: false,
        }
    }

    fn frame_cost_for(&self, provider: &ObserverProviderEntry, now_ns: i128) -> Result<u64, &'static str> {
        if provider.tier == ObserverExecutionTier::LocalPureRustFmpk {
            if provider.driver_id != LOCAL_FMPK_DRIVER_ID {
                return Err("local_fmpk_driver_required");
            }
            let observer = self.local_fmpk_observers.get(&provider.provider_id)
                .ok_or("local_fmpk_model_not_loaded")?;
            if provider.model != observer.resident_model().key().package_digest.to_string()
                || observer.lineage().provider_id != provider.provider_id
            {
                return Err("local_fmpk_model_binding_mismatch");
            }
            return Ok(0);
        }
        let rate = self.rate_card_for_provider(provider, now_ns)?;
        match rate {
            RateCard::FreeLocal if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => Ok(0),
            RateCard::FreeLocal => Err("observer_cloud_price_required"),
            RateCard::PerFrame { micro_usd_per_frame, min_billable_session_secs: 0 } => Ok(micro_usd_per_frame),
            _ => Err("observer_cost_bound_required"),
        }
    }

    fn rate_card_for_provider(
        &self,
        provider: &ObserverProviderEntry,
        now_ns: i128,
    ) -> Result<RateCard, &'static str> {
        let rate = self.rate_cards.get(&provider.provider_id).copied()
            .ok_or("observer_remote_price_missing")?;
        rate.validate().map_err(|_| "observer_remote_price_invalid")?;
        if let Some(pricing) = &provider.pricing {
            if provider.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
                return Err("observer_price_tier_unsupported");
            }
            pricing.request_cost_bound(now_ns)?;
            if pricing.rate_card != rate {
                return Err("observer_remote_price_binding_mismatch");
            }
        }
        if rate == RateCard::FreeLocal
            && provider.tier == ObserverExecutionTier::ExternalCloudApi
        {
            return Err("observer_cloud_price_required");
        }
        Ok(rate)
    }

    /// Copies explicitly declared LAN rates into the live factory. Dates and exact provider
    /// binding are revalidated at admission and request time; no provider price is inferred.
    #[must_use]
    pub fn with_manifest_pricing(mut self, config: Option<&ObserverSiteConfig>) -> Self {
        if let Some(config) = config {
            for provider in &config.providers {
                if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                    && let Some(pricing) = &provider.pricing
                {
                    self.rate_cards.insert(provider.provider_id.clone(), pricing.rate_card);
                }
            }
        }
        self
    }

    /// Registers a per-sensor validated [`QuestionContract`].
    #[must_use]
    pub fn with_sensor_question_contract(
        mut self,
        sensor_id: impl Into<String>,
        contract: QuestionContract,
    ) -> Self {
        self.sensor_question_contracts
            .insert(sensor_id.into(), contract);
        self
    }

    /// Registers an explicit [`TlsTrustPolicy`] override for `provider_id`.
    #[must_use]
    pub fn with_tls_trust(mut self, provider_id: impl Into<String>, trust: TlsTrustPolicy) -> Self {
        self.tls_trust_overrides.insert(provider_id.into(), trust);
        self
    }

    /// Registers a verified [`LocalFmpkObserver`] for a `local.fmpk.v1` `provider_id`.
    #[must_use]
    pub fn with_local_fmpk_observer(
        mut self,
        provider_id: impl Into<String>,
        observer: LocalFmpkObserver,
    ) -> Self {
        self.local_fmpk_observers
            .insert(provider_id.into(), observer);
        self
    }

    /// Declares the rate card for a provider; no remote price is inferred from its endpoint.
    #[must_use]
    pub fn with_rate_card(mut self, provider_id: impl Into<String>, rate_card: RateCard) -> Self {
        self.rate_cards.insert(provider_id.into(), rate_card);
        self
    }

    /// Enables or disables plaintext loopback sidecar egress (`127.0.0.1` / `[::1]` only).
    #[must_use]
    pub const fn with_insecure_loopback_sidecar(mut self, allow: bool) -> Self {
        self.allow_insecure_loopback_sidecar = allow;
        self
    }
}

/// Production [`ObserverBackendFactory`] dispatching configured providers to the real pure-Rust
/// `SSO-06`/`SSO-07` observer drivers (`SystemOneObserver`, `OpenAiCompatObserver`,
/// `AnthropicObserver`, `GeminiObserver`, `RealtimeWsObserver`, and `LocalFmpkObserver`), while
/// keeping `respan.span03.ws.v1` honestly capability-gated (`preview_wire_pending`).
#[derive(Clone, Debug)]
pub struct LiveObserverBackendFactory {
    config: LiveObserverBackendConfig,
    host_clock: LiveObserverHostClock,
}

/// A relative monotonic clock whose numeric origin comes only from the configured host
/// clock and worker ticks. Sessions share its floor so queue/GOP wait is never erased.
#[derive(Clone, Debug)]
struct LiveObserverHostClock {
    origin: Arc<Mutex<(Instant, i128)>>,
}

impl LiveObserverHostClock {
    fn new(now_ns: i128) -> Self {
        Self { origin: Arc::new(Mutex::new((Instant::now(), now_ns))) }
    }

    fn advance(&self, now_ns: i128) {
        if let Ok(mut origin) = self.origin.lock() {
            let elapsed = i128::try_from(origin.0.elapsed().as_nanos()).unwrap_or(i128::MAX);
            if now_ns > origin.1.saturating_add(elapsed) {
                *origin = (Instant::now(), now_ns);
            }
        }
    }

    fn now(&self) -> Result<TimestampNs, ObserverBackendError> {
        let origin = self.origin.lock().map_err(|_| {
            ObserverBackendError::Fatal("observer_host_clock_unavailable".to_owned())
        })?;
        let elapsed = i128::try_from(origin.0.elapsed().as_nanos()).unwrap_or(i128::MAX);
        Ok(TimestampNs(origin.1.saturating_add(elapsed)))
    }
}

impl LiveObserverBackendFactory {
    /// Constructs a [`LiveObserverBackendFactory`] from explicit configuration.
    #[must_use]
    pub fn new(config: LiveObserverBackendConfig) -> Self {
        let host_clock = LiveObserverHostClock::new(config.initial_clock_unix_ns);
        Self { config, host_clock }
    }

    fn effective_clock_unix_ns(
        &mut self,
        lease: Option<&ObserverWorkerLease>,
    ) -> Result<TimestampNs, ObserverBackendError> {
        if let Some(active) = lease {
            self.host_clock.advance(active.issued_at_ns);
        }
        self.host_clock.now()
    }

    fn question_contract_for(&self, sensor_id: &str) -> Result<QuestionContract, ObserverBackendError> {
        let contract = self
            .config
            .sensor_question_contracts
            .get(sensor_id)
            .unwrap_or(&self.config.default_question_contract)
            .clone();
        contract
            .validate()
            .map_err(|_| ObserverBackendError::Fatal("invalid_observer_question_contract".to_owned()))?;
        Ok(contract)
    }

    fn lineage_for(&self, provider: &ObserverProviderEntry) -> Result<ObserverLineage, ObserverBackendError> {
        if let Some(explicit) = self.config.lineage_overrides.get(&provider.provider_id) {
            if explicit.provider_id != provider.provider_id
                || explicit.tier != provider.tier
                || explicit.requested_model != provider.model
            {
                return Err(ObserverBackendError::Fatal(
                    "observer_provider_lineage_mismatch".to_owned(),
                ));
            }
            explicit.validate().map_err(|_| {
                ObserverBackendError::Fatal("invalid_observer_provider_lineage".to_owned())
            })?;
            return Ok(explicit.clone());
        }
        let (model_family, backbone_family, training_lineage, license_id) =
            default_lineage_metadata(&provider.driver_id, &provider.model);
        let lineage = ObserverLineage {
            tier: provider.tier,
            provider_id: provider.provider_id.clone(),
            requested_model: provider.model.clone(),
            resolved_model: provider.model.clone(),
            model_family: model_family.to_owned(),
            backbone_family: backbone_family.to_owned(),
            training_lineage: training_lineage.to_owned(),
            preprocess_id: "preproc:egress-media-gate-v1".to_owned(),
            license_id: license_id.to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(
                format!("fss-observer-provider-terms:{}:v1", provider.driver_id).as_bytes(),
            ),
            unpinned_lab_alias: false,
        };
        lineage.validate().map_err(|_| {
            ObserverBackendError::Fatal("invalid_observer_provider_lineage".to_owned())
        })?;
        Ok(lineage)
    }

    fn dns_policy_for(
        &self,
        provider: &ObserverProviderEntry,
        deadline_ms: u32,
    ) -> ObserverDnsPolicy {
        let mut policy = ObserverDnsPolicy::for_tier(provider.tier);
        policy.connect_timeout_ms = deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
        if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar
            && self.config.allow_insecure_loopback_sidecar
        {
            policy = policy.with_insecure_loopback_sidecar(true);
        }
        policy
    }

    fn resolve_tls_trust(
        &self,
        provider: &ObserverProviderEntry,
        is_tls: bool,
    ) -> Result<Option<TlsTrustPolicy>, ObserverBackendError> {
        if !is_tls {
            return Ok(None);
        }
        if let Some(explicit) = self.config.tls_trust_overrides.get(&provider.provider_id) {
            return Ok(Some(explicit.clone()));
        }
        if let Some(ca_path) = provider.tls_ca_bundle_path.as_deref() {
            let trust = load_observer_ca_bundle(Path::new(ca_path))?;
            return Ok(Some(trust));
        }
        TlsTrustPolicy::from_system_roots()
            .map(Some)
            .map_err(|_| ObserverBackendError::Fatal("observer_tls_trust_unavailable".to_owned()))
    }

    fn rate_card_for(
        &self,
        provider: &ObserverProviderEntry,
    ) -> Result<RateCard, ObserverBackendError> {
        self.config.rate_card_for_provider(provider, self.host_clock.now()?.0)
            .map_err(|reason| ObserverBackendError::Fatal(reason.to_owned()))
    }
}

const MAX_PENDING_STATELESS_BEATS: usize = 64;

struct StatelessObserverSessionAdapter {
    session_id: String,
    memory_epoch: u64,
    sensor_id: SensorId,
    question_contract: QuestionContract,
    reasoning_budget_ms: Option<u32>,
    next_beat_seq: u64,
    driver: Box<dyn StatelessSemanticObserver + Send>,
    host_clock: LiveObserverHostClock,
    pending_beats: VecDeque<ObserverInboundBeat>,
    closed: bool,
}

impl StatelessObserverSessionAdapter {
    fn new(
        session_id: String,
        memory_epoch: u64,
        sensor_id: SensorId,
        question_contract: QuestionContract,
        reasoning_budget_ms: Option<u32>,
        driver: Box<dyn StatelessSemanticObserver + Send>,
        host_clock: LiveObserverHostClock,
    ) -> Self {
        Self {
            session_id,
            memory_epoch,
            sensor_id,
            question_contract,
            reasoning_budget_ms,
            next_beat_seq: 1,
            driver,
            host_clock,
            pending_beats: VecDeque::new(),
            closed: false,
        }
    }
}

impl ObserverBackendSession for StatelessObserverSessionAdapter {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        None
    }

    fn push_encoded(
        &mut self,
        slot: &PreRollRawSlot,
        mut payload: ObserverEncodedPayload,
        mask_barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        _deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError> {
        if self.closed {
            payload.zeroize_payload();
            return Err(ObserverBackendError::Fatal(
                "observer_session_closed".to_owned(),
            ));
        }
        if self.pending_beats.len() >= MAX_PENDING_STATELESS_BEATS {
            payload.zeroize_payload();
            return Err(ObserverBackendError::Transient(
                "observer_pending_beat_queue_full".to_owned(),
            ));
        }
        let Some(frame) = payload.redacted_frame.take() else {
            payload.zeroize_payload();
            return Err(ObserverBackendError::Fatal(
                "redacted_egress_frame_required".to_owned(),
            ));
        };
        let receipt = frame.receipt();
        if expected_epoch != mask_barrier.load_epoch()
            || frame.mask_epoch() != expected_epoch
            || receipt.sensor_id != self.sensor_id
            || receipt.mask_binding_digest != slot.key.mask_binding_digest
            || receipt.egress_extra_mask_digest != slot.key.egress_extra_mask_digest
            || receipt.osd_ignore_digest != slot.key.osd_ignore_digest
            || receipt.source_frame_digest != slot.key.source_frame_digest
        {
            payload.zeroize_payload();
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        let ts = TimestampNs(slot.pts_ns);
        let capture = CaptureInterval::new(ts, ts).map_err(|_| {
            payload.zeroize_payload();
            ObserverBackendError::Fatal("invalid_capture_interval".to_owned())
        })?;
        let sent_bytes = frame.encoded_byte_len() as u64;
        let reasoning_budget_ms = self
            .reasoning_budget_ms
            .filter(|&ms| ms > 0 && self.driver.capabilities().supports_reasoning_budget_ms);
        let req = ObserverBeatRequest {
            sensor_id: self.sensor_id.clone(),
            question_contract: self.question_contract.clone(),
            frames: vec![frame],
            structured_state_json: None,
            capture,
            clock_basis: ClockBasis::HostMonotonic,
            // The slot carries the source's host custody clock, not the encoder's media PTS.
            source_media_pts_ns: None,
            capture_monotonic_ns: ts,
            reasoning_mode: None,
            reasoning_budget_ms,
            session_id: self.session_id.clone(),
            memory_epoch: self.memory_epoch,
            question_epoch: 1,
            beat_seq: self.next_beat_seq,
        };
        let cancel_probe = || mask_barrier.load_epoch() != expected_epoch
            || slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current_now());
        let beat_res = self.driver.evaluate(&req, &cancel_probe);
        payload.zeroize_payload();
        let mut beat_receipt = beat_res.map_err(map_transport_error)?;
        if cancel_probe() {
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        // This adapter submitted exactly one source to a stateless driver. Verify that
        // scope before binding its receipt to the original native source ordinal.
        if beat_receipt.validate().is_err()
            || slot.key.source_frame_sequence == 0
            || beat_receipt.sensor_id != self.sensor_id
            || beat_receipt.session_id != self.session_id
            || beat_receipt.memory_epoch != self.memory_epoch
            || beat_receipt.beat_seq != self.next_beat_seq
            || beat_receipt.source_frame_digest != slot.key.source_frame_digest
            || beat_receipt.stateful_memory_active
            || beat_receipt.frames_in_memory_epoch != 1
            || beat_receipt.frame_anchor_start != beat_receipt.frame_anchor_end
        {
            return Err(ObserverBackendError::Fatal(
                "observer_stateless_source_mismatch".to_owned(),
            ));
        }
        beat_receipt.frame_anchor_start = slot.key.source_frame_sequence;
        beat_receipt.frame_anchor_end = slot.key.source_frame_sequence;
        beat_receipt.answered_monotonic_ns =
            TimestampNs(self.host_clock.now()?.0.max(beat_receipt.capture_monotonic_ns.0));
        beat_receipt.observation_lag_ns = fss_core::semantic_observer::compute_observation_lag_ns(
            beat_receipt.capture_monotonic_ns,
            beat_receipt.answered_monotonic_ns,
        ).map_err(|_| ObserverBackendError::Fatal("observer_host_clock_invalid".to_owned()))?;
        beat_receipt.validate().map_err(|_| {
            ObserverBackendError::Fatal("observer_beat_receipt_invalid".to_owned())
        })?;
        self.next_beat_seq = self.next_beat_seq.saturating_add(1);
        let mut beat = receipt_to_inbound_beat(beat_receipt);
        beat.source_custody = ObserverResultCustody::from_slot(self.sensor_id.clone(), slot);
        if !beat.source_custody_is_current(slot.production_ticket.is_some()) {
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        // Successful sends already account the admitted estimate. Only an excess is additional.
        beat.billable_micro_usd = beat.billable_micro_usd.saturating_sub(slot.estimated_cost_micro_usd);
        self.pending_beats.push_back(beat);
        Ok(sent_bytes)
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
        if self.closed {
            return Ok(None);
        }
        Ok(self.pending_beats.pop_front())
    }

    fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {
        self.closed = true;
        self.pending_beats.clear();
    }
}

struct RealtimeWsSessionAdapter {
    inner: RealtimeWsSession,
    sensor_id: SensorId,
}

impl ObserverBackendSession for RealtimeWsSessionAdapter {
    fn session_id(&self) -> &str {
        self.inner.session_id()
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        self.inner.clone_abort_socket()
    }

    fn push_encoded(
        &mut self,
        slot: &PreRollRawSlot,
        mut payload: ObserverEncodedPayload,
        mask_barrier: &MaskEpochBarrier,
        expected_epoch: u64,
        _deadline_ms: u32,
    ) -> Result<u64, ObserverBackendError> {
        let Some(frame) = payload.redacted_frame.take() else {
            payload.zeroize_payload();
            return Err(ObserverBackendError::Fatal(
                "redacted_egress_frame_required".to_owned(),
            ));
        };
        let receipt = frame.receipt();
        if expected_epoch != mask_barrier.load_epoch()
            || frame.mask_epoch() != expected_epoch
            || receipt.sensor_id != self.sensor_id
            || receipt.mask_binding_digest != slot.key.mask_binding_digest
            || receipt.egress_extra_mask_digest != slot.key.egress_extra_mask_digest
            || receipt.osd_ignore_digest != slot.key.osd_ignore_digest
            || receipt.source_frame_digest != slot.key.source_frame_digest
        {
            payload.zeroize_payload();
            return Err(ObserverBackendError::StaleMaskEpoch);
        }
        let ts = TimestampNs(slot.pts_ns);
        let capture = CaptureInterval::new(ts, ts).map_err(|_| {
            payload.zeroize_payload();
            ObserverBackendError::Fatal("invalid_capture_interval".to_owned())
        })?;
        let sent_bytes = frame.encoded_byte_len() as u64;
        self.inner
            .push_frame(&frame, capture, ts, expected_epoch)
            .map_err(map_transport_error)?;
        payload.zeroize_payload();
        Ok(sent_bytes)
    }

    fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
        let Some(receipt) = self.inner.poll_beat().map_err(map_transport_error)? else {
            return Ok(None);
        };
        Ok(Some(receipt_to_inbound_beat(receipt)))
    }

    fn close_graceful(&mut self, reason: ObserverResetReason, drain_ms: u64) {
        if drain_ms == 0
            && let Some(sock) = self.inner.clone_abort_socket()
        {
            let _ = sock.shutdown(Shutdown::Both);
        }
        let _ = self.inner.teardown(reason);
    }
}

impl ObserverBackendFactory for LiveObserverBackendFactory {
    fn advance_clock(&mut self, now_ns: i128) {
        self.host_clock.advance(now_ns);
    }

    fn frame_cost_bound(
        &self,
        provider: &ObserverProviderEntry,
    ) -> Result<Option<u64>, ObserverBackendError> {
        self.config.frame_cost_for(provider, self.host_clock.now()?.0).map(Some)
            .map_err(|reason| ObserverBackendError::Fatal(reason.to_owned()))
    }

    fn open_session(
        &mut self,
        provider: &ObserverProviderEntry,
        sensor_id: &str,
        session_id: &str,
        memory_epoch: u64,
        lease: Option<&ObserverWorkerLease>,
        deadline_ms: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
        if cancel() {
            return Err(ObserverBackendError::Transient(
                "observer_session_open_cancelled".to_owned(),
            ));
        }
        let clamped_deadline_ms = deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
        let parsed_sensor = SensorId::parse(sensor_id)
            .map_err(|_| ObserverBackendError::Fatal("invalid_sensor_id".to_owned()))?;
        let question_contract = self.question_contract_for(sensor_id)?;

        match provider.driver_id.as_str() {
            SPAN03_DRIVER_ID => Err(ObserverBackendError::Fatal(format!(
                "{SPAN03_DRIVER_ID}:{SPAN03_WIRE_STATUS_PENDING}"
            ))),
            LOCAL_FMPK_DRIVER_ID => {
                if provider.tier != ObserverExecutionTier::LocalPureRustFmpk {
                    return Err(ObserverBackendError::Fatal(
                        ERR_OBSERVER_EGRESS_DENIED_001.to_owned(),
                    ));
                }
                let observer = self
                    .config
                    .local_fmpk_observers
                    .get(&provider.provider_id)
                    .cloned()
                    .ok_or_else(|| {
                        ObserverBackendError::Fatal("local_fmpk_model_not_loaded".to_owned())
                    })?;
                if provider.model != observer.resident_model().key().package_digest.to_string()
                    || observer.lineage().provider_id != provider.provider_id
                {
                    return Err(ObserverBackendError::Fatal(
                        "local_fmpk_model_binding_mismatch".to_owned(),
                    ));
                }
                let question_contract = if self.config.sensor_question_contracts.contains_key(sensor_id) {
                    question_contract
                } else {
                    default_local_question_contract(&observer)?
                };
                Ok(Box::new(StatelessObserverSessionAdapter::new(
                    session_id.to_owned(),
                    memory_epoch,
                    parsed_sensor,
                    question_contract,
                    None,
                    Box::new(observer),
                    self.host_clock.clone(),
                )))
            }
            SYSTEMONE_RESPAN_DRIVER_ID | SYSTEMONE_LAN_DRIVER_ID => {
                let dns_policy = self.dns_policy_for(provider, clamped_deadline_ms);
                let endpoint = dns_policy
                    .validate_endpoint(&provider.endpoint)
                    .map_err(map_transport_error)?;
                let tls_trust_policy = self.resolve_tls_trust(provider, endpoint.is_tls())?;
                let http_config = HttpPoolConfig {
                    connect_timeout_ms: clamped_deadline_ms,
                    io_timeout_ms: u64::from(clamped_deadline_ms),
                    tls_trust_policy,
                    ..HttpPoolConfig::default()
                };
                let auth_mode = build_systemone_auth_mode(provider, lease)?;
                let lineage_template = self.lineage_for(provider)?;
                let (capabilities, use_assets_mode) =
                    if let Some(explicit) = self.config.capability_overrides.get(&provider.provider_id)
                    {
                        (*explicit, explicit.supports_images)
                    } else {
                        default_systemone_capabilities(provider)
                    };
                let clock_unix_ns = self.effective_clock_unix_ns(lease)?;
                let reasoning_budget_ms = (provider.reasoning_budget_ms > 0)
                    .then_some(provider.reasoning_budget_ms.min(MAX_DAEMON_REASONING_BUDGET_MS));
                let cfg = SystemOneConfig {
                    driver_id: provider.driver_id.clone(),
                    is_respan_gateway: provider.is_respan_gateway,
                    endpoint,
                    dns_policy,
                    http_config,
                    auth_mode,
                    lineage_template,
                    capabilities,
                    privacy_opt_out: RespanPrivacyOptOut {
                        allow_provider_logging: provider.allow_provider_logging,
                        ephemeral_epoch_customer_id: None,
                        contractual_zdr: false,
                    },
                    reasoning_mode: SystemOneReasoningMode::Auto,
                    default_reasoning_budget_ms: reasoning_budget_ms,
                    max_inflight_requests: 1,
                    cold_start_timeout_ms: u64::from(clamped_deadline_ms),
                    use_assets_mode,
                    supports_number_with_assets: capabilities.supports_number_with_assets,
                    retention_policy_id: SystemOneConfig::default_retention_policy_id(
                        provider.tier,
                        false,
                    )
                    .to_owned(),
                    rate_card: self.rate_card_for(provider)?,
                    clock_unix_ns,
                };
                let mut observer = SystemOneObserver::new(cfg).map_err(map_transport_error)?;
                if let Some(max_ms) = reasoning_budget_ms {
                    observer = observer
                        .with_max_reasoning_budget_ms(max_ms)
                        .map_err(map_transport_error)?;
                }
                Ok(Box::new(StatelessObserverSessionAdapter::new(
                    session_id.to_owned(),
                    memory_epoch,
                    parsed_sensor,
                    question_contract,
                    reasoning_budget_ms,
                    Box::new(observer),
                    self.host_clock.clone(),
                )))
            }
            OPENAI_COMPAT_DRIVER_ID => {
                let dns_policy = self.dns_policy_for(provider, clamped_deadline_ms);
                let endpoint = dns_policy
                    .validate_endpoint(&provider.endpoint)
                    .map_err(map_transport_error)?;
                let tls_trust_policy = self.resolve_tls_trust(provider, endpoint.is_tls())?;
                let http_config = HttpPoolConfig {
                    connect_timeout_ms: clamped_deadline_ms,
                    io_timeout_ms: u64::from(clamped_deadline_ms),
                    tls_trust_policy,
                    ..HttpPoolConfig::default()
                };
                let auth_mode = build_openai_auth_mode(provider, lease)?;
                let lineage_template = self.lineage_for(provider)?;
                let (api_variant, structured_output_mode) =
                    infer_openai_api_variant(endpoint.path_and_query());
                let capabilities = self
                    .config
                    .capability_overrides
                    .get(&provider.provider_id)
                    .copied()
                    .unwrap_or_else(|| {
                        if api_variant == OpenAiApiVariant::OllamaChat
                            || provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar
                        {
                            ProviderCapabilities::ollama_lan_vision()
                        } else {
                            ProviderCapabilities::openai_compat_vision()
                        }
                    });
                let clock_unix_ns = self.effective_clock_unix_ns(lease)?;
                let cfg = OpenAiCompatConfig {
                    endpoint,
                    dns_policy,
                    http_config,
                    auth_mode,
                    api_variant,
                    structured_output_mode,
                    supports_token_logprobs: false,
                    lineage_template,
                    capabilities,
                    max_output_tokens: DEFAULT_LIVE_MAX_OUTPUT_TOKENS,
                    max_inflight_requests: 1,
                    cold_start_timeout_ms: u64::from(clamped_deadline_ms),
                    allow_provider_logging: provider.allow_provider_logging,
                    contractual_zdr: false,
                    retention_policy_id: SystemOneConfig::default_retention_policy_id(
                        provider.tier,
                        false,
                    )
                    .to_owned(),
                    rate_card: self.rate_card_for(provider)?,
                    clock_unix_ns,
                };
                let observer = OpenAiCompatObserver::new(cfg).map_err(map_transport_error)?;
                Ok(Box::new(StatelessObserverSessionAdapter::new(
                    session_id.to_owned(),
                    memory_epoch,
                    parsed_sensor,
                    question_contract,
                    None,
                    Box::new(observer),
                    self.host_clock.clone(),
                )))
            }
            ANTHROPIC_DRIVER_ID => {
                let dns_policy = self.dns_policy_for(provider, clamped_deadline_ms);
                let endpoint = dns_policy
                    .validate_endpoint(&provider.endpoint)
                    .map_err(map_transport_error)?;
                let tls_trust_policy = self.resolve_tls_trust(provider, endpoint.is_tls())?;
                let http_config = HttpPoolConfig {
                    connect_timeout_ms: clamped_deadline_ms,
                    io_timeout_ms: u64::from(clamped_deadline_ms),
                    tls_trust_policy,
                    ..HttpPoolConfig::default()
                };
                let auth_mode = build_anthropic_auth_mode(provider, lease)?;
                let lineage_template = self.lineage_for(provider)?;
                let capabilities = self
                    .config
                    .capability_overrides
                    .get(&provider.provider_id)
                    .copied()
                    .unwrap_or_else(ProviderCapabilities::anthropic_messages);
                let clock_unix_ns = self.effective_clock_unix_ns(lease)?;
                let cfg = AnthropicConfig {
                    endpoint,
                    dns_policy,
                    http_config,
                    auth_mode,
                    anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
                    lineage_template,
                    capabilities,
                    max_tokens: DEFAULT_LIVE_MAX_OUTPUT_TOKENS,
                    max_inflight_requests: 1,
                    cold_start_timeout_ms: u64::from(clamped_deadline_ms),
                    allow_provider_logging: provider.allow_provider_logging,
                    contractual_zdr: false,
                    retention_policy_id: SystemOneConfig::default_retention_policy_id(
                        provider.tier,
                        false,
                    )
                    .to_owned(),
                    rate_card: self.rate_card_for(provider)?,
                    clock_unix_ns,
                };
                let observer = AnthropicObserver::new(cfg).map_err(map_transport_error)?;
                Ok(Box::new(StatelessObserverSessionAdapter::new(
                    session_id.to_owned(),
                    memory_epoch,
                    parsed_sensor,
                    question_contract,
                    None,
                    Box::new(observer),
                    self.host_clock.clone(),
                )))
            }
            GEMINI_DRIVER_ID => {
                let dns_policy = self.dns_policy_for(provider, clamped_deadline_ms);
                let endpoint = validate_gemini_endpoint(&dns_policy, &provider.endpoint)
                    .map_err(map_transport_error)?;
                let tls_trust_policy = self.resolve_tls_trust(provider, endpoint.is_tls())?;
                let http_config = HttpPoolConfig {
                    connect_timeout_ms: clamped_deadline_ms,
                    io_timeout_ms: u64::from(clamped_deadline_ms),
                    tls_trust_policy,
                    ..HttpPoolConfig::default()
                };
                let auth_mode = build_gemini_auth_mode(provider, lease)?;
                let lineage_template = self.lineage_for(provider)?;
                let capabilities = self
                    .config
                    .capability_overrides
                    .get(&provider.provider_id)
                    .copied()
                    .unwrap_or_else(ProviderCapabilities::gemini_vision);
                let clock_unix_ns = self.effective_clock_unix_ns(lease)?;
                let cfg = GeminiConfig {
                    endpoint,
                    dns_policy,
                    http_config,
                    auth_mode,
                    lineage_template,
                    capabilities,
                    max_output_tokens: DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
                    max_inflight_requests: 1,
                    cold_start_timeout_ms: u64::from(clamped_deadline_ms),
                    allow_provider_logging: provider.allow_provider_logging,
                    contractual_zdr: false,
                    retention_policy_id: SystemOneConfig::default_retention_policy_id(
                        provider.tier,
                        false,
                    )
                    .to_owned(),
                    rate_card: self.rate_card_for(provider)?,
                    clock_unix_ns,
                };
                let observer = GeminiObserver::new(cfg).map_err(map_transport_error)?;
                Ok(Box::new(StatelessObserverSessionAdapter::new(
                    session_id.to_owned(),
                    memory_epoch,
                    parsed_sensor,
                    question_contract,
                    None,
                    Box::new(observer),
                    self.host_clock.clone(),
                )))
            }
            OPENAI_REALTIME_DRIVER_ID | GEMINI_LIVE_DRIVER_ID => {
                let protocol = if provider.driver_id == OPENAI_REALTIME_DRIVER_ID {
                    RealtimeWsProtocol::OpenAiRealtime
                } else {
                    RealtimeWsProtocol::GeminiLive
                };
                let dns_policy = self.dns_policy_for(provider, clamped_deadline_ms);
                if protocol == RealtimeWsProtocol::GeminiLive {
                    reject_gemini_url_api_key(&provider.endpoint).map_err(map_transport_error)?;
                }
                let endpoint = dns_policy
                    .validate_endpoint(&provider.endpoint)
                    .map_err(map_transport_error)?;
                let tls_trust_policy = self.resolve_tls_trust(provider, endpoint.is_tls())?;
                let auth_mode = build_realtime_ws_auth_mode(provider, lease)?;
                let lineage_template = self.lineage_for(provider)?;
                let capabilities = self
                    .config
                    .capability_overrides
                    .get(&provider.provider_id)
                    .copied()
                    .unwrap_or_else(|| match protocol {
                        RealtimeWsProtocol::OpenAiRealtime => {
                            ProviderCapabilities::openai_realtime_ws(provider.is_respan_gateway)
                        }
                        RealtimeWsProtocol::GeminiLive => {
                            ProviderCapabilities::gemini_live_ws(provider.is_respan_gateway)
                        }
                    });
                let clock_unix_ns = self.effective_clock_unix_ns(lease)?;
                let ws_cfg = RealtimeWsConfig {
                    protocol,
                    is_respan_gateway: provider.is_respan_gateway,
                    endpoint,
                    dns_policy,
                    tls_trust_policy,
                    ws_limits: WsLimits::default(),
                    connect_timeout_ms: clamped_deadline_ms,
                    io_timeout_ms: u64::from(clamped_deadline_ms),
                    auth_mode,
                    openai_beta_header: None,
                    audio_mode: AudioMode::HardOff,
                    audio_stages: AudioStageCapabilities::default(),
                    lineage_template: lineage_template.clone(),
                    capabilities,
                    privacy_opt_out: RespanPrivacyOptOut {
                        allow_provider_logging: provider.allow_provider_logging,
                        ephemeral_epoch_customer_id: None,
                        contractual_zdr: false,
                    },
                    retention_policy_id: SystemOneConfig::default_retention_policy_id(
                        provider.tier,
                        false,
                    )
                    .to_owned(),
                    rate_card: self.rate_card_for(provider)?,
                    clock_unix_ns,
                };
                let observer = RealtimeWsObserver::new(ws_cfg).map_err(map_transport_error)?;
                let session_cfg = ObserverSessionConfig {
                    provider_id: provider.provider_id.clone(),
                    endpoint_url: provider.endpoint.clone(),
                    tier: provider.tier,
                    lineage: lineage_template,
                    question_contract,
                    session_id: session_id.to_owned(),
                    memory_epoch,
                    allow_provider_logging: provider.allow_provider_logging,
                    deadline_ms: clamped_deadline_ms,
                    is_respan_gateway: provider.is_respan_gateway,
                };
                let inner = observer
                    .open_session_with_entropy(&session_cfg, cancel, Box::new(OsEntropy::new()))
                    .map_err(map_transport_error)?;
                Ok(Box::new(RealtimeWsSessionAdapter {
                    inner,
                    sensor_id: parsed_sensor,
                }))
            }
            other => Err(ObserverBackendError::Fatal(format!(
                "unsupported_observer_driver:{}",
                sanitize_ipc_error_id(other)
            ))),
        }
    }
}

fn receipt_to_inbound_beat(receipt: ObserverBeatReceipt) -> ObserverInboundBeat {
    ObserverInboundBeat {
        session_id: receipt.session_id.clone(),
        memory_epoch: receipt.memory_epoch,
        mask_binding_digest: receipt.mask_binding_digest,
        egress_extra_mask_digest: receipt.egress_extra_mask_digest,
        osd_ignore_digest: receipt.osd_ignore_digest,
        billable_micro_usd: receipt.cost_micro_usd,
        billable_tokens: receipt.input_tokens.saturating_add(receipt.output_tokens),
        reasoning_tokens_unbilled: receipt.reasoning_tokens.unwrap_or(0),
        receipt: Some(receipt),
        source_custody: None,
    }
}

fn default_lineage_metadata(driver_id: &str, model: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    let lower = model.to_ascii_lowercase();
    match driver_id {
        SYSTEMONE_RESPAN_DRIVER_ID | SYSTEMONE_LAN_DRIVER_ID => {
            if lower.starts_with("jev") {
                ("jev", "vision-vlm", "systemone-jev", "Commercial-API-ToS")
            } else {
                ("span", "systemone", "systemone-v2", "Commercial-API-ToS")
            }
        }
        OPENAI_COMPAT_DRIVER_ID | OPENAI_REALTIME_DRIVER_ID => {
            ("openai-compat", "multimodal-vlm", "openai-compat-v1", "Commercial-API-ToS")
        }
        ANTHROPIC_DRIVER_ID => ("claude", "anthropic-vision", "anthropic-messages-v1", "Commercial-API-ToS"),
        GEMINI_DRIVER_ID | GEMINI_LIVE_DRIVER_ID => {
            ("gemini", "gemini-vision", "google-gemini-v1", "Commercial-API-ToS")
        }
        _ => ("custom", "observer", "custom-v1", "Commercial-API-ToS"),
    }
}

fn default_systemone_capabilities(provider: &ObserverProviderEntry) -> (ProviderCapabilities, bool) {
    let lower = provider.model.to_ascii_lowercase();
    if lower.starts_with("span-02") {
        let mut caps = if provider.driver_id == SYSTEMONE_LAN_DRIVER_ID {
            ProviderCapabilities::lan_span02_sidecar()
        } else {
            ProviderCapabilities::respan_span02()
        };
        caps.supports_disable_log_header = provider.is_respan_gateway;
        (caps, false)
    } else if lower.starts_with("jev") {
        let mut caps = ProviderCapabilities::respan_jev();
        caps.supports_disable_log_header = provider.is_respan_gateway;
        (caps, true)
    } else {
        let mut caps = ProviderCapabilities::respan_jev();
        caps.min_image_edge_px = 32;
        caps.supports_disable_log_header = provider.is_respan_gateway;
        (caps, true)
    }
}

fn infer_openai_api_variant(path_and_query: &str) -> (OpenAiApiVariant, StructuredOutputMode) {
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    if path.ends_with("/api/chat") {
        (OpenAiApiVariant::OllamaChat, StructuredOutputMode::OllamaFormat)
    } else if path.ends_with("/v1/responses") || path.ends_with("/responses") {
        (OpenAiApiVariant::ResponsesApi, StructuredOutputMode::JsonSchema)
    } else {
        (OpenAiApiVariant::ChatCompletions, StructuredOutputMode::JsonSchema)
    }
}

fn worker_lease_to_secret_string(
    lease: &ObserverWorkerLease,
) -> Result<(Zeroizing<String>, u64, TimestampNs, TimestampNs), ObserverBackendError> {
    let raw = core::str::from_utf8(lease.secret_bytes())
        .map_err(|_| ObserverBackendError::Fatal("observer_lease_non_utf8".to_owned()))?;
    if lease.generation == 0 {
        return Err(ObserverBackendError::Fatal(
            "observer_lease_invalid_generation".to_owned(),
        ));
    }
    Ok((
        Zeroizing::new(raw.to_owned()),
        lease.generation,
        TimestampNs(lease.issued_at_ns),
        TimestampNs(lease.expires_at_ns),
    ))
}

fn build_systemone_auth_mode(
    provider: &ObserverProviderEntry,
    lease: Option<&ObserverWorkerLease>,
) -> Result<SystemOneAuthMode, ObserverBackendError> {
    match lease {
        Some(active) => {
            let (token, generation, issued, expires) = worker_lease_to_secret_string(active)?;
            let bearer = SystemOneBearerLease::new(token, generation, issued, expires)
                .map_err(map_transport_error)?;
            Ok(SystemOneAuthMode::bearer_with_lease(bearer))
        }
        None if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => {
            Ok(SystemOneAuthMode::NoneLocalLan)
        }
        None => Err(ObserverBackendError::LeaseExpired),
    }
}

fn build_openai_auth_mode(
    provider: &ObserverProviderEntry,
    lease: Option<&ObserverWorkerLease>,
) -> Result<OpenAiAuthMode, ObserverBackendError> {
    match lease {
        Some(active) => {
            let (token, generation, issued, expires) = worker_lease_to_secret_string(active)?;
            let direct = DirectSecretLease::new(token, generation, issued, expires)
                .map_err(map_transport_error)?;
            Ok(OpenAiAuthMode::bearer_with_lease(direct))
        }
        None if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => {
            Ok(OpenAiAuthMode::NoneLocalLan)
        }
        None => Err(ObserverBackendError::LeaseExpired),
    }
}

fn build_anthropic_auth_mode(
    provider: &ObserverProviderEntry,
    lease: Option<&ObserverWorkerLease>,
) -> Result<AnthropicAuthMode, ObserverBackendError> {
    match lease {
        Some(active) => {
            let (token, generation, issued, expires) = worker_lease_to_secret_string(active)?;
            let direct = DirectSecretLease::new(token, generation, issued, expires)
                .map_err(map_transport_error)?;
            Ok(AnthropicAuthMode::api_key_with_lease(direct))
        }
        None if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => {
            Ok(AnthropicAuthMode::NoneLocalLan)
        }
        None => Err(ObserverBackendError::LeaseExpired),
    }
}

fn build_gemini_auth_mode(
    provider: &ObserverProviderEntry,
    lease: Option<&ObserverWorkerLease>,
) -> Result<GeminiAuthMode, ObserverBackendError> {
    match lease {
        Some(active) => {
            let (token, generation, issued, expires) = worker_lease_to_secret_string(active)?;
            let direct = DirectSecretLease::new(token, generation, issued, expires)
                .map_err(map_transport_error)?;
            Ok(GeminiAuthMode::api_key_with_lease(direct))
        }
        None if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => {
            Ok(GeminiAuthMode::NoneLocalLan)
        }
        None => Err(ObserverBackendError::LeaseExpired),
    }
}

fn build_realtime_ws_auth_mode(
    provider: &ObserverProviderEntry,
    lease: Option<&ObserverWorkerLease>,
) -> Result<RealtimeWsAuthMode, ObserverBackendError> {
    match lease {
        Some(active) => {
            let (token, generation, issued, expires) = worker_lease_to_secret_string(active)?;
            let direct = DirectSecretLease::new(token, generation, issued, expires)
                .map_err(map_transport_error)?;
            Ok(RealtimeWsAuthMode::vault_with_lease(direct))
        }
        None if provider.tier == ObserverExecutionTier::OwnerHostedLanSidecar => {
            Ok(RealtimeWsAuthMode::NoneLocalLan)
        }
        None => Err(ObserverBackendError::LeaseExpired),
    }
}

fn load_observer_ca_bundle(path: &Path) -> Result<TlsTrustPolicy, ObserverBackendError> {
    let file = crate::standing_alerts::open_regular_nofollow(path)
        .map_err(|_| ObserverBackendError::Fatal("observer_ca_bundle_unreadable".to_owned()))?;
    let meta = file
        .metadata()
        .map_err(|_| ObserverBackendError::Fatal("observer_ca_bundle_unreadable".to_owned()))?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_OBSERVER_CA_BUNDLE_BYTES as u64 {
        return Err(ObserverBackendError::Fatal(
            "observer_ca_bundle_invalid".to_owned(),
        ));
    }
    let mut raw = Vec::new();
    file.take((MAX_OBSERVER_CA_BUNDLE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|_| ObserverBackendError::Fatal("observer_ca_bundle_unreadable".to_owned()))?;
    if raw.is_empty() || raw.len() > MAX_OBSERVER_CA_BUNDLE_BYTES {
        return Err(ObserverBackendError::Fatal(
            "observer_ca_bundle_invalid".to_owned(),
        ));
    }
    let pem = String::from_utf8(raw)
        .map_err(|_| ObserverBackendError::Fatal("observer_ca_bundle_invalid_utf8".to_owned()))?;
    TlsTrustPolicy::from_pem_bundle(&pem)
        .map_err(|_| ObserverBackendError::Fatal("observer_ca_bundle_invalid_pem".to_owned()))
}

/// Pixel-free typed request envelope decoupling authority supervision from cognition adjudicators.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverAdjudicationRequest {
    /// Stable caller-assigned request identifier.
    pub request_id: String,
    /// Target camera sensor identifier used for per-camera budget accounting.
    pub sensor_id: String,
    /// Per-call transport deadline in milliseconds (clamped to `1..=15_000`).
    pub deadline_ms: u32,
    /// Requested anytime reasoning budget in milliseconds (clamped to `0..=15_000`).
    pub reasoning_budget_ms: u32,
    /// Estimated billable call cost in integer micro-USD.
    pub estimated_cost_micro_usd: u64,
    /// `true` iff this request serves a protected high-loss possible world.
    pub high_loss: bool,
    /// Digest of the bound `WorldEnvelope` / adjudication basis.
    pub envelope_digest: ContentDigest,
    /// Compact pixel-free JSON payload forwarded to the pluggable handler.
    pub payload_json: String,
}

/// Secret-free typed outcome emitted by an [`ObserverAdjudicationHandler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverAdjudicationResult {
    /// Request identifier copied from [`ObserverAdjudicationRequest`].
    pub request_id: String,
    /// Target camera sensor identifier.
    pub sensor_id: String,
    /// Actual billable micro-USD cost debited monotonically.
    pub billable_micro_usd: u64,
    /// Billable input/visible output tokens added to `BudgetVector::tokens`.
    pub billable_tokens: u64,
    /// Unbilled reasoning tokens reported for observability only (never charged).
    pub reasoning_tokens_unbilled: u64,
    /// `true` iff adjudication completed and was accepted as advisory cognition.
    pub accepted: bool,
    /// Optional stable secret-free error identifier when refused or failed.
    pub error_id: Option<String>,
}

/// Pluggable boundary trait allowing callers to attach an advisory cognition adjudicator (such as
/// `span-02`) without importing cognition modules into this authority-plane module.
pub trait ObserverAdjudicationHandler: Send + 'static {
    /// Evaluates one pixel-free adjudication request whose deadlines have already been clamped to `<= 15_000 ms`.
    fn adjudicate(&mut self, req: ObserverAdjudicationRequest) -> ObserverAdjudicationResult;
}

/// Immutable producer admission sampled before copying an already-masked source frame.
#[derive(Clone, Debug)]
pub struct ObserverFrameAdmission {
    /// Authoritative privacy barrier epoch; checked again before model or network work.
    pub mask_epoch: u64,
    /// Exact current watch contract governing the source frame.
    pub watch_contract: ObserverWatchContractEntry,
    /// Selected provider whose readiness and cost were checked.
    pub provider_id: String,
    /// Conservative preflight cost; zero only for verified local or explicitly free owner hardware.
    pub estimated_cost_micro_usd: u64,
    /// Effective bounded request deadline.
    pub deadline_ms: u32,
    /// Credential expiry sampled from the same current admission snapshot, when required.
    pub credential_expires_at_ns: Option<i128>,
}

/// Secret-free lifecycle and beat events pushed over a bounded channel to `DaemonSupervisor`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverSupervisorEvent {
    /// A new streaming observer session opened cleanly for `(session_id, memory_epoch)`.
    SessionOpened {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Active provider identifier.
        provider_id: String,
        /// Fresh CSPRNG session identifier.
        session_id: String,
        /// Authoritative monotonic memory epoch.
        memory_epoch: u64,
    },
    /// A camera observer session and pre-roll state were reset for `reason`.
    CameraReset {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Closed canonical reset reason.
        reason: ObserverResetReason,
        /// New monotonic memory epoch.
        memory_epoch: u64,
        /// New monotonic mask-barrier epoch.
        mask_epoch: u64,
    },
    /// A production frame could not be admitted; this is non-observation, never a negative result.
    FrameRefused {
        /// Configured sensor identifier.
        sensor_id: String,
        /// Stable refusal identifier, with no pixels, secrets, or provider endpoint.
        error_id: &'static str,
        /// Memory epoch at refusal.
        memory_epoch: u64,
        /// Privacy epoch at refusal.
        mask_epoch: u64,
    },
    /// An inbound beat matched the camera's active 5-tuple epoch anchor.
    BeatAccepted {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Accepted derived-cognition beat (carries zero effect authority).
        beat: ObserverInboundBeat,
    },
    /// An inbound beat failed 5-tuple epoch verification and was dropped.
    StaleBeatDropped {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Superseded session identifier carried by the dropped beat.
        beat_session_id: String,
        /// Superseded memory epoch carried by the dropped beat.
        beat_memory_epoch: u64,
        /// Currently authoritative memory epoch.
        expected_memory_epoch: u64,
    },
    /// An outbound frame or adjudication was refused by the monetary budget guard.
    BudgetExceeded {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Stable registered error ID ([`ERR_OBSERVER_BUDGET_EXCEEDED_001`]).
        error_id: &'static str,
        /// Current budget conservation rung (`0..=4`).
        rung: u8,
    },
    /// Active provider changed due to failover or post-dwell failback.
    ProviderSwitched {
        /// Camera sensor identifier.
        sensor_id: String,
        /// Newly active provider identifier.
        provider_id: String,
    },
    /// Advisory adjudication request reached a terminal outcome.
    AdjudicationCompleted(ObserverAdjudicationResult),
}

enum ObserverCommand {
    Frame(ObserverFrameInput),
    ProductionFrame(ObserverFrameInput, ProductionObserverTicket),
    Adjudication(ObserverAdjudicationRequest),
    Shutdown,
}

// `slot.masked_downscaled_rgb` is wrapped in `Zeroizing<Vec<u8>>`, so dropping `PendingFlushItem`
// always scrubs pixel bytes while still permitting `slot` to be moved for pre-roll decimation.
struct PendingFlushItem {
    slot: PreRollRawSlot,
    opt_out_requested: bool,
    estimated_cost_micro_usd: u64,
    is_preroll: bool,
}

impl PendingFlushItem {
    fn zeroize_pixels(&mut self) {
        self.slot.masked_downscaled_rgb.zeroize();
        self.slot.masked_downscaled_rgb.clear();
    }
}

#[derive(Clone, Eq, PartialEq)]
struct ActiveEpochTuple {
    session_id: String,
    memory_epoch: u64,
    mask_epoch: u64,
    mask_binding_digest: ContentDigest,
    egress_extra_mask_digest: ContentDigest,
    osd_ignore_digest: ContentDigest,
}

#[derive(Clone)]
struct RetainedBeatAnchor {
    active: ActiveEpochTuple,
    provider_id: String,
    lease_expires_at_ns: Option<i128>,
}

struct PendingConfigReload {
    candidate: Option<ObserverSiteConfig>,
    pre_bumped_sensors: BTreeMap<String, u64>,
}

struct PendingLeaseInstall {
    seq: u64,
    lease: ObserverWorkerLease,
}

struct PendingProviderRevocation {
    seq: u64,
    min_allowed_generation: u64,
    pre_bumped_sensors: BTreeMap<String, u64>,
}

enum LeasePriorityOp {
    Revoke(PendingProviderRevocation),
    Install(PendingLeaseInstall),
}

struct CameraPriorityControl {
    barrier: MaskEpochBarrier,
    shared_memory_epoch: Arc<AtomicU64>,
    dropped_queue: Arc<AtomicU64>,
    active_provider_is_cloud: Arc<AtomicBool>,
    session_open: Arc<AtomicBool>,
    io_in_flight: Arc<AtomicBool>,
    pending_resets: Arc<Mutex<VecDeque<(ObserverResetReason, i128, u64)>>>,
    pending_mask_digest: Arc<Mutex<Option<(ContentDigest, i128)>>>,
    pending_stream_gen: Arc<Mutex<Option<u64>>>,
    retained_anchor: Arc<Mutex<Option<RetainedBeatAnchor>>>,
}

struct IoInFlightGuard {
    flag: Arc<AtomicBool>,
}

impl IoInFlightGuard {
    fn enter(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self {
            flag: Arc::clone(flag),
        }
    }
}

impl Drop for IoInFlightGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

impl CameraPriorityControl {
    fn new(initial_is_cloud: bool) -> Self {
        Self {
            barrier: MaskEpochBarrier::new(),
            shared_memory_epoch: Arc::new(AtomicU64::new(1)),
            dropped_queue: Arc::new(AtomicU64::new(0)),
            active_provider_is_cloud: Arc::new(AtomicBool::new(initial_is_cloud)),
            session_open: Arc::new(AtomicBool::new(false)),
            io_in_flight: Arc::new(AtomicBool::new(false)),
            pending_resets: Arc::new(Mutex::new(VecDeque::new())),
            pending_mask_digest: Arc::new(Mutex::new(None)),
            pending_stream_gen: Arc::new(Mutex::new(None)),
            retained_anchor: Arc::new(Mutex::new(None)),
        }
    }

    fn trigger_reset(&self, reason: ObserverResetReason, now_ns: i128) -> (u64, u64) {
        let new_mask_epoch = self.barrier.bump_epoch();
        let new_memory_epoch = self
            .shared_memory_epoch
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.io_in_flight.load(Ordering::SeqCst) {
            self.barrier.abort_socket();
        }
        if let Ok(mut guard) = self.pending_resets.lock() {
            if guard.len() >= MAX_PENDING_RESETS_PER_CAMERA {
                let incoming_prio = reset_reason_priority(reason);
                let mut victim_idx = 0_usize;
                let mut victim_prio = u8::MAX;
                for (idx, (existing_reason, _, _)) in guard.iter().enumerate() {
                    let prio = reset_reason_priority(*existing_reason);
                    if prio < victim_prio {
                        victim_prio = prio;
                        victim_idx = idx;
                    }
                }
                if incoming_prio >= victim_prio {
                    if let Some((_, _, evicted_mem)) = guard.remove(victim_idx) {
                        guard.push_back((reason, now_ns, new_memory_epoch.max(evicted_mem)));
                    }
                } else if let Some(back) = guard.back_mut() {
                    // Retain higher-severity pending reset reasons while preserving the epoch watermark.
                    back.2 = back.2.max(new_memory_epoch);
                }
            } else {
                guard.push_back((reason, now_ns, new_memory_epoch));
            }
        }
        (new_memory_epoch, new_mask_epoch)
    }
}

struct SharedControlState {
    cameras: BTreeMap<String, CameraPriorityControl>,
    lease_op_seq: AtomicU64,
    provider_revocations: Mutex<BTreeMap<String, PendingProviderRevocation>>,
    pending_config_reload: Mutex<Option<PendingConfigReload>>,
    reload_pending: Arc<AtomicBool>,
    worker_cancel_requested: Arc<AtomicBool>,
    // Monotonic: binding the native producer forbids unscoped raw-result envelopes.
    source_custody_required: AtomicBool,
    pending_leases: Mutex<BTreeMap<String, PendingLeaseInstall>>,
    priority_events: Mutex<VecDeque<ObserverSupervisorEvent>>,
    dropped_events: AtomicU64,
    baseline_now_ns: i128,
    started: Instant,
    use_monotonic_wall: AtomicBool,
    clock_floor_ns: Mutex<i128>,
    snapshot: Mutex<ObserverStatusSnapshot>,
    budget_vector: Mutex<BudgetVector>,
}

impl SharedControlState {
    fn new(config: Option<&ObserverSiteConfig>, initial_now_ns: i128) -> Self {
        let mut cameras = BTreeMap::new();
        if let Some(cfg) = config {
            for wc in &cfg.watch_contracts {
                let primary_is_cloud = wc
                    .provider_chain
                    .first()
                    .and_then(|pid| cfg.provider(pid))
                    .is_some_and(|p| p.tier == ObserverExecutionTier::ExternalCloudApi);
                cameras.insert(
                    wc.sensor_id.clone(),
                    CameraPriorityControl::new(primary_is_cloud),
                );
            }
        }
        Self {
            cameras,
            lease_op_seq: AtomicU64::new(1),
            provider_revocations: Mutex::new(BTreeMap::new()),
            pending_config_reload: Mutex::new(None),
            reload_pending: Arc::new(AtomicBool::new(false)),
            worker_cancel_requested: Arc::new(AtomicBool::new(false)),
            source_custody_required: AtomicBool::new(false),
            pending_leases: Mutex::new(BTreeMap::new()),
            priority_events: Mutex::new(VecDeque::new()),
            dropped_events: AtomicU64::new(0),
            baseline_now_ns: initial_now_ns,
            started: Instant::now(),
            use_monotonic_wall: AtomicBool::new(false),
            clock_floor_ns: Mutex::new(initial_now_ns),
            snapshot: Mutex::new(empty_status_snapshot(0)),
            budget_vector: Mutex::new(BudgetVector::ZERO),
        }
    }

    fn advance_clock_floor(&self, now_ns: i128) {
        if let Ok(mut guard) = self.clock_floor_ns.lock()
            && now_ns > *guard
        {
            *guard = now_ns;
        }
    }

    fn current_clock_ns(&self) -> i128 {
        let floor = self
            .clock_floor_ns
            .lock()
            .map(|g| *g)
            .unwrap_or(self.baseline_now_ns);
        if self.use_monotonic_wall.load(Ordering::Acquire) {
            let elapsed = i128::try_from(self.started.elapsed().as_nanos()).unwrap_or(i128::MAX);
            let wall = self.baseline_now_ns.saturating_add(elapsed);
            wall.max(floor)
        } else {
            floor
        }
    }

    fn clear_and_zeroize_pending_leases(&self) {
        if let Ok(mut guard) = self.pending_leases.lock() {
            for entry in guard.values_mut() {
                entry.lease.revoke_and_zeroize();
            }
            guard.clear();
        }
    }

    fn abort_all_sockets(&self) {
        for ctrl in self.cameras.values() {
            let _ = ctrl.barrier.bump_and_abort();
        }
    }
}

fn effective_provider_chain(
    contract: &ObserverWatchContractEntry,
    providers: &[ObserverProviderEntry],
) -> Vec<String> {
    contract.provider_chain.iter().filter(|id| {
        contract.mode != ObserverOperatingMode::LocalOnly
            || providers.iter().any(|provider| {
                provider.provider_id == **id
                    && provider.tier == ObserverExecutionTier::LocalPureRustFmpk
            })
    }).cloned().collect()
}

pub(crate) fn has_observer_work(config: &ObserverSiteConfig) -> bool {
    config.has_any_remote_camera()
        || config.watch_contracts.iter().any(|contract| {
            !contract.revoked && contract.provider_chain.iter().any(|id| {
                config.provider(id).is_some_and(|provider| {
                    !provider.revoked
                        && provider.tier == ObserverExecutionTier::LocalPureRustFmpk
                        && provider.driver_id == LOCAL_FMPK_DRIVER_ID
                })
            })
        })
}

struct CameraSessionState {
    contract: ObserverWatchContractEntry,
    chain: ProviderChainState,
    backoff: BackoffSchedule,
    barrier: MaskEpochBarrier,
    shared_memory_epoch: Arc<AtomicU64>,
    dropped_queue: Arc<AtomicU64>,
    active_provider_is_cloud: Arc<AtomicBool>,
    session_open: Arc<AtomicBool>,
    fatal_halted: bool,
    pre_roll: PreRollFrameRing,
    pending_flush: VecDeque<PendingFlushItem>,
    session: Option<Box<dyn ObserverBackendSession>>,
    active_tuple: Option<ActiveEpochTuple>,
    retained_anchor: Arc<Mutex<Option<RetainedBeatAnchor>>>,
    seen_session_ids: VecDeque<String>,
    memory_epoch: u64,
    current_mask_binding_digest: Option<ContentDigest>,
    current_stream_generation: Option<u64>,
    next_reconnect_at_ns: Option<i128>,
    last_sent_at_ns: Option<i128>,
    last_sent_frame_pts_ns: Option<i128>,
    burst_active: bool,
    last_wake_ns: Option<i128>,
    recent_wake_timestamps_ns: VecDeque<i128>,
    frames_sent: u64,
    frames_admitted: u64,
    frames_dropped_shaper: u64,
    frames_dropped_stale_mask: u64,
    bytes_sent: u64,
    beats_received: u64,
    beats_dropped_stale: u64,
    reset_count: u64,
    last_reset_reason: Option<ObserverResetReason>,
    opt_out_frames_sent: u64,
    last_error_id: Option<String>,
}

impl CameraSessionState {
    fn new(
        contract: ObserverWatchContractEntry,
        providers: &[ObserverProviderEntry],
        ctrl: &CameraPriorityControl,
    ) -> Self {
        let mut chain = ProviderChainState::new(
            effective_provider_chain(&contract, providers),
            contract.min_dwell_before_failback_secs,
            contract.allow_tier_escalation_to_cloud,
        );
        chain.primary_tier = chain.resolve_tier(providers, 0);
        let initial_is_cloud = matches!(
            chain.primary_tier,
            Some(ObserverExecutionTier::ExternalCloudApi)
        );
        ctrl.active_provider_is_cloud
            .store(initial_is_cloud, Ordering::Release);
        let backoff = BackoffSchedule::new(
            contract.sensor_id.clone(),
            DEFAULT_RECONNECT_MIN_MS,
            DEFAULT_RECONNECT_MAX_MS,
        );
        let pre_roll = PreRollFrameRing::new(
            contract.pre_roll_max_frames,
            contract.pre_roll_max_bytes,
            contract.max_gap_for_memory_ns,
        );
        Self {
            contract,
            chain,
            backoff,
            barrier: ctrl.barrier.clone(),
            shared_memory_epoch: Arc::clone(&ctrl.shared_memory_epoch),
            dropped_queue: Arc::clone(&ctrl.dropped_queue),
            active_provider_is_cloud: Arc::clone(&ctrl.active_provider_is_cloud),
            session_open: Arc::clone(&ctrl.session_open),
            fatal_halted: false,
            pre_roll,
            pending_flush: VecDeque::new(),
            session: None,
            active_tuple: None,
            retained_anchor: Arc::clone(&ctrl.retained_anchor),
            seen_session_ids: VecDeque::new(),
            memory_epoch: 1,
            current_mask_binding_digest: None,
            current_stream_generation: None,
            next_reconnect_at_ns: None,
            last_sent_at_ns: None,
            last_sent_frame_pts_ns: None,
            burst_active: false,
            last_wake_ns: None,
            recent_wake_timestamps_ns: VecDeque::with_capacity(MAX_RECENT_WAKES),
            frames_sent: 0,
            frames_admitted: 0,
            frames_dropped_shaper: 0,
            frames_dropped_stale_mask: 0,
            bytes_sent: 0,
            beats_received: 0,
            beats_dropped_stale: 0,
            reset_count: 0,
            last_reset_reason: None,
            opt_out_frames_sent: 0,
            last_error_id: None,
        }
    }

    fn sync_active_provider_is_cloud(&self, tier: Option<ObserverExecutionTier>) {
        self.active_provider_is_cloud.store(
            matches!(tier, Some(ObserverExecutionTier::ExternalCloudApi)),
            Ordering::Release,
        );
    }

    fn record_wake(&mut self, now_ns: i128) {
        while let Some(&oldest) = self.recent_wake_timestamps_ns.front() {
            if now_ns.saturating_sub(oldest) > WAKE_STORM_WINDOW_NS {
                let _ = self.recent_wake_timestamps_ns.pop_front();
            } else {
                break;
            }
        }
        while self.recent_wake_timestamps_ns.len() >= MAX_RECENT_WAKES {
            let _ = self.recent_wake_timestamps_ns.pop_front();
        }
        self.recent_wake_timestamps_ns.push_back(now_ns);
        self.burst_active = true;
        self.last_wake_ns = Some(now_ns);
    }

    #[must_use]
    fn effective_quiesce_secs(&self, now_ns: i128) -> u32 {
        let recent = self
            .recent_wake_timestamps_ns
            .iter()
            .filter(|&&ts| now_ns.saturating_sub(ts) <= WAKE_STORM_WINDOW_NS)
            .count();
        let penalty = match recent {
            0 | 1 => 0_u32,
            2 => 10_u32,
            _ => 20_u32,
        };
        self.contract
            .idle_quiesce_secs
            .saturating_sub(penalty)
            .max(MIN_IDLE_QUIESCE_SECS)
    }

    fn is_idle_quiesced(&self, now_ns: i128) -> bool {
        let Some(last_wake) = self.last_wake_ns else {
            return false;
        };
        let threshold_ns = i128::from(self.effective_quiesce_secs(now_ns)).saturating_mul(NS_PER_SEC);
        now_ns.saturating_sub(last_wake) >= threshold_ns
    }

    fn clear_pending_flush(&mut self) {
        while let Some(mut item) = self.pending_flush.pop_front() {
            item.zeroize_pixels();
        }
    }

    fn enqueue_flush(&mut self, item: PendingFlushItem, cap: usize) {
        let bound = cap.max(1);
        while self.pending_flush.len() >= bound {
            if let Some(mut evicted) = self.pending_flush.pop_front() {
                evicted.zeroize_pixels();
                self.frames_dropped_shaper = self.frames_dropped_shaper.saturating_add(1);
            }
        }
        self.pending_flush.push_back(item);
    }

    fn close_session(&mut self, reason: ObserverResetReason, drain_ms: u64) {
        if let Some(mut session) = self.session.take() {
            session.close_graceful(reason, drain_ms);
        }
        self.barrier.clear_socket();
        self.session_open.store(false, Ordering::Release);
        self.active_tuple = None;
        if let Ok(mut anchor) = self.retained_anchor.lock() {
            *anchor = None;
        }
    }

    fn mint_unique_session_id(&mut self) -> Result<String, DaemonError> {
        for _ in 0..4 {
            let candidate = mint_fresh_observer_session_id()?;
            if !self.seen_session_ids.iter().any(|seen| seen == &candidate) {
                while self.seen_session_ids.len() >= MAX_SEEN_SESSION_IDS {
                    let _ = self.seen_session_ids.pop_front();
                }
                self.seen_session_ids.push_back(candidate.clone());
                return Ok(candidate);
            }
        }
        Err(DaemonError::InvalidConfig {
            detail: "failed to mint unique CSPRNG observer session identifier".to_owned(),
        })
    }

    fn matches_beat(&self, beat: &ObserverInboundBeat) -> bool {
        if !beat.source_custody_is_current(false) {
            return false;
        }
        let Some(active) = &self.active_tuple else {
            return false;
        };
        if self.barrier.load_epoch() != active.mask_epoch
            || self.shared_memory_epoch.load(Ordering::Acquire) != active.memory_epoch
        {
            return false;
        }
        let envelope_ok = beat.session_id == active.session_id
            && beat.memory_epoch == active.memory_epoch
            && beat.mask_binding_digest == active.mask_binding_digest
            && beat.egress_extra_mask_digest == active.egress_extra_mask_digest
            && beat.osd_ignore_digest == active.osd_ignore_digest;
        if !envelope_ok {
            return false;
        }
        beat.receipt.as_ref().is_none_or(|r| {
            r.session_id == active.session_id
                && r.memory_epoch == active.memory_epoch
                && r.mask_binding_digest == active.mask_binding_digest
                && r.egress_extra_mask_digest == active.egress_extra_mask_digest
                && r.osd_ignore_digest == active.osd_ignore_digest
        })
    }
}

/// Zero-thread deterministic semantic observer state engine.
///
/// Driven either directly via [`Self::try_step_nonblocking`] in deterministic tests/sync harnesses
/// or hosted inside the single Asupersync [`ScopedWorkerGroup`] worker started by
/// [`ObserverSessionManager::start_with_region`].
pub struct ObserverWorkerCore {
    state_dir: PathBuf,
    config: Option<ObserverSiteConfig>,
    cameras: BTreeMap<String, CameraSessionState>,
    leases: BTreeMap<String, ObserverWorkerLease>,
    min_allowed_generation: BTreeMap<String, u64>,
    last_revoke_seq: BTreeMap<String, u64>,
    quarantined_providers: BTreeSet<String>,
    cancel_token: Option<WorkerCancelToken>,
    budget: ObserverMonetaryBudget,
    audit_records: VecDeque<ObserverEgressAuditRecord>,
    token_bucket: EgressTokenBucket,
    no_policy_digest: ContentDigest,
    factory: Box<dyn ObserverBackendFactory>,
    encoder: Box<dyn ObserverLazyEncoder>,
    adjudication: Option<Box<dyn ObserverAdjudicationHandler>>,
    cmd_rx: Receiver<ObserverCommand>,
    event_tx: SyncSender<ObserverSupervisorEvent>,
    shared: Arc<SharedControlState>,
    shutdown_done: bool,
}

impl ObserverWorkerCore {
    #[allow(clippy::too_many_arguments)]
    fn new(
        deployment_root: PathBuf,
        config: Option<ObserverSiteConfig>,
        now_ns: i128,
        factory: Box<dyn ObserverBackendFactory>,
        encoder: Box<dyn ObserverLazyEncoder>,
        adjudication: Option<Box<dyn ObserverAdjudicationHandler>>,
        cmd_rx: Receiver<ObserverCommand>,
        event_tx: SyncSender<ObserverSupervisorEvent>,
        shared: Arc<SharedControlState>,
    ) -> Result<Self, DaemonError> {
        let state_dir = deployment_root.join(STATE_SUBDIR);
        let budget = if config.is_some() {
            ObserverMonetaryBudget::load_or_init(&state_dir, now_ns)?
        } else {
            ObserverMonetaryBudget::new_at(now_ns)
        };
        let audit_records = if config.is_some() {
            read_egress_audit_file(&state_dir.join(OBSERVER_AUDIT_FILENAME))?
        } else {
            VecDeque::new()
        };
        let kbps = config
            .as_ref()
            .map_or(DEFAULT_MAX_EGRESS_KBPS, |c| c.budget.max_egress_kbps);
        let mut cameras = BTreeMap::new();
        if let Some(cfg) = &config {
            for wc in &cfg.watch_contracts {
                if let Some(ctrl) = shared.cameras.get(&wc.sensor_id) {
                    cameras.insert(
                        wc.sensor_id.clone(),
                        CameraSessionState::new(wc.clone(), &cfg.providers, ctrl),
                    );
                }
            }
        }
        let core = Self {
            state_dir,
            config,
            cameras,
            leases: BTreeMap::new(),
            min_allowed_generation: BTreeMap::new(),
            last_revoke_seq: BTreeMap::new(),
            quarantined_providers: BTreeSet::new(),
            cancel_token: None,
            budget,
            audit_records,
            token_bucket: EgressTokenBucket::new(kbps, now_ns),
            no_policy_digest: binding_digest(None),
            factory,
            encoder,
            adjudication,
            cmd_rx,
            event_tx,
            shared,
            shutdown_done: false,
        };
        core.publish_status();
        Ok(core)
    }

    /// Executes one non-blocking deterministic turn at `now_ns`: drains priority safety resets,
    /// config reloads, revocations, and leases; runs lease/rights/schedule/quiesce/failback
    /// housekeeping; drains bounded queued frames and adjudications; transmits ready paced frames;
    /// polls open sessions for beats; and publishes the updated status snapshot.
    pub fn try_step_nonblocking(&mut self, now_ns: i128) -> usize {
        if self.shutdown_done {
            return 0;
        }
        self.factory.advance_clock(now_ns);
        let mut work = 0_usize;
        work = work.saturating_add(self.drain_priority_updates(now_ns));
        work = work.saturating_add(self.run_housekeeping(now_ns));
        work = work.saturating_add(self.discard_stale_production_slots(
            now_ns.max(self.shared.current_clock_ns()),
        ));

        for _ in 0..MAX_COMMANDS_PER_STEP {
            match self.cmd_rx.try_recv() {
                Ok(ObserverCommand::Frame(input)) => {
                    self.handle_frame_input(input, None, now_ns);
                    work = work.saturating_add(1);
                }
                Ok(ObserverCommand::ProductionFrame(input, ticket)) => {
                    self.handle_frame_input(input, Some(ticket), now_ns.max(self.shared.current_clock_ns()));
                    work = work.saturating_add(1);
                }
                Ok(ObserverCommand::Adjudication(req)) => {
                    self.handle_adjudication(req, now_ns);
                    work = work.saturating_add(1);
                }
                Ok(ObserverCommand::Shutdown) => {
                    self.shutdown_all();
                    return work.saturating_add(1);
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        let sensor_ids: Vec<String> = self.cameras.keys().cloned().collect();
        for sensor_id in &sensor_ids {
            work = work.saturating_add(self.flush_camera_pending(sensor_id, now_ns));
        }
        for sensor_id in &sensor_ids {
            work = work.saturating_add(self.poll_camera_beats(sensor_id, now_ns));
        }
        self.publish_status();
        work
    }

    /// Returns the cumulative count of outbound supervisor events dropped due to queue saturation.
    #[must_use]
    pub fn dropped_event_count(&self) -> u64 {
        self.shared.dropped_events.load(Ordering::Acquire)
    }

    /// Tears down all active sessions gracefully within one shared [`MAX_DAEMON_WS_DRAIN_MS`]
    /// deadline and zeroizes all pre-roll buffers, pending flush items, and leased secrets.
    pub fn shutdown_all(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        let deadline = Instant::now() + Duration::from_millis(MAX_DAEMON_WS_DRAIN_MS);
        for cam in self.cameras.values_mut() {
            let remaining_ms = u64::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(u128::from(MAX_DAEMON_WS_DRAIN_MS)),
            )
            .unwrap_or(MAX_DAEMON_WS_DRAIN_MS);
            cam.close_session(ObserverResetReason::SessionClosed, remaining_ms);
            cam.pre_roll.clear_and_zeroize();
            cam.clear_pending_flush();
            cam.burst_active = false;
        }
        for lease in self.leases.values_mut() {
            lease.revoke_and_zeroize();
        }
        self.leases.clear();
        self.shared.clear_and_zeroize_pending_leases();
        self.publish_status();
    }

    fn drain_priority_updates(&mut self, now_ns: i128) -> usize {
        let mut work = 0_usize;
        let pending_reload = self
            .shared
            .pending_config_reload
            .lock()
            .ok()
            .and_then(|mut guard| {
                let taken = guard.take();
                self.shared.reload_pending.store(false, Ordering::Release);
                taken
            });
        if let Some(reload) = pending_reload {
            self.apply_config_reload(reload, now_ns);
            work = work.saturating_add(1);
        }

        // Drain staged leases before revocations so a concurrent install->revoke pair cannot skip
        // revoking the older staged install, then replay per-provider operations ordered by `seq`.
        let mut staged_leases: BTreeMap<String, PendingLeaseInstall> = self
            .shared
            .pending_leases
            .lock()
            .map(|mut guard| core::mem::take(&mut *guard))
            .unwrap_or_default();
        let mut revocations: BTreeMap<String, PendingProviderRevocation> = self
            .shared
            .provider_revocations
            .lock()
            .map(|mut guard| core::mem::take(&mut *guard))
            .unwrap_or_default();
        let mut lease_providers = BTreeSet::new();
        lease_providers.extend(staged_leases.keys().cloned());
        lease_providers.extend(revocations.keys().cloned());
        for provider_id in lease_providers {
            let mut ops: Vec<(u64, LeasePriorityOp)> = Vec::with_capacity(2);
            if let Some(rev) = revocations.remove(&provider_id) {
                ops.push((rev.seq, LeasePriorityOp::Revoke(rev)));
            }
            if let Some(inst) = staged_leases.remove(&provider_id) {
                ops.push((inst.seq, LeasePriorityOp::Install(inst)));
            }
            ops.sort_by_key(|(seq, _)| *seq);
            for (_seq, op) in ops {
                match op {
                    LeasePriorityOp::Revoke(rev) => {
                        let entry_seq = self
                            .last_revoke_seq
                            .entry(provider_id.clone())
                            .or_insert(0);
                        *entry_seq = (*entry_seq).max(rev.seq);
                        if rev.min_allowed_generation > 0 {
                            let min_entry = self
                                .min_allowed_generation
                                .entry(provider_id.clone())
                                .or_insert(0);
                            *min_entry = (*min_entry).max(rev.min_allowed_generation);
                        }
                        self.revoke_provider_lease_and_sessions(
                            &provider_id,
                            ERR_OBSERVER_LEASE_EXPIRED_001,
                            true,
                            Some(rev.seq),
                            Some(&rev.pre_bumped_sensors),
                        );
                    }
                    LeasePriorityOp::Install(mut inst) => {
                        let last_rev = self
                            .last_revoke_seq
                            .get(&provider_id)
                            .copied()
                            .unwrap_or(0);
                        let provider_active = self
                            .config
                            .as_ref()
                            .and_then(|cfg| cfg.provider(&provider_id))
                            .is_some_and(|p| !p.revoked);
                        let min_gen = self
                            .min_allowed_generation
                            .get(&provider_id)
                            .copied()
                            .unwrap_or(0);
                        let cur_gen = self.leases.get(&provider_id).map(|l| l.generation);
                        let generation_ok = inst.lease.generation >= min_gen
                            && cur_gen.is_none_or(|cg| inst.lease.generation > cg);
                        if inst.seq <= last_rev
                            || !provider_active
                            || !generation_ok
                            || inst.lease.is_expired(now_ns)
                        {
                            inst.lease.revoke_and_zeroize();
                        } else {
                            if let Some(mut previous) =
                                self.leases.insert(provider_id.clone(), inst.lease)
                            {
                                previous.revoke_and_zeroize();
                            }
                            self.quarantined_providers.remove(&provider_id);
                            for cam in self.cameras.values_mut() {
                                if cam.chain.active_provider_id() == Some(provider_id.as_str()) {
                                    cam.next_reconnect_at_ns = None;
                                    cam.backoff.reset();
                                    if cam.last_error_id.as_deref()
                                        == Some(ERR_OBSERVER_LEASE_EXPIRED_001)
                                        || cam.last_error_id.as_deref()
                                            == Some(ERR_OBSERVER_AUTH_001)
                                    {
                                        cam.last_error_id = None;
                                    }
                                }
                            }
                        }
                    }
                }
                work = work.saturating_add(1);
            }
        }

        let sensor_ids: Vec<String> = self.cameras.keys().cloned().collect();
        for sensor_id in sensor_ids {
            let (mask_update, gen_update, resets) = {
                let Some(ctrl) = self.shared.cameras.get(&sensor_id) else {
                    continue;
                };
                let mask = ctrl.pending_mask_digest.lock().ok().and_then(|mut g| g.take());
                let stream_gen = ctrl.pending_stream_gen.lock().ok().and_then(|mut g| g.take());
                let resets: Vec<(ObserverResetReason, i128, u64)> = ctrl
                    .pending_resets
                    .lock()
                    .map(|mut g| g.drain(..).collect())
                    .unwrap_or_default();
                (mask, stream_gen, resets)
            };
            if let Some(new_gen) = gen_update
                && let Some(cam) = self.cameras.get_mut(&sensor_id)
            {
                cam.current_stream_generation = Some(new_gen);
                work = work.saturating_add(1);
            }
            let mut already_reset_mask = false;
            for (reason, _ts, target_memory_epoch) in resets {
                if reason == ObserverResetReason::PrivacyMaskChanged {
                    already_reset_mask = true;
                }
                self.apply_reset_for_sensor(&sensor_id, reason, Some(target_memory_epoch));
                work = work.saturating_add(1);
            }
            if let Some((new_digest, _ts)) = mask_update
                && let Some(cam) = self.cameras.get_mut(&sensor_id)
            {
                let changed = cam
                    .current_mask_binding_digest
                    .is_some_and(|old| old != new_digest);
                cam.current_mask_binding_digest = Some(new_digest);
                if changed && !already_reset_mask {
                    self.apply_reset_for_sensor(
                        &sensor_id,
                        ObserverResetReason::PrivacyMaskChanged,
                        None,
                    );
                }
                work = work.saturating_add(1);
            }
        }
        work
    }

    fn apply_config_reload(&mut self, reload: PendingConfigReload, _now_ns: i128) {
        let PendingConfigReload {
            candidate,
            pre_bumped_sensors,
        } = reload;
        let Some(next_cfg) = candidate else {
            let ids: Vec<String> = self.cameras.keys().cloned().collect();
            for id in ids {
                if let Some(cam) = self.cameras.get_mut(&id) {
                    cam.contract.revoked = true;
                    cam.contract.mode = ObserverOperatingMode::LocalOnly;
                    cam.fatal_halted = false;
                }
                if let Some(&pre_mem) = pre_bumped_sensors.get(&id) {
                    if let Some(cam) = self.cameras.get_mut(&id)
                        && cam.memory_epoch >= pre_mem
                    {
                        if cam.session.is_some() {
                            cam.close_session(ObserverResetReason::PolicyRevokedOrDeleted, 0);
                        }
                        cam.pre_roll.clear_and_zeroize();
                        cam.clear_pending_flush();
                    }
                } else {
                    self.apply_reset_for_sensor(
                        &id,
                        ObserverResetReason::PolicyRevokedOrDeleted,
                        None,
                    );
                }
            }
            for lease in self.leases.values_mut() {
                lease.revoke_and_zeroize();
            }
            self.leases.clear();
            self.shared.clear_and_zeroize_pending_leases();
            self.config = None;
            return;
        };
        let prev_providers: Vec<ObserverProviderEntry> = self
            .config
            .as_ref()
            .map(|c| c.providers.clone())
            .unwrap_or_default();
        let mut dedup_sensors = pre_bumped_sensors;
        self.token_bucket
            .set_max_egress_kbps(next_cfg.budget.max_egress_kbps);
        let next_by_sensor: BTreeMap<&str, &ObserverWatchContractEntry> = next_cfg
            .watch_contracts
            .iter()
            .map(|wc| (wc.sensor_id.as_str(), wc))
            .collect();
        let ids: Vec<String> = self.cameras.keys().cloned().collect();
        for id in ids {
            match next_by_sensor.get(id.as_str()) {
                None => {
                    if let Some(cam) = self.cameras.get_mut(&id) {
                        cam.contract.revoked = true;
                        cam.contract.mode = ObserverOperatingMode::LocalOnly;
                        cam.fatal_halted = false;
                    }
                    if let Some(&pre_mem) = dedup_sensors.get(&id) {
                        if let Some(cam) = self.cameras.get_mut(&id)
                            && cam.memory_epoch >= pre_mem
                        {
                            if cam.session.is_some() {
                                cam.close_session(ObserverResetReason::PolicyRevokedOrDeleted, 0);
                            }
                            cam.pre_roll.clear_and_zeroize();
                            cam.clear_pending_flush();
                        }
                    } else {
                        self.apply_reset_for_sensor(
                            &id,
                            ObserverResetReason::PolicyRevokedOrDeleted,
                            None,
                        );
                        if let Some(cam) = self.cameras.get(&id) {
                            dedup_sensors.insert(id.clone(), cam.memory_epoch);
                        }
                    }
                }
                Some(next_wc) => {
                    let mut reset_reason = None;
                    if let Some(cam) = self.cameras.get_mut(&id) {
                        let extra_changed = cam.contract.canonical_extra_mask_digest()
                            != next_wc.canonical_extra_mask_digest();
                        let disabled_now = (next_wc.revoked && !cam.contract.revoked)
                            || (next_wc.mode == ObserverOperatingMode::LocalOnly
                                && cam.contract.mode != ObserverOperatingMode::LocalOnly);
                        let logging_tightened = cam
                            .contract
                            .provider_chain
                            .iter()
                            .chain(next_wc.provider_chain.iter())
                            .any(|pid| {
                                provider_logging_tightened(
                                    &prev_providers,
                                    &next_cfg.providers,
                                    pid,
                                )
                            });
                        let active_is_cloud = cam
                            .chain
                            .active_provider_id()
                            .and_then(|pid| {
                                prev_providers
                                    .iter()
                                    .find(|p| p.provider_id == pid)
                                    .or_else(|| next_cfg.provider(pid))
                            })
                            .is_some_and(|p| p.tier == ObserverExecutionTier::ExternalCloudApi);
                        let primary_is_non_cloud = next_wc
                            .provider_chain
                            .first()
                            .and_then(|pid| next_cfg.provider(pid))
                            .is_some_and(|p| p.tier != ObserverExecutionTier::ExternalCloudApi);
                        let cloud_escalation_revoked = cam.contract.allow_tier_escalation_to_cloud
                            && !next_wc.allow_tier_escalation_to_cloud
                            && active_is_cloud
                            && primary_is_non_cloud;
                        let deadline_tightened = cam.session.is_some()
                            && next_wc.provider_chain.iter().any(|pid| {
                                prev_providers
                                    .iter()
                                    .find(|p| p.provider_id == *pid)
                                    .zip(next_cfg.provider(pid))
                                    .is_some_and(|(prev_p, next_p)| {
                                        next_p.deadline_ms < prev_p.deadline_ms
                                    })
                            });
                        let next_chain = effective_provider_chain(next_wc, &next_cfg.providers);
                        if cam.chain.provider_ids != next_chain {
                            cam.chain.provider_ids = next_chain;
                            cam.chain.active_idx = 0;
                            cam.chain.calibration_rechecked = false;
                            reset_reason = Some(ObserverResetReason::EgressPolicyChanged);
                        }
                        cam.contract = (*next_wc).clone();
                        cam.chain.allow_tier_escalation_to_cloud =
                            next_wc.allow_tier_escalation_to_cloud;
                        cam.chain.min_dwell_before_failback_ns =
                            i128::from(next_wc.min_dwell_before_failback_secs)
                                .saturating_mul(NS_PER_SEC);
                        cam.chain.primary_tier = cam.chain.resolve_tier(&next_cfg.providers, 0);
                        if cloud_escalation_revoked {
                            cam.chain.active_idx = 0;
                            cam.chain.calibration_rechecked = false;
                        }
                        let active_tier = cam
                            .chain
                            .active_provider_id()
                            .and_then(|pid| next_cfg.provider(pid))
                            .map(|p| p.tier);
                        cam.sync_active_provider_is_cloud(active_tier);
                        cam.fatal_halted = false;
                        cam.pre_roll.reconfigure(
                            next_wc.pre_roll_max_frames,
                            next_wc.pre_roll_max_bytes,
                            next_wc.max_gap_for_memory_ns,
                        );
                        if disabled_now {
                            reset_reason = Some(ObserverResetReason::PolicyRevokedOrDeleted);
                        } else if extra_changed
                            || logging_tightened
                            || cloud_escalation_revoked
                            || deadline_tightened
                        {
                            reset_reason = Some(ObserverResetReason::EgressPolicyChanged);
                        }
                    }
                    if let Some(reason) = reset_reason {
                        if let Some(&pre_mem) = dedup_sensors.get(&id) {
                            if let Some(cam) = self.cameras.get_mut(&id)
                                && cam.memory_epoch >= pre_mem
                            {
                                if cam.session.is_some() {
                                    cam.close_session(reason, 0);
                                }
                                cam.pre_roll.clear_and_zeroize();
                                cam.clear_pending_flush();
                            }
                        } else {
                            self.apply_reset_for_sensor(&id, reason, None);
                            if let Some(cam) = self.cameras.get(&id) {
                                dedup_sensors.insert(id.clone(), cam.memory_epoch);
                            }
                        }
                    }
                }
            }
        }
        let mut stale_or_revoked_providers: BTreeSet<String> = next_cfg
            .providers
            .iter()
            .filter(|p| p.revoked)
            .map(|p| p.provider_id.clone())
            .collect();
        for pid in self.leases.keys() {
            if next_cfg.provider(pid).is_none_or(|p| p.revoked) {
                stale_or_revoked_providers.insert(pid.clone());
            }
        }
        if let Ok(mut pending) = self.shared.pending_leases.lock() {
            let to_purge: Vec<String> = pending
                .keys()
                .filter(|pid| next_cfg.provider(pid.as_str()).is_none_or(|p| p.revoked))
                .cloned()
                .collect();
            for pid in to_purge {
                if let Some(mut entry) = pending.remove(&pid) {
                    let min_entry = self.min_allowed_generation.entry(pid.clone()).or_insert(0);
                    *min_entry = (*min_entry).max(entry.lease.generation.saturating_add(1));
                    entry.lease.revoke_and_zeroize();
                }
                stale_or_revoked_providers.insert(pid);
            }
        }
        self.config = Some(next_cfg);
        for pid in stale_or_revoked_providers {
            if let Some(mut lease) = self.leases.remove(&pid) {
                let min_entry = self.min_allowed_generation.entry(pid.clone()).or_insert(0);
                *min_entry = (*min_entry).max(lease.generation.saturating_add(1));
                lease.revoke_and_zeroize();
            }
            self.revoke_provider_lease_and_sessions(
                &pid,
                ERR_OBSERVER_LEASE_EXPIRED_001,
                false,
                None,
                Some(&dedup_sensors),
            );
        }
    }

    fn run_housekeeping(&mut self, now_ns: i128) -> usize {
        self.budget.rollover_if_advanced(now_ns);
        let mut work = 0_usize;

        let expired_providers: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.is_expired(now_ns))
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in expired_providers {
            self.revoke_provider_lease_and_sessions(
                &pid,
                ERR_OBSERVER_LEASE_EXPIRED_001,
                false,
                None,
                None,
            );
            work = work.saturating_add(1);
        }

        let Some(cfg) = self.config.clone() else {
            return work;
        };
        let rung = self.budget.current_rung(&cfg.budget);
        let sensor_ids: Vec<String> = self.cameras.keys().cloned().collect();
        for sensor_id in sensor_ids {
            let (rights_exp, sched_ok, quiesced, has_live_state) = {
                let Some(cam) = self.cameras.get(&sensor_id) else {
                    continue;
                };
                let live = cam.session.is_some()
                    || !cam.pre_roll.is_empty()
                    || !cam.pending_flush.is_empty();
                let rights_exp = rights_lease_expired(&cam.contract, now_ns);
                let sched_ok = schedule_permits(&cam.contract, now_ns);
                let quiesced = matches!(
                    cam.contract.mode,
                    ObserverOperatingMode::MotionTriggeredBurst
                        | ObserverOperatingMode::InvestigationOnDemand
                ) && cam.burst_active
                    && cam.is_idle_quiesced(now_ns);
                (rights_exp, sched_ok, quiesced, live)
            };

            if rights_exp && has_live_state {
                self.apply_reset_for_sensor(
                    &sensor_id,
                    ObserverResetReason::FootageRightsExpired,
                    None,
                );
                work = work.saturating_add(1);
                continue;
            }
            if !sched_ok && has_live_state {
                self.apply_reset_for_sensor(&sensor_id, ObserverResetReason::SessionClosed, None);
                work = work.saturating_add(1);
                continue;
            }
            if rung == ObserverBudgetRung::Rung4LocalOnly
                && let Some(cam) = self.cameras.get(&sensor_id)
                && cam.chain.active_provider_id().and_then(|id| cfg.provider(id))
                    .is_none_or(|provider| provider.tier != ObserverExecutionTier::LocalPureRustFmpk)
                && (cam.session.is_some() || !cam.pending_flush.is_empty())
            {
                self.apply_reset_for_sensor(&sensor_id, ObserverResetReason::SessionClosed, None);
                if let Some(cam_mut) = self.cameras.get_mut(&sensor_id) {
                    cam_mut.last_error_id = Some(ERR_OBSERVER_BUDGET_EXCEEDED_001.to_owned());
                }
                work = work.saturating_add(1);
                continue;
            }
            if quiesced {
                if let Some(cam) = self.cameras.get_mut(&sensor_id) {
                    cam.burst_active = false;
                    cam.clear_pending_flush();
                }
                self.apply_reset_for_sensor(&sensor_id, ObserverResetReason::SessionClosed, None);
                work = work.saturating_add(1);
                continue;
            }
            let switched_back = self.cameras.get_mut(&sensor_id).and_then(|cam| {
                let next_pid = cam
                    .chain
                    .maybe_failback(&cfg.providers, &self.quarantined_providers, now_ns)?
                    .to_owned();
                let next_tier = cfg.provider(&next_pid).map(|p| p.tier);
                cam.sync_active_provider_is_cloud(next_tier);
                cam.fatal_halted = false;
                cam.next_reconnect_at_ns = None;
                cam.backoff.reset();
                Some(next_pid)
            });
            if let Some(provider_id) = switched_back {
                if self
                    .cameras
                    .get(&sensor_id)
                    .is_some_and(|cam| cam.session.is_some())
                {
                    self.apply_reset_for_sensor(
                        &sensor_id,
                        ObserverResetReason::ProviderSwitched,
                        None,
                    );
                }
                self.emit_event(ObserverSupervisorEvent::ProviderSwitched {
                    sensor_id,
                    provider_id,
                });
                work = work.saturating_add(1);
            }
        }
        work
    }

    fn discard_stale_production_slots(&mut self, now_ns: i128) -> usize {
        let mut events = Vec::new();
        let mut discarded = 0_usize;
        for camera in self.cameras.values_mut() {
            let before = camera.pre_roll.slots.len();
            camera.pre_roll.slots.retain(|slot| {
                let expired = slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current(now_ns));
                if expired {
                    if let Some(ticket) = &slot.production_ticket { ticket.note_expired(); ticket.note_shed(); }
                }
                !expired
            });
            let dropped = before.saturating_sub(camera.pre_roll.slots.len());
            if dropped == 0 { continue; }
            discarded = discarded.saturating_add(dropped);
            camera.pre_roll.current_bytes = camera.pre_roll.slots.iter().map(|slot| slot.masked_downscaled_rgb.len()).sum();
            camera.pre_roll.last_pts_ns = camera.pre_roll.slots.back().map(|slot| slot.pts_ns);
            if camera.pre_roll.slots.is_empty() { camera.pre_roll.active_invariants = None; }
            camera.last_error_id = Some("observer_source_no_longer_current".to_owned());
            events.push(ObserverSupervisorEvent::FrameRefused {
                sensor_id: camera.contract.sensor_id.clone(),
                error_id: "observer_source_no_longer_current",
                memory_epoch: camera.memory_epoch,
                mask_epoch: camera.barrier.load_epoch(),
            });
        }
        for event in events { self.emit_event(event); }
        discarded
    }

    fn handle_frame_input(&mut self, mut input: ObserverFrameInput,
        production_ticket: Option<ProductionObserverTicket>, now_ns: i128) {
        if production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current(now_ns)) {
            if let Some(ticket) = &production_ticket { ticket.note_expired(); }
            input.masked_downscaled_rgb.zeroize();
            return;
        }
        let sensor_id = input.sensor_id.as_str().to_owned();
        if self.config.is_none() || !self.cameras.contains_key(&sensor_id) {
            input.masked_downscaled_rgb.zeroize();
            return;
        }
        if let Some(cam) = self.cameras.get_mut(&sensor_id) {
            if input.mask_epoch != cam.barrier.load_epoch() {
                input.masked_downscaled_rgb.zeroize();
                cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                return;
            }
            if cam
                .current_mask_binding_digest
                .is_some_and(|expected_mask| input.key.mask_binding_digest != expected_mask)
            {
                input.masked_downscaled_rgb.zeroize();
                cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                return;
            }
            if cam.contract.osd_ignore_digest
                != ObserverWatchContractEntry::empty_osd_ignore_digest()
                && input.key.osd_ignore_digest != cam.contract.osd_ignore_digest
            {
                input.masked_downscaled_rgb.zeroize();
                cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                return;
            }
            if !cam.contract.extra_mask_digests.is_empty()
                && input.key.egress_extra_mask_digest != cam.contract.canonical_extra_mask_digest()
            {
                input.masked_downscaled_rgb.zeroize();
                cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                return;
            }
        }
        let mismatch_reason = self.cameras.get(&sensor_id).and_then(|cam| {
            let active = cam.active_tuple.as_ref()?;
            if active.mask_binding_digest != input.key.mask_binding_digest {
                Some(ObserverResetReason::PrivacyMaskChanged)
            } else if active.egress_extra_mask_digest != input.key.egress_extra_mask_digest {
                Some(ObserverResetReason::EgressPolicyChanged)
            } else if active.osd_ignore_digest != input.key.osd_ignore_digest {
                Some(ObserverResetReason::OsdMaskChanged)
            } else {
                None
            }
        });
        if let Some(reason) = mismatch_reason {
            self.apply_reset_for_sensor(&sensor_id, reason, None);
            input.masked_downscaled_rgb.zeroize();
            if let Some(cam) = self.cameras.get_mut(&sensor_id) {
                cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
            }
            return;
        }

        let Some(cam) = self.cameras.get_mut(&sensor_id) else {
            input.masked_downscaled_rgb.zeroize();
            return;
        };
        if cam.contract.revoked || cam.chain.provider_ids.is_empty() {
            input.masked_downscaled_rgb.zeroize();
            return;
        }
        if rights_lease_expired(&cam.contract, now_ns) {
            input.masked_downscaled_rgb.zeroize();
            let has_state = cam.session.is_some()
                || !cam.pre_roll.is_empty()
                || !cam.pending_flush.is_empty();
            if has_state {
                self.apply_reset_for_sensor(
                    &sensor_id,
                    ObserverResetReason::FootageRightsExpired,
                    None,
                );
            }
            return;
        }
        if !schedule_permits(&cam.contract, now_ns) {
            input.masked_downscaled_rgb.zeroize();
            let has_state = cam.session.is_some()
                || !cam.pre_roll.is_empty()
                || !cam.pending_flush.is_empty();
            if has_state {
                self.apply_reset_for_sensor(&sensor_id, ObserverResetReason::SessionClosed, None);
            }
            return;
        }

        cam.frames_admitted = cam.frames_admitted.saturating_add(1);
        self.budget.record_frame_admitted();
        if cam.current_mask_binding_digest.is_none() {
            cam.current_mask_binding_digest = Some(input.key.mask_binding_digest);
        }
        cam.current_stream_generation = Some(input.key.stream_generation);

        let slot = PreRollRawSlot {
            production_ticket,
            key: input.key,
            pts_ns: input.pts_ns,
            mask_epoch: input.mask_epoch,
            masked_downscaled_rgb: input.masked_downscaled_rgb,
            opt_out_requested: input.opt_out_requested,
            estimated_cost_micro_usd: input.estimated_cost_micro_usd,
        };
        let queue_cap = cam.contract.pre_roll_max_frames.max(1).saturating_add(1);
        match cam.contract.mode {
            ObserverOperatingMode::LocalOnly => {
                cam.enqueue_flush(
                    PendingFlushItem {
                        slot,
                        opt_out_requested: input.opt_out_requested,
                        estimated_cost_micro_usd: 0,
                        is_preroll: false,
                    },
                    1,
                );
            }
            ObserverOperatingMode::InvestigationOnDemand => {
                if input.investigation_active {
                    if !cam.burst_active {
                        cam.record_wake(now_ns);
                    } else {
                        cam.last_wake_ns = Some(now_ns);
                    }
                    cam.enqueue_flush(
                        PendingFlushItem {
                            slot,
                            opt_out_requested: input.opt_out_requested,
                            estimated_cost_micro_usd: input.estimated_cost_micro_usd,
                            is_preroll: false,
                        },
                        queue_cap,
                    );
                } else {
                    let mut dropped = slot;
                    dropped.masked_downscaled_rgb.zeroize();
                }
            }
            ObserverOperatingMode::MotionTriggeredBurst => {
                if input.motion_or_detection_wake {
                    if !cam.burst_active {
                        cam.record_wake(now_ns);
                    } else {
                        cam.last_wake_ns = Some(now_ns);
                    }
                    if cam.contract.pre_roll_max_frames == 0 {
                        cam.enqueue_flush(
                            PendingFlushItem {
                                slot,
                                opt_out_requested: input.opt_out_requested,
                                estimated_cost_micro_usd: input.estimated_cost_micro_usd,
                                is_preroll: true,
                            },
                            queue_cap,
                        );
                    } else {
                        let oversized_wake = match cam.pre_roll.push_checked(slot) {
                            Ok(()) => None,
                            Err(PreRollPushReject::OverCapacity(wake_slot)) => Some(wake_slot),
                            Err(PreRollPushReject::DuplicatePts(mut dup)) => {
                                dup.masked_downscaled_rgb.zeroize();
                                None
                            }
                        };
                        let drained = cam.pre_roll.drain_for_wake(cam.last_sent_frame_pts_ns);
                        for mut buffered in drained {
                            let opt_out_requested =
                                buffered.opt_out_requested || input.opt_out_requested;
                            let estimated_cost_micro_usd = buffered.estimated_cost_micro_usd;
                            buffered.opt_out_requested = opt_out_requested;
                            cam.enqueue_flush(
                                PendingFlushItem {
                                    slot: buffered,
                                    opt_out_requested,
                                    estimated_cost_micro_usd,
                                    is_preroll: true,
                                },
                                queue_cap,
                            );
                        }
                        if let Some(mut wake_slot) = oversized_wake {
                            if cam
                                .last_sent_frame_pts_ns
                                .is_some_and(|last| wake_slot.pts_ns <= last)
                            {
                                wake_slot.masked_downscaled_rgb.zeroize();
                            } else {
                                let opt_out_requested =
                                    wake_slot.opt_out_requested || input.opt_out_requested;
                                let estimated_cost_micro_usd = wake_slot.estimated_cost_micro_usd;
                                wake_slot.opt_out_requested = opt_out_requested;
                                cam.enqueue_flush(
                                    PendingFlushItem {
                                        slot: wake_slot,
                                        opt_out_requested,
                                        estimated_cost_micro_usd,
                                        is_preroll: false,
                                    },
                                    queue_cap,
                                );
                            }
                        }
                    }
                } else if cam.burst_active && !cam.is_idle_quiesced(now_ns) {
                    cam.enqueue_flush(
                        PendingFlushItem {
                            slot,
                            opt_out_requested: input.opt_out_requested,
                            estimated_cost_micro_usd: input.estimated_cost_micro_usd,
                            is_preroll: false,
                        },
                        queue_cap,
                    );
                } else {
                    // Stay strictly unencoded in the bounded zeroizing pre-roll ring while idle.
                    let was_active = cam.burst_active;
                    let had_session = cam.session.is_some();
                    cam.burst_active = false;
                    if was_active && had_session {
                        self.apply_reset_for_sensor(
                            &sensor_id,
                            ObserverResetReason::SessionClosed,
                            None,
                        );
                        if let Some(cam_after) = self.cameras.get_mut(&sensor_id) {
                            let _ = cam_after.pre_roll.push(slot);
                        } else {
                            let mut dropped = slot;
                            dropped.masked_downscaled_rgb.zeroize();
                        }
                    } else {
                        if was_active {
                            cam.clear_pending_flush();
                        }
                        let _ = cam.pre_roll.push(slot);
                    }
                }
            }
            ObserverOperatingMode::HeartbeatSampled => {
                let interval_ns = i128::from(cam.contract.heartbeat_interval_ms)
                    .saturating_mul(NS_PER_MS);
                if cam
                    .last_sent_at_ns
                    .is_some_and(|prev| now_ns.saturating_sub(prev) < interval_ns)
                {
                    let mut dropped = slot;
                    dropped.masked_downscaled_rgb.zeroize();
                    cam.frames_dropped_shaper = cam.frames_dropped_shaper.saturating_add(1);
                    return;
                }
                cam.enqueue_flush(
                    PendingFlushItem {
                        slot,
                        opt_out_requested: input.opt_out_requested,
                        estimated_cost_micro_usd: input.estimated_cost_micro_usd,
                        is_preroll: false,
                    },
                    1,
                );
            }
            ObserverOperatingMode::ContinuousAlwaysOn => {
                cam.enqueue_flush(
                    PendingFlushItem {
                        slot,
                        opt_out_requested: input.opt_out_requested,
                        estimated_cost_micro_usd: input.estimated_cost_micro_usd,
                        is_preroll: false,
                    },
                    queue_cap,
                );
            }
        }
    }

    fn flush_camera_pending(&mut self, sensor_id: &str, now_ns: i128) -> usize {
        if self.shared.reload_pending.load(Ordering::Acquire) {
            return 0;
        }
        let Some(cfg) = self.config.clone() else {
            return 0;
        };
        let mut work = 0_usize;
        loop {
            let now_ns = now_ns.max(self.shared.current_clock_ns());
            let boundary = self.cameras.get(sensor_id).and_then(|cam| {
                if rights_lease_expired(&cam.contract, now_ns) {
                    Some(ObserverResetReason::FootageRightsExpired)
                } else if !schedule_permits(&cam.contract, now_ns) {
                    Some(ObserverResetReason::SessionClosed)
                } else { None }
            });
            if let Some(reason) = boundary {
                let has_live_state = self.cameras.get(sensor_id).is_some_and(|camera|
                    camera.session.is_some() || !camera.pre_roll.is_empty()
                        || !camera.pending_flush.is_empty());
                if has_live_state {
                    self.apply_reset_for_sensor(sensor_id, reason, None);
                    return work.saturating_add(1);
                }
                return work;
            }
            let inspect = {
                let Some(cam) = self.cameras.get_mut(sensor_id) else {
                    return work;
                };
                if cam.contract.revoked
                    || cam.chain.provider_ids.is_empty()
                    || cam.fatal_halted
                {
                    cam.clear_pending_flush();
                    return work;
                }
                let Some(front) = cam.pending_flush.front() else {
                    return work;
                };
                if front.slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current(now_ns)) {
                    if let Some(mut expired) = cam.pending_flush.pop_front() {
                        if let Some(ticket) = &expired.slot.production_ticket { ticket.note_expired(); }
                        expired.zeroize_pixels();
                    }
                    cam.last_error_id = Some("observer_source_deadline_expired".to_owned());
                    work = work.saturating_add(1);
                    continue;
                }
                if front.slot.mask_epoch != cam.barrier.load_epoch() {
                    if let Some(mut stale) = cam.pending_flush.pop_front() {
                        stale.zeroize_pixels();
                    }
                    cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                    work = work.saturating_add(1);
                    continue;
                }
                if cam
                    .last_sent_frame_pts_ns
                    .is_some_and(|last| front.slot.pts_ns <= last)
                {
                    if let Some(mut dup) = cam.pending_flush.pop_front() {
                        dup.zeroize_pixels();
                    }
                    continue;
                }
                (
                    front.estimated_cost_micro_usd,
                    front.is_preroll,
                    cam.contract.high_loss,
                    cam.contract.target_fps_millihz,
                    cam.contract.heartbeat_interval_ms,
                    cam.contract.mode,
                    cam.last_sent_at_ns,
                    cam.session.is_none(),
                    cam.next_reconnect_at_ns,
                )
            };
            let (
                estimated_cost,
                is_preroll,
                high_loss,
                target_fps_millihz,
                heartbeat_interval_ms,
                mode,
                last_sent_at_ns,
                needs_open,
                next_reconnect_at_ns,
            ) = inspect;

            let Some(provider) = self.resolve_active_provider(sensor_id, &cfg.providers, now_ns)
            else {
                return work;
            };
            if self.cameras.get(sensor_id).and_then(|camera| camera.pending_flush.front())
                .and_then(|item| item.slot.production_ticket.as_ref())
                .is_some_and(|ticket| !ticket.permits_provider(&provider, self.shared.current_clock_ns().max(now_ns)))
            {
                if let Some(camera) = self.cameras.get_mut(sensor_id) {
                    if let Some(mut denied) = camera.pending_flush.pop_front() { denied.zeroize_pixels(); }
                    camera.last_error_id = Some("observer_source_provider_changed".to_owned());
                }
                work = work.saturating_add(1);
                continue;
            }
            let is_local = provider.tier == ObserverExecutionTier::LocalPureRustFmpk;
            let estimated_cost = match self.factory.frame_cost_bound(&provider) {
                Ok(bound) => {
                    if is_local { 0 } else { estimated_cost.max(bound.unwrap_or(0)) }
                }
                Err(error) => {
                    if let Some(camera) = self.cameras.get_mut(sensor_id)
                        && let Some(mut denied) = camera.pending_flush.pop_front()
                    {
                        denied.zeroize_pixels();
                    }
                    self.handle_backend_error(sensor_id, &provider.provider_id, error, now_ns);
                    return work.saturating_add(1);
                }
            };
            if let Some(camera) = self.cameras.get_mut(sensor_id)
                && let Some(front) = camera.pending_flush.front_mut()
            {
                front.estimated_cost_micro_usd = estimated_cost;
                front.slot.estimated_cost_micro_usd = estimated_cost;
            }
            let rung = if is_local {
                ObserverBudgetRung::Rung0Nominal
            } else {
                match self
                    .budget
                    .admit_spend(&cfg.budget, sensor_id, estimated_cost, high_loss)
                {
                    Ok(r) => r,
                    Err(err_id) => {
                        let current = self.budget.current_rung(&cfg.budget);
                        if let Some(cam) = self.cameras.get_mut(sensor_id) {
                            if let Some(mut denied) = cam.pending_flush.pop_front() {
                                denied.zeroize_pixels();
                            }
                            cam.last_error_id = Some(err_id.to_owned());
                        }
                        self.emit_event(ObserverSupervisorEvent::BudgetExceeded {
                            sensor_id: sensor_id.to_owned(),
                            error_id: err_id,
                            rung: current.as_u8(),
                        });
                        if current == ObserverBudgetRung::Rung4LocalOnly {
                            self.apply_reset_for_sensor(
                                sensor_id,
                                ObserverResetReason::SessionClosed,
                                None,
                            );
                        }
                        return work.saturating_add(1);
                    }
                }
            };

            let scaled_fps = ((u64::from(target_fps_millihz) * u64::from(rung.fps_scale_pct()))
                / 100)
                .max(1);
            let eff_fps = u32::try_from(scaled_fps).unwrap_or(u32::MAX);
            let min_interval_ns = if is_preroll {
                EgressTokenBucket::min_preroll_interval_ns(eff_fps)
            } else if mode == ObserverOperatingMode::HeartbeatSampled {
                i128::from(heartbeat_interval_ms).saturating_mul(NS_PER_MS)
            } else {
                target_frame_interval_ns(eff_fps)
            };
            if last_sent_at_ns.is_some_and(|prev| now_ns.saturating_sub(prev) < min_interval_ns) {
                return work;
            }
            if needs_open && next_reconnect_at_ns.is_some_and(|ready| now_ns < ready) {
                return work;
            }

            let needs_lease =
                provider.tier == ObserverExecutionTier::ExternalCloudApi || provider.secret_ref.is_some();
            if self.quarantined_providers.contains(&provider.provider_id) {
                if let Some(cam) = self.cameras.get_mut(sensor_id)
                    && let Some(mut dropped) = cam.pending_flush.pop_front()
                {
                    dropped.zeroize_pixels();
                }
                return work;
            }
            let lease_snapshot = match self.leases.get(&provider.provider_id) {
                Some(lease) if lease.is_expired(now_ns) => {
                    self.revoke_provider_lease_and_sessions(
                        &provider.provider_id,
                        ERR_OBSERVER_LEASE_EXPIRED_001,
                        false,
                        None,
                        None,
                    );
                    self.try_failover_after_auth_loss(sensor_id, now_ns);
                    return work.saturating_add(1);
                }
                Some(lease) => Some(lease.clone()),
                None if needs_lease => {
                    if let Some(cam) = self.cameras.get_mut(sensor_id) {
                        cam.last_error_id = Some(ERR_OBSERVER_LEASE_EXPIRED_001.to_owned());
                    }
                    return work;
                }
                None => None,
            };

            self.token_bucket.refill(now_ns);
            let front_preroll_exceeds = !is_local && is_preroll
                && self
                    .cameras
                    .get(sensor_id)
                    .and_then(|cam| cam.pending_flush.front())
                    .is_some_and(|front| {
                        estimated_preroll_wire_bytes(&front.slot)
                            .checked_mul(8)
                            .is_none_or(|bits| bits > self.token_bucket.tokens_bits())
                    });
            if front_preroll_exceeds {
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    let mut preroll_prefix = VecDeque::new();
                    while cam.pending_flush.front().is_some_and(|item| item.is_preroll) {
                        if let Some(item) = cam.pending_flush.pop_front() {
                            preroll_prefix.push_back(item.slot);
                        }
                    }
                    let dropped = self.token_bucket.decimate_oldest_preroll(
                        &mut preroll_prefix,
                        now_ns,
                        estimated_preroll_wire_bytes,
                    );
                    while let Some(slot) = preroll_prefix.pop_back() {
                        let opt_out_requested = slot.opt_out_requested;
                        let estimated_cost_micro_usd = slot.estimated_cost_micro_usd;
                        cam.pending_flush.push_front(PendingFlushItem {
                            slot,
                            opt_out_requested,
                            estimated_cost_micro_usd,
                            is_preroll: true,
                        });
                    }
                    if dropped > 0 {
                        cam.frames_dropped_shaper =
                            cam.frames_dropped_shaper.saturating_add(dropped);
                        work = work.saturating_add(usize::try_from(dropped).unwrap_or(usize::MAX));
                        continue;
                    }
                }
                return work;
            }
            if !is_local && self.token_bucket.tokens_bits() == 0 {
                return work;
            }

            let Some(mut item) = self
                .cameras
                .get_mut(sensor_id)
                .and_then(|cam| cam.pending_flush.pop_front())
            else {
                return work;
            };
            let expected_epoch = item.slot.mask_epoch;
            if item.slot.production_ticket.as_ref().is_some_and(|ticket|
                !ticket.permits_provider(&provider, self.shared.current_clock_ns().max(now_ns))) {
                if let Some(ticket) = &item.slot.production_ticket { ticket.note_expired(); }
                item.zeroize_pixels();
                return work.saturating_add(1);
            }

            if needs_open
                && !self.ensure_session_open(
                    sensor_id,
                    &provider,
                    lease_snapshot.as_ref(),
                    item.slot.key,
                    now_ns,
                )
            {
                item.zeroize_pixels();
                return work.saturating_add(1);
            }
            drop(lease_snapshot);

            let barrier = match self.cameras.get(sensor_id) {
                Some(cam) => cam.barrier.clone(),
                None => {
                    item.zeroize_pixels();
                    return work;
                }
            };
            if expected_epoch != barrier.load_epoch()
                || item.slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current_now()) {
                item.zeroize_pixels();
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                }
                work = work.saturating_add(1);
                continue;
            }

            // Encode strictly lazily right before outbound socket write.
            let mut payload = match self.encoder.encode_for_sensor(sensor_id, &item.slot) {
                Ok(encoded) => encoded,
                Err(err_code) => {
                    item.zeroize_pixels();
                    if let Some(cam) = self.cameras.get_mut(sensor_id) {
                        cam.last_error_id = Some(sanitize_ipc_error_id(&err_code));
                    }
                    return work.saturating_add(1);
                }
            };
            let payload_bytes = payload.encoded_byte_len() as u64;
            if !is_local && !self.token_bucket.try_consume_bytes(payload_bytes, now_ns) {
                payload.zeroize_payload();
                item.zeroize_pixels();
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.frames_dropped_shaper = cam.frames_dropped_shaper.saturating_add(1);
                }
                work = work.saturating_add(1);
                continue;
            }
            if expected_epoch != barrier.load_epoch()
                || item.slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current_now()) {
                payload.zeroize_payload();
                item.zeroize_pixels();
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                }
                work = work.saturating_add(1);
                continue;
            }

            if let Some(pricing) = &provider.pricing
                && let Err(reason) = pricing.request_cost_bound(self.shared.current_clock_ns().max(now_ns))
            {
                payload.zeroize_payload();
                item.zeroize_pixels();
                self.handle_backend_error(
                    sensor_id, &provider.provider_id,
                    ObserverBackendError::Fatal(reason.to_owned()), now_ns,
                );
                return work.saturating_add(1);
            }

            // Commit the admitted maximum before the request can become billable.
            // An ambiguous send/response failure never refunds this reservation: a retry
            // must obtain fresh budget. Persistence failure refuses I/O even if a rename
            // may already have committed the conservative debit.
            if !is_local && item.estimated_cost_micro_usd > 0 {
                self.budget.record_charge(
                    &cfg.budget,
                    self.shared.current_clock_ns().max(now_ns),
                    sensor_id,
                    ObserverChargeKind::StreamBeat,
                    item.estimated_cost_micro_usd,
                    0,
                    0,
                    0,
                );
                if self.budget.save_atomic(&self.state_dir).is_err() {
                    payload.zeroize_payload();
                    item.zeroize_pixels();
                    self.handle_backend_error(
                        sensor_id, &provider.provider_id,
                        ObserverBackendError::Fatal("observer_budget_reservation_failed".to_owned()),
                        now_ns,
                    );
                    return work.saturating_add(1);
                }
            }

            let opt_out = item.opt_out_requested
                || payload.opt_out_requested
                || !provider.allow_provider_logging;
            let deadline_ms = provider.deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
            let io_flag = self
                .shared
                .cameras
                .get(sensor_id)
                .map(|c| Arc::clone(&c.io_in_flight));
            let push_res = match self
                .cameras
                .get_mut(sensor_id)
                .and_then(|cam| cam.session.as_mut())
            {
                Some(session) => {
                    let _io_guard = io_flag.as_ref().map(IoInFlightGuard::enter);
                    if barrier.load_epoch() != expected_epoch
                        || item.slot.production_ticket.as_ref().is_some_and(|ticket| !ticket.is_current_now()) {
                        payload.zeroize_payload();
                        Err(ObserverBackendError::StaleMaskEpoch)
                    } else {
                        session.push_encoded(
                            &item.slot,
                            payload,
                            &barrier,
                            expected_epoch,
                            deadline_ms,
                        )
                    }
                }
                None => {
                    payload.zeroize_payload();
                    item.zeroize_pixels();
                    return work;
                }
            };

            match push_res {
                Ok(bytes_sent) => {
                    let (session_id, memory_epoch, masked) = match self.cameras.get_mut(sensor_id) {
                        Some(cam) => {
                            if !is_local {
                                cam.frames_sent = cam.frames_sent.saturating_add(1);
                                cam.bytes_sent = cam.bytes_sent.saturating_add(bytes_sent);
                                if opt_out {
                                    cam.opt_out_frames_sent = cam.opt_out_frames_sent.saturating_add(1);
                                }
                            }
                            cam.last_sent_at_ns = Some(now_ns);
                            cam.last_sent_frame_pts_ns = Some(item.slot.pts_ns);
                            cam.backoff.reset();
                            let sid = cam
                                .active_tuple
                                .as_ref()
                                .map(|t| t.session_id.clone())
                                .unwrap_or_default();
                            let masked = item.slot.key.mask_binding_digest != self.no_policy_digest
                                || !cam.contract.extra_mask_digests.is_empty();
                            (sid, cam.memory_epoch, masked)
                        }
                        None => (String::new(), 0, false),
                    };
                    if !is_local {
                        self.budget.record_egress_frame(bytes_sent, masked, opt_out);
                        // The maximum monetary charge was already reserved before push.
                        // Successful delivery adds measured egress, without a second debit.
                        self.budget.budget_vector.network_bytes = self
                            .budget
                            .budget_vector
                            .network_bytes
                            .saturating_add(bytes_sent);
                        self.budget.budget_vector.bytes =
                            self.budget.budget_vector.bytes.saturating_add(bytes_sent);
                        while self.audit_records.len() >= MAX_IPC_OBSERVER_AUDIT_RECORDS {
                            let _ = self.audit_records.pop_front();
                        }
                        self.audit_records.push_back(ObserverEgressAuditRecord {
                            timestamp_ns: now_ns,
                            sensor_id: sensor_id.to_owned(),
                            provider_id: provider.provider_id.clone(),
                            session_id,
                            memory_epoch,
                            mask_binding_digest: item.slot.key.mask_binding_digest,
                            bytes_sent,
                            cost_micro_usd: item.estimated_cost_micro_usd,
                            opt_out_requested: opt_out,
                            high_loss,
                        });
                        self.persist_state_best_effort(sensor_id);
                    }
                    item.zeroize_pixels();
                    return work.saturating_add(1);
                }
                Err(err) => {
                    item.zeroize_pixels();
                    self.handle_backend_error(sensor_id, &provider.provider_id, err, now_ns);
                    return work.saturating_add(1);
                }
            }
        }
    }

    fn poll_camera_beats(&mut self, sensor_id: &str, now_ns: i128) -> usize {
        let mut work = 0_usize;
        for _ in 0..MAX_BEATS_PER_CAMERA_PER_STEP {
            let io_flag = self
                .shared
                .cameras
                .get(sensor_id)
                .map(|c| Arc::clone(&c.io_in_flight));
            let (provider_id, poll_res) = {
                let Some(cam) = self.cameras.get_mut(sensor_id) else {
                    break;
                };
                let Some(session) = cam.session.as_mut() else {
                    break;
                };
                let _io_guard = io_flag.as_ref().map(IoInFlightGuard::enter);
                let epoch_current = cam.active_tuple.as_ref().is_some_and(|active| {
                    cam.barrier.load_epoch() == active.mask_epoch
                        && cam.shared_memory_epoch.load(Ordering::SeqCst) == active.memory_epoch
                });
                let pid = cam.chain.active_provider_id().unwrap_or("").to_owned();
                if !epoch_current {
                    (pid, Ok(None))
                } else {
                    (pid, session.poll_beat())
                }
            };
            match poll_res {
                Ok(None) => break,
                Ok(Some(beat)) => {
                    work = work.saturating_add(1);
                    let custody_required = self.shared.source_custody_required.load(Ordering::Acquire);
                    let (accepted, expected_epoch) = match self.cameras.get_mut(sensor_id) {
                        Some(cam) if (!custody_required || beat.source_custody.is_some())
                            && cam.matches_beat(&beat) => {
                            cam.beats_received = cam.beats_received.saturating_add(1);
                            cam.backoff.reset();
                            (true, cam.memory_epoch)
                        }
                        Some(cam) => {
                            cam.beats_dropped_stale = cam.beats_dropped_stale.saturating_add(1);
                            (false, cam.memory_epoch)
                        }
                        None => (false, 0),
                    };
                    if accepted {
                        if let Some(cfg) = self.config.clone()
                            && (beat.billable_micro_usd > 0
                                || beat.billable_tokens > 0
                                || beat.reasoning_tokens_unbilled > 0)
                        {
                            self.budget.record_charge(
                                &cfg.budget,
                                now_ns,
                                sensor_id,
                                ObserverChargeKind::StreamBeat,
                                beat.billable_micro_usd,
                                beat.billable_tokens,
                                beat.reasoning_tokens_unbilled,
                                0,
                            );
                            if beat.billable_micro_usd > 0 {
                                self.persist_state_best_effort(sensor_id);
                            }
                        }
                        self.emit_event(ObserverSupervisorEvent::BeatAccepted {
                            sensor_id: sensor_id.to_owned(),
                            beat,
                        });
                    } else {
                        self.emit_event(ObserverSupervisorEvent::StaleBeatDropped {
                            sensor_id: sensor_id.to_owned(),
                            beat_session_id: beat.session_id,
                            beat_memory_epoch: beat.memory_epoch,
                            expected_memory_epoch: expected_epoch,
                        });
                    }
                }
                Err(err) => {
                    work = work.saturating_add(1);
                    self.handle_backend_error(sensor_id, &provider_id, err, now_ns);
                    break;
                }
            }
        }
        work
    }

    fn handle_adjudication(&mut self, mut req: ObserverAdjudicationRequest, now_ns: i128) {
        req.deadline_ms = req.deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
        req.reasoning_budget_ms = req.reasoning_budget_ms.min(MAX_DAEMON_REASONING_BUDGET_MS);
        let request_id = req.request_id.clone();
        let sensor_id = req.sensor_id.clone();
        let Some(budget_cfg) = self.config.as_ref().map(|c| c.budget.clone()) else {
            self.emit_event(ObserverSupervisorEvent::AdjudicationCompleted(
                ObserverAdjudicationResult {
                    request_id,
                    sensor_id,
                    billable_micro_usd: 0,
                    billable_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    accepted: false,
                    error_id: Some(ERR_OBSERVER_EGRESS_DENIED_001.to_owned()),
                },
            ));
            return;
        };
        let contract_permitted = self
            .cameras
            .get(&sensor_id)
            .is_some_and(|cam| !cam.contract.revoked && !rights_lease_expired(&cam.contract, now_ns));
        if !contract_permitted {
            self.emit_event(ObserverSupervisorEvent::AdjudicationCompleted(
                ObserverAdjudicationResult {
                    request_id,
                    sensor_id,
                    billable_micro_usd: 0,
                    billable_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    accepted: false,
                    error_id: Some(ERR_OBSERVER_EGRESS_DENIED_001.to_owned()),
                },
            ));
            return;
        }
        if let Err(err_id) = self.budget.admit_spend(
            &budget_cfg,
            &sensor_id,
            req.estimated_cost_micro_usd,
            req.high_loss,
        ) {
            self.emit_event(ObserverSupervisorEvent::BudgetExceeded {
                sensor_id: sensor_id.clone(),
                error_id: err_id,
                rung: self.budget.current_rung(&budget_cfg).as_u8(),
            });
            self.emit_event(ObserverSupervisorEvent::AdjudicationCompleted(
                ObserverAdjudicationResult {
                    request_id,
                    sensor_id,
                    billable_micro_usd: 0,
                    billable_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    accepted: false,
                    error_id: Some(err_id.to_owned()),
                },
            ));
            return;
        }
        let mut result = match self.adjudication.as_mut() {
            Some(handler) => handler.adjudicate(req),
            None => ObserverAdjudicationResult {
                request_id,
                sensor_id: sensor_id.clone(),
                billable_micro_usd: 0,
                billable_tokens: 0,
                reasoning_tokens_unbilled: 0,
                accepted: false,
                error_id: Some("no_adjudication_handler_configured".to_owned()),
            },
        };
        if let Some(raw_err) = result.error_id.as_deref() {
            result.error_id = Some(sanitize_ipc_error_id(raw_err));
        }
        if result.billable_micro_usd > 0
            || result.billable_tokens > 0
            || result.reasoning_tokens_unbilled > 0
        {
            self.budget.record_charge(
                &budget_cfg,
                now_ns,
                &sensor_id,
                ObserverChargeKind::Span02Adjudication,
                result.billable_micro_usd,
                result.billable_tokens,
                result.reasoning_tokens_unbilled,
                0,
            );
            if result.billable_micro_usd > 0 {
                self.persist_state_best_effort(&sensor_id);
            }
        }
        self.emit_event(ObserverSupervisorEvent::AdjudicationCompleted(result));
    }

    fn resolve_active_provider(
        &mut self,
        sensor_id: &str,
        providers: &[ObserverProviderEntry],
        now_ns: i128,
    ) -> Option<ObserverProviderEntry> {
        let mut emit_switched: Option<String> = None;
        let resolved = {
            let cam = self.cameras.get_mut(sensor_id)?;
            if cam.chain.primary_tier.is_none() {
                cam.chain.primary_tier = cam.chain.resolve_tier(providers, 0);
            }
            if let Some(pid) = cam.chain.active_provider_id()
                && !self.quarantined_providers.contains(pid)
                && let Some(entry) = providers.iter().find(|p| p.provider_id == pid && !p.revoked)
            {
                let disallowed_cloud = !cam.chain.allow_tier_escalation_to_cloud
                    && entry.tier == ObserverExecutionTier::ExternalCloudApi
                    && !matches!(
                        cam.chain.primary_tier,
                        Some(ObserverExecutionTier::ExternalCloudApi)
                    );
                if !disallowed_cloud {
                    cam.sync_active_provider_is_cloud(Some(entry.tier));
                    Some(entry.clone())
                } else {
                    cam.chain.active_idx = 0;
                    cam.chain.calibration_rechecked = false;
                    if let Some(primary_pid) = cam.chain.active_provider_id()
                        && !self.quarantined_providers.contains(primary_pid)
                        && let Some(primary) = providers
                            .iter()
                            .find(|p| p.provider_id == primary_pid && !p.revoked)
                        && primary.tier != ObserverExecutionTier::ExternalCloudApi
                    {
                        cam.sync_active_provider_is_cloud(Some(primary.tier));
                        emit_switched = Some(primary.provider_id.clone());
                        Some(primary.clone())
                    } else if let Some(switched) = cam
                        .chain
                        .failover(providers, &self.quarantined_providers, now_ns)
                        .map(ToOwned::to_owned)
                        && let Some(entry) = providers.iter().find(|p| p.provider_id == switched)
                    {
                        cam.sync_active_provider_is_cloud(Some(entry.tier));
                        emit_switched = Some(switched);
                        Some(entry.clone())
                    } else {
                        cam.sync_active_provider_is_cloud(None);
                        None
                    }
                }
            } else if let Some(switched) = cam
                .chain
                .failover(providers, &self.quarantined_providers, now_ns)
                .map(ToOwned::to_owned)
                && let Some(entry) = providers.iter().find(|p| p.provider_id == switched)
            {
                cam.sync_active_provider_is_cloud(Some(entry.tier));
                emit_switched = Some(switched);
                Some(entry.clone())
            } else {
                cam.sync_active_provider_is_cloud(None);
                None
            }
        };
        if let Some(provider_id) = emit_switched {
            self.emit_event(ObserverSupervisorEvent::ProviderSwitched {
                sensor_id: sensor_id.to_owned(),
                provider_id,
            });
        }
        resolved.filter(|provider| {
            self.cameras.get(sensor_id).is_some_and(|camera| {
                camera.contract.mode != ObserverOperatingMode::LocalOnly
                    || provider.tier == ObserverExecutionTier::LocalPureRustFmpk
            })
        })
    }

    fn ensure_session_open(
        &mut self,
        sensor_id: &str,
        provider: &ObserverProviderEntry,
        lease: Option<&ObserverWorkerLease>,
        key: PreRollSlotKey,
        now_ns: i128,
    ) -> bool {
        if self.shared.reload_pending.load(Ordering::Acquire)
            || self.shared.worker_cancel_requested.load(Ordering::Acquire)
            || self
                .cancel_token
                .as_ref()
                .is_some_and(WorkerCancelToken::is_cancelled)
        {
            return false;
        }
        let (session_id, open_mem_epoch, barrier, shared_memory_epoch, open_epoch) = {
            let Some(cam) = self.cameras.get_mut(sensor_id) else {
                return false;
            };
            if cam.fatal_halted {
                return false;
            }
            if cam.shared_memory_epoch.load(Ordering::Acquire) != cam.memory_epoch {
                if cam.session.is_some() {
                    cam.close_session(ObserverResetReason::PrivacyMaskChanged, 0);
                }
                return false;
            }
            let current_mask_epoch = cam.barrier.load_epoch();
            if cam.session.is_some() {
                let still_valid = cam.active_tuple.as_ref().is_some_and(|t| {
                    t.mask_epoch == current_mask_epoch && t.memory_epoch == cam.memory_epoch
                });
                if still_valid {
                    return true;
                }
                cam.close_session(ObserverResetReason::PrivacyMaskChanged, 0);
                return false;
            }
            let sid = match cam.mint_unique_session_id() {
                Ok(id) => id,
                Err(_) => {
                    cam.last_error_id = Some("observer_entropy_error".to_owned());
                    return false;
                }
            };
            (
                sid,
                cam.memory_epoch,
                cam.barrier.clone(),
                Arc::clone(&cam.shared_memory_epoch),
                current_mask_epoch,
            )
        };
        let deadline_ms = provider.deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
        let cancel_worker_flag = Arc::clone(&self.shared.worker_cancel_requested);
        let cancel_worker_token = self.cancel_token.clone();
        let cancel_reload = Arc::clone(&self.shared.reload_pending);
        let cancel_barrier = barrier.clone();
        let cancel_mem = Arc::clone(&shared_memory_epoch);
        let cancel = move || -> bool {
            cancel_worker_flag.load(Ordering::Acquire)
                || cancel_worker_token
                    .as_ref()
                    .is_some_and(WorkerCancelToken::is_cancelled)
                || cancel_reload.load(Ordering::Acquire)
                || cancel_barrier.load_epoch() != open_epoch
                || cancel_mem.load(Ordering::Acquire) != open_mem_epoch
        };
        match self.factory.open_session(
            provider,
            sensor_id,
            &session_id,
            open_mem_epoch,
            lease,
            deadline_ms,
            &cancel,
        ) {
            Ok(mut session) => {
                barrier.register_socket(session.abort_handle());
                let epoch_or_state_changed = barrier.load_epoch() != open_epoch
                    || shared_memory_epoch.load(Ordering::Acquire) != open_mem_epoch
                    || self.shared.reload_pending.load(Ordering::Acquire)
                    || self.shared.worker_cancel_requested.load(Ordering::Acquire)
                    || self
                        .cancel_token
                        .as_ref()
                        .is_some_and(WorkerCancelToken::is_cancelled);
                if epoch_or_state_changed {
                    session.close_graceful(ObserverResetReason::PrivacyMaskChanged, 0);
                    barrier.clear_socket();
                    return false;
                }
                let bound_sid = session.session_id().to_owned();
                if bound_sid != session_id {
                    session.close_graceful(ObserverResetReason::SessionClosed, 0);
                    barrier.clear_socket();
                    if let Some(cam) = self.cameras.get_mut(sensor_id) {
                        cam.last_error_id = Some("observer_session_id_mismatch".to_owned());
                    }
                    return false;
                }
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.active_tuple = Some(ActiveEpochTuple {
                        session_id: bound_sid.clone(),
                        memory_epoch: open_mem_epoch,
                        mask_epoch: open_epoch,
                        mask_binding_digest: key.mask_binding_digest,
                        egress_extra_mask_digest: key.egress_extra_mask_digest,
                        osd_ignore_digest: key.osd_ignore_digest,
                    });
                    if let Ok(mut anchor) = cam.retained_anchor.lock() {
                        *anchor = cam.active_tuple.clone().map(|active| RetainedBeatAnchor {
                            active,
                            provider_id: provider.provider_id.clone(),
                            lease_expires_at_ns: lease.map(|value| value.expires_at_ns),
                        });
                    }
                    cam.session = Some(session);
                    cam.session_open.store(true, Ordering::Release);
                    cam.next_reconnect_at_ns = None;
                } else {
                    session.close_graceful(ObserverResetReason::SessionClosed, 0);
                    barrier.clear_socket();
                    return false;
                }
                self.emit_event(ObserverSupervisorEvent::SessionOpened {
                    sensor_id: sensor_id.to_owned(),
                    provider_id: provider.provider_id.clone(),
                    session_id: bound_sid,
                    memory_epoch: open_mem_epoch,
                });
                true
            }
            Err(err) => {
                let cancelled_or_stale = barrier.load_epoch() != open_epoch
                    || shared_memory_epoch.load(Ordering::Acquire) != open_mem_epoch
                    || self.shared.reload_pending.load(Ordering::Acquire)
                    || self.shared.worker_cancel_requested.load(Ordering::Acquire)
                    || self
                        .cancel_token
                        .as_ref()
                        .is_some_and(WorkerCancelToken::is_cancelled);
                if cancelled_or_stale
                    && !matches!(
                        err,
                        ObserverBackendError::Unauthorized403 | ObserverBackendError::LeaseExpired
                    )
                {
                    return false;
                }
                self.handle_backend_error(sensor_id, &provider.provider_id, err, now_ns);
                false
            }
        }
    }

    fn try_failover_after_auth_loss(&mut self, sensor_id: &str, now_ns: i128) {
        let Some(providers) = self.config.as_ref().map(|c| c.providers.clone()) else {
            return;
        };
        let switched = self.cameras.get_mut(sensor_id).and_then(|cam| {
            let next_pid = cam
                .chain
                .failover(&providers, &self.quarantined_providers, now_ns)?
                .to_owned();
            let next_tier = providers
                .iter()
                .find(|p| p.provider_id == next_pid)
                .map(|p| p.tier);
            cam.sync_active_provider_is_cloud(next_tier);
            cam.backoff.reset();
            cam.next_reconnect_at_ns = None;
            cam.fatal_halted = false;
            Some(next_pid)
        });
        if let Some(provider_id) = switched {
            self.emit_event(ObserverSupervisorEvent::ProviderSwitched {
                sensor_id: sensor_id.to_owned(),
                provider_id,
            });
        }
    }

    fn handle_backend_error(
        &mut self,
        sensor_id: &str,
        provider_id: &str,
        err: ObserverBackendError,
        now_ns: i128,
    ) {
        match err {
            ObserverBackendError::StaleMaskEpoch => {
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.frames_dropped_stale_mask = cam.frames_dropped_stale_mask.saturating_add(1);
                }
            }
            ObserverBackendError::Unauthorized403 => {
                self.revoke_provider_lease_and_sessions(
                    provider_id,
                    ERR_OBSERVER_AUTH_001,
                    true,
                    None,
                    None,
                );
                self.try_failover_after_auth_loss(sensor_id, now_ns);
            }
            ObserverBackendError::LeaseExpired => {
                self.revoke_provider_lease_and_sessions(
                    provider_id,
                    ERR_OBSERVER_LEASE_EXPIRED_001,
                    false,
                    None,
                    None,
                );
                self.try_failover_after_auth_loss(sensor_id, now_ns);
            }
            ObserverBackendError::Transient(ref code) | ObserverBackendError::Fatal(ref code) => {
                let is_fatal = matches!(err, ObserverBackendError::Fatal(_));
                let sanitized = sanitize_ipc_error_id(code);
                let providers = self
                    .config
                    .as_ref()
                    .map(|c| c.providers.clone())
                    .unwrap_or_default();
                let (switched, had_session) = if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    let had = cam.session.is_some();
                    if let Some(next_pid) =
                        cam.chain
                            .failover(&providers, &self.quarantined_providers, now_ns)
                    {
                        let next_owned = next_pid.to_owned();
                        let next_tier = providers
                            .iter()
                            .find(|p| p.provider_id == next_owned)
                            .map(|p| p.tier);
                        cam.sync_active_provider_is_cloud(next_tier);
                        cam.backoff.reset();
                        cam.next_reconnect_at_ns = None;
                        (Some(next_owned), had)
                    } else {
                        if is_fatal {
                            cam.next_reconnect_at_ns = None;
                        } else {
                            let delay_ms = cam.backoff.next_delay_ms();
                            cam.next_reconnect_at_ns = Some(
                                now_ns
                                    .saturating_add(i128::from(delay_ms).saturating_mul(NS_PER_MS)),
                            );
                        }
                        (None, had)
                    }
                } else {
                    (None, false)
                };
                if switched.is_some() || had_session {
                    let reason = if switched.is_some() {
                        ObserverResetReason::ProviderSwitched
                    } else {
                        ObserverResetReason::SessionClosed
                    };
                    self.apply_reset_for_sensor(sensor_id, reason, None);
                }
                if let Some(cam) = self.cameras.get_mut(sensor_id) {
                    cam.last_error_id = Some(sanitized);
                    if is_fatal && switched.is_none() {
                        cam.fatal_halted = true;
                        cam.clear_pending_flush();
                    }
                }
                if let Some(next_pid) = switched {
                    self.emit_event(ObserverSupervisorEvent::ProviderSwitched {
                        sensor_id: sensor_id.to_owned(),
                        provider_id: next_pid,
                    });
                }
            }
        }
    }

    fn revoke_provider_lease_and_sessions(
        &mut self,
        provider_id: &str,
        error_id: &'static str,
        quarantine: bool,
        max_pending_seq: Option<u64>,
        pre_bumped_sensors: Option<&BTreeMap<String, u64>>,
    ) {
        let mut bumped_min_gen = self
            .min_allowed_generation
            .get(provider_id)
            .copied()
            .unwrap_or(0);
        let mut removed_gen = None;
        if let Some(mut lease) = self.leases.remove(provider_id) {
            removed_gen = Some(lease.generation);
            if quarantine {
                bumped_min_gen = bumped_min_gen.max(lease.generation.saturating_add(1));
            }
            lease.revoke_and_zeroize();
        }
        if let Ok(mut pending) = self.shared.pending_leases.lock() {
            let should_remove = pending.get(provider_id).is_some_and(|staged| {
                match max_pending_seq {
                    Some(revoke_seq) => {
                        staged.seq < revoke_seq
                            || (quarantine && staged.lease.generation < bumped_min_gen)
                    }
                    None => {
                        removed_gen.is_some_and(|rg| staged.lease.generation <= rg)
                            || (quarantine && staged.lease.generation < bumped_min_gen)
                    }
                }
            });
            if should_remove && let Some(mut staged) = pending.remove(provider_id) {
                if quarantine {
                    bumped_min_gen = bumped_min_gen.max(staged.lease.generation.saturating_add(1));
                }
                staged.lease.revoke_and_zeroize();
            }
        }
        if quarantine {
            self.min_allowed_generation
                .insert(provider_id.to_owned(), bumped_min_gen);
            self.quarantined_providers.insert(provider_id.to_owned());
        }
        let affected: Vec<String> = self
            .cameras
            .iter()
            .filter(|(_, cam)| cam.chain.active_provider_id() == Some(provider_id))
            .map(|(sid, _)| sid.clone())
            .collect();
        for sensor_id in affected {
            if let Some(&pre_mem) = pre_bumped_sensors.and_then(|map| map.get(&sensor_id)) {
                if let Some(cam) = self.cameras.get_mut(&sensor_id) {
                    if cam.memory_epoch >= pre_mem {
                        if cam.session.is_some() {
                            cam.close_session(ObserverResetReason::SecretRotatedOrRevoked, 0);
                        }
                        cam.pre_roll.clear_and_zeroize();
                        cam.clear_pending_flush();
                    }
                    cam.last_error_id = Some(error_id.to_owned());
                }
            } else {
                self.apply_reset_for_sensor(
                    &sensor_id,
                    ObserverResetReason::SecretRotatedOrRevoked,
                    None,
                );
                if let Some(cam) = self.cameras.get_mut(&sensor_id) {
                    cam.last_error_id = Some(error_id.to_owned());
                }
            }
        }
    }

    fn apply_reset_for_sensor(
        &mut self,
        sensor_id: &str,
        reason: ObserverResetReason,
        pre_bumped_memory_epoch: Option<u64>,
    ) {
        let Some(cam) = self.cameras.get_mut(sensor_id) else {
            return;
        };
        let mask_epoch = match pre_bumped_memory_epoch {
            Some(target_mem) => {
                cam.memory_epoch = cam.memory_epoch.max(target_mem);
                cam.barrier.load_epoch()
            }
            None => {
                let bumped_mask = cam.barrier.bump_and_abort();
                let bumped_mem = cam
                    .shared_memory_epoch
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1);
                cam.memory_epoch = cam.memory_epoch.max(bumped_mem);
                bumped_mask
            }
        };
        let drain_ms = if self.shared.worker_cancel_requested.load(Ordering::Acquire) {
            0
        } else {
            MAX_DAEMON_WS_DRAIN_MS
        };
        cam.close_session(reason, drain_ms);
        cam.pre_roll.clear_and_zeroize();
        cam.clear_pending_flush();
        cam.fatal_halted = false;
        cam.reset_count = cam.reset_count.saturating_add(1);
        cam.last_reset_reason = Some(reason);
        let memory_epoch = cam.memory_epoch;
        self.emit_event(ObserverSupervisorEvent::CameraReset {
            sensor_id: sensor_id.to_owned(),
            reason,
            memory_epoch,
            mask_epoch,
        });
    }

    fn persist_state_best_effort(&mut self, sensor_id: &str) {
        let budget_err = self.budget.save_atomic(&self.state_dir).is_err();
        let audit_err = save_egress_audit_atomic(&self.state_dir, &self.audit_records).is_err();
        if (budget_err || audit_err)
            && let Some(cam) = self.cameras.get_mut(sensor_id)
        {
            cam.last_error_id = Some("ERR-DAEMON-IO-001".to_owned());
        }
    }

    fn emit_event(&self, event: ObserverSupervisorEvent) {
        if is_priority_event(&event) {
            match self.shared.priority_events.lock() {
                Ok(mut guard) => {
                    if guard.len() >= MAX_PRIORITY_EVENTS {
                        let _ = guard.pop_front();
                        self.shared.dropped_events.fetch_add(1, Ordering::AcqRel);
                    }
                    guard.push_back(event);
                }
                Err(_) => {
                    self.shared.dropped_events.fetch_add(1, Ordering::AcqRel);
                }
            }
            return;
        }
        if self.event_tx.try_send(event).is_err() {
            self.shared.dropped_events.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn publish_status(&self) {
        let budget_cfg = self
            .config
            .as_ref()
            .map(|c| c.budget.clone())
            .unwrap_or_default();
        let rung = self.budget.current_rung(&budget_cfg);
        let mut cameras = Vec::with_capacity(self.cameras.len().min(MAX_IPC_OBSERVER_CAMERAS));
        for cam in self.cameras.values().take(MAX_IPC_OBSERVER_CAMERAS) {
            let active_provider_id = cam.chain.active_provider_id().unwrap_or("").to_owned();
            let active_tier = self
                .config
                .as_ref()
                .and_then(|cfg| cfg.provider(&active_provider_id))
                .map_or("local_pure_rust_fmpk", |p| p.tier.as_str())
                .to_owned();
            let lease_expires_at_ns = self
                .leases
                .get(&active_provider_id)
                .map(|lease| lease.expires_at_ns);
            cameras.push(ObserverCameraStatusSnapshot {
                sensor_id: cam.contract.sensor_id.clone(),
                mode: cam.contract.mode.as_str().to_owned(),
                active_provider_id,
                active_tier,
                session_id: cam.active_tuple.as_ref().map(|t| t.session_id.clone()),
                memory_epoch: cam.memory_epoch,
                mask_epoch: cam.barrier.load_epoch(),
                mask_binding_digest: cam.current_mask_binding_digest,
                connected: cam.session.is_some(),
                frames_sent: cam.frames_sent,
                frames_admitted: cam.frames_admitted,
                frames_dropped_queue: cam.dropped_queue.load(Ordering::Acquire),
                frames_dropped_shaper: cam.frames_dropped_shaper,
                frames_dropped_stale_mask: cam.frames_dropped_stale_mask,
                bytes_sent: cam.bytes_sent,
                beats_received: cam.beats_received,
                beats_dropped_stale: cam.beats_dropped_stale,
                reset_count: cam.reset_count,
                last_reset_reason: cam.last_reset_reason.map(|r| r.as_str().to_owned()),
                daily_spend_micro_usd: self.budget.camera_daily_spend(&cam.contract.sensor_id),
                daily_cap_micro_usd: budget_cfg
                    .per_camera_daily_caps_micro_usd
                    .get(&cam.contract.sensor_id)
                    .copied()
                    .unwrap_or(budget_cfg.daily_cap_micro_usd),
                pre_roll_len: u32::try_from(cam.pre_roll.len()).unwrap_or(u32::MAX),
                opt_out_frames_sent: cam.opt_out_frames_sent,
                lease_expires_at_ns,
                last_error_id: cam.last_error_id.clone(),
            });
        }
        let snapshot = ObserverStatusSnapshot {
            request_id: 0,
            configured: self.config.is_some(),
            budget_rung: rung.as_u8(),
            budget_rung_label: rung.label().to_owned(),
            session_spend_micro_usd: self.budget.session_spend_micro_usd,
            session_cap_micro_usd: budget_cfg.session_cap_micro_usd,
            daily_spend_micro_usd: self.budget.daily_spend_micro_usd,
            daily_cap_micro_usd: budget_cfg.daily_cap_micro_usd,
            monthly_spend_micro_usd: self.budget.monthly_spend_micro_usd,
            monthly_cap_micro_usd: budget_cfg.monthly_cap_micro_usd,
            high_loss_reserve_pct: budget_cfg.high_loss_reserve_pct,
            daily_exceeds_monthly_warning: budget_cfg.daily_exceeds_monthly_warning(),
            max_egress_kbps: budget_cfg.max_egress_kbps,
            total_frames_sent: self.budget.total_frames_sent,
            total_frames_admitted: self.budget.total_frames_admitted,
            total_bytes_sent: self.budget.total_bytes_sent,
            total_masked_frames_sent: self.budget.total_masked_frames_sent,
            total_opt_out_frames_sent: self.budget.total_opt_out_frames_sent,
            biometric_queries_sent: 0,
            egress_audit_records: self.audit_records.iter().cloned().collect(),
            cameras,
        };
        if let Ok(mut guard) = self.shared.snapshot.lock() {
            *guard = snapshot;
        }
        if let Ok(mut guard) = self.shared.budget_vector.lock() {
            *guard = self.budget.budget_vector;
        }
    }
}

fn trigger_camera_reset_shared(
    shared: &SharedControlState,
    sensor_id: &str,
    reason: ObserverResetReason,
    now_ns: i128,
) -> Option<(u64, u64)> {
    shared.advance_clock_floor(now_ns);
    let ctrl = shared.cameras.get(sensor_id)?;
    Some(ctrl.trigger_reset(reason, now_ns))
}

/// Cloneable handle enabling synchronous mask-epoch abort barriers and prioritized, non-droppable
/// observer resets directly from authority/IPC callers without waiting for the supervisor tick.
#[derive(Clone)]
pub struct ObserverResetHandle {
    shared: Arc<SharedControlState>,
}

impl ObserverResetHandle {
    /// Returns the observer control state's current monotonic clock reading in nanoseconds.
    #[must_use]
    pub fn current_clock_ns(&self) -> i128 {
        self.shared.current_clock_ns()
    }

    /// Synchronously increments the camera's `mask_epoch`, aborts any registered TCP socket via
    /// `Shutdown::Both`, reserves the next `memory_epoch`, and records `(reason, now_ns)` in the
    /// camera's non-droppable priority reset slot so a full frame queue can never drop a reset.
    ///
    /// Returns `Some((new_memory_epoch, new_mask_epoch))` — tuple field `.0` is `new_memory_epoch`
    /// and tuple field `.1` is `new_mask_epoch` — for tracked cameras, else `None`.
    pub fn trigger_camera_reset(
        &self,
        sensor_id: &str,
        reason: ObserverResetReason,
    ) -> Option<(u64, u64)> {
        let now_ns = self.shared.current_clock_ns();
        trigger_camera_reset_shared(&self.shared, sensor_id, reason, now_ns)
    }
}

/// Non-blocking daemon-facing facade owning optional Asupersync-scoped observer execution.
pub struct ObserverSessionManager {
    producer: ObserverProducerState,
    source_cancel: Option<Arc<AtomicBool>>,
    deployment_root: PathBuf,
    current_config: Option<ObserverSiteConfig>,
    last_mask_bindings: BTreeMap<String, ContentDigest>,
    live_redaction_registry: Option<LiveCameraRedactionRegistry>,
    live_backend_config: Option<LiveObserverBackendConfig>,
    last_frame_refusal: BTreeMap<String, (&'static str, u64, u64)>,
    cmd_tx: Option<SyncSender<ObserverCommand>>,
    event_rx: Option<Receiver<ObserverSupervisorEvent>>,
    shared: Arc<SharedControlState>,
    sync_core: Option<ObserverWorkerCore>,
    worker_group: Option<ScopedWorkerGroup>,
}

impl ObserverSessionManager {
    /// Constructs an inert manager with zero background threads and zero camera allocations.
    #[must_use]
    pub fn disabled(deployment_root: PathBuf) -> Self {
        Self {
            deployment_root,
            current_config: None,
            last_mask_bindings: BTreeMap::new(),
            live_redaction_registry: None,
            live_backend_config: None,
            last_frame_refusal: BTreeMap::new(),
            producer: ObserverProducerState::default(),
            source_cancel: None,
            cmd_tx: None,
            event_rx: None,
            shared: Arc::new(SharedControlState::new(None, 0)),
            sync_core: None,
            worker_group: None,
        }
    }

    /// Constructs a zero-thread deterministic manager stepped explicitly via
    /// [`Self::try_step_nonblocking`].
    pub fn new_sync(
        deployment_root: PathBuf,
        config: Option<ObserverSiteConfig>,
        now_ns: i128,
        factory: Box<dyn ObserverBackendFactory>,
        encoder: Box<dyn ObserverLazyEncoder>,
        adjudication: Option<Box<dyn ObserverAdjudicationHandler>>,
    ) -> Result<Self, DaemonError> {
        if let Some(cfg) = &config {
            cfg.validate()?;
        }
        let shared = Arc::new(SharedControlState::new(config.as_ref(), now_ns));
        let (cmd_tx, cmd_rx) = mpsc::sync_channel(DEFAULT_CMD_CHANNEL_BOUND);
        let (event_tx, event_rx) = mpsc::sync_channel(DEFAULT_EVENT_CHANNEL_BOUND);
        let core = ObserverWorkerCore::new(
            deployment_root.clone(),
            config.clone(),
            now_ns,
            factory,
            encoder,
            adjudication,
            cmd_rx,
            event_tx,
            Arc::clone(&shared),
        )?;
        Ok(Self {
            deployment_root,
            current_config: config,
            last_mask_bindings: BTreeMap::new(),
            live_redaction_registry: None,
            live_backend_config: None,
            last_frame_refusal: BTreeMap::new(),
            producer: ObserverProducerState::default(),
            source_cancel: None,
            cmd_tx: Some(cmd_tx),
            event_rx: Some(event_rx),
            shared,
            sync_core: Some(core),
            worker_group: None,
        })
    }

    /// Starts the observer manager bound to canonical `region_id`.
    ///
    /// Spawns **zero** background threads whenever `config` is `None` or
    /// it has no permitted local or remote observer provider.
    pub fn start_with_region(
        region_id: RegionId,
        deployment_root: PathBuf,
        config: Option<ObserverSiteConfig>,
        now_ns: i128,
        factory: Box<dyn ObserverBackendFactory>,
        encoder: Box<dyn ObserverLazyEncoder>,
        adjudication: Option<Box<dyn ObserverAdjudicationHandler>>,
    ) -> Result<Self, DaemonError> {
        if let Some(cfg) = &config {
            cfg.validate()?;
        }
        let has_work = config.as_ref().is_some_and(has_observer_work);
        let mut manager = Self::new_sync(
            deployment_root,
            config,
            now_ns,
            factory,
            encoder,
            adjudication,
        )?;
        if !has_work {
            return Ok(manager);
        }
        let Some(mut core) = manager.sync_core.take() else {
            return Ok(manager);
        };
        let bounds = WorkerGroupBounds::new(
            region_id,
            "fss-observer",
            1,
            1,
            1,
            Duration::from_millis(MAX_DAEMON_WS_DRAIN_MS),
        )
        .map_err(|err| DaemonError::InvalidConfig {
            detail: err.to_string(),
        })?;
        let group = ScopedWorkerGroup::new(bounds).map_err(|err| DaemonError::InvalidConfig {
            detail: err.to_string(),
        })?;
        manager
            .shared
            .use_monotonic_wall
            .store(true, Ordering::Release);
        let shared = Arc::clone(&manager.shared);
        group
            .spawn_worker(move |cancel: WorkerCancelToken| {
                core.cancel_token = Some(cancel.clone());
                while !cancel.is_cancelled() {
                    let tick_now_ns = shared.current_clock_ns();
                    let work = core.try_step_nonblocking(tick_now_ns);
                    if core.shutdown_done || cancel.is_cancelled() {
                        break;
                    }
                    if work == 0 && cancel.sleep_cooperative(WORKER_IDLE_SLEEP, WORKER_CANCEL_SLICE).is_err() {
                        break;
                    }
                }
                core.shutdown_all();
            })
            .map_err(|err| DaemonError::InvalidConfig {
                detail: err.to_string(),
            })?;
        manager.worker_group = Some(group);
        Ok(manager)
    }

    /// Production daemon startup entrypoint wired to [`LiveObserverBackendFactory`] (all
    /// implemented `SSO-06`/`SSO-07` drivers + honest `preview_wire_pending` refusal for
    /// `respan.span03.ws.v1`) and [`LiveObserverLazyEncoder`] (`EgressMediaGate::prepare`).
    ///
    /// Spawns zero background threads when `config` is `None`, has no observer work, or `region_id`
    /// is `None`.
    pub fn start_live(
        region_id: Option<RegionId>,
        deployment_root: PathBuf,
        config: Option<ObserverSiteConfig>,
        now_ns: i128,
        live_config: LiveObserverBackendConfig,
    ) -> Result<Self, DaemonError> {
        let Some(cfg) = config else {
            return Ok(Self::disabled(deployment_root));
        };
        cfg.validate()?;
        let registry = LiveCameraRedactionRegistry::new();
        let admission_config = live_config.clone();
        let factory = Box::new(LiveObserverBackendFactory::new(live_config));
        let encoder = Box::new(LiveObserverLazyEncoder::new(registry.clone()));
        let mut manager = match region_id {
            Some(rid) if has_observer_work(&cfg) => {
                Self::start_with_region(rid, deployment_root, Some(cfg), now_ns, factory, encoder, None)?
            }
            _ => Self::new_sync(deployment_root, Some(cfg), now_ns, factory, encoder, None)?,
        };
        manager.live_redaction_registry = Some(registry);
        manager.live_backend_config = Some(admission_config);
        Ok(manager)
    }

    /// Borrows the shared [`LiveCameraRedactionRegistry`] when started via [`Self::start_live`].
    #[must_use]
    pub fn live_redaction_registry(&self) -> Option<&LiveCameraRedactionRegistry> {
        self.live_redaction_registry.as_ref()
    }

    /// Convenience entrypoint for fail-closed tests wired to [`DefaultObserverBackendFactory`]
    /// (which fails closed with `preview_wire_pending` for `respan.span03.ws.v1` and
    /// `no_remote_backend_configured` otherwise) and [`DefaultFailClosedLazyEncoder`].
    ///
    /// Spawns zero background threads when `config` is `None`, has no observer work, or `region_id`
    /// is `None`.
    pub fn start_default(
        region_id: Option<RegionId>,
        deployment_root: PathBuf,
        config: Option<ObserverSiteConfig>,
        now_ns: i128,
    ) -> Result<Self, DaemonError> {
        let Some(cfg) = config else {
            return Ok(Self::disabled(deployment_root));
        };
        cfg.validate()?;
        let factory = Box::new(DefaultObserverBackendFactory);
        let encoder = Box::new(DefaultFailClosedLazyEncoder);
        match region_id {
            Some(rid) if has_observer_work(&cfg) => {
                Self::start_with_region(rid, deployment_root, Some(cfg), now_ns, factory, encoder, None)
            }
            _ => Self::new_sync(deployment_root, Some(cfg), now_ns, factory, encoder, None),
        }
    }

    /// Returns the configured deployment root path.
    #[must_use]
    pub fn deployment_root(&self) -> &Path {
        &self.deployment_root
    }

    /// Returns `true` iff a background Asupersync observer worker is active.
    #[must_use]
    pub fn has_background_worker(&self) -> bool {
        self.worker_group.is_some()
    }

    /// Steps the embedded worker core directly when constructed in zero-thread sync mode.
    ///
    /// Returns `0` when disabled or driven by a background worker group.
    pub fn try_step_nonblocking(&mut self, now_ns: i128) -> usize {
        self.shared.advance_clock_floor(now_ns);
        match self.sync_core.as_mut() {
            Some(core) => core.try_step_nonblocking(now_ns),
            None => 0,
        }
    }

    /// Stages a scoped vault secret lease (`ttl_ns` clamped to `<= 900 s`) for an active,
    /// non-revoked configured `provider_id`.
    ///
    /// Rejects unknown or revoked providers, future-dated `issued_at_ns > local_now`, empty
    /// secrets, non-positive TTLs, and already-expired leases without advancing the shared clock
    /// floor. Entries are tagged with a monotonic sequence ordinal for linearizable ordering
    /// against [`Self::on_secret_rotated_or_revoked`].
    pub fn install_vault_lease(
        &mut self,
        provider_id: &str,
        mut secret: Zeroizing<Vec<u8>>,
        generation: u64,
        issued_at_ns: i128,
        ttl_ns: i128,
    ) -> bool {
        let Some(cfg) = &self.current_config else {
            secret.zeroize();
            return false;
        };
        let Some(provider) = cfg.provider(provider_id) else {
            secret.zeroize();
            return false;
        };
        if provider.revoked || secret.is_empty() || ttl_ns <= 0 {
            secret.zeroize();
            return false;
        }
        let local_now = self.shared.current_clock_ns();
        if issued_at_ns > local_now {
            secret.zeroize();
            return false;
        }
        let mut lease = ObserverWorkerLease::new(secret, generation, issued_at_ns, ttl_ns);
        let max_expires = local_now.saturating_add(MAX_OBSERVER_LEASE_TTL_NS);
        if lease.expires_at_ns > max_expires {
            lease.expires_at_ns = max_expires;
        }
        if lease.is_expired(local_now) {
            lease.revoke_and_zeroize();
            return false;
        }
        match self.shared.pending_leases.lock() {
            Ok(mut guard) => {
                if !guard.contains_key(provider_id) && guard.len() >= MAX_OBSERVER_PROVIDERS {
                    lease.revoke_and_zeroize();
                    return false;
                }
                let seq = self.shared.lease_op_seq.fetch_add(1, Ordering::AcqRel);
                if guard
                    .get(provider_id)
                    .is_some_and(|existing| existing.seq > seq)
                {
                    lease.revoke_and_zeroize();
                    return false;
                }
                if let Some(mut old) = guard.insert(
                    provider_id.to_owned(),
                    PendingLeaseInstall { seq, lease },
                ) {
                    old.lease.revoke_and_zeroize();
                }
                true
            }
            Err(_) => {
                lease.revoke_and_zeroize();
                false
            }
        }
    }

    /// Checks the current watch, epoch, provider readiness, and explicit cost before the
    /// producer copies pixels. Missing remote pricing is never treated as free.
    pub fn frame_admission(
        &self,
        sensor_id: &str,
        now_ns: i128,
    ) -> Result<ObserverFrameAdmission, &'static str> {
        if self.shared.worker_cancel_requested.load(Ordering::Acquire) {
            return Err("observer_shutdown");
        }
        if self.shared.reload_pending.load(Ordering::Acquire) {
            return Err("observer_reload_pending");
        }
        let config = self.current_config.as_ref().ok_or("observer_disabled")?;
        let watch = config.watch_contracts.iter().find(|watch| watch.sensor_id == sensor_id)
            .ok_or("observer_watch_missing")?;
        if watch.revoked {
            return Err("observer_watch_revoked");
        }
        let now_ns = now_ns.max(self.shared.current_clock_ns());
        if rights_lease_expired(watch, now_ns) {
            return Err("observer_rights_expired");
        }
        if !schedule_permits(watch, now_ns) {
            return Err("observer_outside_schedule");
        }
        let control = self.shared.cameras.get(sensor_id).ok_or("observer_camera_unavailable")?;
        if !control.pending_resets.try_lock().map_err(|_| "observer_reset_pending")?.is_empty() {
            return Err("observer_reset_pending");
        }
        let snapshot = self.shared.snapshot.try_lock().map_err(|_| "observer_status_busy")?;
        let camera = snapshot.cameras.iter().find(|camera| camera.sensor_id == sensor_id);
        let effective = effective_provider_chain(watch, &config.providers);
        let provider_id = camera.map(|camera| camera.active_provider_id.as_str())
            .filter(|id| effective.iter().any(|candidate| candidate.as_str() == *id))
            .or_else(|| effective.first().map(String::as_str))
            .ok_or("observer_provider_unavailable")?;
        let provider = config.provider(provider_id).ok_or("observer_provider_unavailable")?;
        if provider.revoked {
            return Err("observer_provider_revoked");
        }
        if self.shared.provider_revocations.try_lock()
            .map_err(|_| "observer_provider_revoked")?.contains_key(provider_id)
        {
            return Err("observer_provider_revoked");
        }
        if watch.mode == ObserverOperatingMode::LocalOnly
            && provider.tier != ObserverExecutionTier::LocalPureRustFmpk
        {
            return Err("observer_local_only");
        }
        let estimated_cost_micro_usd = match self.live_backend_config.as_ref() {
            Some(backend) => backend.frame_cost_for(provider, now_ns)?,
            None => self.sync_core.as_ref().ok_or("observer_backend_unavailable")?
                .factory.frame_cost_bound(provider)
                .map_err(|_| "observer_backend_unavailable")?
                .ok_or("observer_backend_unavailable")?,
        };
        let credential_expires_at_ns = if provider.tier == ObserverExecutionTier::ExternalCloudApi
            || provider.secret_ref.is_some() {
            let expires = camera.and_then(|camera| camera.lease_expires_at_ns);
            if expires.is_none_or(|expiry| now_ns >= expiry) {
                return Err(ERR_OBSERVER_LEASE_EXPIRED_001);
            }
            expires
        } else { None };
        Ok(ObserverFrameAdmission {
            mask_epoch: control.barrier.load_epoch(),
            watch_contract: watch.clone(),
            provider_id: provider.provider_id.clone(),
            estimated_cost_micro_usd,
            deadline_ms: provider.deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS),
            credential_expires_at_ns,
        })
    }

    /// Records one bounded, coalesced refusal per sensor/reason/privacy-memory epoch.
    /// No reset is manufactured and no frame is represented as observed.
    pub fn record_frame_admission_refusal(&mut self, sensor_id: &str, reason: &'static str) {
        let Some(control) = self.shared.cameras.get(sensor_id) else {
            return;
        };
        let memory_epoch = control.shared_memory_epoch.load(Ordering::Acquire);
        let mask_epoch = control.barrier.load_epoch();
        let value = (reason, memory_epoch, mask_epoch);
        if self.last_frame_refusal.get(sensor_id) == Some(&value) {
            return;
        }
        self.last_frame_refusal.insert(sensor_id.to_owned(), value);
        if let Ok(mut snapshot) = self.shared.snapshot.try_lock()
            && let Some(camera) = snapshot.cameras.iter_mut().find(|camera| camera.sensor_id == sensor_id)
        {
            camera.last_error_id = Some(reason.to_owned());
        }
        let event = ObserverSupervisorEvent::FrameRefused {
            sensor_id: sensor_id.to_owned(),
            error_id: reason,
            memory_epoch,
            mask_epoch,
        };
        match self.shared.priority_events.try_lock() {
            Ok(mut events) => {
                if events.len() >= MAX_PRIORITY_EVENTS {
                    let _ = events.pop_front();
                    self.shared.dropped_events.fetch_add(1, Ordering::AcqRel);
                }
                events.push_back(event);
            }
            Err(_) => {
                self.shared.dropped_events.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn result_source_custody_is_current(&self, beat: &ObserverInboundBeat) -> bool {
        !self.source_cancel.as_ref().is_some_and(|signal| signal.load(Ordering::Acquire))
            && beat.source_custody_is_current(
                self.source_cancel.is_some()
                    || self.shared.source_custody_required.load(Ordering::Acquire),
            )
    }

    /// Rechecks authority after asynchronous inference and immediately before durable publication.
    /// Only complete receipts from the exact still-current session/privacy/provider tuple pass.
    pub(crate) fn retained_beat_is_current(
        &self,
        sensor_id: &str,
        beat: &ObserverInboundBeat,
        now_ns: i128,
    ) -> bool {
        if self.shared.reload_pending.load(Ordering::Acquire)
            || self.shared.worker_cancel_requested.load(Ordering::Acquire)
            || !self.result_source_custody_is_current(beat)
        {
            return false;
        }
        let Some(config) = self.current_config.as_ref() else { return false; };
        let Some(watch) = config.watch_contracts.iter().find(|watch| watch.sensor_id == sensor_id)
        else { return false; };
        let now_ns = now_ns.max(self.shared.current_clock_ns());
        if watch.revoked || rights_lease_expired(watch, now_ns) || !schedule_permits(watch, now_ns) {
            return false;
        }
        let Some(control) = self.shared.cameras.get(sensor_id) else { return false; };
        if !control.session_open.load(Ordering::Acquire)
            || control.pending_resets.try_lock().map_or(true, |pending| !pending.is_empty())
        {
            return false;
        }
        let Ok(anchor_guard) = control.retained_anchor.try_lock() else { return false; };
        let Some(anchor) = anchor_guard.as_ref() else { return false; };
        let active = &anchor.active;
        let Some(provider) = config.provider(&anchor.provider_id) else { return false; };
        if provider.revoked
            || !effective_provider_chain(watch, &config.providers).contains(&anchor.provider_id)
            || anchor.lease_expires_at_ns.is_some_and(|expiry| now_ns >= expiry)
            || ((provider.tier == ObserverExecutionTier::ExternalCloudApi || provider.secret_ref.is_some())
                && anchor.lease_expires_at_ns.is_none())
            || self.shared.provider_revocations.try_lock()
                .map_or(true, |pending| pending.contains_key(&anchor.provider_id))
            || self.shared.pending_leases.try_lock()
                .map_or(true, |pending| pending.contains_key(&anchor.provider_id))
        {
            return false;
        }
        let Some(receipt) = beat.receipt.as_ref() else { return false; };
        if receipt.validate().is_err()
            || receipt.sensor_id.as_str() != sensor_id
            || receipt.lineage.provider_id != anchor.provider_id
            || receipt.lineage.tier != provider.tier
            || receipt.session_id != beat.session_id
            || receipt.memory_epoch != beat.memory_epoch
            || receipt.mask_binding_digest != beat.mask_binding_digest
            || receipt.egress_extra_mask_digest != beat.egress_extra_mask_digest
            || receipt.osd_ignore_digest != beat.osd_ignore_digest
            || beat.session_id != active.session_id
            || beat.memory_epoch != active.memory_epoch
            || beat.mask_binding_digest != active.mask_binding_digest
            || beat.egress_extra_mask_digest != active.egress_extra_mask_digest
            || beat.osd_ignore_digest != active.osd_ignore_digest
            || self.last_mask_bindings.get(sensor_id) != Some(&active.mask_binding_digest)
        {
            return false;
        }
        if let Some(registry) = self.live_redaction_registry.as_ref() {
            let Ok(bindings) = registry.bindings.try_lock() else { return false; };
            let Some(binding) = bindings.get(sensor_id) else { return false; };
            if !matches!(binding.mask_binding, MaskBinding::Policy(_))
                || !matches!(binding.coverage, EgressCoverageGate::PrivacyMasked)
                || binding.mask_binding.digest() != active.mask_binding_digest
                || binding.policy.egress_extra_mask_digest() != active.egress_extra_mask_digest
                || binding.policy.osd_ignore_digest() != active.osd_ignore_digest
            {
                return false;
            }
        }
        control.barrier.load_epoch() == active.mask_epoch
            && control.shared_memory_epoch.load(Ordering::Acquire) == active.memory_epoch
            && !self.shared.reload_pending.load(Ordering::Acquire)
            && !self.shared.worker_cancel_requested.load(Ordering::Acquire)
            && self.result_source_custody_is_current(beat)
    }

    /// Submits one masked downscaled frame without blocking.
    ///
    /// Drops and zeroizes the frame and increments the camera's atomic `frames_dropped_queue`
    /// counter whenever the bounded command queue is full or closed.
    pub fn submit_frame_nonblocking(&mut self, mut input: ObserverFrameInput) -> bool {
        let Some(tx) = &self.cmd_tx else {
            input.masked_downscaled_rgb.zeroize();
            return false;
        };
        let sensor_key = input.sensor_id.as_str().to_owned();
        if !self.shared.cameras.contains_key(&sensor_key) {
            input.masked_downscaled_rgb.zeroize();
            return false;
        }
        match tx.try_send(ObserverCommand::Frame(input)) {
            Ok(()) => {
                self.last_frame_refusal.remove(&sensor_key);
                true
            }
            Err(TrySendError::Full(cmd) | TrySendError::Disconnected(cmd)) => {
                if let ObserverCommand::Frame(mut dropped) = cmd {
                    dropped.masked_downscaled_rgb.zeroize();
                }
                if let Some(ctrl) = self.shared.cameras.get(&sensor_key) {
                    ctrl.dropped_queue.fetch_add(1, Ordering::AcqRel);
                }
                false
            }
        }
    }

    /// Enqueues a pixel-free advisory adjudication request without blocking, clamping both
    /// `deadline_ms` (`1..=15_000`) and `reasoning_budget_ms` (`0..=15_000`) immediately.
    pub fn submit_adjudication_nonblocking(&mut self, mut req: ObserverAdjudicationRequest) -> bool {
        let Some(tx) = &self.cmd_tx else {
            return false;
        };
        req.deadline_ms = req.deadline_ms.clamp(1, MAX_DAEMON_OBSERVER_DEADLINE_MS);
        req.reasoning_budget_ms = req.reasoning_budget_ms.min(MAX_DAEMON_REASONING_BUDGET_MS);
        tx.try_send(ObserverCommand::Adjudication(req)).is_ok()
    }

    /// Drains up to [`MAX_OBSERVER_EVENTS_PER_TICK`] queued worker events without blocking,
    /// draining high-priority lifecycle events (`CameraReset`, `BudgetExceeded`,
    /// `ProviderSwitched`, and `AdjudicationCompleted`) ahead of normal beat traffic.
    pub fn drain_events_nonblocking(&mut self) -> Vec<ObserverSupervisorEvent> {
        let mut out = Vec::with_capacity(MAX_OBSERVER_EVENTS_PER_TICK);
        let priority_quota = MAX_OBSERVER_EVENTS_PER_TICK
            .saturating_sub((MAX_OBSERVER_EVENTS_PER_TICK / 4).max(1));
        if let Ok(mut priority) = self.shared.priority_events.try_lock() {
            while out.len() < priority_quota {
                match priority.pop_front() {
                    Some(event) => out.push(event),
                    None => break,
                }
            }
        }
        if let Some(rx) = &self.event_rx {
            while out.len() < MAX_OBSERVER_EVENTS_PER_TICK {
                match rx.try_recv() {
                    Ok(event) => out.push(event),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                }
            }
        }
        // Unused normal capacity is available to lifecycle traffic, preserving the hard bound.
        if let Ok(mut priority) = self.shared.priority_events.try_lock() {
            while out.len() < MAX_OBSERVER_EVENTS_PER_TICK {
                match priority.pop_front() {
                    Some(event) => out.push(event),
                    None => break,
                }
            }
        }
        // A successful evaluation can wait in the worker channel while deletion or
        // privacy withdrawal advances. Preserve an explicit stale outcome, never an
        // accepted current result, when the process-local custody token is revoked.
        for event in &mut out {
            let ObserverSupervisorEvent::BeatAccepted { sensor_id, beat } = event else {
                continue;
            };
            if self.result_source_custody_is_current(beat) {
                continue;
            }
            let expected_memory_epoch = self.shared.cameras.get(sensor_id)
                .map_or(0, |control| control.shared_memory_epoch.load(Ordering::Acquire));
            *event = ObserverSupervisorEvent::StaleBeatDropped {
                sensor_id: sensor_id.clone(),
                beat_session_id: beat.session_id.clone(),
                beat_memory_epoch: beat.memory_epoch,
                expected_memory_epoch,
            };
        }
        out
    }

    /// Returns the cumulative count of outbound supervisor events dropped due to bounded queue saturation.
    #[must_use]
    pub fn dropped_event_count(&self) -> u64 {
        self.shared.dropped_events.load(Ordering::Acquire)
    }

    /// Returns a cloneable [`ObserverResetHandle`] bound to this manager's shared barrier state.
    #[must_use]
    pub fn reset_handle(&self) -> ObserverResetHandle {
        ObserverResetHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Synchronously increments the camera's `mask_epoch`, aborts any registered TCP socket via
    /// `Shutdown::Both`, reserves the next `memory_epoch`, and records `(reason, now_ns)` in the
    /// camera's non-droppable priority reset slot so a full frame queue can never drop a reset.
    ///
    /// Returns `Some((new_memory_epoch, new_mask_epoch))` — tuple field `.0` is `new_memory_epoch`
    /// and tuple field `.1` is `new_mask_epoch` (matching `control.rs`) — for tracked cameras,
    /// else `None`.
    pub fn trigger_camera_reset(
        &mut self,
        sensor_id: &str,
        reason: ObserverResetReason,
        now_ns: i128,
    ) -> Option<(u64, u64)> {
        trigger_camera_reset_shared(&self.shared, sensor_id, reason, now_ns)
    }

    /// Records resolved canonical [`MaskBinding`] digests and immediately invokes
    /// [`ObserverResetReason::PrivacyMaskChanged`] for every camera whose binding digest changed.
    pub fn on_privacy_bindings_resolved(
        &mut self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
        now_ns: i128,
    ) {
        self.shared.advance_clock_floor(now_ns);
        let mut changed = Vec::new();
        for (sensor_id, binding) in bindings {
            let key = sensor_id.as_str().to_owned();
            if let Some(reg) = &self.live_redaction_registry {
                reg.update_mask_binding(&key, binding.clone());
            }
            let digest = binding.digest();
            if let Some(ctrl) = self.shared.cameras.get(&key)
                && let Ok(mut guard) = ctrl.pending_mask_digest.lock()
            {
                *guard = Some((digest, now_ns));
            }
            let prev = self.last_mask_bindings.insert(key.clone(), digest);
            if prev.is_some_and(|old| old != digest) {
                changed.push(key);
            }
        }
        for key in changed {
            let _ = self.trigger_camera_reset(&key, ObserverResetReason::PrivacyMaskChanged, now_ns);
        }
    }

    /// Triggers [`ObserverResetReason::PrivacyRefusalActive`] for every refused sensor in `sensor_ids`.
    pub fn on_privacy_refusal(&mut self, sensor_ids: &[SensorId], now_ns: i128) {
        for sensor_id in sensor_ids {
            if let Some(reg) = &self.live_redaction_registry {
                reg.mark_privacy_refusal(sensor_id.as_str());
            }
            let _ = self.trigger_camera_reset(
                sensor_id.as_str(),
                ObserverResetReason::PrivacyRefusalActive,
                now_ns,
            );
        }
    }

    /// Applies a validated tightening/revocation manifest reload via the non-droppable priority
    /// reload slot, staging the new config **before** bumping camera barriers so the worker can
    /// never process a reload reset while retaining the superseded wider config, and recording
    /// pre-bumped memory epochs so resets are not double-applied or double-counted.
    pub fn on_manifest_reloaded(&mut self, candidate: Option<&ObserverSiteConfig>, now_ns: i128) {
        self.shared.advance_clock_floor(now_ns);
        let mut resets = Vec::new();
        match (self.current_config.as_ref(), candidate) {
            (Some(_), None) => {
                for sensor_id in self.shared.cameras.keys() {
                    resets.push((sensor_id.clone(), ObserverResetReason::PolicyRevokedOrDeleted));
                }
            }
            (Some(cur), Some(next)) => {
                for prev_wc in &cur.watch_contracts {
                    match next
                        .watch_contracts
                        .iter()
                        .find(|wc| wc.sensor_id == prev_wc.sensor_id)
                    {
                        None => resets.push((
                            prev_wc.sensor_id.clone(),
                            ObserverResetReason::PolicyRevokedOrDeleted,
                        )),
                        Some(next_wc) => {
                            let disabled = (next_wc.revoked && !prev_wc.revoked)
                                || (next_wc.mode == ObserverOperatingMode::LocalOnly
                                    && prev_wc.mode != ObserverOperatingMode::LocalOnly);
                            let mask_changed = prev_wc.canonical_extra_mask_digest()
                                != next_wc.canonical_extra_mask_digest();
                            let logging_tightened = prev_wc
                                .provider_chain
                                .iter()
                                .chain(next_wc.provider_chain.iter())
                                .any(|pid| {
                                    provider_logging_tightened(&cur.providers, &next.providers, pid)
                                });
                            let active_is_cloud = self
                                .shared
                                .cameras
                                .get(&prev_wc.sensor_id)
                                .is_some_and(|ctrl| {
                                    ctrl.active_provider_is_cloud.load(Ordering::Acquire)
                                });
                            let primary_is_non_cloud = next_wc
                                .provider_chain
                                .first()
                                .and_then(|pid| next.provider(pid))
                                .is_some_and(|p| p.tier != ObserverExecutionTier::ExternalCloudApi);
                            let cloud_escalation_revoked = prev_wc.allow_tier_escalation_to_cloud
                                && !next_wc.allow_tier_escalation_to_cloud
                                && active_is_cloud
                                && primary_is_non_cloud;
                            let provider_revoked = prev_wc
                                .provider_chain
                                .iter()
                                .chain(next_wc.provider_chain.iter())
                                .any(|pid| {
                                    let existed_unrevoked =
                                        cur.provider(pid).is_some_and(|p| !p.revoked);
                                    let now_revoked_or_missing =
                                        next.provider(pid).is_none_or(|p| p.revoked);
                                    existed_unrevoked && now_revoked_or_missing
                                });
                            let has_open_session = self
                                .shared
                                .cameras
                                .get(&prev_wc.sensor_id)
                                .is_some_and(|ctrl| ctrl.session_open.load(Ordering::Acquire));
                            let deadline_tightened = has_open_session
                                && next_wc.provider_chain.iter().any(|pid| {
                                    cur.provider(pid).zip(next.provider(pid)).is_some_and(
                                        |(prev_p, next_p)| next_p.deadline_ms < prev_p.deadline_ms,
                                    )
                                });
                            if disabled {
                                resets.push((
                                    prev_wc.sensor_id.clone(),
                                    ObserverResetReason::PolicyRevokedOrDeleted,
                                ));
                            } else if mask_changed || logging_tightened || cloud_escalation_revoked
                            {
                                resets.push((
                                    prev_wc.sensor_id.clone(),
                                    ObserverResetReason::EgressPolicyChanged,
                                ));
                            } else if provider_revoked {
                                resets.push((
                                    prev_wc.sensor_id.clone(),
                                    ObserverResetReason::SecretRotatedOrRevoked,
                                ));
                            } else if deadline_tightened {
                                resets.push((
                                    prev_wc.sensor_id.clone(),
                                    ObserverResetReason::EgressPolicyChanged,
                                ));
                            }
                        }
                    }
                }
            }
            (None, _) => {}
        }
        // Stage the candidate config and set `reload_pending` BEFORE bumping any camera barrier.
        if let Ok(mut guard) = self.shared.pending_config_reload.lock() {
            let mut pre_bumped_sensors = guard
                .take()
                .map(|prev| prev.pre_bumped_sensors)
                .unwrap_or_default();
            self.shared.reload_pending.store(true, Ordering::Release);
            *guard = Some(PendingConfigReload {
                candidate: candidate.cloned(),
                pre_bumped_sensors: BTreeMap::new(),
            });
            for (sensor_id, reason) in resets {
                if let Some(ctrl) = self.shared.cameras.get(&sensor_id) {
                    let (new_mem, _new_mask) = ctrl.trigger_reset(reason, now_ns);
                    let entry = pre_bumped_sensors.entry(sensor_id).or_insert(0);
                    *entry = (*entry).max(new_mem);
                }
            }
            if let Some(slot) = guard.as_mut() {
                slot.pre_bumped_sensors = pre_bumped_sensors;
            }
            if candidate.is_none() {
                self.shared.clear_and_zeroize_pending_leases();
            }
        }
        self.current_config = candidate.cloned();
    }

    /// Triggers [`ObserverResetReason::PtzMoved`] after an authorized PTZ move commits.
    pub fn on_ptz_committed(&mut self, sensor_id: &str, now_ns: i128) {
        let _ = self.trigger_camera_reset(sensor_id, ObserverResetReason::PtzMoved, now_ns);
    }

    /// Updates stream generation metadata and triggers
    /// [`ObserverResetReason::StreamResolutionOrGenerationChanged`].
    pub fn on_stream_reconnected(&mut self, sensor_id: &str, new_generation: u64, now_ns: i128) {
        if let Some(ctrl) = self.shared.cameras.get(sensor_id)
            && let Ok(mut guard) = ctrl.pending_stream_gen.lock()
        {
            *guard = Some(new_generation);
        }
        let _ = self.trigger_camera_reset(
            sensor_id,
            ObserverResetReason::StreamResolutionOrGenerationChanged,
            now_ns,
        );
    }

    /// Triggers [`ObserverResetReason::CoverageGap`] when a coverage gap or optical hold engages.
    pub fn on_coverage_gap_or_hold(&mut self, sensor_id: &str, now_ns: i128) {
        let _ = self.trigger_camera_reset(sensor_id, ObserverResetReason::CoverageGap, now_ns);
    }

    /// Immediately wipes any older staged lease for a configured `provider_id`, triggers a
    /// synchronized reset (bumping both `mask_epoch` and `shared_memory_epoch` and aborting
    /// sockets) for every camera referencing that provider, and records a sequence-tagged,
    /// non-evicting priority revocation entry.
    pub fn on_secret_rotated_or_revoked(&mut self, provider_id: &str, now_ns: i128) {
        let affected: Vec<String> = {
            let Some(cfg) = &self.current_config else {
                return;
            };
            if cfg.provider(provider_id).is_none() {
                return;
            }
            cfg.watch_contracts
                .iter()
                .filter(|wc| wc.provider_chain.iter().any(|pid| pid == provider_id))
                .map(|wc| wc.sensor_id.clone())
                .collect()
        };
        self.shared.advance_clock_floor(now_ns);
        if let Ok(mut revocations) = self.shared.provider_revocations.lock() {
            if !revocations.contains_key(provider_id)
                && revocations.len() >= MAX_OBSERVER_PROVIDERS
            {
                return;
            }
            let revoke_seq = self.shared.lease_op_seq.fetch_add(1, Ordering::AcqRel);
            let mut wiped_min_gen = 0_u64;
            if let Ok(mut staged) = self.shared.pending_leases.lock()
                && staged
                    .get(provider_id)
                    .is_some_and(|entry| entry.seq < revoke_seq)
                && let Some(mut entry) = staged.remove(provider_id)
            {
                wiped_min_gen = entry.lease.generation.saturating_add(1);
                entry.lease.revoke_and_zeroize();
            }
            let entry = revocations
                .entry(provider_id.to_owned())
                .or_insert_with(|| PendingProviderRevocation {
                    seq: revoke_seq,
                    min_allowed_generation: wiped_min_gen,
                    pre_bumped_sensors: BTreeMap::new(),
                });
            entry.seq = entry.seq.max(revoke_seq);
            entry.min_allowed_generation = entry.min_allowed_generation.max(wiped_min_gen);
            for sensor_id in affected {
                if let Some(ctrl) = self.shared.cameras.get(&sensor_id) {
                    let (new_mem, _new_mask) =
                        ctrl.trigger_reset(ObserverResetReason::SecretRotatedOrRevoked, now_ns);
                    let slot = entry.pre_bumped_sensors.entry(sensor_id).or_insert(0);
                    *slot = (*slot).max(new_mem);
                }
            }
        }
    }

    /// Triggers [`ObserverResetReason::PolicyRevokedOrDeleted`] after a deletion commits.
    pub fn on_deletion_committed(&mut self, sensor_id: &str, now_ns: i128) {
        let _ = self.trigger_camera_reset(
            sensor_id,
            ObserverResetReason::PolicyRevokedOrDeleted,
            now_ns,
        );
    }

    /// Returns the latest secret-free [`ObserverStatusSnapshot`] enriched with live atomic queue
    /// drop counts and barrier epochs.
    #[must_use]
    pub fn status_snapshot(
        &self,
        request_id: u64,
        include_audit: bool,
        since_unix_ns: Option<i128>,
    ) -> ObserverStatusSnapshot {
        let mut snap = self
            .shared
            .snapshot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| empty_status_snapshot(request_id));
        snap.request_id = request_id;
        snap.biometric_queries_sent = 0;
        snap.cameras.truncate(MAX_IPC_OBSERVER_CAMERAS);
        for cam in &mut snap.cameras {
            if let Some(ctrl) = self.shared.cameras.get(&cam.sensor_id) {
                cam.frames_dropped_queue = ctrl.dropped_queue.load(Ordering::Acquire);
                cam.mask_epoch = ctrl.barrier.load_epoch();
                cam.memory_epoch = cam
                    .memory_epoch
                    .max(ctrl.shared_memory_epoch.load(Ordering::Acquire));
            }
            if let Some((reason, memory_epoch, mask_epoch)) = self.last_frame_refusal.get(&cam.sensor_id)
                && *memory_epoch == cam.memory_epoch
                && *mask_epoch == cam.mask_epoch
            {
                cam.last_error_id = Some((*reason).to_owned());
            }
        }
        if !include_audit {
            snap.egress_audit_records.clear();
        } else {
            if let Some(since) = since_unix_ns {
                snap.egress_audit_records
                    .retain(|rec| rec.timestamp_ns >= since);
            }
            if snap.egress_audit_records.len() > MAX_IPC_OBSERVER_AUDIT_RECORDS {
                let excess = snap.egress_audit_records.len() - MAX_IPC_OBSERVER_AUDIT_RECORDS;
                snap.egress_audit_records.drain(..excess);
            }
        }
        snap
    }

    /// Returns the latest sibling integer resource [`BudgetVector`] snapshot.
    #[must_use]
    pub fn budget_vector(&self) -> BudgetVector {
        self.shared
            .budget_vector
            .lock()
            .map(|guard| *guard)
            .unwrap_or(BudgetVector::ZERO)
    }

    /// Requests cancellation, aborts all active sockets immediately, drains and joins the
    /// Asupersync worker group within [`MAX_DAEMON_WS_DRAIN_MS`], and zeroizes retained secrets
    /// and pre-roll buffers.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    /// Stops the bounded worker before storage authority is canceled, then drains both bounded
    /// event queues. Any late beat still needs the consumption fence and will become a gap.
    pub fn shutdown_and_drain(&mut self) -> Vec<ObserverSupervisorEvent> {
        self.shutdown_inner();
        let mut events = Vec::with_capacity(MAX_PRIORITY_EVENTS + DEFAULT_EVENT_CHANNEL_BOUND);
        for _ in 0..(MAX_PRIORITY_EVENTS + DEFAULT_EVENT_CHANNEL_BOUND)
            .div_ceil(MAX_OBSERVER_EVENTS_PER_TICK)
        {
            let batch = self.drain_events_nonblocking();
            if batch.is_empty() {
                break;
            }
            events.extend(batch);
        }
        events
    }

    fn shutdown_inner(&mut self) {
        self.shared
            .worker_cancel_requested
            .store(true, Ordering::Release);
        self.shared.clear_and_zeroize_pending_leases();
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.try_send(ObserverCommand::Shutdown);
        }
        if let Some(group) = self.worker_group.take() {
            group.request_cancel();
            self.shared.abort_all_sockets();
            let _receipt = group.drain_and_shutdown();
        }
        if let Some(mut core) = self.sync_core.take() {
            core.shutdown_all();
        }
    }
}

impl Drop for ObserverSessionManager {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Mints a fresh 128-bit CSPRNG session identifier formatted as `obs:<32 lowercase hex>` using
/// `/dev/urandom` (zero `unsafe`, rejecting degenerate all-zero entropy fail-closed).
pub fn mint_fresh_observer_session_id() -> Result<String, DaemonError> {
    let mut raw = Zeroizing::new([0_u8; 16]);
    let mut file = File::open("/dev/urandom")
        .map_err(|err| DaemonError::io("open_observer_urandom", err))?;
    file.read_exact(&mut *raw)
        .map_err(|err| DaemonError::io("read_observer_urandom", err))?;
    if *raw == [0_u8; 16] {
        return Err(DaemonError::InvalidConfig {
            detail: "refused degenerate all-zero CSPRNG bytes for observer session_id".to_owned(),
        });
    }
    let mut out = String::with_capacity(SESSION_ID_PREFIX.len() + 32);
    out.push_str(SESSION_ID_PREFIX);
    for byte in raw.iter() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

#[must_use]
fn provider_logging_tightened(
    prev_providers: &[ObserverProviderEntry],
    next_providers: &[ObserverProviderEntry],
    provider_id: &str,
) -> bool {
    prev_providers
        .iter()
        .find(|p| p.provider_id == provider_id)
        .is_some_and(|p| p.allow_provider_logging)
        && next_providers
            .iter()
            .find(|p| p.provider_id == provider_id)
            .is_some_and(|p| !p.allow_provider_logging)
}

#[must_use]
fn estimated_preroll_wire_bytes(slot: &PreRollRawSlot) -> u64 {
    slot.masked_downscaled_rgb.len() as u64
}

#[must_use]
const fn reset_reason_priority(reason: ObserverResetReason) -> u8 {
    match reason {
        ObserverResetReason::PrivacyMaskChanged => 100,
        ObserverResetReason::PolicyRevokedOrDeleted => 95,
        ObserverResetReason::PrivacyRefusalActive => 90,
        ObserverResetReason::SecretRotatedOrRevoked => 85,
        ObserverResetReason::FootageRightsExpired => 80,
        ObserverResetReason::EgressPolicyChanged => 75,
        ObserverResetReason::OperatorPrivacyPause => 70,
        ObserverResetReason::OsdMaskChanged => 65,
        ObserverResetReason::PtzMoved => 55,
        ObserverResetReason::StreamResolutionOrGenerationChanged => 50,
        ObserverResetReason::CoverageGap => 45,
        ObserverResetReason::SensorDegraded => 40,
        ObserverResetReason::RecurrentDriftDetected => 35,
        ObserverResetReason::ProviderSwitched => 30,
        ObserverResetReason::OperatorAdjudicatedFalseAlarm => 25,
        ObserverResetReason::PeriodicMemoryHygiene => 20,
        ObserverResetReason::SessionClosed => 10,
    }
}

#[must_use]
const fn is_priority_event(event: &ObserverSupervisorEvent) -> bool {
    matches!(
        event,
        ObserverSupervisorEvent::CameraReset { .. }
            | ObserverSupervisorEvent::BudgetExceeded { .. }
            | ObserverSupervisorEvent::FrameRefused { .. }
            | ObserverSupervisorEvent::ProviderSwitched { .. }
            | ObserverSupervisorEvent::AdjudicationCompleted(_)
    )
}

#[must_use]
fn sanitize_ipc_error_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || is_unicode_format_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_IPC_ERROR_ID_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        ERR_OBSERVER_EGRESS_DENIED_001.to_owned()
    } else {
        out
    }
}

#[must_use]
const fn is_unicode_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[must_use]
fn map_transport_error(err: ObserverTransportError) -> ObserverBackendError {
    match err {
        ObserverTransportError::AuthRejected { .. } => ObserverBackendError::Unauthorized403,
        ObserverTransportError::LeaseExpired { .. } => ObserverBackendError::LeaseExpired,
        ObserverTransportError::MaskEpochStale { .. } => ObserverBackendError::StaleMaskEpoch,
        other if other.is_retryable() => {
            ObserverBackendError::Transient(other.error_code().to_owned())
        }
        other => ObserverBackendError::Fatal(other.error_code().to_owned()),
    }
}

#[must_use]
fn rights_lease_expired(contract: &ObserverWatchContractEntry, now_ns: i128) -> bool {
    contract
        .rights_lease_expires_at_ns
        .is_some_and(|expiry| now_ns >= i128::from(expiry))
}

#[must_use]
fn schedule_permits(contract: &ObserverWatchContractEntry, now_ns: i128) -> bool {
    contract
        .schedule
        .as_ref()
        .is_none_or(|window| window.is_active_at_unix_ns(now_ns))
}

#[must_use]
fn target_frame_interval_ns(target_fps_millihz: u32) -> i128 {
    let denom = u128::from(target_fps_millihz).max(1);
    let interval = (1_000_000_000_000_u128 / denom).max(1);
    i128::try_from(interval).unwrap_or(i128::MAX)
}

#[must_use]
const fn ratio_reaches_pct(spend: u64, cap: u64, pct: u8) -> bool {
    cap > 0 && (spend as u128) * 100 >= (cap as u128) * (pct as u128)
}

#[must_use]
const fn ratio_exceeds_pct(spend: u64, cap: u64, pct: u8) -> bool {
    cap > 0 && (spend as u128) * 100 > (cap as u128) * (pct as u128)
}

#[must_use]
fn compute_budget_rung(
    session_spend: u64,
    daily_spend: u64,
    monthly_spend: u64,
    cfg: &ObserverBudgetConfig,
) -> ObserverBudgetRung {
    let mut worst = ObserverBudgetRung::Rung0Nominal;
    for (spend, cap) in [
        (session_spend, cfg.session_cap_micro_usd),
        (daily_spend, cfg.daily_cap_micro_usd),
        (monthly_spend, cfg.monthly_cap_micro_usd),
    ] {
        let pool_rung = if ratio_reaches_pct(spend, cap, 100) {
            ObserverBudgetRung::Rung4LocalOnly
        } else if ratio_reaches_pct(spend, cap, 95) {
            ObserverBudgetRung::Rung3HighLossReserve
        } else if ratio_reaches_pct(spend, cap, 85) {
            ObserverBudgetRung::Rung2Conserve50
        } else if ratio_reaches_pct(spend, cap, 70) {
            ObserverBudgetRung::Rung1Conserve75
        } else {
            ObserverBudgetRung::Rung0Nominal
        };
        if pool_rung > worst {
            worst = pool_rung;
        }
    }
    worst
}

#[must_use]
fn utc_day_index(now_ns: i128) -> i64 {
    let days = now_ns.div_euclid(NS_PER_DAY);
    i64::try_from(days).unwrap_or(if days < 0 { i64::MIN } else { i64::MAX })
}

#[must_use]
fn utc_ym_index(day_index: i64) -> i32 {
    // Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm in pure integer math.
    let z = i128::from(day_index) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i128::from(m <= 2);
    let ym = year * 12 + (m - 1);
    i32::try_from(ym).unwrap_or(if ym < 0 { i32::MIN } else { i32::MAX })
}

fn empty_status_snapshot(request_id: u64) -> ObserverStatusSnapshot {
    ObserverStatusSnapshot {
        request_id,
        configured: false,
        budget_rung: ObserverBudgetRung::Rung0Nominal.as_u8(),
        budget_rung_label: ObserverBudgetRung::Rung0Nominal.label().to_owned(),
        session_spend_micro_usd: 0,
        session_cap_micro_usd: 0,
        daily_spend_micro_usd: 0,
        daily_cap_micro_usd: 0,
        monthly_spend_micro_usd: 0,
        monthly_cap_micro_usd: 0,
        high_loss_reserve_pct: 0,
        daily_exceeds_monthly_warning: false,
        max_egress_kbps: 0,
        total_frames_sent: 0,
        total_frames_admitted: 0,
        total_bytes_sent: 0,
        total_masked_frames_sent: 0,
        total_opt_out_frames_sent: 0,
        biometric_queries_sent: 0,
        egress_audit_records: Vec::new(),
        cameras: Vec::new(),
    }
}

fn frame_state_record(
    magic: &[u8; 4],
    checksum_tag: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, DaemonError> {
    let total_len = STATE_HEADER_LEN
        .checked_add(body.len())
        .and_then(|n| n.checked_add(STATE_CHECKSUM_LEN))
        .filter(|&n| n <= MAX_OBSERVER_STATE_FILE_BYTES)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: "observer persisted state exceeds 1 MiB ceiling".to_owned(),
        })?;
    let body_len_u32 = u32::try_from(body.len()).map_err(|_| DaemonError::InvalidConfig {
        detail: "observer persisted state body length overflow".to_owned(),
    })?;
    let mut header_and_body = Vec::with_capacity(STATE_HEADER_LEN + body.len());
    header_and_body.extend_from_slice(magic);
    header_and_body.extend_from_slice(&STATE_FORMAT_VERSION.to_be_bytes());
    header_and_body.extend_from_slice(&body_len_u32.to_be_bytes());
    header_and_body.extend_from_slice(body);

    let checksum = state_checksum(checksum_tag, &header_and_body);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header_and_body);
    out.extend_from_slice(&checksum);
    Ok(out)
}

fn unframe_state_record<'a>(
    raw: &'a [u8],
    expected_magic: &[u8; 4],
    checksum_tag: &[u8],
    label: &str,
) -> Result<&'a [u8], DaemonError> {
    if raw.len() < STATE_HEADER_LEN + STATE_CHECKSUM_LEN || raw.len() > MAX_OBSERVER_STATE_FILE_BYTES
    {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} has invalid byte length"),
        });
    }
    if &raw[..4] != expected_magic {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} has invalid magic bytes"),
        });
    }
    let version = u16::from_be_bytes([raw[4], raw[5]]);
    if version != STATE_FORMAT_VERSION {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} has unsupported format version {version}"),
        });
    }
    let body_len = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]) as usize;
    let payload_end = STATE_HEADER_LEN
        .checked_add(body_len)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: format!("{label} length prefix overflow"),
        })?;
    if payload_end.checked_add(STATE_CHECKSUM_LEN) != Some(raw.len()) {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} length does not match framing header"),
        });
    }
    let expected = state_checksum(checksum_tag, &raw[..payload_end]);
    let actual = &raw[payload_end..];
    if !fss_vault::constant_time_eq(&expected, actual) {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} SHA-256 integrity checksum mismatch"),
        });
    }
    Ok(&raw[STATE_HEADER_LEN..payload_end])
}

#[must_use]
fn state_checksum(tag: &[u8], header_and_body: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(tag.len() + header_and_body.len());
    preimage.extend_from_slice(tag);
    preimage.extend_from_slice(header_and_body);
    ContentDigest::sha256(&preimage).bytes()
}

fn read_regular_bounded_file(path: &Path, label: &'static str) -> Result<Option<Vec<u8>>, DaemonError> {
    let file = match crate::standing_alerts::open_regular_nofollow(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DaemonError::io(label, err)),
    };
    let meta = file.metadata().map_err(|err| DaemonError::io(label, err))?;
    if !meta.file_type().is_file() {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} refuses symlinks and non-regular files"),
        });
    }
    if meta.len() > MAX_OBSERVER_STATE_FILE_BYTES as u64 {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} exceeds 1 MiB ceiling"),
        });
    }
    let mut buf = Vec::new();
    file.take((MAX_OBSERVER_STATE_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| DaemonError::io(label, err))?;
    if buf.len() > MAX_OBSERVER_STATE_FILE_BYTES {
        return Err(DaemonError::InvalidConfig {
            detail: format!("{label} exceeds 1 MiB ceiling"),
        });
    }
    Ok(Some(buf))
}

fn write_atomic_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), DaemonError> {
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|err| DaemonError::io("create_observer_state_dir", err))?;
    }
    let target = dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DaemonError::InvalidConfig {
            detail: "observer state target must not be a symlink or directory".to_owned(),
        });
    }
    let pid = std::process::id();
    let mut last_err = None;
    for attempt in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let tmp_path = dir.join(format!(".{filename}.tmp.{pid}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(mut file) => {
                let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
                drop(file);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DaemonError::io("write_observer_state_tmp", err));
                }
                if let Err(err) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DaemonError::io("rename_observer_state", err));
                }
                #[cfg(unix)]
                {
                    let dir_file = File::open(dir)
                        .map_err(|err| DaemonError::io("open_observer_state_dir", err))?;
                    dir_file
                        .sync_all()
                        .map_err(|err| DaemonError::io("sync_observer_state_dir", err))?;
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => return Err(DaemonError::io("open_observer_state_tmp", err)),
        }
    }
    Err(DaemonError::io(
        "create_observer_state_tmp",
        last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "temp collision")),
    ))
}

fn read_persisted_budget_file(path: &Path) -> Result<Option<PersistedObserverBudget>, DaemonError> {
    let Some(raw) = read_regular_bounded_file(path, "read_observer_budget")? else {
        return Ok(None);
    };
    let body = unframe_state_record(&raw, BUDGET_MAGIC, BUDGET_CHECKSUM_TAG, "observer_budget.bin")?;
    let mut dec = CanonicalDecoder::new(body);
    let session_spend_micro_usd = dec.u64()?;
    let daily_day_index = i64::from_be_bytes(dec.u64()?.to_be_bytes());
    let daily_spend_micro_usd = dec.u64()?;
    let monthly_ym_index = i32::from_be_bytes(dec.u32()?.to_be_bytes());
    let monthly_spend_micro_usd = dec.u64()?;
    let map_len = usize::try_from(dec.u64()?)
        .ok()
        .filter(|&n| n <= MAX_PER_CAMERA_DAILY_CAPS)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: "observer_budget.bin per-camera map exceeds bound".to_owned(),
        })?;
    let mut per_camera_daily_spend = BTreeMap::new();
    for _ in 0..map_len {
        let sensor_id = SensorId::parse(dec.text()?)?.into_inner();
        let spend = dec.u64()?;
        if per_camera_daily_spend.insert(sensor_id, spend).is_some() {
            return Err(DaemonError::InvalidConfig {
                detail: "observer_budget.bin contains duplicate sensor entry".to_owned(),
            });
        }
    }
    let total_frames_sent = dec.u64()?;
    let total_frames_admitted = dec.u64()?;
    let total_bytes_sent = dec.u64()?;
    let total_masked_frames_sent = dec.u64()?;
    let total_opt_out_frames_sent = dec.u64()?;
    let unbilled_reasoning_tokens = dec.u64()?;
    dec.ensure_finished()?;
    Ok(Some(PersistedObserverBudget {
        session_spend_micro_usd,
        daily_day_index,
        daily_spend_micro_usd,
        monthly_ym_index,
        monthly_spend_micro_usd,
        per_camera_daily_spend,
        total_frames_sent,
        total_frames_admitted,
        total_bytes_sent,
        total_masked_frames_sent,
        total_opt_out_frames_sent,
        unbilled_reasoning_tokens,
    }))
}

fn save_egress_audit_atomic(
    state_dir: &Path,
    records: &VecDeque<ObserverEgressAuditRecord>,
) -> Result<(), DaemonError> {
    let mut enc = CanonicalEncoder::new();
    let count = records.len().min(MAX_IPC_OBSERVER_AUDIT_RECORDS);
    let skip = records.len().saturating_sub(count);
    enc.u64(count as u64);
    for rec in records.iter().skip(skip) {
        rec.encode_canonical(&mut enc);
    }
    let framed = frame_state_record(AUDIT_MAGIC, AUDIT_CHECKSUM_TAG, &enc.finish())?;
    write_atomic_file(state_dir, OBSERVER_AUDIT_FILENAME, &framed)
}

fn read_egress_audit_file(path: &Path) -> Result<VecDeque<ObserverEgressAuditRecord>, DaemonError> {
    let Some(raw) = read_regular_bounded_file(path, "read_observer_egress_audit")? else {
        return Ok(VecDeque::new());
    };
    let body = unframe_state_record(
        &raw,
        AUDIT_MAGIC,
        AUDIT_CHECKSUM_TAG,
        "observer_egress_audit.bin",
    )?;
    let mut dec = CanonicalDecoder::new(body);
    let count = usize::try_from(dec.u64()?)
        .ok()
        .filter(|&n| n <= MAX_IPC_OBSERVER_AUDIT_RECORDS)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: "observer_egress_audit.bin record count exceeds bound".to_owned(),
        })?;
    let mut out = VecDeque::with_capacity(count);
    for _ in 0..count {
        out.push_back(ObserverEgressAuditRecord::decode_canonical(&mut dec)?);
    }
    dec.ensure_finished()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    use fss_core::semantic_observer::{
        BoundQuestion, HeightProjectionModel, HypothesisTargetProjection, QuestionSpec,
        TemporalSupportClass,
    };
    use fss_core::{json_input, ProvenanceClass};
    use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};
    use fss_reference::observer_cognition::loopback::{
        LAB_SPAN03_TLS_NOW_UNIX_SECS, Span03LabSimCodec, Span03LoopbackFixture, Span03SimScenario,
    };
    use fss_reference::observer_net::dns::ObserverDnsPolicy;
    use fss_reference::observer_net::firewall::{
        EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate,
    };

    use super::*;
    use crate::observer_manifest::{
        DailyScheduleWindow, ObserverProviderPricing, check_manifest_file_permissions,
        parse_observer_site_config_from_object, restart_required_observer_field,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SECRET_CANARY: &str = "OBSERVER_CANARY_KEY_999";
    const BASE_UNIX_NS: i128 = 1_796_791_610_i128 * 1_000_000_000;

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self, io::Error> {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fss-observer-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path)?;
            Ok(Self(path))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn assert_logs_secret_free(lines: &[String]) {
        for line in lines {
            assert!(!line.contains(SECRET_CANARY), "secret canary leaked in log");
            assert!(!line.contains("/9j/"), "raw base64 JPEG leaked in log");
            assert!(!line.contains("://user:pass@"), "inline userinfo leaked in log");
        }
    }

    fn sample_provider(id: &str, endpoint: &str, tier: ObserverExecutionTier) -> ObserverProviderEntry {
        ObserverProviderEntry {
            provider_id: id.to_owned(),
            driver_id: SPAN03_DRIVER_ID.to_owned(),
            endpoint: endpoint.to_owned(),
            model: "span-03-2026-12".to_owned(),
            tier,
            secret_ref: (tier == ObserverExecutionTier::ExternalCloudApi)
                .then(|| "secret:observer:respan".to_owned()),
            tls_ca_bundle_path: None,
            allow_provider_logging: false,
            is_respan_gateway: tier == ObserverExecutionTier::ExternalCloudApi
                && endpoint.starts_with("wss://"),
            prefer_binary_ws: false,
            deadline_ms: 4_000,
            reasoning_budget_ms: 2_000,
            revoked: false,
            pricing: None,
        }
    }

    fn sample_contract(
        contract_id: &str,
        sensor_id: &str,
        mode: ObserverOperatingMode,
        providers: &[&str],
        high_loss: bool,
    ) -> ObserverWatchContractEntry {
        ObserverWatchContractEntry {
            contract_id: contract_id.to_owned(),
            sensor_id: sensor_id.to_owned(),
            mode,
            provider_chain: providers.iter().map(|s| (*s).to_owned()).collect(),
            allow_tier_escalation_to_cloud: false,
            min_dwell_before_failback_secs: 120,
            target_fps_millihz: 1_000,
            heartbeat_interval_ms: 5_000,
            idle_quiesce_secs: 30,
            max_gap_for_memory_ns: 10 * NS_PER_SEC,
            pre_roll_max_frames: 4,
            pre_roll_max_bytes: 4 * 256,
            pre_roll_frame_budget_bytes: 256,
            schedule: None,
            extra_mask_digests: Vec::new(),
            osd_ignore_digest: ObserverWatchContractEntry::empty_osd_ignore_digest(),
            high_loss,
            revoked: false,
            rights_lease_expires_at_ns: None,
        }
    }

    fn sample_key(mask: ContentDigest, extra: ContentDigest, osd: ContentDigest, seq: u64) -> PreRollSlotKey {
        PreRollSlotKey {
            mask_binding_digest: mask,
            egress_extra_mask_digest: extra,
            osd_ignore_digest: osd,
            source_dims: (64, 64),
            stream_generation: 1,
            source_frame_sequence: seq,
            source_frame_digest: ContentDigest::sha256(&seq.to_be_bytes()),
        }
    }

    fn sample_frame(
        sensor: &str,
        pts_ns: i128,
        mask_epoch: u64,
        key: PreRollSlotKey,
        wake: bool,
        cost: u64,
    ) -> Result<ObserverFrameInput, DaemonError> {
        Ok(ObserverFrameInput {
            sensor_id: SensorId::parse(sensor)?,
            pts_ns,
            key,
            mask_epoch,
            masked_downscaled_rgb: Zeroizing::new(vec![0x2a; 32]),
            motion_or_detection_wake: wake,
            investigation_active: false,
            opt_out_requested: true,
            estimated_cost_micro_usd: cost,
        })
    }

    fn stub_encoder(counter: Arc<AtomicUsize>, out_len: usize) -> Box<dyn ObserverLazyEncoder> {
        Box::new(move |_slot: &PreRollRawSlot| {
            counter.fetch_add(1, Ordering::AcqRel);
            Ok(ObserverEncodedPayload {
                jpeg_bytes: Zeroizing::new(vec![0x11; out_len]),
                redacted_frame: None,
                opt_out_requested: true,
            })
        })
    }

    struct MockScriptedFactory {
        opens: Arc<AtomicUsize>,
        pushes: Arc<AtomicUsize>,
        closes: Arc<Mutex<Vec<ObserverResetReason>>>,
        next_push_err: Arc<Mutex<Option<ObserverBackendError>>>,
        seen_lease_nonempty: Arc<AtomicBool>,
    }

    struct MockScriptedSession {
        sid: String,
        pushes: Arc<AtomicUsize>,
        closes: Arc<Mutex<Vec<ObserverResetReason>>>,
        next_push_err: Arc<Mutex<Option<ObserverBackendError>>>,
    }

    impl ObserverBackendFactory for MockScriptedFactory {
        fn open_session(
            &mut self,
            _provider: &ObserverProviderEntry,
            _sensor_id: &str,
            session_id: &str,
            _memory_epoch: u64,
            lease: Option<&ObserverWorkerLease>,
            _deadline_ms: u32,
            _cancel: &dyn Fn() -> bool,
        ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
            self.opens.fetch_add(1, Ordering::AcqRel);
            if lease.is_some_and(|l| !l.secret_bytes().is_empty()) {
                self.seen_lease_nonempty.store(true, Ordering::Release);
            }
            Ok(Box::new(MockScriptedSession {
                sid: session_id.to_owned(),
                pushes: Arc::clone(&self.pushes),
                closes: Arc::clone(&self.closes),
                next_push_err: Arc::clone(&self.next_push_err),
            }))
        }
    }

    impl ObserverBackendSession for MockScriptedSession {
        fn session_id(&self) -> &str {
            &self.sid
        }

        fn abort_handle(&self) -> Option<TcpStream> {
            None
        }

        fn push_encoded(
            &mut self,
            _slot: &PreRollRawSlot,
            payload: ObserverEncodedPayload,
            mask_barrier: &MaskEpochBarrier,
            expected_epoch: u64,
            _deadline_ms: u32,
        ) -> Result<u64, ObserverBackendError> {
            if expected_epoch != mask_barrier.load_epoch() {
                return Err(ObserverBackendError::StaleMaskEpoch);
            }
            if let Some(err) = self.next_push_err.lock().ok().and_then(|mut g| g.take()) {
                return Err(err);
            }
            self.pushes.fetch_add(1, Ordering::AcqRel);
            Ok(payload.encoded_byte_len() as u64)
        }

        fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
            Ok(None)
        }

        fn close_graceful(&mut self, reason: ObserverResetReason, _drain_ms: u64) {
            if let Ok(mut guard) = self.closes.lock() {
                guard.push(reason);
            }
        }
    }

    #[test]
    fn non_stalling_stalled_loopback_socket_does_not_block_tick_submission() -> TestResult {
        struct StallFactory {
            addr: SocketAddr,
            in_push: Arc<AtomicBool>,
        }
        struct StallSession {
            sid: String,
            stream: TcpStream,
            abort: Option<TcpStream>,
            in_push: Arc<AtomicBool>,
        }
        impl ObserverBackendFactory for StallFactory {
            fn open_session(
                &mut self,
                _provider: &ObserverProviderEntry,
                _sensor_id: &str,
                session_id: &str,
                _memory_epoch: u64,
                _lease: Option<&ObserverWorkerLease>,
                _deadline_ms: u32,
                _cancel: &dyn Fn() -> bool,
            ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
                let stream = TcpStream::connect(self.addr)
                    .map_err(|_| ObserverBackendError::Transient("connect_err".to_owned()))?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let abort = stream.try_clone().ok();
                Ok(Box::new(StallSession {
                    sid: session_id.to_owned(),
                    stream,
                    abort,
                    in_push: Arc::clone(&self.in_push),
                }))
            }
        }
        impl ObserverBackendSession for StallSession {
            fn session_id(&self) -> &str {
                &self.sid
            }
            fn abort_handle(&self) -> Option<TcpStream> {
                self.abort.as_ref().and_then(|s| s.try_clone().ok())
            }
            fn push_encoded(
                &mut self,
                _slot: &PreRollRawSlot,
                _payload: ObserverEncodedPayload,
                _mask_barrier: &MaskEpochBarrier,
                _expected_epoch: u64,
                _deadline_ms: u32,
            ) -> Result<u64, ObserverBackendError> {
                self.in_push.store(true, Ordering::Release);
                let mut buf = [0_u8; 8];
                let _ = self.stream.read(&mut buf);
                Err(ObserverBackendError::Transient("aborted".to_owned()))
            }
            fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
                Ok(None)
            }
            fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {
                let _ = self.stream.shutdown(Shutdown::Both);
            }
        }

        let dir = TempDirGuard::new("stall")?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop_server = Arc::new(AtomicBool::new(false));
        let in_push = Arc::new(AtomicBool::new(false));
        let mut logs = Vec::new();

        std::thread::scope(|scope| -> TestResult {
            let stop_ref = Arc::clone(&stop_server);
            let server = scope.spawn(move || {
                if let Ok((conn, _)) = listener.accept() {
                    let _ = conn.set_read_timeout(Some(Duration::from_millis(20)));
                    let mut sink = [0_u8; 64];
                    while !stop_ref.load(Ordering::Acquire) {
                        let _ = (&conn).read(&mut sink);
                    }
                }
            });

            let cfg = ObserverSiteConfig {
                providers: vec![sample_provider(
                    "lan-stall",
                    &format!("wss://{addr}/v1/stream"),
                    ObserverExecutionTier::OwnerHostedLanSidecar,
                )],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![sample_contract(
                    "wc:stall",
                    "sensor:front",
                    ObserverOperatingMode::ContinuousAlwaysOn,
                    &["lan-stall"],
                    false,
                )],
            };
            let encodes = Arc::new(AtomicUsize::new(0));
            let mut mgr = ObserverSessionManager::start_with_region(
                RegionId::new("region:obs-stall-test")?,
                dir.path().to_path_buf(),
                Some(cfg),
                BASE_UNIX_NS,
                Box::new(StallFactory {
                    addr,
                    in_push: Arc::clone(&in_push),
                }),
                stub_encoder(encodes, 64),
                None,
            )?;
            assert!(mgr.has_background_worker());
            let mask = ContentDigest::sha256(b"mask-stall");
            let extra = ContentDigest::sha256(b"extra-stall");
            let osd = ObserverWatchContractEntry::empty_osd_ignore_digest();
            assert!(mgr.submit_frame_nonblocking(sample_frame(
                "sensor:front",
                BASE_UNIX_NS,
                1,
                sample_key(mask, extra, osd, 0),
                true,
                0,
            )?));

            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while !in_push.load(Ordering::Acquire) && Instant::now() < wait_deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(in_push.load(Ordering::Acquire), "worker never entered stalled socket read");

            let submit_started = Instant::now();
            for seq in 1_u64..=50 {
                let _ = mgr.submit_frame_nonblocking(sample_frame(
                    "sensor:front",
                    BASE_UNIX_NS + i128::from(seq) * NS_PER_SEC,
                    1,
                    sample_key(mask, extra, osd, seq),
                    true,
                    0,
                )?);
            }
            let submit_ms = submit_started.elapsed().as_millis();
            assert!(submit_ms < 250, "non-blocking frame submission took {submit_ms} ms");
            let snap = mgr.status_snapshot(1, false, None);
            assert!(snap.cameras[0].frames_dropped_queue > 0);

            let shutdown_started = Instant::now();
            mgr.shutdown();
            let shutdown_ms = shutdown_started.elapsed().as_millis();
            assert!(
                shutdown_ms <= u128::from(MAX_DAEMON_WS_DRAIN_MS),
                "shutdown exceeded drain cap: {shutdown_ms} ms"
            );
            logs.push(format!(
                "{{\"test\":\"non_stalling_loopback\",\"submit_ms\":{submit_ms},\"shutdown_ms\":{shutdown_ms},\"dropped_queue\":{}}}",
                snap.cameras[0].frames_dropped_queue
            ));
            stop_server.store(true, Ordering::Release);
            server.join().map_err(|_| "stalled listener thread panicked")?;
            Ok(())
        })?;
        assert_logs_secret_free(&logs);
        Ok(())
    }

    #[test]
    fn privacy_mask_reset_against_span03_loopback_fixture_closes_old_and_drops_stale() -> TestResult {
        struct InjectStaleBeatFactory {
            inner: Span03BackendAdapter<Span03LabSimCodec>,
            open_count: usize,
            stale_to_inject: Arc<Mutex<Option<ObserverInboundBeat>>>,
        }
        struct InjectStaleBeatSession {
            inner: Box<dyn ObserverBackendSession>,
            pending_stale: Option<ObserverInboundBeat>,
        }
        impl ObserverBackendFactory for InjectStaleBeatFactory {
            fn open_session(
                &mut self,
                provider: &ObserverProviderEntry,
                sensor_id: &str,
                session_id: &str,
                memory_epoch: u64,
                lease: Option<&ObserverWorkerLease>,
                deadline_ms: u32,
                cancel: &dyn Fn() -> bool,
            ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
                self.open_count += 1;
                let inner = self.inner.open_session(
                    provider,
                    sensor_id,
                    session_id,
                    memory_epoch,
                    lease,
                    deadline_ms,
                    cancel,
                )?;
                let pending_stale = if self.open_count == 2 {
                    self.stale_to_inject.lock().ok().and_then(|mut g| g.take())
                } else {
                    None
                };
                Ok(Box::new(InjectStaleBeatSession {
                    inner,
                    pending_stale,
                }))
            }
        }
        impl ObserverBackendSession for InjectStaleBeatSession {
            fn session_id(&self) -> &str {
                self.inner.session_id()
            }
            fn abort_handle(&self) -> Option<TcpStream> {
                self.inner.abort_handle()
            }
            fn push_encoded(
                &mut self,
                slot: &PreRollRawSlot,
                payload: ObserverEncodedPayload,
                mask_barrier: &MaskEpochBarrier,
                expected_epoch: u64,
                deadline_ms: u32,
            ) -> Result<u64, ObserverBackendError> {
                self.inner
                    .push_encoded(slot, payload, mask_barrier, expected_epoch, deadline_ms)
            }
            fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
                if let Some(stale) = self.pending_stale.take() {
                    return Ok(Some(stale));
                }
                self.inner.poll_beat()
            }
            fn close_graceful(&mut self, reason: ObserverResetReason, drain_ms: u64) {
                self.inner.close_graceful(reason, drain_ms);
            }
        }

        let dir = TempDirGuard::new("span03-reset")?;
        let fixture = Span03LoopbackFixture::bind_tls(
            &["localhost"],
            vec![
                Span03SimScenario::FallEventWithLag {
                    lag_ns: 100_000,
                    yes_ppm: 820_000,
                },
                Span03SimScenario::FallEventWithLag {
                    lag_ns: 100_000,
                    yes_ppm: 180_000,
                },
            ],
        )?;
        let sensor = SensorId::parse("sensor:lab-cam")?;
        let policy_v1 = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 16, 16]])?;
        let binding_v1 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy_v1.digest(),
            policy: policy_v1,
            generation: 1,
        }));
        let policy_v2 = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 32, 32]])?;
        let binding_v2 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy_v2.digest(),
            policy: policy_v2,
            generation: 2,
        }));
        let fw_policy = EgressFirewallPolicy::default();
        let extra_digest = fw_policy.egress_extra_mask_digest();
        let osd_digest = fw_policy.osd_ignore_digest();

        let question_contract = QuestionContract {
            contract_id: "qc:lab-fall:v1".to_owned(),
            version: 1,
            questions: vec![BoundQuestion {
                question_id: "q_fall".to_owned(),
                spec: QuestionSpec::Noul {
                    instructions: "Is a person lying motionless on the floor?".to_owned(),
                    true_criteria: "A person is prone on the floor surface.".to_owned(),
                    false_criteria: "No person is lying on the floor.".to_owned(),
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
        let lineage = ObserverLineage {
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            provider_id: "respan-sim".to_owned(),
            requested_model: "span-03-2026-12".to_owned(),
            resolved_model: "span-03-2026-12".to_owned(),
            model_family: "span".to_owned(),
            backbone_family: "gemma4".to_owned(),
            training_lineage: "respan-span-v3".to_owned(),
            preprocess_id: "preproc:64q72".to_owned(),
            license_id: "Commercial-API-ToS".to_owned(),
            license_approved: true,
            commercial_use_allowed: true,
            terms_digest: ContentDigest::sha256(b"respan-terms-v1"),
            unpinned_lab_alias: false,
        };
        let mut driver_cfg = RespanSpan03Config::cloud_default(
            fixture.trust_policy().clone(),
            Span03AuthMode::NoneLocalLan,
            LAB_SPAN03_TLS_NOW_UNIX_SECS,
        );
        driver_cfg.dns_policy = ObserverDnsPolicy::lan_sidecar_default();
        driver_cfg.poll_timeout_ms = 25;

        let mut provider = sample_provider(
            "respan-sim",
            &format!("wss://{}/v1/span03", fixture.local_addr()),
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        provider.is_respan_gateway = false;
        provider.secret_ref = Some("secret:observer:sim".to_owned());
        let mut wc = sample_contract(
            "wc:lab",
            sensor.as_str(),
            ObserverOperatingMode::ContinuousAlwaysOn,
            &["respan-sim"],
            true,
        );
        wc.pre_roll_max_frames = 2;
        wc.pre_roll_frame_budget_bytes = 64 * 64 * 3;
        wc.pre_roll_max_bytes = 2 * 64 * 64 * 3;
        wc.osd_ignore_digest = osd_digest;
        let site_cfg = ObserverSiteConfig {
            providers: vec![provider],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![wc],
        };

        let active_binding = Arc::new(Mutex::new(binding_v1.clone()));
        let enc_binding = Arc::clone(&active_binding);
        let enc_sensor = sensor.clone();
        let enc_policy = fw_policy.clone();
        let encoder: Box<dyn ObserverLazyEncoder> = Box::new(move |slot: &PreRollRawSlot| {
            let binding = enc_binding
                .lock()
                .map_err(|_| "lock_poisoned".to_owned())?
                .clone();
            let redacted = EgressMediaGate::prepare(
                enc_sensor.clone(),
                slot.masked_downscaled_rgb.as_slice(),
                64,
                64,
                slot.key.source_frame_digest,
                EgressCoverageGate::PrivacyMasked,
                &binding,
                slot.mask_epoch,
                &enc_policy,
            )
            .map_err(|err| err.error_code().to_owned())?;
            Ok(ObserverEncodedPayload {
                jpeg_bytes: Zeroizing::new(Vec::new()),
                redacted_frame: Some(redacted),
                opt_out_requested: true,
            })
        });

        let stale_slot = Arc::new(Mutex::new(None));
        let factory = InjectStaleBeatFactory {
            inner: Span03BackendAdapter::new(driver_cfg, Span03LabSimCodec, lineage, question_contract),
            open_count: 0,
            stale_to_inject: Arc::clone(&stale_slot),
        };
        let mut mgr = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(site_cfg),
            BASE_UNIX_NS,
            Box::new(factory),
            encoder,
            None,
        )?;
        assert!(mgr.install_vault_lease(
            "respan-sim",
            Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()),
            1,
            BASE_UNIX_NS,
            MAX_OBSERVER_LEASE_TTL_NS,
        ));
        let rgb = vec![110_u8; 64 * 64 * 3];
        let src_digest = ContentDigest::sha256(&rgb);
        let mut logs = Vec::new();
        let (s1, s2) = std::thread::scope(|scope| -> Result<(String, String), Box<dyn std::error::Error>> {
            let server = scope.spawn(|| fixture.serve_n_sessions(2));

            let mut map_v1 = BTreeMap::new();
            map_v1.insert(sensor.clone(), binding_v1.clone());
            mgr.on_privacy_bindings_resolved(&map_v1, BASE_UNIX_NS);
            assert!(mgr.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key: PreRollSlotKey {
                    mask_binding_digest: binding_v1.digest(),
                    egress_extra_mask_digest: extra_digest,
                    osd_ignore_digest: osd_digest,
                    source_dims: (64, 64),
                    stream_generation: 1,
                    source_frame_sequence: 1,
                    source_frame_digest: src_digest,
                },
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(rgb.clone()),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));

            let mut beat1 = None;
            let deadline1 = Instant::now() + Duration::from_secs(4);
            while beat1.is_none() && Instant::now() < deadline1 {
                let _ = mgr.try_step_nonblocking(BASE_UNIX_NS);
                for ev in mgr.drain_events_nonblocking() {
                    if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = ev {
                        beat1 = Some(beat);
                    }
                }
            }
            let beat1 = beat1.ok_or("missing TLS 1.3 beat from session 1")?;
            assert_eq!(beat1.memory_epoch, 1);
            if let Some(ref receipt) = beat1.receipt {
                assert_eq!(receipt.provenance, ProvenanceClass::VendorClaimed);
                assert!(receipt.plane_locks.is_all_locked());
                assert_eq!(beat1.billable_micro_usd, receipt.cost_micro_usd);
                assert_eq!(
                    beat1.billable_tokens,
                    receipt.input_tokens.saturating_add(receipt.output_tokens)
                );
                assert_eq!(
                    beat1.reasoning_tokens_unbilled,
                    receipt.reasoning_tokens.unwrap_or(0)
                );
            }
            if let Ok(mut guard) = stale_slot.lock() {
                *guard = Some(beat1.clone());
            }

            // Mutate canonical MaskBinding mid-stream; session 1 must tear down before session 2 opens.
            let t1 = BASE_UNIX_NS + 2 * NS_PER_SEC;
            if let Ok(mut guard) = active_binding.lock() {
                *guard = binding_v2.clone();
            }
            let mut map_v2 = BTreeMap::new();
            map_v2.insert(sensor.clone(), binding_v2.clone());
            mgr.on_privacy_bindings_resolved(&map_v2, t1);

            // Submit stale mask_epoch=1 frame (must be dropped pre-TLS).
            assert!(mgr.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: t1,
                key: PreRollSlotKey {
                    mask_binding_digest: binding_v1.digest(),
                    egress_extra_mask_digest: extra_digest,
                    osd_ignore_digest: osd_digest,
                    source_dims: (64, 64),
                    stream_generation: 1,
                    source_frame_sequence: 1,
                    source_frame_digest: src_digest,
                },
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(rgb.clone()),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));
            let _ = mgr.try_step_nonblocking(t1);

            let t2 = t1 + 2 * NS_PER_SEC;
            assert!(mgr.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: t2,
                key: PreRollSlotKey {
                    mask_binding_digest: binding_v2.digest(),
                    egress_extra_mask_digest: extra_digest,
                    osd_ignore_digest: osd_digest,
                    source_dims: (64, 64),
                    stream_generation: 1,
                    source_frame_sequence: 1,
                    source_frame_digest: src_digest,
                },
                mask_epoch: 2,
                masked_downscaled_rgb: Zeroizing::new(rgb),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));

            let mut beat2 = None;
            let deadline2 = Instant::now() + Duration::from_secs(4);
            while beat2.is_none() && Instant::now() < deadline2 {
                let _ = mgr.try_step_nonblocking(t2);
                for ev in mgr.drain_events_nonblocking() {
                    if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = ev {
                        beat2 = Some(beat);
                    }
                }
            }
            let beat2 = beat2.ok_or("missing TLS 1.3 beat from session 2")?;
            assert_eq!(beat2.memory_epoch, 2);
            assert_ne!(beat1.session_id, beat2.session_id);

            let snap = mgr.status_snapshot(2, true, None);
            let cam = &snap.cameras[0];
            assert_eq!(cam.beats_received, 2);
            assert_eq!(cam.beats_dropped_stale, 1);
            assert_eq!(cam.frames_dropped_stale_mask, 1);
            assert_eq!(cam.frames_sent, 2);
            assert_eq!(cam.pre_roll_len, 0);
            assert_eq!(cam.last_reset_reason.as_deref(), Some("privacy_mask_changed"));
            assert_eq!(snap.biometric_queries_sent, 0);
            assert_eq!(snap.egress_audit_records.len(), 2);
            logs.push(format!(
                "{{\"test\":\"span03_mask_reset\",\"s1\":\"{}\",\"s2\":\"{}\",\"stale_beats\":{},\"stale_masks\":{}}}",
                beat1.session_id, beat2.session_id, cam.beats_dropped_stale, cam.frames_dropped_stale_mask
            ));

            mgr.shutdown();
            server.join().map_err(|_| "fixture server thread panicked")??;
            Ok((beat1.session_id, beat2.session_id))
        })?;

        let trace = fixture.trace().snapshot()?;
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].session_id.as_deref(), Some(s1.as_str()));
        assert_eq!(trace[1].session_id.as_deref(), Some(s2.as_str()));
        assert_eq!(trace[0].memory_epoch, Some(1));
        assert_eq!(trace[1].memory_epoch, Some(2));
        assert_eq!(trace[0].frame_count, 1);
        assert_eq!(trace[1].frame_count, 1);
        assert_eq!(trace[0].teardown_reason.as_deref(), Some("privacy_mask_changed"));
        assert!(trace[1].previous_closed_before_open);
        assert_logs_secret_free(&logs);
        Ok(())
    }

    #[test]
    fn budget_restart_persistence_five_rung_ladder_reserve_isolation_and_unbilled_reasoning() -> TestResult {
        let dir = TempDirGuard::new("budget")?;
        let state_dir = dir.path().join(STATE_SUBDIR);
        let budget_cfg = ObserverBudgetConfig {
            session_cap_micro_usd: 200_000,
            daily_cap_micro_usd: 100_000,
            monthly_cap_micro_usd: 2_000_000,
            high_loss_reserve_pct: 20,
            per_camera_daily_caps_micro_usd: BTreeMap::from([("sensor:windy".to_owned(), 85_000)]),
            max_egress_kbps: 3_000,
        };
        assert!(budget_cfg.daily_exceeds_monthly_warning());

        let mut ledger = ObserverMonetaryBudget::new_at(BASE_UNIX_NS);
        assert_eq!(ledger.current_rung(&budget_cfg), ObserverBudgetRung::Rung0Nominal);
        ledger.record_charge(&budget_cfg, BASE_UNIX_NS, "sensor:elder", ObserverChargeKind::StreamBeat, 70_000, 100, 100_000, 512);
        assert_eq!(ledger.current_rung(&budget_cfg), ObserverBudgetRung::Rung1Conserve75);
        assert_eq!(ledger.daily_spend_micro_usd, 70_000);
        assert_eq!(ledger.budget_vector.tokens, 100);
        assert_eq!(ledger.unbilled_reasoning_tokens, 100_000);
        ledger.record_charge(&budget_cfg, BASE_UNIX_NS, "sensor:elder", ObserverChargeKind::StreamBeat, 15_000, 0, 0, 0);
        assert_eq!(ledger.current_rung(&budget_cfg), ObserverBudgetRung::Rung2Conserve50);
        ledger.record_charge(&budget_cfg, BASE_UNIX_NS, "sensor:elder", ObserverChargeKind::StreamBeat, 11_000, 0, 0, 0);
        assert_eq!(ledger.current_rung(&budget_cfg), ObserverBudgetRung::Rung3HighLossReserve);
        ledger.save_atomic(&state_dir)?;

        let offline = load_offline_observer_budget(dir.path())?.ok_or("missing persisted budget")?;
        assert_eq!(offline.daily_spend_micro_usd, 96_000);
        assert_eq!(offline.current_rung(&budget_cfg), ObserverBudgetRung::Rung3HighLossReserve);

        let mut reloaded = ObserverMonetaryBudget::load_or_init(&state_dir, BASE_UNIX_NS)?;
        assert_eq!(
            reloaded.admit_spend(&budget_cfg, "sensor:windy", 100, false),
            Err(ERR_OBSERVER_BUDGET_EXCEEDED_001)
        );
        assert_eq!(
            reloaded.admit_spend(&budget_cfg, "sensor:elder", 4_000, true),
            Ok(ObserverBudgetRung::Rung3HighLossReserve)
        );
        // Unbilled reasoning tokens add zero micro-USD spend.
        reloaded.record_charge(&budget_cfg, BASE_UNIX_NS, "sensor:elder", ObserverChargeKind::DriftCheck, 0, 0, 100_000, 0);
        assert_eq!(reloaded.daily_spend_micro_usd, 96_000);
        reloaded.record_charge(&budget_cfg, BASE_UNIX_NS, "sensor:elder", ObserverChargeKind::StreamBeat, 4_000, 0, 0, 0);
        assert_eq!(reloaded.current_rung(&budget_cfg), ObserverBudgetRung::Rung4LocalOnly);
        reloaded.save_atomic(&state_dir)?;

        // Verify worker sends 0 outbound frames once reloaded at Rung 4.
        let pushes = Arc::new(AtomicUsize::new(0));
        let factory = MockScriptedFactory {
            opens: Arc::new(AtomicUsize::new(0)),
            pushes: Arc::clone(&pushes),
            closes: Arc::new(Mutex::new(Vec::new())),
            next_push_err: Arc::new(Mutex::new(None)),
            seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
        };
        let site_cfg = ObserverSiteConfig {
            providers: vec![sample_provider("lan", "wss://127.0.0.1:8443/v1", ObserverExecutionTier::OwnerHostedLanSidecar)],
            budget: budget_cfg.clone(),
            watch_contracts: vec![sample_contract("wc:elder", "sensor:elder", ObserverOperatingMode::ContinuousAlwaysOn, &["lan"], true)],
        };
        let mut mgr = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(site_cfg),
            BASE_UNIX_NS,
            Box::new(factory),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 64),
            None,
        )?;
        let key = sample_key(ContentDigest::sha256(b"m"), ContentDigest::sha256(b"e"), ObserverWatchContractEntry::empty_osd_ignore_digest(), 1);
        assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:elder", BASE_UNIX_NS, 1, key, true, 10)?));
        let _ = mgr.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(pushes.load(Ordering::Acquire), 0);
        assert_eq!(mgr.status_snapshot(3, false, None).budget_rung, 4);

        // Separate isolation check: windy non-high-loss cam cannot eat into elder-fall 20% reserve.
        let mut isolated = ObserverMonetaryBudget::new_at(BASE_UNIX_NS);
        let iso_cfg = ObserverBudgetConfig {
            session_cap_micro_usd: 0,
            daily_cap_micro_usd: 100_000,
            monthly_cap_micro_usd: 0,
            high_loss_reserve_pct: 20,
            per_camera_daily_caps_micro_usd: BTreeMap::from([("sensor:windy".to_owned(), 90_000)]),
            max_egress_kbps: 3_000,
        };
        assert!(isolated.admit_spend(&iso_cfg, "sensor:windy", 80_000, false).is_ok());
        isolated.record_charge(&iso_cfg, BASE_UNIX_NS, "sensor:windy", ObserverChargeKind::StreamBeat, 80_000, 0, 0, 0);
        assert_eq!(
            isolated.admit_spend(&iso_cfg, "sensor:windy", 1, false),
            Err(ERR_OBSERVER_BUDGET_EXCEEDED_001)
        );
        assert!(isolated.admit_spend(&iso_cfg, "sensor:elder", 20_000, true).is_ok());

        // Per-camera cap isolates sibling non-high-loss camera too.
        let mut per_cam_cfg = iso_cfg;
        per_cam_cfg.per_camera_daily_caps_micro_usd.insert("sensor:windy".to_owned(), 30_000);
        let mut per_cam = ObserverMonetaryBudget::new_at(BASE_UNIX_NS);
        per_cam.record_charge(&per_cam_cfg, BASE_UNIX_NS, "sensor:windy", ObserverChargeKind::StreamBeat, 30_000, 0, 0, 0);
        assert_eq!(per_cam.admit_spend(&per_cam_cfg, "sensor:windy", 1, false), Err(ERR_OBSERVER_BUDGET_EXCEEDED_001));
        assert!(per_cam.admit_spend(&per_cam_cfg, "sensor:porch", 10_000, false).is_ok());

        // Corrupt checksum fails closed.
        let budget_path = state_dir.join(OBSERVER_BUDGET_FILENAME);
        let mut bytes = fs::read(&budget_path)?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
        fs::write(&budget_path, bytes)?;
        assert!(load_offline_observer_budget(dir.path()).is_err());

        let logs = vec![format!(
            "{{\"test\":\"budget\",\"reloaded_daily\":{},\"unbilled_reasoning\":{}}}",
            reloaded.daily_spend_micro_usd, reloaded.unbilled_reasoning_tokens
        )];
        assert_logs_secret_free(&logs);
        Ok(())
    }

    #[test]
    fn lease_900s_expiry_and_403_and_secret_rotation_teardown_and_zeroize() -> TestResult {
        let dir = TempDirGuard::new("lease")?;
        let mut lease = ObserverWorkerLease::new(
            Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()),
            1,
            BASE_UNIX_NS,
            MAX_OBSERVER_LEASE_TTL_NS * 2,
        );
        assert_eq!(lease.expires_at_ns, BASE_UNIX_NS + MAX_OBSERVER_LEASE_TTL_NS);
        assert!(!format!("{lease:?}").contains(SECRET_CANARY));
        assert!(!lease.is_expired(BASE_UNIX_NS + MAX_OBSERVER_LEASE_TTL_NS - 1));
        assert!(lease.is_expired(BASE_UNIX_NS + MAX_OBSERVER_LEASE_TTL_NS));
        lease.revoke_and_zeroize();
        assert!(lease.secret_bytes().is_empty());

        let closes = Arc::new(Mutex::new(Vec::new()));
        let next_err = Arc::new(Mutex::new(None));
        let seen_secret = Arc::new(AtomicBool::new(false));
        let cfg = ObserverSiteConfig {
            providers: vec![sample_provider("cloud", "wss://api.example.com/v1", ObserverExecutionTier::ExternalCloudApi)],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![sample_contract("wc:c", "sensor:c", ObserverOperatingMode::ContinuousAlwaysOn, &["cloud"], false)],
        };
        let mut mgr = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(cfg),
            BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::new(AtomicUsize::new(0)),
                pushes: Arc::new(AtomicUsize::new(0)),
                closes: Arc::clone(&closes),
                next_push_err: Arc::clone(&next_err),
                seen_lease_nonempty: Arc::clone(&seen_secret),
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 32),
            None,
        )?;
        assert!(mgr.install_vault_lease("cloud", Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()), 1, BASE_UNIX_NS, MAX_OBSERVER_LEASE_TTL_NS));
        let mask = ContentDigest::sha256(b"m");
        let extra = ContentDigest::sha256(b"e");
        let osd = ObserverWatchContractEntry::empty_osd_ignore_digest();
        assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:c", BASE_UNIX_NS, 1, sample_key(mask, extra, osd, 1), true, 0)?));
        let _ = mgr.try_step_nonblocking(BASE_UNIX_NS);
        assert!(seen_secret.load(Ordering::Acquire));
        assert!(mgr.status_snapshot(4, false, None).cameras[0].connected);

        // 900s lease expiry forces immediate teardown.
        let t_exp = BASE_UNIX_NS + MAX_OBSERVER_LEASE_TTL_NS;
        let _ = mgr.try_step_nonblocking(t_exp);
        let snap_exp = mgr.status_snapshot(5, false, None);
        assert!(!snap_exp.cameras[0].connected);
        assert_eq!(snap_exp.cameras[0].last_error_id.as_deref(), Some(ERR_OBSERVER_LEASE_EXPIRED_001));

        // Fresh lease then HTTP 403 teardown + quarantine.
        assert!(mgr.install_vault_lease("cloud", Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()), 2, t_exp, 600 * NS_PER_SEC));
        if let Ok(mut g) = next_err.lock() {
            *g = Some(ObserverBackendError::Unauthorized403);
        }
        let me2 = snap_exp.cameras[0].mask_epoch;
        assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:c", t_exp + 2 * NS_PER_SEC, me2, sample_key(mask, extra, osd, 2), true, 0)?));
        let _ = mgr.try_step_nonblocking(t_exp + 2 * NS_PER_SEC);
        let snap_403 = mgr.status_snapshot(6, false, None);
        assert!(!snap_403.cameras[0].connected);
        assert_eq!(snap_403.cameras[0].last_error_id.as_deref(), Some(ERR_OBSERVER_AUTH_001));

        // Fresh lease then explicit secret rotation revocation.
        let t_rot = t_exp + 5 * NS_PER_SEC;
        let _ = mgr.try_step_nonblocking(t_rot);
        assert!(mgr.install_vault_lease("cloud", Zeroizing::new(SECRET_CANARY.as_bytes().to_vec()), 3, t_rot, 600 * NS_PER_SEC));
        let me3 = snap_403.cameras[0].mask_epoch;
        assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:c", t_rot, me3, sample_key(mask, extra, osd, 3), true, 0)?));
        let _ = mgr.try_step_nonblocking(t_rot);
        assert!(mgr.status_snapshot(7, false, None).cameras[0].connected);
        mgr.on_secret_rotated_or_revoked("cloud", t_rot + NS_PER_SEC);
        let _ = mgr.try_step_nonblocking(t_rot + NS_PER_SEC);
        let snap_rot = mgr.status_snapshot(8, false, None);
        assert!(!snap_rot.cameras[0].connected);
        assert_eq!(snap_rot.cameras[0].last_reset_reason.as_deref(), Some("secret_rotated_or_revoked"));
        assert!(closes.lock().map(|g| g.len() >= 2).unwrap_or(false));
        assert_logs_secret_free(&[format!("{snap_rot:?}")]);
        Ok(())
    }

    #[test]
    fn provider_chain_blocks_cloud_escalation_and_enforces_failback_dwell() {
        let providers = vec![
            sample_provider("local", "local://fmpk", ObserverExecutionTier::LocalPureRustFmpk),
            sample_provider("lan", "wss://127.0.0.1:8443/v1", ObserverExecutionTier::OwnerHostedLanSidecar),
            sample_provider("cloud", "wss://api.example.com/v1", ObserverExecutionTier::ExternalCloudApi),
        ];
        let mut locked = ProviderChainState::new(
            vec!["local".to_owned(), "lan".to_owned(), "cloud".to_owned()],
            120,
            false,
        );
        let no_quarantine = BTreeSet::new();
        assert_eq!(locked.failover(&providers, &no_quarantine, 10 * NS_PER_SEC), Some("lan"));
        assert!(!locked.calibration_rechecked);
        // Cloud escalation blocked when allow_tier_escalation_to_cloud == false.
        assert_eq!(locked.failover(&providers, &no_quarantine, 20 * NS_PER_SEC), None);
        // Anti-flap dwell holds back failback until 120s have elapsed.
        assert_eq!(locked.maybe_failback(&providers, &no_quarantine, 129 * NS_PER_SEC), None);
        assert_eq!(locked.maybe_failback(&providers, &no_quarantine, 130 * NS_PER_SEC), Some("local"));

        // Explicit opt-in permits cloud escalation.
        let mut allowed = ProviderChainState::new(
            vec!["lan".to_owned(), "cloud".to_owned()],
            120,
            true,
        );
        assert_eq!(allowed.failover(&providers, &no_quarantine, 10 * NS_PER_SEC), Some("cloud"));
        assert_eq!(allowed.maybe_failback(&providers, &no_quarantine, 130 * NS_PER_SEC), Some("lan"));
    }

    #[test]
    fn lazy_preroll_zero_idle_encodes_dedup_quiesce_decay_and_six_tuple_invalidation() -> TestResult {
        let m1 = ContentDigest::sha256(b"mask-1");
        let m2 = ContentDigest::sha256(b"mask-2");
        let extra = ContentDigest::sha256(b"extra");
        let osd = ObserverWatchContractEntry::empty_osd_ignore_digest();

        // Direct 5-invariant + gap invalidation and dedup check.
        let mut ring = PreRollFrameRing::new(4, 128, 10 * NS_PER_SEC);
        assert!(ring.push(PreRollRawSlot { production_ticket: None,
            key: sample_key(m1, extra, osd, 1),
            pts_ns: NS_PER_SEC,
            mask_epoch: 1,
            masked_downscaled_rgb: Zeroizing::new(vec![7; 16]),
            opt_out_requested: true,
            estimated_cost_micro_usd: 0,
        }));
        assert!(ring.push(PreRollRawSlot { production_ticket: None,
            key: sample_key(m2, extra, osd, 2),
            pts_ns: 2 * NS_PER_SEC,
            mask_epoch: 2,
            masked_downscaled_rgb: Zeroizing::new(vec![8; 16]),
            opt_out_requested: true,
            estimated_cost_micro_usd: 0,
        }));
        assert_eq!(ring.len(), 1);
        assert!(ring.push(PreRollRawSlot { production_ticket: None,
            key: sample_key(m2, extra, osd, 3),
            pts_ns: 20 * NS_PER_SEC,
            mask_epoch: 2,
            masked_downscaled_rgb: Zeroizing::new(vec![9; 16]),
            opt_out_requested: true,
            estimated_cost_micro_usd: 0,
        }));
        assert_eq!(ring.len(), 1);
        let drained = ring.drain_for_wake(Some(20 * NS_PER_SEC));
        assert!(drained.is_empty());

        // Zero idle encodes in MotionTriggeredBurst, paced wake drain, and 30s -> 20s -> 10s quiesce decay.
        let dir = TempDirGuard::new("preroll")?;
        let encodes = Arc::new(AtomicUsize::new(0));
        let pushes = Arc::new(AtomicUsize::new(0));
        let cfg = ObserverSiteConfig {
            providers: vec![sample_provider("lan", "wss://127.0.0.1:8443/v1", ObserverExecutionTier::OwnerHostedLanSidecar)],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![sample_contract("wc:b", "sensor:b", ObserverOperatingMode::MotionTriggeredBurst, &["lan"], false)],
        };
        let mut mgr = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(cfg),
            BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::new(AtomicUsize::new(0)),
                pushes: Arc::clone(&pushes),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: Arc::new(Mutex::new(None)),
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            stub_encoder(Arc::clone(&encodes), 32),
            None,
        )?;
        for s in 1_i128..=3 {
            let t = BASE_UNIX_NS + s * NS_PER_SEC;
            assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:b", t, 1, sample_key(m1, extra, osd, s as u64), false, 0)?));
            let _ = mgr.try_step_nonblocking(t);
        }
        assert_eq!(encodes.load(Ordering::Acquire), 0);
        assert_eq!(pushes.load(Ordering::Acquire), 0);
        assert_eq!(mgr.status_snapshot(9, false, None).cameras[0].pre_roll_len, 3);

        // Wake drains lazily at <= 2 * target_fps (500 ms interval for 1_000 mHz).
        let wake_t = BASE_UNIX_NS + 4 * NS_PER_SEC;
        assert!(mgr.submit_frame_nonblocking(sample_frame("sensor:b", wake_t, 1, sample_key(m1, extra, osd, 4), true, 0)?));
        let _ = mgr.try_step_nonblocking(wake_t);
        assert_eq!(encodes.load(Ordering::Acquire), 1);
        let _ = mgr.try_step_nonblocking(wake_t + 200 * NS_PER_MS);
        assert_eq!(encodes.load(Ordering::Acquire), 1);
        let _ = mgr.try_step_nonblocking(wake_t + 500 * NS_PER_MS);
        assert_eq!(encodes.load(Ordering::Acquire), 2);

        // Adaptive idle quiesce decay (30s -> 20s -> 10s under rapid wakes inside 60s window).
        let ctrl = CameraPriorityControl::new(false);
        let mut cam_state = CameraSessionState::new(
            sample_contract("wc:q", "sensor:q", ObserverOperatingMode::MotionTriggeredBurst, &["lan"], false),
            &[],
            &ctrl,
        );
        cam_state.record_wake(10 * NS_PER_SEC);
        assert_eq!(cam_state.effective_quiesce_secs(10 * NS_PER_SEC), 30);
        cam_state.record_wake(20 * NS_PER_SEC);
        assert_eq!(cam_state.effective_quiesce_secs(20 * NS_PER_SEC), 20);
        cam_state.record_wake(30 * NS_PER_SEC);
        assert_eq!(cam_state.effective_quiesce_secs(30 * NS_PER_SEC), 10);
        Ok(())
    }

    #[test]
    fn egress_token_bucket_decimates_oldest_preroll_and_schedule_rights_expiry() -> TestResult {
        let mut bucket = EgressTokenBucket::new(8, BASE_UNIX_NS); // 8_000 bits = 1_000 bytes capacity
        assert!(bucket.try_consume_bytes(800, BASE_UNIX_NS)); // 200 bytes remaining
        let m = ContentDigest::sha256(b"m");
        let e = ContentDigest::sha256(b"e");
        let o = ObserverWatchContractEntry::empty_osd_ignore_digest();
        let mut q = VecDeque::from([
            PreRollRawSlot { production_ticket: None, key: sample_key(m, e, o, 1), pts_ns: 1, mask_epoch: 1, masked_downscaled_rgb: Zeroizing::new(vec![1; 500]), opt_out_requested: true, estimated_cost_micro_usd: 0 },
            PreRollRawSlot { production_ticket: None, key: sample_key(m, e, o, 2), pts_ns: 2, mask_epoch: 1, masked_downscaled_rgb: Zeroizing::new(vec![2; 400]), opt_out_requested: true, estimated_cost_micro_usd: 0 },
            PreRollRawSlot { production_ticket: None, key: sample_key(m, e, o, 3), pts_ns: 3, mask_epoch: 1, masked_downscaled_rgb: Zeroizing::new(vec![3; 150]), opt_out_requested: true, estimated_cost_micro_usd: 0 },
        ]);
        let dropped = bucket.decimate_oldest_preroll(&mut q, BASE_UNIX_NS, |s| s.masked_downscaled_rgb.len() as u64);
        assert_eq!(dropped, 2);
        assert_eq!(q.front().map(|s| s.pts_ns), Some(3));

        // Overnight schedule wrap 22:00-06:00 UTC.
        let overnight = DailyScheduleWindow::parse("22:00-06:00", 0)?;
        assert!(overnight.is_active_at_unix_ns(23 * 3_600 * NS_PER_SEC));
        assert!(overnight.is_active_at_unix_ns(2 * 3_600 * NS_PER_SEC));
        assert!(!overnight.is_active_at_unix_ns(12 * 3_600 * NS_PER_SEC));

        // Rights lease expiry tears down open session with FootageRightsExpired.
        let dir = TempDirGuard::new("rights")?;
        let active_ts = 10 * 3_600 * NS_PER_SEC;
        let mut mgr_cfg = sample_contract("wc:r2", "sensor:r2", ObserverOperatingMode::ContinuousAlwaysOn, &["lan"], false);
        mgr_cfg.rights_lease_expires_at_ns = Some((active_ts + 5 * NS_PER_SEC) as u64);
        mgr_cfg.schedule = Some(DailyScheduleWindow::parse("09:00-17:00", 0)?);
        let mut mgr2 = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![sample_provider("lan", "wss://127.0.0.1:8443/v1", ObserverExecutionTier::OwnerHostedLanSidecar)],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![mgr_cfg],
            }),
            active_ts,
            Box::new(MockScriptedFactory {
                opens: Arc::new(AtomicUsize::new(0)),
                pushes: Arc::new(AtomicUsize::new(0)),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: Arc::new(Mutex::new(None)),
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 32),
            None,
        )?;
        assert!(mgr2.submit_frame_nonblocking(sample_frame("sensor:r2", active_ts, 1, sample_key(m, e, o, 1), true, 0)?));
        let _ = mgr2.try_step_nonblocking(active_ts);
        assert!(mgr2.status_snapshot(10, false, None).cameras[0].connected);
        let _ = mgr2.try_step_nonblocking(active_ts + 5 * NS_PER_SEC);
        let snap = mgr2.status_snapshot(11, false, None);
        assert!(!snap.cameras[0].connected);
        assert_eq!(snap.cameras[0].last_reset_reason.as_deref(), Some("footage_rights_expired"));
        mgr2.shutdown();
        Ok(())
    }

    #[test]
    fn manifest_reload_allows_tightening_revocation_and_refuses_widening_plus_file_perms() -> TestResult {
        let m1 = ContentDigest::sha256(b"extra-mask-1");
        let m2 = ContentDigest::sha256(b"extra-mask-2");
        let raw_json = format!(
            r#"{{
                "semantic_observers": [{{
                    "provider_id": "cloud",
                    "driver_id": "respan.span03.ws.v1",
                    "endpoint": "wss://gateway.example.com/v1/span03",
                    "model": "span-03-2026-12",
                    "tier": "external_cloud_api",
                    "secret_ref": "secret:obs:cloud",
                    "allow_provider_logging": true,
                    "deadline_ms": 8000,
                    "reasoning_budget_ms": 4000
                }}],
                "observer_budget": {{
                    "daily_cap_micro_usd": 500000,
                    "high_loss_reserve_pct": 20,
                    "per_camera_daily_caps_micro_usd": {{"sensor:cam1": 200000}},
                    "max_egress_kbps": 3000
                }},
                "watch_contracts": [{{
                    "contract_id": "wc:cam1",
                    "sensor_id": "sensor:cam1",
                    "mode": "continuous_always_on",
                    "provider_chain": ["cloud"],
                    "target_fps_millihz": 2000,
                    "schedule": {{"window": "06:00-22:00", "utc_offset_minutes": 0}},
                    "extra_mask_digests": ["{}"],
                    "rights_lease_expires_at_ns": 9000000
                }}]
            }}"#,
            m1.to_text()
        );
        let root = json_input::parse(&raw_json)?;
        let root_obj = root.object().ok_or("root must be object")?;
        let base = parse_observer_site_config_from_object(root_obj)?.ok_or("expected observer config")?;

        // Tightening and disabling are allowed live.
        let mut tighter = base.clone();
        tighter.providers[0].allow_provider_logging = false;
        tighter.providers[0].deadline_ms = 4_000;
        tighter.providers[0].revoked = true;
        tighter.budget.daily_cap_micro_usd = 250_000;
        tighter.budget.high_loss_reserve_pct = 30;
        tighter.budget.per_camera_daily_caps_micro_usd.insert("sensor:cam2".to_owned(), 50_000);
        tighter.watch_contracts[0].mode = ObserverOperatingMode::MotionTriggeredBurst;
        tighter.watch_contracts[0].schedule = Some(DailyScheduleWindow::parse("08:00-20:00", 0)?);
        tighter.watch_contracts[0].extra_mask_digests.push(m2);
        tighter.watch_contracts[0].target_fps_millihz = 1_000;
        tighter.watch_contracts[0].rights_lease_expires_at_ns = Some(8_000_000);
        assert_eq!(restart_required_observer_field(Some(&base), Some(&tighter)), None);
        assert_eq!(restart_required_observer_field(Some(&base), None), None);

        // Enabling from None and widening any axis fail closed with the owning field name.
        assert_eq!(restart_required_observer_field(None, Some(&base)), Some("semantic_observers"));
        let mut wider_cap = base.clone();
        wider_cap.budget.daily_cap_micro_usd = 600_000;
        assert_eq!(
            restart_required_observer_field(Some(&base), Some(&wider_cap)),
            Some("observer_budget.daily_cap_micro_usd")
        );
        let mut dropped_mask = base.clone();
        dropped_mask.watch_contracts[0].extra_mask_digests.clear();
        assert_eq!(
            restart_required_observer_field(Some(&base), Some(&dropped_mask)),
            Some("watch_contracts.extra_mask_digests")
        );
        let mut wider_sched = base.clone();
        wider_sched.watch_contracts[0].schedule = Some(DailyScheduleWindow::parse("05:00-22:00", 0)?);
        assert_eq!(
            restart_required_observer_field(Some(&base), Some(&wider_sched)),
            Some("watch_contracts.schedule")
        );
        let mut log_on = tighter.clone();
        log_on.providers[0].allow_provider_logging = true;
        assert_eq!(
            restart_required_observer_field(Some(&tighter), Some(&log_on)),
            Some("semantic_observers.allow_provider_logging")
        );

        // Reject inline userinfo credentials without echoing them.
        let bad_url = r#"{"semantic_observers":[{"provider_id":"p","driver_id":"d","endpoint":"https://user:pass@host.example/v1","model":"m-1","tier":"external_cloud_api","secret_ref":"secret:obs:x"}]}"#;
        let bad_root = json_input::parse(bad_url)?;
        let bad_obj = bad_root.object().ok_or("bad root")?;
        let err = parse_observer_site_config_from_object(bad_obj)
            .err()
            .ok_or("expected secret rejection")?;
        assert_logs_secret_free(&[err.to_string()]);

        // Reject permissive manifest mode (0644) and symlinks; accept 0600 and 0640.
        let dir = TempDirGuard::new("perms")?;
        let manifest_path = dir.path().join("site.json");
        fs::write(&manifest_path, "{}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;
            check_manifest_file_permissions(&manifest_path)?;
            fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o640))?;
            check_manifest_file_permissions(&manifest_path)?;
            fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;
            assert!(check_manifest_file_permissions(&manifest_path).is_err());
            fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o660))?;
            assert!(check_manifest_file_permissions(&manifest_path).is_err());
            let link_path = dir.path().join("link.json");
            symlink(&manifest_path, &link_path)?;
            assert!(check_manifest_file_permissions(&link_path).is_err());
        }
        Ok(())
    }

    #[test]
    fn adjudication_hook_clamps_deadlines_and_excludes_reasoning_tokens() -> TestResult {
        struct RecordingAdjudicator {
            seen_deadlines: Arc<Mutex<Vec<(u32, u32)>>>,
        }
        impl ObserverAdjudicationHandler for RecordingAdjudicator {
            fn adjudicate(&mut self, req: ObserverAdjudicationRequest) -> ObserverAdjudicationResult {
                if let Ok(mut guard) = self.seen_deadlines.lock() {
                    guard.push((req.deadline_ms, req.reasoning_budget_ms));
                }
                ObserverAdjudicationResult {
                    request_id: req.request_id,
                    sensor_id: req.sensor_id,
                    billable_micro_usd: 1_250,
                    billable_tokens: 400,
                    reasoning_tokens_unbilled: 50_000,
                    accepted: true,
                    error_id: None,
                }
            }
        }

        let dir = TempDirGuard::new("adj")?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let cfg = ObserverSiteConfig {
            providers: vec![sample_provider("lan", "wss://127.0.0.1:8443/v1", ObserverExecutionTier::OwnerHostedLanSidecar)],
            budget: ObserverBudgetConfig {
                daily_cap_micro_usd: 100_000,
                ..ObserverBudgetConfig::default()
            },
            watch_contracts: vec![sample_contract("wc:a", "sensor:a", ObserverOperatingMode::LocalOnly, &["lan"], true)],
        };
        let mut mgr = ObserverSessionManager::start_with_region(
            RegionId::new("region:obs-local-only")?,
            dir.path().to_path_buf(),
            Some(cfg),
            BASE_UNIX_NS,
            Box::new(DefaultObserverBackendFactory),
            Box::new(DefaultFailClosedLazyEncoder),
            Some(Box::new(RecordingAdjudicator {
                seen_deadlines: Arc::clone(&seen),
            })),
        )?;
        // LocalOnly contract spawns zero background worker threads.
        assert!(!mgr.has_background_worker());
        assert!(mgr.submit_adjudication_nonblocking(ObserverAdjudicationRequest {
            request_id: "adj:1".to_owned(),
            sensor_id: "sensor:a".to_owned(),
            deadline_ms: 99_000,
            reasoning_budget_ms: 45_000,
            estimated_cost_micro_usd: 1_500,
            high_loss: true,
            envelope_digest: ContentDigest::sha256(b"env-1"),
            payload_json: "{}".to_owned(),
        }));
        let _ = mgr.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(
            seen.lock().map(|g| g.clone()).unwrap_or_default(),
            vec![(MAX_DAEMON_OBSERVER_DEADLINE_MS, MAX_DAEMON_REASONING_BUDGET_MS)]
        );
        let events = mgr.drain_events_nonblocking();
        assert!(matches!(
            events.first(),
            Some(ObserverSupervisorEvent::AdjudicationCompleted(res)) if res.accepted && res.reasoning_tokens_unbilled == 50_000
        ));
        let snap = mgr.status_snapshot(12, false, None);
        assert_eq!(snap.daily_spend_micro_usd, 1_250);
        let bv = mgr.budget_vector();
        assert_eq!(bv.tokens, 400);
        assert_eq!(bv.model_calls, 1);
        assert_logs_secret_free(&[format!("{snap:?}")]);
        Ok(())
    }

    #[test]
    fn pass10_regressions() -> TestResult {
        let m1 = ContentDigest::sha256(b"p10-mask-1");
        let m2 = ContentDigest::sha256(b"p10-mask-2");
        let extra = ContentDigest::sha256(b"p10-extra");
        let osd = ObserverWatchContractEntry::empty_osd_ignore_digest();

        // CRIT-2 + MED-6 + HIGH-4 + HIGH-5 + HIGH-6.
        let dir = TempDirGuard::new("p10-reload")?;
        let mut lan = sample_provider(
            "lan",
            "wss://127.0.0.1:8443/v1",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        lan.allow_provider_logging = true;
        let mut cloud = sample_provider(
            "cloud",
            "wss://api.example.com/v1",
            ObserverExecutionTier::ExternalCloudApi,
        );
        cloud.allow_provider_logging = true;
        let mut wc = sample_contract(
            "wc:p10",
            "sensor:p10",
            ObserverOperatingMode::ContinuousAlwaysOn,
            &["lan", "cloud"],
            false,
        );
        wc.allow_tier_escalation_to_cloud = true;
        let base_cfg = ObserverSiteConfig {
            providers: vec![lan.clone(), cloud.clone()],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![wc],
        };
        let next_err = Arc::new(Mutex::new(None));
        let mut mgr = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(),
            Some(base_cfg.clone()),
            BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::new(AtomicUsize::new(0)),
                pushes: Arc::new(AtomicUsize::new(0)),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: Arc::clone(&next_err),
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 32),
            None,
        )?;
        assert!(mgr.install_vault_lease(
            "cloud",
            Zeroizing::new(b"secret-gen-1".to_vec()),
            1,
            BASE_UNIX_NS,
            600 * NS_PER_SEC,
        ));
        assert!(mgr.submit_frame_nonblocking(sample_frame(
            "sensor:p10",
            BASE_UNIX_NS,
            1,
            sample_key(m1, extra, osd, 1),
            true,
            0,
        )?));
        let _ = mgr.try_step_nonblocking(BASE_UNIX_NS);
        assert!(mgr.status_snapshot(1, false, None).cameras[0].connected);
        let _ = mgr.drain_events_nonblocking();

        // Flip allow_provider_logging true -> false: single deduplicated EgressPolicyChanged reset.
        let t1 = BASE_UNIX_NS + 2 * NS_PER_SEC;
        let mut tighter1 = base_cfg;
        tighter1.providers[0].allow_provider_logging = false;
        mgr.on_manifest_reloaded(Some(&tighter1), t1);
        let _ = mgr.try_step_nonblocking(t1);
        let snap1 = mgr.status_snapshot(2, false, None);
        assert!(!snap1.cameras[0].connected);
        assert_eq!(snap1.cameras[0].last_reset_reason.as_deref(), Some("egress_policy_changed"));
        assert_eq!(snap1.cameras[0].reset_count, 1);
        assert_eq!(snap1.cameras[0].mask_epoch, 2);
        let reset_events = mgr
            .drain_events_nonblocking()
            .into_iter()
            .filter(|ev| {
                matches!(
                    ev,
                    ObserverSupervisorEvent::CameraReset {
                        reason: ObserverResetReason::EgressPolicyChanged,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(reset_events, 1);

        // Fail over to cloud, then tighten allow_tier_escalation_to_cloud true -> false.
        let t2 = t1 + 2 * NS_PER_SEC;
        if let Ok(mut g) = next_err.lock() {
            *g = Some(ObserverBackendError::Transient("lan_down".to_owned()));
        }
        assert!(mgr.submit_frame_nonblocking(sample_frame(
            "sensor:p10",
            t2,
            2,
            sample_key(m1, extra, osd, 2),
            true,
            0,
        )?));
        let _ = mgr.try_step_nonblocking(t2);
        let t3 = t2 + 2 * NS_PER_SEC;
        assert!(mgr.submit_frame_nonblocking(sample_frame(
            "sensor:p10",
            t3,
            3,
            sample_key(m1, extra, osd, 3),
            true,
            0,
        )?));
        let _ = mgr.try_step_nonblocking(t3);
        let snap3 = mgr.status_snapshot(3, false, None);
        assert!(snap3.cameras[0].connected);
        assert_eq!(snap3.cameras[0].active_provider_id, "cloud");

        let t4 = t3 + 2 * NS_PER_SEC;
        let mut tighter2 = tighter1;
        tighter2.watch_contracts[0].allow_tier_escalation_to_cloud = false;
        let _ = mgr.drain_events_nonblocking();
        mgr.on_manifest_reloaded(Some(&tighter2), t4);
        let _ = mgr.try_step_nonblocking(t4);
        let snap4 = mgr.status_snapshot(4, false, None);
        assert!(!snap4.cameras[0].connected);
        assert_eq!(snap4.cameras[0].active_provider_id, "lan");
        assert_eq!(snap4.cameras[0].reset_count, 3);
        assert_eq!(snap4.cameras[0].mask_epoch, 4);

        // HIGH-4: pre-issued leases report expired; future-dated installs are rejected without shifting clock.
        let sample_lease = ObserverWorkerLease::new(Zeroizing::new(b"abc".to_vec()), 1, 100, 50);
        assert!(sample_lease.is_expired(99));
        assert!(!mgr.install_vault_lease(
            "cloud",
            Zeroizing::new(b"future".to_vec()),
            99,
            t4 + 10 * NS_PER_SEC,
            600 * NS_PER_SEC,
        ));
        assert_eq!(mgr.shared.current_clock_ns(), t4);
        assert!(!mgr.install_vault_lease(
            "unknown",
            Zeroizing::new(b"x".to_vec()),
            1,
            t4,
            600 * NS_PER_SEC,
        ));

        // HIGH-5: unknown revoke ignored; replay of revoked generation blocked; higher generation after revoke succeeds.
        mgr.on_secret_rotated_or_revoked("unknown", t4 + 99 * NS_PER_SEC);
        assert_eq!(mgr.shared.current_clock_ns(), t4);
        mgr.on_secret_rotated_or_revoked("cloud", t4);
        assert!(mgr.install_vault_lease(
            "cloud",
            Zeroizing::new(b"replay-gen-1".to_vec()),
            1,
            t4,
            600 * NS_PER_SEC,
        ));
        let _ = mgr.try_step_nonblocking(t4);
        assert!(mgr.sync_core.as_ref().is_some_and(|c| {
            !c.leases.contains_key("cloud") && c.quarantined_providers.contains("cloud")
        }));
        mgr.on_secret_rotated_or_revoked("cloud", t4);
        assert!(mgr.install_vault_lease(
            "cloud",
            Zeroizing::new(b"fresh-gen-2".to_vec()),
            2,
            t4,
            600 * NS_PER_SEC,
        ));
        let _ = mgr.try_step_nonblocking(t4);
        assert!(mgr.sync_core.as_ref().is_some_and(|c| {
            c.leases.get("cloud").map(|l| l.generation) == Some(2)
                && !c.quarantined_providers.contains("cloud")
        }));

        // HIGH-6: reloading to None zeroizes and removes both live and pending leases.
        assert!(mgr.install_vault_lease(
            "cloud",
            Zeroizing::new(b"staged-gen-3".to_vec()),
            3,
            t4,
            600 * NS_PER_SEC,
        ));
        mgr.on_manifest_reloaded(None, t4);
        let _ = mgr.try_step_nonblocking(t4);
        assert!(mgr.sync_core.as_ref().is_some_and(|c| c.leases.is_empty()));
        assert!(mgr.shared.pending_leases.lock().map(|g| g.is_empty()).unwrap_or(false));

        // CRIT-3: matches_beat rejects beats once barrier mask_epoch or shared_memory_epoch advances.
        let ctrl = CameraPriorityControl::new(false);
        let mut cam = CameraSessionState::new(
            sample_contract("wc:b3", "sensor:b3", ObserverOperatingMode::ContinuousAlwaysOn, &["lan"], false),
            &[lan.clone()],
            &ctrl,
        );
        cam.active_tuple = Some(ActiveEpochTuple {
            session_id: "obs:01".to_owned(),
            memory_epoch: 1,
            mask_epoch: 1,
            mask_binding_digest: m1,
            egress_extra_mask_digest: extra,
            osd_ignore_digest: osd,
        });
        let beat = ObserverInboundBeat {
            session_id: "obs:01".to_owned(),
            memory_epoch: 1,
            mask_binding_digest: m1,
            egress_extra_mask_digest: extra,
            osd_ignore_digest: osd,
            billable_micro_usd: 5,
            billable_tokens: 10,
            reasoning_tokens_unbilled: 20,
            receipt: None,
            source_custody: None,
        };
        assert!(cam.matches_beat(&beat));
        let _ = ctrl.barrier.bump_and_abort();
        assert!(!cam.matches_beat(&beat));

        // CRIT-4: adjudication fails closed when unconfigured, missing, revoked, or expired; per-camera spend map stays bounded.
        struct CountingAdj(Arc<AtomicUsize>);
        impl ObserverAdjudicationHandler for CountingAdj {
            fn adjudicate(&mut self, req: ObserverAdjudicationRequest) -> ObserverAdjudicationResult {
                self.0.fetch_add(1, Ordering::AcqRel);
                ObserverAdjudicationResult {
                    request_id: req.request_id,
                    sensor_id: req.sensor_id,
                    billable_micro_usd: 0,
                    billable_tokens: 0,
                    reasoning_tokens_unbilled: 0,
                    accepted: true,
                    error_id: None,
                }
            }
        }
        let adj_calls = Arc::new(AtomicUsize::new(0));
        let dir_none = TempDirGuard::new("p10-adj-none")?;
        let mut mgr_none = ObserverSessionManager::new_sync(
            dir_none.path().to_path_buf(),
            None,
            BASE_UNIX_NS,
            Box::new(DefaultObserverBackendFactory),
            Box::new(DefaultFailClosedLazyEncoder),
            Some(Box::new(CountingAdj(Arc::clone(&adj_calls)))),
        )?;
        assert!(mgr_none.submit_adjudication_nonblocking(ObserverAdjudicationRequest {
            request_id: "r1".to_owned(),
            sensor_id: "sensor:a".to_owned(),
            deadline_ms: 1_000,
            reasoning_budget_ms: 0,
            estimated_cost_micro_usd: 0,
            high_loss: false,
            envelope_digest: m1,
            payload_json: "{}".to_owned(),
        }));
        let _ = mgr_none.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(adj_calls.load(Ordering::Acquire), 0);
        let mut wc_rev = sample_contract("wc:rev", "sensor:rev", ObserverOperatingMode::LocalOnly, &["lan"], false);
        wc_rev.revoked = true;
        let mut wc_exp = sample_contract("wc:exp", "sensor:exp", ObserverOperatingMode::LocalOnly, &["lan"], false);
        wc_exp.rights_lease_expires_at_ns = Some(BASE_UNIX_NS as u64);
        let dir_adj = TempDirGuard::new("p10-adj-deny")?;
        let mut mgr_adj = ObserverSessionManager::new_sync(
            dir_adj.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![lan.clone()],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc_rev, wc_exp],
            }),
            BASE_UNIX_NS,
            Box::new(DefaultObserverBackendFactory),
            Box::new(DefaultFailClosedLazyEncoder),
            Some(Box::new(CountingAdj(Arc::clone(&adj_calls)))),
        )?;
        for sid in ["sensor:missing", "sensor:rev", "sensor:exp"] {
            assert!(mgr_adj.submit_adjudication_nonblocking(ObserverAdjudicationRequest {
                request_id: format!("req:{sid}"),
                sensor_id: sid.to_owned(),
                deadline_ms: 1_000,
                reasoning_budget_ms: 0,
                estimated_cost_micro_usd: 0,
                high_loss: false,
                envelope_digest: m1,
                payload_json: "{}".to_owned(),
            }));
        }
        let _ = mgr_adj.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(adj_calls.load(Ordering::Acquire), 0);

        let mut capped_budget = ObserverMonetaryBudget::new_at(BASE_UNIX_NS);
        let bcfg = ObserverBudgetConfig::default();
        for idx in 0..(MAX_PER_CAMERA_DAILY_CAPS + 5) {
            capped_budget.record_charge(
                &bcfg,
                BASE_UNIX_NS,
                &format!("sensor:cam-{idx}"),
                ObserverChargeKind::StreamBeat,
                10,
                0,
                0,
                0,
            );
        }
        assert_eq!(capped_budget.per_camera_daily_spend.len(), MAX_PER_CAMERA_DAILY_CAPS);
        let state_dir = dir_adj.path().join(STATE_SUBDIR);
        capped_budget.save_atomic(&state_dir)?;
        capped_budget
            .per_camera_daily_spend
            .insert("sensor:overflow".to_owned(), 1);
        assert!(capped_budget.save_atomic(&state_dir).is_err());

        // HIGH-7: unresolved baseline/current tier fails closed against cloud escalation; quarantine skipped.
        let mut unresolved = ProviderChainState::new(
            vec!["missing".to_owned(), "cloud".to_owned()],
            120,
            false,
        );
        assert_eq!(unresolved.failover(&[cloud.clone()], &BTreeSet::new(), 10), None);
        let quarantined = BTreeSet::from(["lan".to_owned()]);
        let mut qchain = ProviderChainState::new(
            vec!["local".to_owned(), "lan".to_owned()],
            120,
            false,
        );
        let local = sample_provider("local", "local://fmpk", ObserverExecutionTier::LocalPureRustFmpk);
        assert_eq!(qchain.failover(&[local, lan.clone()], &quarantined, 10), None);

        // HIGH-8: pre-roll preserves per-slot opt_out & cost and oversized wake frame is still enqueued.
        let dir_wake = TempDirGuard::new("p10-wake")?;
        let mut wc_wake = sample_contract(
            "wc:wake",
            "sensor:wake",
            ObserverOperatingMode::MotionTriggeredBurst,
            &["lan"],
            false,
        );
        wc_wake.pre_roll_max_frames = 4;
        wc_wake.pre_roll_frame_budget_bytes = 40;
        wc_wake.pre_roll_max_bytes = 40;
        let mut mgr_wake = ObserverSessionManager::new_sync(
            dir_wake.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![lan.clone()],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![wc_wake],
            }),
            BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::new(AtomicUsize::new(0)),
                pushes: Arc::new(AtomicUsize::new(0)),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: Arc::new(Mutex::new(None)),
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            Box::new(|_slot: &PreRollRawSlot| {
                Ok(ObserverEncodedPayload {
                    jpeg_bytes: Zeroizing::new(vec![0x11; 16]),
                    redacted_frame: None,
                    opt_out_requested: false,
                })
            }),
            None,
        )?;
        assert!(mgr_wake.submit_frame_nonblocking(ObserverFrameInput {
            sensor_id: SensorId::parse("sensor:wake")?,
            pts_ns: BASE_UNIX_NS + NS_PER_SEC,
            key: sample_key(m1, extra, osd, 1),
            mask_epoch: 1,
            masked_downscaled_rgb: Zeroizing::new(vec![1; 16]),
            motion_or_detection_wake: false,
            investigation_active: false,
            opt_out_requested: true,
            estimated_cost_micro_usd: 111,
        }));
        let _ = mgr_wake.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
        assert!(mgr_wake.submit_frame_nonblocking(ObserverFrameInput {
            sensor_id: SensorId::parse("sensor:wake")?,
            pts_ns: BASE_UNIX_NS + 2 * NS_PER_SEC,
            key: sample_key(m1, extra, osd, 2),
            mask_epoch: 1,
            masked_downscaled_rgb: Zeroizing::new(vec![2; 64]),
            motion_or_detection_wake: true,
            investigation_active: false,
            opt_out_requested: false,
            estimated_cost_micro_usd: 222,
        }));
        let _ = mgr_wake.try_step_nonblocking(BASE_UNIX_NS + 2 * NS_PER_SEC);
        let _ = mgr_wake.try_step_nonblocking(BASE_UNIX_NS + 3 * NS_PER_SEC);
        let wake_snap = mgr_wake.status_snapshot(20, true, None);
        assert_eq!(wake_snap.egress_audit_records.len(), 2);
        assert_eq!(wake_snap.egress_audit_records[0].cost_micro_usd, 111);
        assert!(wake_snap.egress_audit_records[0].opt_out_requested);
        assert_eq!(wake_snap.egress_audit_records[1].cost_micro_usd, 222);
        assert!(!wake_snap.egress_audit_records[1].opt_out_requested);

        // MED-2 + MED-3 + MED-4: Fatal error without fallback halts retries, bumps memory_epoch, and sanitizes error ID.
        let dir_fatal = TempDirGuard::new("p10-fatal")?;
        let fatal_opens = Arc::new(AtomicUsize::new(0));
        let fatal_err = Arc::new(Mutex::new(Some(ObserverBackendError::Fatal(
            "bad\x00\u{202E}err".to_owned(),
        ))));
        let mut mgr_fatal = ObserverSessionManager::new_sync(
            dir_fatal.path().to_path_buf(),
            Some(ObserverSiteConfig {
                providers: vec![lan],
                budget: ObserverBudgetConfig::default(),
                watch_contracts: vec![sample_contract(
                    "wc:f",
                    "sensor:f",
                    ObserverOperatingMode::ContinuousAlwaysOn,
                    &["lan"],
                    false,
                )],
            }),
            BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::clone(&fatal_opens),
                pushes: Arc::new(AtomicUsize::new(0)),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: fatal_err,
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 16),
            None,
        )?;
        assert!(mgr_fatal.submit_frame_nonblocking(sample_frame(
            "sensor:f",
            BASE_UNIX_NS,
            1,
            sample_key(m1, extra, osd, 1),
            true,
            0,
        )?));
        let _ = mgr_fatal.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(fatal_opens.load(Ordering::Acquire), 1);
        let f_snap = mgr_fatal.status_snapshot(21, false, None);
        assert_eq!(f_snap.cameras[0].last_error_id.as_deref(), Some("baderr"));
        assert_eq!(f_snap.cameras[0].memory_epoch, 2);
        assert!(mgr_fatal.submit_frame_nonblocking(sample_frame(
            "sensor:f",
            BASE_UNIX_NS + 60 * NS_PER_SEC,
            f_snap.cameras[0].mask_epoch,
            sample_key(m1, extra, osd, 2),
            true,
            0,
        )?));
        let _ = mgr_fatal.try_step_nonblocking(BASE_UNIX_NS + 60 * NS_PER_SEC);
        assert_eq!(fatal_opens.load(Ordering::Acquire), 1);
        assert_eq!(sanitize_ipc_error_id("\x00\u{200B}"), ERR_OBSERVER_EGRESS_DENIED_001);
        assert!(sanitize_ipc_error_id(&"é".repeat(100)).len() <= MAX_IPC_ERROR_ID_BYTES);

        // MED-5: duplicate PTS rejected, oversized invariant change clears prior ring, reconfigure prunes pre-gap prefix.
        let mut ring = PreRollFrameRing::new(4, 64, 20);
        let mk_slot = |mask, pts, len| PreRollRawSlot { production_ticket: None,
            key: sample_key(mask, extra, osd, pts as u64),
            pts_ns: pts,
            mask_epoch: 1,
            masked_downscaled_rgb: Zeroizing::new(vec![5; len]),
            opt_out_requested: false,
            estimated_cost_micro_usd: 0,
        };
        assert!(ring.push(mk_slot(m1, 10, 8)));
        assert!(!ring.push(mk_slot(m1, 10, 8)));
        assert_eq!(ring.len(), 1);
        assert!(!ring.push(mk_slot(m2, 11, 128)));
        assert!(ring.is_empty());
        for pts in [1, 2, 10, 11] {
            assert!(ring.push(mk_slot(m2, pts, 8)));
        }
        ring.reconfigure(4, 64, 5);
        assert_eq!(ring.len(), 2);
        let remaining: Vec<i128> = ring.drain_for_wake(None).into_iter().map(|s| s.pts_ns).collect();
        assert_eq!(remaining, vec![10, 11]);

        // MED-7: priority reset queue retains PrivacyMaskChanged under flood and preserves epoch watermark;
        // high-priority events drain ahead of saturated beat queue.
        let pctrl = CameraPriorityControl::new(false);
        let _ = pctrl.trigger_reset(ObserverResetReason::PrivacyMaskChanged, 1);
        let mut last_mem = 0_u64;
        for step in 2_i128..=22 {
            let (mem, _) = pctrl.trigger_reset(ObserverResetReason::SessionClosed, step);
            last_mem = mem;
        }
        if let Ok(guard) = pctrl.pending_resets.lock() {
            assert_eq!(guard.len(), MAX_PENDING_RESETS_PER_CAMERA);
            assert!(guard.iter().any(|(r, _, _)| *r == ObserverResetReason::PrivacyMaskChanged));
            assert_eq!(guard.iter().map(|(_, _, m)| *m).max(), Some(last_mem));
        }
        let _ = mgr_none.drain_events_nonblocking();
        if let Some(core) = mgr_none.sync_core.as_ref() {
            for seq in 0..(DEFAULT_EVENT_CHANNEL_BOUND + 5) {
                core.emit_event(ObserverSupervisorEvent::SessionOpened {
                    sensor_id: "sensor:a".to_owned(),
                    provider_id: "lan".to_owned(),
                    session_id: format!("obs:{seq}"),
                    memory_epoch: 1,
                });
            }
            core.emit_event(ObserverSupervisorEvent::CameraReset {
                sensor_id: "sensor:a".to_owned(),
                reason: ObserverResetReason::PrivacyMaskChanged,
                memory_epoch: 2,
                mask_epoch: 2,
            });
            assert!(core.dropped_event_count() >= 5);
        }
        assert!(mgr_none.dropped_event_count() >= 5);
        let drained_events = mgr_none.drain_events_nonblocking();
        assert!(matches!(
            drained_events.first(),
            Some(ObserverSupervisorEvent::CameraReset {
                reason: ObserverResetReason::PrivacyMaskChanged,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn rc14_live_factory_honestly_refuses_span03_unknown_driver_and_unloaded_fmpk() -> TestResult {
        let mut factory = LiveObserverBackendFactory::new(
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        );
        let cancel = || false;

        // 1. respan.span03.ws.v1 stays honestly capability-gated (`preview_wire_pending`).
        let span03_provider = sample_provider(
            "respan-span03",
            "wss://api.respan.ai/v1/live/sessions",
            ObserverExecutionTier::ExternalCloudApi,
        );
        let err = factory
            .open_session(&span03_provider, "sensor:front", "obs:s1", 1, None, 4_000, &cancel)
            .err()
            .ok_or("span03 must fail closed")?;
        assert_eq!(
            err,
            ObserverBackendError::Fatal(format!("{SPAN03_DRIVER_ID}:{SPAN03_WIRE_STATUS_PENDING}"))
        );

        // 2. Unknown driver fails closed with sanitized driver ID.
        let mut unknown = sample_provider(
            "custom-bad",
            "https://127.0.0.1:8443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        unknown.driver_id = "vendor.unknown.v9".to_owned();
        let err = factory
            .open_session(&unknown, "sensor:front", "obs:s2", 1, None, 4_000, &cancel)
            .err()
            .ok_or("unknown driver must fail closed")?;
        assert_eq!(
            err,
            ObserverBackendError::Fatal("unsupported_observer_driver:vendor.unknown.v9".to_owned())
        );

        // 3. local.fmpk.v1 without a verified loaded model fails closed (never downloads weights).
        let mut local = sample_provider(
            "local-fmpk",
            "local://fmpk",
            ObserverExecutionTier::LocalPureRustFmpk,
        );
        local.driver_id = LOCAL_FMPK_DRIVER_ID.to_owned();
        local.secret_ref = None;
        let err = factory
            .open_session(&local, "sensor:front", "obs:s3", 1, None, 4_000, &cancel)
            .err()
            .ok_or("unloaded local.fmpk.v1 must fail closed")?;
        assert_eq!(
            err,
            ObserverBackendError::Fatal("local_fmpk_model_not_loaded".to_owned())
        );
        local.tier = ObserverExecutionTier::ExternalCloudApi;
        let err = factory
            .open_session(&local, "sensor:front", "obs:stale", 1, None, 4_000, &cancel)
            .err()
            .ok_or("a stale local driver and cloud tier must fail before loading a model")?;
        assert_eq!(
            err,
            ObserverBackendError::Fatal(ERR_OBSERVER_EGRESS_DENIED_001.to_owned())
        );

        // 4. External cloud provider without vault secret lease fails closed with LeaseExpired.
        let mut cloud_openai = sample_provider(
            "cloud-openai",
            "https://api.openai.com/v1/chat/completions",
            ObserverExecutionTier::ExternalCloudApi,
        );
        cloud_openai.driver_id = OPENAI_COMPAT_DRIVER_ID.to_owned();
        cloud_openai.model = "gpt-4.1-mini-2025-04-14".to_owned();
        cloud_openai.is_respan_gateway = false;
        let err = factory
            .open_session(&cloud_openai, "sensor:front", "obs:s4", 1, None, 4_000, &cancel)
            .err()
            .ok_or("cloud provider without lease must fail closed")?;
        assert_eq!(err, ObserverBackendError::LeaseExpired);
        Ok(())
    }

    #[test]
    fn rc14_live_lazy_encoder_redacts_via_egress_media_gate_and_rejects_stale_mask_binding()
    -> TestResult {
        let sensor = SensorId::parse("sensor:porch")?;
        let mask_policy = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 16, 16]])?;
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: mask_policy.digest(),
            policy: mask_policy,
            generation: 1,
        }));
        let fw_policy = EgressFirewallPolicy::default();
        let registry = LiveCameraRedactionRegistry::new();
        let mut encoder = LiveObserverLazyEncoder::new(registry.clone());

        let slot = PreRollRawSlot { production_ticket: None,
            key: PreRollSlotKey {
                mask_binding_digest: binding.digest(),
                egress_extra_mask_digest: fw_policy.egress_extra_mask_digest(),
                osd_ignore_digest: fw_policy.osd_ignore_digest(),
                source_dims: (64, 64),
                stream_generation: 1,
                source_frame_sequence: 1,
                source_frame_digest: ContentDigest::sha256(b"rc14-frame-1"),
            },
            pts_ns: BASE_UNIX_NS,
            mask_epoch: 1,
            masked_downscaled_rgb: Zeroizing::new(vec![0x64; 64 * 64 * 3]),
            opt_out_requested: true,
            estimated_cost_micro_usd: 0,
        };

        // 1. Sensor-less encode fails closed.
        assert_eq!(
            encoder.encode(&slot).unwrap_err(),
            "observer_sensor_id_required_for_redaction"
        );
        // 2. Unregistered sensor fails closed with ERR-OBSERVER-MASK-REQUIRED-001.
        assert_eq!(
            encoder.encode_for_sensor(sensor.as_str(), &slot).unwrap_err(),
            ERR_OBSERVER_MASK_REQUIRED_001
        );

        // 3. Registered retained mask policy produces genuine metadata-free JPEG RedactedEgressFrame.
        registry.set_binding(
            sensor.as_str(),
            LiveCameraRedactionBinding::new(binding.clone(), fw_policy.clone()),
        );
        let encoded = encoder.encode_for_sensor(sensor.as_str(), &slot)?;
        assert!(encoded.encoded_byte_len() > 32);
        let frame = encoded
            .redacted_frame
            .as_ref()
            .ok_or("LiveObserverLazyEncoder must attach RedactedEgressFrame")?;
        assert_eq!(frame.receipt().mask_binding_digest, binding.digest());
        assert_eq!(frame.mask_epoch(), 1);
        assert!(encoded.jpeg_bytes.starts_with(&[0xFF, 0xD8]));

        // 4. Stale mask_binding_digest fails closed immediately.
        let mut stale_slot = PreRollRawSlot {
            production_ticket: None, key: slot.key, pts_ns: slot.pts_ns, mask_epoch: slot.mask_epoch,
            masked_downscaled_rgb: slot.masked_downscaled_rgb.clone(),
            opt_out_requested: slot.opt_out_requested, estimated_cost_micro_usd: slot.estimated_cost_micro_usd,
        };
        stale_slot.key.mask_binding_digest = ContentDigest::sha256(b"superseded-mask");
        assert_eq!(
            encoder
                .encode_for_sensor(sensor.as_str(), &stale_slot)
                .unwrap_err(),
            "observer_mask_binding_mismatch"
        );

        // 5. Privacy refusal blocks redaction fail-closed.
        registry.mark_privacy_refusal(sensor.as_str());
        assert!(encoder.encode_for_sensor(sensor.as_str(), &slot).is_err());
        Ok(())
    }

    fn read_http_request_bounded(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut header_end = None;
        let mut content_len = 0_usize;
        loop {
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_len
            {
                break;
            }
            if buf.len() > 512 * 1024 {
                return Err("http request exceeded test cap".to_owned());
            }
        }
        Ok(buf)
    }

    #[test]
    fn rc14_live_systemone_and_openai_compat_loopback_http_mask_reset_and_budget_cap()
    -> TestResult {
        let dir = TempDirGuard::new("rc14-live-http")?;
        let sensor = SensorId::parse("sensor:driveway")?;
        let mask_v1 = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 16, 16]])?;
        let binding_v1 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: mask_v1.digest(),
            policy: mask_v1,
            generation: 1,
        }));
        let mask_v2 = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 24, 24]])?;
        let binding_v2 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: mask_v2.digest(),
            policy: mask_v2,
            generation: 2,
        }));
        let fw_policy = EgressFirewallPolicy::default();

        // Loopback HTTP server handling both SystemOne (/v1/eval) and OpenAI-compat (/v1/chat/completions).
        // Call #1 (SystemOne): valid beat response with q_activity=yes.
        // Call #2 (OpenAI-compat): prompt-injection attempt injecting undeclared action key -> must be rejected fail-closed!
        // Call #3 (OpenAI-compat): valid schema-compliant beat response.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(move || -> Result<Vec<String>, String> {
                let mut seen_paths = Vec::new();
                for call_idx in 0_usize..3 {
                    let (mut conn, _) = listener.accept().map_err(|e| e.to_string())?;
                    let req_bytes = read_http_request_bounded(&mut conn)?;
                    let req_text = String::from_utf8_lossy(&req_bytes);
                    let first_line = req_text.lines().next().unwrap_or_default().to_owned();
                    seen_paths.push(first_line.clone());
                    let body = match call_idx {
                        0 => {
                            // SystemOne response with valid q_activity answer.
                            r#"{"model":"vision-lan-2026","answers":{"q_activity":{"type":"noul","yes":0.9,"no":0.1}},"usage":{"input_tokens":512,"output_tokens":32,"reasoning_tokens":128,"latency_ms":19}}"#.to_owned()
                        }
                        1 => {
                            // Adversarial prompt-injection output attempting undeclared key / effect escalation.
                            r#"{"model":"qwen-vl-2026","choices":[{"message":{"content":"{\"answers\":{\"q_activity\":{\"type\":\"noul\",\"yes\":0.9,\"no\":0.1},\"TRIGGER_ALARM\":{\"type\":\"noul\",\"yes\":1.0,\"no\":0.0}}}"}}],"usage":{"prompt_tokens":400,"completion_tokens":40}}"#.to_owned()
                        }
                        _ => {
                            // Clean OpenAI-compat structured response.
                            r#"{"model":"qwen-vl-2026","choices":[{"message":{"content":"{\"answers\":{\"q_activity\":{\"type\":\"noul\",\"yes\":0.85,\"no\":0.15}}}"}}],"usage":{"prompt_tokens":420,"completion_tokens":24}}"#.to_owned()
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    conn.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
                    conn.flush().map_err(|e| e.to_string())?;
                }
                Ok(seen_paths)
            });

            // Part A: SystemOne LAN vision driver through ObserverSessionManager::start_live.
            let mut lan_sys = sample_provider(
                "lan-sysone",
                &format!("http://{addr}/v1/eval"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
            );
            lan_sys.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
            lan_sys.model = "vision-lan-2026".to_owned();
            lan_sys.is_respan_gateway = false;
            lan_sys.secret_ref = None;

            let mut wc = sample_contract(
                "wc:live-sysone",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-sysone"],
                false,
            );
            wc.pre_roll_max_frames = 4;
            wc.pre_roll_frame_budget_bytes = 64 * 64 * 3;
            wc.pre_roll_max_bytes = 4 * 64 * 64 * 3;
            wc.osd_ignore_digest = fw_policy.osd_ignore_digest();

            let site_cfg = ObserverSiteConfig {
                providers: vec![lan_sys],
                budget: ObserverBudgetConfig {
                    session_cap_micro_usd: 1_000,
                    daily_cap_micro_usd: 10_000,
                    monthly_cap_micro_usd: 100_000,
                    ..ObserverBudgetConfig::default()
                },
                watch_contracts: vec![wc],
            };

            let live_cfg = LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                .with_rate_card("lan-sysone", RateCard::FreeLocal)
                .with_insecure_loopback_sidecar(true);
            let mut mgr = ObserverSessionManager::start_live(
                None,
                dir.path().to_path_buf(),
                Some(site_cfg),
                BASE_UNIX_NS,
                live_cfg,
            )?;

            let mut bindings = BTreeMap::new();
            bindings.insert(sensor.clone(), binding_v1.clone());
            mgr.on_privacy_bindings_resolved(&bindings, BASE_UNIX_NS);

            let key_v1 = PreRollSlotKey {
                mask_binding_digest: binding_v1.digest(),
                egress_extra_mask_digest: fw_policy.egress_extra_mask_digest(),
                osd_ignore_digest: fw_policy.osd_ignore_digest(),
                source_dims: (64, 64),
                stream_generation: 1,
                source_frame_sequence: 41,
                source_frame_digest: ContentDigest::sha256(b"sysone-frame-1"),
            };
            assert!(mgr.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key: key_v1,
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(vec![0x55; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 100,
            }));
            // The source waited before worker admission; completion lag includes that wait.
            let _ = mgr.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            let _ = mgr.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            let events = mgr.drain_events_nonblocking();
            let beat_ev = events.iter().find_map(|ev| match ev {
                ObserverSupervisorEvent::BeatAccepted { beat, .. } => Some(beat),
                _ => None,
            });
            let beat = beat_ev.ok_or("expected live SystemOne BeatAccepted event")?;
            assert_eq!(beat.memory_epoch, 1);
            assert_eq!(beat.reasoning_tokens_unbilled, 128);
            assert!(mgr.retained_beat_is_current(sensor.as_str(), beat, BASE_UNIX_NS + NS_PER_SEC));
            let mut missing_receipt = beat.clone();
            missing_receipt.receipt = None;
            assert!(!mgr.retained_beat_is_current(sensor.as_str(), &missing_receipt, BASE_UNIX_NS + NS_PER_SEC));
            let receipt = beat.receipt.as_ref().ok_or("expected ObserverBeatReceipt")?;
            assert_eq!(receipt.provenance, ProvenanceClass::VendorClaimed);
            assert_eq!(receipt.clock_basis, ClockBasis::HostMonotonic);
            assert_eq!(receipt.capture.earliest, TimestampNs(BASE_UNIX_NS));
            assert!(receipt.answered_monotonic_ns.0 >= BASE_UNIX_NS + NS_PER_SEC);
            assert!(receipt.observation_lag_ns >= NS_PER_SEC as u64);
            assert_eq!(receipt.source_media_pts_ns, None);
            assert_eq!(receipt.beat_seq, 1);
            assert_eq!(receipt.frame_anchor_start, 41);
            assert_eq!(receipt.frame_anchor_end, 41);
            let retained = fss_reference::observer_cognition::retained::RetainedObserverBeatMetadata::from_receipt(receipt)?;
            assert_eq!(retained.receipt_digest(), receipt.receipt_digest());
            assert_eq!(
                receipt.plane_locks,
                fss_core::semantic_observer::ObserverPlaneLocks::all_locked(),
                "observer must carry zero effect authority"
            );

            // Mid-stream privacy mask change bumps memory_epoch & tears down session.
            bindings.insert(sensor.clone(), binding_v2.clone());
            mgr.on_privacy_bindings_resolved(&bindings, BASE_UNIX_NS + 2 * NS_PER_SEC);
            assert!(!mgr.retained_beat_is_current(sensor.as_str(), beat, BASE_UNIX_NS + 2 * NS_PER_SEC));
            let _ = mgr.try_step_nonblocking(BASE_UNIX_NS + 2 * NS_PER_SEC);
            let snap_after_mask = mgr.status_snapshot(1, false, None);
            assert!(snap_after_mask.cameras[0].memory_epoch >= 2);
            assert!(snap_after_mask.cameras[0].mask_epoch >= 2);
            assert!(snap_after_mask.cameras[0].session_id.is_none());

            // Budget cap exhaustion halts egress before overspending.
            let key_v2 = PreRollSlotKey {
                mask_binding_digest: binding_v2.digest(),
                egress_extra_mask_digest: fw_policy.egress_extra_mask_digest(),
                osd_ignore_digest: fw_policy.osd_ignore_digest(),
                source_dims: (64, 64),
                stream_generation: 1,
                source_frame_sequence: 42,
                source_frame_digest: ContentDigest::sha256(b"sysone-frame-budget"),
            };
            assert!(mgr.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS + 3 * NS_PER_SEC,
                key: key_v2,
                mask_epoch: snap_after_mask.cameras[0].mask_epoch,
                masked_downscaled_rgb: Zeroizing::new(vec![0x33; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 10_000,
            }));
            let _ = mgr.try_step_nonblocking(BASE_UNIX_NS + 3 * NS_PER_SEC);
            let snap_budget = mgr.status_snapshot(2, false, None);
            assert_eq!(snap_budget.cameras[0].frames_sent, 1);

            // Part B: OpenAI-compat LAN driver — call #2 rejects prompt-injection undeclared key,
            // call #3 succeeds cleanly with VendorClaimed + zero effect authority.
            let dir_oai = TempDirGuard::new("rc14-live-oai")?;
            let mut lan_oai = sample_provider(
                "lan-oai",
                &format!("http://{addr}/v1/chat/completions"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
            );
            lan_oai.driver_id = OPENAI_COMPAT_DRIVER_ID.to_owned();
            lan_oai.model = "qwen-vl-2026".to_owned();
            lan_oai.is_respan_gateway = false;
            lan_oai.secret_ref = None;

            let mut wc_oai = sample_contract(
                "wc:live-oai",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-oai"],
                false,
            );
            wc_oai.pre_roll_max_frames = 4;
            wc_oai.pre_roll_frame_budget_bytes = 64 * 64 * 3;
            wc_oai.pre_roll_max_bytes = 4 * 64 * 64 * 3;
            wc_oai.osd_ignore_digest = fw_policy.osd_ignore_digest();

            let mut mgr_oai = ObserverSessionManager::start_live(
                None,
                dir_oai.path().to_path_buf(),
                Some(ObserverSiteConfig {
                    providers: vec![lan_oai],
                    budget: ObserverBudgetConfig::default(),
                    watch_contracts: vec![wc_oai],
                }),
                BASE_UNIX_NS,
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_rate_card("lan-oai", RateCard::FreeLocal)
                    .with_insecure_loopback_sidecar(true),
            )?;
            let mut b1 = BTreeMap::new();
            b1.insert(sensor.clone(), binding_v1.clone());
            mgr_oai.on_privacy_bindings_resolved(&b1, BASE_UNIX_NS);

            // Call #2 triggers adversarial undeclared key rejection -> zero beat accepted.
            assert!(mgr_oai.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key: key_v1,
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(vec![0x44; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));
            let _ = mgr_oai.try_step_nonblocking(BASE_UNIX_NS);
            let ev_inj = mgr_oai.drain_events_nonblocking();
            assert!(
                !ev_inj
                    .iter()
                    .any(|e| matches!(e, ObserverSupervisorEvent::BeatAccepted { .. })),
                "prompt-injection response with undeclared key must be rejected fail-closed"
            );

            // Call #3 on a fresh manager succeeds cleanly.
            let dir_oai_ok = TempDirGuard::new("rc14-live-oai-ok")?;
            let mut lan_oai_ok = sample_provider(
                "lan-oai-ok",
                &format!("http://{addr}/v1/chat/completions"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
            );
            lan_oai_ok.driver_id = OPENAI_COMPAT_DRIVER_ID.to_owned();
            lan_oai_ok.model = "qwen-vl-2026".to_owned();
            lan_oai_ok.is_respan_gateway = false;
            lan_oai_ok.secret_ref = None;
            let mut wc_oai_ok = sample_contract(
                "wc:live-oai-ok",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-oai-ok"],
                false,
            );
            wc_oai_ok.pre_roll_max_frames = 4;
            wc_oai_ok.pre_roll_frame_budget_bytes = 64 * 64 * 3;
            wc_oai_ok.pre_roll_max_bytes = 4 * 64 * 64 * 3;
            wc_oai_ok.osd_ignore_digest = fw_policy.osd_ignore_digest();

            let mut mgr_oai_ok = ObserverSessionManager::start_live(
                None,
                dir_oai_ok.path().to_path_buf(),
                Some(ObserverSiteConfig {
                    providers: vec![lan_oai_ok],
                    budget: ObserverBudgetConfig::default(),
                    watch_contracts: vec![wc_oai_ok],
                }),
                BASE_UNIX_NS,
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_rate_card("lan-oai-ok", RateCard::FreeLocal)
                    .with_insecure_loopback_sidecar(true),
            )?;
            mgr_oai_ok.on_privacy_bindings_resolved(&b1, BASE_UNIX_NS);
            assert!(mgr_oai_ok.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key: key_v1,
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(vec![0x77; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));
            let _ = mgr_oai_ok.try_step_nonblocking(BASE_UNIX_NS);
            let _ = mgr_oai_ok.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            let ev_ok = mgr_oai_ok.drain_events_nonblocking();
            assert!(
                ev_ok
                    .iter()
                    .any(|e| matches!(e, ObserverSupervisorEvent::BeatAccepted { .. })),
                "valid OpenAI-compat loopback response must emit BeatAccepted"
            );

            let seen_paths = server.join().map_err(|_| "loopback server panicked")??;
            assert_eq!(seen_paths.len(), 3);
            assert!(seen_paths[0].starts_with("POST /v1/eval "));
            assert!(seen_paths[1].starts_with("POST /v1/chat/completions "));
            assert!(seen_paths[2].starts_with("POST /v1/chat/completions "));
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn rc14_daemon_supervisor_wires_live_observer_factory_not_unconditional_stub() -> TestResult {
        let dir = TempDirGuard::new("rc14-sup-live")?;
        let root = crate::telemetry::escape_json(&dir.path().to_string_lossy());
        let mut manifest = crate::SiteManifest::parse_json(&format!(
            r#"{{
                "schema":"fss.site_manifest.v1",
                "site_id":"site-rc14-live",
                "deployment_root":"{root}",
                "ring_cap_bytes":67108864,
                "soft_watermark_pct":75,
                "hard_watermark_pct":95,
                "pack_target_bytes":65536,
                "scrub_budget_bytes_per_tick":1048576,
                "retain_hot_ns":86400000000000,
                "cameras":[{{
                    "sensor_id":"sensor:a",
                    "adapter":"synthetic",
                    "endpoint":"synthetic://a",
                    "zone_id":"entry",
                    "zones":["entry"],
                    "dimensions":[32,32],
                    "failure_domains":["power:a"],
                    "ring_max_frames":64,
                    "ring_max_bytes":32768,
                    "gop_frames":1
                }}]
            }}"#
        ))?;
        let mut lan_sys = sample_provider(
            "lan-sysone",
            "https://127.0.0.1:9443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        lan_sys.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
        lan_sys.model = "vision-lan-2026".to_owned();
        lan_sys.is_respan_gateway = false;
        lan_sys.secret_ref = None;
        let sensor_id = manifest.cameras[0].sensor_id.as_str().to_owned();
        manifest.semantic_observer = Some(ObserverSiteConfig {
            providers: vec![lan_sys],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![sample_contract(
                "wc:sup-live",
                &sensor_id,
                ObserverOperatingMode::MotionTriggeredBurst,
                &["lan-sysone"],
                false,
            )],
        });
        let mut start_cfg = crate::DaemonStartConfig::new(manifest);
        start_cfg.root_override = Some(dir.path().to_path_buf());
        start_cfg.started_at_ns = BASE_UNIX_NS;
        let supervisor = crate::DaemonSupervisor::start(start_cfg)?;
        assert!(
            supervisor.observer_manager.live_redaction_registry().is_some(),
            "DaemonSupervisor::start must wire ObserverSessionManager::start_live"
        );
        let _ = supervisor.shutdown_graceful()?;
        Ok(())
    }

    #[test]
    fn rc14_live_anthropic_and_gemini_loopback_http_plus_gemini_query_key_refusal() -> TestResult {
        let sensor = SensorId::parse("sensor:sidegate")?;
        let mask_policy = PrivacyMaskPolicy::new(sensor.clone(), [64, 64], &[[0, 0, 16, 16]])?;
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: mask_policy.digest(),
            policy: mask_policy,
            generation: 1,
        }));
        let fw_policy = EgressFirewallPolicy::default();
        let key = PreRollSlotKey {
            mask_binding_digest: binding.digest(),
            egress_extra_mask_digest: fw_policy.egress_extra_mask_digest(),
            osd_ignore_digest: fw_policy.osd_ignore_digest(),
            source_dims: (64, 64),
            stream_generation: 1,
            source_frame_sequence: 17,
            source_frame_digest: ContentDigest::sha256(b"anth-gem-frame-1"),
        };

        // Verify Gemini ?key= URL secret is refused fail-closed inside LiveObserverBackendFactory.
        let mut factory = LiveObserverBackendFactory::new(
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                .with_insecure_loopback_sidecar(true),
        );
        let mut bad_gem = sample_provider(
            "bad-gem",
            "http://127.0.0.1:18080/v1beta/models/gemini-2.5-flash-001:generateContent?key=SECRET123",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        bad_gem.driver_id = GEMINI_DRIVER_ID.to_owned();
        bad_gem.model = "gemini-2.5-flash-001".to_owned();
        bad_gem.is_respan_gateway = false;
        bad_gem.secret_ref = None;
        let bad_err = factory
            .open_session(&bad_gem, sensor.as_str(), "obs:bad-gem", 1, None, 4_000, &|| false)
            .err()
            .ok_or("gemini ?key= URL must fail closed")?;
        assert!(matches!(bad_err, ObserverBackendError::Fatal(_)));

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(move || -> Result<Vec<String>, String> {
                let mut seen = Vec::new();
                for call_idx in 0_usize..2 {
                    let (mut conn, _) = listener.accept().map_err(|e| e.to_string())?;
                    let req = read_http_request_bounded(&mut conn)?;
                    let first = String::from_utf8_lossy(&req)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    seen.push(first);
                    let body = if call_idx == 0 {
                        r#"{"id":"msg_01","type":"message","role":"assistant","model":"claude-sonnet-4-20250514","content":[{"type":"tool_use","id":"tu_1","name":"fss_observer_answers","input":{"answers":{"q_activity":{"type":"noul","yes":0.9,"no":0.1}}}}],"usage":{"input_tokens":310,"output_tokens":28}}"#
                    } else {
                        r#"{"modelVersion":"gemini-2.5-flash-001","candidates":[{"content":{"parts":[{"text":"{\"answers\":{\"q_activity\":{\"type\":\"noul\",\"yes\":0.8,\"no\":0.2}}}"}]}}],"usageMetadata":{"promptTokenCount":250,"candidatesTokenCount":20,"thoughtsTokenCount":777}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    conn.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
                    conn.flush().map_err(|e| e.to_string())?;
                }
                Ok(seen)
            });

            // 1. Anthropic loopback HTTP via ObserverSessionManager::start_live
            let dir_anth = TempDirGuard::new("rc14-live-anth")?;
            let mut anth = sample_provider(
                "lan-anth",
                &format!("http://{addr}/v1/messages"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
            );
            anth.driver_id = ANTHROPIC_DRIVER_ID.to_owned();
            anth.model = "claude-sonnet-4-20250514".to_owned();
            anth.is_respan_gateway = false;
            anth.secret_ref = None;
            let mut wc_a = sample_contract(
                "wc:live-anth",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-anth"],
                false,
            );
            wc_a.pre_roll_max_frames = 4;
            wc_a.pre_roll_frame_budget_bytes = 64 * 64 * 3;
            wc_a.pre_roll_max_bytes = 4 * 64 * 64 * 3;
            wc_a.osd_ignore_digest = fw_policy.osd_ignore_digest();

            let mut mgr_a = ObserverSessionManager::start_live(
                None,
                dir_anth.path().to_path_buf(),
                Some(ObserverSiteConfig {
                    providers: vec![anth],
                    budget: ObserverBudgetConfig::default(),
                    watch_contracts: vec![wc_a],
                }),
                BASE_UNIX_NS,
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_rate_card("lan-anth", RateCard::FreeLocal)
                    .with_insecure_loopback_sidecar(true),
            )?;
            let mut bmap = BTreeMap::new();
            bmap.insert(sensor.clone(), binding.clone());
            mgr_a.on_privacy_bindings_resolved(&bmap, BASE_UNIX_NS);
            assert!(mgr_a.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key,
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(vec![0x50; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));
            let _ = mgr_a.try_step_nonblocking(BASE_UNIX_NS);
            let _ = mgr_a.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            let ev_a = mgr_a.drain_events_nonblocking();
            assert!(ev_a
                .iter()
                .any(|e| matches!(e, ObserverSupervisorEvent::BeatAccepted { .. })));

            // 2. Gemini loopback HTTP via ObserverSessionManager::start_live (verifying unbilled thoughtsTokenCount)
            let dir_gem = TempDirGuard::new("rc14-live-gem")?;
            let mut gem = sample_provider(
                "lan-gem",
                &format!("http://{addr}/v1beta/models/gemini-2.5-flash-001:generateContent"),
                ObserverExecutionTier::OwnerHostedLanSidecar,
            );
            gem.driver_id = GEMINI_DRIVER_ID.to_owned();
            gem.model = "gemini-2.5-flash-001".to_owned();
            gem.is_respan_gateway = false;
            gem.secret_ref = None;
            let mut wc_g = sample_contract(
                "wc:live-gem",
                sensor.as_str(),
                ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-gem"],
                false,
            );
            wc_g.pre_roll_max_frames = 4;
            wc_g.pre_roll_frame_budget_bytes = 64 * 64 * 3;
            wc_g.pre_roll_max_bytes = 4 * 64 * 64 * 3;
            wc_g.osd_ignore_digest = fw_policy.osd_ignore_digest();

            let mut mgr_g = ObserverSessionManager::start_live(
                None,
                dir_gem.path().to_path_buf(),
                Some(ObserverSiteConfig {
                    providers: vec![gem],
                    budget: ObserverBudgetConfig::default(),
                    watch_contracts: vec![wc_g],
                }),
                BASE_UNIX_NS,
                LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                    .with_rate_card("lan-gem", RateCard::FreeLocal)
                    .with_insecure_loopback_sidecar(true),
            )?;
            mgr_g.on_privacy_bindings_resolved(&bmap, BASE_UNIX_NS);
            assert!(mgr_g.submit_frame_nonblocking(ObserverFrameInput {
                sensor_id: sensor.clone(),
                pts_ns: BASE_UNIX_NS,
                key,
                mask_epoch: 1,
                masked_downscaled_rgb: Zeroizing::new(vec![0x60; 64 * 64 * 3]),
                motion_or_detection_wake: true,
                investigation_active: false,
                opt_out_requested: true,
                estimated_cost_micro_usd: 0,
            }));
            let _ = mgr_g.try_step_nonblocking(BASE_UNIX_NS);
            let _ = mgr_g.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            let ev_g = mgr_g.drain_events_nonblocking();
            let gem_beat = ev_g.iter().find_map(|e| match e {
                ObserverSupervisorEvent::BeatAccepted { beat, .. } => Some(beat),
                _ => None,
            });
            let gem_beat = gem_beat.ok_or("expected live Gemini BeatAccepted")?;
            assert_eq!(gem_beat.reasoning_tokens_unbilled, 777);

            let seen = server.join().map_err(|_| "server panicked")??;
            assert!(seen[0].starts_with("POST /v1/messages "));
            assert!(seen[1].starts_with("POST /v1beta/models/gemini-2.5-flash-001:generateContent "));

            // 3. Gemini Live WS endpoint with ?key= query credential fails closed without echoing canary.
            let canary = "GEMINI_LIVE_KEY_CANARY_987654";
            let mut bad_gem_live = sample_provider(
                "lan-gem-live-bad",
                &format!("wss://generativelanguage.googleapis.com/ws/Bidi?key={canary}"),
                ObserverExecutionTier::ExternalCloudApi,
            );
            bad_gem_live.driver_id = GEMINI_LIVE_DRIVER_ID.to_owned();
            let mut factory = LiveObserverBackendFactory::new(LiveObserverBackendConfig::for_clock(
                BASE_UNIX_NS,
            ));
            let err = match factory.open_session(
                &bad_gem_live,
                sensor.as_str(),
                "sess:bad-gem-live",
                1,
                None,
                5_000,
                &|| false,
            ) {
                Ok(_) => return Err("expected Gemini Live ?key= endpoint rejection".into()),
                Err(err) => err,
            };
            let expected = reject_gemini_url_api_key(&bad_gem_live.endpoint)
                .err()
                .ok_or("the endpoint contains a forbidden query credential")?;
            assert_eq!(err, map_transport_error(expected));
            let err_text = format!("{err:?}");
            assert!(
                !err_text.contains(canary),
                "canary leaked in error: {err_text}"
            );
            Ok(())
        })?;
        Ok(())
    }
    #[test]
    fn rc25_unpriced_remote_and_missing_local_model_refuse_before_pixels() -> TestResult {
        let dir = TempDirGuard::new("rc25-admission")?;
        let mut remote = sample_provider(
            "lan-unpriced", "https://127.0.0.1:9443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        remote.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
        let config = ObserverSiteConfig {
            providers: vec![remote.clone()],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![sample_contract(
                "wc:admission", "sensor:a", ObserverOperatingMode::ContinuousAlwaysOn,
                &["lan-unpriced"], false,
            )],
        };
        let mut manager = ObserverSessionManager::start_live(
            None, dir.path().to_path_buf(), Some(config), BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        assert_eq!(manager.frame_admission("sensor:a", BASE_UNIX_NS).err(), Some("observer_remote_price_missing"));
        manager.record_frame_admission_refusal("sensor:a", "observer_remote_price_missing");
        manager.record_frame_admission_refusal("sensor:a", "observer_remote_price_missing");
        let events = manager.drain_events_nonblocking();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], ObserverSupervisorEvent::FrameRefused {
            error_id: "observer_remote_price_missing", ..
        }));
        assert_eq!(manager.status_snapshot(1, false, None).total_frames_sent, 0);
        let explicit = LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
            .with_rate_card("lan-unpriced", RateCard::PerFrame {
                micro_usd_per_frame: 27, min_billable_session_secs: 0,
            });
        assert_eq!(explicit.frame_cost_for(&remote, BASE_UNIX_NS), Ok(27));
        let free = LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
            .with_rate_card("lan-unpriced", RateCard::FreeLocal);
        assert_eq!(free.frame_cost_for(&remote, BASE_UNIX_NS), Ok(0));
        remote.tier = ObserverExecutionTier::ExternalCloudApi;
        assert_eq!(free.frame_cost_for(&remote, BASE_UNIX_NS), Err("observer_cloud_price_required"));

        let mut local = sample_provider(
            "local-fmpk", "local://fmpk", ObserverExecutionTier::LocalPureRustFmpk,
        );
        local.driver_id = LOCAL_FMPK_DRIVER_ID.to_owned();
        let config = ObserverSiteConfig {
            providers: vec![local],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![sample_contract(
                "wc:local", "sensor:a", ObserverOperatingMode::LocalOnly,
                &["local-fmpk"], false,
            )],
        };
        let manager = ObserverSessionManager::start_live(
            None, dir.path().to_path_buf(), Some(config), BASE_UNIX_NS,
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS),
        )?;
        assert_eq!(manager.frame_admission("sensor:a", BASE_UNIX_NS).err(), Some("local_fmpk_model_not_loaded"));
        Ok(())
    }

    #[test]
    fn rc25_local_only_runs_local_without_network_budget_or_remote_failover() -> TestResult {
        let dir = TempDirGuard::new("rc25-local-only")?;
        let mut local = sample_provider(
            "local-fmpk", "local://fmpk", ObserverExecutionTier::LocalPureRustFmpk,
        );
        local.driver_id = LOCAL_FMPK_DRIVER_ID.to_owned();
        let remote = sample_provider(
            "lan", "https://127.0.0.1:9443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        let mut contract = sample_contract(
            "wc:local", "sensor:a", ObserverOperatingMode::LocalOnly,
            &["lan", "local-fmpk"], false,
        );
        contract.allow_tier_escalation_to_cloud = true;
        let config = ObserverSiteConfig {
            providers: vec![remote, local],
            budget: ObserverBudgetConfig { session_cap_micro_usd: 1, ..ObserverBudgetConfig::default() },
            watch_contracts: vec![contract],
        };
        let opens = Arc::new(AtomicUsize::new(0));
        let pushes = Arc::new(AtomicUsize::new(0));
        let next_error = Arc::new(Mutex::new(None));
        let mut manager = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(), Some(config), BASE_UNIX_NS,
            Box::new(MockScriptedFactory {
                opens: Arc::clone(&opens),
                pushes: Arc::clone(&pushes),
                closes: Arc::new(Mutex::new(Vec::new())),
                next_push_err: Arc::clone(&next_error),
                seen_lease_nonempty: Arc::new(AtomicBool::new(false)),
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 64),
            None,
        )?;
        {
            let core = manager.sync_core.as_mut().ok_or("sync core missing")?;
            core.budget.session_spend_micro_usd = 1;
            assert_eq!(core.cameras["sensor:a"].chain.provider_ids, vec!["local-fmpk"]);
        }
        let key = sample_key(
            ContentDigest::sha256(b"mask"), ContentDigest::sha256(b"extra"),
            ContentDigest::sha256(b"osd"), 1,
        );
        assert!(manager.submit_frame_nonblocking(sample_frame("sensor:a", BASE_UNIX_NS, 1, key, true, 999)?));
        let _ = manager.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(pushes.load(Ordering::Acquire), 1);
        let status = manager.status_snapshot(1, true, None);
        assert_eq!(status.total_frames_sent, 0);
        assert_eq!(status.total_bytes_sent, 0);
        assert_eq!(status.cameras[0].frames_admitted, 1);
        assert_eq!(status.cameras[0].frames_sent, 0);
        assert_eq!(manager.budget_vector().network_bytes, 0);
        assert!(status.egress_audit_records.is_empty());
        *next_error.lock().map_err(|_| "error mutex poisoned")? =
            Some(ObserverBackendError::Fatal("local-model-failed".to_owned()));
        assert!(manager.submit_frame_nonblocking(sample_frame(
            "sensor:a", BASE_UNIX_NS + 2 * NS_PER_SEC, 1, key, true, 0,
        )?));
        let _ = manager.try_step_nonblocking(BASE_UNIX_NS + 2 * NS_PER_SEC);
        let _ = manager.try_step_nonblocking(BASE_UNIX_NS + 3 * NS_PER_SEC);
        assert_eq!(opens.load(Ordering::Acquire), 1, "LocalOnly must never open the remote fallback");
        Ok(())
    }

    fn source_custody_beat_fixture() -> Result<
        (ObserverInboundBeat, crate::storage::SourceCustodyTestOwner),
        Box<dyn std::error::Error>,
    > {
        use fss_core::semantic_observer::{ObserverPlaneLocks, ProviderRetentionClass};

        let (token, owner) = crate::storage::source_custody_test_token()?;
        let receipt = ObserverBeatReceipt {
            session_id: "obs:source-custody".to_owned(),
            memory_epoch: 1,
            question_epoch: 1,
            beat_seq: 1,
            sensor_id: SensorId::parse("sensor:source-custody")?,
            frame_anchor_start: 17,
            frame_anchor_end: 17,
            source_frame_digest: ContentDigest::sha256(b"retained-source-custody"),
            redaction_receipt_digest: ContentDigest::sha256(b"redaction-source-custody"),
            mask_binding_digest: ContentDigest::sha256(b"mask-source-custody"),
            egress_extra_mask_digest: ContentDigest::sha256(b"extra-source-custody"),
            osd_ignore_digest: ContentDigest::sha256(b"osd-source-custody"),
            question_contract_digest: ContentDigest::sha256(b"question-source-custody"),
            lineage: ObserverLineage {
                tier: ObserverExecutionTier::OwnerHostedLanSidecar,
                provider_id: "custody-lan".to_owned(),
                requested_model: "fixture-model-v1".to_owned(),
                resolved_model: "fixture-model-v1".to_owned(),
                model_family: "fixture-family".to_owned(),
                backbone_family: "fixture-backbone".to_owned(),
                training_lineage: "fixture-training".to_owned(),
                preprocess_id: "fixture-preprocess".to_owned(),
                license_id: "fixture-terms".to_owned(),
                license_approved: true,
                commercial_use_allowed: true,
                terms_digest: ContentDigest::sha256(b"fixture-terms"),
                unpinned_lab_alias: false,
            },
            provenance: ProvenanceClass::VendorClaimed,
            knowledge_state: fss_core::KnowledgeState::Estimated,
            stateful_memory_active: false,
            frames_in_memory_epoch: 1,
            capture: CaptureInterval::new(TimestampNs(BASE_UNIX_NS), TimestampNs(BASE_UNIX_NS))?,
            clock_basis: ClockBasis::HostMonotonic,
            source_media_pts_ns: None,
            capture_monotonic_ns: TimestampNs(BASE_UNIX_NS),
            answered_monotonic_ns: TimestampNs(BASE_UNIX_NS + 10),
            observation_lag_ns: 10,
            reasoning_budget_ms: None,
            provider_latency_ms: None,
            provider_log_id: None,
            provider_logging_opt_out_requested: true,
            provider_cache_opt_out_requested: true,
            provider_retention_contract: ProviderRetentionClass::OwnerLanNoThirdParty,
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: None,
            answers: Vec::new(),
            transcript_capsule_digest: None,
            plane_locks: ObserverPlaneLocks::all_locked(),
        };
        receipt.validate()?;
        let custody = ObserverResultCustody {
            token,
            sensor_id: receipt.sensor_id.clone(),
            key: PreRollSlotKey {
                mask_binding_digest: receipt.mask_binding_digest,
                egress_extra_mask_digest: receipt.egress_extra_mask_digest,
                osd_ignore_digest: receipt.osd_ignore_digest,
                source_dims: (32, 32),
                stream_generation: 1,
                source_frame_sequence: receipt.frame_anchor_start,
                source_frame_digest: receipt.source_frame_digest,
            },
            captured_at_ns: receipt.capture_monotonic_ns.0,
        };
        let mut beat = receipt_to_inbound_beat(receipt);
        beat.source_custody = Some(custody);
        Ok((beat, owner))
    }

    struct PendingCustodySession {
        session_id: String,
        beats: VecDeque<ObserverInboundBeat>,
    }

    impl ObserverBackendSession for PendingCustodySession {
        fn session_id(&self) -> &str {
            &self.session_id
        }

        fn abort_handle(&self) -> Option<TcpStream> {
            None
        }

        fn push_encoded(
            &mut self,
            _slot: &PreRollRawSlot,
            _payload: ObserverEncodedPayload,
            _barrier: &MaskEpochBarrier,
            _expected_epoch: u64,
            _deadline_ms: u32,
        ) -> Result<u64, ObserverBackendError> {
            Err(ObserverBackendError::Fatal("fixture_unexpected_frame".to_owned()))
        }

        fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
            Ok(self.beats.pop_front())
        }

        fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {
            self.beats.clear();
        }
    }

    fn manager_with_pending_custody(
        root: &Path,
        beat: ObserverInboundBeat,
    ) -> Result<ObserverSessionManager, Box<dyn std::error::Error>> {
        let receipt = beat.receipt.as_ref().ok_or("fixture receipt missing")?;
        let sensor = receipt.sensor_id.as_str().to_owned();
        let mut provider = sample_provider(
            "custody-lan", "https://127.0.0.1:9443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        provider.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
        provider.model = "fixture-model-v1".to_owned();
        let mut contract = sample_contract(
            "wc:source-custody", &sensor, ObserverOperatingMode::ContinuousAlwaysOn,
            &["custody-lan"], false,
        );
        contract.rights_lease_expires_at_ns =
            Some((BASE_UNIX_NS + 60 * NS_PER_SEC) as u64);
        let config = ObserverSiteConfig {
            providers: vec![provider],
            budget: ObserverBudgetConfig::default(),
            watch_contracts: vec![contract],
        };
        let mut manager = ObserverSessionManager::new_sync(
            root.to_path_buf(), Some(config), BASE_UNIX_NS,
            Box::new(DefaultObserverBackendFactory), Box::new(DefaultFailClosedLazyEncoder), None,
        )?;
        assert!(manager.bind_source_cancellation(Arc::new(AtomicBool::new(false))));
        manager.last_mask_bindings.insert(sensor.clone(), beat.mask_binding_digest);
        let core = manager.sync_core.as_mut().ok_or("fixture sync core missing")?;
        let camera = core.cameras.get_mut(&sensor).ok_or("fixture camera missing")?;
        let active = ActiveEpochTuple {
            session_id: beat.session_id.clone(),
            memory_epoch: beat.memory_epoch,
            mask_epoch: camera.barrier.load_epoch(),
            mask_binding_digest: beat.mask_binding_digest,
            egress_extra_mask_digest: beat.egress_extra_mask_digest,
            osd_ignore_digest: beat.osd_ignore_digest,
        };
        camera.active_tuple = Some(active.clone());
        camera.session_open.store(true, Ordering::Release);
        *camera.retained_anchor.lock().map_err(|_| "fixture anchor poisoned")? =
            Some(RetainedBeatAnchor {
                active,
                provider_id: "custody-lan".to_owned(),
                lease_expires_at_ns: None,
            });
        camera.session = Some(Box::new(PendingCustodySession {
            session_id: beat.session_id.clone(),
            beats: VecDeque::from([beat]),
        }));
        Ok(manager)
    }

    #[test]
    fn source_deletion_rejects_a_successful_result_waiting_in_backend_queue() -> TestResult {
        let (beat, owner) = source_custody_beat_fixture()?;
        let sensor = beat.receipt.as_ref().ok_or("receipt")?.sensor_id.as_str().to_owned();
        let dir = TempDirGuard::new("custody-backend-pending")?;
        let mut manager = manager_with_pending_custody(dir.path(), beat.clone())?;
        assert!(manager.retained_beat_is_current(&sensor, &beat, BASE_UNIX_NS));
        owner.invalidate();
        assert!(!beat.source_custody_is_current(true));
        let core = manager.sync_core.as_mut().ok_or("sync core")?;
        assert_eq!(core.poll_camera_beats(&sensor, BASE_UNIX_NS), 1);
        assert_eq!(core.cameras[&sensor].beats_received, 0);
        assert_eq!(core.cameras[&sensor].beats_dropped_stale, 1);
        let events = manager.drain_events_nonblocking();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], ObserverSupervisorEvent::StaleBeatDropped { .. }));
        assert!(!manager.retained_beat_is_current(&sensor, &beat, BASE_UNIX_NS));
        Ok(())
    }

    #[test]
    fn source_deletion_after_worker_acceptance_is_rechecked_at_drain_and_consumption() -> TestResult {
        let (beat, owner) = source_custody_beat_fixture()?;
        let receipt = beat.receipt.as_ref().ok_or("receipt")?;
        let original_digest = receipt.receipt_digest();
        let sensor = receipt.sensor_id.as_str().to_owned();
        let dir = TempDirGuard::new("custody-manager-pending")?;
        let mut manager = manager_with_pending_custody(dir.path(), beat.clone())?;
        assert!(manager.retained_beat_is_current(&sensor, &beat, BASE_UNIX_NS));
        let core = manager.sync_core.as_mut().ok_or("sync core")?;
        assert_eq!(core.poll_camera_beats(&sensor, BASE_UNIX_NS), 1);
        assert_eq!(core.cameras[&sensor].beats_received, 1);
        owner.invalidate();
        assert!(!manager.retained_beat_is_current(&sensor, &beat, BASE_UNIX_NS));
        let events = manager.drain_events_nonblocking();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], ObserverSupervisorEvent::StaleBeatDropped { .. }));
        // The process fence never changes the original canonical receipt or its commitment.
        assert_eq!(beat.receipt.as_ref().ok_or("receipt")?.receipt_digest(), original_digest);
        assert_eq!(manager.dropped_event_count(), 0, "refusal must stay explicit");
        // A consumer that already held an accepted envelope must recheck its live
        // token and retain a scoped gap, without serializing process-local custody.
        let context = crate::observer_retention::ObserverRetentionContext {
            site_id: "site:source-custody",
            daemon_id: "daemon:source-custody",
            evidence_basis: fss_projection_store::ProjectionAnchor::genesis(
                &fss_core::LedgerAnchor::genesis("site:source-custody"),
                fss_projection_store::HistoryChainMode::V2MerkleEpoch,
            )?,
            recorded_at_ns: TimestampNs(BASE_UNIX_NS + 10),
        };
        let mut retention = crate::observer_retention::ObserverRetentionState::default();
        retention.retain_drain_checked(
            &context,
            vec![ObserverSupervisorEvent::BeatAccepted {
                sensor_id: sensor.clone(), beat: beat.clone(),
            }],
            0,
            |sensor, beat| manager.retained_beat_is_current(sensor, beat, BASE_UNIX_NS),
        );
        let mut scoped_gap = false;
        assert!(retention.flush_one(|records| {
            scoped_gap = records.len() == 1 && matches!(
                &records[0].event,
                fss_reference::observer_cognition::retained::RetainedObserverEventKind::Gap {
                    sensor_id: Some(id), reason, dropped_count: 1,
                } if id.as_str() == sensor && reason == "observer_beat_currentness_refused"
            );
            Ok::<(), ()>(())
        }));
        assert!(scoped_gap);
        Ok(())
    }

    #[test]
    fn production_results_require_exact_source_custody_while_raw_fixtures_stay_explicit()
    -> TestResult {
        for mutation in ["missing", "digest", "sequence", "capture", "sensor"] {
            let (mut beat, _owner) = source_custody_beat_fixture()?;
            let sensor = beat.receipt.as_ref().ok_or("receipt")?.sensor_id.as_str().to_owned();
            let dir = TempDirGuard::new("custody-exact-source")?;
            // Construct the active session from the original source before mutating the result.
            let mut manager = manager_with_pending_custody(dir.path(), beat.clone())?;
            match mutation {
                "missing" => beat.source_custody = None,
                "digest" => {
                    beat.receipt.as_mut().ok_or("receipt")?.source_frame_digest =
                        ContentDigest::sha256(b"unrelated-source");
                }
                "sequence" => {
                    let receipt = beat.receipt.as_mut().ok_or("receipt")?;
                    receipt.frame_anchor_start += 1;
                    receipt.frame_anchor_end += 1;
                }
                "capture" => {
                    let receipt = beat.receipt.as_mut().ok_or("receipt")?;
                    receipt.capture_monotonic_ns.0 += 1;
                    receipt.observation_lag_ns -= 1;
                }
                _ => {
                    beat.receipt.as_mut().ok_or("receipt")?.sensor_id =
                        SensorId::parse("sensor:unrelated")?;
                }
            }
            beat.receipt.as_ref().ok_or("receipt")?.validate()?;
            assert!(!beat.source_custody_is_current(true), "{mutation}");
            assert!(!manager.retained_beat_is_current(&sensor, &beat, BASE_UNIX_NS), "{mutation}");
            let core = manager.sync_core.as_mut().ok_or("sync core")?;
            core.cameras.get_mut(&sensor).ok_or("camera")?.session =
                Some(Box::new(PendingCustodySession {
                    session_id: beat.session_id.clone(),
                    beats: VecDeque::from([beat.clone()]),
                }));
            assert_eq!(core.poll_camera_beats(&sensor, BASE_UNIX_NS), 1);
            let events = manager.drain_events_nonblocking();
            assert_eq!(events.len(), 1);
            assert!(matches!(&events[0], ObserverSupervisorEvent::StaleBeatDropped { .. }), "{mutation}");
            if mutation == "missing" {
                assert!(beat.source_custody_is_current(false),
                    "only an explicitly nonproduction raw fixture may omit custody");
            }
        }
        Ok(())
    }

    #[test]
    fn rc26_event_drain_reserves_normal_capacity_and_shutdown_drains_tail() -> TestResult {
        let dir = TempDirGuard::new("rc26-fair-drain")?;
        let mut manager = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(), None, BASE_UNIX_NS,
            Box::new(DefaultObserverBackendFactory), Box::new(DefaultFailClosedLazyEncoder), None,
        )?;
        let core = manager.sync_core.as_ref().ok_or("sync core missing")?;
        for _ in 0..MAX_OBSERVER_EVENTS_PER_TICK {
            core.emit_event(ObserverSupervisorEvent::FrameRefused {
                sensor_id: "sensor:a".to_owned(), error_id: "observer_test_gap",
                memory_epoch: 1, mask_epoch: 1,
            });
        }
        for sequence in 0..16 {
            core.emit_event(ObserverSupervisorEvent::SessionOpened {
                sensor_id: "sensor:a".to_owned(), provider_id: "local".to_owned(),
                session_id: format!("obs:{sequence}"), memory_epoch: 1,
            });
        }
        let drained = manager.drain_events_nonblocking();
        assert_eq!(drained.len(), MAX_OBSERVER_EVENTS_PER_TICK);
        assert_eq!(drained.iter().filter(|event| matches!(event, ObserverSupervisorEvent::SessionOpened { .. })).count(), 8);
        assert_eq!(manager.dropped_event_count(), 0);
        let tail = manager.shutdown_and_drain();
        assert_eq!(tail.len(), 16);
        assert!(manager.drain_events_nonblocking().is_empty());
        assert_eq!(manager.dropped_event_count(), 0);
        Ok(())
    }

    fn priced_lan_config(cost: u64) -> ObserverSiteConfig {
        let mut provider = sample_provider(
            "priced-lan", "https://127.0.0.1:9443/v1/eval",
            ObserverExecutionTier::OwnerHostedLanSidecar,
        );
        provider.driver_id = SYSTEMONE_LAN_DRIVER_ID.to_owned();
        provider.pricing = Some(ObserverProviderPricing {
            pricing_id: "owner-2026-12".to_owned(),
            valid_from_ns: BASE_UNIX_NS as u64,
            valid_until_ns: (BASE_UNIX_NS + 60 * NS_PER_SEC) as u64,
            rate_card: RateCard::PerFrame {
                micro_usd_per_frame: cost,
                min_billable_session_secs: 0,
            },
        });
        let mut watch = sample_contract(
            "wc:priced-lan", "sensor:a", ObserverOperatingMode::ContinuousAlwaysOn,
            &["priced-lan"], false,
        );
        watch.rights_lease_expires_at_ns = Some((BASE_UNIX_NS + 60 * NS_PER_SEC) as u64);
        ObserverSiteConfig {
            providers: vec![provider],
            budget: ObserverBudgetConfig {
                session_cap_micro_usd: cost,
                daily_cap_micro_usd: cost,
                monthly_cap_micro_usd: cost,
                high_loss_reserve_pct: 0,
                ..ObserverBudgetConfig::default()
            },
            watch_contracts: vec![watch],
        }
    }

    #[test]
    fn manifest_pricing_populates_live_admission_with_exact_expiring_bounds() -> TestResult {
        let config = priced_lan_config(27);
        config.validate()?;
        let provider = &config.providers[0];
        let absent = LiveObserverBackendConfig::for_clock(BASE_UNIX_NS);
        assert_eq!(absent.frame_cost_for(provider, BASE_UNIX_NS), Err("observer_remote_price_missing"));
        let live = absent.with_manifest_pricing(Some(&config));
        assert_eq!(live.frame_cost_for(provider, BASE_UNIX_NS), Ok(27));
        assert_eq!(
            live.frame_cost_for(provider, BASE_UNIX_NS - 1),
            Err("observer_price_not_yet_valid"),
        );
        assert_eq!(
            live.frame_cost_for(provider, BASE_UNIX_NS + 60 * NS_PER_SEC),
            Err("observer_price_expired"),
        );
        let conflicting = live.clone().with_rate_card("priced-lan", RateCard::FreeLocal);
        assert_eq!(
            conflicting.frame_cost_for(provider, BASE_UNIX_NS),
            Err("observer_remote_price_binding_mismatch"),
        );
        let mut free = config.clone();
        free.providers[0].pricing.as_mut().ok_or("price")?.rate_card = RateCard::FreeLocal;
        assert_eq!(
            LiveObserverBackendConfig::for_clock(BASE_UNIX_NS)
                .with_manifest_pricing(Some(&free))
                .frame_cost_for(&free.providers[0], BASE_UNIX_NS),
            Ok(0),
        );
        let mut factory = LiveObserverBackendFactory::new(live);
        assert_eq!(factory.frame_cost_bound(provider)?, Some(27));
        factory.advance_clock(BASE_UNIX_NS + 60 * NS_PER_SEC);
        assert!(matches!(
            factory.frame_cost_bound(provider),
            Err(ObserverBackendError::Fatal(reason)) if reason == "observer_price_expired",
        ));
        Ok(())
    }

    #[test]
    fn ordinary_startup_loads_declared_lan_pricing_under_existing_scoped_authority() -> TestResult {
        let dir = TempDirGuard::new("observer-price-startup")?;
        let mut manifest = crate::SiteManifest::parse_json(r#"{
            "schema":"fss.site_manifest.v1", "site_id":"observer-price-startup",
            "cameras":[{
                "sensor_id":"sensor:a", "adapter":"synthetic", "endpoint":"synthetic://a",
                "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:a"]
            }]
        }"#)?;
        manifest.deployment_root = dir.path().to_path_buf();
        manifest.semantic_observer = Some(priced_lan_config(27));
        let mut start = crate::DaemonStartConfig::new(manifest);
        start.started_at_ns = BASE_UNIX_NS;
        start.enable_ipc = false;
        let supervisor = crate::DaemonSupervisor::start(start)?;
        let configured = supervisor.manifest.semantic_observer.as_ref().ok_or("config")?;
        let live = supervisor.observer_manager.live_backend_config.as_ref().ok_or("live factory")?;
        assert_eq!(live.frame_cost_for(&configured.providers[0], BASE_UNIX_NS), Ok(27));
        let cx = supervisor.regions.observer_cx();
        cx.require_grant_for(fss_core::RuntimeGrant::ReadMedia, "sensor:a")?;
        cx.require_grant_for(
            fss_core::RuntimeGrant::ModelInfer, "https://127.0.0.1:9443/v1/eval",
        )?;
        assert!(cx.require_grant_for(
            fss_core::RuntimeGrant::ModelInfer, "https://cloud.example/v1/eval",
        ).is_err());
        assert!(cx.require_grant_for(fss_core::RuntimeGrant::ReadMedia, "sensor:unleased").is_err());
        assert_eq!(supervisor.observer_manager.status_snapshot(1, false, None).total_frames_sent, 0);
        supervisor.shutdown_graceful()?;
        Ok(())
    }

    struct PricingAttemptFactory {
        state_dir: PathBuf,
        cost: u64,
        attempts: Arc<AtomicUsize>,
        seen_durable_debit: Arc<AtomicU64>,
        lose_response: bool,
    }

    struct PricingAttemptSession {
        session_id: String,
        state_dir: PathBuf,
        attempts: Arc<AtomicUsize>,
        seen_durable_debit: Arc<AtomicU64>,
        lose_response: bool,
    }

    impl ObserverBackendFactory for PricingAttemptFactory {
        fn frame_cost_bound(
            &self, _provider: &ObserverProviderEntry,
        ) -> Result<Option<u64>, ObserverBackendError> {
            Ok(Some(self.cost))
        }

        fn open_session(
            &mut self, _provider: &ObserverProviderEntry, _sensor_id: &str,
            session_id: &str, _memory_epoch: u64, _lease: Option<&ObserverWorkerLease>,
            _deadline_ms: u32, _cancel: &dyn Fn() -> bool,
        ) -> Result<Box<dyn ObserverBackendSession>, ObserverBackendError> {
            Ok(Box::new(PricingAttemptSession {
                session_id: session_id.to_owned(),
                state_dir: self.state_dir.clone(),
                attempts: Arc::clone(&self.attempts),
                seen_durable_debit: Arc::clone(&self.seen_durable_debit),
                lose_response: self.lose_response,
            }))
        }
    }

    impl ObserverBackendSession for PricingAttemptSession {
        fn session_id(&self) -> &str { &self.session_id }
        fn abort_handle(&self) -> Option<TcpStream> { None }

        fn push_encoded(
            &mut self, _slot: &PreRollRawSlot, mut payload: ObserverEncodedPayload,
            barrier: &MaskEpochBarrier, expected_epoch: u64, _deadline_ms: u32,
        ) -> Result<u64, ObserverBackendError> {
            if barrier.load_epoch() != expected_epoch {
                return Err(ObserverBackendError::StaleMaskEpoch);
            }
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let persisted = read_persisted_budget_file(&self.state_dir.join(OBSERVER_BUDGET_FILENAME))
                .map_err(|_| ObserverBackendError::Fatal("test_budget_read_failed".to_owned()))?
                .ok_or_else(|| ObserverBackendError::Fatal("test_missing_reservation".to_owned()))?;
            self.seen_durable_debit.store(persisted.daily_spend_micro_usd, Ordering::Release);
            let bytes = payload.encoded_byte_len() as u64;
            payload.zeroize_payload();
            if self.lose_response {
                // The effect may have happened; an absent response cannot refund its maximum.
                Err(ObserverBackendError::Transient("test_response_lost".to_owned()))
            } else {
                Ok(bytes)
            }
        }

        fn poll_beat(&mut self) -> Result<Option<ObserverInboundBeat>, ObserverBackendError> {
            Ok(None)
        }
        fn close_graceful(&mut self, _reason: ObserverResetReason, _drain_ms: u64) {}
    }

    #[test]
    fn paid_request_is_reserved_before_send_and_ambiguous_failure_cannot_refund_on_restart() -> TestResult {
        for lose_response in [false, true] {
            let dir = TempDirGuard::new("observer-paid-reservation")?;
            let state_dir = dir.path().join(STATE_SUBDIR);
            let attempts = Arc::new(AtomicUsize::new(0));
            let durable = Arc::new(AtomicU64::new(0));
            let config = priced_lan_config(27);
            let factory = || Box::new(PricingAttemptFactory {
                state_dir: state_dir.clone(), cost: 27,
                attempts: Arc::clone(&attempts), seen_durable_debit: Arc::clone(&durable),
                lose_response,
            }) as Box<dyn ObserverBackendFactory>;
            let mut manager = ObserverSessionManager::new_sync(
                dir.path().to_path_buf(), Some(config.clone()), BASE_UNIX_NS,
                factory(), stub_encoder(Arc::new(AtomicUsize::new(0)), 32), None,
            )?;
            let key = sample_key(
                ContentDigest::sha256(b"price-mask"), ContentDigest::sha256(b"price-extra"),
                ContentDigest::sha256(b"price-osd"), 1,
            );
            assert!(manager.submit_frame_nonblocking(sample_frame(
                "sensor:a", BASE_UNIX_NS, 1, key, true, 1,
            )?));
            let _ = manager.try_step_nonblocking(BASE_UNIX_NS);
            assert_eq!(attempts.load(Ordering::Acquire), 1);
            assert_eq!(durable.load(Ordering::Acquire), 27, "debit must precede the backend boundary");
            let status = manager.status_snapshot(1, false, None);
            assert_eq!(status.daily_spend_micro_usd, 27, "success must not debit the bound twice");
            assert_eq!(status.total_frames_sent, if lose_response { 0 } else { 1 });
            manager.shutdown();
            drop(manager);

            let restored = ObserverMonetaryBudget::load_or_init(&state_dir, BASE_UNIX_NS + NS_PER_SEC)?;
            assert_eq!(restored.daily_spend_micro_usd, 27);
            let mut restarted = ObserverSessionManager::new_sync(
                dir.path().to_path_buf(), Some(config), BASE_UNIX_NS + NS_PER_SEC,
                factory(), stub_encoder(Arc::new(AtomicUsize::new(0)), 32), None,
            )?;
            assert!(restarted.submit_frame_nonblocking(sample_frame(
                "sensor:a", BASE_UNIX_NS + NS_PER_SEC, 1, key, true, 1,
            )?));
            let _ = restarted.try_step_nonblocking(BASE_UNIX_NS + NS_PER_SEC);
            assert_eq!(attempts.load(Ordering::Acquire), 1, "a lost response cannot mint retry budget");
            restarted.shutdown();
        }
        Ok(())
    }

    #[test]
    fn paid_request_refuses_backend_when_budget_reservation_cannot_be_persisted() -> TestResult {
        let dir = TempDirGuard::new("observer-price-disk-failure")?;
        let state_dir = dir.path().join(STATE_SUBDIR);
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut manager = ObserverSessionManager::new_sync(
            dir.path().to_path_buf(), Some(priced_lan_config(27)), BASE_UNIX_NS,
            Box::new(PricingAttemptFactory {
                state_dir: state_dir.clone(), cost: 27, attempts: Arc::clone(&attempts),
                seen_durable_debit: Arc::new(AtomicU64::new(0)), lose_response: false,
            }),
            stub_encoder(Arc::new(AtomicUsize::new(0)), 32), None,
        )?;
        fs::create_dir_all(&state_dir)?;
        fs::create_dir(state_dir.join(OBSERVER_BUDGET_FILENAME))?;
        let key = sample_key(
            ContentDigest::sha256(b"price-mask"), ContentDigest::sha256(b"price-extra"),
            ContentDigest::sha256(b"price-osd"), 1,
        );
        assert!(manager.submit_frame_nonblocking(sample_frame(
            "sensor:a", BASE_UNIX_NS, 1, key, true, 0,
        )?));
        let _ = manager.try_step_nonblocking(BASE_UNIX_NS);
        assert_eq!(attempts.load(Ordering::Acquire), 0);
        assert_eq!(
            manager.status_snapshot(1, false, None).cameras[0].last_error_id.as_deref(),
            Some("observer_budget_reservation_failed"),
        );
        manager.shutdown();
        Ok(())
    }

}
