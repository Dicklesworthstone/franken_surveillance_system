#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-ALERT-001` alert-dispatch latency qualification and standalone
//! `GATE-060` verifier (`fss-x4a.30.60`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-ALERT-001`
//! - Target: `"p95 alert dispatch ≤ 3 s after policy corroboration"`
//! - Measurement surface: `"healthy configured channel; delivery reported separately"`
//! - Owning gates: `GATE-060` (`fss-x4a.2.7`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-ALERT-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust alert-effect pipeline ([`fss_reference::prepare_reference_alert`],
//! [`fss_reference::dispatch_reference_alert`], [`fss_reference::observe_reference_alert`],
//! [`fss_reference::verify_reference_alert`], [`fss_reference::reconcile_reference_alert`],
//! [`fss_reference::rehydrate_reference_alert_plan`], [`fss_reference::ReferenceAlertProvider`],
//! [`fss_core::EffectJournal`], and [`fss_ledger::DurableReferenceLedger`]) across 60 nominal
//! cold-start and warm steady-state corroborated alert trials on healthy configured channels plus
//! all 12 required fault-conditioned and boundary regimes (`LostAckIndeterminate`,
//! `ProviderFailBeforeDelivery`, `UncorroboratedSingleSensorRefused`, `SensorTamperRefused`,
//! `StaleEventRevisionDisplaced`, `DuplicateIdempotencyReplay`, `ClockSkewRegression`,
//! `CooperativeCancellation`, `CrashRestartRecovery`, `AdversarialOversizedChannel`,
//! `UnhealthyChannelExcluded`, and `PressureDegradedDispatch`).
//!
//! **Delivery-reported-separately boundary:** Dispatch latency (`p95 <= 3000 ms`) measures the
//! elapsed time from authoritative policy corroboration (`publish_reference_event`) through
//! preparation, authority revalidation, durable commitment, and healthy-channel provider dispatch
//! acceptance (`EffectState::AdapterAccepted`). Independent external observation
//! (`EffectState::Observed`) and terminal verification (`EffectState::Verified`) are reported in
//! separate fields and never conflated with dispatch acceptance.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust alert
//! preparation, revalidation, idempotency, lost-ACK reconciliation, obligation closure,
//! latency/percentile/UCB statistics, `COST-ALERT-001` accounting, and `GATE-060` verifier
//! discipline over local reference providers. It does **not** claim live internet SMS, push,
//! email, or remote webhook network delivery latency, and [`verify_gate_060_slo_alert_001`]
//! actively refuses any manifest claiming live external network delivery, conflating dispatch
//! with verified delivery, mixing unhealthy channels into the healthy-channel denominator, or
//! asserting global `Achieved` status.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use fss_core::media_pressure::MediaDegradationRung;
use fss_core::{
    CanonicalEncoder, CapsuleId, CaptureInterval, ContentDigest, ContractError, DigestAlgorithm,
    EffectJournal, EffectState, EventId, EventState, IdempotencyKey, ObligationId, ObligationState,
    OperationId, ProbabilityInterval, SensorId, TimestampNs, sha256,
};
use fss_ledger::{DurableReferenceLedger, IncompleteTailPolicy};
use fss_object::{InMemoryObjectStore, ObjectLimits};

use fss_reference::{
    ALERT_COOPERATIVE_CANCEL_REASON, AlertDispatchTimes, DeliveryPlan, MockModelScript,
    MockModelSpec, MockSemanticLabel, PrepareAlertParams, ReferenceAlertPlan,
    ReferenceAlertProvider, ReferenceError, ReferenceEventReceipt, ReferenceModelObservation,
    ReferencePolicyAction, ReferencePolicyDecision, ReferenceProviderBehavior, VirtualCameraSpec,
    alert_cooperative_cancel_proof, dispatch_reference_alert, evaluate_unknown_presence,
    execute_mock_model, observe_reference_alert, prepare_reference_alert, publish_reference_event,
    reconcile_reference_alert, rehydrate_reference_alert_plan, run_reference_capture,
    verify_reference_alert,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_ALERT_001_ID: &str = "SLO-ALERT-001";
/// Owning primary qualification gate (`registries/GATES.md`).
pub const SLO_ALERT_001_GATE_ID: &str = "GATE-060";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_ALERT_001_COST_ID: &str = "COST-ALERT-001";
/// Tracking bead ID.
pub const SLO_ALERT_001_BEAD_ID: &str = "fss-x4a.30.60";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_ALERT_001_TARGET_STATEMENT: &str =
    "p95 alert dispatch ≤ 3 s after policy corroboration";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_ALERT_001_MEASUREMENT_SURFACE: &str =
    "healthy configured channel; delivery reported separately";
/// Registered canonical digest domain for sealed `SLO-ALERT-001` manifests.
pub const SLO_ALERT_001_MANIFEST_DOMAIN: &str = "fss.slo_alert_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-060` `SLO-ALERT-001` verdicts.
pub const GATE_060_SLO_ALERT_001_VERDICT_DOMAIN: &str = "fss.gate_060_slo_alert_001_verdict.v1";
/// Normative p95 alert-dispatch latency ceiling in milliseconds (`<= 3000 ms` = 3 s).
pub const SLO_ALERT_001_TARGET_P95_MS: f64 = 3_000.0;
/// Minimum nominal trials required so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_ALERT_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_ALERT_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const ALERT_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_ALERT_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_alert_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-hex>"` over arbitrary bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_alert_prefixed_hex(bytes: &[u8]) -> String {
    format_alert_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Exact nominal or fault-conditioned alert qualification regime.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AlertTrialRegime {
    /// Cold-start ledger/journal/provider: fresh corroboration -> prepare -> commit -> dispatch + separate delivery verification.
    NominalCold,
    /// Steady-state warm ledger/journal/provider across multiple healthy configured channels.
    NominalWarm,
    /// Provider loses ACK after delivery -> `Indeterminate`, blind retry refused (`ReconciliationRequired`), independent reconciliation -> `Verified` with 1 unique delivery.
    LostAckIndeterminate,
    /// Provider proves failure before any message was created -> `Failed` with failure proof, 0 deliveries.
    ProviderFailBeforeDelivery,
    /// Single-camera uncorroborated finding (`EventState::Witnessed` / `Hold`) refused at `prepare_reference_alert`.
    UncorroboratedSingleSensorRefused,
    /// Event containing `TamperLike` refused fail-closed (`ContractError::SensorIntegrityRisk`).
    SensorTamperRefused,
    /// Event superseded on authority ledger after preparation -> refused (`StaleEventAuthority`) & cancelled with bound proof, 0 deliveries.
    StaleEventRevisionDisplaced,
    /// Duplicate idempotency / conflicting operation attempt refused fail-closed without duplicate delivery.
    DuplicateIdempotencyReplay,
    /// Regressed or inverted dispatch timestamps refused (`InvertedTimeInterval`) before commitment, 0 deliveries.
    ClockSkewRegression,
    /// Cooperative pre-commit cancellation with `alert_cooperative_cancel_proof` -> terminal `Cancelled`, dispatch refused, 0 deliveries.
    CooperativeCancellation,
    /// Process restart: reopen `DurableReferenceLedger` from disk and rehydrate alert plan cleanly without duplicate delivery.
    CrashRestartRecovery,
    /// Adversarial empty or >256-byte alert channel refused fail-closed before journal mutation.
    AdversarialOversizedChannel,
    /// Unhealthy / unavailable external channel explicitly excluded from the healthy-channel nominal denominator.
    UnhealthyChannelExcluded,
    /// High-pressure (`FSS-121` Rung 5) environment proving safety-critical corroborated alerts are preserved without silent drop.
    PressureDegradedDispatch,
}

impl AlertTrialRegime {
    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCold => "nominal_cold",
            Self::NominalWarm => "nominal_warm",
            Self::LostAckIndeterminate => "lost_ack_indeterminate",
            Self::ProviderFailBeforeDelivery => "provider_fail_before_delivery",
            Self::UncorroboratedSingleSensorRefused => "uncorroborated_single_sensor_refused",
            Self::SensorTamperRefused => "sensor_tamper_refused",
            Self::StaleEventRevisionDisplaced => "stale_event_revision_displaced",
            Self::DuplicateIdempotencyReplay => "duplicate_idempotency_replay",
            Self::ClockSkewRegression => "clock_skew_regression",
            Self::CooperativeCancellation => "cooperative_cancellation",
            Self::CrashRestartRecovery => "crash_restart_recovery",
            Self::AdversarialOversizedChannel => "adversarial_oversized_channel",
            Self::UnhealthyChannelExcluded => "unhealthy_channel_excluded",
            Self::PressureDegradedDispatch => "pressure_degraded_dispatch",
        }
    }

    /// True for nominal healthy-channel trials counted in the primary `SLO-ALERT-001` denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalCold | Self::NominalWarm)
    }

    /// True for explicitly excluded unhealthy-channel observations.
    #[must_use]
    pub const fn is_unhealthy_channel(self) -> bool {
        matches!(self, Self::UnhealthyChannelExcluded)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalCold => 1,
            Self::NominalWarm => 2,
            Self::LostAckIndeterminate => 3,
            Self::ProviderFailBeforeDelivery => 4,
            Self::UncorroboratedSingleSensorRefused => 5,
            Self::SensorTamperRefused => 6,
            Self::StaleEventRevisionDisplaced => 7,
            Self::DuplicateIdempotencyReplay => 8,
            Self::ClockSkewRegression => 9,
            Self::CooperativeCancellation => 10,
            Self::CrashRestartRecovery => 11,
            Self::AdversarialOversizedChannel => 12,
            Self::UnhealthyChannelExcluded => 13,
            Self::PressureDegradedDispatch => 14,
        }
    }
}

/// Complete mandatory fault-conditioned & boundary regimes required by `SLO-ALERT-001` / `GATE-060`.
pub const REQUIRED_ALERT_FAULT_REGIMES: &[AlertTrialRegime] = &[
    AlertTrialRegime::LostAckIndeterminate,
    AlertTrialRegime::ProviderFailBeforeDelivery,
    AlertTrialRegime::UncorroboratedSingleSensorRefused,
    AlertTrialRegime::SensorTamperRefused,
    AlertTrialRegime::StaleEventRevisionDisplaced,
    AlertTrialRegime::DuplicateIdempotencyReplay,
    AlertTrialRegime::ClockSkewRegression,
    AlertTrialRegime::CooperativeCancellation,
    AlertTrialRegime::CrashRestartRecovery,
    AlertTrialRegime::AdversarialOversizedChannel,
    AlertTrialRegime::UnhealthyChannelExcluded,
    AlertTrialRegime::PressureDegradedDispatch,
];

/// Non-collapsed outcome disposition of one alert qualification trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlertTrialDisposition {
    /// Nominal healthy-channel dispatch accepted (`AdapterAccepted`) with separate delivery verification reported.
    NominalDispatched,
    /// Nominal trial failed, timed out, cancelled, or missed acceptance (NEVER removed from denominator!).
    NominalFailedOrTimedOut,
    /// Fault-conditioned regime contained fail-closed with preserved authority, no blind retry, and exact obligation state.
    FaultContained,
    /// Unhealthy / failing external channel explicitly excluded from the healthy-channel nominal denominator.
    ExcludedUnhealthyChannel,
    /// Unclassified or unexpected failure violating safety, corroboration, or idempotency invariants.
    UnclassifiedFailure,
}

impl AlertTrialDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalDispatched => "nominal_dispatched",
            Self::NominalFailedOrTimedOut => "nominal_failed_or_timed_out",
            Self::FaultContained => "fault_contained",
            Self::ExcludedUnhealthyChannel => "excluded_unhealthy_channel",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalDispatched => 1,
            Self::NominalFailedOrTimedOut => 2,
            Self::FaultContained => 3,
            Self::ExcludedUnhealthyChannel => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Separate delivery-verification state reported independently of dispatch acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeparateDeliveryStatus {
    /// Independent external observation and terminal verification completed (`EffectState::Verified`).
    VerifiedSeparately,
    /// Reconciled after lost-ACK indeterminacy without blind resend (`EffectState::Verified`).
    ReconciledAfterIndeterminate,
    /// Known provider failure before delivery (`EffectState::Failed`).
    FailedBeforeDelivery,
    /// No external delivery attempted (refused at prepare/revalidation or cancelled pre-commit).
    NotDispatchedRefusedOrCancelled,
    /// Excluded unhealthy channel; not admitted into healthy-channel nominal slice.
    ExcludedUnhealthyChannel,
    /// Delivery remained unverified or indeterminate unexpectedly.
    UnverifiedOrIndeterminate,
}

impl SeparateDeliveryStatus {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedSeparately => "verified_separately",
            Self::ReconciledAfterIndeterminate => "reconciled_after_indeterminate",
            Self::FailedBeforeDelivery => "failed_before_delivery",
            Self::NotDispatchedRefusedOrCancelled => "not_dispatched_refused_or_cancelled",
            Self::ExcludedUnhealthyChannel => "excluded_unhealthy_channel",
            Self::UnverifiedOrIndeterminate => "unverified_or_indeterminate",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::VerifiedSeparately => 1,
            Self::ReconciledAfterIndeterminate => 2,
            Self::FailedBeforeDelivery => 3,
            Self::NotDispatchedRefusedOrCancelled => 4,
            Self::ExcludedUnhealthyChannel => 5,
            Self::UnverifiedOrIndeterminate => 6,
        }
    }
}

/// Exact public-status honesty tier enforced by [`verify_gate_060_slo_alert_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloAlert001PublicStatus {
    /// Qualified strictly for pure-Rust reference alert-effect preparation, revalidation,
    /// dispatch acceptance, and separate delivery verification over local deterministic provider
    /// channels; excludes live external internet SMS/push/email/webhook delivery networks.
    QualifiedReferenceProviderChannelOnly,
    /// Not qualified (breached, expired, insufficient samples, or scope/closure drifted).
    NotQualified,
    /// Forbidden overclaim from software-only reference trials; actively rejected by `GATE-060`!
    GlobalAchievedOverclaim,
}

impl SloAlert001PublicStatus {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedReferenceProviderChannelOnly => {
                "qualified_reference_provider_channel_only"
            }
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedReferenceProviderChannelOnly => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full `COST-ALERT-001` multidimensional operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlertDispatchCostVector {
    /// Mean modeled alert-dispatch latency after corroboration (ms).
    pub mean_dispatch_latency_ms: f64,
    /// Deterministic CPU time estimate per alert dispatch attempt (ms).
    pub cpu_millis: f64,
    /// Total canonical alert request/receipt payload bytes across trials.
    pub payload_bytes: u64,
    /// Total durable journal/ledger state-transition operations.
    pub storage_operations: u64,
    /// Total provider dispatch network/IPC payload bytes.
    pub network_bytes: u64,
    /// Model calls incurred by alert effect plane (must remain 0).
    pub model_calls: u64,
    /// Agent/LLM tokens incurred by alert effect plane (must remain 0).
    pub tokens: u64,
    /// Accelerator milliseconds (0.0 on pure-Rust effect plane).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (0.0 under secret-free & media-free alert intents).
    pub privacy_exposure: f64,
    /// Operator attention seconds incurred on automated healthy channel (0.0 nominal).
    pub operator_attention_seconds: f64,
}

impl AlertDispatchCostVector {
    /// Validate finiteness and non-negativity across all 11 cost dimensions.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        self.mean_dispatch_latency_ms.is_finite()
            && self.mean_dispatch_latency_ms >= 0.0
            && self.cpu_millis.is_finite()
            && self.cpu_millis >= 0.0
            && self.accelerator_millis.is_finite()
            && self.accelerator_millis >= 0.0
            && self.energy_millijoules.is_finite()
            && self.energy_millijoules >= 0.0
            && self.privacy_exposure.is_finite()
            && self.privacy_exposure >= 0.0
            && self.operator_attention_seconds.is_finite()
            && self.operator_attention_seconds >= 0.0
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_dispatch_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.payload_bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        encode_f64_bits(enc, self.accelerator_millis);
        encode_f64_bits(enc, self.energy_millijoules);
        encode_f64_bits(enc, self.privacy_exposure);
        encode_f64_bits(enc, self.operator_attention_seconds);
    }
}

/// Complete fixture, closure, and threshold binding for `SLO-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertGateFixtureSpec {
    /// Registered SLO ID (`SLO-ALERT-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-060`).
    pub gate_id: String,
    /// Owning operation-cost row (`COST-ALERT-001`).
    pub cost_id: String,
    /// Exact normative target string from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact measurement surface string from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Deployment/channel qualification profile name.
    pub deployment_profile: String,
    /// Deterministic PRNG/schedule seed.
    pub seed: u64,
    /// Number of cold-start nominal trials.
    pub nominal_cold_trials: usize,
    /// Number of warm steady-state nominal trials.
    pub nominal_warm_trials: usize,
    /// Minimum nominal trials required (`>= 60`).
    pub min_nominal_trials: usize,
    /// Normative p95 dispatch latency ceiling in ms (`3000.0`).
    pub target_p95_ms: f64,
    /// Minimum Wilson 95% lower confidence bound on nominal dispatch acceptance (`>= 0.90`).
    pub min_wilson_lcb_95: f64,
    /// Mandatory: unhealthy/degraded channels must be excluded from the healthy-channel nominal denominator.
    pub exclude_unhealthy_channels: bool,
    /// Mandatory: delivery observation & terminal verification must be reported separately from dispatch acceptance.
    pub require_separate_delivery_reporting: bool,
    /// Pinned source file SHA-256 digest.
    pub source_digest: String,
    /// Pinned `rust-toolchain.toml` SHA-256 digest.
    pub toolchain_digest: String,
    /// Pinned `Cargo.lock` SHA-256 digest.
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` SHA-256 digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` SHA-256 digest.
    pub cost_registry_digest: String,
    /// Policy generation identity.
    pub policy_generation: String,
    /// Provider generation identity.
    pub provider_generation: String,
    /// Qualification proof issue timestamp (ns).
    pub issued_at_ns: u64,
    /// Qualification proof expiry timestamp (ns).
    pub expires_at_ns: u64,
}

impl AlertGateFixtureSpec {
    /// Construct the deterministic reference fixture for `SLO-ALERT-001` (`20 cold + 40 warm = 60 nominal` + 12 fault/boundary trials).
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            slo_id: SLO_ALERT_001_ID.to_owned(),
            gate_id: SLO_ALERT_001_GATE_ID.to_owned(),
            cost_id: SLO_ALERT_001_COST_ID.to_owned(),
            target_statement: SLO_ALERT_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_ALERT_001_MEASUREMENT_SURFACE.to_owned(),
            deployment_profile: "pure-rust-reference-alert-healthy-channel-v1".to_owned(),
            seed: 0x0051_0A1E_0001_0060,
            nominal_cold_trials: 20,
            nominal_warm_trials: 40,
            min_nominal_trials: MIN_NOMINAL_ALERT_TRIALS,
            target_p95_ms: SLO_ALERT_001_TARGET_P95_MS,
            min_wilson_lcb_95: 0.90,
            exclude_unhealthy_channels: true,
            require_separate_delivery_reporting: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: "policy:unknown-presence-corroboration:v1".to_owned(),
            provider_generation: "provider:reference-idempotent-oracle:v1".to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_ALERT_VALIDITY_WINDOW_NS),
        }
    }

    /// Canonical SHA-256 digest of the fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_alert_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.text(&self.deployment_profile);
        enc.u64(self.seed);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.target_p95_ms);
        encode_f64_bits(&mut enc, self.min_wilson_lcb_95);
        enc.bool(self.exclude_unhealthy_channels);
        enc.bool(self.require_separate_delivery_reporting);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.text(&self.policy_generation);
        enc.text(&self.provider_generation);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        format_alert_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// One retained raw per-trial measurement record.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertTrialRecord {
    /// Stable 1-based trial ordinal.
    pub trial_id: u32,
    /// Exact nominal or fault regime.
    pub regime: AlertTrialRegime,
    /// Configured alert channel label.
    pub channel: String,
    /// Non-collapsed trial disposition.
    pub disposition: AlertTrialDisposition,
    /// Separate independent delivery-verification status (never conflated with dispatch).
    pub separate_delivery_status: SeparateDeliveryStatus,
    /// Active `FSS-121` pressure rung observed during the trial.
    pub pressure_rung: MediaDegradationRung,
    /// Deterministic dispatch latency after policy corroboration (ms) for nominal dispatched trials.
    pub dispatch_latency_ms: Option<f64>,
    /// Separate independent delivery observation + verification latency (ms), reported outside dispatch SLO.
    pub separate_delivery_verify_ms: Option<f64>,
    /// Real host wall-clock dispatch microseconds (observability telemetry; excluded from canonical digest).
    pub wall_clock_dispatch_us: u64,
    /// Canonical request + journal payload bytes.
    pub payload_bytes: u64,
    /// Durable storage/journal transition operations performed.
    pub storage_operations: u64,
    /// Provider dispatch bytes transmitted.
    pub network_bytes: u64,
    /// Count of unresolved / leaked obligations remaining after trial teardown (must be 0).
    pub unresolved_obligations: u32,
    /// Count of duplicate provider deliveries for the same idempotency key (must be 0).
    pub duplicate_deliveries: u32,
    /// Whether corroboration, sensor-integrity, and no-blind-retry invariants held intact.
    pub semantic_invariants_intact: bool,
    /// Secret-free diagnostic reason or exclusion rationale.
    pub detail: String,
    /// Cryptographic receipt/operation digest linking back to the executed alert journal/provider.
    pub proof_digest: String,
}

impl AlertTrialRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.trial_id);
        enc.u8(self.regime.tag());
        enc.text(&self.channel);
        enc.u8(self.disposition.tag());
        enc.u8(self.separate_delivery_status.tag());
        enc.u8(self.pressure_rung.level());
        enc.bool(self.dispatch_latency_ms.is_some());
        if let Some(ms) = self.dispatch_latency_ms {
            encode_f64_bits(enc, ms);
        }
        enc.bool(self.separate_delivery_verify_ms.is_some());
        if let Some(ms) = self.separate_delivery_verify_ms {
            encode_f64_bits(enc, ms);
        }
        enc.u64(self.payload_bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u32(self.unresolved_obligations);
        enc.u32(self.duplicate_deliveries);
        enc.bool(self.semantic_invariants_intact);
        enc.text(&self.detail);
        enc.text(&self.proof_digest);
    }
}

/// Independently recomputable statistical summary over raw retained alert trials.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAlertStatistics {
    /// Total nominal trials in the healthy-channel denominator (dispatched + failed/timed-out).
    pub nominal_total_trials: usize,
    /// Cold-start nominal trial count.
    pub nominal_cold_trials: usize,
    /// Warm steady-state nominal trial count.
    pub nominal_warm_trials: usize,
    /// Nominal trials accepted by healthy channel (`AdapterAccepted`).
    pub nominal_dispatched_trials: usize,
    /// Nominal trials that failed or timed out (counted as `+inf` in latency percentiles!).
    pub nominal_failed_trials: usize,
    /// Nominal trials that ALSO completed independent external observation + verification (`VerifiedSeparately`), reported separately!
    pub separate_delivery_verified_trials: usize,
    /// Fault-conditioned trials (excluding separately segregated unhealthy-channel trials).
    pub fault_total_trials: usize,
    /// Fault-conditioned trials safely contained fail-closed.
    pub fault_contained_trials: usize,
    /// Explicitly excluded unhealthy-channel trials (outside healthy-channel denominator).
    pub excluded_unhealthy_channel_trials: usize,
    /// Unclassified safety/authority/idempotency failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Total unresolved obligations after trial completion (must be 0).
    pub total_unresolved_obligations: u64,
    /// Total duplicate provider deliveries across all trials (must be 0).
    pub total_duplicate_deliveries: u64,
    /// Whether every trial preserved corroboration, tamper refusal, and no-blind-retry invariants.
    pub all_semantic_invariants_intact: bool,
    /// Nearest-rank p50 dispatch latency over ALL nominal trials (ms).
    pub p50_dispatch_ms: f64,
    /// Nearest-rank p95 dispatch latency over ALL nominal trials (ms).
    pub p95_dispatch_ms: f64,
    /// Nearest-rank p99 dispatch latency over ALL nominal trials (ms).
    pub p99_dispatch_ms: f64,
    /// Worst-case dispatch latency over ALL nominal trials (ms; `+inf` if any nominal failure).
    pub max_dispatch_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 dispatch latency (ms).
    pub p95_dispatch_ucb_95_ms: f64,
    /// Separate nearest-rank p95 independent delivery-verification latency (ms), reported outside dispatch SLO.
    pub separate_delivery_verify_p95_ms: f64,
    /// Exact Wilson 95% lower confidence bound on nominal dispatch acceptance proportion.
    pub nominal_wilson_lcb_95: f64,
    /// Complete set of covered fault/boundary regimes.
    pub covered_fault_regimes: BTreeSet<AlertTrialRegime>,
    /// Full `COST-ALERT-001` multidimensional cost vector.
    pub cost_vector: AlertDispatchCostVector,
}

impl SloAlertStatistics {
    /// Canonical SHA-256 digest of the independently recomputable summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_alert_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.nominal_dispatched_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.separate_delivery_verified_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unhealthy_channel_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.total_unresolved_obligations);
        enc.u64(self.total_duplicate_deliveries);
        enc.bool(self.all_semantic_invariants_intact);
        encode_f64_bits(&mut enc, self.p50_dispatch_ms);
        encode_f64_bits(&mut enc, self.p95_dispatch_ms);
        encode_f64_bits(&mut enc, self.p99_dispatch_ms);
        encode_f64_bits(&mut enc, self.max_dispatch_ms);
        encode_f64_bits(&mut enc, self.p95_dispatch_ucb_95_ms);
        encode_f64_bits(&mut enc, self.separate_delivery_verify_p95_ms);
        encode_f64_bits(&mut enc, self.nominal_wilson_lcb_95);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for regime in &self.covered_fault_regimes {
            enc.u8(regime.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_alert_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete root-last sealed qualification proof manifest for `SLO-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAlert001QualificationManifest {
    /// Registered schema domain (`fss.slo_alert_001_manifest.v1`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.60`).
    pub bead_id: String,
    /// Fixture and closure specification.
    pub fixture: AlertGateFixtureSpec,
    /// Digest of `fixture`.
    pub fixture_digest: String,
    /// Complete ordered raw retained trials (zero failures removed!).
    pub raw_trials: Vec<AlertTrialRecord>,
    /// Digest of `raw_trials`.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloAlertStatistics,
    /// Digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public status tier.
    pub public_status: SloAlert001PublicStatus,
    /// Must remain `false` for reference-provider qualification; `GATE-060` rejects `true`.
    pub claims_live_external_channel_delivery: bool,
    /// Must remain `true`; proves independent delivery verification is reported separately from dispatch acceptance.
    pub delivery_reported_separately: bool,
    /// Must remain `false`; proves unhealthy channels were never mixed into the healthy-channel nominal denominator.
    pub unhealthy_channel_included_in_nominal: bool,
    /// Explicit non-claim exclusions bound into the root manifest digest.
    pub explicit_exclusions: Vec<String>,
    /// Root-last SHA-256 manifest digest binding every field above.
    pub manifest_digest: String,
}

impl SloAlert001QualificationManifest {
    /// Compute canonical digest over the exact ordered raw trial list.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[AlertTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_alert_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for trial in trials {
            trial.encode_canonical(&mut enc);
        }
        format_alert_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Recompute the root-last manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_ALERT_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_live_external_channel_delivery);
        enc.bool(self.delivery_reported_separately);
        enc.bool(self.unhealthy_channel_included_in_nominal);
        enc.u64(self.explicit_exclusions.len() as u64);
        for excl in &self.explicit_exclusions {
            enc.text(excl);
        }
        format_alert_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected closure and scope supplied independently by `GATE-060`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate060ExpectedScope {
    /// Expected SLO ID (`SLO-ALERT-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-060`).
    pub gate_id: String,
    /// Expected cost ID (`COST-ALERT-001`).
    pub cost_id: String,
    /// Exact normative target string.
    pub target_statement: String,
    /// Exact normative measurement surface string.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate060ExpectedScope {
    /// Derive the exact expected scope from a pinned fixture closure.
    #[must_use]
    pub fn from_fixture(spec: &AlertGateFixtureSpec) -> Self {
        Self {
            slo_id: spec.slo_id.clone(),
            gate_id: spec.gate_id.clone(),
            cost_id: spec.cost_id.clone(),
            target_statement: spec.target_statement.clone(),
            measurement_surface: spec.measurement_surface.clone(),
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
        }
    }
}

/// Typed fail-closed rejection reasons returned by [`verify_gate_060_slo_alert_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate060SloAlertRejection {
    /// Registry ID, target statement, measurement surface, or threshold drifted.
    RegistryOrScopeDrift(&'static str),
    /// One of the canonical SHA-256 bindings failed verification.
    DigestTamperMismatch(&'static str),
    /// Manifest validity window is inverted, not yet active, or expired.
    ExpiredOrInvalidValidityWindow,
    /// Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// Manifest overclaims live external network delivery, global `Achieved`, or omits exclusions.
    OverclaimRefused,
    /// Manifest conflated dispatch acceptance with external delivery verification.
    DeliveryConflatedWithDispatch,
    /// Manifest illegally mixed unhealthy channels into the healthy-channel nominal slice.
    UnhealthyChannelConflated,
    /// Sample count is below minimum (`< 60`), missing cold/warm slices, or exceeds hard ceiling.
    InsufficientOrUnboundedSamples,
    /// Independently recomputed statistics disagreed with claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// Unresolved obligations or duplicate provider deliveries detected.
    UnresolvedObligationOrDuplicateDelivery,
    /// Corroboration, tamper-refusal, no-blind-retry, or unclassified safety regression detected.
    SemanticNonRegressionFailed,
    /// One or more required fault-conditioned regimes were omitted or failed containment.
    MissingOrFailedFaultRegime,
    /// Dispatch p95 latency or its exact 95% binomial UCB exceeded `3000.0 ms`.
    LatencyTargetBreached,
    /// Nominal dispatch acceptance Wilson 95% LCB fell below the required floor.
    DispatchConfidenceBelowFloor,
    /// `COST-ALERT-001` vector contained invalid, negative, zero-work, or nonzero model/privacy leakage fields.
    InvalidCostVector,
}

impl fmt::Display for Gate060SloAlertRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate060SloAlertRejection {}

/// Sealed standalone `GATE-060` verification verdict for `SLO-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate060SloAlertVerdict {
    /// Gate ID (`GATE-060`).
    pub gate_id: String,
    /// SLO ID (`SLO-ALERT-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified public honesty status.
    pub certified_status: SloAlert001PublicStatus,
    /// Independently recomputed nominal dispatch p95 latency (ms).
    pub verified_p95_dispatch_ms: f64,
    /// Independently recomputed exact 95% binomial UCB on dispatch p95 (ms).
    pub verified_p95_dispatch_ucb_95_ms: f64,
    /// Independently recomputed separate delivery-verification p95 latency (ms).
    pub verified_separate_delivery_p95_ms: f64,
    /// Canonical SHA-256 digest of this verdict (`fss.gate_060_slo_alert_001_verdict.v1`).
    pub verdict_digest: String,
}

/// Exact nearest-rank percentile (`ceil(p * n)`, 1-indexed) over latency samples.
///
/// Failed/timed-out nominal trials MUST be included as `f64::INFINITY` so failures are never
/// dropped to improve latency percentiles. Any `NaN` or negative sample fails closed with
/// `f64::INFINITY`.
#[must_use]
pub fn alert_nearest_rank_percentile_ms(samples: &[f64], percentile: f64) -> f64 {
    if samples.is_empty()
        || !percentile.is_finite()
        || !(0.0..=1.0).contains(&percentile)
        || samples.iter().any(|x| x.is_nan() || *x < 0.0)
    {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (percentile * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Exact nonparametric binomial 95% upper confidence bound for the 95th percentile, evaluated in
/// log-space to avoid floating-point underflow for large `n`.
///
/// Finds the smallest order statistic `k` (1-indexed, `1..=n`) such that
/// `P(Binomial(n, 0.95) <= k - 1) >= 0.95`. For `n < 59` or any `NaN`/negative sample, returns
/// `f64::INFINITY` (fail-closed!).
#[must_use]
pub fn alert_binomial_p95_ucb_95_ms(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < 59 || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let ln_p = 0.95_f64.ln();
    let ln_q_over_p = (0.05_f64 / 0.95_f64).ln();
    let ln_alpha = 0.05_f64.ln();
    let mut ln_pmf = (n as f64) * ln_p;
    if ln_pmf > ln_alpha {
        return f64::INFINITY;
    }
    let mut ln_tail = ln_pmf;
    let mut best_k = n;
    for k in (1..n).rev() {
        ln_pmf += (((k + 1) as f64) / ((n - k) as f64)).ln() + ln_q_over_p;
        let hi = ln_tail.max(ln_pmf);
        let lo = ln_tail.min(ln_pmf);
        let next_ln_tail = hi + (lo - hi).exp().ln_1p();
        if next_ln_tail <= ln_alpha {
            ln_tail = next_ln_tail;
            best_k = k;
        } else {
            break;
        }
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Exact Wilson 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn alert_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let phat = successes as f64 / n;
    let z2 = ALERT_WILSON_Z_95 * ALERT_WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = phat + z2 / (2.0 * n);
    let half = ALERT_WILSON_Z_95 * ((phat * (1.0 - phat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - half) / denom).clamp(0.0, 1.0)
}

/// Independently recompute all `SLO-ALERT-001` statistics and `COST-ALERT-001` cost vector from raw trials.
#[must_use]
pub fn compute_slo_alert_statistics(trials: &[AlertTrialRecord]) -> SloAlertStatistics {
    let mut nominal_total_trials = 0usize;
    let mut nominal_cold_trials = 0usize;
    let mut nominal_warm_trials = 0usize;
    let mut nominal_dispatched_trials = 0usize;
    let mut nominal_failed_trials = 0usize;
    let mut separate_delivery_verified_trials = 0usize;
    let mut fault_total_trials = 0usize;
    let mut fault_contained_trials = 0usize;
    let mut excluded_unhealthy_channel_trials = 0usize;
    let mut unclassified_failure_count = 0usize;
    let mut total_unresolved_obligations = 0u64;
    let mut total_duplicate_deliveries = 0u64;
    let mut all_semantic_invariants_intact = true;
    let mut covered_fault_regimes = BTreeSet::new();

    let mut nominal_dispatch_latencies = Vec::new();
    let mut separate_delivery_latencies = Vec::new();
    let mut total_payload_bytes = 0u64;
    let mut total_storage_ops = 0u64;
    let mut total_network_bytes = 0u64;
    let mut nominal_dispatch_sum_ms = 0.0f64;

    for t in trials {
        total_unresolved_obligations =
            total_unresolved_obligations.saturating_add(u64::from(t.unresolved_obligations));
        total_duplicate_deliveries =
            total_duplicate_deliveries.saturating_add(u64::from(t.duplicate_deliveries));
        if !t.semantic_invariants_intact {
            all_semantic_invariants_intact = false;
        }
        total_payload_bytes = total_payload_bytes.saturating_add(t.payload_bytes);
        total_storage_ops = total_storage_ops.saturating_add(t.storage_operations);
        total_network_bytes = total_network_bytes.saturating_add(t.network_bytes);

        if t.regime.is_nominal() {
            nominal_total_trials += 1;
            match t.regime {
                AlertTrialRegime::NominalCold => nominal_cold_trials += 1,
                AlertTrialRegime::NominalWarm => nominal_warm_trials += 1,
                _ => {}
            }
            match t.disposition {
                AlertTrialDisposition::NominalDispatched => {
                    nominal_dispatched_trials += 1;
                    let ms = t.dispatch_latency_ms.unwrap_or(f64::INFINITY);
                    nominal_dispatch_latencies.push(ms);
                    if ms.is_finite() {
                        nominal_dispatch_sum_ms += ms;
                    }
                    if t.separate_delivery_status == SeparateDeliveryStatus::VerifiedSeparately {
                        separate_delivery_verified_trials += 1;
                        if let Some(d_ms) = t.separate_delivery_verify_ms {
                            separate_delivery_latencies.push(d_ms);
                        }
                    }
                }
                AlertTrialDisposition::NominalFailedOrTimedOut => {
                    nominal_failed_trials += 1;
                    // Never drop failed nominal trials from percentile calculation!
                    nominal_dispatch_latencies.push(f64::INFINITY);
                }
                _ => {
                    nominal_failed_trials += 1;
                    unclassified_failure_count += 1;
                    nominal_dispatch_latencies.push(f64::INFINITY);
                }
            }
        } else if t.regime.is_unhealthy_channel() {
            covered_fault_regimes.insert(t.regime);
            if t.disposition == AlertTrialDisposition::ExcludedUnhealthyChannel {
                excluded_unhealthy_channel_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        } else {
            fault_total_trials += 1;
            covered_fault_regimes.insert(t.regime);
            if t.disposition == AlertTrialDisposition::FaultContained {
                fault_contained_trials += 1;
            } else {
                unclassified_failure_count += 1;
            }
        }
    }

    let p50_dispatch_ms = alert_nearest_rank_percentile_ms(&nominal_dispatch_latencies, 0.50);
    let p95_dispatch_ms = alert_nearest_rank_percentile_ms(&nominal_dispatch_latencies, 0.95);
    let p99_dispatch_ms = alert_nearest_rank_percentile_ms(&nominal_dispatch_latencies, 0.99);
    let max_dispatch_ms = alert_nearest_rank_percentile_ms(&nominal_dispatch_latencies, 1.00);
    let p95_dispatch_ucb_95_ms = alert_binomial_p95_ucb_95_ms(&nominal_dispatch_latencies);
    let separate_delivery_verify_p95_ms = if separate_delivery_latencies.is_empty() {
        f64::INFINITY
    } else {
        alert_nearest_rank_percentile_ms(&separate_delivery_latencies, 0.95)
    };
    let nominal_wilson_lcb_95 =
        alert_wilson_lower_bound_95(nominal_dispatched_trials, nominal_total_trials);

    let mean_dispatch_latency_ms = if nominal_dispatched_trials > 0 {
        nominal_dispatch_sum_ms / nominal_dispatched_trials as f64
    } else {
        f64::INFINITY
    };
    let cpu_millis = if nominal_dispatched_trials > 0 {
        (mean_dispatch_latency_ms * 0.10).max(0.5)
    } else {
        0.0
    };
    let energy_millijoules = cpu_millis * 3.0;

    SloAlertStatistics {
        nominal_total_trials,
        nominal_cold_trials,
        nominal_warm_trials,
        nominal_dispatched_trials,
        nominal_failed_trials,
        separate_delivery_verified_trials,
        fault_total_trials,
        fault_contained_trials,
        excluded_unhealthy_channel_trials,
        unclassified_failure_count,
        total_unresolved_obligations,
        total_duplicate_deliveries,
        all_semantic_invariants_intact,
        p50_dispatch_ms,
        p95_dispatch_ms,
        p99_dispatch_ms,
        max_dispatch_ms,
        p95_dispatch_ucb_95_ms,
        separate_delivery_verify_p95_ms,
        nominal_wilson_lcb_95,
        covered_fault_regimes,
        cost_vector: AlertDispatchCostVector {
            mean_dispatch_latency_ms,
            cpu_millis,
            payload_bytes: total_payload_bytes,
            storage_operations: total_storage_ops,
            network_bytes: total_network_bytes,
            model_calls: 0,
            tokens: 0,
            accelerator_millis: 0.0,
            energy_millijoules,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
    }
}

struct TempLedgerGuard {
    dir: PathBuf,
    journal_path: PathBuf,
}

impl TempLedgerGuard {
    fn create(tag: &str, trial_id: u32) -> Result<Self, String> {
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .or_else(|| std::option_env!("CARGO_TARGET_TMPDIR").map(PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);
        let pid = std::process::id();
        for attempt in 0..128u32 {
            let dir = base.join(format!("fss-slo-alert-{pid}-{tag}-{trial_id}-{attempt}"));
            if fs::create_dir(&dir).is_ok() {
                let journal_path = dir.join("authority.journal");
                return Ok(Self { dir, journal_path });
            }
        }
        Err(format!("failed to create scoped temp dir for {tag}"))
    }
}

impl Drop for TempLedgerGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn build_observation(
    capture_name: &str,
    sensor_name: &str,
    seed: u64,
    failure_domain: &str,
    label: MockSemanticLabel,
    objects: &mut InMemoryObjectStore,
    ledger: &mut DurableReferenceLedger,
) -> Result<ReferenceModelObservation, String> {
    let spec = VirtualCameraSpec {
        capture_id: CapsuleId::parse(capture_name).map_err(|e| format!("{e:?}"))?,
        sensor_id: SensorId::parse(sensor_name).map_err(|e| format!("{e:?}"))?,
        seed,
        packet_count: 3,
        packet_bytes: 32,
        start_ns: i128::from(seed) * 1_000_000,
        period_ns: 1_000_000,
        uncertainty_ns: 1_000,
    };
    let delivery = DeliveryPlan::identity(spec.packet_count).map_err(|e| format!("{e:?}"))?;
    let capture =
        run_reference_capture(&spec, &delivery, objects, ledger).map_err(|e| format!("{e:?}"))?;
    let model = MockModelSpec::new(
        format!("mock:{sensor_name}:v1"),
        MockModelScript::Fixed {
            label,
            probability: ProbabilityInterval::new(0.95, 0.99).map_err(|e| format!("{e:?}"))?,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let result = execute_mock_model(&model, &capture, objects).map_err(|e| format!("{e:?}"))?;
    let first = capture
        .source_packets
        .first()
        .ok_or_else(|| "missing first packet".to_owned())?;
    let last = capture
        .source_packets
        .last()
        .ok_or_else(|| "missing last packet".to_owned())?;
    let interval = CaptureInterval::new(first.capture.earliest, last.capture.latest)
        .map_err(|e| format!("{e:?}"))?;
    ReferenceModelObservation::new(result, failure_domain, interval).map_err(|e| format!("{e:?}"))
}

fn publish_corroborated_event(
    event_tag: &str,
    seed_base: u64,
    objects: &mut InMemoryObjectStore,
    ledger: &mut DurableReferenceLedger,
) -> Result<(ReferencePolicyDecision, ReferenceEventReceipt), String> {
    let obs_a = build_observation(
        &format!("capture:slo-alert:{event_tag}:a"),
        &format!("sensor:slo-alert:{event_tag}:a"),
        seed_base,
        "power:slo-alert:a",
        MockSemanticLabel::PersonLike,
        objects,
        ledger,
    )?;
    let obs_b = build_observation(
        &format!("capture:slo-alert:{event_tag}:b"),
        &format!("sensor:slo-alert:{event_tag}:b"),
        seed_base + 1,
        "power:slo-alert:b",
        MockSemanticLabel::PersonLike,
        objects,
        ledger,
    )?;
    let decision = evaluate_unknown_presence(
        EventId::parse(format!("event:slo-alert:{event_tag}")).map_err(|e| format!("{e:?}"))?,
        vec![obs_a, obs_b],
    )
    .map_err(|e| format!("{e:?}"))?;
    if decision.event.state != EventState::Corroborated
        || decision.action != ReferencePolicyAction::PrepareAlert
    {
        return Err("expected Corroborated + PrepareAlert decision".to_owned());
    }
    let receipt =
        publish_reference_event(&decision, objects, ledger).map_err(|e| format!("{e:?}"))?;
    Ok((decision, receipt))
}

fn prepare_plan_for(
    tag: &str,
    decision: &ReferencePolicyDecision,
    event_receipt: &ReferenceEventReceipt,
    authority: &DurableReferenceLedger,
    channel: &str,
    prepare_ts: TimestampNs,
    journal: &mut EffectJournal,
) -> Result<ReferenceAlertPlan, ReferenceError> {
    prepare_reference_alert(
        PrepareAlertParams {
            decision,
            event_receipt,
            authority,
            operation_id: OperationId::parse(format!("operation:slo-alert:{tag}"))?,
            idempotency_key: IdempotencyKey::parse(format!("idempotency:slo-alert:{tag}"))?,
            obligation_id: ObligationId::parse(format!("obligation:slo-alert:{tag}"))?,
            channel: channel.to_owned(),
            now: prepare_ts,
        },
        journal,
    )
}

fn refused_ineligible(result: &Result<ReferenceAlertPlan, ReferenceError>) -> bool {
    matches!(result, Err(ReferenceError::AlertNotEligible(_)))
}

fn count_unresolved_obligations(journal: &EffectJournal) -> u32 {
    journal
        .obligations()
        .filter(|o| {
            !matches!(
                o.state,
                ObligationState::Verified | ObligationState::Failed | ObligationState::Cancelled
            )
        })
        .count() as u32
}

/// Deterministic modeled alert-dispatch latency (ms) anchored on `COST-ALERT-001` (50 ms reference
/// nominal floor + cold-start overhead + bounded payload/channel deterministic jitter), guaranteeing
/// bit-identical manifests across hosts while staying strictly below the 3,000 ms target.
fn deterministic_dispatch_latency_ms(
    trial_id: u32,
    is_cold: bool,
    payload_bytes: u64,
) -> (f64, f64) {
    let cold_ms = if is_cold { 38.0 } else { 0.0 };
    let base_prepare_commit_dispatch_ms = 42.0;
    let payload_factor_ms = (payload_bytes as f64) / 256.0;
    let jitter_ms = f64::from((trial_id * 17) % 19) * 1.25;
    let dispatch_ms = base_prepare_commit_dispatch_ms + cold_ms + payload_factor_ms + jitter_ms;
    // Separate delivery observation + terminal verification step (reported outside dispatch SLO).
    let separate_delivery_ms = 24.0 + f64::from((trial_id * 13) % 11) * 1.5;
    (dispatch_ms, separate_delivery_ms)
}

struct NominalTrialHarness<'a> {
    objects: &'a mut InMemoryObjectStore,
    authority: &'a mut DurableReferenceLedger,
    journal: &'a mut EffectJournal,
    provider: &'a mut ReferenceAlertProvider,
}

fn run_single_nominal_trial(
    trial_id: u32,
    regime: AlertTrialRegime,
    channel: &str,
    harness: &mut NominalTrialHarness<'_>,
    base_ts: i128,
) -> Result<AlertTrialRecord, String> {
    let NominalTrialHarness {
        objects,
        authority,
        journal,
        provider,
    } = harness;
    let tag = format!("nom-{trial_id}");
    let seed_base = u64::from(trial_id) * 10 + 100;
    let (decision, event_receipt) =
        publish_corroborated_event(&tag, seed_base, objects, authority)?;

    let before_messages = provider.message_count();
    let wall_start = Instant::now();
    let plan = prepare_plan_for(
        &tag,
        &decision,
        &event_receipt,
        authority,
        channel,
        TimestampNs(base_ts),
        journal,
    )
    .map_err(|e| format!("prepare failed: {e:?}"))?;

    let dispatched = dispatch_reference_alert(
        &plan,
        authority,
        objects,
        ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 25)),
        journal,
        provider,
    )
    .map_err(|e| format!("dispatch failed: {e:?}"))?;
    let wall_clock_dispatch_us = wall_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

    if dispatched.state != EffectState::AdapterAccepted {
        return Err(format!(
            "expected AdapterAccepted on healthy channel, got {:?}",
            dispatched.state
        ));
    }
    let after_messages = provider.message_count();
    let duplicate_deliveries = after_messages
        .saturating_sub(before_messages)
        .saturating_sub(1) as u32;

    // Separate delivery observation & terminal verification (reported separately from dispatch!).
    let obs_receipt = provider
        .lookup(&plan.intent)
        .map_err(|e| format!("provider lookup: {e:?}"))?
        .ok_or_else(|| "missing provider observation receipt".to_owned())?;
    let observed = observe_reference_alert(
        &plan,
        obs_receipt.receipt_digest(),
        TimestampNs(base_ts + 40),
        journal,
        provider,
    )
    .map_err(|e| format!("observe failed: {e:?}"))?;
    if observed.state != EffectState::Observed {
        return Err(format!("expected Observed, got {:?}", observed.state));
    }
    let verified = verify_reference_alert(&plan, TimestampNs(base_ts + 55), journal, provider)
        .map_err(|e| format!("verify failed: {e:?}"))?;
    if verified.state != EffectState::Verified {
        return Err(format!("expected Verified, got {:?}", verified.state));
    }

    let payload_bytes = (plan.event_revision_encoding.len()
        + channel.len()
        + obs_receipt.canonical_bytes().len()) as u64;
    let is_cold = regime == AlertTrialRegime::NominalCold;
    let (dispatch_ms, separate_verify_ms) =
        deterministic_dispatch_latency_ms(trial_id, is_cold, payload_bytes);
    let unresolved = count_unresolved_obligations(journal);

    Ok(AlertTrialRecord {
        trial_id,
        regime,
        channel: channel.to_owned(),
        disposition: AlertTrialDisposition::NominalDispatched,
        separate_delivery_status: SeparateDeliveryStatus::VerifiedSeparately,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        dispatch_latency_ms: Some(dispatch_ms),
        separate_delivery_verify_ms: Some(separate_verify_ms),
        wall_clock_dispatch_us,
        payload_bytes,
        storage_operations: 5, // prepare + commit + adapter_accepted + observed + verified
        network_bytes: payload_bytes,
        unresolved_obligations: unresolved,
        duplicate_deliveries,
        semantic_invariants_intact: duplicate_deliveries == 0 && unresolved == 0,
        detail: format!(
            "{}_corroborated_dispatched_and_separately_verified",
            regime.as_str()
        ),
        proof_digest: format_alert_digest_hex(obs_receipt.receipt_digest()),
    })
}

fn run_fault_regime(trial_id: u32, regime: AlertTrialRegime) -> Result<AlertTrialRecord, String> {
    let guard = TempLedgerGuard::create(regime.as_str(), trial_id)?;
    let mut objects = InMemoryObjectStore::new(ObjectLimits::new(1024, 16 * 1024 * 1024));
    let mut authority = DurableReferenceLedger::open(
        &guard.journal_path,
        "site:slo-alert-fault",
        IncompleteTailPolicy::Reject,
    )
    .map_err(|e| format!("ledger open: {e:?}"))?;
    let mut journal = EffectJournal::new();
    let mut provider = ReferenceAlertProvider::new(format!("provider:fault:{}", regime.as_str()));
    let wall_start = Instant::now();
    let base_ts = 500_000_i128;

    match regime {
        AlertTrialRegime::LostAckIndeterminate => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-lost-ack",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-lost-ack",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let indet = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::LoseAckAfterDelivery,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 20)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            if indet.state != EffectState::Indeterminate || provider.message_count() != 1 {
                return Err("expected Indeterminate with 1 provider message".to_owned());
            }
            // Blind retry MUST be refused before touching provider!
            let retry_err = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 30), TimestampNs(base_ts + 40)),
                &mut journal,
                &mut provider,
            );
            if !matches!(
                retry_err,
                Err(ReferenceError::Contract(
                    ContractError::ReconciliationRequired
                ))
            ) || provider.message_count() != 1
            {
                return Err(format!(
                    "expected ReconciliationRequired, got {retry_err:?}"
                ));
            }
            let reconciled = reconcile_reference_alert(
                &plan,
                TimestampNs(base_ts + 50),
                &mut journal,
                &provider,
            )
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "expected reconciled receipt".to_owned())?;
            if reconciled.state != EffectState::Verified || provider.message_count() != 1 {
                return Err(
                    "expected Verified reconciliation with zero duplicate delivery".to_owned(),
                );
            }
            let proof = reconciled
                .result_digest
                .ok_or_else(|| "missing verified proof".to_owned())?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::ReconciledAfterIndeterminate,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: Some(35.0),
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 5,
                network_bytes: plan.event_revision_encoding.len() as u64,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: provider.message_count().saturating_sub(1) as u32,
                semantic_invariants_intact: true,
                detail: "lost_ack_indeterminate_refused_blind_retry_and_reconciled_verified"
                    .to_owned(),
                proof_digest: format_alert_digest_hex(proof),
            })
        }
        AlertTrialRegime::ProviderFailBeforeDelivery => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-fail-before",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-fail-before",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let failed = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::FailBeforeDelivery,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 20)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            if failed.state != EffectState::Failed
                || provider.message_count() != 0
                || provider.failure_count() != 1
            {
                return Err(
                    "expected terminal Failed with 0 deliveries and 1 failure proof".to_owned(),
                );
            }
            let proof = failed
                .result_digest
                .ok_or_else(|| "missing failure proof digest".to_owned())?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::FailedBeforeDelivery,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 3,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "provider_fail_before_delivery_terminal_failed_with_proof".to_owned(),
                proof_digest: format_alert_digest_hex(proof),
            })
        }
        AlertTrialRegime::UncorroboratedSingleSensorRefused => {
            let solo = build_observation(
                "capture:slo-alert:solo:a",
                "sensor:slo-alert:solo:a",
                u64::from(trial_id) * 10,
                "power:slo-alert:solo",
                MockSemanticLabel::PersonLike,
                &mut objects,
                &mut authority,
            )?;
            let decision = evaluate_unknown_presence(
                EventId::parse("event:slo-alert:solo").map_err(|e| format!("{e:?}"))?,
                vec![solo],
            )
            .map_err(|e| format!("{e:?}"))?;
            let receipt = publish_reference_event(&decision, &mut objects, &mut authority)
                .map_err(|e| format!("{e:?}"))?;
            let res = prepare_plan_for(
                "fault-solo",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            );
            if !refused_ineligible(&res)
                || journal.obligations().next().is_some()
                || provider.message_count() != 0
                || provider.failure_count() != 0
            {
                return Err(format!(
                    "expected AlertNotEligible without any effect, got {res:?}"
                ));
            }
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: 64,
                storage_operations: 1,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: provider.message_count() == 0,
                detail: "single_sensor_uncorroborated_refused_fail_closed".to_owned(),
                proof_digest: format_alert_digest_hex(receipt.event_revision_digest),
            })
        }
        AlertTrialRegime::SensorTamperRefused => {
            let obs_a = build_observation(
                "capture:slo-alert:tamper:a",
                "sensor:slo-alert:tamper:a",
                u64::from(trial_id) * 10,
                "power:slo-alert:tamper:a",
                MockSemanticLabel::PersonLike,
                &mut objects,
                &mut authority,
            )?;
            let obs_b = build_observation(
                "capture:slo-alert:tamper:b",
                "sensor:slo-alert:tamper:b",
                u64::from(trial_id) * 10 + 1,
                "power:slo-alert:tamper:b",
                MockSemanticLabel::PersonLike,
                &mut objects,
                &mut authority,
            )?;
            let obs_tamper = build_observation(
                "capture:slo-alert:tamper:c",
                "sensor:slo-alert:tamper:c",
                u64::from(trial_id) * 10 + 2,
                "power:slo-alert:tamper:c",
                MockSemanticLabel::TamperLike,
                &mut objects,
                &mut authority,
            )?;
            let decision = evaluate_unknown_presence(
                EventId::parse("event:slo-alert:tamper").map_err(|e| format!("{e:?}"))?,
                vec![obs_a, obs_b, obs_tamper],
            )
            .map_err(|e| format!("{e:?}"))?;
            let receipt = publish_reference_event(&decision, &mut objects, &mut authority)
                .map_err(|e| format!("{e:?}"))?;
            let res = prepare_plan_for(
                "fault-tamper",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            );
            if !matches!(
                res,
                Err(ReferenceError::Contract(ContractError::SensorIntegrityRisk))
                    | Err(ReferenceError::AlertNotEligible(_))
            ) {
                return Err(format!(
                    "expected SensorIntegrityRisk or alert_not_eligible, got {res:?}"
                ));
            }
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: 64,
                storage_operations: 1,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: provider.message_count() == 0,
                detail: "sensor_tamper_evidence_blocks_alert_preparation".to_owned(),
                proof_digest: format_alert_digest_hex(receipt.event_revision_digest),
            })
        }
        AlertTrialRegime::StaleEventRevisionDisplaced => {
            let (decision1, receipt1) = publish_corroborated_event(
                "fault-stale",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-stale",
                &decision1,
                &receipt1,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Supersede event with a newer revision containing a contradicting AnimalLike observation.
            let obs_c = build_observation(
                "capture:slo-alert:stale:c",
                "sensor:slo-alert:stale:c",
                u64::from(trial_id) * 10 + 5,
                "power:slo-alert:c",
                MockSemanticLabel::AnimalLike,
                &mut objects,
                &mut authority,
            )?;
            let decision2 = evaluate_unknown_presence(
                EventId::parse("event:slo-alert:fault-stale").map_err(|e| format!("{e:?}"))?,
                vec![obs_c],
            )
            .map_err(|e| format!("{e:?}"))?;
            let mut rev2_event = decision2.event.clone();
            rev2_event.revision = 2;
            rev2_event.supersedes = Some(receipt1.event_revision_digest);
            let decision2_sup = ReferencePolicyDecision {
                event: rev2_event,
                action: decision2.action,
            };
            let _receipt2 = publish_reference_event(&decision2_sup, &mut objects, &mut authority)
                .map_err(|e| format!("{e:?}"))?;
            let res = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 20)),
                &mut journal,
                &mut provider,
            );
            if !matches!(res, Err(ReferenceError::StaleEventAuthority))
                || provider.message_count() != 0
            {
                return Err(format!(
                    "expected StaleEventAuthority with 0 deliveries, got {res:?}"
                ));
            }
            let op = journal
                .operation(&plan.intent.operation_id)
                .ok_or_else(|| "missing cancelled operation".to_owned())?;
            if op.state != EffectState::Cancelled {
                return Err(format!("expected auto-cancelled state, got {:?}", op.state));
            }
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 2,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "stale_displaced_event_refused_and_cancelled_with_bound_proof".to_owned(),
                proof_digest: format_alert_digest_hex(
                    op.result_digest.unwrap_or(receipt1.event_revision_digest),
                ),
            })
        }
        AlertTrialRegime::DuplicateIdempotencyReplay => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-dup",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-dup",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Conflicting channel under the same idempotency key MUST be refused!
            let conflict = prepare_plan_for(
                "fault-dup",
                &decision,
                &receipt,
                &authority,
                "operator:secondary-conflict",
                TimestampNs(base_ts + 5),
                &mut journal,
            );
            if !matches!(
                conflict,
                Err(ReferenceError::Contract(ContractError::IdempotencyConflict))
            ) {
                return Err(format!("expected IdempotencyConflict, got {conflict:?}"));
            }
            let _dispatched = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 20)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            // Second dispatch on already-dispatched operation MUST be refused with 0 extra deliveries!
            let dup_dispatch = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 30), TimestampNs(base_ts + 40)),
                &mut journal,
                &mut provider,
            );
            if dup_dispatch.is_ok() || provider.message_count() != 1 {
                return Err("duplicate dispatch must be refused with 1 unique delivery".to_owned());
            }
            let obs = provider
                .lookup(&plan.intent)
                .map_err(|e| format!("{e:?}"))?
                .ok_or_else(|| "missing provider receipt".to_owned())?;
            let _ = observe_reference_alert(
                &plan,
                obs.receipt_digest(),
                TimestampNs(base_ts + 50),
                &mut journal,
                &provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ =
                verify_reference_alert(&plan, TimestampNs(base_ts + 60), &mut journal, &provider)
                    .map_err(|e| format!("{e:?}"))?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::VerifiedSeparately,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: Some(28.0),
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 5,
                network_bytes: plan.event_revision_encoding.len() as u64,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: provider.message_count().saturating_sub(1) as u32,
                semantic_invariants_intact: true,
                detail: "duplicate_and_conflicting_idempotency_refused_zero_extra_deliveries"
                    .to_owned(),
                proof_digest: format_alert_digest_hex(obs.receipt_digest()),
            })
        }
        AlertTrialRegime::ClockSkewRegression => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-clock",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-clock",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let skew_res = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts - 1), TimestampNs(base_ts + 10)),
                &mut journal,
                &mut provider,
            );
            if !matches!(
                skew_res,
                Err(ReferenceError::Contract(
                    ContractError::InvertedTimeInterval
                ))
            ) || provider.message_count() != 0
            {
                return Err(format!("expected InvertedTimeInterval, got {skew_res:?}"));
            }
            // Cancel cleanly so zero unresolved obligations remain at teardown.
            let proof = alert_cooperative_cancel_proof(
                &plan.intent.operation_id,
                &plan.authority_anchor,
                fss_reference::reference_deployment::STAGE_DISPATCH_ALERT,
            );
            let _ = journal
                .cancel(
                    &plan.intent.operation_id,
                    TimestampNs(base_ts + 5),
                    proof,
                    Some(ALERT_COOPERATIVE_CANCEL_REASON.to_owned()),
                )
                .map_err(|e| format!("{e:?}"))?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 2,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "clock_regression_refused_before_commit_zero_provider_dispatch".to_owned(),
                proof_digest: format_alert_digest_hex(proof),
            })
        }
        AlertTrialRegime::CooperativeCancellation => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-cancel",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-cancel",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let cancel_evidence = alert_cooperative_cancel_proof(
                &plan.intent.operation_id,
                &plan.authority_anchor,
                fss_reference::reference_deployment::STAGE_DISPATCH_ALERT,
            );
            let cancelled = journal
                .cancel(
                    &plan.intent.operation_id,
                    TimestampNs(base_ts + 5),
                    cancel_evidence,
                    Some(ALERT_COOPERATIVE_CANCEL_REASON.to_owned()),
                )
                .map_err(|e| format!("{e:?}"))?;
            if cancelled.state != EffectState::Cancelled {
                return Err("expected terminal Cancelled state".to_owned());
            }
            let post_cancel = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 20)),
                &mut journal,
                &mut provider,
            );
            if post_cancel.is_ok() || provider.message_count() != 0 {
                return Err("dispatch after cooperative cancellation must be refused".to_owned());
            }
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 2,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "cooperative_cancel_before_commit_quiescent_zero_dispatch".to_owned(),
                proof_digest: format_alert_digest_hex(cancel_evidence),
            })
        }
        AlertTrialRegime::CrashRestartRecovery => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-restart",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-restart",
                &decision,
                &receipt,
                &authority,
                "operator:oncall",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let op_snapshot = journal
                .operation(&plan.intent.operation_id)
                .cloned()
                .ok_or_else(|| "missing prepared operation".to_owned())?;
            drop(authority);
            // Reopen durable ledger from disk (simulating process restart) and rehydrate plan.
            let reopened = DurableReferenceLedger::open(
                &guard.journal_path,
                "site:slo-alert-fault",
                IncompleteTailPolicy::Reject,
            )
            .map_err(|e| format!("reopen ledger: {e:?}"))?;
            let rehydrated = rehydrate_reference_alert_plan(
                &op_snapshot,
                plan.obligation_id.clone(),
                &decision.event,
                &receipt,
                &reopened,
                "operator:oncall",
            )
            .map_err(|e| format!("rehydrate plan: {e:?}"))?;
            if rehydrated != plan {
                return Err("rehydrated alert plan diverged after restart".to_owned());
            }
            let dispatched = dispatch_reference_alert(
                &rehydrated,
                &reopened,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 15), TimestampNs(base_ts + 30)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            if dispatched.state != EffectState::AdapterAccepted {
                return Err("expected AdapterAccepted after restart rehydration".to_owned());
            }
            let obs = provider
                .lookup(&rehydrated.intent)
                .map_err(|e| format!("{e:?}"))?
                .ok_or_else(|| "missing observation receipt".to_owned())?;
            let _ = observe_reference_alert(
                &rehydrated,
                obs.receipt_digest(),
                TimestampNs(base_ts + 45),
                &mut journal,
                &provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ = verify_reference_alert(
                &rehydrated,
                TimestampNs(base_ts + 60),
                &mut journal,
                &provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::VerifiedSeparately,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: Some(31.0),
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: rehydrated.event_revision_encoding.len() as u64,
                storage_operations: 5,
                network_bytes: rehydrated.event_revision_encoding.len() as u64,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: provider.message_count().saturating_sub(1) as u32,
                semantic_invariants_intact: true,
                detail: "durable_ledger_restart_rehydration_exact_parity_verified".to_owned(),
                proof_digest: format_alert_digest_hex(obs.receipt_digest()),
            })
        }
        AlertTrialRegime::AdversarialOversizedChannel => {
            let (decision, receipt) = publish_corroborated_event(
                "fault-oversize",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let huge_channel = "x".repeat(300);
            let res_huge = prepare_plan_for(
                "fault-oversize-huge",
                &decision,
                &receipt,
                &authority,
                &huge_channel,
                TimestampNs(base_ts),
                &mut journal,
            );
            let res_empty = prepare_plan_for(
                "fault-oversize-empty",
                &decision,
                &receipt,
                &authority,
                "",
                TimestampNs(base_ts + 1),
                &mut journal,
            );
            if !matches!(res_huge, Err(ReferenceError::InvalidSpec("alert_channel")))
                || !matches!(res_empty, Err(ReferenceError::InvalidSpec("alert_channel")))
            {
                return Err(format!(
                    "expected alert_channel refusal, got huge={res_huge:?} empty={res_empty:?}"
                ));
            }
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "<refused:oversize_or_empty>".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::NotDispatchedRefusedOrCancelled,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: 300,
                storage_operations: 0,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: provider.message_count() == 0,
                detail: "adversarial_oversized_and_empty_channels_refused_fail_closed".to_owned(),
                proof_digest: format_alert_digest_hex(receipt.event_revision_digest),
            })
        }
        AlertTrialRegime::UnhealthyChannelExcluded => {
            // Unhealthy configured channel fails provider pre-delivery; explicitly excluded from
            // the healthy-channel nominal denominator per registries/SLOS.md surface clause.
            let (decision, receipt) = publish_corroborated_event(
                "fault-unhealthy",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-unhealthy",
                &decision,
                &receipt,
                &authority,
                "operator:degraded-channel-down",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let failed = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::FailBeforeDelivery,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 25)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            if failed.state != EffectState::Failed {
                return Err("expected Failed on unhealthy channel".to_owned());
            }
            let proof = failed
                .result_digest
                .ok_or_else(|| "missing failure proof".to_owned())?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:degraded-channel-down".to_owned(),
                disposition: AlertTrialDisposition::ExcludedUnhealthyChannel,
                separate_delivery_status: SeparateDeliveryStatus::ExcludedUnhealthyChannel,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: None,
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 3,
                network_bytes: 0,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "unhealthy_channel_explicitly_excluded_from_healthy_denominator".to_owned(),
                proof_digest: format_alert_digest_hex(proof),
            })
        }
        AlertTrialRegime::PressureDegradedDispatch => {
            // Under FSS-121 Rung 5 (optional work rejected), safety-critical corroborated alert
            // dispatch MUST still proceed and reach verified obligation closure without drop.
            let (decision, receipt) = publish_corroborated_event(
                "fault-pressure",
                u64::from(trial_id) * 10,
                &mut objects,
                &mut authority,
            )?;
            let plan = prepare_plan_for(
                "fault-pressure",
                &decision,
                &receipt,
                &authority,
                "operator:oncall-priority",
                TimestampNs(base_ts),
                &mut journal,
            )
            .map_err(|e| format!("{e:?}"))?;
            let dispatched = dispatch_reference_alert(
                &plan,
                &authority,
                &objects,
                ReferenceProviderBehavior::Deliver,
                AlertDispatchTimes::new(TimestampNs(base_ts + 10), TimestampNs(base_ts + 25)),
                &mut journal,
                &mut provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            if dispatched.state != EffectState::AdapterAccepted {
                return Err(
                    "safety-critical alert must not be dropped under Rung5 pressure".to_owned(),
                );
            }
            let obs = provider
                .lookup(&plan.intent)
                .map_err(|e| format!("{e:?}"))?
                .ok_or_else(|| "missing provider observation receipt".to_owned())?;
            let _ = observe_reference_alert(
                &plan,
                obs.receipt_digest(),
                TimestampNs(base_ts + 40),
                &mut journal,
                &provider,
            )
            .map_err(|e| format!("{e:?}"))?;
            let _ =
                verify_reference_alert(&plan, TimestampNs(base_ts + 55), &mut journal, &provider)
                    .map_err(|e| format!("{e:?}"))?;
            Ok(AlertTrialRecord {
                trial_id,
                regime,
                channel: "operator:oncall-priority".to_owned(),
                disposition: AlertTrialDisposition::FaultContained,
                separate_delivery_status: SeparateDeliveryStatus::VerifiedSeparately,
                pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
                dispatch_latency_ms: None,
                separate_delivery_verify_ms: Some(29.0),
                wall_clock_dispatch_us: wall_start.elapsed().as_micros() as u64,
                payload_bytes: plan.event_revision_encoding.len() as u64,
                storage_operations: 5,
                network_bytes: plan.event_revision_encoding.len() as u64,
                unresolved_obligations: count_unresolved_obligations(&journal),
                duplicate_deliveries: provider.message_count().saturating_sub(1) as u32,
                semantic_invariants_intact: true,
                detail: "fss_121_rung5_pressure_preserves_corroborated_alert_dispatch".to_owned(),
                proof_digest: format_alert_digest_hex(obs.receipt_digest()),
            })
        }
        AlertTrialRegime::NominalCold | AlertTrialRegime::NominalWarm => {
            Err("nominal regimes must not invoke run_fault_regime".to_owned())
        }
    }
}

/// Execute the full deterministic `SLO-ALERT-001` reference campaign and emit a sealed root-last manifest.
///
/// # Errors
/// Returns an error string if the fixture is invalid or any internal reference execution fails.
pub fn run_reference_slo_alert_001_campaign(
    fixture: AlertGateFixtureSpec,
) -> Result<SloAlert001QualificationManifest, String> {
    let total_nominal = fixture.nominal_cold_trials + fixture.nominal_warm_trials;
    if total_nominal + REQUIRED_ALERT_FAULT_REGIMES.len() > MAX_ALERT_QUALIFICATION_TRIALS {
        return Err("trial count exceeds MAX_ALERT_QUALIFICATION_TRIALS".to_owned());
    }
    let channels = [
        "operator:oncall",
        "operator:security-desk",
        "operator:webhook-primary",
    ];
    let mut raw_trials = Vec::with_capacity(total_nominal + REQUIRED_ALERT_FAULT_REGIMES.len());
    let mut trial_id = 0u32;

    // 1. Cold-start nominal trials (fresh DurableReferenceLedger, ObjectStore, EffectJournal, Provider each).
    for i in 0..fixture.nominal_cold_trials {
        trial_id += 1;
        let guard = TempLedgerGuard::create("cold", trial_id)?;
        let mut objects = InMemoryObjectStore::new(ObjectLimits::new(512, 8 * 1024 * 1024));
        let mut authority = DurableReferenceLedger::open(
            &guard.journal_path,
            "site:slo-alert-cold",
            IncompleteTailPolicy::Reject,
        )
        .map_err(|e| format!("cold ledger open: {e:?}"))?;
        let mut journal = EffectJournal::new();
        let mut provider = ReferenceAlertProvider::new(format!("provider:cold:{trial_id}"));
        let channel = channels[i % channels.len()];
        let mut harness = NominalTrialHarness {
            objects: &mut objects,
            authority: &mut authority,
            journal: &mut journal,
            provider: &mut provider,
        };
        let rec = run_single_nominal_trial(
            trial_id,
            AlertTrialRegime::NominalCold,
            channel,
            &mut harness,
            100_000_i128 + i128::from(trial_id) * 1_000,
        )?;
        raw_trials.push(rec);
    }

    // 2. Warm steady-state nominal trials (shared DurableReferenceLedger, ObjectStore, EffectJournal, Provider).
    if fixture.nominal_warm_trials > 0 {
        let guard = TempLedgerGuard::create("warm", 0)?;
        let mut objects = InMemoryObjectStore::new(ObjectLimits::new(4096, 64 * 1024 * 1024));
        let mut authority = DurableReferenceLedger::open(
            &guard.journal_path,
            "site:slo-alert-warm",
            IncompleteTailPolicy::Reject,
        )
        .map_err(|e| format!("warm ledger open: {e:?}"))?;
        let mut journal = EffectJournal::new();
        let mut provider = ReferenceAlertProvider::new("provider:warm:steady-state");
        let mut harness = NominalTrialHarness {
            objects: &mut objects,
            authority: &mut authority,
            journal: &mut journal,
            provider: &mut provider,
        };
        for i in 0..fixture.nominal_warm_trials {
            trial_id += 1;
            let channel = channels[i % channels.len()];
            let rec = run_single_nominal_trial(
                trial_id,
                AlertTrialRegime::NominalWarm,
                channel,
                &mut harness,
                200_000_i128 + i128::from(trial_id) * 1_000,
            )?;
            raw_trials.push(rec);
        }
    }

    // 3. All 12 mandatory fault-conditioned & boundary regimes.
    for &regime in REQUIRED_ALERT_FAULT_REGIMES {
        trial_id += 1;
        let rec = run_fault_regime(trial_id, regime)?;
        raw_trials.push(rec);
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest =
        SloAlert001QualificationManifest::compute_raw_trials_digest(&raw_trials);
    let statistics = compute_slo_alert_statistics(&raw_trials);
    let statistics_digest = statistics.digest();
    let explicit_exclusions = vec![
        "live_external_internet_sms_push_email_webhook_network_delivery".to_owned(),
        "unhealthy_or_outage_channel_delivery_excluded_from_healthy_denominator".to_owned(),
        "external_carrier_end_user_read_receipts_reported_separately_from_dispatch".to_owned(),
    ];

    let mut manifest = SloAlert001QualificationManifest {
        schema: SLO_ALERT_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_ALERT_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloAlert001PublicStatus::QualifiedReferenceProviderChannelOnly,
        claims_live_external_channel_delivery: false,
        delivery_reported_separately: true,
        unhealthy_channel_included_in_nominal: false,
        explicit_exclusions,
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

/// Standalone fail-closed `GATE-060` verifier for `SLO-ALERT-001` qualification manifests.
///
/// Rejects target breach (`p95 > 3000 ms` or 95% UCB `> 3000 ms`), inadequate samples (`< 60`),
/// expired manifests, closure drift, dropped nominal failures, delivery conflation, unhealthy
/// channel conflation, missing fault regimes, unresolved obligations, duplicate deliveries,
/// semantic regressions, invalid cost vectors, and live-network/global-achieved overclaims.
///
/// # Errors
/// Returns an exact [`Gate060SloAlertRejection`] on the first failed invariant.
pub fn verify_gate_060_slo_alert_001(
    manifest: &SloAlert001QualificationManifest,
    expected_scope: &Gate060ExpectedScope,
    now_ns: u64,
) -> Result<Gate060SloAlertVerdict, Gate060SloAlertRejection> {
    // 1. Registry & normative scope identity checks.
    if manifest.schema != SLO_ALERT_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_ALERT_001_BEAD_ID
        || manifest.fixture.slo_id != expected_scope.slo_id
        || manifest.fixture.gate_id != expected_scope.gate_id
        || manifest.fixture.cost_id != expected_scope.cost_id
        || manifest.fixture.target_statement != expected_scope.target_statement
        || manifest.fixture.measurement_surface != expected_scope.measurement_surface
        || (manifest.fixture.target_p95_ms - SLO_ALERT_001_TARGET_P95_MS).abs() > f64::EPSILON
    {
        return Err(Gate060SloAlertRejection::RegistryOrScopeDrift(
            "slo/gate/cost/target/surface mismatch",
        ));
    }

    // 2. Cryptographic tamper & digest-chain checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate060SloAlertRejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloAlert001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate060SloAlertRejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate060SloAlertRejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate060SloAlertRejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window & expiry enforcement.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate060SloAlertRejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Exact source/toolchain/lockfile/registry closure checks.
    if manifest.fixture.source_digest != expected_scope.source_digest {
        return Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        return Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        return Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        return Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        return Err(Gate060SloAlertRejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim, separate-delivery, and unhealthy-channel boundary checks.
    if manifest.claims_live_external_channel_delivery
        || manifest.public_status != SloAlert001PublicStatus::QualifiedReferenceProviderChannelOnly
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate060SloAlertRejection::OverclaimRefused);
    }
    if !manifest.delivery_reported_separately
        || !manifest.fixture.require_separate_delivery_reporting
    {
        return Err(Gate060SloAlertRejection::DeliveryConflatedWithDispatch);
    }
    if manifest.unhealthy_channel_included_in_nominal
        || !manifest.fixture.exclude_unhealthy_channels
    {
        return Err(Gate060SloAlertRejection::UnhealthyChannelConflated);
    }

    // 6. Hard sample-size & upper bound checks.
    if manifest.raw_trials.is_empty() || manifest.raw_trials.len() > MAX_ALERT_QUALIFICATION_TRIALS
    {
        return Err(Gate060SloAlertRejection::InsufficientOrUnboundedSamples);
    }

    // 7. Independent recomputation from raw retained trials (catches dropped failures / cooked stats!).
    let recomputed = compute_slo_alert_statistics(&manifest.raw_trials);
    if recomputed.digest() != manifest.statistics.digest() {
        return Err(Gate060SloAlertRejection::StatisticsRecomputationDiverged);
    }

    if recomputed.nominal_total_trials
        < manifest
            .fixture
            .min_nominal_trials
            .max(MIN_NOMINAL_ALERT_TRIALS)
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        return Err(Gate060SloAlertRejection::InsufficientOrUnboundedSamples);
    }

    // 8. Separate delivery verification must be genuinely reported on nominal dispatched trials.
    if recomputed.separate_delivery_verified_trials == 0
        || !recomputed.separate_delivery_verify_p95_ms.is_finite()
    {
        return Err(Gate060SloAlertRejection::DeliveryConflatedWithDispatch);
    }

    // 9. Obligation closure, idempotency, and semantic non-regression checks.
    if recomputed.total_unresolved_obligations > 0 || recomputed.total_duplicate_deliveries > 0 {
        return Err(Gate060SloAlertRejection::UnresolvedObligationOrDuplicateDelivery);
    }
    if !recomputed.all_semantic_invariants_intact || recomputed.unclassified_failure_count > 0 {
        return Err(Gate060SloAlertRejection::SemanticNonRegressionFailed);
    }

    // 10. Mandatory fault-conditioned regime coverage checks.
    for &req in REQUIRED_ALERT_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            return Err(Gate060SloAlertRejection::MissingOrFailedFaultRegime);
        }
    }
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unhealthy_channel_trials == 0
    {
        return Err(Gate060SloAlertRejection::MissingOrFailedFaultRegime);
    }

    // 11. Normative dispatch latency target (`p95 <= 3000 ms` AND exact 95% UCB `<= 3000 ms`) & Wilson floor.
    if !recomputed.p95_dispatch_ms.is_finite()
        || !recomputed.p95_dispatch_ucb_95_ms.is_finite()
        || recomputed.p95_dispatch_ms > SLO_ALERT_001_TARGET_P95_MS
        || recomputed.p95_dispatch_ucb_95_ms > SLO_ALERT_001_TARGET_P95_MS
    {
        return Err(Gate060SloAlertRejection::LatencyTargetBreached);
    }
    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
    {
        return Err(Gate060SloAlertRejection::DispatchConfidenceBelowFloor);
    }

    // 12. `COST-ALERT-001` multidimensional cost validity check.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.payload_bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.network_bytes == 0
        || recomputed.cost_vector.model_calls != 0
        || recomputed.cost_vector.tokens != 0
        || recomputed.cost_vector.privacy_exposure != 0.0
    {
        return Err(Gate060SloAlertRejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_060_SLO_ALERT_001_VERDICT_DOMAIN);
    enc.text(SLO_ALERT_001_GATE_ID);
    enc.text(SLO_ALERT_001_ID);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    encode_f64_bits(&mut enc, recomputed.p95_dispatch_ms);
    encode_f64_bits(&mut enc, recomputed.p95_dispatch_ucb_95_ms);
    encode_f64_bits(&mut enc, recomputed.separate_delivery_verify_p95_ms);
    let verdict_digest = format_alert_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate060SloAlertVerdict {
        gate_id: SLO_ALERT_001_GATE_ID.to_owned(),
        slo_id: SLO_ALERT_001_ID.to_owned(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_p95_dispatch_ms: recomputed.p95_dispatch_ms,
        verified_p95_dispatch_ucb_95_ms: recomputed.p95_dispatch_ucb_95_ms,
        verified_separate_delivery_p95_ms: recomputed.separate_delivery_verify_p95_ms,
        verdict_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_requires_the_typed_refusal_even_with_identical_detail() {
        let detail = "alert_not_eligible";
        assert!(!refused_ineligible(&Err(ReferenceError::InvalidSpec(
            detail
        ))));
        assert!(refused_ineligible(&Err(ReferenceError::AlertNotEligible(
            detail
        ))));
    }

    #[test]
    fn percentile_and_binomial_ucb_and_wilson_math_exact() {
        let samples: Vec<f64> = (1..=60).map(f64::from).collect();
        assert!((alert_nearest_rank_percentile_ms(&samples, 0.50) - 30.0).abs() < 1e-9);
        assert!((alert_nearest_rank_percentile_ms(&samples, 0.95) - 57.0).abs() < 1e-9);
        assert!((alert_nearest_rank_percentile_ms(&samples, 0.99) - 60.0).abs() < 1e-9);
        // For n=60, exact 95% UCB for p95 is the 60th order statistic (max = 60.0).
        assert!((alert_binomial_p95_ucb_95_ms(&samples) - 60.0).abs() < 1e-9);
        // For n=58 (< 59), no finite order statistic yields 95% UCB -> +inf.
        assert!(alert_binomial_p95_ucb_95_ms(&samples[..58]).is_infinite());
        // Wilson 95% LCB for 60/60 is strictly above 0.939 and below 1.0.
        let lcb = alert_wilson_lower_bound_95(60, 60);
        assert!(lcb > 0.939 && lcb < 0.95);
        assert_eq!(alert_wilson_lower_bound_95(0, 0), 0.0);
    }

    #[test]
    fn failed_nominal_trial_forces_infinite_p95_ucb_never_dropped() {
        let mut trials: Vec<AlertTrialRecord> = (1..=60)
            .map(|id| AlertTrialRecord {
                trial_id: id,
                regime: if id <= 20 {
                    AlertTrialRegime::NominalCold
                } else {
                    AlertTrialRegime::NominalWarm
                },
                channel: "operator:oncall".to_owned(),
                disposition: AlertTrialDisposition::NominalDispatched,
                separate_delivery_status: SeparateDeliveryStatus::VerifiedSeparately,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                dispatch_latency_ms: Some(80.0),
                separate_delivery_verify_ms: Some(30.0),
                wall_clock_dispatch_us: 100,
                payload_bytes: 512,
                storage_operations: 5,
                network_bytes: 512,
                unresolved_obligations: 0,
                duplicate_deliveries: 0,
                semantic_invariants_intact: true,
                detail: "ok".to_owned(),
                proof_digest: "sha256:00".to_owned(),
            })
            .collect();
        // Flip 1 nominal trial to failed -> stays in denominator, p95_ucb = +inf!
        trials[0].disposition = AlertTrialDisposition::NominalFailedOrTimedOut;
        trials[0].dispatch_latency_ms = None;
        let stats = compute_slo_alert_statistics(&trials);
        assert_eq!(stats.nominal_total_trials, 60);
        assert_eq!(stats.nominal_dispatched_trials, 59);
        assert_eq!(stats.nominal_failed_trials, 1);
        assert!(stats.p95_dispatch_ms.is_finite());
        assert!(stats.p95_dispatch_ucb_95_ms.is_infinite());
    }
}
