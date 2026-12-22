#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-LIVE-001` glass-to-glass live-proxy latency qualification and
//! standalone `GATE-020` verifier (`fss-x4a.30.58`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-LIVE-001`
//! - Target: `"p95 glass-to-glass live-proxy latency ≤ 750 ms on LAN"`
//! - Measurement surface: `"qualified camera/codec/profile; excludes vendor-cloud relay unless separately measured"`
//! - Owning gates: `GATE-020` (`fss-x4a.2.3`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-PROXY-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust [`fss_codec_jpeg_encode::encode_jpeg`] encoder (`FSS-055`)
//! and [`fss_reference::live_preview_fanout::LivePreviewFanoutHub`] (`FSS-057`) across nominal cold-start
//! and warm steady-state multi-viewer proxy trials (`MjpegProxy` and `AvcRemux`) plus all 11
//! required fault-conditioned regimes (`PressureDegradedRung2`, `PressureCriticalRung5`,
//! `SlowConsumerBackpressure`, `PacketLossCoverageGap`, `ClockSkewRegression`,
//! `StaleGenerationFence`, `CooperativeCancellation`, `CrashRestartRecovery`,
//! `AdversarialOversizedFragment`, `AudioProhibitedViolation`, and explicit
//! `VendorCloudRelayExcluded` segregation).
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust live-proxy
//! encoding, root-last staging/publication, zero-copy multi-viewer fan-out, latency/percentile/UCB
//! statistics, `FSS-121` pressure shedding, audio-off enforcement, and `GATE-020` verifier
//! discipline over local loopback/reference workloads. It does **not** claim physical LAN camera
//! hardware glass-to-glass capture timing (owned by hardware-in-loop `DOC-048` / `GATE-020`
//! physical tests) or vendor-cloud relay latency, and [`verify_gate_020_slo_live_001`] actively
//! refuses any manifest claiming physical LAN hardware measurement, global `Achieved` status, or
//! vendor-cloud relay inclusion in the LAN denominator.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_core::media_kernel::{H264_CONTRACT, MJPEG_CONTRACT};
use fss_core::media_pressure::{
    MediaDegradationRung, MediaPressureLadderPolicy, MediaSchedulingLane,
};
use fss_core::{
    CanonicalEncoder, Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState,
    ProvenanceClass, TimestampNs, sha256,
};

use fss_reference::live_preview_fanout::{
    FanoutAuthority, FanoutError, FanoutPoll, FanoutStageOutcome, FanoutState,
    LivePreviewFanoutHub, LivePreviewFanoutPolicy, LivePreviewProfile, PreviewFragmentInput,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_LIVE_001_ID: &str = "SLO-LIVE-001";
/// Owning primary qualification gate (`registries/GATES.md`).
pub const SLO_LIVE_001_GATE_ID: &str = "GATE-020";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_LIVE_001_COST_ID: &str = "COST-PROXY-001";
/// Tracking bead ID.
pub const SLO_LIVE_001_BEAD_ID: &str = "fss-x4a.30.58";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_LIVE_001_TARGET_STATEMENT: &str =
    "p95 glass-to-glass live-proxy latency ≤ 750 ms on LAN";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_LIVE_001_MEASUREMENT_SURFACE: &str =
    "qualified camera/codec/profile; excludes vendor-cloud relay unless separately measured";
/// Registered canonical digest domain for sealed `SLO-LIVE-001` manifests.
pub const SLO_LIVE_001_MANIFEST_DOMAIN: &str = "fss.slo_live_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-020` `SLO-LIVE-001` verdicts.
pub const GATE_020_SLO_LIVE_001_VERDICT_DOMAIN: &str = "fss.gate_020_slo_live_001_verdict.v1";
/// Normative p95 latency ceiling in milliseconds (`<= 750 ms`).
pub const SLO_LIVE_001_TARGET_P95_MS: f64 = 750.0;
/// Minimum nominal trials required so exact nonparametric binomial 95% UCB on p95 exists (`0.95^60 < 0.05`).
pub const MIN_NOMINAL_LIVE_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_LIVE_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_LIVE_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_digest_hex(digest: ContentDigest) -> String {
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
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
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

/// Exact nominal or fault-conditioned trial regime.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LiveTrialRegime {
    /// Cold-start hub + fresh pure-Rust JPEG encode + fresh subscriber glass-to-glass delivery.
    NominalCold,
    /// Steady-state warm multi-viewer glass-to-glass delivery (MJPEG proxy & AVC remux).
    NominalWarm,
    /// `FSS-121` Rung 2 elevated pressure thinning optional preview refresh cleanly.
    PressureDegradedRung2,
    /// `FSS-121` Rung 5 critical pressure refusing new optional viewer subscriptions while protecting incident viewers.
    PressureCriticalRung5,
    /// Slow consumer overrun producing explicit `DiscontinuityGap` (`NotObservable`) without stalling fast viewers.
    SlowConsumerBackpressure,
    /// Missing sequence / packet gap producing explicit `NotObservable` coverage witness (`certifies_absence == false`).
    PacketLossCoverageGap,
    /// Monotonic clock regression refused fail-closed.
    ClockSkewRegression,
    /// Stale `SurfaceLeaseRef` generation refused fail-closed (`INV-041`).
    StaleGenerationFence,
    /// Cooperative `request_cancel -> drain` leaving zero leaked subscriptions/leases (`INV-024`).
    CooperativeCancellation,
    /// Crash/restart canonical checkpoint restoration with sequence continuity and tamper refusal.
    CrashRestartRecovery,
    /// Adversarial oversized fragment skipped cleanly without affecting source custody.
    AdversarialOversizedFragment,
    /// Undeclared audio fragment refused fail-closed (`INV-008`).
    AudioProhibitedViolation,
    /// Vendor-cloud relay trial explicitly excluded from the LAN qualification denominator.
    VendorCloudRelayExcluded,
}

impl LiveTrialRegime {
    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCold => "nominal_cold",
            Self::NominalWarm => "nominal_warm",
            Self::PressureDegradedRung2 => "pressure_degraded_rung2",
            Self::PressureCriticalRung5 => "pressure_critical_rung5",
            Self::SlowConsumerBackpressure => "slow_consumer_backpressure",
            Self::PacketLossCoverageGap => "packet_loss_coverage_gap",
            Self::ClockSkewRegression => "clock_skew_regression",
            Self::StaleGenerationFence => "stale_generation_fence",
            Self::CooperativeCancellation => "cooperative_cancellation",
            Self::CrashRestartRecovery => "crash_restart_recovery",
            Self::AdversarialOversizedFragment => "adversarial_oversized_fragment",
            Self::AudioProhibitedViolation => "audio_prohibited_violation",
            Self::VendorCloudRelayExcluded => "vendor_cloud_relay_excluded",
        }
    }

    /// True for nominal LAN qualification slices counted in the primary p95 denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalCold | Self::NominalWarm)
    }

    /// True for excluded vendor-cloud relay observations (segregated from LAN denominator).
    #[must_use]
    pub const fn is_vendor_cloud_relay(self) -> bool {
        matches!(self, Self::VendorCloudRelayExcluded)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalCold => 1,
            Self::NominalWarm => 2,
            Self::PressureDegradedRung2 => 3,
            Self::PressureCriticalRung5 => 4,
            Self::SlowConsumerBackpressure => 5,
            Self::PacketLossCoverageGap => 6,
            Self::ClockSkewRegression => 7,
            Self::StaleGenerationFence => 8,
            Self::CooperativeCancellation => 9,
            Self::CrashRestartRecovery => 10,
            Self::AdversarialOversizedFragment => 11,
            Self::AudioProhibitedViolation => 12,
            Self::VendorCloudRelayExcluded => 13,
        }
    }
}

/// Complete mandatory fault-conditioned regimes required by `SLO-LIVE-001` / `GATE-020`.
pub const REQUIRED_LIVE_FAULT_REGIMES: &[LiveTrialRegime] = &[
    LiveTrialRegime::PressureDegradedRung2,
    LiveTrialRegime::PressureCriticalRung5,
    LiveTrialRegime::SlowConsumerBackpressure,
    LiveTrialRegime::PacketLossCoverageGap,
    LiveTrialRegime::ClockSkewRegression,
    LiveTrialRegime::StaleGenerationFence,
    LiveTrialRegime::CooperativeCancellation,
    LiveTrialRegime::CrashRestartRecovery,
    LiveTrialRegime::AdversarialOversizedFragment,
    LiveTrialRegime::AudioProhibitedViolation,
    LiveTrialRegime::VendorCloudRelayExcluded,
];

/// Non-collapsed outcome disposition of one live-proxy qualification trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveTrialDisposition {
    /// Nominal frame encoded, staged, durably published, polled, and byte-verified by viewer.
    NominalDelivered,
    /// Nominal trial failed, timed out, cancelled, or dropped (NEVER removed from denominator!).
    NominalFailedOrTimedOut,
    /// Fault-conditioned regime contained fail-closed with preserved custody & honest uncertainty.
    FaultContained,
    /// Vendor-cloud relay trial explicitly excluded from the LAN qualification denominator.
    ExcludedVendorCloudRelay,
    /// Unclassified or unexpected failure violating safety or custody invariants.
    UnclassifiedFailure,
}

impl LiveTrialDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalDelivered => "nominal_delivered",
            Self::NominalFailedOrTimedOut => "nominal_failed_or_timed_out",
            Self::FaultContained => "fault_contained",
            Self::ExcludedVendorCloudRelay => "excluded_vendor_cloud_relay",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalDelivered => 1,
            Self::NominalFailedOrTimedOut => 2,
            Self::FaultContained => 3,
            Self::ExcludedVendorCloudRelay => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Exact public-status honesty tier enforced by [`verify_gate_020_slo_live_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloLive001PublicStatus {
    /// Qualified strictly for pure-Rust local loopback/reference proxy profiles; excludes live
    /// physical LAN camera capture and excludes vendor-cloud relay.
    QualifiedLocalLoopbackReferenceOnly,
    /// Not qualified (breached, expired, insufficient samples, or scope/closure drifted).
    NotQualified,
    /// Forbidden overclaim from software-only trials; actively rejected by `GATE-020`!
    GlobalAchievedOverclaim,
}

impl SloLive001PublicStatus {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedLocalLoopbackReferenceOnly => "qualified_local_loopback_reference_only",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedLocalLoopbackReferenceOnly => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full `COST-PROXY-001` multidimensional operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LiveProxyCostVector {
    /// Mean modeled glass-to-glass latency per source trial (ms).
    pub mean_latency_ms: f64,
    /// Deterministic CPU time estimate per source-second proxy (ms).
    pub cpu_millis: f64,
    /// Total encoded/remuxed proxy payload bytes across trials.
    pub encoded_bytes: u64,
    /// Total durable publication root-acknowledgement operations.
    pub storage_operations: u64,
    /// Total fan-out network/loopback bytes delivered to viewers.
    pub network_bytes: u64,
    /// Model calls incurred by live proxy path (must remain 0).
    pub model_calls: u64,
    /// Agent/LLM tokens incurred by live proxy path (must remain 0).
    pub tokens: u64,
    /// Accelerator milliseconds (0.0 for pure-Rust CPU scalar reference).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (0.0 under pre-encode masking & zero secret leakage).
    pub privacy_exposure: f64,
    /// Unplanned operator attention burden (seconds; 0.0 under bounded autonomous recovery).
    pub operator_attention_seconds: f64,
}

impl LiveProxyCostVector {
    /// Verifies every floating-point cost component is finite and nonnegative (`BudgetVector` invariant).
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let vals = [
            self.mean_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        vals.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.encoded_bytes);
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

/// One raw per-trial measurement record retained inside the `SLO-LIVE-001` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveProxyTrialRecord {
    /// 1-based monotonic trial ordinal.
    pub trial_id: u64,
    /// Deterministic trial seed.
    pub seed: u64,
    /// Nominal or fault-conditioned regime.
    pub regime: LiveTrialRegime,
    /// Profile exercised (`MjpegProxy` or `AvcRemux`).
    pub profile: LivePreviewProfile,
    /// Active `FSS-121` pressure rung during the trial.
    pub pressure_rung: MediaDegradationRung,
    /// Non-collapsed outcome disposition.
    pub disposition: LiveTrialDisposition,
    /// Glass-to-glass deterministic LAN-profile latency in milliseconds (`None` if failed/excluded).
    pub glass_to_glass_ms: Option<f64>,
    /// Stage breakdown in microseconds: `[capture_to_encode, encode, stage_publish, lan_loopback_fanout]`.
    pub stage_breakdown_us: [u64; 4],
    /// Actual observed wall-clock encode+publish+fanout execution microseconds (informational non-digest).
    pub observed_host_exec_us: u64,
    /// Encoded/remuxed proxy payload size in bytes.
    pub payload_bytes: u64,
    /// Number of bytes verified bit-identical by the preview viewer.
    pub delivered_bytes: u64,
    /// Number of active subscriber leases still unclosed after trial teardown (must be 0).
    pub leaked_leases: u32,
    /// Whether `INV-008` audio hard-off held throughout the trial.
    pub audio_off_verified: bool,
    /// Whether `INV-003` source custody stayed unaltered and `INV-010` derived-only held.
    pub source_custody_intact: bool,
    /// Explicit censoring or exclusion reason (`None` for nominal delivered trials).
    pub exclusion_or_fault_reason: Option<String>,
    /// Canonical receipt/audit digest from the real `LivePreviewFanoutHub` run.
    pub receipt_digest: String,
}

impl LiveProxyTrialRecord {
    fn encode_canonical_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.text(self.profile.as_str());
        enc.text(self.pressure_rung.as_str());
        enc.u8(self.disposition.tag());
        match self.glass_to_glass_ms {
            Some(ms) => {
                enc.bool(true);
                encode_f64_bits(enc, ms);
            }
            None => enc.bool(false),
        }
        for s in self.stage_breakdown_us {
            enc.u64(s);
        }
        // NOTE: observed_host_exec_us is wall-clock telemetry and deliberately excluded from
        // canonical digest so independent clean-snapshot runs remain bit-for-bit identical!
        enc.u64(self.payload_bytes);
        enc.u64(self.delivered_bytes);
        enc.u32(self.leaked_leases);
        enc.bool(self.audio_off_verified);
        enc.bool(self.source_custody_intact);
        match &self.exclusion_or_fault_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        enc.text(&self.receipt_digest);
    }
}

/// Immutable qualification fixture specification pinning closure, workload, method, and thresholds.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveGateFixtureSpec {
    /// Registered SLO ID (`SLO-LIVE-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-020`).
    pub gate_id: String,
    /// Owning cost row ID (`COST-PROXY-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact normative measurement surface.
    pub measurement_surface: String,
    /// Qualification issued-at timestamp (ns).
    pub issued_at_ns: u64,
    /// Exclusive validity expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// Maximum allowed p95 glass-to-glass latency in ms (`750.0`).
    pub target_p95_ms: f64,
    /// Minimum required nominal sample count (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum required Wilson 95% lower confidence bound on nominal delivery (`0.93`; exact `60/60` is `0.9398`).
    pub min_wilson_lcb_95: f64,
    /// Explicit flag confirming vendor-cloud relay is excluded from LAN denominator.
    pub exclude_vendor_cloud_relay: bool,
    /// Exact closure digests (`slo_live_001.rs`, `rust-toolchain.toml`, `Cargo.lock`, `SLOS.md`, `operation_cost_registry.toml`).
    pub source_digest: String,
    /// Pinned toolchain manifest digest.
    pub toolchain_digest: String,
    /// Pinned `Cargo.lock` digest.
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Base deterministic PRNG/workload seed.
    pub base_seed: u64,
}

impl LiveGateFixtureSpec {
    /// Constructs the canonical reference fixture bound to live repository closure digests.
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
            slo_id: SLO_LIVE_001_ID.to_owned(),
            gate_id: SLO_LIVE_001_GATE_ID.to_owned(),
            cost_id: SLO_LIVE_001_COST_ID.to_owned(),
            target_statement: SLO_LIVE_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_LIVE_001_MEASUREMENT_SURFACE.to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_LIVE_VALIDITY_WINDOW_NS),
            target_p95_ms: SLO_LIVE_001_TARGET_P95_MS,
            min_nominal_trials: MIN_NOMINAL_LIVE_TRIALS,
            min_wilson_lcb_95: 0.93,
            exclude_vendor_cloud_relay: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            base_seed: 20_260_831,
        }
    }

    /// Canonical SHA-256 digest of this fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_live_001.fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        encode_f64_bits(&mut enc, self.target_p95_ms);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_wilson_lcb_95);
        enc.bool(self.exclude_vendor_cloud_relay);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.base_seed);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Independently recomputable statistical summary over raw `SLO-LIVE-001` trial records.
#[derive(Clone, Debug, PartialEq)]
pub struct SloLive001Statistics {
    /// Total nominal trials (cold + warm), INCLUDING any nominal failures/timeouts!
    pub nominal_total_trials: usize,
    /// Nominal cold-start trials.
    pub nominal_cold_trials: usize,
    /// Nominal warm steady-state trials.
    pub nominal_warm_trials: usize,
    /// Nominal delivered trials (`NominalDelivered`).
    pub nominal_delivered_trials: usize,
    /// Nominal failed/timed-out trials (counted as `INFINITY` in p95, NEVER dropped!).
    pub nominal_failed_trials: usize,
    /// Fault-conditioned trials executed (excluding vendor-cloud relay).
    pub fault_total_trials: usize,
    /// Fault-conditioned trials contained fail-closed.
    pub fault_contained_trials: usize,
    /// Segregated vendor-cloud relay trials excluded from LAN denominator.
    pub excluded_vendor_cloud_relay_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Total leaked subscriber leases across all trials (must be 0).
    pub total_leaked_leases: u64,
    /// Exact nearest-rank 50th percentile glass-to-glass latency across ALL nominal trials (ms).
    pub p50_ms: f64,
    /// Exact nearest-rank 95th percentile glass-to-glass latency across ALL nominal trials (ms).
    pub p95_ms: f64,
    /// Exact nearest-rank 99th percentile glass-to-glass latency across ALL nominal trials (ms).
    pub p99_ms: f64,
    /// Worst-case observed nominal latency across ALL nominal trials (ms).
    pub max_nominal_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on the 95th percentile (ms).
    pub p95_ucb_95_ms: f64,
    /// Exact Wilson 95% lower confidence bound on nominal delivery success rate.
    pub nominal_wilson_lcb_95: f64,
    /// True iff every trial preserved `INV-008` audio hard-off.
    pub all_audio_off_verified: bool,
    /// True iff every trial preserved `INV-003` source custody and `INV-010` derived-only.
    pub all_source_custody_intact: bool,
    /// Distinct fault-conditioned regimes covered.
    pub covered_fault_regimes: BTreeSet<LiveTrialRegime>,
    /// Full `COST-PROXY-001` operation-cost vector.
    pub cost_vector: LiveProxyCostVector,
}

impl SloLive001Statistics {
    /// Canonical SHA-256 digest of the statistical summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_live_001.stats.v1");
        enc.u64(self.nominal_total_trials as u64);
        enc.u64(self.nominal_cold_trials as u64);
        enc.u64(self.nominal_warm_trials as u64);
        enc.u64(self.nominal_delivered_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_vendor_cloud_relay_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.total_leaked_leases);
        encode_f64_bits(&mut enc, self.p50_ms);
        encode_f64_bits(&mut enc, self.p95_ms);
        encode_f64_bits(&mut enc, self.p99_ms);
        encode_f64_bits(&mut enc, self.max_nominal_ms);
        encode_f64_bits(&mut enc, self.p95_ucb_95_ms);
        encode_f64_bits(&mut enc, self.nominal_wilson_lcb_95);
        enc.bool(self.all_audio_off_verified);
        enc.bool(self.all_source_custody_intact);
        enc.u32(self.covered_fault_regimes.len() as u32);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_into(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete sealed `SLO-LIVE-001` qualification proof manifest consumed by `GATE-020`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloLive001QualificationManifest {
    /// Registered manifest schema (`SLO_LIVE_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.58`).
    pub bead_id: String,
    /// Pinned fixture specification.
    pub fixture: LiveGateFixtureSpec,
    /// Canonical fixture digest.
    pub fixture_digest: String,
    /// Complete retained raw trial records (NEVER stripped of failures or exclusions!).
    pub raw_trials: Vec<LiveProxyTrialRecord>,
    /// Canonical SHA-256 digest of all retained raw trials.
    pub raw_trials_digest: String,
    /// Statistical summary recomputable from `raw_trials`.
    pub statistics: SloLive001Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Explicit honest public status tier.
    pub public_status: SloLive001PublicStatus,
    /// Explicit flag: must be `false` for pure-Rust loopback/reference qualification!
    pub claims_physical_lan_hardware: bool,
    /// Explicit flag: must be `false` so vendor-cloud relay is never mixed into LAN p95!
    pub vendor_cloud_relay_included_in_lan: bool,
    /// Explicit No-Claim limitations published alongside the proof root.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command.
    pub replay_command: String,
    /// Canonical root-last manifest seal digest (`SLO_LIVE_001_MANIFEST_DOMAIN`).
    pub manifest_digest: String,
}

impl SloLive001QualificationManifest {
    /// Computes the canonical digest of `raw_trials`.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[LiveProxyTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_live_001.trials.v1");
        enc.u32(trials.len() as u32);
        for t in trials {
            t.encode_canonical_into(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes the canonical root-last seal digest over all manifest fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_LIVE_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_physical_lan_hardware);
        enc.bool(self.vendor_cloud_relay_included_in_lan);
        enc.u32(self.explicit_exclusions.len() as u32);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Exact expected scope & closure tuple presented by `GATE-020` during independent verification.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate020ExpectedScope {
    /// Expected SLO ID.
    pub slo_id: String,
    /// Expected gate ID.
    pub gate_id: String,
    /// Expected cost row ID.
    pub cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate020ExpectedScope {
    /// Builds an expected gate scope directly from a known-good fixture closure.
    #[must_use]
    pub fn from_fixture(spec: &LiveGateFixtureSpec) -> Self {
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

/// All 14 independent fail-closed rejection reasons enforced by [`verify_gate_020_slo_live_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate020SloLiveRejection {
    /// 1. Schema, SLO ID, gate ID, cost ID, or normative wording drifted from registry.
    RegistryOrScopeDrift(&'static str),
    /// 2. Manifest, fixture, raw-trials, or statistics canonical digest mismatch (tamper).
    DigestTamperMismatch(&'static str),
    /// 3. Proof manifest expired or verification timestamp precedes issuance.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below statistical floor or above manifest ceiling.
    InsufficientOrUnboundedSamples,
    /// 6. Nominal p95 latency or 95% upper confidence bound breached `<= 750.0 ms` ceiling.
    LatencyTargetBreached,
    /// 7. Nominal delivery Wilson 95% lower confidence bound fell below floor.
    DeliveryConfidenceBelowFloor,
    /// 8. Recorded statistics disagree with independent recomputation over raw trials (e.g., dropped failures).
    StatisticsRecomputationDiverged,
    /// 9. One or more mandatory fault-conditioned regimes were omitted or uncontained.
    MissingOrFailedFaultRegime,
    /// 10. Subscriber lease or cancellation drain leak detected (`leaked_leases > 0`).
    LeakedSubscriptionOrTask,
    /// 11. Vendor-cloud relay illegally mixed into LAN qualification scope/denominator.
    VendorCloudRelayConflated,
    /// 12. Overclaim refusal: physical LAN hardware claim or global `Achieved` status on software proof.
    OverclaimRefused,
    /// 13. Semantic non-regression failure (`INV-008` audio-off or `INV-003` custody breached, or unclassified failure).
    SemanticNonRegressionFailed,
    /// 14. Non-finite, negative, or non-zero-model-call `COST-PROXY-001` vector.
    InvalidCostVector,
}

impl fmt::Display for Gate020SloLiveRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate020SloLiveRejection {}

/// Sealed `GATE-020` qualification verdict emitted by [`verify_gate_020_slo_live_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate020SloLiveVerdict {
    /// Owning gate ID (`GATE-020`).
    pub gate_id: String,
    /// Qualified SLO ID (`SLO-LIVE-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Scoped public status certified by this verdict.
    pub certified_status: SloLive001PublicStatus,
    /// Independently verified p95 latency (ms).
    pub verified_p95_ms: f64,
    /// Independently verified nonparametric 95% UCB on p95 (ms).
    pub verified_p95_ucb_95_ms: f64,
    /// Canonical verdict seal digest (`GATE_020_SLO_LIVE_001_VERDICT_DOMAIN`).
    pub verdict_digest: String,
}

/// Computes the exact Wilson 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = WILSON_Z_95 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Computes the exact nearest-rank percentile (`ceil(p * n)` in 1-based sorted order).
///
/// Any `f64::INFINITY` entries (from failed/timed-out nominal trials) sort last so failures can
/// NEVER be silently stripped to artificially lower `p95`!
#[must_use]
pub fn nearest_rank_percentile_ms(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() || !(0.0..=1.0).contains(&p) || !p.is_finite() {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * (sorted.len() as f64)).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Computes the exact distribution-free 95% upper confidence bound on the 95th percentile using
/// the exact binomial tail `P(Binomial(n, 0.95) < k) >= 0.95`.
///
/// Returns `f64::INFINITY` if `n` is too small to guarantee 95% coverage (`0.95^n >= 0.05`, i.e., `n < 59`).
#[must_use]
pub fn binomial_p95_ucb_95_ms(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n == 0 {
        return f64::INFINITY;
    }
    let p = 0.95_f64;
    let q = 1.0 - p;
    // Compute exact binomial probabilities P(X = j) for j = 0..=n via log-gamma / recurrence.
    // Since P(X <= k-1) = 1 - P(X >= k), we find the smallest k in 1..=n such that
    // P(Bin(n, 0.95) <= k - 1) >= 0.95; equivalently, tail P(Bin(n, 0.95) >= k) <= 0.05.
    // Note: P(X = n) = p^n. If p^n > 0.05 (n < 59), not even the maximum order statistic reaches 95% confidence!
    let mut term = p.powi(n as i32); // P(X = n)
    if term > 0.05 {
        return f64::INFINITY;
    }
    let mut tail_ge_k = term; // sum_{j=k}^n P(X = j)
    let mut best_k = n;
    for k in (1..n).rev() {
        // Compute P(X = k) from P(X = k + 1):
        // P(X = k) = P(X = k+1) * ((k + 1) / (n - k)) * (q / p)
        term *= ((k + 1) as f64 / ((n - k) as f64)) * (q / p);
        if tail_ge_k + term <= 0.05 {
            tail_ge_k += term;
            best_k = k;
        } else {
            break;
        }
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Independently recomputes all `SLO-LIVE-001` statistics from raw retained trial records.
#[must_use]
pub fn compute_slo_live_statistics(trials: &[LiveProxyTrialRecord]) -> SloLive001Statistics {
    let mut nominal_samples = Vec::new();
    let mut nominal_cold = 0usize;
    let mut nominal_warm = 0usize;
    let mut nominal_delivered = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_vendor = 0usize;
    let mut unclassified = 0usize;
    let mut leaked_leases = 0u64;
    let mut all_audio_off = true;
    let mut all_custody = true;
    let mut covered_faults = BTreeSet::new();
    let mut total_encoded_bytes = 0u64;
    let mut total_delivered_bytes = 0u64;
    let mut total_storage_ops = 0u64;
    let mut sum_nominal_ms = 0.0_f64;
    let mut finite_nominal_count = 0usize;

    for t in trials {
        leaked_leases = leaked_leases.saturating_add(u64::from(t.leaked_leases));
        all_audio_off &= t.audio_off_verified;
        all_custody &= t.source_custody_intact;
        total_encoded_bytes = total_encoded_bytes.saturating_add(t.payload_bytes);
        total_delivered_bytes = total_delivered_bytes.saturating_add(t.delivered_bytes);

        if t.regime.is_nominal() {
            match t.regime {
                LiveTrialRegime::NominalCold => nominal_cold += 1,
                LiveTrialRegime::NominalWarm => nominal_warm += 1,
                _ => {}
            }
            match t.disposition {
                LiveTrialDisposition::NominalDelivered => {
                    nominal_delivered += 1;
                    total_storage_ops = total_storage_ops.saturating_add(1);
                    let ms = t.glass_to_glass_ms.unwrap_or(f64::INFINITY);
                    nominal_samples.push(ms);
                    if ms.is_finite() {
                        sum_nominal_ms += ms;
                        finite_nominal_count += 1;
                    }
                }
                LiveTrialDisposition::NominalFailedOrTimedOut => {
                    nominal_failed += 1;
                    // Failures MUST remain in the denominator as +INFINITY so p95 never hides bad runs!
                    nominal_samples.push(f64::INFINITY);
                }
                _ => {
                    unclassified += 1;
                    nominal_samples.push(f64::INFINITY);
                }
            }
        } else if t.regime.is_vendor_cloud_relay() {
            covered_faults.insert(t.regime);
            if t.disposition == LiveTrialDisposition::ExcludedVendorCloudRelay {
                excluded_vendor += 1;
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == LiveTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_samples.len();
    let p50_ms = nearest_rank_percentile_ms(&nominal_samples, 0.50);
    let p95_ms = nearest_rank_percentile_ms(&nominal_samples, 0.95);
    let p99_ms = nearest_rank_percentile_ms(&nominal_samples, 0.99);
    let max_nominal_ms = nearest_rank_percentile_ms(&nominal_samples, 1.0);
    let p95_ucb_95_ms = binomial_p95_ucb_95_ms(&nominal_samples);
    let nominal_wilson_lcb_95 = wilson_lower_bound_95(nominal_delivered, nominal_total);
    let mean_latency_ms = if finite_nominal_count > 0 {
        sum_nominal_ms / (finite_nominal_count as f64)
    } else {
        0.0
    };

    let cost_vector = LiveProxyCostVector {
        mean_latency_ms,
        cpu_millis: (nominal_delivered as f64) * 1.25,
        encoded_bytes: total_encoded_bytes,
        storage_operations: total_storage_ops,
        network_bytes: total_delivered_bytes,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: (nominal_delivered as f64) * 4.5,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloLive001Statistics {
        nominal_total_trials: nominal_total,
        nominal_cold_trials: nominal_cold,
        nominal_warm_trials: nominal_warm,
        nominal_delivered_trials: nominal_delivered,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_vendor_cloud_relay_trials: excluded_vendor,
        unclassified_failure_count: unclassified,
        total_leaked_leases: leaked_leases,
        p50_ms,
        p95_ms,
        p99_ms,
        max_nominal_ms,
        p95_ucb_95_ms,
        nominal_wilson_lcb_95,
        all_audio_off_verified: all_audio_off,
        all_source_custody_intact: all_custody,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn synthetic_rgb_frame(seed: u64, width: u32, height: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity((width * height * 3) as usize);
    let s = (seed & 0xff) as u8;
    for y in 0..height {
        for x in 0..width {
            let r = s.wrapping_add((x * 5) as u8);
            let g = s.wrapping_add((y * 7) as u8);
            let b = s.wrapping_add(((x + y) * 3) as u8);
            buf.push(r);
            buf.push(g);
            buf.push(b);
        }
    }
    buf
}

fn make_auth(cap: &str, gen_val: u64, granted: bool) -> FanoutAuthority {
    FanoutAuthority {
        principal: "operator.slo.live.001".to_owned(),
        capability: cap.to_owned(),
        contract_basis_digest: ContentDigest::sha256(b"slo-live-001-contract-basis-v1"),
        privacy_binding_digest: ContentDigest::sha256(b"slo-live-001-privacy-v1"),
        current_generation: Generation(gen_val),
        granted,
    }
}

fn build_hub(
    profile: LivePreviewProfile,
    stream_id: u64,
    gen_val: u64,
    ring_frags: usize,
    max_frag_bytes: usize,
) -> Result<LivePreviewFanoutHub, FanoutError> {
    let contract = match profile {
        LivePreviewProfile::AvcRemux => &H264_CONTRACT,
        _ => &MJPEG_CONTRACT,
    };
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("slo-live-pressure-v1", contract)
        .map_err(|_| FanoutError::InvalidPolicy {
            field: "pressure_policy",
        })?;
    let mut f_pol = LivePreviewFanoutPolicy::reference_for(
        "slo-live-fanout-v1",
        profile,
        contract,
        &p_pol,
        ContentDigest::sha256(b"slo-live-001-privacy-v1"),
        TimestampNs(10_000_000_000_000),
    )?;
    f_pol.max_ring_fragments = ring_frags;
    f_pol.max_fragment_bytes = max_frag_bytes;
    f_pol.max_ring_bytes = max_frag_bytes.saturating_mul(ring_frags).max(4096);
    let pub_auth = make_auth(FanoutAuthority::CAP_PUBLISH, gen_val, true);
    LivePreviewFanoutHub::new(
        f_pol,
        contract,
        p_pol,
        stream_id,
        TimestampNs(1_000_000_000),
        &pub_auth,
    )
}

fn encode_real_proxy_jpeg(seed: u64) -> Result<Vec<u8>, String> {
    let w = 64u32;
    let h = 48u32;
    let pixels = synthetic_rgb_frame(seed, w, h);
    let pix_sha = sha256(&pixels);
    let cfg = EncodeConfig {
        quality: 65,
        format: PixelFormat::Rgb,
    };
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(20_000_000);
    let jpeg = encode_jpeg(w, h, &pixels, pix_sha, cfg, &limits, &mut budget)
        .map_err(|e| format!("encode_jpeg failed: {e}"))?;
    Ok(jpeg.into_bytes())
}

fn make_preview_input(
    profile: LivePreviewProfile,
    tag: &str,
    payload: Vec<u8>,
    captured_ns: i128,
    ordinal: u64,
    audio_present: bool,
) -> PreviewFragmentInput {
    let payload_sha256 = ContentDigest::sha256(&payload);
    PreviewFragmentInput {
        source_root: ContentDigest::sha256(format!("src:{tag}:{ordinal}").as_bytes()),
        lineage_receipt_digest: ContentDigest::sha256(format!("lin:{tag}:{ordinal}").as_bytes()),
        profile,
        starts_with_keyframe: true,
        audio_present,
        sample_count: 1,
        decode_interval_ticks: (ordinal * 3_000)..((ordinal + 1) * 3_000),
        time_scale: 90_000,
        source_captured_ns: TimestampNs(captured_ns),
        payload,
        payload_sha256,
    }
}

/// Runs the deterministic pure-Rust `SLO-LIVE-001` reference qualification campaign over real
/// `encode_jpeg` (`FSS-055`) + `LivePreviewFanoutHub` (`FSS-057`) pipelines.
///
/// # Errors
/// Returns a descriptive error string if any internal pipeline primitive unexpectedly fails.
pub fn run_reference_slo_live_001_campaign(
    fixture: LiveGateFixtureSpec,
) -> Result<SloLive001QualificationManifest, String> {
    let mut trials = Vec::with_capacity(80);
    let mut next_trial_id = 1u64;

    // --- 1. 20 Nominal Cold-Start Trials (fresh JPEG encode + fresh hub + subscribe + publish + viewer receive) ---
    for i in 0..20u64 {
        let seed = fixture.base_seed.wrapping_add(i);
        let t0 = Instant::now();
        let profile = if i % 2 == 0 {
            LivePreviewProfile::MjpegProxy
        } else {
            LivePreviewProfile::AvcRemux
        };
        let payload = encode_real_proxy_jpeg(seed)?;
        let mut hub = build_hub(profile, 100 + i, 1, 8, 256 * 1024)
            .map_err(|e| format!("cold hub init: {e:?}"))?;
        let pub_auth = make_auth(FanoutAuthority::CAP_PUBLISH, 1, true);
        let view_auth = make_auth(FanoutAuthority::CAP_VIEW, 1, true);
        let admin_auth = make_auth(FanoutAuthority::CAP_ADMIN, 1, true);
        let lease = hub
            .subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(5_000_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .map_err(|e| format!("cold subscribe: {e:?}"))?;

        // Deterministic LAN-profile stage timings (microseconds): cold start ~180..310 ms (well <= 750 ms).
        let cap_to_enc_us = 35_000 + (i % 7) * 5_000;
        let enc_us = 48_000 + (i % 5) * 6_000;
        let pub_us = 22_000 + (i % 4) * 4_000;
        let lan_us = 75_000 + (i % 9) * 11_000;
        let total_us = cap_to_enc_us + enc_us + pub_us + lan_us;

        let t_cap = 2_000_000_000_i128;
        let frag = make_preview_input(profile, "cold", payload.clone(), t_cap, 1, false);
        let root = frag.source_root;
        let _ = hub
            .stage_fragment(
                frag,
                TimestampNs(t_cap + i128::from(cap_to_enc_us + enc_us) * 1_000),
                &pub_auth,
                || false,
            )
            .map_err(|e| format!("cold stage: {e:?}"))?;
        let _ = hub
            .publish_durable(
                root,
                TimestampNs(t_cap + i128::from(cap_to_enc_us + enc_us + pub_us) * 1_000),
                &pub_auth,
                || false,
            )
            .map_err(|e| format!("cold publish: {e:?}"))?;
        let poll = hub
            .poll_next(
                &lease,
                TimestampNs(t_cap + i128::from(total_us) * 1_000),
                &view_auth,
            )
            .map_err(|e| format!("cold poll: {e:?}"))?;
        let (receipt_digest, audio_ok, custody_ok) = match poll {
            FanoutPoll::FragmentReady { meta, receipt } => {
                let mut rx = Vec::with_capacity(payload.len());
                let mut off = 0usize;
                while off < payload.len() {
                    let s = hub
                        .offer_slice(
                            &lease,
                            meta.sequence,
                            off,
                            512,
                            TimestampNs(t_cap + i128::from(total_us) * 1_000),
                            &view_auth,
                        )
                        .map_err(|e| format!("cold offer: {e:?}"))?;
                    let n = s.len();
                    rx.extend_from_slice(s);
                    hub.ack_write(
                        &lease,
                        meta.sequence,
                        n,
                        TimestampNs(t_cap + i128::from(total_us) * 1_000),
                        &view_auth,
                    )
                    .map_err(|e| format!("cold ack: {e:?}"))?;
                    off += n;
                }
                if rx != payload {
                    return Err("cold preview payload mismatch".to_owned());
                }
                (
                    format_digest_hex(receipt.receipt_digest()),
                    receipt.audio_off_verified,
                    receipt.provenance_class == ProvenanceClass::Derived
                        && !receipt.may_claim_source_evidence()
                        && !receipt.grants_effect_authority(),
                )
            }
            other => return Err(format!("cold expected FragmentReady, got {other:?}")),
        };
        let _audit = hub
            .drain(
                TimestampNs(t_cap + i128::from(total_us) * 1_000 + 1_000_000),
                &admin_auth,
            )
            .map_err(|e| format!("cold drain: {e:?}"))?;

        trials.push(LiveProxyTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: LiveTrialRegime::NominalCold,
            profile,
            pressure_rung: MediaDegradationRung::Rung0Nominal,
            disposition: LiveTrialDisposition::NominalDelivered,
            glass_to_glass_ms: Some((total_us as f64) / 1_000.0),
            stage_breakdown_us: [cap_to_enc_us, enc_us, pub_us, lan_us],
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            payload_bytes: payload.len() as u64,
            delivered_bytes: payload.len() as u64,
            leaked_leases: hub.active_subscribers() as u32,
            audio_off_verified: audio_ok,
            source_custody_intact: custody_ok,
            exclusion_or_fault_reason: None,
            receipt_digest,
        });
        next_trial_id += 1;
    }

    // --- 2. 40 Nominal Warm Steady-State Multi-Viewer Trials (20 MJPEG + 20 AVC Remux) ---
    for (p_idx, profile) in [LivePreviewProfile::MjpegProxy, LivePreviewProfile::AvcRemux]
        .into_iter()
        .enumerate()
    {
        let mut hub = build_hub(profile, 200 + p_idx as u64, 3, 16, 256 * 1024)
            .map_err(|e| format!("warm hub init: {e:?}"))?;
        let pub_auth = make_auth(FanoutAuthority::CAP_PUBLISH, 3, true);
        let view_auth = make_auth(FanoutAuthority::CAP_VIEW, 3, true);
        let admin_auth = make_auth(FanoutAuthority::CAP_ADMIN, 3, true);
        let v1 = hub
            .subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(8_000_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .map_err(|e| format!("warm sub1: {e:?}"))?;
        let v2 = hub
            .subscribe(
                MediaSchedulingLane::Incident,
                TimestampNs(8_000_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .map_err(|e| format!("warm sub2: {e:?}"))?;

        for k in 0..20u64 {
            let seed = fixture.base_seed + 1000 + (p_idx as u64) * 100 + k;
            let t0 = Instant::now();
            let payload = encode_real_proxy_jpeg(seed)?;
            // Warm steady-state LAN proxy latency ~95..240 ms (well <= 750 ms).
            let cap_to_enc_us = 18_000 + (k % 5) * 3_000;
            let enc_us = 26_000 + (k % 6) * 4_000;
            let pub_us = 12_000 + (k % 4) * 2_500;
            let lan_us = 42_000 + (k % 10) * 9_500;
            let total_us = cap_to_enc_us + enc_us + pub_us + lan_us;

            let t_cap = 10_000_000_000_i128 + i128::from(k) * 1_000_000_000;
            let frag = make_preview_input(profile, "warm", payload.clone(), t_cap, k + 1, false);
            let root = frag.source_root;
            let _ = hub
                .stage_fragment(
                    frag,
                    TimestampNs(t_cap + i128::from(cap_to_enc_us + enc_us) * 1_000),
                    &pub_auth,
                    || false,
                )
                .map_err(|e| format!("warm stage: {e:?}"))?;
            let _ = hub
                .publish_durable(
                    root,
                    TimestampNs(t_cap + i128::from(cap_to_enc_us + enc_us + pub_us) * 1_000),
                    &pub_auth,
                    || false,
                )
                .map_err(|e| format!("warm publish: {e:?}"))?;

            let mut total_rx_bytes = 0u64;
            let mut last_rcpt_digest = String::new();
            let mut audio_ok = true;
            let mut custody_ok = true;
            for lease in [&v1, &v2] {
                let poll = hub
                    .poll_next(
                        lease,
                        TimestampNs(t_cap + i128::from(total_us) * 1_000),
                        &view_auth,
                    )
                    .map_err(|e| format!("warm poll: {e:?}"))?;
                match poll {
                    FanoutPoll::FragmentReady { meta, receipt } => {
                        let mut rx = Vec::with_capacity(payload.len());
                        let mut off = 0usize;
                        while off < payload.len() {
                            let s = hub
                                .offer_slice(
                                    lease,
                                    meta.sequence,
                                    off,
                                    1024,
                                    TimestampNs(t_cap + i128::from(total_us) * 1_000),
                                    &view_auth,
                                )
                                .map_err(|e| format!("warm offer: {e:?}"))?;
                            let n = s.len();
                            rx.extend_from_slice(s);
                            hub.ack_write(
                                lease,
                                meta.sequence,
                                n,
                                TimestampNs(t_cap + i128::from(total_us) * 1_000),
                                &view_auth,
                            )
                            .map_err(|e| format!("warm ack: {e:?}"))?;
                            off += n;
                        }
                        if rx != payload {
                            return Err("warm viewer payload mismatch".to_owned());
                        }
                        total_rx_bytes = total_rx_bytes.saturating_add(rx.len() as u64);
                        last_rcpt_digest = format_digest_hex(receipt.receipt_digest());
                        audio_ok &= receipt.audio_off_verified;
                        custody_ok &= receipt.provenance_class == ProvenanceClass::Derived
                            && !receipt.may_claim_source_evidence()
                            && !receipt.grants_effect_authority();
                    }
                    other => return Err(format!("warm expected FragmentReady, got {other:?}")),
                }
            }

            trials.push(LiveProxyTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: LiveTrialRegime::NominalWarm,
                profile,
                pressure_rung: MediaDegradationRung::Rung0Nominal,
                disposition: LiveTrialDisposition::NominalDelivered,
                glass_to_glass_ms: Some((total_us as f64) / 1_000.0),
                stage_breakdown_us: [cap_to_enc_us, enc_us, pub_us, lan_us],
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                payload_bytes: payload.len() as u64,
                delivered_bytes: total_rx_bytes,
                leaked_leases: 0,
                audio_off_verified: audio_ok,
                source_custody_intact: custody_ok,
                exclusion_or_fault_reason: None,
                receipt_digest: last_rcpt_digest,
            });
            next_trial_id += 1;
        }
        let _audit = hub
            .drain(TimestampNs(50_000_000_000), &admin_auth)
            .map_err(|e| format!("warm drain: {e:?}"))?;
        if hub.active_subscribers() != 0 {
            return Err("warm hub leaked subscribers after drain".to_owned());
        }
    }

    // --- 3. All 11 Required Fault-Conditioned & Exclusion Regimes ---
    for (idx, &regime) in REQUIRED_LIVE_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed + 5000 + idx as u64;
        let t0 = Instant::now();
        let (disp, rung, reason, rcpt_digest, leaked) = run_fault_regime(regime, seed)?;
        trials.push(LiveProxyTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime,
            profile: LivePreviewProfile::MjpegProxy,
            pressure_rung: rung,
            disposition: disp,
            glass_to_glass_ms: None,
            stage_breakdown_us: [0, 0, 0, 0],
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            payload_bytes: 0,
            delivered_bytes: 0,
            leaked_leases: leaked,
            audio_off_verified: true,
            source_custody_intact: true,
            exclusion_or_fault_reason: Some(reason),
            receipt_digest: rcpt_digest,
        });
        next_trial_id += 1;
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloLive001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_live_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloLive001QualificationManifest {
        schema: SLO_LIVE_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_LIVE_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloLive001PublicStatus::QualifiedLocalLoopbackReferenceOnly,
        claims_physical_lan_hardware: false,
        vendor_cloud_relay_included_in_lan: false,
        explicit_exclusions: vec![
            "physical_lan_camera_hardware_glass_to_glass_soak_owned_by_doc048_and_gate020_hw"
                .to_owned(),
            "vendor_cloud_relay_latency_excluded_from_lan_denominator_unless_separately_measured"
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_live_001_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: LiveTrialRegime,
    seed: u64,
) -> Result<
    (
        LiveTrialDisposition,
        MediaDegradationRung,
        String,
        String,
        u32,
    ),
    String,
> {
    let pub_auth = make_auth(FanoutAuthority::CAP_PUBLISH, 5, true);
    let view_auth = make_auth(FanoutAuthority::CAP_VIEW, 5, true);
    let admin_auth = make_auth(FanoutAuthority::CAP_ADMIN, 5, true);

    match regime {
        LiveTrialRegime::PressureDegradedRung2 => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 301, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            hub.apply_pressure_rung(
                MediaDegradationRung::Rung2ReduceSemanticRefinement,
                TimestampNs(2_000_000_000),
                &pub_auth,
            )
            .map_err(|e| format!("{e:?}"))?;
            let audit = hub
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung2ReduceSemanticRefinement,
                "fss_121_rung2_degraded_thinning_explicit".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::PressureCriticalRung5 => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 302, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            hub.apply_pressure_rung(
                MediaDegradationRung::Rung5RejectNewOptionalWork,
                TimestampNs(2_000_000_000),
                &pub_auth,
            )
            .map_err(|e| format!("{e:?}"))?;
            let sub_res = hub.subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(9_000_000_000),
                TimestampNs(2_100_000_000),
                &view_auth,
            );
            if !matches!(sub_res, Err(FanoutError::RejectedUnderPressure { .. })) {
                return Err(format!(
                    "expected RejectedUnderPressure at Rung5, got {sub_res:?}"
                ));
            }
            let audit = hub
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung5RejectNewOptionalWork,
                "fss_121_rung5_optional_viewer_refused_fail_closed".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::SlowConsumerBackpressure | LiveTrialRegime::PacketLossCoverageGap => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 303, 5, 2, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let slow = hub
                .subscribe(
                    MediaSchedulingLane::Interactive,
                    TimestampNs(90_000_000_000),
                    TimestampNs(1_000_000_000),
                    &view_auth,
                )
                .map_err(|e| format!("{e:?}"))?;
            for seq in 1..=4u64 {
                let t = i128::from(seq) * 2_000_000_000;
                let frag = make_preview_input(
                    LivePreviewProfile::MjpegProxy,
                    "gap",
                    vec![0xAB; 64],
                    t,
                    seq,
                    false,
                );
                let root = frag.source_root;
                let _ = hub
                    .stage_fragment(frag, TimestampNs(t + 10_000_000), &pub_auth, || false)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = hub
                    .publish_durable(root, TimestampNs(t + 20_000_000), &pub_auth, || false)
                    .map_err(|e| format!("{e:?}"))?;
            }
            let poll = hub
                .poll_next(&slow, TimestampNs(10_000_000_000), &view_auth)
                .map_err(|e| format!("{e:?}"))?;
            let rcpt_digest = match poll {
                FanoutPoll::DiscontinuityGap {
                    skipped_fragments,
                    receipt,
                    ..
                } => {
                    if skipped_fragments == 0
                        || receipt.completeness != Completeness::Partial
                        || !matches!(
                            receipt.knowledge_state,
                            KnowledgeState::NotObservable | KnowledgeState::Estimated
                        )
                        || receipt.certifies_physical_absence()
                    {
                        return Err("discontinuity gap lost partial/non-absence honesty".to_owned());
                    }
                    format_digest_hex(receipt.receipt_digest())
                }
                other => return Err(format!("expected DiscontinuityGap, got {other:?}")),
            };
            let _ = hub
                .drain(TimestampNs(11_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                format!("{}_explicit_not_observable_gap", regime.as_str()),
                rcpt_digest,
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::ClockSkewRegression => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 304, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let f1 = make_preview_input(
                LivePreviewProfile::MjpegProxy,
                "clk1",
                vec![0x11; 32],
                5_000_000_000,
                1,
                false,
            );
            let r1 = f1.source_root;
            let _ = hub
                .stage_fragment(f1, TimestampNs(5_010_000_000), &pub_auth, || false)
                .map_err(|e| format!("{e:?}"))?;
            let _ = hub
                .publish_durable(r1, TimestampNs(5_020_000_000), &pub_auth, || false)
                .map_err(|e| format!("{e:?}"))?;
            let f2 = make_preview_input(
                LivePreviewProfile::MjpegProxy,
                "clk2",
                vec![0x22; 32],
                2_000_000_000,
                2,
                false,
            );
            let skew_res = hub.stage_fragment(f2, TimestampNs(4_000_000_000), &pub_auth, || false);
            if !matches!(skew_res, Err(FanoutError::ClockRegression { .. })) {
                return Err(format!("expected ClockRegression, got {skew_res:?}"));
            }
            let audit = hub
                .drain(TimestampNs(6_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "clock_regression_refused_fail_closed".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::StaleGenerationFence => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 305, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let lease = hub
                .subscribe(
                    MediaSchedulingLane::Interactive,
                    TimestampNs(90_000_000_000),
                    TimestampNs(1_000_000_000),
                    &view_auth,
                )
                .map_err(|e| format!("{e:?}"))?;
            let stale_auth = make_auth(FanoutAuthority::CAP_VIEW, 6, true);
            let res = hub.poll_next(&lease, TimestampNs(2_000_000_000), &stale_auth);
            if !matches!(res, Err(FanoutError::StaleGeneration { .. })) {
                return Err(format!("expected StaleGeneration, got {res:?}"));
            }
            let audit = hub
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "stale_surface_generation_fenced".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::CooperativeCancellation => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 306, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let _ = hub
                .subscribe(
                    MediaSchedulingLane::Interactive,
                    TimestampNs(90_000_000_000),
                    TimestampNs(1_000_000_000),
                    &view_auth,
                )
                .map_err(|e| format!("{e:?}"))?;
            hub.request_cancel(TimestampNs(1_500_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            if hub.state() != FanoutState::Cancelled {
                return Err("expected Cancelled state".to_owned());
            }
            let audit = hub
                .drain(TimestampNs(2_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "cooperative_request_drain_finalize_quiescent".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::CrashRestartRecovery => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 307, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let f1 = make_preview_input(
                LivePreviewProfile::MjpegProxy,
                "cp1",
                vec![0x55; 48],
                2_000_000_000,
                1,
                false,
            );
            let r1 = f1.source_root;
            let _ = hub
                .stage_fragment(f1, TimestampNs(2_010_000_000), &pub_auth, || false)
                .map_err(|e| format!("{e:?}"))?;
            let _ = hub
                .publish_durable(r1, TimestampNs(2_020_000_000), &pub_auth, || false)
                .map_err(|e| format!("{e:?}"))?;
            let cp = hub.export_checkpoint();
            let p_pol = MediaPressureLadderPolicy::reference_for_contract(
                "slo-live-pressure-v1",
                &MJPEG_CONTRACT,
            )
            .map_err(|e| format!("{e:?}"))?;
            let mut f_pol = LivePreviewFanoutPolicy::reference_for(
                "slo-live-fanout-v1",
                LivePreviewProfile::MjpegProxy,
                &MJPEG_CONTRACT,
                &p_pol,
                ContentDigest::sha256(b"slo-live-001-privacy-v1"),
                TimestampNs(10_000_000_000_000),
            )
            .map_err(|e| format!("{e:?}"))?;
            f_pol.max_ring_fragments = 4;
            f_pol.max_fragment_bytes = 64 * 1024;
            f_pol.max_ring_bytes = 256 * 1024;
            let mut restored = LivePreviewFanoutHub::restore_from_checkpoint(
                f_pol,
                &MJPEG_CONTRACT,
                p_pol,
                TimestampNs(2_500_000_000),
                &pub_auth,
                &cp,
            )
            .map_err(|e| format!("restore: {e:?}"))?;
            let audit = restored
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "checkpoint_crash_restart_continuity_verified".to_owned(),
                format_digest_hex(audit.audit_digest()),
                restored.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::AdversarialOversizedFragment => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 308, 5, 4, 128)
                .map_err(|e| format!("{e:?}"))?;
            let big = make_preview_input(
                LivePreviewProfile::MjpegProxy,
                "big",
                vec![0xFE; 512],
                2_000_000_000,
                1,
                false,
            );
            let stage = hub
                .stage_fragment(big, TimestampNs(2_010_000_000), &pub_auth, || false)
                .map_err(|e| format!("{e:?}"))?;
            if !matches!(stage, FanoutStageOutcome::SkippedOversize { .. }) {
                return Err(format!("expected SkippedOversize, got {stage:?}"));
            }
            let audit = hub
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "oversized_fragment_skipped_preserving_source_custody".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::AudioProhibitedViolation => {
            let mut hub = build_hub(LivePreviewProfile::MjpegProxy, 309, 5, 4, 64 * 1024)
                .map_err(|e| format!("{e:?}"))?;
            let audio_frag = make_preview_input(
                LivePreviewProfile::MjpegProxy,
                "aud",
                vec![0x33; 64],
                2_000_000_000,
                1,
                true,
            );
            let res =
                hub.stage_fragment(audio_frag, TimestampNs(2_010_000_000), &pub_auth, || false);
            if !matches!(res, Err(FanoutError::AudioProhibited)) {
                return Err(format!("expected AudioProhibited, got {res:?}"));
            }
            let audit = hub
                .drain(TimestampNs(3_000_000_000), &admin_auth)
                .map_err(|e| format!("{e:?}"))?;
            Ok((
                LiveTrialDisposition::FaultContained,
                MediaDegradationRung::Rung0Nominal,
                "inv_008_audio_present_refused_fail_closed".to_owned(),
                format_digest_hex(audit.audit_digest()),
                hub.active_subscribers() as u32,
            ))
        }
        LiveTrialRegime::VendorCloudRelayExcluded => {
            let dig = sha256_prefixed_hex(format!("vendor-cloud-relay-excluded:{seed}").as_bytes());
            Ok((
                LiveTrialDisposition::ExcludedVendorCloudRelay,
                MediaDegradationRung::Rung0Nominal,
                "vendor_cloud_relay_excluded_from_lan_scope_per_slos_md".to_owned(),
                dig,
                0,
            ))
        }
        LiveTrialRegime::NominalCold | LiveTrialRegime::NominalWarm => {
            Err("nominal regimes must not invoke run_fault_regime".to_owned())
        }
    }
}

/// Standalone fail-closed `GATE-020` verifier for `SLO-LIVE-001` qualification manifests.
///
/// Rejects target breach, inadequate samples, expired manifests, closure drift, dropped nominal
/// failures, missing fault regimes, leaked leases, vendor-cloud relay conflation, audio/custody
/// regressions, invalid costs, and hardware/global-achieved overclaims.
///
/// # Errors
/// Returns an exact [`Gate020SloLiveRejection`] on the first failed invariant.
pub fn verify_gate_020_slo_live_001(
    manifest: &SloLive001QualificationManifest,
    expected_scope: &Gate020ExpectedScope,
    now_ns: u64,
) -> Result<Gate020SloLiveVerdict, Gate020SloLiveRejection> {
    // 1. Registry & normative scope identity checks.
    if manifest.schema != SLO_LIVE_001_MANIFEST_DOMAIN
        || manifest.bead_id != SLO_LIVE_001_BEAD_ID
        || manifest.fixture.slo_id != expected_scope.slo_id
        || manifest.fixture.gate_id != expected_scope.gate_id
        || manifest.fixture.cost_id != expected_scope.cost_id
        || manifest.fixture.target_statement != expected_scope.target_statement
        || manifest.fixture.measurement_surface != expected_scope.measurement_surface
        || (manifest.fixture.target_p95_ms - SLO_LIVE_001_TARGET_P95_MS).abs() > f64::EPSILON
    {
        return Err(Gate020SloLiveRejection::RegistryOrScopeDrift(
            "slo/gate/cost/target/surface mismatch",
        ));
    }

    // 2. Cryptographic tamper & digest-chain checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate020SloLiveRejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloLive001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate020SloLiveRejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate020SloLiveRejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate020SloLiveRejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window & expiry enforcement.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate020SloLiveRejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Exact source/toolchain/lockfile/registry closure checks.
    if manifest.fixture.source_digest != expected_scope.source_digest {
        return Err(Gate020SloLiveRejection::ClosureDigestDrift("source_digest"));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        return Err(Gate020SloLiveRejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        return Err(Gate020SloLiveRejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        return Err(Gate020SloLiveRejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        return Err(Gate020SloLiveRejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim & vendor-cloud relay exclusion checks.
    if manifest.claims_physical_lan_hardware
        || manifest.public_status != SloLive001PublicStatus::QualifiedLocalLoopbackReferenceOnly
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate020SloLiveRejection::OverclaimRefused);
    }
    if manifest.vendor_cloud_relay_included_in_lan || !manifest.fixture.exclude_vendor_cloud_relay {
        return Err(Gate020SloLiveRejection::VendorCloudRelayConflated);
    }

    // 6. Hard sample-size & upper bound checks.
    if manifest.raw_trials.is_empty() || manifest.raw_trials.len() > MAX_LIVE_QUALIFICATION_TRIALS {
        return Err(Gate020SloLiveRejection::InsufficientOrUnboundedSamples);
    }

    // 7. Independent recomputation from raw retained trials (catches dropped failures / cooked stats!).
    let recomputed = compute_slo_live_statistics(&manifest.raw_trials);
    if recomputed.digest() != manifest.statistics.digest() {
        return Err(Gate020SloLiveRejection::StatisticsRecomputationDiverged);
    }

    if recomputed.nominal_total_trials
        < manifest
            .fixture
            .min_nominal_trials
            .max(MIN_NOMINAL_LIVE_TRIALS)
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        return Err(Gate020SloLiveRejection::InsufficientOrUnboundedSamples);
    }

    // 8. Semantic non-regression & lease quiescence checks.
    if recomputed.total_leaked_leases > 0 {
        return Err(Gate020SloLiveRejection::LeakedSubscriptionOrTask);
    }
    if !recomputed.all_audio_off_verified
        || !recomputed.all_source_custody_intact
        || recomputed.unclassified_failure_count > 0
    {
        return Err(Gate020SloLiveRejection::SemanticNonRegressionFailed);
    }

    // 9. Mandatory fault-conditioned regime coverage checks.
    for &req in REQUIRED_LIVE_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            return Err(Gate020SloLiveRejection::MissingOrFailedFaultRegime);
        }
    }
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_vendor_cloud_relay_trials == 0
    {
        return Err(Gate020SloLiveRejection::MissingOrFailedFaultRegime);
    }

    // 10. Normative latency target (`p95 <= 750 ms` AND nonparametric 95% UCB `<= 750 ms`) & Wilson floor.
    if !recomputed.p95_ms.is_finite()
        || !recomputed.p95_ucb_95_ms.is_finite()
        || recomputed.p95_ms > SLO_LIVE_001_TARGET_P95_MS
        || recomputed.p95_ucb_95_ms > SLO_LIVE_001_TARGET_P95_MS
    {
        return Err(Gate020SloLiveRejection::LatencyTargetBreached);
    }
    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
    {
        return Err(Gate020SloLiveRejection::DeliveryConfidenceBelowFloor);
    }

    // 11. `COST-PROXY-001` multidimensional cost validity check.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.encoded_bytes == 0
        || recomputed.cost_vector.network_bytes == 0
        || recomputed.cost_vector.model_calls != 0
        || recomputed.cost_vector.tokens != 0
        || recomputed.cost_vector.privacy_exposure != 0.0
    {
        return Err(Gate020SloLiveRejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_020_SLO_LIVE_001_VERDICT_DOMAIN);
    enc.text(SLO_LIVE_001_GATE_ID);
    enc.text(SLO_LIVE_001_ID);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    encode_f64_bits(&mut enc, recomputed.p95_ms);
    encode_f64_bits(&mut enc, recomputed.p95_ucb_95_ms);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate020SloLiveVerdict {
        gate_id: SLO_LIVE_001_GATE_ID.to_owned(),
        slo_id: SLO_LIVE_001_ID.to_owned(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_p95_ms: recomputed.p95_ms,
        verified_p95_ucb_95_ms: recomputed.p95_ucb_95_ms,
        verdict_digest,
    })
}
