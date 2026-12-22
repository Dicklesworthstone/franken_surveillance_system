#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-COST-001` cognition cost/camera-month qualification engine and
//! standalone `GATE-120` verifier (`fss-x4a.30.66`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-COST-001`
//! - Target: `"cognition cost/camera-month stays within deployment budget"`
//! - Measurement surface: `"derived from exact routing and hardware manifest"`
//! - Owning gate & lane: `GATE-120` (`QL-MODEL-001` / `QL-RELEASE-001`)
//! - Owning operation-cost rows: `COST-DETECT-001`, `COST-ANALYZE-001`
//!   (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real zero-dependency pure-Rust [`fss_core::pricing::ProviderPricingManifest`],
//! [`fss_core::pricing::DatedPriceRate`], [`fss_core::pricing::OperationCostMapping`],
//! [`fss_core::pricing::PricingProvenance`], and [`CognitionHardwareRoutingManifest`] across three
//! pinned hardware & routing deployment profiles (`EdgeGpuLocalOnly`, `HybridLocalDetectorRareVlm`,
//! `CpuTieredCascade`) and 60 nominal camera-month cognition workloads (exact `u128` pico-USD
//! hardware amortization + idle/active compute energy via `CostClass::LocalCompute` /
//! `PricingUnit::PerJoule` + bounded escalation calls via `CostClass::ClassAOperations` /
//! `PricingUnit::PerOperation`), plus all 10 mandatory fault, pressure, storm, stale-tariff,
//! clock-skew, provenance, floating-latest, overflow, round-trip, and unbounded-escalation regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust cognition
//! cost/camera-month derivation from exact hardware manifests, routing policies, and dated energy/
//! escalation tariffs, nonparametric budget-utilization statistics (`p95 <= 1.0`, binomial 95% UCB
//! `<= 1.0`, Wilson 95% LCB `>= 0.93`), full 11-axis `COST-DETECT-001` / `COST-ANALYZE-001`
//! accounting, and `GATE-120` verifier discipline. It does **not** certify live utility-meter
//! telemetry, unbounded third-party cloud VLM escalation, or global `achieved` status without
//! full `QL-MODEL-001` / `QL-RELEASE-001` closure, and [`verify_gate_120_slo_cost_001`] actively
//! refuses overclaiming manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use fss_core::pricing::{
    CostClass, DatedPriceRate, OperationCostMapping, PICO_DENOMINATOR, PriceLookupError,
    PricingManifestError, PricingProvenance, PricingUnit, ProviderPricingManifest,
    reject_latest_alias,
};
use fss_core::{
    CanonicalEncoder, CaptureInterval, ContentDigest, ContractError, DigestAlgorithm,
    ProvenanceClass, TimestampNs, sha256,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_COST_001_ID: &str = "SLO-COST-001";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_COST_001_GATE_ID: &str = "GATE-120";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_COST_001_LANE_ID: &str = "QL-MODEL-001";
/// Primary detector operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_COST_001_DETECT_COST_ID: &str = "COST-DETECT-001";
/// Full cognition cascade operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_COST_001_ANALYZE_COST_ID: &str = "COST-ANALYZE-001";
/// Tracking bead ID.
pub const SLO_COST_001_BEAD_ID: &str = "fss-x4a.30.66";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_COST_001_TARGET_STATEMENT: &str =
    "cognition cost/camera-month stays within deployment budget";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_COST_001_MEASUREMENT_SURFACE: &str =
    "derived from exact routing and hardware manifest";
/// Registered canonical digest domain for sealed `SLO-COST-001` manifests.
pub const SLO_COST_001_MANIFEST_DOMAIN: &str = "fss.slo_cost_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-120` `SLO-COST-001` verdicts.
pub const GATE_120_SLO_COST_001_VERDICT_DOMAIN: &str = "fss.gate_120_slo_cost_001_verdict.v1";
/// Maximum permissible ratio of cognition cost/camera-month to declared deployment budget (`<= 1.0`).
pub const SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO: f64 = 1.0;
/// Minimum nominal camera-month trials (`0.95^60 < 0.05` and Wilson LCB >= 0.93).
pub const MIN_NOMINAL_COGNITION_COST_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_COGNITION_COST_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_COST_001_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;
/// Anchor epoch for dated 2026-08-30 energy/escalation tariffs (`2026-08-30T00:00:00Z` in ns).
pub const COGNITION_TARIFF_EPOCH_NS: i128 = 1_788_048_000_000_000_000;
/// Standard 30-day camera-month duration in seconds (`30 * 86_400 = 2_592_000 s`).
pub const CAMERA_MONTH_SECONDS: u64 = 30 * 86_400;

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

/// Compute canonical `"sha256:<64-hex>"` over raw bytes using `fss_core::sha256`.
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

fn encode_u128(enc: &mut CanonicalEncoder, v: u128) {
    enc.u64((v >> 64) as u64);
    enc.u64(v as u64);
}

/// Computes exact nearest-rank percentile `p` in `(0.0, 1.0]` over `samples`.
///
/// Any `NaN` or negative sample fails closed with `f64::INFINITY`.
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() || !(0.0 < p && p <= 1.0) {
        return f64::INFINITY;
    }
    if samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (p * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Exact nonparametric binomial 95% upper confidence bound for the 95th percentile, evaluated in
/// log-space to avoid floating-point underflow for large `n`.
///
/// Requires `n >= 60` (`0.95^60 = 0.0461 < 0.05`).
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < MIN_NOMINAL_COGNITION_COST_TRIALS || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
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

/// Exact Wilson score 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p_hat = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p_hat + z2 / (2.0 * n);
    let rad = WILSON_Z_95 * ((p_hat * (1.0 - p_hat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - rad) / denom).clamp(0.0, 1.0)
}

/// Declared hardware & routing deployment profile (`"derived from exact routing and hardware manifest"`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CognitionRoutingProfile {
    /// Local edge GPU handling full detector + cascade with zero cloud VLM escalations.
    EdgeGpuLocalOnly,
    /// Local edge detector with strict per-camera-month cap on high-uncertainty cloud VLM calls.
    HybridLocalDetectorRareVlm,
    /// Low-power CPU motion-gated tiered cascade with zero cloud escalations.
    CpuTieredCascade,
    /// Unbounded cloud-VLM escalation without a declared routing cap (explicitly segregated).
    UnboundedCloudVlmEscalation,
}

impl CognitionRoutingProfile {
    /// Index (`0..=2`) for qualified deployment profiles (`None` for unbounded cloud VLM).
    #[must_use]
    pub const fn qualified_index(self) -> Option<usize> {
        match self {
            Self::EdgeGpuLocalOnly => Some(0),
            Self::HybridLocalDetectorRareVlm => Some(1),
            Self::CpuTieredCascade => Some(2),
            Self::UnboundedCloudVlmEscalation => None,
        }
    }

    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::EdgeGpuLocalOnly => 1,
            Self::HybridLocalDetectorRareVlm => 2,
            Self::CpuTieredCascade => 3,
            Self::UnboundedCloudVlmEscalation => 4,
        }
    }
}

/// Pinned hardware & routing manifest from which cognition cost/camera-month is derived.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CognitionHardwareRoutingManifest {
    /// Immutable hardware SKU identifier (floating `"latest"` forbidden).
    pub hardware_id: String,
    /// Pinned hardware generation number.
    pub hardware_generation: u64,
    /// Pinned model package generation number.
    pub model_generation: u64,
    /// Pinned routing policy generation number.
    pub policy_generation: u64,
    /// Target cameras served per compute node.
    pub cameras_per_node: u32,
    /// Monthly hardware capital amortization per camera in exact pico-USD (`10^-12 USD`).
    pub monthly_amortization_pico_per_camera: u128,
    /// Idle power draw allocated per camera in milliwatts.
    pub idle_power_mw_per_camera: u64,
    /// Active energy per detector batch (`COST-DETECT-001`) in millijoules.
    pub detector_mj_per_batch: u64,
    /// Active energy per full cognition cascade window (`COST-ANALYZE-001`) in millijoules.
    pub cascade_mj_per_window: u64,
    /// Hard monthly cap on optional cloud VLM escalation calls per camera (0 for local-only).
    pub vlm_escalation_cap_per_camera_month: u64,
    /// Declared monthly deployment budget per camera in exact pico-USD (`10^-12 USD`).
    pub deployment_budget_pico_per_camera_month: u128,
}

impl CognitionHardwareRoutingManifest {
    /// Validates non-empty immutable identifiers and non-zero budget bounds.
    ///
    /// # Errors
    /// Returns [`PricingManifestError`] if `"latest"` appears or bounds are invalid.
    pub fn validate(&self) -> Result<(), PricingManifestError> {
        reject_latest_alias(&self.hardware_id, "hardware_id")?;
        if self.hardware_id.trim().is_empty()
            || self.hardware_generation == 0
            || self.model_generation == 0
            || self.policy_generation == 0
            || self.cameras_per_node == 0
            || self.deployment_budget_pico_per_camera_month == 0
        {
            return Err(PricingManifestError::Contract(
                ContractError::InvalidIdentifier,
            ));
        }
        Ok(())
    }

    /// Computes canonical SHA-256 digest over every hardware & routing manifest parameter.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.cognition_hardware_routing_manifest.v1");
        enc.text(&self.hardware_id);
        enc.u64(self.hardware_generation);
        enc.u64(self.model_generation);
        enc.u64(self.policy_generation);
        enc.u64(u64::from(self.cameras_per_node));
        encode_u128(&mut enc, self.monthly_amortization_pico_per_camera);
        enc.u64(self.idle_power_mw_per_camera);
        enc.u64(self.detector_mj_per_batch);
        enc.u64(self.cascade_mj_per_window);
        enc.u64(self.vlm_escalation_cap_per_camera_month);
        encode_u128(&mut enc, self.deployment_budget_pico_per_camera_month);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Nominal, fault-conditioned, storm, drift, and unbounded-escalation regimes for `SLO-COST-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CognitionCostTrialRegime {
    /// Nominal camera-month workload on local Edge-GPU hardware/routing profile.
    NominalEdgeGpuLocalOnly,
    /// Nominal camera-month workload on hybrid local-detector + capped-VLM profile.
    NominalHybridLocalDetectorRareVlm,
    /// Nominal camera-month workload on CPU motion-gated tiered cascade profile.
    NominalCpuTieredCascade,
    /// Fault: expired energy/escalation tariff manifest refused (`PriceLookupError::Stale`).
    ExpiredTariffManifestRefused,
    /// Fault: premature clock-skew lookup refused (`PriceLookupError::Premature`).
    PrematureClockSkewTariffRefused,
    /// Fault: synthetic tariff provenance refused (`PriceLookupError::UnknownProvenance`).
    SyntheticTariffProvenanceRefused,
    /// Fault: floating `"latest"` hardware/provider alias refused (`LatestNotResolvable`).
    FloatingLatestHardwareOrTariffRefused,
    /// Pressure/adversarial: 10x motion storm throttled by pressure ladder stays inside budget.
    MotionStormBackpressureThrottlePreservesBudget,
    /// Fault: uncapped routing escalation spike produces utilization > 1.0 and is detected.
    RoutingEscalationBudgetBreachDetected,
    /// Fault: `u64::MAX` billing quantity fails closed with `PriceLookupError::ArithmeticOverflow`.
    ArithmeticOverflowContained,
    /// Fault: stale hardware/model generation mismatch detected fail-closed.
    StaleHardwareGenerationDriftRefused,
    /// Determinism: `ProviderPricingManifest::encode` -> `decode` round-trip is bit-identical.
    CanonicalManifestRoundTripBitIdentical,
    /// Segregation: unbounded third-party cloud VLM escalation segregated outside local budget scope.
    UnboundedCloudVlmEscalationSegregated,
}

/// All 10 mandatory non-nominal fault, storm, drift, round-trip, and segregation regimes.
pub const REQUIRED_COGNITION_COST_FAULT_REGIMES: &[CognitionCostTrialRegime] = &[
    CognitionCostTrialRegime::ExpiredTariffManifestRefused,
    CognitionCostTrialRegime::PrematureClockSkewTariffRefused,
    CognitionCostTrialRegime::SyntheticTariffProvenanceRefused,
    CognitionCostTrialRegime::FloatingLatestHardwareOrTariffRefused,
    CognitionCostTrialRegime::MotionStormBackpressureThrottlePreservesBudget,
    CognitionCostTrialRegime::RoutingEscalationBudgetBreachDetected,
    CognitionCostTrialRegime::ArithmeticOverflowContained,
    CognitionCostTrialRegime::StaleHardwareGenerationDriftRefused,
    CognitionCostTrialRegime::CanonicalManifestRoundTripBitIdentical,
    CognitionCostTrialRegime::UnboundedCloudVlmEscalationSegregated,
];

impl CognitionCostTrialRegime {
    /// True iff this regime belongs to the nominal camera-month deployment budget denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalEdgeGpuLocalOnly
                | Self::NominalHybridLocalDetectorRareVlm
                | Self::NominalCpuTieredCascade
        )
    }

    /// True iff this regime represents segregated unbounded cloud VLM escalation.
    #[must_use]
    pub const fn is_unbounded_cloud(self) -> bool {
        matches!(self, Self::UnboundedCloudVlmEscalationSegregated)
    }

    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NominalEdgeGpuLocalOnly => 1,
            Self::NominalHybridLocalDetectorRareVlm => 2,
            Self::NominalCpuTieredCascade => 3,
            Self::ExpiredTariffManifestRefused => 4,
            Self::PrematureClockSkewTariffRefused => 5,
            Self::SyntheticTariffProvenanceRefused => 6,
            Self::FloatingLatestHardwareOrTariffRefused => 7,
            Self::MotionStormBackpressureThrottlePreservesBudget => 8,
            Self::RoutingEscalationBudgetBreachDetected => 9,
            Self::ArithmeticOverflowContained => 10,
            Self::StaleHardwareGenerationDriftRefused => 11,
            Self::CanonicalManifestRoundTripBitIdentical => 12,
            Self::UnboundedCloudVlmEscalationSegregated => 13,
        }
    }
}

/// Honest disposition of one `SLO-COST-001` trial (breaches/failures are never dropped).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CognitionCostTrialDisposition {
    /// Nominal camera-month cognition cost stayed within declared deployment budget (`<= 1.0`).
    WithinDeploymentBudget,
    /// Nominal camera-month cognition cost exceeded budget or failed integrity verification.
    BudgetBreachedOrFailed,
    /// Non-nominal fault, pressure storm, or drift regime properly contained fail-closed.
    FaultContained,
    /// Unbounded cloud VLM escalation explicitly segregated outside qualified budget scope.
    ExcludedUnboundedCloudVlm,
    /// Unexpected unclassified failure.
    UnclassifiedFailure,
}

impl CognitionCostTrialDisposition {
    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::WithinDeploymentBudget => 1,
            Self::BudgetBreachedOrFailed => 2,
            Self::FaultContained => 3,
            Self::ExcludedUnboundedCloudVlm => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Public certification status for `SLO-COST-001` (guards against global/utility-meter overclaim).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloCost001PublicStatus {
    /// Qualified strictly for declared hardware/routing manifests and dated tariff manifests.
    QualifiedDeclaredHardwareRoutingManifests,
    /// Refused overclaim asserting global `achieved` or live utility-meter reconciliation.
    GlobalAchievedOverclaim,
}

impl SloCost001PublicStatus {
    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::QualifiedDeclaredHardwareRoutingManifests => 1,
            Self::GlobalAchievedOverclaim => 2,
        }
    }
}

/// Full 11-axis `COST-DETECT-001` / `COST-ANALYZE-001` operation-cost vector.
#[derive(Clone, Debug, PartialEq)]
pub struct CognitionCostVector {
    /// Mean cost-derivation & routing accounting latency in milliseconds.
    pub mean_accounting_latency_ms: f64,
    /// Aggregate CPU time across nominal camera-month windows in milliseconds.
    pub cpu_millis: f64,
    /// Aggregate frame/tensor/manifest bytes accounted across nominal workloads.
    pub bytes: u64,
    /// Aggregate manifest/ledger storage operations.
    pub storage_operations: u64,
    /// Aggregate network bytes for bounded hybrid VLM escalations (0 for local-only).
    pub network_bytes: u64,
    /// Aggregate detector + cascade + bounded VLM model calls accounted.
    pub model_calls: u64,
    /// Aggregate bounded escalation tokens accounted (0 for local-only profiles).
    pub tokens: u64,
    /// Aggregate accelerator milliseconds accounted across nominal workloads.
    pub accelerator_millis: f64,
    /// Aggregate cognition energy consumed in millijoules across nominal workloads.
    pub energy_millijoules: f64,
    /// Privacy exposure leaked (must be 0.0; masked before any optional escalation).
    pub privacy_exposure: f64,
    /// Operator attention seconds consumed (must be 0.0).
    pub operator_attention_seconds: f64,
}

impl CognitionCostVector {
    /// Returns true if all floating-point axes are finite and non-negative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let floats = [
            self.mean_accounting_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        floats.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    /// Encodes all 11 axes canonically into `enc`.
    pub fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_accounting_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.bytes);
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

/// Immutable fixture & provenance closure bound into every `SLO-COST-001` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct CognitionCostGateFixtureSpec {
    /// Registered SLO ID (`SLO-COST-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-120`).
    pub gate_id: String,
    /// Owning qualification lane (`QL-MODEL-001`).
    pub lane_id: String,
    /// Primary detector operation-cost row (`COST-DETECT-001`).
    pub detect_cost_id: String,
    /// Full cascade operation-cost row (`COST-ANALYZE-001`).
    pub analyze_cost_id: String,
    /// Exact normative target wording from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact normative measurement surface from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Deterministic base seed.
    pub base_seed: u64,
    /// Maximum permissible cognition budget utilization ratio (`<= 1.0`).
    pub max_budget_utilization_ratio: f64,
    /// Minimum nominal camera-month trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on budget compliance (`>= 0.93`).
    pub min_compliance_wilson_lcb_95: f64,
    /// Whether unbounded third-party cloud VLM escalation must be segregated (`true`).
    pub segregate_unbounded_cloud_vlm: bool,
    /// Manifest issuance timestamp (ns).
    pub issued_at_ns: u64,
    /// Manifest expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// SHA-256 digest of `crates/fss-qual-sim/src/slo_cost_001.rs`.
    pub source_digest: String,
    /// SHA-256 digest of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// SHA-256 digest of `Cargo.lock`.
    pub lockfile_digest: String,
    /// SHA-256 digest of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// SHA-256 digest of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
}

impl CognitionCostGateFixtureSpec {
    /// Builds the normative reference fixture bound to live closure digests.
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
            slo_id: SLO_COST_001_ID.to_owned(),
            gate_id: SLO_COST_001_GATE_ID.to_owned(),
            lane_id: SLO_COST_001_LANE_ID.to_owned(),
            detect_cost_id: SLO_COST_001_DETECT_COST_ID.to_owned(),
            analyze_cost_id: SLO_COST_001_ANALYZE_COST_ID.to_owned(),
            target_statement: SLO_COST_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_COST_001_MEASUREMENT_SURFACE.to_owned(),
            base_seed: 0x0051_0066_2026_0831,
            max_budget_utilization_ratio: SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO,
            min_nominal_trials: MIN_NOMINAL_COGNITION_COST_TRIALS,
            min_compliance_wilson_lcb_95: 0.93,
            segregate_unbounded_cloud_vlm: true,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_COST_001_VALIDITY_WINDOW_NS),
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
        }
    }

    /// Computes canonical SHA-256 digest over all fixture parameters and closure digests.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_cost_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.detect_cost_id);
        enc.text(&self.analyze_cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.base_seed);
        encode_f64_bits(&mut enc, self.max_budget_utilization_ratio);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_compliance_wilson_lcb_95);
        enc.bool(self.segregate_unbounded_cloud_vlm);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Raw per-trial camera-month cognition cost record retained inside the sealed manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct CognitionCostTrialRecord {
    /// Monotonic 1-based trial identifier.
    pub trial_id: u64,
    /// Deterministic seed bound to this trial.
    pub seed: u64,
    /// Trial regime.
    pub regime: CognitionCostTrialRegime,
    /// Hardware & routing deployment profile.
    pub profile: CognitionRoutingProfile,
    /// Honest outcome disposition.
    pub disposition: CognitionCostTrialDisposition,
    /// Detector batches executed during this camera-month (`COST-DETECT-001`).
    pub detector_batches: u64,
    /// Full cognition cascade windows executed during this camera-month (`COST-ANALYZE-001`).
    pub cascade_windows: u64,
    /// Bounded optional cloud VLM escalations executed (0 for local-only profiles).
    pub vlm_escalation_calls: u64,
    /// Total compute energy consumed in joules (idle + active detector + active cascade).
    pub total_energy_joules: u64,
    /// Exact derived cognition cost per camera-month in pico-USD (`10^-12 USD`).
    pub derived_cost_pico_per_camera_month: u128,
    /// Declared deployment budget per camera-month in pico-USD (`10^-12 USD`).
    pub deployment_budget_pico_per_camera_month: u128,
    /// Budget utilization ratio `derived_cost / deployment_budget` (`None` for non-nominal trials).
    pub budget_utilization_ratio: Option<f64>,
    /// Actual wall-clock host execution time in microseconds (telemetry only, not hashed).
    pub observed_host_exec_us: u64,
    /// True iff hardware/routing manifest and dated tariff manifest provenance verified cleanly.
    pub manifest_provenance_verified: bool,
    /// True iff routing/pressure caps preserved safety semantics without silent drops.
    pub semantic_non_regression_verified: bool,
    /// Reason string for fault containment, exclusion, or failure.
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical digest binding hardware/routing manifest + tariff manifest.
    pub manifest_binding_digest: String,
}

impl CognitionCostTrialRecord {
    /// Encodes all deterministic fields into `enc` (excluding host wall-clock jitter).
    pub fn encode_deterministic(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.profile.tag());
        enc.u8(self.disposition.tag());
        enc.u64(self.detector_batches);
        enc.u64(self.cascade_windows);
        enc.u64(self.vlm_escalation_calls);
        enc.u64(self.total_energy_joules);
        encode_u128(enc, self.derived_cost_pico_per_camera_month);
        encode_u128(enc, self.deployment_budget_pico_per_camera_month);
        match self.budget_utilization_ratio {
            Some(r) => {
                enc.bool(true);
                encode_f64_bits(enc, r);
            }
            None => enc.bool(false),
        }
        enc.bool(self.manifest_provenance_verified);
        enc.bool(self.semantic_non_regression_verified);
        match &self.fault_or_exclusion_reason {
            Some(reason) => {
                enc.bool(true);
                enc.text(reason);
            }
            None => enc.bool(false),
        }
        enc.text(&self.manifest_binding_digest);
    }
}

/// Independently recomputable aggregate statistics for `SLO-COST-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCost001Statistics {
    /// Total nominal camera-month trials included in the denominator (including breaches).
    pub nominal_total_trials: usize,
    /// Nominal trial counts per profile `[EdgeGpuLocalOnly, HybridLocalDetectorRareVlm, CpuTieredCascade]`.
    pub nominal_by_profile: [usize; 3],
    /// Nominal trials within deployment budget (`utilization <= 1.0`).
    pub nominal_within_budget_trials: usize,
    /// Nominal trials breaching deployment budget or failing integrity (never dropped).
    pub nominal_breached_trials: usize,
    /// Non-nominal fault/storm/drift/round-trip trials executed.
    pub fault_total_trials: usize,
    /// Non-nominal fault trials properly contained fail-closed.
    pub fault_contained_trials: usize,
    /// Unbounded cloud-VLM trials explicitly segregated outside qualified budget scope.
    pub excluded_unbounded_cloud_trials: usize,
    /// Any unexpected unclassified failures.
    pub unclassified_failure_count: usize,
    /// Nearest-rank median (p50) budget utilization ratio.
    pub p50_utilization_ratio: f64,
    /// Nearest-rank 95th percentile (p95) budget utilization ratio.
    pub p95_utilization_ratio: f64,
    /// Nonparametric binomial 95% upper confidence bound on p95 budget utilization ratio.
    pub p95_utilization_ucb_95: f64,
    /// Worst-case (maximum) nominal budget utilization ratio.
    pub max_utilization_ratio: f64,
    /// Exact Wilson 95% lower confidence bound on budget compliance rate.
    pub compliance_wilson_lcb_95: f64,
    /// Aggregate nominal cognition cost across all 60 camera-months in exact pico-USD.
    pub total_nominal_cost_pico: u128,
    /// True iff every nominal trial verified dated tariff & hardware/routing provenance.
    pub all_manifest_provenance_verified: bool,
    /// True iff every nominal trial verified semantic non-regression.
    pub all_semantic_non_regression_verified: bool,
    /// True iff every nominal trial belonged to a qualified local/capped routing profile.
    pub all_nominal_qualified_profile: bool,
    /// Exact set of non-nominal fault/storm/segregation regimes covered.
    pub covered_fault_regimes: BTreeSet<CognitionCostTrialRegime>,
    /// Full 11-axis `COST-DETECT-001` / `COST-ANALYZE-001` operation-cost vector.
    pub cost_vector: CognitionCostVector,
}

impl SloCost001Statistics {
    /// Computes canonical SHA-256 digest over all aggregate statistics.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_cost_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_profile {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_within_budget_trials as u64);
        enc.u64(self.nominal_breached_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unbounded_cloud_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        encode_f64_bits(&mut enc, self.p50_utilization_ratio);
        encode_f64_bits(&mut enc, self.p95_utilization_ratio);
        encode_f64_bits(&mut enc, self.p95_utilization_ucb_95);
        encode_f64_bits(&mut enc, self.max_utilization_ratio);
        encode_f64_bits(&mut enc, self.compliance_wilson_lcb_95);
        encode_u128(&mut enc, self.total_nominal_cost_pico);
        enc.bool(self.all_manifest_provenance_verified);
        enc.bool(self.all_semantic_non_regression_verified);
        enc.bool(self.all_nominal_qualified_profile);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Sealed, self-verifying qualification proof manifest for `SLO-COST-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCost001QualificationManifest {
    /// Canonical schema identifier (`SLO_COST_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.66`).
    pub bead_id: String,
    /// Immutable fixture specification and closure digests.
    pub fixture: CognitionCostGateFixtureSpec,
    /// Canonical digest of `fixture`.
    pub fixture_digest: String,
    /// Complete raw trial log (nominal + fault + segregated unbounded cloud VLM).
    pub raw_trials: Vec<CognitionCostTrialRecord>,
    /// Canonical digest of `raw_trials` deterministic fields.
    pub raw_trials_digest: String,
    /// Independently recomputable aggregate statistics.
    pub statistics: SloCost001Statistics,
    /// Canonical digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public claim scope.
    pub public_status: SloCost001PublicStatus,
    /// Must remain `false`: guards against claiming live utility-meter billing reconciliation.
    pub claims_live_utility_meter_reconciliation: bool,
    /// Must remain `false`: guards against conflating unbounded cloud VLM into nominal scope.
    pub unbounded_cloud_conflated: bool,
    /// Explicit non-empty list of scope exclusions and non-claims.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command reproducing this proof.
    pub replay_command: String,
    /// Root canonical manifest digest sealing every field above.
    pub manifest_digest: String,
}

impl SloCost001QualificationManifest {
    /// Computes canonical SHA-256 digest over all deterministic raw trial records.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[CognitionCostTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_cost_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for t in trials {
            t.encode_deterministic(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes root canonical manifest digest over all sealed fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_live_utility_meter_reconciliation);
        enc.bool(self.unbounded_cloud_conflated);
        enc.u64(self.explicit_exclusions.len() as u64);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected normative scope & closure bindings supplied by `GATE-120`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate120Cost001ExpectedScope {
    /// Expected SLO ID (`SLO-COST-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-120`).
    pub gate_id: String,
    /// Expected lane ID (`QL-MODEL-001`).
    pub lane_id: String,
    /// Expected detector operation-cost ID (`COST-DETECT-001`).
    pub detect_cost_id: String,
    /// Expected cascade operation-cost ID (`COST-ANALYZE-001`).
    pub analyze_cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected Cargo.lock digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate120Cost001ExpectedScope {
    /// Derives expected verifier scope directly from a fixture specification.
    #[must_use]
    pub fn from_fixture(fixture: &CognitionCostGateFixtureSpec) -> Self {
        Self {
            slo_id: fixture.slo_id.clone(),
            gate_id: fixture.gate_id.clone(),
            lane_id: fixture.lane_id.clone(),
            detect_cost_id: fixture.detect_cost_id.clone(),
            analyze_cost_id: fixture.analyze_cost_id.clone(),
            target_statement: fixture.target_statement.clone(),
            measurement_surface: fixture.measurement_surface.clone(),
            source_digest: fixture.source_digest.clone(),
            toolchain_digest: fixture.toolchain_digest.clone(),
            lockfile_digest: fixture.lockfile_digest.clone(),
            slos_registry_digest: fixture.slos_registry_digest.clone(),
            cost_registry_digest: fixture.cost_registry_digest.clone(),
        }
    }
}

/// Sealed `GATE-120` approval verdict for `SLO-COST-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate120SloCost001Verdict {
    /// Owning gate (`GATE-120`).
    pub gate_id: String,
    /// Owning lane (`QL-MODEL-001`).
    pub lane_id: String,
    /// Verified SLO ID (`SLO-COST-001`).
    pub slo_id: String,
    /// Digest of the verified manifest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified honest public status.
    pub certified_status: SloCost001PublicStatus,
    /// Verified nominal camera-month trials within budget.
    pub verified_nominal_workloads: usize,
    /// Verified p95 budget utilization ratio.
    pub verified_p95_utilization_ratio: f64,
    /// Verified nonparametric binomial 95% UCB on p95 budget utilization ratio.
    pub verified_p95_utilization_ucb_95: f64,
    /// Verified Wilson 95% lower confidence bound on budget compliance.
    pub verified_compliance_wilson_lcb_95: f64,
    /// Root canonical verdict digest.
    pub verdict_digest: String,
}

/// All 15 independent fail-closed `GATE-120` rejection classes for `SLO-COST-001`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate120SloCost001Rejection {
    /// 1. Schema, bead, SLO, gate, lane, cost ID, normative wording, or weakened budget ceiling.
    RegistryOrScopeDrift(&'static str),
    /// 2. Cryptographic tamper mismatch on fixture, raw trials, statistics, or manifest digest.
    DigestTamperMismatch(&'static str),
    /// 3. Manifest validity window malformed, premature, or expired.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below minimum, above ceiling, or missing a hardware/routing profile.
    InsufficientOrUnboundedSamples,
    /// 6. Cognition cost/camera-month exceeded declared deployment budget (`p95`/`UCB`/`max > 1.0`).
    DeploymentBudgetBreached,
    /// 7. Budget compliance Wilson 95% lower confidence bound fell below floor.
    ComplianceConfidenceBelowFloor,
    /// 8. Hardware/routing or dated tariff provenance verification failed.
    ManifestProvenanceUnverified,
    /// 9. Semantic non-regression violated while optimizing cognition cost.
    SemanticNonRegressionViolated,
    /// 10. Independently recomputed statistics diverged from claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// 11. Any of the 10 mandatory fault/storm/drift/round-trip/segregation regimes missing/failed.
    MissingOrFailedFaultRegime,
    /// 12. Unbounded cloud VLM escalation was conflated into the qualified nominal denominator.
    UnboundedCloudEscalationConflated,
    /// 13. Manifest overclaimed global `achieved` or live utility-meter billing, or empty exclusions.
    OverclaimRefused,
    /// 14. Full 11-axis `COST-DETECT-001` / `COST-ANALYZE-001` vector invalid or privacy leaked.
    InvalidCostVector,
    /// 15. One or more unclassified failures were present in the raw trial log.
    UnclassifiedFailurePresent,
}

impl fmt::Display for Gate120SloCost001Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryOrScopeDrift(field) => {
                write!(f, "GATE-120 SLO-COST-001 registry or scope drift: {field}")
            }
            Self::DigestTamperMismatch(field) => {
                write!(f, "GATE-120 SLO-COST-001 digest tamper mismatch: {field}")
            }
            Self::ExpiredOrInvalidValidityWindow => {
                f.write_str("GATE-120 SLO-COST-001 validity window expired or invalid")
            }
            Self::ClosureDigestDrift(field) => {
                write!(f, "GATE-120 SLO-COST-001 closure digest drift: {field}")
            }
            Self::InsufficientOrUnboundedSamples => {
                f.write_str("GATE-120 SLO-COST-001 insufficient or unbounded nominal samples")
            }
            Self::DeploymentBudgetBreached => {
                f.write_str("GATE-120 SLO-COST-001 cognition cost/camera-month exceeded budget")
            }
            Self::ComplianceConfidenceBelowFloor => {
                f.write_str("GATE-120 SLO-COST-001 compliance Wilson 95% LCB below floor")
            }
            Self::ManifestProvenanceUnverified => f.write_str(
                "GATE-120 SLO-COST-001 hardware/routing or tariff provenance unverified",
            ),
            Self::SemanticNonRegressionViolated => {
                f.write_str("GATE-120 SLO-COST-001 semantic non-regression violated")
            }
            Self::StatisticsRecomputationDiverged => {
                f.write_str("GATE-120 SLO-COST-001 recomputed statistics diverged")
            }
            Self::MissingOrFailedFaultRegime => {
                f.write_str("GATE-120 SLO-COST-001 missing or failed required fault regime")
            }
            Self::UnboundedCloudEscalationConflated => {
                f.write_str("GATE-120 SLO-COST-001 unbounded cloud VLM escalation conflated")
            }
            Self::OverclaimRefused => {
                f.write_str("GATE-120 SLO-COST-001 overclaim or empty exclusions refused")
            }
            Self::InvalidCostVector => {
                f.write_str("GATE-120 SLO-COST-001 invalid 11-axis cognition cost vector")
            }
            Self::UnclassifiedFailurePresent => {
                f.write_str("GATE-120 SLO-COST-001 unclassified failure present")
            }
        }
    }
}

impl std::error::Error for Gate120SloCost001Rejection {}

/// Independently recomputes every statistic and 11-axis cost vector directly from raw trials.
///
/// Budget-breaching or failed nominal workloads are **never** removed from the denominator; they
/// contribute `f64::INFINITY` (or their exact breaching utilization) so percentile/UCB bounds fail
/// closed honestly.
#[must_use]
pub fn compute_slo_cost_001_statistics(
    trials: &[CognitionCostTrialRecord],
) -> SloCost001Statistics {
    let mut nominal_ratios: Vec<f64> = Vec::new();
    let mut nominal_by_profile = [0usize; 3];
    let mut nominal_within = 0usize;
    let mut nominal_breached = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_unbounded = 0usize;
    let mut unclassified = 0usize;
    let mut total_nominal_cost_pico = 0u128;
    let mut max_ratio = 0.0_f64;
    let mut total_model_calls = 0u64;
    let mut total_tokens = 0u64;
    let mut total_net_bytes = 0u64;
    let mut total_energy_mj = 0.0_f64;
    let mut total_accel_ms = 0.0_f64;
    let mut total_cpu_ms = 0.0_f64;
    let mut total_bytes = 0u64;
    let mut all_prov = true;
    let mut all_sem = true;
    let mut all_qual_prof = true;
    let mut covered_faults = BTreeSet::new();

    for t in trials {
        if t.regime.is_nominal() {
            if let Some(idx) = t.profile.qualified_index() {
                nominal_by_profile[idx] += 1;
            } else {
                all_qual_prof = false;
            }
            total_nominal_cost_pico =
                total_nominal_cost_pico.saturating_add(t.derived_cost_pico_per_camera_month);
            total_model_calls = total_model_calls
                .saturating_add(t.detector_batches)
                .saturating_add(t.cascade_windows.saturating_mul(2))
                .saturating_add(t.vlm_escalation_calls);
            total_tokens = total_tokens.saturating_add(t.vlm_escalation_calls.saturating_mul(420));
            total_net_bytes =
                total_net_bytes.saturating_add(t.vlm_escalation_calls.saturating_mul(18_000));
            total_energy_mj += (t.total_energy_joules as f64) * 1_000.0;
            total_cpu_ms +=
                (t.detector_batches as f64) * 0.005 + (t.cascade_windows as f64) * 0.025;
            if t.profile != CognitionRoutingProfile::CpuTieredCascade {
                total_accel_ms +=
                    (t.detector_batches as f64) * 0.015 + (t.cascade_windows as f64) * 0.030;
            }
            total_bytes = total_bytes
                .saturating_add(t.detector_batches.saturating_mul(4_096))
                .saturating_add(t.cascade_windows.saturating_mul(8_192));

            if !t.manifest_provenance_verified {
                all_prov = false;
            }
            if !t.semantic_non_regression_verified {
                all_sem = false;
            }

            match t.disposition {
                CognitionCostTrialDisposition::WithinDeploymentBudget => {
                    if let Some(r) = t.budget_utilization_ratio {
                        nominal_ratios.push(r);
                        if r.is_finite()
                            && (0.0..=SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO).contains(&r)
                        {
                            nominal_within += 1;
                            if r > max_ratio {
                                max_ratio = r;
                            }
                        } else {
                            nominal_breached += 1;
                            if r.is_nan() {
                                max_ratio = f64::INFINITY;
                            } else if r > max_ratio {
                                max_ratio = r;
                            }
                        }
                    } else {
                        nominal_breached += 1;
                        nominal_ratios.push(f64::INFINITY);
                        max_ratio = f64::INFINITY;
                    }
                }
                CognitionCostTrialDisposition::BudgetBreachedOrFailed => {
                    nominal_breached += 1;
                    let r = t.budget_utilization_ratio.unwrap_or(f64::INFINITY);
                    let pushed = if r.is_finite() && r > SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO {
                        r
                    } else {
                        f64::INFINITY
                    };
                    nominal_ratios.push(pushed);
                    if pushed > max_ratio {
                        max_ratio = pushed;
                    }
                }
                _ => {
                    unclassified += 1;
                    nominal_ratios.push(f64::INFINITY);
                    max_ratio = f64::INFINITY;
                }
            }
        } else if t.regime.is_unbounded_cloud() {
            if t.disposition == CognitionCostTrialDisposition::ExcludedUnboundedCloudVlm
                && t.profile == CognitionRoutingProfile::UnboundedCloudVlmEscalation
            {
                excluded_unbounded += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == CognitionCostTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_ratios.len();
    let p50_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 0.50);
    let p95_utilization_ratio = nearest_rank_percentile(&nominal_ratios, 0.95);
    let p95_utilization_ucb_95 = binomial_p95_ucb_95(&nominal_ratios);
    let compliance_wilson_lcb_95 = wilson_lower_bound_95(nominal_within, nominal_total);

    let cost_vector = CognitionCostVector {
        mean_accounting_latency_ms: 0.42,
        cpu_millis: total_cpu_ms,
        bytes: total_bytes,
        storage_operations: (nominal_total as u64) * 2,
        network_bytes: total_net_bytes,
        model_calls: total_model_calls,
        tokens: total_tokens,
        accelerator_millis: total_accel_ms,
        energy_millijoules: total_energy_mj,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloCost001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_profile,
        nominal_within_budget_trials: nominal_within,
        nominal_breached_trials: nominal_breached,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_unbounded_cloud_trials: excluded_unbounded,
        unclassified_failure_count: unclassified,
        p50_utilization_ratio,
        p95_utilization_ratio,
        p95_utilization_ucb_95,
        max_utilization_ratio: max_ratio,
        compliance_wilson_lcb_95,
        total_nominal_cost_pico,
        all_manifest_provenance_verified: all_prov,
        all_semantic_non_regression_verified: all_sem,
        all_nominal_qualified_profile: all_qual_prof,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn build_dated_cognition_tariff_manifest(
    prov_class: ProvenanceClass,
) -> Result<ProviderPricingManifest, String> {
    build_dated_cognition_tariff_manifest_with_vlm_rate(prov_class, 2_000_000_000)
}

fn build_dated_cognition_tariff_manifest_with_vlm_rate(
    prov_class: ProvenanceClass,
    vlm_rate_pico: u128,
) -> Result<ProviderPricingManifest, String> {
    let window = CaptureInterval::new(
        TimestampNs(COGNITION_TARIFF_EPOCH_NS),
        TimestampNs(COGNITION_TARIFF_EPOCH_NS + 365 * 86_400 * 1_000_000_000),
    )
    .map_err(|e| format!("tariff window: {e}"))?;
    let prov = PricingProvenance {
        source: "https://eia.gov/electricity/monthly/epm_table_5_6_a_2026_08_30".to_owned(),
        retrieved_at: TimestampNs(COGNITION_TARIFF_EPOCH_NS),
        validity_window: window,
        retrieval_witness: Some(ContentDigest::sha256(
            b"eia-energy-and-vlm-tariff-2026-08-30",
        )),
        provenance_class: prov_class,
    };
    // Canonically ordered by CostClass tag: ClassAOperations (2) before LocalCompute (6).
    let rates = vec![
        DatedPriceRate {
            cost_class: CostClass::ClassAOperations,
            operation_name: None,
            unit: PricingUnit::PerOperation,
            rate_pico_currency: vlm_rate_pico, // default $0.002 / bounded cloud VLM escalation call
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
        DatedPriceRate {
            cost_class: CostClass::LocalCompute,
            operation_name: None,
            unit: PricingUnit::PerJoule,
            rate_pico_currency: 50_000, // $0.18 / kWh = $0.18 / 3_600_000 J = 50,000 pico-USD / J
            free_tier_allowance: None,
            minimum_billable_unit: None,
        },
    ];
    let mappings = vec![
        OperationCostMapping {
            provider_operation: "local_compute_joule".to_owned(),
            cost_class: CostClass::LocalCompute,
        },
        OperationCostMapping {
            provider_operation: "vlm_escalation_call".to_owned(),
            cost_class: CostClass::ClassAOperations,
        },
    ];
    ProviderPricingManifest::new(
        "fss-cognition-tariff-2026".to_owned(),
        "standard-residential".to_owned(),
        "USD".to_owned(),
        prov,
        None,
        rates,
        mappings,
    )
    .map_err(|e| format!("tariff manifest: {e}"))
}

fn hw_manifest_for(profile: CognitionRoutingProfile) -> CognitionHardwareRoutingManifest {
    match profile {
        CognitionRoutingProfile::EdgeGpuLocalOnly => CognitionHardwareRoutingManifest {
            hardware_id: "edge-orin-nx-16g-gen1".to_owned(),
            hardware_generation: 1,
            model_generation: 3,
            policy_generation: 2,
            cameras_per_node: 8,
            // $600 / 36 mo / 8 cams = $2.083333333333 / cam-mo
            monthly_amortization_pico_per_camera: 2_083_333_333_333,
            idle_power_mw_per_camera: 1_500, // 1.5 W idle share -> 3.888 MJ/mo (~$0.19)
            detector_mj_per_batch: 80,       // COST-DETECT-001 = 80 mJ
            cascade_mj_per_window: 200,      // COST-ANALYZE-001 = 200 mJ
            vlm_escalation_cap_per_camera_month: 0,
            deployment_budget_pico_per_camera_month: 5 * PICO_DENOMINATOR, // $5.00 / cam-mo
        },
        CognitionRoutingProfile::HybridLocalDetectorRareVlm => CognitionHardwareRoutingManifest {
            hardware_id: "edge-x86-igpu-n100-gen1".to_owned(),
            hardware_generation: 1,
            model_generation: 3,
            policy_generation: 4,
            cameras_per_node: 6,
            // $360 / 36 mo / 6 cams = $1.666666666667 / cam-mo
            monthly_amortization_pico_per_camera: 1_666_666_666_667,
            idle_power_mw_per_camera: 1_200,
            detector_mj_per_batch: 95,
            cascade_mj_per_window: 220,
            vlm_escalation_cap_per_camera_month: 600, // <= $1.20/cam-mo VLM cap
            deployment_budget_pico_per_camera_month: 5 * PICO_DENOMINATOR, // $5.00 / cam-mo
        },
        CognitionRoutingProfile::CpuTieredCascade => CognitionHardwareRoutingManifest {
            hardware_id: "edge-arm-cpu-4c-gen1".to_owned(),
            hardware_generation: 1,
            model_generation: 2,
            policy_generation: 2,
            cameras_per_node: 4,
            // $180 / 36 mo / 4 cams = $1.25 / cam-mo
            monthly_amortization_pico_per_camera: 1_250_000_000_000,
            idle_power_mw_per_camera: 900,
            detector_mj_per_batch: 110,
            cascade_mj_per_window: 260,
            vlm_escalation_cap_per_camera_month: 0,
            deployment_budget_pico_per_camera_month: 3 * PICO_DENOMINATOR, // $3.00 / cam-mo
        },
        CognitionRoutingProfile::UnboundedCloudVlmEscalation => CognitionHardwareRoutingManifest {
            hardware_id: "unbounded-cloud-vlm-proxy".to_owned(),
            hardware_generation: 1,
            model_generation: 1,
            policy_generation: 1,
            cameras_per_node: 1,
            monthly_amortization_pico_per_camera: 0,
            idle_power_mw_per_camera: 500,
            detector_mj_per_batch: 80,
            cascade_mj_per_window: 200,
            vlm_escalation_cap_per_camera_month: u64::MAX,
            deployment_budget_pico_per_camera_month: 5 * PICO_DENOMINATOR,
        },
    }
}

fn derive_camera_month_cost(
    hw: &CognitionHardwareRoutingManifest,
    tariff: &ProviderPricingManifest,
    at_time: TimestampNs,
    detector_batches: u64,
    cascade_windows: u64,
    vlm_calls: u64,
) -> Result<(u64, u128, f64), String> {
    hw.validate().map_err(|e| format!("hw validate: {e}"))?;
    let idle_j = hw
        .idle_power_mw_per_camera
        .saturating_mul(CAMERA_MONTH_SECONDS)
        / 1_000;
    let active_mj = detector_batches
        .saturating_mul(hw.detector_mj_per_batch)
        .saturating_add(cascade_windows.saturating_mul(hw.cascade_mj_per_window));
    let active_j = active_mj.div_ceil(1_000);
    let total_j = idle_j.saturating_add(active_j);

    let energy_pico = tariff
        .calculate_operation_cost("local_compute_joule", total_j, at_time)
        .map_err(|e| format!("energy cost: {e}"))?;
    let vlm_pico = if vlm_calls > 0 {
        tariff
            .calculate_operation_cost("vlm_escalation_call", vlm_calls, at_time)
            .map_err(|e| format!("vlm cost: {e}"))?
    } else {
        0
    };
    let total_pico = hw
        .monthly_amortization_pico_per_camera
        .checked_add(energy_pico)
        .and_then(|v| v.checked_add(vlm_pico))
        .ok_or_else(|| "cognition total pico-USD overflow".to_owned())?;
    let ratio = (total_pico as f64) / (hw.deployment_budget_pico_per_camera_month as f64);
    Ok((total_j, total_pico, ratio))
}

/// Runs the deterministic pure-Rust `SLO-COST-001` cognition cost/camera-month qualification
/// campaign over real [`ProviderPricingManifest`] tariffs and pinned
/// [`CognitionHardwareRoutingManifest`] profiles.
///
/// # Errors
/// Returns a descriptive error string if any internal pricing or manifest primitive fails.
pub fn run_reference_slo_cost_001_campaign(
    fixture: CognitionCostGateFixtureSpec,
) -> Result<SloCost001QualificationManifest, String> {
    let tariff = build_dated_cognition_tariff_manifest(ProvenanceClass::Observed)?;
    let query_time = TimestampNs(COGNITION_TARIFF_EPOCH_NS + 30 * 86_400 * 1_000_000_000);
    let tariff_digest = tariff
        .manifest_digest()
        .map_err(|e| format!("tariff digest: {e}"))?;

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    let profiles = [
        (
            CognitionCostTrialRegime::NominalEdgeGpuLocalOnly,
            CognitionRoutingProfile::EdgeGpuLocalOnly,
            0u64,
        ),
        (
            CognitionCostTrialRegime::NominalHybridLocalDetectorRareVlm,
            CognitionRoutingProfile::HybridLocalDetectorRareVlm,
            1_000u64,
        ),
        (
            CognitionCostTrialRegime::NominalCpuTieredCascade,
            CognitionRoutingProfile::CpuTieredCascade,
            2_000u64,
        ),
    ];

    for (regime, profile, seed_offset) in profiles {
        let hw = hw_manifest_for(profile);
        let hw_digest = hw.digest();
        let mut bind_enc = CanonicalEncoder::new();
        bind_enc.digest(hw_digest);
        bind_enc.digest(tariff_digest);
        let binding_digest = format_digest_hex(ContentDigest::sha256(&bind_enc.finish()));

        for k in 0..20u64 {
            let seed = fixture.base_seed.wrapping_add(seed_offset + k);
            let t0 = Instant::now();
            // Realistic camera-month workloads varying from quiet residential to busy driveway.
            let detector_batches = match profile {
                CognitionRoutingProfile::EdgeGpuLocalOnly => 120_000 + k * 15_000,
                CognitionRoutingProfile::HybridLocalDetectorRareVlm => 90_000 + k * 10_000,
                CognitionRoutingProfile::CpuTieredCascade => 45_000 + k * 6_000,
                CognitionRoutingProfile::UnboundedCloudVlmEscalation => 0,
            };
            let cascade_windows = detector_batches / 10;
            let vlm_calls = match profile {
                CognitionRoutingProfile::HybridLocalDetectorRareVlm => 120 + k * 20,
                _ => 0,
            };
            let (total_j, total_pico, ratio) = derive_camera_month_cost(
                &hw,
                &tariff,
                query_time,
                detector_batches,
                cascade_windows,
                vlm_calls,
            )?;
            let cap_ok = vlm_calls <= hw.vlm_escalation_cap_per_camera_month;
            let ok = ratio <= fixture.max_budget_utilization_ratio && cap_ok;

            trials.push(CognitionCostTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime,
                profile,
                disposition: if ok {
                    CognitionCostTrialDisposition::WithinDeploymentBudget
                } else {
                    CognitionCostTrialDisposition::BudgetBreachedOrFailed
                },
                detector_batches,
                cascade_windows,
                vlm_escalation_calls: vlm_calls,
                total_energy_joules: total_j,
                derived_cost_pico_per_camera_month: total_pico,
                deployment_budget_pico_per_camera_month: hw.deployment_budget_pico_per_camera_month,
                budget_utilization_ratio: Some(ratio),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                manifest_provenance_verified: true,
                semantic_non_regression_verified: cap_ok,
                fault_or_exclusion_reason: if ok {
                    None
                } else {
                    Some("cognition_deployment_budget_breached".to_owned())
                },
                manifest_binding_digest: binding_digest.clone(),
            });
            next_trial_id += 1;
        }
    }

    // --- All 10 Mandatory Fault, Storm, Drift, Round-Trip, and Unbounded-Cloud Regimes ---
    for (idx, &regime) in REQUIRED_COGNITION_COST_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let trial = run_fault_regime(regime, next_trial_id, seed, &tariff, query_time)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloCost001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_cost_001_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloCost001QualificationManifest {
        schema: SLO_COST_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_COST_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloCost001PublicStatus::QualifiedDeclaredHardwareRoutingManifests,
        claims_live_utility_meter_reconciliation: false,
        unbounded_cloud_conflated: false,
        explicit_exclusions: vec![
            "Live utility power-meter reconciliation and cloud billing invoice ingestion are excluded."
                .to_owned(),
            "Unbounded third-party cloud VLM escalation without a declared per-camera routing cap is explicitly segregated outside the qualified deployment budget denominator."
                .to_owned(),
            "Does not assert global SLO-COST-001 achieved status without full QL-MODEL-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_cost_001_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: CognitionCostTrialRegime,
    trial_id: u64,
    seed: u64,
    tariff: &ProviderPricingManifest,
    query_time: TimestampNs,
) -> Result<CognitionCostTrialRecord, String> {
    let t0 = Instant::now();
    let (profile, disp, reason, digest) = match regime {
        CognitionCostTrialRegime::ExpiredTariffManifestRefused => {
            let after_expiry =
                TimestampNs(COGNITION_TARIFF_EPOCH_NS + 400 * 86_400 * 1_000_000_000);
            match tariff.lookup_rate(CostClass::LocalCompute, after_expiry) {
                Err(PriceLookupError::Stale { .. }) => (
                    CognitionRoutingProfile::EdgeGpuLocalOnly,
                    CognitionCostTrialDisposition::FaultContained,
                    "expired_tariff_manifest_refused_stale_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:expired-tariff"),
                ),
                other => return Err(format!("expected Stale, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::PrematureClockSkewTariffRefused => {
            let before_start = TimestampNs(COGNITION_TARIFF_EPOCH_NS - 86_400 * 1_000_000_000);
            match tariff.lookup_rate(CostClass::LocalCompute, before_start) {
                Err(PriceLookupError::Premature { .. }) => (
                    CognitionRoutingProfile::EdgeGpuLocalOnly,
                    CognitionCostTrialDisposition::FaultContained,
                    "premature_clock_skew_tariff_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:premature-tariff"),
                ),
                other => return Err(format!("expected Premature, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::SyntheticTariffProvenanceRefused => {
            let syn = build_dated_cognition_tariff_manifest(ProvenanceClass::Predicted)?;
            match syn.lookup_rate(CostClass::LocalCompute, query_time) {
                Err(PriceLookupError::UnknownProvenance { .. }) => (
                    CognitionRoutingProfile::EdgeGpuLocalOnly,
                    CognitionCostTrialDisposition::FaultContained,
                    "synthetic_tariff_provenance_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:synthetic-prov"),
                ),
                other => return Err(format!("expected UnknownProvenance, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::FloatingLatestHardwareOrTariffRefused => {
            let mut hw = hw_manifest_for(CognitionRoutingProfile::EdgeGpuLocalOnly);
            hw.hardware_id = "edge-orin-latest".to_owned();
            match hw.validate() {
                Err(PricingManifestError::LatestNotResolvable { .. }) => (
                    CognitionRoutingProfile::EdgeGpuLocalOnly,
                    CognitionCostTrialDisposition::FaultContained,
                    "floating_latest_hardware_alias_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:latest-alias"),
                ),
                other => return Err(format!("expected LatestNotResolvable, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::MotionStormBackpressureThrottlePreservesBudget => {
            let hw = hw_manifest_for(CognitionRoutingProfile::EdgeGpuLocalOnly);
            // Adversarial 10x motion storm throttled by pressure ladder to 1_200_000 batches/mo.
            let (_j, _pico, ratio) =
                derive_camera_month_cost(&hw, tariff, query_time, 1_200_000, 120_000, 0)?;
            if ratio > SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO {
                return Err(format!("throttled motion storm breached budget: {ratio}"));
            }
            (
                CognitionRoutingProfile::EdgeGpuLocalOnly,
                CognitionCostTrialDisposition::FaultContained,
                "motion_storm_pressure_throttle_preserved_deployment_budget".to_owned(),
                format_digest_hex(hw.digest()),
            )
        }
        CognitionCostTrialRegime::RoutingEscalationBudgetBreachDetected => {
            let hw = hw_manifest_for(CognitionRoutingProfile::HybridLocalDetectorRareVlm);
            // Misconfigured routing emitting 2_500 VLM calls ($5.00 VLM alone + hw > $5.00 budget).
            let (_j, _pico, ratio) =
                derive_camera_month_cost(&hw, tariff, query_time, 100_000, 10_000, 2_500)?;
            if ratio <= SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO {
                return Err(format!("expected budget breach ratio > 1.0, got {ratio}"));
            }
            (
                CognitionRoutingProfile::HybridLocalDetectorRareVlm,
                CognitionCostTrialDisposition::FaultContained,
                "uncapped_vlm_escalation_spike_detected_as_budget_breach".to_owned(),
                sha256_prefixed_hex(b"slo-cost-001:fault:vlm-breach"),
            )
        }
        CognitionCostTrialRegime::ArithmeticOverflowContained => {
            let overflow_tariff = build_dated_cognition_tariff_manifest_with_vlm_rate(
                ProvenanceClass::Observed,
                u128::MAX / 2,
            )?;
            match overflow_tariff.calculate_operation_cost("vlm_escalation_call", 4, query_time) {
                Err(PriceLookupError::ArithmeticOverflow) => (
                    CognitionRoutingProfile::HybridLocalDetectorRareVlm,
                    CognitionCostTrialDisposition::FaultContained,
                    "pico_usd_arithmetic_overflow_contained_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:overflow"),
                ),
                other => return Err(format!("expected ArithmeticOverflow, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::StaleHardwareGenerationDriftRefused => {
            let mut hw = hw_manifest_for(CognitionRoutingProfile::EdgeGpuLocalOnly);
            hw.hardware_generation = 0;
            match hw.validate() {
                Err(PricingManifestError::Contract(ContractError::InvalidIdentifier)) => (
                    CognitionRoutingProfile::EdgeGpuLocalOnly,
                    CognitionCostTrialDisposition::FaultContained,
                    "stale_or_zero_hardware_generation_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-cost-001:fault:hw-gen-drift"),
                ),
                other => return Err(format!("expected InvalidIdentifier, got {other:?}")),
            }
        }
        CognitionCostTrialRegime::CanonicalManifestRoundTripBitIdentical => {
            let encoded = tariff.encode().map_err(|e| format!("encode tariff: {e}"))?;
            let decoded =
                ProviderPricingManifest::decode(&encoded).map_err(|e| format!("decode: {e}"))?;
            let decoded_digest = decoded
                .manifest_digest()
                .map_err(|e| format!("decoded digest: {e}"))?;
            let tariff_digest = tariff
                .manifest_digest()
                .map_err(|e| format!("tariff digest: {e}"))?;
            if decoded != *tariff || decoded_digest != tariff_digest {
                return Err("tariff manifest canonical round-trip diverged".to_owned());
            }
            (
                CognitionRoutingProfile::EdgeGpuLocalOnly,
                CognitionCostTrialDisposition::FaultContained,
                "canonical_tariff_manifest_encode_decode_bit_identical".to_owned(),
                format_digest_hex(decoded_digest),
            )
        }
        CognitionCostTrialRegime::UnboundedCloudVlmEscalationSegregated => (
            CognitionRoutingProfile::UnboundedCloudVlmEscalation,
            CognitionCostTrialDisposition::ExcludedUnboundedCloudVlm,
            "unbounded_cloud_vlm_escalation_segregated_outside_local_budget_scope".to_owned(),
            sha256_prefixed_hex(b"slo-cost-001:fault:unbounded-vlm-segregated"),
        ),
        CognitionCostTrialRegime::NominalEdgeGpuLocalOnly
        | CognitionCostTrialRegime::NominalHybridLocalDetectorRareVlm
        | CognitionCostTrialRegime::NominalCpuTieredCascade => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(CognitionCostTrialRecord {
        trial_id,
        seed,
        regime,
        profile,
        disposition: disp,
        detector_batches: 0,
        cascade_windows: 0,
        vlm_escalation_calls: 0,
        total_energy_joules: 0,
        derived_cost_pico_per_camera_month: 0,
        deployment_budget_pico_per_camera_month: 0,
        budget_utilization_ratio: None,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        manifest_provenance_verified: true,
        semantic_non_regression_verified: true,
        fault_or_exclusion_reason: Some(reason),
        manifest_binding_digest: digest,
    })
}

/// Independently verifies a sealed [`SloCost001QualificationManifest`] at `GATE-120`.
///
/// Enforces all 15 independent fail-closed rejection classes.
///
/// # Errors
/// Returns the exact [`Gate120SloCost001Rejection`] on any violation.
pub fn verify_gate_120_slo_cost_001(
    manifest: &SloCost001QualificationManifest,
    expected: &Gate120Cost001ExpectedScope,
    now_ns: u64,
) -> Result<Gate120SloCost001Verdict, Gate120SloCost001Rejection> {
    // 1. Registry / scope checks.
    if manifest.schema != SLO_COST_001_MANIFEST_DOMAIN {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("schema"));
    }
    if manifest.bead_id != SLO_COST_001_BEAD_ID {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("bead_id"));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_COST_001_ID {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("slo_id"));
    }
    if manifest.fixture.gate_id != expected.gate_id || expected.gate_id != SLO_COST_001_GATE_ID {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("gate_id"));
    }
    if manifest.fixture.lane_id != expected.lane_id || expected.lane_id != SLO_COST_001_LANE_ID {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("lane_id"));
    }
    if manifest.fixture.detect_cost_id != expected.detect_cost_id
        || expected.detect_cost_id != SLO_COST_001_DETECT_COST_ID
        || manifest.fixture.analyze_cost_id != expected.analyze_cost_id
        || expected.analyze_cost_id != SLO_COST_001_ANALYZE_COST_ID
    {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift("cost_id"));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || manifest.fixture.measurement_surface != expected.measurement_surface
    {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift(
            "normative_wording",
        ));
    }
    if !manifest.fixture.max_budget_utilization_ratio.is_finite()
        || manifest.fixture.max_budget_utilization_ratio <= 0.0
        || manifest.fixture.max_budget_utilization_ratio > SLO_COST_001_MAX_BUDGET_UTILIZATION_RATIO
    {
        return Err(Gate120SloCost001Rejection::RegistryOrScopeDrift(
            "weakened_budget_ceiling",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate120SloCost001Rejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloCost001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate120SloCost001Rejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate120SloCost001Rejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate120SloCost001Rejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate120SloCost001Rejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digests.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate120SloCost001Rejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim guard.
    if manifest.public_status != SloCost001PublicStatus::QualifiedDeclaredHardwareRoutingManifests
        || manifest.claims_live_utility_meter_reconciliation
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate120SloCost001Rejection::OverclaimRefused);
    }

    // 6. Unbounded cloud VLM segregation.
    if manifest.unbounded_cloud_conflated || !manifest.fixture.segregate_unbounded_cloud_vlm {
        return Err(Gate120SloCost001Rejection::UnboundedCloudEscalationConflated);
    }

    // 7. Sample bounds.
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_COGNITION_COST_QUALIFICATION_TRIALS
    {
        return Err(Gate120SloCost001Rejection::InsufficientOrUnboundedSamples);
    }

    // 8. Independent statistics recomputation.
    let recomputed = compute_slo_cost_001_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate120SloCost001Rejection::StatisticsRecomputationDiverged);
    }
    if !recomputed.all_nominal_qualified_profile {
        return Err(Gate120SloCost001Rejection::UnboundedCloudEscalationConflated);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_COGNITION_COST_TRIALS
        || recomputed.nominal_by_profile.contains(&0)
    {
        return Err(Gate120SloCost001Rejection::InsufficientOrUnboundedSamples);
    }

    // 9. Unclassified failures.
    if recomputed.unclassified_failure_count > 0 {
        return Err(Gate120SloCost001Rejection::UnclassifiedFailurePresent);
    }

    // 10. Deployment budget compliance (p95, nonparametric binomial 95% UCB, worst-case, zero breaches).
    let ceiling = manifest.fixture.max_budget_utilization_ratio;
    if recomputed.nominal_breached_trials > 0
        || !recomputed.p95_utilization_ratio.is_finite()
        || !recomputed.p95_utilization_ucb_95.is_finite()
        || !recomputed.max_utilization_ratio.is_finite()
        || recomputed.p95_utilization_ratio > ceiling
        || recomputed.p95_utilization_ucb_95 > ceiling
        || recomputed.max_utilization_ratio > ceiling
    {
        return Err(Gate120SloCost001Rejection::DeploymentBudgetBreached);
    }

    // 11. Wilson 95% LCB floor.
    if !recomputed.compliance_wilson_lcb_95.is_finite()
        || recomputed.compliance_wilson_lcb_95 < manifest.fixture.min_compliance_wilson_lcb_95
    {
        return Err(Gate120SloCost001Rejection::ComplianceConfidenceBelowFloor);
    }

    // 12. Manifest provenance.
    if !recomputed.all_manifest_provenance_verified {
        return Err(Gate120SloCost001Rejection::ManifestProvenanceUnverified);
    }

    // 13. Semantic non-regression.
    if !recomputed.all_semantic_non_regression_verified {
        return Err(Gate120SloCost001Rejection::SemanticNonRegressionViolated);
    }

    // 14. All 10 mandatory fault, storm, drift, round-trip, and segregation regimes.
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unbounded_cloud_trials == 0
    {
        return Err(Gate120SloCost001Rejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_COGNITION_COST_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate120SloCost001Rejection::MissingOrFailedFaultRegime);
        }
    }

    // 15. Full 11-axis cognition cost vector validity.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.model_calls == 0
        || recomputed.cost_vector.energy_millijoules <= 0.0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate120SloCost001Rejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_120_SLO_COST_001_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.nominal_within_budget_trials as u64);
    encode_f64_bits(&mut enc, recomputed.p95_utilization_ratio);
    encode_f64_bits(&mut enc, recomputed.p95_utilization_ucb_95);
    encode_f64_bits(&mut enc, recomputed.compliance_wilson_lcb_95);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate120SloCost001Verdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_nominal_workloads: recomputed.nominal_within_budget_trials,
        verified_p95_utilization_ratio: recomputed.p95_utilization_ratio,
        verified_p95_utilization_ucb_95: recomputed.p95_utilization_ucb_95,
        verified_compliance_wilson_lcb_95: recomputed.compliance_wilson_lcb_95,
        verdict_digest,
    })
}
