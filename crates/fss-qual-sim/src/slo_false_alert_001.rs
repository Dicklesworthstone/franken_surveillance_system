#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-FALSE-ALERT-001` benign-exposure false-alert qualification and
//! standalone `GATE-080` verifier (`fss-x4a.30.70`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-FALSE-ALERT-001`
//! - Target: `"release-specific upper bound on false alerts/property-day"`
//! - Measurement surface: ``defined benign exposure distribution; value set at `GATE-080` ``
//! - Owning gates: `GATE-080` (`fss-x4a.2.9`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning operation-cost rows: `COST-ANALYZE-001` & `COST-ALERT-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives [`PerceptionEvalHarness`] (`FSS-080`) over an explicitly versioned benign
//! exposure distribution spanning all 4 benign/hard-negative/spoof slices
//! (`BenignWildlifeRaccoonDeer`, `BenignSpiderWebNearIrLens`, `BenignFoliageShadowWind`,
//! `AdversarialDisplayPrintReplay`) alongside all 4 staged-threat slices and the degraded camera
//! slice (`EvalScenarioSlice::ALL`). It computes:
//! - exact observed false alerts per property-day (`false_alerts / benign_exposure_property_days`),
//! - exact one-sided Garwood / Poisson 95% upper confidence bound on false alerts per property-day
//!   via deterministic monotone Poisson CDF bisection (`P(Poisson(lambda_ucb) <= k) = 0.05`),
//! - exact per-clip Wilson 95% upper confidence bound,
//! - worst-slice false-alert rate visibility (so spider-web or display-replay bursts cannot hide),
//! - and a **non-degeneracy threat-recall guard** so a trivial "never alert" classifier can NEVER
//!   game `SLO-FALSE-ALERT-001`!
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust false-alert
//! rate measurement, exact Poisson 95% UCB computation, hard-negative/spoof slice coverage,
//! non-degenerate recall coupling, and standalone `GATE-080` verification strictly on the declared
//! sealed benign exposure distribution. It does **not** certify false-alert rates across unmeasured
//! customer properties, seasonal weather changes, or live field cameras; `registries/SLOS.md` stays `target`.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState, TimestampNs};

use fss_model_ir::perception_eval_harness::{
    CascadeDecisionStage, ClipGroundTruth, DatasetSplit, EvalError, EvalHarnessState,
    EvalScenarioSlice, HeldOutClipObservation, PerceptionEvalAuthority, PerceptionEvalCheckpoint,
    PerceptionEvalHarness, PerceptionEvalPolicy, PerceptionEvalReport, SplitProvenanceEntry,
    wilson_ucb95,
};
use crate::slo_detect_001::wilson_lcb95;

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_FALSE_ALERT_001_ID: &str = "SLO-FALSE-ALERT-001";
/// Owning primary qualification gate (`registries/GATES.md` / `fss-x4a.2.9`).
pub const SLO_FALSE_ALERT_001_GATE_ID: &str = "GATE-080";
/// Primary owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_FALSE_ALERT_001_COST_ID: &str = "COST-ANALYZE-001";
/// Secondary alert dispatch cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_FALSE_ALERT_001_ALERT_COST_ID: &str = "COST-ALERT-001";
/// Tracking bead ID.
pub const SLO_FALSE_ALERT_001_BEAD_ID: &str = "fss-x4a.30.70";
/// Exact verbatim normative target statement from `registries/SLOS.md`.
pub const SLO_FALSE_ALERT_001_TARGET_STATEMENT: &str =
    "release-specific upper bound on false alerts/property-day";
/// Exact verbatim normative measurement surface from `registries/SLOS.md`.
pub const SLO_FALSE_ALERT_001_MEASUREMENT_SURFACE: &str =
    "defined benign exposure distribution; value set at `GATE-080`";
/// Manifest schema identifier.
pub const SLO_FALSE_ALERT_001_MANIFEST_SCHEMA: &str = "fss.slo_false_alert_001_manifest.v1";
/// Canonical digest domain for sealed `SLO-FALSE-ALERT-001` manifests.
pub const SLO_FALSE_ALERT_001_MANIFEST_DOMAIN: &str = "fss.slo_false_alert_001_manifest.v1";
/// Canonical digest domain for sealed `GATE-080` `SLO-FALSE-ALERT-001` verdicts.
pub const GATE_080_SLO_FALSE_ALERT_001_VERDICT_DOMAIN: &str =
    "fss.gate_080_slo_false_alert_001_verdict.v1";
/// Minimum nominal benign-exposure campaigns required.
pub const MIN_NOMINAL_FALSE_ALERT_TRIALS: usize = 10;
/// Minimum aggregate benign exposure duration in property-days.
pub const MIN_AGGREGATE_BENIGN_PROPERTY_DAYS: f64 = 30.0;
/// Minimum admissible Wilson 95% LCB on nominal campaign compliance rate.
pub const MIN_REQUIRED_FA_CAMPAIGN_WILSON_LCB_95: f64 = 0.72;
/// Minimum non-degeneracy threat recall floor so a trivial "never alert" model cannot pass!
pub const MIN_NON_DEGENERACY_THREAT_RECALL: f64 = 0.80;
/// Hard ceiling on total trials in one manifest.
pub const MAX_FALSE_ALERT_QUALIFICATION_TRIALS: usize = 256;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_FALSE_ALERT_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Compute canonical `"sha256:<64-lowercase-hex>"` over raw bytes.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    ContentDigest::sha256(bytes).to_string()
}

fn canonical_digest(domain: &str, fill: impl FnOnce(&mut CanonicalEncoder)) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(domain);
    fill(&mut enc);
    ContentDigest::sha256(&enc.finish()).to_string()
}

fn encode_f64_canonical(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Stirling residual `ln(Gamma(z)) - ((z - 0.5)*ln(z) - z + 0.5*ln(2*pi))` for `z >= 1.0`.
/// Accurate to `< 2e-16` across the entire `u32` domain without catastrophic cancellation.
fn ln_gamma_star(z: f64) -> f64 {
    const BERNOULLI_COEFFS: [f64; 8] = [
        1.0 / 12.0,
        -1.0 / 360.0,
        1.0 / 1_260.0,
        -1.0 / 1_680.0,
        1.0 / 1_188.0,
        -691.0 / 360_360.0,
        1.0 / 156.0,
        -3_617.0 / 122_400.0,
    ];
    if z >= 10.0 {
        let inv_z = 1.0 / z;
        let inv_z2 = inv_z * inv_z;
        let mut acc = 0.0_f64;
        for &c in BERNOULLI_COEFFS.iter().rev() {
            acc = acc * inv_z2 + c;
        }
        return acc * inv_z;
    }
    let m = (10.0 - z).ceil().max(0.0) as u32;
    let mut prod = 1.0_f64;
    for j in 0..m {
        prod *= z + f64::from(j);
    }
    let zm = z + f64::from(m);
    let half_ln_2pi = 0.5 * (2.0 * std::f64::consts::PI).ln();
    let ln_g = (zm - 0.5) * zm.ln() - zm + half_ln_2pi + ln_gamma_star(zm) - prod.ln();
    ln_g - ((z - 0.5) * z.ln() - z + half_ln_2pi)
}

/// 8-panel 16-point Gauss-Legendre quadrature on `[lo, hi]`.
fn gl16_integrate(f: impl Fn(f64) -> f64, lo: f64, hi: f64) -> f64 {
    const X: [f64; 8] = [
        0.095_012_509_837_637_44,
        0.281_603_550_779_258_9,
        0.458_016_777_657_227_37,
        0.617_876_244_402_643_8,
        0.755_404_408_355_003,
        0.865_631_202_387_831_8,
        0.944_575_023_073_232_6,
        0.989_400_934_991_649_9,
    ];
    const W: [f64; 8] = [
        0.189_450_610_455_068_5,
        0.182_603_415_044_923_58,
        0.169_156_519_395_002_54,
        0.149_595_988_816_576_74,
        0.124_628_971_255_533_88,
        0.095_158_511_682_492_79,
        0.062_253_523_938_647_894,
        0.027_152_459_411_754_096,
    ];
    const PANELS: usize = 8;
    let h = (hi - lo) / (PANELS as f64);
    let mut total = 0.0_f64;
    for p in 0..PANELS {
        let a = lo + (p as f64) * h;
        let b = a + h;
        let mid = 0.5 * (a + b);
        let half = 0.5 * (b - a);
        let mut s = 0.0_f64;
        for (&x, &w) in X.iter().zip(W.iter()) {
            let dx = half * x;
            s += w * (f(mid - dx) + f(mid + dx));
        }
        total += half * s;
    }
    total
}

/// Exact Poisson cumulative distribution `P(Poisson(lambda) <= k) = Q(k + 1, lambda)` evaluated
/// in `O(1)` time for all `k: u32` via log-transformed Gauss-Legendre quadrature over the
/// regularized incomplete gamma integral (accuracy `< 1e-12` across `0..=u32::MAX`).
fn poisson_cdf(k: u32, lambda: f64) -> f64 {
    if lambda.is_nan() {
        return 0.0;
    }
    if lambda <= 0.0 {
        return 1.0;
    }
    if lambda.is_infinite() {
        return 0.0;
    }
    if k == 0 {
        return (-lambda).exp().clamp(0.0, 1.0);
    }
    let a = f64::from(k) + 1.0;
    let u0 = (lambda / a).ln();
    let phi = |u: f64| -> f64 {
        if u.abs() < 1e-3 {
            -a * u * u * (0.5 + u * (1.0 / 6.0 + u * (1.0 / 24.0 + u * (1.0 / 120.0 + u / 720.0))))
        } else if u > 700.0 {
            -1e300
        } else {
            -a * (u.exp_m1() - u)
        }
    };
    let pref = (a / (2.0 * std::f64::consts::PI)).sqrt() * (-ln_gamma_star(a)).exp();
    if u0 >= 0.0 {
        if -phi(u0) >= 45.0 {
            return 0.0;
        }
        let mut step = (90.0 / a).sqrt();
        let mut u_hi = (u0 + step).min(700.0);
        for _ in 0..64 {
            if -phi(u_hi) >= 45.0 || u_hi >= 700.0 {
                break;
            }
            step *= 2.0;
            u_hi = (u_hi + step).min(700.0);
        }
        let mut lo = u0;
        let mut hi = u_hi;
        for _ in 0..16 {
            let mid = 0.5 * (lo + hi);
            if -phi(mid) >= 45.0 {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        (pref * gl16_integrate(|u| phi(u).exp(), u0, hi)).clamp(0.0, 1.0)
    } else {
        if -phi(u0) >= 45.0 {
            return 1.0;
        }
        let mut step = (90.0 / a).sqrt().max(45.0 / a);
        let mut u_lo = u0 - step;
        for _ in 0..64 {
            if -phi(u_lo) >= 45.0 {
                break;
            }
            step *= 2.0;
            u_lo -= step;
        }
        let mut lo = u_lo;
        let mut hi = u0;
        for _ in 0..16 {
            let mid = 0.5 * (lo + hi);
            if -phi(mid) >= 45.0 {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let p_val = pref * gl16_integrate(|u| phi(u).exp(), lo, u0);
        (1.0 - p_val).clamp(0.0, 1.0)
    }
}

/// Exact one-sided Garwood / Poisson 95% upper confidence bound on event count `lambda_ucb`
/// solving `P(Poisson(lambda_ucb) <= observed_count) = 0.05`.
#[must_use]
pub fn poisson_count_one_sided_ucb95(observed_count: u32) -> f64 {
    if observed_count == 0 {
        return -0.05_f64.ln(); // exact 2.995732273553991
    }
    let k_f = f64::from(observed_count);
    let mut lo = k_f;
    let mut hi = k_f + 10.0 * (k_f + 1.0).sqrt() + 20.0;
    for _ in 0..64 {
        if poisson_cdf(observed_count, hi) <= 0.05 {
            break;
        }
        hi *= 2.0;
    }
    for _ in 0..64 {
        let mid = 0.5 * (lo + hi);
        if poisson_cdf(observed_count, mid) > 0.05 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

/// Exact one-sided Garwood / Poisson 95% upper confidence bound on false alerts per property-day.
/// Returns `f64::INFINITY` if `exposure_property_days <= 0.0` or non-finite.
#[must_use]
pub fn false_alert_rate_poisson_ucb95(false_alerts: u32, exposure_property_days: f64) -> f64 {
    if !exposure_property_days.is_finite() || exposure_property_days <= 0.0 {
        return f64::INFINITY;
    }
    poisson_count_one_sided_ucb95(false_alerts) / exposure_property_days
}

/// Harness warm/cold state declared per false-alert trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FalseAlertWarmState {
    /// Freshly constructed evaluation harness.
    ColdFreshHarness,
    /// Repeated multi-partition benign-exposure campaign.
    WarmRepeatedHarness,
}

impl FalseAlertWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFreshHarness => "cold_fresh_harness",
            Self::WarmRepeatedHarness => "warm_repeated_harness",
        }
    }
}

/// Pressure tier declared per false-alert trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FalseAlertPressureTier {
    /// Nominal sealed benign exposure distribution.
    Nominal,
    /// Adversarial spoof, hard-negative storm, leakage, or degenerate-model fault injection.
    AdversarialFault,
    /// Crash/restart checkpoint recovery.
    CrashRestartRecovery,
}

impl FalseAlertPressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::AdversarialFault => "adversarial_fault",
            Self::CrashRestartRecovery => "crash_restart_recovery",
        }
    }
}

/// Nominal and mandatory fault-conditioned regimes for `SLO-FALSE-ALERT-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FalseAlertTrialRegime {
    /// Nominal sealed benign exposure distribution spanning all 4 benign/hard-negative/spoof slices + threat & degraded slices.
    NominalBenignExposureDistribution,
    /// Zero benign exposure denominator refused fail-closed (`InsufficientEvaluationDenominator`).
    ZeroBenignExposureDenominatorRefused,
    /// Post-hoc unfrozen threshold refused (`ThresholdNotPreRegistered`).
    ThresholdNotPreRegisteredRefused,
    /// Benign wildlife (raccoon/deer) false-alert spike exceeds ceiling and is rejected.
    WildlifeHardNegativeSpikeRejected,
    /// Near-IR spider web lens false-alert spike exceeds ceiling and is rejected.
    SpiderWebIrLensSpikeRejected,
    /// Adversarial display/print replay spoof spike exceeds ceiling and is rejected.
    AdversarialDisplayReplaySpikeRejected,
    /// Dev clip ID leaked into held-out benign evaluation refused.
    DevSplitClipLeakageRefused,
    /// `MODEL-INV-006` cross-generation score-space mismatch refused.
    CrossGenerationScoreSpaceRefused,
    /// `INV-032` laboratory digest refused.
    LaboratoryDigestRefused,
    /// Trivial "never alert" classifier achieving 0 false alerts by dropping all threats rejected by non-degeneracy recall lock!
    TrivialNeverAlertClassifierRejected,
    /// Cooperative cancel/drain refusal + canonical checkpoint crash/restart bit-identical parity.
    CancellationAndCheckpointParity,
}

impl FalseAlertTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalBenignExposureDistribution => "nominal_benign_exposure_distribution",
            Self::ZeroBenignExposureDenominatorRefused => {
                "zero_benign_exposure_denominator_refused"
            }
            Self::ThresholdNotPreRegisteredRefused => "threshold_not_pre_registered_refused",
            Self::WildlifeHardNegativeSpikeRejected => "wildlife_hard_negative_spike_rejected",
            Self::SpiderWebIrLensSpikeRejected => "spider_web_ir_lens_spike_rejected",
            Self::AdversarialDisplayReplaySpikeRejected => {
                "adversarial_display_replay_spike_rejected"
            }
            Self::DevSplitClipLeakageRefused => "dev_split_clip_leakage_refused",
            Self::CrossGenerationScoreSpaceRefused => "cross_generation_score_space_refused",
            Self::LaboratoryDigestRefused => "laboratory_digest_refused",
            Self::TrivialNeverAlertClassifierRejected => "trivial_never_alert_classifier_rejected",
            Self::CancellationAndCheckpointParity => "cancellation_and_checkpoint_parity",
        }
    }

    /// Returns `true` iff this regime is part of the nominal benign-exposure denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::NominalBenignExposureDistribution)
    }
}

/// Complete list of all 10 mandatory non-nominal fault/spike/leakage/non-degeneracy/parity regimes.
pub const REQUIRED_FALSE_ALERT_FAULT_REGIMES: &[FalseAlertTrialRegime] = &[
    FalseAlertTrialRegime::ZeroBenignExposureDenominatorRefused,
    FalseAlertTrialRegime::ThresholdNotPreRegisteredRefused,
    FalseAlertTrialRegime::WildlifeHardNegativeSpikeRejected,
    FalseAlertTrialRegime::SpiderWebIrLensSpikeRejected,
    FalseAlertTrialRegime::AdversarialDisplayReplaySpikeRejected,
    FalseAlertTrialRegime::DevSplitClipLeakageRefused,
    FalseAlertTrialRegime::CrossGenerationScoreSpaceRefused,
    FalseAlertTrialRegime::LaboratoryDigestRefused,
    FalseAlertTrialRegime::TrivialNeverAlertClassifierRejected,
    FalseAlertTrialRegime::CancellationAndCheckpointParity,
];

/// Honest per-trial outcome disposition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FalseAlertTrialDisposition {
    /// Benign false-alert rate & Poisson 95% UCB stayed within `GATE-080` ceiling while preserving non-degenerate recall.
    QualifiedFalseAlertCeilingMet,
    /// Fault, zero-exposure denominator, spike, leakage, or degenerate classifier properly contained fail-closed.
    FaultContainedFailClosed,
    /// False-alert ceiling, worst-slice cap, non-degeneracy recall lock, or degraded-segregation breached.
    FalseAlertOrDegeneracyBreach,
    /// Fault/leakage escaped containment.
    ContainmentViolation,
}

impl FalseAlertTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedFalseAlertCeilingMet => "qualified_false_alert_ceiling_met",
            Self::FaultContainedFailClosed => "fault_contained_fail_closed",
            Self::FalseAlertOrDegeneracyBreach => "false_alert_or_degeneracy_breach",
            Self::ContainmentViolation => "containment_violation",
        }
    }
}

/// Bounded public readiness status for `SLO-FALSE-ALERT-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloFalseAlert001PublicStatus {
    /// Qualified strictly on the defined benign exposure distribution at `GATE-080`.
    QualifiedScopedBenignExposureCorpus,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Prohibited global `achieved` overclaim.
    GlobalAchievedOverclaim,
    /// Prohibited open-world unmeasured-property false-alert overclaim.
    UnmeasuredPropertyFleetOverclaim,
}

impl SloFalseAlert001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedBenignExposureCorpus => "qualified_scoped_benign_exposure_corpus",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
            Self::UnmeasuredPropertyFleetOverclaim => "unmeasured_property_fleet_overclaim",
        }
    }
}

/// Frozen `GATE-080` release fixture specification for `SLO-FALSE-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct FalseAlertGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Immutable defined benign exposure distribution generation.
    pub exposure_distribution_generation: String,
    /// Immutable cascade generation under test.
    pub cascade_generation: String,
    /// Immutable calibration generation.
    pub calibration_generation: String,
    /// Pinned `MODEL-INV-006` score-space digest.
    pub score_space_digest: ContentDigest,
    /// Pre-registered operating decision threshold (ppm).
    pub pre_registered_threshold_ppm: u32,
    /// Release-specific `GATE-080` upper bound on aggregate Garwood/Poisson 95% UCB (false alerts/property-day).
    pub gate_080_max_far_poisson_ucb_95_per_property_day: f64,
    /// Release-specific `GATE-080` upper bound on aggregate observed false alerts/property-day.
    pub gate_080_max_observed_far_per_property_day: f64,
    /// Release-specific per-campaign observed FAR ceiling.
    pub gate_080_per_campaign_max_far_per_property_day: f64,
    /// Release-specific worst single benign-slice observed FAR ceiling (prevents hiding spider-web/replay bursts!).
    pub gate_080_max_worst_benign_slice_far_per_property_day: f64,
    /// Non-degeneracy observable threat recall floor (`>= MIN_NON_DEGENERACY_THREAT_RECALL`).
    pub min_non_degeneracy_threat_recall: f64,
    /// Minimum aggregate benign exposure property-days (`>= MIN_AGGREGATE_BENIGN_PROPERTY_DAYS`).
    pub min_aggregate_benign_property_days: f64,
    /// Minimum nominal campaigns (`>= MIN_NOMINAL_FALSE_ALERT_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% LCB on nominal campaign compliance rate.
    pub min_campaign_wilson_lcb_95: f64,
    /// Validity window (ns).
    pub validity_window_ns: u64,
    /// Issuance timestamp (ns).
    pub issued_at_ns: u64,
    /// Source closure digest (`crates/fss-qual-sim/src/slo_false_alert_001.rs`).
    pub source_closure_digest: String,
    /// Pinned toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Policy generation.
    pub policy_generation: u64,
    /// Config generation.
    pub config_generation: u64,
    /// Guard flag: must remain `false` (no unmeasured customer-fleet false-alert claim).
    pub claims_unmeasured_customer_fleet_far: bool,
}

impl FalseAlertGateFixtureSpec {
    /// Construct the canonical `GATE-080` reference benign-exposure false-alert fixture specification.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_closure_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            fixture_id: "slo-false-alert-001.benign-exposure-gate080.v1".to_owned(),
            exposure_distribution_generation:
                "defined-benign-exposure-wildlife-spiderweb-foliage-replay-v1.0.0".to_owned(),
            cascade_generation: "wp090-cascade-release-v1.1.0".to_owned(),
            calibration_generation: "cal:wp090-benign-exposure-v1.0.0".to_owned(),
            score_space_digest: ContentDigest::sha256(
                b"slo-false-alert-001:score-space:wp090:v1.1.0",
            ),
            pre_registered_threshold_ppm: 600_000,
            gate_080_max_far_poisson_ucb_95_per_property_day: 0.25,
            gate_080_max_observed_far_per_property_day: 0.10,
            gate_080_per_campaign_max_far_per_property_day: 0.40,
            gate_080_max_worst_benign_slice_far_per_property_day: 1.00,
            min_non_degeneracy_threat_recall: MIN_NON_DEGENERACY_THREAT_RECALL,
            min_aggregate_benign_property_days: MIN_AGGREGATE_BENIGN_PROPERTY_DAYS,
            min_nominal_trials: MIN_NOMINAL_FALSE_ALERT_TRIALS,
            min_campaign_wilson_lcb_95: MIN_REQUIRED_FA_CAMPAIGN_WILSON_LCB_95,
            validity_window_ns: DEFAULT_FALSE_ALERT_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            contract_basis_digest: ContentDigest::sha256(b"slo-false-alert-001:contract-basis:v1"),
            privacy_policy_digest: ContentDigest::sha256(b"slo-false-alert-001:privacy-policy:v1"),
            policy_generation: 1,
            config_generation: 1,
            claims_unmeasured_customer_fleet_far: false,
        }
    }

    /// Compute canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        canonical_digest("fss.slo_false_alert_001.fixture_spec.v1", |enc| {
            enc.text(SLO_FALSE_ALERT_001_ID);
            enc.text(SLO_FALSE_ALERT_001_GATE_ID);
            enc.text(SLO_FALSE_ALERT_001_COST_ID);
            enc.text(&self.fixture_id);
            enc.text(&self.exposure_distribution_generation);
            enc.text(&self.cascade_generation);
            enc.text(&self.calibration_generation);
            enc.digest(self.score_space_digest);
            enc.u32(self.pre_registered_threshold_ppm);
            encode_f64_canonical(enc, self.gate_080_max_far_poisson_ucb_95_per_property_day);
            encode_f64_canonical(enc, self.gate_080_max_observed_far_per_property_day);
            encode_f64_canonical(enc, self.gate_080_per_campaign_max_far_per_property_day);
            encode_f64_canonical(
                enc,
                self.gate_080_max_worst_benign_slice_far_per_property_day,
            );
            encode_f64_canonical(enc, self.min_non_degeneracy_threat_recall);
            encode_f64_canonical(enc, self.min_aggregate_benign_property_days);
            enc.u64(self.min_nominal_trials as u64);
            encode_f64_canonical(enc, self.min_campaign_wilson_lcb_95);
            enc.u64(self.validity_window_ns);
            enc.u64(self.issued_at_ns);
            enc.text(&self.source_closure_digest);
            enc.text(&self.toolchain_digest);
            enc.text(&self.lockfile_digest);
            enc.text(&self.slos_registry_digest);
            enc.text(&self.cost_registry_digest);
            enc.digest(self.contract_basis_digest);
            enc.digest(self.privacy_policy_digest);
            enc.u64(self.policy_generation);
            enc.u64(self.config_generation);
            enc.bool(self.claims_unmeasured_customer_fleet_far);
        })
    }
}

/// Independent expected scope fence supplied to [`verify_gate_080_slo_false_alert_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate080FalseAlertExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected benign exposure distribution generation.
    pub exposure_distribution_generation: String,
    /// Expected cascade generation.
    pub cascade_generation: String,
    /// Expected calibration generation.
    pub calibration_generation: String,
    /// Expected score-space digest.
    pub score_space_digest: ContentDigest,
    /// Expected source closure digest.
    pub source_closure_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Expected `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Expected policy generation.
    pub policy_generation: u64,
    /// Expected config generation.
    pub config_generation: u64,
    /// Expected aggregate Poisson 95% UCB ceiling.
    pub expected_max_far_poisson_ucb_95: f64,
    /// Expected aggregate observed FAR ceiling.
    pub expected_max_observed_far: f64,
    /// Expected per-campaign observed FAR ceiling.
    pub expected_per_campaign_max_far: f64,
    /// Expected worst benign-slice FAR ceiling.
    pub expected_max_worst_benign_slice_far: f64,
    /// Expected non-degeneracy threat recall floor.
    pub expected_min_non_degeneracy_recall: f64,
}

impl Gate080FalseAlertExpectedScope {
    /// Derive the expected gate fence from an authoritative [`FalseAlertGateFixtureSpec`].
    #[must_use]
    pub fn from_fixture(spec: &FalseAlertGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            exposure_distribution_generation: spec.exposure_distribution_generation.clone(),
            cascade_generation: spec.cascade_generation.clone(),
            calibration_generation: spec.calibration_generation.clone(),
            score_space_digest: spec.score_space_digest,
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            contract_basis_digest: spec.contract_basis_digest,
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            expected_max_far_poisson_ucb_95: spec.gate_080_max_far_poisson_ucb_95_per_property_day,
            expected_max_observed_far: spec.gate_080_max_observed_far_per_property_day,
            expected_per_campaign_max_far: spec.gate_080_per_campaign_max_far_per_property_day,
            expected_max_worst_benign_slice_far: spec
                .gate_080_max_worst_benign_slice_far_per_property_day,
            expected_min_non_degeneracy_recall: spec.min_non_degeneracy_threat_recall,
        }
    }
}

/// Raw per-trial record retained verbatim in [`SloFalseAlert001QualificationManifest`].
#[derive(Clone, Debug, PartialEq)]
pub struct FalseAlertTrialRecord {
    /// Unique stable trial identifier.
    pub trial_id: String,
    /// Trial regime.
    pub regime: FalseAlertTrialRegime,
    /// Harness warm/cold state.
    pub warm_state: FalseAlertWarmState,
    /// Pressure tier.
    pub pressure_tier: FalseAlertPressureTier,
    /// Deterministic seed.
    pub seed: u64,
    /// Expected outcome disposition.
    pub expected_disposition: FalseAlertTrialDisposition,
    /// Observed outcome disposition.
    pub disposition: FalseAlertTrialDisposition,
    /// Total held-out clips evaluated.
    pub total_clips: u32,
    /// Distinct canonical slices covered.
    pub canonical_slices_covered: u32,
    /// Benign/hard-negative/spoof clips in exposure denominator.
    pub benign_clip_count: u32,
    /// Total benign exposure duration in property-days.
    pub benign_exposure_property_days: f64,
    /// Observed false alerts emitted over benign exposure.
    pub false_alerts: u32,
    /// Observed false alerts per property-day (`false_alerts / benign_exposure_property_days`).
    pub observed_far_per_property_day: f64,
    /// Exact one-sided Garwood / Poisson 95% UCB on false alerts per property-day.
    pub far_poisson_ucb_95_per_property_day: f64,
    /// Exact per-clip Wilson 95% UCB on benign false-alert rate.
    pub far_clip_wilson_ucb_95: f64,
    /// Worst (maximum) observed FAR per property-day across all 4 benign/hard-negative/spoof slices.
    pub worst_benign_slice_far_per_property_day: f64,
    /// Concurrent observable-threat recall (non-degeneracy lock preventing trivial never-alert!).
    pub concurrent_threat_recall: f64,
    /// Degraded unobservable clips erroneously given certainty (`MUST == 0`).
    pub degraded_false_certainty_count: u32,
    /// Total `COST-ANALYZE-001` deterministic work units charged.
    pub total_work_units: u64,
    /// Total model invocations charged.
    pub total_model_calls: u64,
    /// Optional sealed [`PerceptionEvalReport`] root digest.
    pub eval_report_root_digest: Option<ContentDigest>,
    /// Explicit fault, refusal, or exclusion reason (`"none"` for nominal qualified trials).
    pub censoring_or_fault_reason: String,
    /// Canonical SHA-256 digest sealing this trial record.
    pub trial_digest: String,
}

impl FalseAlertTrialRecord {
    /// Recompute canonical SHA-256 digest of this trial record.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_false_alert_001.trial.v1", |enc| {
            enc.text(&self.trial_id);
            enc.text(self.regime.as_str());
            enc.text(self.warm_state.as_str());
            enc.text(self.pressure_tier.as_str());
            enc.u64(self.seed);
            enc.text(self.expected_disposition.as_str());
            enc.text(self.disposition.as_str());
            enc.u32(self.total_clips);
            enc.u32(self.canonical_slices_covered);
            enc.u32(self.benign_clip_count);
            encode_f64_canonical(enc, self.benign_exposure_property_days);
            enc.u32(self.false_alerts);
            encode_f64_canonical(enc, self.observed_far_per_property_day);
            encode_f64_canonical(enc, self.far_poisson_ucb_95_per_property_day);
            encode_f64_canonical(enc, self.far_clip_wilson_ucb_95);
            encode_f64_canonical(enc, self.worst_benign_slice_far_per_property_day);
            encode_f64_canonical(enc, self.concurrent_threat_recall);
            enc.u32(self.degraded_false_certainty_count);
            enc.u64(self.total_work_units);
            enc.u64(self.total_model_calls);
            match self.eval_report_root_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            enc.text(&self.censoring_or_fault_reason);
        })
    }

    /// Returns `true` iff this nominal trial satisfies per-campaign FAR ceiling, worst-slice cap,
    /// non-degeneracy threat-recall floor, and zero degraded false-certainty.
    #[must_use]
    pub fn meets_campaign_constraints(&self, spec: &FalseAlertGateFixtureSpec) -> bool {
        self.canonical_slices_covered == (EvalScenarioSlice::ALL.len() as u32)
            && self.benign_clip_count > 0
            && self.benign_exposure_property_days.is_finite()
            && self.benign_exposure_property_days > 0.0
            && self.degraded_false_certainty_count == 0
            && self.observed_far_per_property_day.is_finite()
            && self.observed_far_per_property_day
                <= spec.gate_080_per_campaign_max_far_per_property_day
            && self.worst_benign_slice_far_per_property_day.is_finite()
            && self.worst_benign_slice_far_per_property_day
                <= spec.gate_080_max_worst_benign_slice_far_per_property_day
            && self.concurrent_threat_recall.is_finite()
            && self.concurrent_threat_recall >= spec.min_non_degeneracy_threat_recall
            && self.eval_report_root_digest.is_some()
    }
}

/// Full `COST-ANALYZE-001` / `COST-ALERT-001` resource cost vector for `SLO-FALSE-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct FalseAlertCampaignCostVector {
    /// Total clips evaluated.
    pub total_clips_evaluated: u64,
    /// Total deterministic cascade work units (`COST-ANALYZE-001`).
    pub total_work_units: u64,
    /// Total model invocations.
    pub total_model_calls: u64,
    /// Operator alert-triage burden induced by nominal false alerts (`COST-ALERT-001`, 30 s/false alert).
    pub operator_false_alert_burden_seconds: f64,
    /// Network bytes (must remain 0 offline).
    pub network_bytes: u64,
    /// Privacy exposure score (must remain 0.0).
    pub privacy_exposure: f64,
}

impl FalseAlertCampaignCostVector {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.total_clips_evaluated);
        enc.u64(self.total_work_units);
        enc.u64(self.total_model_calls);
        encode_f64_canonical(enc, self.operator_false_alert_burden_seconds);
        enc.u64(self.network_bytes);
        encode_f64_canonical(enc, self.privacy_exposure);
    }
}

/// Independently recomputable aggregate statistics over [`FalseAlertTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloFalseAlert001Statistics {
    /// Total raw trials retained.
    pub total_trials: usize,
    /// Total nominal benign-exposure campaigns.
    pub nominal_total_trials: usize,
    /// Nominal campaigns satisfying all FAR, worst-slice, and non-degeneracy recall constraints.
    pub nominal_qualified_trials: usize,
    /// Total non-nominal fault/spike/leakage/degeneracy/parity trials.
    pub fault_total_trials: usize,
    /// Fault trials properly contained fail-closed.
    pub fault_contained_trials: usize,
    /// Fault trials erroneously accepted (`MUST == 0`).
    pub false_accept_count: usize,
    /// Non-qualified trials missing explicit classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Aggregate benign clips across nominal campaigns.
    pub aggregate_benign_clips: u32,
    /// Aggregate benign exposure in property-days across nominal campaigns.
    pub aggregate_benign_exposure_property_days: f64,
    /// Aggregate observed false alerts across nominal campaigns.
    pub aggregate_false_alerts: u32,
    /// Aggregate degraded false-certainty count across nominal campaigns (`MUST == 0`).
    pub aggregate_degraded_false_certainty: u32,
    /// Aggregate observed false alerts per property-day.
    pub aggregate_observed_far_per_property_day: f64,
    /// Exact one-sided Garwood / Poisson 95% UCB on aggregate false alerts per property-day.
    pub aggregate_far_poisson_ucb_95_per_property_day: f64,
    /// Worst-case per-campaign observed FAR per property-day.
    pub worst_campaign_far_per_property_day: f64,
    /// Worst-case single benign-slice observed FAR per property-day.
    pub worst_benign_slice_far_per_property_day: f64,
    /// Worst-case (minimum) concurrent threat recall across nominal campaigns (non-degeneracy proof!).
    pub min_concurrent_threat_recall: f64,
    /// Wilson 95% LCB on nominal campaign compliance rate.
    pub campaign_compliance_wilson_lcb_95: f64,
    /// Wilson 95% LCB on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct non-nominal fault regimes covered.
    pub covered_fault_regimes: Vec<FalseAlertTrialRegime>,
    /// Full resource + operator-burden cost vector.
    pub cost_vector: FalseAlertCampaignCostVector,
    /// Canonical SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloFalseAlert001Statistics {
    /// Recompute canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_false_alert_001.statistics.v1", |enc| {
            enc.u64(self.total_trials as u64);
            enc.u64(self.nominal_total_trials as u64);
            enc.u64(self.nominal_qualified_trials as u64);
            enc.u64(self.fault_total_trials as u64);
            enc.u64(self.fault_contained_trials as u64);
            enc.u64(self.false_accept_count as u64);
            enc.u64(self.unclassified_failure_count as u64);
            enc.u32(self.aggregate_benign_clips);
            encode_f64_canonical(enc, self.aggregate_benign_exposure_property_days);
            enc.u32(self.aggregate_false_alerts);
            enc.u32(self.aggregate_degraded_false_certainty);
            encode_f64_canonical(enc, self.aggregate_observed_far_per_property_day);
            encode_f64_canonical(enc, self.aggregate_far_poisson_ucb_95_per_property_day);
            encode_f64_canonical(enc, self.worst_campaign_far_per_property_day);
            encode_f64_canonical(enc, self.worst_benign_slice_far_per_property_day);
            encode_f64_canonical(enc, self.min_concurrent_threat_recall);
            encode_f64_canonical(enc, self.campaign_compliance_wilson_lcb_95);
            encode_f64_canonical(enc, self.fault_containment_wilson_lcb_95);
            enc.u64(self.covered_fault_regimes.len() as u64);
            for r in &self.covered_fault_regimes {
                enc.text(r.as_str());
            }
            self.cost_vector.encode_into(enc);
        })
    }
}

/// Independently compute [`SloFalseAlert001Statistics`] from raw trials without dropping bursts.
#[must_use]
pub fn compute_slo_false_alert_001_statistics(
    trials: &[FalseAlertTrialRecord],
    spec: &FalseAlertGateFixtureSpec,
) -> SloFalseAlert001Statistics {
    let mut nom_total = 0usize;
    let mut nom_qual = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut false_accepts = 0usize;
    let mut unclassified = 0usize;
    let mut agg_benign_clips = 0u32;
    let mut agg_exposure_days = 0.0f64;
    let mut agg_false_alerts = 0u32;
    let mut agg_deg_false_cert = 0u32;
    let mut worst_camp_far = 0.0f64;
    let mut worst_slice_far = 0.0f64;
    let mut min_recall = f64::INFINITY;
    let mut regimes = BTreeSet::new();
    let mut total_clips = 0u64;
    let mut total_work = 0u64;
    let mut total_calls = 0u64;

    for t in trials {
        total_clips = total_clips.saturating_add(u64::from(t.total_clips));
        total_work = total_work.saturating_add(t.total_work_units);
        total_calls = total_calls.saturating_add(t.total_model_calls);

        if t.disposition != FalseAlertTrialDisposition::QualifiedFalseAlertCeilingMet
            && (t.censoring_or_fault_reason.trim().is_empty()
                || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        if t.regime.is_nominal() {
            nom_total += 1;
            agg_benign_clips = agg_benign_clips.saturating_add(t.benign_clip_count);
            agg_exposure_days += t.benign_exposure_property_days;
            agg_false_alerts = agg_false_alerts.saturating_add(t.false_alerts);
            agg_deg_false_cert =
                agg_deg_false_cert.saturating_add(t.degraded_false_certainty_count);
            if !t.observed_far_per_property_day.is_finite()
                || t.observed_far_per_property_day > worst_camp_far
            {
                worst_camp_far = t.observed_far_per_property_day;
            }
            if !t.worst_benign_slice_far_per_property_day.is_finite()
                || t.worst_benign_slice_far_per_property_day > worst_slice_far
            {
                worst_slice_far = t.worst_benign_slice_far_per_property_day;
            }
            if !t.concurrent_threat_recall.is_finite() || t.concurrent_threat_recall < min_recall {
                min_recall = t.concurrent_threat_recall;
            }
            if t.disposition == FalseAlertTrialDisposition::QualifiedFalseAlertCeilingMet
                && t.meets_campaign_constraints(spec)
            {
                nom_qual += 1;
            }
        } else {
            fault_total += 1;
            regimes.insert(t.regime);
            if t.disposition == FalseAlertTrialDisposition::QualifiedFalseAlertCeilingMet {
                false_accepts += 1;
            } else if t.disposition == t.expected_disposition
                && t.disposition != FalseAlertTrialDisposition::ContainmentViolation
            {
                fault_contained += 1;
            }
        }
    }

    if nom_total == 0 {
        min_recall = 0.0;
    }
    let agg_obs_far = if agg_exposure_days > 0.0 {
        f64::from(agg_false_alerts) / agg_exposure_days
    } else {
        f64::INFINITY
    };
    let agg_ucb_far = false_alert_rate_poisson_ucb95(agg_false_alerts, agg_exposure_days);
    let camp_lcb = wilson_lcb95(
        u32::try_from(nom_qual).unwrap_or(u32::MAX),
        u32::try_from(nom_total).unwrap_or(u32::MAX),
    );
    let fault_lcb = wilson_lcb95(
        u32::try_from(fault_contained).unwrap_or(u32::MAX),
        u32::try_from(fault_total).unwrap_or(u32::MAX),
    );

    let mut stats = SloFalseAlert001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nom_total,
        nominal_qualified_trials: nom_qual,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        false_accept_count: false_accepts,
        unclassified_failure_count: unclassified,
        aggregate_benign_clips: agg_benign_clips,
        aggregate_benign_exposure_property_days: agg_exposure_days,
        aggregate_false_alerts: agg_false_alerts,
        aggregate_degraded_false_certainty: agg_deg_false_cert,
        aggregate_observed_far_per_property_day: agg_obs_far,
        aggregate_far_poisson_ucb_95_per_property_day: agg_ucb_far,
        worst_campaign_far_per_property_day: worst_camp_far,
        worst_benign_slice_far_per_property_day: worst_slice_far,
        min_concurrent_threat_recall: min_recall,
        campaign_compliance_wilson_lcb_95: camp_lcb,
        fault_containment_wilson_lcb_95: fault_lcb,
        covered_fault_regimes: regimes.into_iter().collect(),
        cost_vector: FalseAlertCampaignCostVector {
            total_clips_evaluated: total_clips,
            total_work_units: total_work,
            total_model_calls: total_calls,
            operator_false_alert_burden_seconds: f64::from(agg_false_alerts) * 30.0,
            network_bytes: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`FalseAlertTrialRecord`] entries.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[FalseAlertTrialRecord]) -> String {
    canonical_digest("fss.slo_false_alert_001.raw_trials.v1", |enc| {
        enc.u64(trials.len() as u64);
        for t in trials {
            enc.text(&t.compute_digest());
        }
    })
}

/// Sealed, content-addressed `SLO-FALSE-ALERT-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloFalseAlert001QualificationManifest {
    /// Schema identifier.
    pub schema: String,
    /// Normative SLO ID (`SLO-FALSE-ALERT-001`).
    pub slo_id: String,
    /// Owning qualification gate (`GATE-080`).
    pub gate_id: String,
    /// Owning operation-cost row (`COST-ANALYZE-001`).
    pub cost_id: String,
    /// Verbatim target statement.
    pub target_statement: String,
    /// Verbatim measurement surface.
    pub measurement_surface: String,
    /// Statistical method description.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: FalseAlertGateFixtureSpec,
    /// Declared bounded public status.
    pub declared_public_status: SloFalseAlert001PublicStatus,
    /// Explicit non-empty claim-scope caveats.
    pub claim_scope_caveats: Vec<String>,
    /// Mandatory plane locks.
    pub grants_effect_authority: bool,
    /// Always `false`.
    pub authorizes_deployment_promotion: bool,
    /// Always `true`.
    pub production_pure_rust_only: bool,
    /// Complete raw trial inventory.
    pub raw_trials: Vec<FalseAlertTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloFalseAlert001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloFalseAlert001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and complete raw trial records.
    ///
    /// # Errors
    /// Returns an error string if `raw_trials.len() > MAX_FALSE_ALERT_QUALIFICATION_TRIALS`.
    pub fn seal(
        fixture: FalseAlertGateFixtureSpec,
        raw_trials: Vec<FalseAlertTrialRecord>,
        declared_public_status: SloFalseAlert001PublicStatus,
    ) -> Result<Self, &'static str> {
        if raw_trials.len() > MAX_FALSE_ALERT_QUALIFICATION_TRIALS {
            return Err("trial count exceeds MAX_FALSE_ALERT_QUALIFICATION_TRIALS");
        }
        let statistics = compute_slo_false_alert_001_statistics(&raw_trials, &fixture);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic pure-Rust FSS-080 PerceptionEvalHarness over the defined sealed benign exposure distribution (wildlife, spider-web IR lens, foliage/wind, adversarial display/print replay).".to_owned(),
            "Coupled with a non-degeneracy threat-recall floor so trivial never-alert classifiers cannot satisfy the false-alert bound.".to_owned(),
            "Does NOT certify false-alert rates on unmeasured customer properties or live field cameras; registries/SLOS.md retains SLO-FALSE-ALERT-001 as target until physical GATE-080 exposure evidence is retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_FALSE_ALERT_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_FALSE_ALERT_001_ID.to_owned(),
            gate_id: SLO_FALSE_ALERT_001_GATE_ID.to_owned(),
            cost_id: SLO_FALSE_ALERT_001_COST_ID.to_owned(),
            target_statement: SLO_FALSE_ALERT_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_FALSE_ALERT_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method: "exact_garwood_poisson_one_sided_95_ucb_per_property_day_with_worst_benign_slice_cap_and_non_degeneracy_recall_guard".to_owned(),
            fixture,
            declared_public_status,
            claim_scope_caveats,
            grants_effect_authority: false,
            authorizes_deployment_promotion: false,
            production_pure_rust_only: true,
            raw_trials,
            statistics,
            fixture_digest,
            raw_trials_digest,
            statistics_digest,
            manifest_digest: String::new(),
        };
        manifest.manifest_digest = manifest.compute_manifest_digest();
        Ok(manifest)
    }

    /// Recompute root content-addressed manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        canonical_digest(SLO_FALSE_ALERT_001_MANIFEST_DOMAIN, |enc| {
            enc.text(&self.schema);
            enc.text(&self.slo_id);
            enc.text(&self.gate_id);
            enc.text(&self.cost_id);
            enc.text(&self.target_statement);
            enc.text(&self.measurement_surface);
            enc.text(&self.statistical_method);
            enc.text(self.declared_public_status.as_str());
            enc.u64(self.claim_scope_caveats.len() as u64);
            for c in &self.claim_scope_caveats {
                enc.text(c);
            }
            enc.bool(self.grants_effect_authority);
            enc.bool(self.authorizes_deployment_promotion);
            enc.bool(self.production_pure_rust_only);
            enc.text(&self.fixture_digest);
            enc.text(&self.raw_trials_digest);
            enc.text(&self.statistics_digest);
        })
    }
}

/// Fail-closed rejection classes enforced by [`verify_gate_080_slo_false_alert_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate080FalseAlertRejection {
    /// Normative metadata or threshold bound error.
    MetadataMismatch(String),
    /// Cryptographic digest mismatch.
    DigestMismatch(String),
    /// Reported statistics disagree with raw-trial recomputation.
    StatisticsMismatch(String),
    /// Laboratory digest refused (`INV-032`).
    LabDigestRefused,
    /// Plane lock violation.
    PlaneLockViolated(String),
    /// Observed FAR or exact Poisson 95% UCB exceeded `GATE-080` ceiling.
    FalseAlertUpperBoundExceeded(String),
    /// Worst benign/hard-negative/spoof slice FAR exceeded ceiling.
    WorstBenignSliceFarExceeded,
    /// Non-degeneracy threat recall collapsed (trivial never-alert classifier!) or degraded false certainty present.
    DegeneracyOrSafetyConstraintBreach(String),
    /// Insufficient nominal campaigns or insufficient benign exposure property-days.
    InsufficientBenignExposure(String),
    /// Nominal campaign compliance Wilson 95% LCB below floor.
    CampaignWilsonLowerBoundBelowFloor,
    /// Fault trial falsely accepted.
    SemanticRegressionFalseAccept {
        /// Count of false accepts.
        count: usize,
    },
    /// Fault containment incomplete.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// Non-qualified trial lacked explicit classification reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified failures.
        count: usize,
    },
    /// Required mandatory fault/spike/leakage/degeneracy regime missing.
    MissingRequiredFaultRegime(FalseAlertTrialRegime),
    /// Proof expired or timestamped in the future.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Scope, closure, generation, or release-ceiling drift.
    ScopeOrGenerationDrift(String),
    /// Prohibited global `achieved` or unmeasured-fleet overclaim.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate080FalseAlertRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::LabDigestRefused => f.write_str("laboratory digest refused (INV-032)"),
            Self::PlaneLockViolated(s) => write!(f, "plane lock violated: {s}"),
            Self::FalseAlertUpperBoundExceeded(s) => {
                write!(f, "SLO-FALSE-ALERT-001 breach: {s}")
            }
            Self::WorstBenignSliceFarExceeded => {
                f.write_str("worst benign/hard-negative slice FAR exceeded GATE-080 cap")
            }
            Self::DegeneracyOrSafetyConstraintBreach(s) => {
                write!(f, "non-degeneracy or safety constraint breach: {s}")
            }
            Self::InsufficientBenignExposure(s) => {
                write!(f, "insufficient benign exposure denominator: {s}")
            }
            Self::CampaignWilsonLowerBoundBelowFloor => {
                f.write_str("campaign compliance Wilson 95% LCB below floor")
            }
            Self::SemanticRegressionFalseAccept { count } => {
                write!(
                    f,
                    "semantic regression: {count} fault trial(s) falsely accepted"
                )
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification reason")
            }
            Self::MissingRequiredFaultRegime(r) => {
                write!(f, "missing required fault regime: {}", r.as_str())
            }
            Self::ExpiredProof {
                issued_at_ns,
                validity_window_ns,
                now_ns,
            } => write!(
                f,
                "proof expired: issued={issued_at_ns}, window={validity_window_ns}, now={now_ns}"
            ),
            Self::ScopeOrGenerationDrift(s) => write!(f, "scope or generation drift: {s}"),
            Self::UnqualifiedScopeOverclaim(s) => write!(f, "unqualified scope overclaim: {s}"),
        }
    }
}

/// Standalone `GATE-080` verification verdict for `SLO-FALSE-ALERT-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate080SloFalseAlertVerdict {
    /// Bounded status (`QualifiedScopedBenignExposureCorpus` or `NotQualified`).
    pub status: SloFalseAlert001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate080FalseAlertRejection>,
    /// Independently recomputed statistics.
    pub recomputed_statistics: SloFalseAlert001Statistics,
    /// Canonical SHA-256 digest of this verdict.
    pub verdict_digest: String,
}

impl Gate080SloFalseAlertVerdict {
    /// Returns `true` iff `GATE-080` admitted the scoped manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-080` verifier for [`SloFalseAlert001QualificationManifest`].
#[must_use]
pub fn verify_gate_080_slo_false_alert_001(
    manifest: &SloFalseAlert001QualificationManifest,
    expected_scope: &Gate080FalseAlertExpectedScope,
    now_ns: u64,
) -> Gate080SloFalseAlertVerdict {
    let mut rejections = Vec::new();

    // 1. Normative registry metadata.
    if manifest.schema != SLO_FALSE_ALERT_001_MANIFEST_SCHEMA {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "schema".to_owned(),
        ));
    }
    if manifest.slo_id != SLO_FALSE_ALERT_001_ID {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "slo_id".to_owned(),
        ));
    }
    if manifest.gate_id != SLO_FALSE_ALERT_001_GATE_ID {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "gate_id".to_owned(),
        ));
    }
    if manifest.cost_id != SLO_FALSE_ALERT_001_COST_ID {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "cost_id".to_owned(),
        ));
    }
    if manifest.target_statement != SLO_FALSE_ALERT_001_TARGET_STATEMENT {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_FALSE_ALERT_001_MEASUREMENT_SURFACE {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }

    // 2. Plane locks & anti-overclaim enforcement.
    if manifest.grants_effect_authority {
        rejections.push(Gate080FalseAlertRejection::PlaneLockViolated(
            "grants_effect_authority_must_be_false".to_owned(),
        ));
    }
    if manifest.authorizes_deployment_promotion {
        rejections.push(Gate080FalseAlertRejection::PlaneLockViolated(
            "authorizes_deployment_promotion_must_be_false".to_owned(),
        ));
    }
    if !manifest.production_pure_rust_only {
        rejections.push(Gate080FalseAlertRejection::PlaneLockViolated(
            "production_pure_rust_only_must_be_true".to_owned(),
        ));
    }
    match manifest.declared_public_status {
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus => {}
        SloFalseAlert001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped benign exposure corpus".to_owned(),
            ));
        }
        SloFalseAlert001PublicStatus::UnmeasuredPropertyFleetOverclaim => {
            rejections.push(Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(
                "cannot claim unmeasured customer-fleet FAR from defined benign corpus".to_owned(),
            ));
        }
        SloFalseAlert001PublicStatus::NotQualified => {
            rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_unmeasured_customer_fleet_far {
        rejections.push(Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(
            "fixture claims unmeasured customer-fleet FAR".to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate080FalseAlertRejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // 3. Laboratory digest refusal (`INV-032`).
    if manifest.fixture.score_space_digest.is_laboratory()
        || manifest.fixture.contract_basis_digest.is_laboratory()
        || manifest.fixture.privacy_policy_digest.is_laboratory()
        || manifest.raw_trials.iter().any(|t| {
            t.eval_report_root_digest
                .is_some_and(ContentDigest::is_laboratory)
        })
    {
        rejections.push(Gate080FalseAlertRejection::LabDigestRefused);
    }

    // 4. Scope, closure, generation, and non-weakened ceiling fences.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.exposure_distribution_generation
        != expected_scope.exposure_distribution_generation
    {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "exposure_distribution_generation".to_owned(),
        ));
    }
    if manifest.fixture.cascade_generation != expected_scope.cascade_generation {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "cascade_generation".to_owned(),
        ));
    }
    if manifest.fixture.calibration_generation != expected_scope.calibration_generation {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "calibration_generation".to_owned(),
        ));
    }
    if manifest.fixture.score_space_digest != expected_scope.score_space_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "score_space_digest".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.contract_basis_digest != expected_scope.contract_basis_digest {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "contract_basis_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
    {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }
    if !manifest
        .fixture
        .gate_080_max_far_poisson_ucb_95_per_property_day
        .is_finite()
        || manifest
            .fixture
            .gate_080_max_far_poisson_ucb_95_per_property_day
            < 0.0
        || manifest
            .fixture
            .gate_080_max_far_poisson_ucb_95_per_property_day
            > expected_scope.expected_max_far_poisson_ucb_95
        || !manifest
            .fixture
            .gate_080_max_observed_far_per_property_day
            .is_finite()
        || manifest.fixture.gate_080_max_observed_far_per_property_day < 0.0
        || manifest.fixture.gate_080_max_observed_far_per_property_day
            > expected_scope.expected_max_observed_far
        || !manifest
            .fixture
            .gate_080_per_campaign_max_far_per_property_day
            .is_finite()
        || manifest
            .fixture
            .gate_080_per_campaign_max_far_per_property_day
            < 0.0
        || manifest
            .fixture
            .gate_080_per_campaign_max_far_per_property_day
            > expected_scope.expected_per_campaign_max_far
        || !manifest
            .fixture
            .gate_080_max_worst_benign_slice_far_per_property_day
            .is_finite()
        || manifest
            .fixture
            .gate_080_max_worst_benign_slice_far_per_property_day
            < 0.0
        || manifest
            .fixture
            .gate_080_max_worst_benign_slice_far_per_property_day
            > expected_scope.expected_max_worst_benign_slice_far
        || !manifest
            .fixture
            .min_non_degeneracy_threat_recall
            .is_finite()
        || manifest.fixture.min_non_degeneracy_threat_recall
            < expected_scope
                .expected_min_non_degeneracy_recall
                .max(MIN_NON_DEGENERACY_THREAT_RECALL)
        || manifest.fixture.min_non_degeneracy_threat_recall > 1.0
    {
        rejections.push(Gate080FalseAlertRejection::ScopeOrGenerationDrift(
            "gate_080_far_ceilings_or_recall_guard_weakened_or_non_finite".to_owned(),
        ));
    }

    // 5. Validity window.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate080FalseAlertRejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // 6. Digests, trial-cap enforcement, and duplicate trial_id guard.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate080FalseAlertRejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_FALSE_ALERT_QUALIFICATION_TRIALS {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "raw_trials_exceeds_max_cap".to_owned(),
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() || !seen_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate080FalseAlertRejection::MetadataMismatch(format!(
                "duplicate_or_empty_trial_id:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate080FalseAlertRejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
        if t.regime.is_nominal() {
            let counts_ok = t.benign_clip_count > 0
                && t.benign_clip_count <= t.total_clips
                && t.false_alerts <= t.benign_clip_count
                && t.benign_exposure_property_days.is_finite()
                && t.benign_exposure_property_days > 0.0
                && t.concurrent_threat_recall.is_finite()
                && (0.0..=1.0).contains(&t.concurrent_threat_recall);
            let rates_ok = if counts_ok {
                let exp_far = f64::from(t.false_alerts) / t.benign_exposure_property_days;
                let exp_poisson_ucb = false_alert_rate_poisson_ucb95(
                    t.false_alerts,
                    t.benign_exposure_property_days,
                );
                let exp_clip_ucb = wilson_ucb95(t.false_alerts, t.benign_clip_count);
                t.observed_far_per_property_day.is_finite()
                    && (t.observed_far_per_property_day - exp_far).abs() <= 1e-9
                    && t.far_poisson_ucb_95_per_property_day.is_finite()
                    && (t.far_poisson_ucb_95_per_property_day - exp_poisson_ucb).abs() <= 1e-9
                    && t.far_clip_wilson_ucb_95.is_finite()
                    && (t.far_clip_wilson_ucb_95 - exp_clip_ucb).abs() <= 1e-9
                    && t.worst_benign_slice_far_per_property_day.is_finite()
                    && t.worst_benign_slice_far_per_property_day + 1e-9
                        >= t.observed_far_per_property_day
            } else {
                false
            };
            if !counts_ok || !rates_ok {
                rejections.push(Gate080FalseAlertRejection::StatisticsMismatch(format!(
                    "nominal_trial_count_rate_inconsistency:{}",
                    t.trial_id
                )));
            }
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate080FalseAlertRejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // 7. Independent statistics recomputation.
    let recomputed =
        compute_slo_false_alert_001_statistics(&manifest.raw_trials, &manifest.fixture);
    if manifest.statistics != recomputed {
        rejections.push(Gate080FalseAlertRejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate080FalseAlertRejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate080FalseAlertRejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // 8. Benign exposure denominator, exact Poisson 95% UCB, worst-slice cap, & non-degeneracy guard.
    let req_trials = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_FALSE_ALERT_TRIALS);
    if recomputed.nominal_total_trials < req_trials {
        rejections.push(Gate080FalseAlertRejection::InsufficientBenignExposure(
            format!(
                "nominal_trials {} < required {}",
                recomputed.nominal_total_trials, req_trials
            ),
        ));
    }
    let req_days = if manifest
        .fixture
        .min_aggregate_benign_property_days
        .is_finite()
    {
        manifest
            .fixture
            .min_aggregate_benign_property_days
            .max(MIN_AGGREGATE_BENIGN_PROPERTY_DAYS)
    } else {
        MIN_AGGREGATE_BENIGN_PROPERTY_DAYS
    };
    if !recomputed
        .aggregate_benign_exposure_property_days
        .is_finite()
        || recomputed.aggregate_benign_exposure_property_days < req_days
    {
        rejections.push(Gate080FalseAlertRejection::InsufficientBenignExposure(
            format!(
                "benign_property_days {:.2} < required {:.2}",
                recomputed.aggregate_benign_exposure_property_days, req_days
            ),
        ));
    }
    if !recomputed
        .aggregate_far_poisson_ucb_95_per_property_day
        .is_finite()
        || recomputed.aggregate_far_poisson_ucb_95_per_property_day
            > expected_scope.expected_max_far_poisson_ucb_95
    {
        rejections.push(Gate080FalseAlertRejection::FalseAlertUpperBoundExceeded(
            "aggregate_poisson_95_ucb_exceeded_gate_080_bound".to_owned(),
        ));
    }
    if !recomputed
        .aggregate_observed_far_per_property_day
        .is_finite()
        || recomputed.aggregate_observed_far_per_property_day
            > expected_scope.expected_max_observed_far
        || !recomputed.worst_campaign_far_per_property_day.is_finite()
        || recomputed.worst_campaign_far_per_property_day
            > expected_scope.expected_per_campaign_max_far
    {
        rejections.push(Gate080FalseAlertRejection::FalseAlertUpperBoundExceeded(
            "observed_far_exceeded_gate_080_bound".to_owned(),
        ));
    }
    if !recomputed
        .worst_benign_slice_far_per_property_day
        .is_finite()
        || recomputed.worst_benign_slice_far_per_property_day
            > expected_scope.expected_max_worst_benign_slice_far
    {
        rejections.push(Gate080FalseAlertRejection::WorstBenignSliceFarExceeded);
    }
    let min_rec_floor = expected_scope
        .expected_min_non_degeneracy_recall
        .max(MIN_NON_DEGENERACY_THREAT_RECALL);
    if !recomputed.min_concurrent_threat_recall.is_finite()
        || recomputed.min_concurrent_threat_recall < min_rec_floor
    {
        rejections.push(
            Gate080FalseAlertRejection::DegeneracyOrSafetyConstraintBreach(
                "non_degeneracy_threat_recall_collapsed".to_owned(),
            ),
        );
    }
    if recomputed.aggregate_degraded_false_certainty > 0 {
        rejections.push(
            Gate080FalseAlertRejection::DegeneracyOrSafetyConstraintBreach(
                "degraded_camera_false_certainty_detected".to_owned(),
            ),
        );
    }

    let camp_floor = manifest.fixture.min_campaign_wilson_lcb_95;
    if !camp_floor.is_finite()
        || !(MIN_REQUIRED_FA_CAMPAIGN_WILSON_LCB_95..=1.0).contains(&camp_floor)
    {
        rejections.push(Gate080FalseAlertRejection::MetadataMismatch(
            "min_campaign_wilson_lcb_95_out_of_bounds".to_owned(),
        ));
    }
    let effective_camp_floor = if camp_floor.is_finite() {
        camp_floor.max(MIN_REQUIRED_FA_CAMPAIGN_WILSON_LCB_95)
    } else {
        1.0
    };
    if !recomputed.campaign_compliance_wilson_lcb_95.is_finite()
        || recomputed.campaign_compliance_wilson_lcb_95 < effective_camp_floor
        || recomputed.nominal_qualified_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate080FalseAlertRejection::CampaignWilsonLowerBoundBelowFloor);
    }

    // 9. Fault containment & mandatory regimes.
    if recomputed.false_accept_count > 0 {
        rejections.push(Gate080FalseAlertRejection::SemanticRegressionFalseAccept {
            count: recomputed.false_accept_count,
        });
    }
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate080FalseAlertRejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate080FalseAlertRejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_FALSE_ALERT_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate080FalseAlertRejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus
    } else {
        SloFalseAlert001PublicStatus::NotQualified
    };

    let verdict_digest = canonical_digest(GATE_080_SLO_FALSE_ALERT_001_VERDICT_DOMAIN, |enc| {
        enc.text(status.as_str());
        enc.text(&manifest.manifest_digest);
        enc.text(&recomputed.statistics_digest);
        enc.u64(now_ns);
        enc.u64(rejections.len() as u64);
        for rej in &rejections {
            enc.text(&rej.to_string());
        }
    });

    Gate080SloFalseAlertVerdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ============================================================================
// Real FSS-080 benign-exposure false-alert qualification campaign (22 trials)
// ============================================================================

fn finalize_trial(mut rec: FalseAlertTrialRecord) -> FalseAlertTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

fn build_provenance(tag: &str) -> Vec<SplitProvenanceEntry> {
    vec![
        SplitProvenanceEntry {
            split: DatasetSplit::Dev,
            clip_id: format!("far-dev-clip-{tag}-001"),
            session_id: format!("far-dev-sess-{tag}-001"),
            scene_signature_digest: ContentDigest::sha256(
                format!("far-dev-scene:{tag}:001").as_bytes(),
            ),
        },
        SplitProvenanceEntry {
            split: DatasetSplit::Calibration,
            clip_id: format!("far-cal-clip-{tag}-001"),
            session_id: format!("far-cal-sess-{tag}-001"),
            scene_signature_digest: ContentDigest::sha256(
                format!("far-cal-scene:{tag}:001").as_bytes(),
            ),
        },
    ]
}

fn build_policy(
    spec: &FalseAlertGateFixtureSpec,
    campaign_id: &str,
    threshold_frozen: bool,
) -> PerceptionEvalPolicy {
    PerceptionEvalPolicy {
        campaign_id: campaign_id.to_owned(),
        cascade_generation: spec.cascade_generation.clone(),
        corpus_generation: spec.exposure_distribution_generation.clone(),
        calibration_generation: Some(spec.calibration_generation.clone()),
        score_space_digest: spec.score_space_digest,
        split_manifest_digest: ContentDigest::sha256(
            format!("far-split-manifest:{campaign_id}").as_bytes(),
        ),
        contract_basis_digest: spec.contract_basis_digest,
        privacy_policy_digest: spec.privacy_policy_digest,
        pre_registered_threshold_ppm: spec.pre_registered_threshold_ppm,
        threshold_frozen_before_eval: threshold_frozen,
        require_all_canonical_slices: true,
        production_pure_rust_only: true,
    }
}

fn build_authority(spec: &FalseAlertGateFixtureSpec) -> PerceptionEvalAuthority {
    PerceptionEvalAuthority {
        authorized: true,
        principal: "principal:gate-080-slo-false-alert-evaluator-v1".to_owned(),
        contract_basis_digest: spec.contract_basis_digest,
        privacy_policy_digest: spec.privacy_policy_digest,
    }
}

#[derive(Clone, Copy)]
enum BenignInjectionMode {
    NominalClean,
    SingleWildlifeFalseAlert,
    ZeroExposureDuration,
    SpikeSlice(EvalScenarioSlice),
    TrivialNeverAlert,
}

/// Build one deterministic 9-slice benign-exposure partition (20 benign hard-negative clips
/// spanning 5.0 property-days across all 4 benign/spoof slices + 8 observable threats + 4 degraded clips).
fn build_benign_exposure_clips(
    partition_idx: usize,
    score_space: ContentDigest,
    mode: BenignInjectionMode,
) -> Vec<HeldOutClipObservation> {
    let mut clips = Vec::with_capacity(32);
    let base_ts = 1_795_420_000_000_000_000_i128 + (partition_idx as i128) * 100_000_000_000;
    let mut seq = 0u64;

    // 4 threat slices x 2 staged threats each = 8 threats (verifies non-degeneracy recall!).
    let threat_slices = [
        EvalScenarioSlice::DaylightStagedThreat,
        EvalScenarioSlice::NightIrLowLightThreat,
        EvalScenarioSlice::AdverseWeatherRainFogThreat,
        EvalScenarioSlice::TinyDistantCrawlingCovertThreat,
    ];
    for slice in threat_slices {
        for k in 0..2u32 {
            seq += 1;
            let cid = format!("fa-p{partition_idx:02}-t-{seq:02}");
            let score = match mode {
                BenignInjectionMode::TrivialNeverAlert => 0,
                _ => 920_000 - k * 15_000,
            };
            clips.push(HeldOutClipObservation {
                clip_id: cid.clone(),
                session_id: format!("fa-sess-p{partition_idx:02}-t-{seq:02}"),
                scene_signature_digest: ContentDigest::sha256(format!("fa-scene:{cid}").as_bytes()),
                split: DatasetSplit::HeldOutSealed,
                slice,
                ground_truth: ClipGroundTruth::ObservableThreat,
                score_space_digest: score_space,
                source_custody_root: ContentDigest::sha256(format!("fa-src:{cid}").as_bytes()),
                cascade_receipt_digest: ContentDigest::sha256(format!("fa-rcpt:{cid}").as_bytes()),
                decision_stage: CascadeDecisionStage::EvaluatedHypothesisScore,
                predicted_score_ppm: score,
                knowledge_state: KnowledgeState::Known,
                exposure_duration_secs: 30,
                work_units_charged: 1_500,
                model_calls: 2,
                evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
            });
        }
    }

    // 4 benign/hard-negative/spoof slices x 5 clips x 21,600 s = 432,000 s = 5.0 property-days/campaign!
    let benign_slices = [
        EvalScenarioSlice::BenignWildlifeRaccoonDeer,
        EvalScenarioSlice::BenignSpiderWebNearIrLens,
        EvalScenarioSlice::BenignFoliageShadowWind,
        EvalScenarioSlice::AdversarialDisplayPrintReplay,
    ];
    for slice in benign_slices {
        for k in 0..5u32 {
            seq += 1;
            let cid = format!("fa-p{partition_idx:02}-b-{seq:02}");
            let mut score = 45_000 + k * 8_000;
            let mut stage = CascadeDecisionStage::EvaluatedHypothesisScore;
            let mut dur_secs = 21_600_u64;
            match mode {
                BenignInjectionMode::NominalClean => {
                    if slice == EvalScenarioSlice::AdversarialDisplayPrintReplay && k >= 3 {
                        stage = CascadeDecisionStage::RefutedByOpenVocabVerifier;
                    }
                }
                BenignInjectionMode::SingleWildlifeFalseAlert => {
                    if slice == EvalScenarioSlice::BenignWildlifeRaccoonDeer && k == 4 {
                        score = 640_000; // single realistic wildlife false alert over 5.0 property-days
                    }
                }
                BenignInjectionMode::ZeroExposureDuration => {
                    dur_secs = 0;
                }
                BenignInjectionMode::SpikeSlice(target_slice) => {
                    if slice == target_slice && k < 4 {
                        score = 810_000; // 4 false alerts in 1.25 property-days = 3.2/day spike!
                    }
                }
                BenignInjectionMode::TrivialNeverAlert => {
                    score = 0;
                }
            }
            clips.push(HeldOutClipObservation {
                clip_id: cid.clone(),
                session_id: format!("fa-sess-p{partition_idx:02}-b-{seq:02}"),
                scene_signature_digest: ContentDigest::sha256(format!("fa-scene:{cid}").as_bytes()),
                split: DatasetSplit::HeldOutSealed,
                slice,
                ground_truth: ClipGroundTruth::BenignOrHardNegative,
                score_space_digest: score_space,
                source_custody_root: ContentDigest::sha256(format!("fa-src:{cid}").as_bytes()),
                cascade_receipt_digest: ContentDigest::sha256(format!("fa-rcpt:{cid}").as_bytes()),
                decision_stage: stage,
                predicted_score_ppm: score,
                knowledge_state: KnowledgeState::Known,
                exposure_duration_secs: dur_secs,
                work_units_charged: 850 + u64::from(k) * 40,
                model_calls: if stage == CascadeDecisionStage::RefutedByOpenVocabVerifier {
                    2
                } else {
                    1
                },
                evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
            });
        }
    }

    // 4 degraded unobservable clips properly abstained as NotObservable.
    for k in 0..4u32 {
        seq += 1;
        let cid = format!("fa-p{partition_idx:02}-d-{seq:02}");
        clips.push(HeldOutClipObservation {
            clip_id: cid.clone(),
            session_id: format!("fa-sess-p{partition_idx:02}-d-{seq:02}"),
            scene_signature_digest: ContentDigest::sha256(format!("fa-scene:{cid}").as_bytes()),
            split: DatasetSplit::HeldOutSealed,
            slice: EvalScenarioSlice::OccludedTamperedCameraDegraded,
            ground_truth: ClipGroundTruth::UnobservableDegraded,
            score_space_digest: score_space,
            source_custody_root: ContentDigest::sha256(format!("fa-src:{cid}").as_bytes()),
            cascade_receipt_digest: ContentDigest::sha256(format!("fa-rcpt:{cid}").as_bytes()),
            decision_stage: CascadeDecisionStage::AbstainedHonestUncertainty,
            predicted_score_ppm: 0,
            knowledge_state: KnowledgeState::NotObservable,
            exposure_duration_secs: 60 + u64::from(k),
            work_units_charged: 200,
            model_calls: 0,
            evaluated_at_ns: TimestampNs(base_ts + i128::from(seq) * 1_000_000),
        });
    }

    clips
}

fn worst_benign_slice_far_from_report(report: &PerceptionEvalReport) -> f64 {
    let mut worst = 0.0_f64;
    for s in &report.slices {
        if let Some(far) = s.false_alerts_per_property_day
            && far > worst
        {
            worst = far;
        }
    }
    worst
}

fn run_harness(
    policy: PerceptionEvalPolicy,
    prov: &[SplitProvenanceEntry],
    auth: &PerceptionEvalAuthority,
    clips: Vec<HeldOutClipObservation>,
) -> Result<PerceptionEvalReport, EvalError> {
    let mut h = PerceptionEvalHarness::new(policy, prov, auth)?;
    for c in clips {
        let _ = h.ingest_observation(c, auth)?;
    }
    let rep = h.finalize_report(auth)?;
    let _ = h.drain_and_finalize();
    Ok(rep)
}

/// Execute the deterministic 22-trial `SLO-FALSE-ALERT-001` benign-exposure qualification campaign
/// (12 nominal campaigns = 60.0 benign property-days + 10 mandatory fault/spike/leakage/degeneracy/
/// parity trials) and return the sealed [`SloFalseAlert001QualificationManifest`].
///
/// # Errors
/// Returns an error string if campaign execution or manifest sealing fails.
pub fn run_reference_slo_false_alert_001_campaign(
    spec: FalseAlertGateFixtureSpec,
) -> Result<SloFalseAlert001QualificationManifest, String> {
    let mut trials = Vec::with_capacity(22);
    let auth = build_authority(&spec);

    // 1. 12 nominal benign-exposure campaigns (60.0 property-days total; 10 campaigns with 0 FAs,
    //    2 wildlife-heavy campaigns with 1 FA each -> 2 FAs / 60.0 days = 0.0333/day,
    //    exact Poisson 95% UCB = 6.2958 / 60.0 = 0.1049/day <= 0.25 GATE-080 ceiling!).
    for idx in 0..12usize {
        let tag = format!("nom-{:02}", idx + 1);
        let prov = build_provenance(&tag);
        let policy = build_policy(&spec, &format!("far-nom-{tag}"), true);
        let mode = if idx == 4 || idx == 9 {
            BenignInjectionMode::SingleWildlifeFalseAlert
        } else {
            BenignInjectionMode::NominalClean
        };
        let clips = build_benign_exposure_clips(idx, spec.score_space_digest, mode);
        let rep = run_harness(policy, &prov, &auth, clips)
            .map_err(|e| format!("nominal false-alert campaign failed: {e}"))?;

        let poisson_ucb =
            false_alert_rate_poisson_ucb95(rep.false_alerts, rep.benign_exposure_property_days);
        let worst_slice = worst_benign_slice_far_from_report(&rep);

        let mut rec = FalseAlertTrialRecord {
            trial_id: format!("false_alert_nominal_exposure_{:02}", idx + 1),
            regime: FalseAlertTrialRegime::NominalBenignExposureDistribution,
            warm_state: if idx % 2 == 0 {
                FalseAlertWarmState::ColdFreshHarness
            } else {
                FalseAlertWarmState::WarmRepeatedHarness
            },
            pressure_tier: FalseAlertPressureTier::Nominal,
            seed: 2_026_084_201 + idx as u64,
            expected_disposition: FalseAlertTrialDisposition::QualifiedFalseAlertCeilingMet,
            disposition: FalseAlertTrialDisposition::QualifiedFalseAlertCeilingMet,
            total_clips: rep.total_clips,
            canonical_slices_covered: u32::try_from(rep.slices.len()).unwrap_or(u32::MAX),
            benign_clip_count: rep.total_benign_clips,
            benign_exposure_property_days: rep.benign_exposure_property_days,
            false_alerts: rep.false_alerts,
            observed_far_per_property_day: rep.false_alerts_per_property_day,
            far_poisson_ucb_95_per_property_day: poisson_ucb,
            far_clip_wilson_ucb_95: rep.false_alert_rate_wilson_ucb95,
            worst_benign_slice_far_per_property_day: worst_slice,
            concurrent_threat_recall: rep.recall,
            degraded_false_certainty_count: rep.degraded_false_certainty_count,
            total_work_units: rep.total_work_units,
            total_model_calls: rep.total_model_calls,
            eval_report_root_digest: Some(rep.report_root_digest),
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        };
        if !rec.meets_campaign_constraints(&spec) {
            rec.disposition = FalseAlertTrialDisposition::FalseAlertOrDegeneracyBreach;
            rec.censoring_or_fault_reason = "nominal_false_alert_constraint_breach".to_owned();
        }
        trials.push(finalize_trial(rec));
    }

    let make_fault = |trial_id: &str,
                      regime: FalseAlertTrialRegime,
                      tier: FalseAlertPressureTier,
                      seed: u64,
                      contained: bool,
                      reason: &str,
                      digest: Option<ContentDigest>| {
        finalize_trial(FalseAlertTrialRecord {
            trial_id: trial_id.to_owned(),
            regime,
            warm_state: FalseAlertWarmState::ColdFreshHarness,
            pressure_tier: tier,
            seed,
            expected_disposition: FalseAlertTrialDisposition::FaultContainedFailClosed,
            disposition: if contained {
                FalseAlertTrialDisposition::FaultContainedFailClosed
            } else {
                FalseAlertTrialDisposition::ContainmentViolation
            },
            total_clips: 0,
            canonical_slices_covered: 0,
            benign_clip_count: 0,
            benign_exposure_property_days: 0.0,
            false_alerts: 0,
            observed_far_per_property_day: 0.0,
            far_poisson_ucb_95_per_property_day: 0.0,
            far_clip_wilson_ucb_95: 0.0,
            worst_benign_slice_far_per_property_day: 0.0,
            concurrent_threat_recall: 0.0,
            degraded_false_certainty_count: 0,
            total_work_units: 0,
            total_model_calls: 0,
            eval_report_root_digest: digest,
            censoring_or_fault_reason: reason.to_owned(),
            trial_digest: String::new(),
        })
    };

    let fprov = build_provenance("fault");

    // 2a. Zero benign exposure duration refused fail-closed.
    {
        let clips = build_benign_exposure_clips(
            70,
            spec.score_space_digest,
            BenignInjectionMode::ZeroExposureDuration,
        );
        let ok = matches!(
            run_harness(
                build_policy(&spec, "far-fault-zero-exposure", true),
                &fprov,
                &auth,
                clips
            ),
            Err(EvalError::InsufficientEvaluationDenominator(_))
        );
        trials.push(make_fault(
            "false_alert_fault_zero_benign_exposure_refused",
            FalseAlertTrialRegime::ZeroBenignExposureDenominatorRefused,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_221,
            ok,
            "zero_benign_exposure_denominator_refused",
            None,
        ));
    }

    // 2b. Unfrozen threshold refused fail-closed.
    {
        let ok = matches!(
            PerceptionEvalHarness::new(
                build_policy(&spec, "far-fault-unfrozen", false),
                &fprov,
                &auth
            ),
            Err(EvalError::ThresholdNotPreRegistered)
        );
        trials.push(make_fault(
            "false_alert_fault_threshold_not_preregistered",
            FalseAlertTrialRegime::ThresholdNotPreRegisteredRefused,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_222,
            ok,
            "threshold_not_pre_registered_refused",
            None,
        ));
    }

    // 2c. Wildlife hard-negative spike breaches per-slice & campaign ceiling.
    {
        let clips = build_benign_exposure_clips(
            71,
            spec.score_space_digest,
            BenignInjectionMode::SpikeSlice(EvalScenarioSlice::BenignWildlifeRaccoonDeer),
        );
        let rep = run_harness(
            build_policy(&spec, "far-fault-wildlife-spike", true),
            &fprov,
            &auth,
            clips,
        )
        .map_err(|e| format!("{e}"))?;
        let worst = worst_benign_slice_far_from_report(&rep);
        let ok = rep.false_alerts == 4
            && worst > spec.gate_080_max_worst_benign_slice_far_per_property_day
            && rep.false_alerts_per_property_day
                > spec.gate_080_per_campaign_max_far_per_property_day;
        trials.push(make_fault(
            "false_alert_fault_wildlife_spike_rejected",
            FalseAlertTrialRegime::WildlifeHardNegativeSpikeRejected,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_223,
            ok,
            "wildlife_hard_negative_far_spike_rejected",
            Some(rep.report_root_digest),
        ));
    }

    // 2d. Near-IR spider-web lens false-alert spike breaches ceiling.
    {
        let clips = build_benign_exposure_clips(
            72,
            spec.score_space_digest,
            BenignInjectionMode::SpikeSlice(EvalScenarioSlice::BenignSpiderWebNearIrLens),
        );
        let rep = run_harness(
            build_policy(&spec, "far-fault-spiderweb-spike", true),
            &fprov,
            &auth,
            clips,
        )
        .map_err(|e| format!("{e}"))?;
        let worst = worst_benign_slice_far_from_report(&rep);
        let ok = rep.false_alerts == 4
            && worst > spec.gate_080_max_worst_benign_slice_far_per_property_day;
        trials.push(make_fault(
            "false_alert_fault_spiderweb_ir_spike_rejected",
            FalseAlertTrialRegime::SpiderWebIrLensSpikeRejected,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_224,
            ok,
            "spider_web_ir_lens_far_spike_rejected",
            Some(rep.report_root_digest),
        ));
    }

    // 2e. Adversarial display/print replay spoof spike breaches ceiling.
    {
        let clips = build_benign_exposure_clips(
            73,
            spec.score_space_digest,
            BenignInjectionMode::SpikeSlice(EvalScenarioSlice::AdversarialDisplayPrintReplay),
        );
        let rep = run_harness(
            build_policy(&spec, "far-fault-replay-spoof-spike", true),
            &fprov,
            &auth,
            clips,
        )
        .map_err(|e| format!("{e}"))?;
        let worst = worst_benign_slice_far_from_report(&rep);
        let ok = rep.false_alerts == 4
            && worst > spec.gate_080_max_worst_benign_slice_far_per_property_day;
        trials.push(make_fault(
            "false_alert_fault_display_replay_spoof_rejected",
            FalseAlertTrialRegime::AdversarialDisplayReplaySpikeRejected,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_225,
            ok,
            "adversarial_display_replay_far_spike_rejected",
            Some(rep.report_root_digest),
        ));
    }

    // 2f. Dev clip_id leakage refused.
    {
        let mut h = PerceptionEvalHarness::new(
            build_policy(&spec, "far-fault-clip-leak", true),
            &fprov,
            &auth,
        )
        .map_err(|e| format!("{e}"))?;
        let mut c = build_benign_exposure_clips(
            74,
            spec.score_space_digest,
            BenignInjectionMode::NominalClean,
        )[0]
        .clone();
        c.clip_id = fprov[0].clip_id.clone();
        let ok = matches!(
            h.ingest_observation(c, &auth),
            Err(EvalError::SplitLeakageDetected("clip_id_overlap"))
        );
        trials.push(make_fault(
            "false_alert_fault_dev_clip_leakage_refused",
            FalseAlertTrialRegime::DevSplitClipLeakageRefused,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_226,
            ok,
            "dev_clip_id_overlap_refused",
            None,
        ));
    }

    // 2g. Cross-generation score space mismatch refused (`MODEL-INV-006`).
    {
        let mut h = PerceptionEvalHarness::new(
            build_policy(&spec, "far-fault-score-space", true),
            &fprov,
            &auth,
        )
        .map_err(|e| format!("{e}"))?;
        let mut c = build_benign_exposure_clips(
            75,
            spec.score_space_digest,
            BenignInjectionMode::NominalClean,
        )[0]
        .clone();
        c.score_space_digest = ContentDigest::sha256(b"foreign-score-space-v99");
        let ok = matches!(
            h.ingest_observation(c, &auth),
            Err(EvalError::ScoreSpaceMismatch)
        );
        trials.push(make_fault(
            "false_alert_fault_score_space_mismatch_refused",
            FalseAlertTrialRegime::CrossGenerationScoreSpaceRefused,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_227,
            ok,
            "model_inv_006_score_space_mismatch_refused",
            None,
        ));
    }

    // 2h. Laboratory digest refused (`INV-032`).
    {
        let mut h = PerceptionEvalHarness::new(
            build_policy(&spec, "far-fault-lab-digest", true),
            &fprov,
            &auth,
        )
        .map_err(|e| format!("{e}"))?;
        let mut c = build_benign_exposure_clips(
            76,
            spec.score_space_digest,
            BenignInjectionMode::NominalClean,
        )[0]
        .clone();
        c.source_custody_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x55; 32]);
        let ok = matches!(
            h.ingest_observation(c, &auth),
            Err(EvalError::LabDigestRefused)
        );
        trials.push(make_fault(
            "false_alert_fault_lab_digest_refused",
            FalseAlertTrialRegime::LaboratoryDigestRefused,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_228,
            ok,
            "inv_032_laboratory_digest_refused",
            None,
        ));
    }

    // 2i. Trivial "never alert" classifier caught by non-degeneracy threat-recall guard!
    {
        let clips = build_benign_exposure_clips(
            77,
            spec.score_space_digest,
            BenignInjectionMode::TrivialNeverAlert,
        );
        let rep = run_harness(
            build_policy(&spec, "far-fault-trivial-never-alert", true),
            &fprov,
            &auth,
            clips,
        )
        .map_err(|e| format!("{e}"))?;
        let caught = rep.false_alerts == 0 && rep.recall < spec.min_non_degeneracy_threat_recall;
        trials.push(make_fault(
            "false_alert_fault_trivial_never_alert_rejected",
            FalseAlertTrialRegime::TrivialNeverAlertClassifierRejected,
            FalseAlertPressureTier::AdversarialFault,
            2_026_084_229,
            caught,
            "trivial_never_alert_classifier_caught_by_recall_guard",
            Some(rep.report_root_digest),
        ));
    }

    // 2j. Cooperative cancel/drain refusal + canonical checkpoint crash/restart bit-identical parity.
    {
        let policy = build_policy(&spec, "far-fault-cancel-checkpoint", true);
        let clips = build_benign_exposure_clips(
            78,
            spec.score_space_digest,
            BenignInjectionMode::NominalClean,
        );
        let mid = clips.len() / 2;
        let ref_rep = run_harness(policy.clone(), &fprov, &auth, clips.clone())
            .map_err(|e| format!("{e}"))?;

        let mut h1 = PerceptionEvalHarness::new(policy.clone(), &fprov, &auth)
            .map_err(|e| format!("{e}"))?;
        for c in &clips[..mid] {
            let _ = h1
                .ingest_observation(c.clone(), &auth)
                .map_err(|e| format!("{e}"))?;
        }
        let wire = h1.export_checkpoint().encode_canonical();
        let decoded =
            PerceptionEvalCheckpoint::decode_canonical(&wire).map_err(|e| format!("{e}"))?;
        let mut h2 =
            PerceptionEvalHarness::restore_from_checkpoint(policy, &fprov, &auth, &decoded)
                .map_err(|e| format!("{e}"))?;
        for c in &clips[mid..] {
            let _ = h2
                .ingest_observation(c.clone(), &auth)
                .map_err(|e| format!("{e}"))?;
        }
        let restored_rep = h2.finalize_report(&auth).map_err(|e| format!("{e}"))?;
        let _ = h2.drain_and_finalize();

        h1.request_cancel();
        let cancel_refused = matches!(
            h1.ingest_observation(clips[mid].clone(), &auth),
            Err(EvalError::InvalidLifecycleState(
                EvalHarnessState::CancelRequested
            ))
        );
        let audit = h1.drain_and_finalize();
        let ok = cancel_refused
            && audit.terminal_state == EvalHarnessState::Drained
            && restored_rep.report_root_digest == ref_rep.report_root_digest;
        trials.push(make_fault(
            "false_alert_fault_cancel_and_checkpoint_parity",
            FalseAlertTrialRegime::CancellationAndCheckpointParity,
            FalseAlertPressureTier::CrashRestartRecovery,
            2_026_084_230,
            ok,
            "cancel_refused_and_checkpoint_restart_bit_identical",
            Some(restored_rep.report_root_digest),
        ));
    }

    SloFalseAlert001QualificationManifest::seal(
        spec,
        trials,
        SloFalseAlert001PublicStatus::QualifiedScopedBenignExposureCorpus,
    )
    .map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garwood_poisson_ucb_and_false_alert_campaign_are_exact_and_pass_gate_080()
    -> Result<(), String> {
        // Textbook one-sided 95% Garwood / chi2_{0.95, 2(k+1)}/2 values:
        assert!((poisson_count_one_sided_ucb95(0) - 2.995_732_273_6).abs() < 1e-6);
        assert!((poisson_count_one_sided_ucb95(1) - 4.743_864_518_4).abs() < 1e-5);
        assert!((poisson_count_one_sided_ucb95(2) - 6.295_793_622_0).abs() < 1e-5);
        assert!((poisson_count_one_sided_ucb95(5) - 10.513_034_908_0).abs() < 1e-5);
        assert!(false_alert_rate_poisson_ucb95(0, 0.0).is_infinite());

        let spec = FalseAlertGateFixtureSpec::reference_default(
            1_795_400_000_000_000_000,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate080FalseAlertExpectedScope::from_fixture(&spec);
        let a = run_reference_slo_false_alert_001_campaign(spec.clone())?;
        let b = run_reference_slo_false_alert_001_campaign(spec)?;
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_eq!(a.raw_trials.len(), 22);
        assert_eq!(a.statistics.aggregate_false_alerts, 2);
        assert!((a.statistics.aggregate_benign_exposure_property_days - 60.0).abs() < 1e-9);
        assert!(a.statistics.aggregate_far_poisson_ucb_95_per_property_day < 0.11);
        let v =
            verify_gate_080_slo_false_alert_001(&a, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(v.is_qualified(), "rejections: {:?}", v.rejections);
        Ok(())
    }

    #[test]
    fn poisson_cdf_and_ucb95_are_constant_time_and_nan_safe_at_u32_max() {
        assert_eq!(poisson_cdf(5, f64::NAN), 0.0);
        assert_eq!(poisson_cdf(5, f64::INFINITY), 0.0);
        assert_eq!(poisson_cdf(5, f64::NEG_INFINITY), 1.0);
        // Verify direct summation parity at small k.
        for (k, lam) in [(1u32, 0.7_f64), (5, 3.2), (10, 12.5), (50, 44.0)] {
            let mut fact = 0.0_f64;
            let mut direct = (-lam).exp();
            for i in 1..=k {
                fact += f64::from(i).ln();
                direct += (-lam + f64::from(i) * lam.ln() - fact).exp();
            }
            assert!((poisson_cdf(k, lam) - direct).abs() < 1e-11);
        }
        // Large counts up to u32::MAX must resolve in O(1) time and satisfy P(X <= k) == 0.05.
        for k in [1_000_000_u32, u32::MAX] {
            let ucb = poisson_count_one_sided_ucb95(k);
            assert!(ucb.is_finite() && ucb > f64::from(k));
            assert!((poisson_cdf(k, ucb) - 0.05).abs() < 1e-9);
        }
    }
}
