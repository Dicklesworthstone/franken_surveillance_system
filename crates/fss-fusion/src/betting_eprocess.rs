#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Underflow-safe log-space Ramdas/Shafer/Vovk betting e-processes (Ville's inequality),
//! BOCPD distribution-shift abstention, shared failure-domain honesty (`INV-055`), and
//! Galaxy-Brain Transparency Cards for two-model cascades (`RC-95`).
//!
//! Semantic plane: `"cognition"` (pure derived uncertainty & calibration tracking; never grants
//! effect authority and never fabricates field calibration claims).

use std::collections::BTreeSet;

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::mondrian::AFF_RECALIBRATE_SLICE;
use crate::tropical_latency::TropicalDelayCertificate;

/// Canonical digest domain for [`CascadeTransparencyCard`].
pub const CASCADE_TRANSPARENCY_DOMAIN: &str = "fss.fusion.cascade_transparency_card.v1";

/// Observable Mondrian slice identifier for stratified betting e-processes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CascadeSliceId {
    /// Daylight nominal visibility.
    Day,
    /// Nighttime infrared / low-light imaging.
    NightIr,
    /// Partially occluded view / obstacle clutter.
    Occluded,
    /// Wildlife / pet motion nuisance slice.
    Wildlife,
    /// Rain / snow / fog weather slice.
    Weather,
}

impl CascadeSliceId {
    /// Stable lowercase identifier for JSONL logs and transparency cards.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::NightIr => "night_ir",
            Self::Occluded => "occluded",
            Self::Wildlife => "wildlife",
            Self::Weather => "weather",
        }
    }
}

/// Configuration for [`LogBettingEProcess`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BettingEProcessConfig {
    /// Target false-alarm level $\alpha \in (0, 1)$ (threshold is $\ln(1/\alpha)$).
    pub alpha: f64,
    /// Maximum allowed betting fraction $\lambda_{\max} \in (0, 0.99]$ preventing $\ln(0)$.
    pub lambda_max: f64,
    /// Optional log-wealth floor (e.g. `Some(0.0)` for Page–Lorden CUSUM post-quiet responsiveness,
    /// or `None` for pure unfloored Ville test supermartingale).
    pub log_wealth_floor: Option<f64>,
    /// Hard minimum log-wealth clamp preventing `-inf` / `NaN` over arbitrarily long quiet nights.
    pub underflow_guard_min_log: f64,
}

impl Default for BettingEProcessConfig {
    fn default() -> Self {
        Self {
            alpha: 0.05,
            lambda_max: 0.5,
            log_wealth_floor: None,
            underflow_guard_min_log: -700.0,
        }
    }
}

/// Underflow-safe log-space Ramdas/Shafer/Vovk betting e-process:
/// $L_t = \sum_{i=1}^t \ln(1 + \lambda_i (e_i - 1))$, $M_t = \exp(L_t)$.
///
/// Under $H_0$ with valid e-variables ($\mathbb{E}_{H_0}[e_i] \le 1$, $e_i \ge 0$) and
/// predictable $\lambda_i \in [0, \lambda_{\max}]$, Ville's maximal inequality guarantees
/// $\mathbb{P}_{H_0}(\exists t \ge 1 : M_t \ge 1/\alpha) \le \alpha$.
#[derive(Clone, Debug, PartialEq)]
pub struct LogBettingEProcess {
    config: BettingEProcessConfig,
    slice_id: CascadeSliceId,
    log_wealth: f64,
    max_log_wealth: f64,
    steps: u64,
    rejected_null: bool,
}

impl LogBettingEProcess {
    /// Creates a fresh betting e-process at $L_0 = 0.0$ ($M_0 = 1.0$).
    #[must_use]
    pub fn new(slice_id: CascadeSliceId, config: BettingEProcessConfig) -> Self {
        let clamped_alpha = if config.alpha.is_finite() {
            config.alpha.clamp(1e-12, 0.5)
        } else {
            0.05
        };
        let clamped_lambda = if config.lambda_max.is_finite() {
            config.lambda_max.clamp(1e-6, 0.99)
        } else {
            0.5
        };
        let safe_floor = config.log_wealth_floor.filter(|v| v.is_finite());
        let safe_underflow = if config.underflow_guard_min_log.is_finite() {
            config.underflow_guard_min_log.min(-10.0)
        } else {
            -700.0
        };
        let safe_config = BettingEProcessConfig {
            alpha: clamped_alpha,
            lambda_max: clamped_lambda,
            log_wealth_floor: safe_floor,
            underflow_guard_min_log: safe_underflow,
        };
        Self {
            config: safe_config,
            slice_id,
            log_wealth: 0.0,
            max_log_wealth: 0.0,
            steps: 0,
            rejected_null: false,
        }
    }

    /// Current log-wealth $L_t = \ln M_t$ (guaranteed finite, never `NaN` or `-inf`).
    #[must_use]
    pub const fn log_wealth(&self) -> f64 {
        self.log_wealth
    }

    /// Current wealth $M_t = \exp(L_t)$ (clamped safely to finite positive floats).
    #[must_use]
    pub fn wealth(&self) -> f64 {
        self.log_wealth.clamp(-700.0, 700.0).exp()
    }

    /// Rejection threshold $\ln(1 / \alpha)$.
    #[must_use]
    pub fn log_threshold(&self) -> f64 {
        (1.0 / self.config.alpha).ln()
    }

    /// Whether the e-process has crossed $M_t \ge 1/\alpha$ at any stopping time $t$.
    #[must_use]
    pub const fn rejected_null(&self) -> bool {
        self.rejected_null
    }

    /// Total observations processed since creation or last reset.
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Slice bound to this e-process.
    #[must_use]
    pub const fn slice_id(&self) -> CascadeSliceId {
        self.slice_id
    }

    /// Updates log-wealth with one valid non-negative e-variable `e_value >= 0` and predictable
    /// betting fraction `lambda in [0, lambda_max]`.
    ///
    /// Returns `true` if this step crosses or sustains $L_t \ge \ln(1/\alpha)$.
    pub fn update(&mut self, e_value: f64, lambda: f64) -> bool {
        let e = if e_value.is_finite() && e_value >= 0.0 {
            e_value
        } else {
            1.0 // Neutral e-value for non-finite/missing inputs (NEG-005).
        };
        let lam = if lambda.is_finite() {
            lambda.clamp(0.0, self.config.lambda_max)
        } else {
            0.0
        };
        let factor = (1.0 + lam * (e - 1.0)).max(1e-12);
        let mut next = self.log_wealth + factor.ln();
        if let Some(floor) = self.config.log_wealth_floor {
            next = next.max(floor);
        }
        next = next.clamp(self.config.underflow_guard_min_log, 700.0);
        self.log_wealth = next;
        if next > self.max_log_wealth {
            self.max_log_wealth = next;
        }
        self.steps = self.steps.saturating_add(1);
        if self.log_wealth >= self.log_threshold() {
            self.rejected_null = true;
        }
        self.rejected_null
    }

    /// Resets log-wealth to $0.0$ upon an explicit BOCPD distribution shift or regime boundary.
    pub fn reset_for_shift(&mut self) {
        self.log_wealth = 0.0;
        self.max_log_wealth = 0.0;
        self.steps = 0;
        self.rejected_null = false;
    }
}

/// Deterministic Bayesian Online Change-Point Detection (BOCPD) shift guard over streaming
/// per-slice background residual scores.
#[derive(Clone, Debug, PartialEq)]
pub struct BocpdShiftGuard {
    /// Prior hazard rate $h \in (0, 1)$ of a distribution shift per frame.
    pub hazard_rate: f64,
    /// Baseline mean residual under nominal slice regime.
    pub nominal_mean: f64,
    /// Baseline standard deviation under nominal slice regime.
    pub nominal_std: f64,
    /// Shifted mean residual representing sudden night/rain/glare regime shift.
    pub shifted_mean: f64,
    /// Posterior probability threshold above which shift abstention triggers.
    pub shift_posterior_threshold: f64,
    /// Current posterior probability that a change-point occurred recently.
    posterior_shift_prob: f64,
    /// Whether shift abstention is currently active.
    shift_detected: bool,
}

impl BocpdShiftGuard {
    /// Creates a new BOCPD shift detector for a slice baseline `(nominal_mean, nominal_std)`.
    #[must_use]
    pub fn new(
        hazard_rate: f64,
        nominal_mean: f64,
        nominal_std: f64,
        shifted_mean: f64,
        shift_posterior_threshold: f64,
    ) -> Self {
        Self {
            hazard_rate: if hazard_rate.is_finite() {
                hazard_rate.clamp(1e-6, 0.5)
            } else {
                0.05
            },
            nominal_mean: if nominal_mean.is_finite() {
                nominal_mean
            } else {
                0.0
            },
            nominal_std: if nominal_std.is_finite() {
                nominal_std.max(1e-4)
            } else {
                1.0
            },
            shifted_mean: if shifted_mean.is_finite() {
                shifted_mean
            } else {
                1.0
            },
            shift_posterior_threshold: if shift_posterior_threshold.is_finite() {
                shift_posterior_threshold.clamp(0.5, 0.9999)
            } else {
                0.7
            },
            posterior_shift_prob: 0.0,
            shift_detected: false,
        }
    }

    /// Observes one background residual score and updates the BOCPD change-point posterior.
    ///
    /// Returns `Some(AFF_RECALIBRATE_SLICE)` when a distribution shift triggers abstention.
    pub fn observe(&mut self, residual: f64) -> Option<&'static str> {
        if !residual.is_finite() {
            return None;
        }
        let z_nom = (residual - self.nominal_mean) / self.nominal_std;
        let z_shift = (residual - self.shifted_mean) / self.nominal_std;
        let log_lik_nom = -0.5 * z_nom * z_nom;
        let log_lik_shift = -0.5 * z_shift * z_shift;

        // Prior shift mass combines persistence of existing shift + new hazard transition.
        let p_prior_shift = (self.posterior_shift_prob
            + (1.0 - self.posterior_shift_prob) * self.hazard_rate)
            .clamp(1e-9, 1.0 - 1e-9);
        let p_prior_nom = 1.0 - p_prior_shift;

        let log_num_shift = p_prior_shift.ln() + log_lik_shift;
        let log_num_nom = p_prior_nom.ln() + log_lik_nom;
        let max_log = log_num_shift.max(log_num_nom);
        let w_shift = (log_num_shift - max_log).exp();
        let w_nom = (log_num_nom - max_log).exp();
        self.posterior_shift_prob = (w_shift / (w_shift + w_nom)).clamp(0.0, 1.0);

        if self.posterior_shift_prob >= self.shift_posterior_threshold {
            self.shift_detected = true;
            Some(AFF_RECALIBRATE_SLICE)
        } else {
            None
        }
    }

    /// Current change-point posterior probability.
    #[must_use]
    pub const fn posterior_shift_prob(&self) -> f64 {
        self.posterior_shift_prob
    }

    /// Whether a distribution shift abstention is currently active.
    #[must_use]
    pub const fn shift_detected(&self) -> bool {
        self.shift_detected
    }

    /// Clears the active shift flag after explicit operator recalibration adoption.
    pub fn clear_after_recalibration(&mut self) {
        self.posterior_shift_prob = 0.0;
        self.shift_detected = false;
    }
}

/// One model observation contributing to a two-stage cascade decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CascadeModelVote {
    /// Physical camera / sensor identity (always added as a shared failure domain).
    pub sensor_id: String,
    /// Immutable model family failure-domain identity (`model_family:...`).
    pub model_family_domain: String,
    /// Immutable model package SHA-256 digest.
    pub model_digest: ContentDigest,
    /// Shared environmental/infrastructure failure domains (e.g. `optics:cam-1`, `power:poe-a`).
    pub shared_domains: Vec<String>,
    /// True if the input frame exhibited blur, obstruction, or degraded sensor health.
    pub sensor_degraded: bool,
}

/// Failure-domain honesty assessment (`INV-055`) over a set of cascade model votes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CascadeDomainAssessment {
    /// Distinct model architecture families represented.
    pub distinct_model_families: usize,
    /// Distinct physical sensors represented.
    pub distinct_sensors: usize,
    /// Explicit shared failure domains across the votes (optics, sensor, power, etc.).
    pub shared_failure_domains: Vec<String>,
    /// Explicit disjoint failure domains (e.g. distinct model backbone families).
    pub disjoint_model_families: Vec<String>,
    /// Strictly `true` ONLY when `distinct_sensors >= 2`, no sensor is degraded, and no
    /// physical/optics domain is shared by all votes. Two models on one camera ALWAYS yield `false`!
    pub multi_camera_corroborated: bool,
    /// True when any contributing sensor is blurred/obstructed and the cascade must abstain.
    pub abstention_required: bool,
    /// Honest human-readable reason.
    pub honesty_reason: String,
}

/// Evaluates failure-domain independence across cascade votes, strictly enforcing `INV-055`:
/// two architecturally distinct models on the SAME camera NEVER constitute multi-camera
/// physical corroboration.
#[must_use]
pub fn assess_cascade_failure_domains(votes: &[CascadeModelVote]) -> CascadeDomainAssessment {
    let mut sensors = BTreeSet::new();
    let mut families = BTreeSet::new();
    let mut domain_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut any_degraded = false;

    for v in votes {
        sensors.insert(v.sensor_id.clone());
        families.insert(v.model_family_domain.clone());
        if v.sensor_degraded {
            any_degraded = true;
        }
        let mut vote_domains = BTreeSet::new();
        vote_domains.insert(format!("sensor:{}", v.sensor_id));
        for d in &v.shared_domains {
            vote_domains.insert(d.clone());
        }
        for d in vote_domains {
            *domain_counts.entry(d).or_insert(0) += 1;
        }
    }

    let shared_failure_domains: Vec<String> = domain_counts
        .into_iter()
        .filter_map(|(d, count)| (count >= 2).then_some(d))
        .collect();
    let disjoint_model_families: Vec<String> = families.iter().cloned().collect();
    let distinct_sensors = sensors.len();
    let distinct_model_families = families.len();

    let multi_camera_corroborated =
        distinct_sensors >= 2 && !any_degraded && shared_failure_domains.is_empty();
    let abstention_required = any_degraded || votes.is_empty();

    let honesty_reason = if votes.is_empty() {
        "no_model_votes_abstention".to_owned()
    } else if any_degraded {
        "degraded_or_obstructed_sensor_abstention_shared_failure_domain".to_owned()
    } else if distinct_sensors < 2 {
        "single_camera_shared_optics_and_sensor_domain_not_multi_camera_corroborated".to_owned()
    } else if !shared_failure_domains.is_empty() {
        "shared_infrastructure_failure_domain_prevents_independent_corroboration".to_owned()
    } else {
        "independent_multi_camera_and_orthogonal_model_domains".to_owned()
    };

    CascadeDomainAssessment {
        distinct_model_families,
        distinct_sensors,
        shared_failure_domains,
        disjoint_model_families,
        multi_camera_corroborated,
        abstention_required,
        honesty_reason,
    }
}

/// Galaxy-Brain Transparency Card emitted on every two-stage cascade verification (`RC-95`).
#[derive(Clone, Debug, PartialEq)]
pub struct CascadeTransparencyCard {
    /// Tropical min-plus delay equation with substituted numeric values.
    pub tropical_equation: String,
    /// Betting e-process $M_t$ / $\ln M_t$ equation with substituted values.
    pub eprocess_equation: String,
    /// Observable Mondrian slice identity.
    pub slice_id: CascadeSliceId,
    /// Current finite betting e-process wealth $M_t$.
    pub e_process_value: f64,
    /// Honest quality claim (`"none"` until sealed held-out multi-property corpus passes `GATE-080`).
    pub quality_claim: String,
    /// Honest calibration generation (`"cal:uncalibrated:none"` until adopted).
    pub calibration_generation: String,
    /// Failure-domain honesty assessment (`INV-055`).
    pub domain_assessment: CascadeDomainAssessment,
    /// Explicit assumptions required for validity.
    pub assumptions: Vec<String>,
    /// Explicit falsifier that would invalidate this cascade decision.
    pub falsifier: String,
    /// Domain-separated canonical digest of this card.
    pub card_digest: ContentDigest,
}

impl CascadeTransparencyCard {
    /// Builds a deterministic transparency card from the tropical certificate, e-process state,
    /// and failure-domain assessment.
    #[must_use]
    pub fn build(
        tropical: &TropicalDelayCertificate,
        eprocess: &LogBettingEProcess,
        domain_assessment: CascadeDomainAssessment,
        quality_claim: impl Into<String>,
        calibration_generation: impl Into<String>,
    ) -> Self {
        let quality_claim = quality_claim.into();
        let calibration_generation = calibration_generation.into();
        let e_val = eprocess.wealth();
        let eprocess_equation = format!(
            "ln(M_t) = {:.4}, M_t = {:.4}, threshold = {:.4} (alpha={:.4}, steps={}, rejected={})",
            eprocess.log_wealth(),
            e_val,
            eprocess.log_threshold().exp(),
            eprocess.config.alpha,
            eprocess.steps(),
            eprocess.rejected_null()
        );
        let assumptions = vec![
            "e-variables satisfy E_{H0}[e_i] <= 1 within declared Mondrian slice".to_owned(),
            "stage service curves R_i, T_i hold under pinned release-edge CPU/SIMD envelope".to_owned(),
            "two models on one camera share optics/sensor failure domain and never prove multi-camera corroboration".to_owned(),
        ];
        let falsifier = "BOCPD distribution-shift alarm, burst exceeding tropical alpha(t), or single-camera obstruction invalidates alert eligibility".to_owned();

        let mut enc = CanonicalEncoder::new();
        enc.text(CASCADE_TRANSPARENCY_DOMAIN);
        enc.digest(tropical.certificate_digest);
        enc.text(eprocess.slice_id().as_str());
        enc.u64(eprocess.log_wealth().to_bits());
        enc.text(&quality_claim);
        enc.text(&calibration_generation);
        enc.bool(domain_assessment.multi_camera_corroborated);
        enc.bool(domain_assessment.abstention_required);
        let card_digest = ContentDigest::sha256(&enc.finish());

        Self {
            tropical_equation: tropical.equation.clone(),
            eprocess_equation,
            slice_id: eprocess.slice_id(),
            e_process_value: e_val,
            quality_claim,
            calibration_generation,
            domain_assessment,
            assumptions,
            falsifier,
            card_digest,
        }
    }
}

/// Exact Clopper–Pearson upper confidence bound (level $1 - \delta$) for `k` false alarms out of `n`
/// independent trials using a deterministic bisection over the exact binomial tail probability.
#[must_use]
pub fn clopper_pearson_upper_bound(k: u64, n: u64, delta: f64) -> f64 {
    if n == 0 || k >= n {
        return 1.0;
    }
    let target = delta.clamp(1e-12, 0.5);
    // Find largest p in [0, 1] such that P(Bin(n, p) <= k) >= target.
    let mut lo = (k as f64) / (n as f64);
    let mut hi = 1.0_f64;
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if binom_cdf_le(n, k, mid) >= target {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

fn binom_cdf_le(n: u64, k: u64, p: f64) -> f64 {
    if p <= 0.0 {
        return 1.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    let ln_p = p.ln();
    let ln_q = (1.0 - p).ln();
    let mut sum = 0.0_f64;
    let mut log_choose = 0.0_f64;
    for i in 0..=k {
        if i > 0 {
            log_choose += ((n - i + 1) as f64).ln() - (i as f64).ln();
        }
        let log_term = log_choose + (i as f64) * ln_p + ((n - i) as f64) * ln_q;
        sum += log_term.exp();
    }
    sum.clamp(0.0, 1.0)
}
