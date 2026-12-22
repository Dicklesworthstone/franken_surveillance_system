#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Off-policy counterfactual IPS / Doubly-Robust (DR) shadow rollout evaluation (`§12.12`),
//! strict `INV-074` human-gated `LearningProposal` promotion refusal, and anytime-valid
//! multiplicative streaming threat e-process (`§0.18`) for `RC-09` / `RC-T14`.
//!
//! Semantic plane: `"cognition"` (pure deterministic counterfactual estimator and sequential
//! supermartingale test; NEVER silently activates any policy, threshold, or verifier change).

use std::fmt;

use fss_core::{
    CanonicalEncoder, ContentDigest, LearningClass, LearningProposal, PromotionState,
};

use crate::mondrian::RegimeShiftSignal;

/// Stable refusal error code when an unsigned or automatic `LearningProposal` activation is attempted (`INV-074`).
pub const ERR_INV074_SILENT_PROMOTION_REFUSED: &str = "ERR-INV074-SILENT-PROMOTION-REFUSED";
/// Stable refusal error code when promotion is attempted while BOCPD flags a live regime shift.
pub const ERR_CONFORMAL_REGIME_FROZEN: &str = "ERR-CONFORMAL-REGIME-FROZEN";
/// Domain tag for off-policy shadow evaluation receipts.
const OFF_POLICY_SHADOW_TAG: &str = "off-policy-shadow-eval-v1";
/// Domain tag for human-approved policy activation tokens.
const POLICY_ACTIVATION_TAG: &str = "human-approved-policy-activation-v1";

/// One logged episode from production/shadow telemetry with recorded logging propensity `p_0(a|x)`.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggedDecisionRecord {
    /// Stable episode identifier.
    pub episode_id: String,
    /// Probability `p_0(a_i | x_i) in (0, 1]` under the logging policy that actually took action `a_i`.
    pub logging_propensity: f64,
    /// Probability `pi_1(a_i | x_i) in [0, 1]` that the candidate policy would take the same action `a_i`.
    pub target_prob: f64,
    /// Whether the logged policy triggered an alert on this episode.
    pub observed_alert: bool,
    /// Ground-truth threat indicator (`true` = genuine threat, `false` = quiet / hard negative).
    pub is_true_event: bool,
    /// Direct-model predicted false-alarm outcome `mu_hat(x_i, a_i)` for the logged action.
    pub dm_logged_fa: f64,
    /// Direct-model predicted false-alarm outcome `mu_hat(x_i, pi_1)` under the candidate policy.
    pub dm_target_fa: f64,
    /// Direct-model predicted detection (true positive) outcome `mu_hat(x_i, a_i)` for the logged action.
    pub dm_logged_tp: f64,
    /// Direct-model predicted detection (true positive) outcome `mu_hat(x_i, pi_1)` under the candidate policy.
    pub dm_target_tp: f64,
}

/// Typed error for off-policy evaluation or `INV-074` human-gate promotion refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OffPolicyError {
    /// Invalid propensity (`<= 0`, `> 1`, NaN/Inf) or empty input.
    InvalidRecord(String),
    /// Unsigned or automatic promotion refused (`INV-074`).
    SilentPromotionRefused {
        /// Stable error code (`ERR-INV074-SILENT-PROMOTION-REFUSED`).
        error_code: &'static str,
        /// Human-readable refusal explanation.
        detail: String,
    },
    /// Promotion frozen due to active BOCPD distribution shift.
    RegimeShiftFrozen {
        /// Stable error code (`ERR-CONFORMAL-REGIME-FROZEN`).
        error_code: &'static str,
        /// Regime-shift explanation.
        detail: String,
    },
}

impl OffPolicyError {
    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRecord(_) => "ERR-OFF-POLICY-INVALID-RECORD",
            Self::SilentPromotionRefused { error_code, .. } => error_code,
            Self::RegimeShiftFrozen { error_code, .. } => error_code,
        }
    }
}

impl fmt::Display for OffPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRecord(msg) => write!(f, "off-policy invalid record: {msg}"),
            Self::SilentPromotionRefused { error_code, detail } => {
                write!(f, "{error_code}: {detail}")
            }
            Self::RegimeShiftFrozen { error_code, detail } => write!(f, "{error_code}: {detail}"),
        }
    }
}

impl std::error::Error for OffPolicyError {}

/// Counterfactual IPS & Doubly-Robust (DR) shadow rollout report comparing candidate vs baseline.
#[derive(Clone, Debug, PartialEq)]
pub struct OffPolicyShadowEstimate {
    /// Total logged episodes evaluated.
    pub n_episodes: usize,
    /// Total ground-truth threat episodes evaluated for recall.
    pub n_true_events: usize,
    /// Total ground-truth negative episodes evaluated for false-alarm rate.
    pub n_negatives: usize,
    /// Observed baseline false-alarm rate on negative episodes.
    pub baseline_fa_rate: f64,
    /// Observed baseline recall on positive episodes.
    pub baseline_recall: f64,
    /// IPS estimated false-alarm rate under the candidate policy.
    pub ips_fa_rate: f64,
    /// 95% confidence interval `(lo, hi)` for `ips_fa_rate`.
    pub ips_fa_ci95: (f64, f64),
    /// Doubly-Robust (DR) estimated false-alarm rate under the candidate policy.
    pub dr_fa_rate: f64,
    /// 95% confidence interval `(lo, hi)` for `dr_fa_rate`.
    pub dr_fa_ci95: (f64, f64),
    /// IPS estimated recall under the candidate policy.
    pub ips_recall: f64,
    /// 95% confidence interval `(lo, hi)` for `ips_recall`.
    pub ips_recall_ci95: (f64, f64),
    /// Doubly-Robust (DR) estimated recall under the candidate policy.
    pub dr_recall: f64,
    /// 95% confidence interval `(lo, hi)` for `dr_recall`.
    pub dr_recall_ci95: (f64, f64),
    /// Estimated false-alarm shift (`dr_fa_rate - baseline_fa_rate`; negative is fewer false alarms).
    pub delta_fa_rate_dr: f64,
    /// Estimated recall shift (`dr_recall - baseline_recall`; positive is higher recall).
    pub delta_recall_dr: f64,
    /// Canonical content digest sealing the shadow estimate inputs and outputs.
    pub estimate_digest: ContentDigest,
}

fn mean_and_ci95(values: &[f64]) -> (f64, (f64, f64)) {
    if values.is_empty() {
        return (0.0, (0.0, 0.0));
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    if values.len() == 1 {
        return (mean, (mean, mean));
    }
    let var = values
        .iter()
        .map(|v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    let half = 1.96 * (var / n).sqrt();
    (mean, (mean - half, mean + half))
}

/// Evaluates a candidate policy via Inverse-Propensity Scoring (IPS) and Doubly-Robust (DR)
/// counterfactual estimation over logged shadow telemetry (`§12.12`).
///
/// # Errors
///
/// Returns [`OffPolicyError::InvalidRecord`] if `records` is empty, lacks positive or negative
/// episodes, or contains non-finite / out-of-range propensities (`logging_propensity <= 0` breaks
/// positivity and MUST fail closed).
pub fn evaluate_off_policy_shadow(
    records: &[LoggedDecisionRecord],
) -> Result<OffPolicyShadowEstimate, OffPolicyError> {
    if records.is_empty() {
        return Err(OffPolicyError::InvalidRecord(
            "at least one logged episode is required".to_owned(),
        ));
    }

    let mut ips_fa_terms = Vec::new();
    let mut dr_fa_terms = Vec::new();
    let mut ips_tp_terms = Vec::new();
    let mut dr_tp_terms = Vec::new();
    let mut base_fa_sum = 0.0_f64;
    let mut base_tp_sum = 0.0_f64;

    let mut encoder = CanonicalEncoder::new();
    encoder.text(OFF_POLICY_SHADOW_TAG);
    encoder.u64(records.len() as u64);

    for rec in records {
        if !rec.logging_propensity.is_finite()
            || rec.logging_propensity <= 0.0
            || rec.logging_propensity > 1.0
        {
            return Err(OffPolicyError::InvalidRecord(format!(
                "episode '{}' has invalid logging_propensity {}",
                rec.episode_id, rec.logging_propensity
            )));
        }
        if !rec.target_prob.is_finite() || rec.target_prob < 0.0 || rec.target_prob > 1.0 {
            return Err(OffPolicyError::InvalidRecord(format!(
                "episode '{}' has invalid target_prob {}",
                rec.episode_id, rec.target_prob
            )));
        }
        for val in [
            rec.dm_logged_fa,
            rec.dm_target_fa,
            rec.dm_logged_tp,
            rec.dm_target_tp,
        ] {
            if !val.is_finite() {
                return Err(OffPolicyError::InvalidRecord(format!(
                    "episode '{}' has non-finite direct-model prediction",
                    rec.episode_id
                )));
            }
        }

        let w = rec.target_prob / rec.logging_propensity;
        let y_alert = if rec.observed_alert { 1.0 } else { 0.0 };

        if rec.is_true_event {
            base_tp_sum += y_alert;
            ips_tp_terms.push(w * y_alert);
            dr_tp_terms.push(rec.dm_target_tp + w * (y_alert - rec.dm_logged_tp));
        } else {
            base_fa_sum += y_alert;
            ips_fa_terms.push(w * y_alert);
            dr_fa_terms.push(rec.dm_target_fa + w * (y_alert - rec.dm_logged_fa));
        }

        encoder.text(&rec.episode_id);
        encoder.u64(rec.logging_propensity.to_bits());
        encoder.u64(rec.target_prob.to_bits());
        encoder.bool(rec.observed_alert);
        encoder.bool(rec.is_true_event);
    }

    if ips_fa_terms.is_empty() || ips_tp_terms.is_empty() {
        return Err(OffPolicyError::InvalidRecord(
            "shadow evaluation requires both positive (threat) and negative (quiet) episodes"
                .to_owned(),
        ));
    }

    let n_negatives = ips_fa_terms.len();
    let n_true_events = ips_tp_terms.len();
    let baseline_fa_rate = base_fa_sum / (n_negatives as f64);
    let baseline_recall = base_tp_sum / (n_true_events as f64);
    let (ips_fa_rate, ips_fa_ci95) = mean_and_ci95(&ips_fa_terms);
    let (dr_fa_rate, dr_fa_ci95) = mean_and_ci95(&dr_fa_terms);
    let (ips_recall, ips_recall_ci95) = mean_and_ci95(&ips_tp_terms);
    let (dr_recall, dr_recall_ci95) = mean_and_ci95(&dr_tp_terms);

    encoder.u64(dr_fa_rate.to_bits());
    encoder.u64(dr_recall.to_bits());
    let estimate_digest = ContentDigest::sha256(&encoder.finish());

    Ok(OffPolicyShadowEstimate {
        n_episodes: records.len(),
        n_true_events,
        n_negatives,
        baseline_fa_rate,
        baseline_recall,
        ips_fa_rate,
        ips_fa_ci95,
        dr_fa_rate,
        dr_fa_ci95,
        ips_recall,
        ips_recall_ci95,
        dr_recall,
        dr_recall_ci95,
        delta_fa_rate_dr: dr_fa_rate - baseline_fa_rate,
        delta_recall_dr: dr_recall - baseline_recall,
        estimate_digest,
    })
}

/// Explicit human-signed approval receipt required before ANY [`LearningProposal`] can promote
/// (`INV-074`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanApprovalSignature {
    /// Authenticated human operator identity (e.g. `"operator:owner"`).
    pub approver_principal: String,
    /// Exact canonical digest of the [`LearningProposal`] being approved.
    pub proposal_digest: ContentDigest,
    /// Non-empty detached signature hex/token attesting explicit operator sign-off.
    pub signature_hex: String,
    /// Explicit approval rationale recorded in the audit ledger.
    pub rationale: String,
}

/// Proof token returned ONLY after explicit signed human approval and zero active BOCPD shift.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivatedPolicyToken {
    /// Approved proposal identifier.
    pub proposal_id: String,
    /// Approving operator principal.
    pub approver_principal: String,
    /// Exact bound proposal digest.
    pub proposal_digest: ContentDigest,
    /// Canonical activation receipt digest.
    pub activation_digest: ContentDigest,
}

/// `INV-074` human-gated policy/threshold promotion barrier bridging off-policy shadow evaluation
/// into [`fss_core::LearningProposal`] without ever allowing silent activation.
pub struct PolicyPromotionGate;

impl PolicyPromotionGate {
    /// Converts an [`OffPolicyShadowEstimate`] into an immutable [`fss_core::LearningProposal`]
    /// always initialized at [`PromotionState::Captured`]. Recording a proposal NEVER activates
    /// any threshold or policy change.
    ///
    /// # Errors
    ///
    /// Returns [`OffPolicyError::InvalidRecord`] if the underlying `LearningProposal` contract
    /// rejects any identifier or bound.
    pub fn propose_from_shadow_eval(
        proposal_id: &str,
        source_episode_id: &str,
        candidate_policy_id: &str,
        estimate: &OffPolicyShadowEstimate,
        supporting_evidence: Vec<String>,
    ) -> Result<LearningProposal, OffPolicyError> {
        let statement = format!(
            "Shadow IPS/DR proposal for {candidate_policy_id}: dr_fa={:.5} (delta={:+.5}), dr_recall={:.5} (delta={:+.5}), n={}",
            estimate.dr_fa_rate,
            estimate.delta_fa_rate_dr,
            estimate.dr_recall,
            estimate.delta_recall_dr,
            estimate.n_episodes,
        );
        let applicability_json = format!(
            "{{\"candidatePolicyId\":\"{candidate_policy_id}\",\"estimateDigest\":\"{}\",\"nEpisodes\":{}}}",
            estimate.estimate_digest.to_text(),
            estimate.n_episodes,
        );
        LearningProposal::record(
            proposal_id,
            LearningClass::PolicyReviewCandidate,
            source_episode_id,
            statement,
            applicability_json,
            supporting_evidence,
            Vec::new(),
            Vec::new(),
            950_000,
            estimate.n_true_events as i64,
            0,
            vec![
                "human_signed_approval_required".to_owned(),
                "bocpd_regime_nominal".to_owned(),
            ],
            None,
            None,
            Vec::new(),
            estimate.estimate_digest.to_text(),
        )
        .map_err(|e| OffPolicyError::InvalidRecord(e.to_string()))
    }

    /// Attempts to promote a [`LearningProposal`] to active status, failing closed on ANY unsigned
    /// or automatic activation attempt (`INV-074`) or active BOCPD regime shift.
    ///
    /// # Errors
    ///
    /// * Returns [`OffPolicyError::SilentPromotionRefused`] (`ERR-INV074-SILENT-PROMOTION-REFUSED`)
    ///   if `approval` is `None`, has an empty principal/signature, or binds a mismatched digest.
    /// * Returns [`OffPolicyError::RegimeShiftFrozen`] (`ERR-CONFORMAL-REGIME-FROZEN`) if
    ///   `regime_shift` reports an active distribution shift.
    pub fn attempt_activate(
        proposal: &LearningProposal,
        approval: Option<&HumanApprovalSignature>,
        regime_shift: Option<&RegimeShiftSignal>,
    ) -> Result<ActivatedPolicyToken, OffPolicyError> {
        if let Some(shift) = regime_shift
            && shift.shifted
        {
            return Err(OffPolicyError::RegimeShiftFrozen {
                error_code: ERR_CONFORMAL_REGIME_FROZEN,
                detail: format!(
                    "cannot promote proposal '{}': BOCPD regime shift active ({}, {} bps)",
                    proposal.proposal_id, shift.reason, shift.change_prob_bps
                ),
            });
        }

        let Some(sig) = approval else {
            return Err(OffPolicyError::SilentPromotionRefused {
                error_code: ERR_INV074_SILENT_PROMOTION_REFUSED,
                detail: format!(
                    "INV-074: unsigned/automatic activation of LearningProposal '{}' refused (state={:?})",
                    proposal.proposal_id, proposal.promotion_state
                ),
            });
        };

        if sig.approver_principal.trim().is_empty()
            || sig.signature_hex.trim().len() < 16
            || !sig
                .signature_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(OffPolicyError::SilentPromotionRefused {
                error_code: ERR_INV074_SILENT_PROMOTION_REFUSED,
                detail: format!(
                    "INV-074: malformed or empty human approval signature for '{}'",
                    proposal.proposal_id
                ),
            });
        }

        let expected_digest = proposal.proposal_digest();
        if sig.proposal_digest != expected_digest {
            return Err(OffPolicyError::SilentPromotionRefused {
                error_code: ERR_INV074_SILENT_PROMOTION_REFUSED,
                detail: format!(
                    "INV-074: human approval digest {} does not match LearningProposal digest {}",
                    sig.proposal_digest.to_text(),
                    expected_digest.to_text()
                ),
            });
        }
        if proposal.promotion_state == PromotionState::Demoted
            || proposal.promotion_state == PromotionState::Retired
        {
            return Err(OffPolicyError::SilentPromotionRefused {
                error_code: ERR_INV074_SILENT_PROMOTION_REFUSED,
                detail: format!(
                    "INV-074: terminal proposal '{}' cannot be activated (state={:?})",
                    proposal.proposal_id, proposal.promotion_state
                ),
            });
        }

        let mut enc = CanonicalEncoder::new();
        enc.text(POLICY_ACTIVATION_TAG);
        enc.text(&proposal.proposal_id);
        enc.text(&sig.approver_principal);
        enc.digest(expected_digest);
        enc.text(&sig.signature_hex);
        let activation_digest = ContentDigest::sha256(&enc.finish());

        Ok(ActivatedPolicyToken {
            proposal_id: proposal.proposal_id.clone(),
            approver_principal: sig.approver_principal.clone(),
            proposal_digest: expected_digest,
            activation_digest,
        })
    }
}

/// Anytime-valid nonnegative multiplicative test supermartingale (`E_0 = 1.0`, `E[E_t | H_0] <= 1.0`)
/// for streaming multi-frame threat confirmation under Ville's maximal inequality (`§0.18`).
///
/// Uses a predictable betting / bounded-mean e-variable:
/// given an upper bound `null_mean_upper` (`mu_0 in (0, 1)`) on the expected frame anomaly score
/// `x_t in [0, 1]` under the null hypothesis `H_0` (quiet / wind / rain / headlights / pets) and a
/// predictable betting fraction `lambda in (0, 1 / mu_0)`, each step multiplies by
///
/// `e_t = 1 + lambda * (x_t - mu_0) >= 0`.
///
/// Whenever `E_{H_0}[x_t | F_{t-1}] <= mu_0`, linearity of expectation guarantees
/// `E_{H_0}[e_t | F_{t-1}] <= 1.0` and therefore `E_{H_0}[E_t] <= 1.0` at EVERY finite time `t`,
/// yielding Ville's anytime-valid false-alarm guarantee:
///
/// `P_{H_0}(exists t >= 1: E_t >= 1 / alpha) <= alpha`.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamingThreatEProcess {
    null_mean_upper: f64,
    bet_fraction: f64,
    alert_threshold: f64,
    e_value: f64,
    max_e_value: f64,
    steps: u64,
    first_alert_step: Option<u64>,
}

impl StreamingThreatEProcess {
    /// Constructs a new streaming e-process starting at `E_0 = 1.0`.
    ///
    /// * `null_mean_upper`: conservative upper bound `mu_0 in (0, 1)` on null expected score.
    /// * `bet_fraction`: predictable bet `lambda in (0, 0.99 / mu_0)` (larger bets detect faster
    ///   when `x_t > mu_0`, while preserving `e_t > 0` for all `x_t >= 0`).
    /// * `alpha`: anytime-valid false-alarm budget in `(0, 1)` (alert threshold is `1 / alpha`).
    ///
    /// # Errors
    ///
    /// Returns [`OffPolicyError::InvalidRecord`] if parameters violate supermartingale positivity.
    pub fn new(
        null_mean_upper: f64,
        bet_fraction: f64,
        alpha: f64,
    ) -> Result<Self, OffPolicyError> {
        if !null_mean_upper.is_finite() || null_mean_upper <= 0.0 || null_mean_upper >= 1.0 {
            return Err(OffPolicyError::InvalidRecord(
                "null_mean_upper must lie strictly in (0, 1)".to_owned(),
            ));
        }
        let max_bet = 1.0 / null_mean_upper;
        if !bet_fraction.is_finite() || bet_fraction <= 0.0 || bet_fraction >= max_bet {
            return Err(OffPolicyError::InvalidRecord(format!(
                "bet_fraction must lie strictly in (0, {max_bet}) to guarantee nonnegativity"
            )));
        }
        if !alpha.is_finite() || alpha <= 0.0 || alpha >= 1.0 {
            return Err(OffPolicyError::InvalidRecord(
                "alpha must lie strictly in (0, 1)".to_owned(),
            ));
        }
        Ok(Self {
            null_mean_upper,
            bet_fraction,
            alert_threshold: 1.0 / alpha,
            e_value: 1.0,
            max_e_value: 1.0,
            steps: 0,
            first_alert_step: None,
        })
    }

    /// Processes one calibrated frame/window anomaly score `x_t in [0, 1]` and returns the updated
    /// multiplicative wealth `E_t`.
    ///
    /// # Errors
    ///
    /// Returns [`OffPolicyError::InvalidRecord`] if `score` is non-finite or outside `[0, 1]`.
    pub fn observe(&mut self, score: f64) -> Result<f64, OffPolicyError> {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err(OffPolicyError::InvalidRecord(format!(
                "e-process score {score} must lie in [0, 1]"
            )));
        }
        let factor = (1.0 + self.bet_fraction * (score - self.null_mean_upper)).max(0.0);
        self.e_value *= factor;
        self.steps += 1;
        if self.e_value > self.max_e_value {
            self.max_e_value = self.e_value;
        }
        if self.first_alert_step.is_none() && self.e_value >= self.alert_threshold {
            self.first_alert_step = Some(self.steps);
        }
        Ok(self.e_value)
    }

    /// Current e-value `E_t`.
    #[must_use]
    pub const fn e_value(&self) -> f64 {
        self.e_value
    }

    /// Running supremum `sup_{s <= t} E_s`.
    #[must_use]
    pub const fn max_e_value(&self) -> f64 {
        self.max_e_value
    }

    /// Alert threshold `1 / alpha`.
    #[must_use]
    pub const fn alert_threshold(&self) -> f64 {
        self.alert_threshold
    }

    /// True iff the e-process ever crossed `1 / alpha`.
    #[must_use]
    pub const fn alerted(&self) -> bool {
        self.first_alert_step.is_some()
    }

    /// Step index of the first crossing of `1 / alpha`, if any (`time-to-detect`).
    #[must_use]
    pub const fn first_alert_step(&self) -> Option<u64> {
        self.first_alert_step
    }

    /// Total frames/windows observed.
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }
}
