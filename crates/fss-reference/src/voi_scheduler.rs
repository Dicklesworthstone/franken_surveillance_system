#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Expected decision-loss and value-of-information (EVOI) reference scheduler (`FSS-216`).
//!
//! **Cognition plane only.** This module computes deterministic, integer-exact Bayesian expected
//! decision loss and expected value of information over competing hypotheses, protected
//! high-loss possible worlds, discriminating probes, shared failure domains, hard clamps,
//! budgets, and stop rules. Every recommendation carries `grants_effect_authority == false`:
//! recommending an action or probe never authorizes an effect, mutates canonical history, or
//! drops a protected high-loss possible world.
//!
//! # Exact Arithmetic Doctrine
//! - Probabilities are integer parts-per-million (`0..=1_000_000`, [`PPM_SCALE`]).
//! - Losses are integer micro-loss units (`u64`), accumulated in exact `u128` without floating
//!   point so identical inputs yield bit-identical rankings and decision digests across platforms.
//! - By Jensen's inequality in exact `u128` arithmetic:
//!   `sum_o min_a sum_h prior(h) * P(o|h) * L(a,h) <= 1_000_000 * min_a sum_h prior(h) * L(a,h)`,
//!   so `evoi_micro >= 0` holds strictly with zero rounding inversion.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{
    BudgetVector, CanonicalEncode, CanonicalEncoder, ContentDigest, ContractBasis, KnowledgeState,
    LedgerAnchor, MissionId, SessionId, TimestampNs, validate_id,
};

/// Exact parts-per-million probability denominator (`1.0 == 1_000_000`).
pub const PPM_SCALE: u32 = 1_000_000;
/// Exact `u128` representation of [`PPM_SCALE`].
const PPM_U128: u128 = 1_000_000;
/// Exact `u128` square of [`PPM_SCALE`] (`10^12`).
const PPM_SQ_U128: u128 = 1_000_000_000_000;

/// Maximum hypotheses per scheduling call (bounded work).
pub const MAX_VOI_HYPOTHESES: usize = 64;
/// Maximum candidate actions per scheduling call (bounded work).
pub const MAX_VOI_ACTIONS: usize = 64;
/// Maximum candidate probes per scheduling call (bounded work).
pub const MAX_VOI_PROBES: usize = 64;
/// Maximum distinct outcomes per probe (bounded work).
pub const MAX_VOI_OUTCOMES_PER_PROBE: usize = 32;
/// Maximum shared failure domains per hypothesis or probe.
pub const MAX_VOI_DOMAINS: usize = 16;
/// Maximum hard clamp violations recorded per action or probe.
pub const MAX_VOI_CLAMPS: usize = 16;

/// Typed hard clamp class filtered strictly before optimization.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HardClampKind {
    /// Missing required capability or authority grant.
    Authority,
    /// Privacy / redaction / residency prohibition.
    Privacy,
    /// Safety or physical-effect prohibition.
    Safety,
    /// Required coverage or observability floor violated.
    Coverage,
    /// Protected high-loss possible world loss ceiling exceeded.
    ProtectedWorldLoss,
}

impl HardClampKind {
    /// Stable wire/audit label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::Privacy => "privacy",
            Self::Safety => "safety",
            Self::Coverage => "coverage",
            Self::ProtectedWorldLoss => "protected_world_loss",
        }
    }
}

/// One typed hard-clamp violation excluding an action or probe prior to optimization.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct HardClampViolation {
    /// Clamp category.
    pub kind: HardClampKind,
    /// Stable registered error or rule identifier.
    pub rule_id: String,
    /// Short bounded explanation.
    pub reason: String,
}

/// One competing hypothesis/possible-world entry in the VOI scheduler prior.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiHypothesis {
    /// Stable hypothesis or world identifier.
    pub hypothesis_id: String,
    /// Orthogonal epistemic state (never collapsed into prior probability).
    pub epistemic_state: KnowledgeState,
    /// Prior weight in exact PPM (`1..=1_000_000`; all hypotheses must sum to `1_000_000`).
    pub prior_ppm: u32,
    /// True for protected high-loss residual/alternative worlds that may never be pruned.
    pub protected_high_loss: bool,
    /// Declared failure domains influencing this hypothesis's current evidence.
    pub shared_failure_domains: BTreeSet<String>,
}

/// One candidate action evaluated under the expected decision-loss matrix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiAction {
    /// Stable action / affordance identifier.
    pub action_id: String,
    /// Loss in micro-loss units for every hypothesis in the request.
    pub loss_micro_by_hypothesis: BTreeMap<String, u64>,
    /// Pre-evaluated hard clamps (authority, privacy, safety, coverage).
    pub hard_clamps: Vec<HardClampViolation>,
}

/// One candidate discriminating probe with conditional outcome likelihoods and cost.
#[derive(Clone, Debug, PartialEq)]
pub struct VoiProbe {
    /// Stable probe affordance identifier.
    pub probe_id: String,
    /// Linked `CaseDiscriminator` identifier separated by this probe.
    pub discriminator_id: String,
    /// Full resource cost vector consumed if this probe is executed.
    pub cost: BudgetVector,
    /// Resource cost expressed in decision-loss micro-units for net-gain comparison.
    pub cost_loss_equivalent_micro: u64,
    /// Conditional likelihoods `outcome_id -> (hypothesis_id -> P(outcome | hypothesis) in PPM)`.
    /// For every hypothesis `h`, `sum_o P(o | h)` MUST equal `1_000_000`.
    pub likelihood_ppm: BTreeMap<String, BTreeMap<String, u32>>,
    /// Declared failure domains of this probe.
    pub shared_failure_domains: BTreeSet<String>,
    /// Pre-evaluated hard clamps (authority, privacy, safety, coverage).
    pub hard_clamps: Vec<HardClampViolation>,
}

/// Stop-rule, safety-floor, and shared-failure-domain policy governing scheduling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiStopRulePolicy {
    /// Maximum probes allowed in this investigation epoch.
    pub max_probes: u32,
    /// Probes already executed in this investigation epoch.
    pub probes_executed: u32,
    /// Minimum EVOI (in micro-loss units) required to justify executing a probe.
    pub min_evoi_micro: u64,
    /// Maximum expected decision loss (micro-loss) permitted for immediate `ActNow`.
    pub max_act_expected_loss_micro: u64,
    /// Maximum loss (micro-loss) any admissible action may incur in ANY protected high-loss world.
    pub max_protected_world_loss_micro: u64,
    /// Conservative attenuation applied to a probe sharing a failure domain with prior evidence
    /// (`0..=1_000_000`; e.g., `500_000` mixes 50% toward an uninformative uniform channel).
    pub shared_domain_discount_ppm: u32,
    /// Whether bounded `WaitOrWatch` is permitted when neither acting nor probing is justified.
    pub allow_wait_or_watch: bool,
}

/// Complete immutable input to one VOI scheduling evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct VoiScheduleRequest {
    /// Exact semantic contract universe.
    pub contract_basis: ContractBasis,
    /// Bound mission identifier.
    pub mission_id: MissionId,
    /// Bound session identifier.
    pub session_id: SessionId,
    /// Bound investigation identifier.
    pub investigation_id: String,
    /// Monotone investigation revision being scheduled.
    pub investigation_revision: u64,
    /// Exact canonical authority anchor.
    pub basis_anchor: LedgerAnchor,
    /// Exact digest of the protected `WorldEnvelope` this schedule binds.
    pub world_envelope_digest: ContentDigest,
    /// Explicit logical evaluation timestamp (no ambient clock reads).
    pub now_ns: TimestampNs,
    /// Anchor validity ceiling; `now_ns > anchor_valid_until_ns` refuses optimization as stale.
    pub anchor_valid_until_ns: TimestampNs,
    /// Absolute investigation decision deadline.
    pub decision_deadline_ns: TimestampNs,
    /// Remaining session/investigation budget vector.
    pub remaining_budget: BudgetVector,
    /// Failure domains already represented in current evidence (triggers correlation discount).
    pub prior_evidence_failure_domains: BTreeSet<String>,
    /// Known compromised/tampered failure domains (probes touching them are rejected).
    pub compromised_failure_domains: BTreeSet<String>,
    /// Competing hypotheses / possible worlds (`2..=MAX_VOI_HYPOTHESES`).
    pub hypotheses: Vec<VoiHypothesis>,
    /// Candidate actions (`1..=MAX_VOI_ACTIONS`).
    pub actions: Vec<VoiAction>,
    /// Candidate discriminating probes (`0..=MAX_VOI_PROBES`).
    pub probes: Vec<VoiProbe>,
    /// Governing stop rules and hard loss floors.
    pub stop_policy: VoiStopRulePolicy,
}

/// Typed refusal errors for malformed or out-of-bounds VOI inputs (fail-closed).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VoiSchedulerError {
    /// Input count, identifier, or bound violation.
    Malformed(&'static str),
    /// Hypothesis priors do not sum to exact [`PPM_SCALE`] (`1_000_000`) or contain a zero prior.
    UnnormalizedPrior {
        /// Actual sum of prior PPM weights.
        actual_sum_ppm: u64,
    },
    /// Action loss matrix omitted a hypothesis or referenced an unknown hypothesis.
    IncompleteLossMatrix {
        /// Offending action identifier.
        action_id: String,
    },
    /// Probe likelihood column for a hypothesis does not sum to exact [`PPM_SCALE`].
    UnnormalizedLikelihood {
        /// Offending probe identifier.
        probe_id: String,
        /// Offending hypothesis identifier.
        hypothesis_id: String,
        /// Actual sum of conditional outcome probabilities in PPM.
        actual_sum_ppm: u64,
    },
    /// Duplicate hypothesis, action, or probe identifier.
    DuplicateIdentifier {
        /// Category (`hypothesis`, `action`, `probe`).
        kind: &'static str,
        /// Duplicate identifier value.
        id: String,
    },
}

impl fmt::Display for VoiSchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "voi_scheduler_malformed: {reason}"),
            Self::UnnormalizedPrior { actual_sum_ppm } => write!(
                f,
                "voi_scheduler_unnormalized_prior: sum={actual_sum_ppm} expected={PPM_SCALE}"
            ),
            Self::IncompleteLossMatrix { action_id } => {
                write!(
                    f,
                    "voi_scheduler_incomplete_loss_matrix: action={action_id}"
                )
            }
            Self::UnnormalizedLikelihood {
                probe_id,
                hypothesis_id,
                actual_sum_ppm,
            } => write!(
                f,
                "voi_scheduler_unnormalized_likelihood: probe={probe_id} hypothesis={hypothesis_id} sum={actual_sum_ppm}"
            ),
            Self::DuplicateIdentifier { kind, id } => {
                write!(f, "voi_scheduler_duplicate_{kind}: {id}")
            }
        }
    }
}

impl std::error::Error for VoiSchedulerError {}

/// Evaluated action ranking entry (admissible actions only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluatedAction {
    /// Stable action identifier.
    pub action_id: String,
    /// Conservative integer micro-loss (`ceil(weighted_loss_ppm / 1_000_000)`).
    pub expected_loss_micro: u64,
    /// Exact unrounded numerator `sum_h prior_ppm(h) * loss_micro(a, h)`.
    pub weighted_loss_ppm: u128,
    /// Maximum loss across all protected high-loss worlds (`0` if none exist).
    pub protected_world_max_loss_micro: u64,
}

/// Record of an action excluded by hard clamps prior to optimization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClampedAction {
    /// Stable action identifier.
    pub action_id: String,
    /// Maximum loss across protected high-loss worlds.
    pub protected_world_max_loss_micro: u64,
    /// Ordered hard-clamp violations.
    pub violations: Vec<HardClampViolation>,
}

/// Disposition of one candidate probe after hard clamps, budget, failure-domain, and EVOI checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeDisposition {
    /// Admissible probe with computed EVOI.
    Admissible,
    /// Excluded by safety/privacy/authority/coverage hard clamp.
    Clamped,
    /// Excluded because its resource cost exceeds remaining budget.
    OverBudget,
    /// Excluded because it shares a compromised failure domain.
    CompromisedFailureDomain,
}

impl ProbeDisposition {
    /// Stable wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admissible => "admissible",
            Self::Clamped => "clamped",
            Self::OverBudget => "over_budget",
            Self::CompromisedFailureDomain => "compromised_failure_domain",
        }
    }
}

/// Posterior evaluation for one specific outcome of an admissible probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeOutcomePosterior {
    /// Outcome identifier.
    pub outcome_id: String,
    /// Exact marginal probability `P(outcome)` in PPM (floored).
    pub marginal_probability_ppm: u32,
    /// Optimal admissible action if this outcome is observed (if any).
    pub best_action_id: Option<String>,
    /// Contribution of this outcome to exact preposterior numerator (`PPM^2 * micro-loss`).
    pub weighted_posterior_loss_ppm2: u128,
}

/// Full evaluation record for one candidate probe.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluatedProbe {
    /// Stable probe identifier.
    pub probe_id: String,
    /// Linked discriminator identifier.
    pub discriminator_id: String,
    /// Admission disposition.
    pub disposition: ProbeDisposition,
    /// True if probe shared a failure domain with prior evidence and was conservatively discounted.
    pub shared_domain_discounted: bool,
    /// Exact expected value of information in micro-loss units (`0` if non-admissible).
    pub evoi_micro: u64,
    /// Exact unrounded EVOI numerator in `PPM^2 * micro-loss`.
    pub evoi_ppm2: u128,
    /// Exact expected posterior decision loss in micro-loss (`ceil`).
    pub expected_posterior_loss_micro: u64,
    /// Exact net gain `evoi_micro - cost_loss_equivalent_micro` (may be negative).
    pub net_gain_micro: i128,
    /// Probe cost vector.
    pub cost: BudgetVector,
    /// Hard-clamp violations (non-empty when `Clamped`).
    pub violations: Vec<HardClampViolation>,
    /// Per-outcome posterior breakdown (ordered by `outcome_id`).
    pub outcomes: Vec<ProbeOutcomePosterior>,
}

/// Top-level typed scheduling decision emitted by [`schedule_voi`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VoiRecommendation {
    /// Execute the highest net-gain admissible discriminating probe.
    ExecuteProbe {
        /// Selected probe identifier.
        probe_id: String,
        /// Linked discriminator identifier.
        discriminator_id: String,
        /// Exact expected value of information (micro-loss).
        evoi_micro: u64,
        /// Exact net gain after probe cost (micro-loss).
        net_gain_micro: i128,
    },
    /// Stop probing and take the lowest-expected-loss admissible action.
    ActNow {
        /// Selected action identifier.
        action_id: String,
        /// Expected decision loss under current belief (micro-loss).
        expected_loss_micro: u64,
        /// Worst-case loss across protected high-loss worlds (micro-loss).
        protected_world_max_loss_micro: u64,
    },
    /// Neither probing nor acting is justified now; wait/watch within remaining deadline.
    WaitOrWatch {
        /// Stable reason label.
        reason: &'static str,
        /// Deadline by which orientation must be re-evaluated.
        recheck_before_ns: TimestampNs,
    },
    /// Stop and escalate to operator because protected worlds or loss ceilings prevent safe action.
    StopAndEscalate {
        /// Stable reason label.
        reason: &'static str,
    },
    /// Anchor is stale or decision deadline has expired; refuse optimization and require resnapshot.
    AbstainStaleOrExpired {
        /// Stable reason label.
        reason: &'static str,
    },
}

impl VoiRecommendation {
    /// Stable recommendation class name.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::ExecuteProbe { .. } => "execute_probe",
            Self::ActNow { .. } => "act_now",
            Self::WaitOrWatch { .. } => "wait_or_watch",
            Self::StopAndEscalate { .. } => "stop_and_escalate",
            Self::AbstainStaleOrExpired { .. } => "abstain_stale_or_expired",
        }
    }
}

/// Complete immutable, canonically digested output of [`schedule_voi`].
#[derive(Clone, Debug, PartialEq)]
pub struct VoiDecision {
    /// Exact pinned contract-basis digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact pinned authority anchor root.
    pub authority_root: ContentDigest,
    /// Exact pinned `WorldEnvelope` digest.
    pub world_envelope_digest: ContentDigest,
    /// Bound investigation identity.
    pub investigation_id: String,
    /// Bound investigation revision.
    pub investigation_revision: u64,
    /// Always `false`: cognition recommendations never grant effect authority.
    pub grants_effect_authority: bool,
    /// Protected high-loss hypothesis/world IDs explicitly retained (never pruned).
    pub protected_worlds_retained: Vec<String>,
    /// Current Bayes risk in micro-loss (`None` when no admissible action exists or stale).
    pub current_bayes_risk_micro: Option<u64>,
    /// Exact unrounded current Bayes risk numerator (`sum_h prior_ppm(h) * L(a*, h)`).
    pub current_bayes_risk_ppm: Option<u128>,
    /// Ranked admissible actions (best first, deterministic tie-break).
    pub admissible_actions: Vec<EvaluatedAction>,
    /// Actions excluded by hard clamps prior to optimization (ordered by `action_id`).
    pub clamped_actions: Vec<ClampedAction>,
    /// Evaluated probes (ranked by admissibility, descending net gain, descending EVOI, `probe_id`).
    pub evaluated_probes: Vec<EvaluatedProbe>,
    /// Final typed scheduling recommendation.
    pub recommendation: VoiRecommendation,
    /// Canonical order-invariant decision digest.
    pub decision_digest: ContentDigest,
}

fn check_id_bounded(
    value: &str,
    max_len: usize,
    label: &'static str,
) -> Result<(), VoiSchedulerError> {
    if value.is_empty() || value.len() > max_len || validate_id(value).is_err() {
        return Err(VoiSchedulerError::Malformed(label));
    }
    Ok(())
}

fn budget_fits(cost: BudgetVector, remaining: BudgetVector) -> bool {
    cost.fits_within(remaining)
}

fn encode_budget(budget: BudgetVector, encoder: &mut CanonicalEncoder) {
    budget.encode_to_canonical(encoder);
}

fn div_ceil_u128(numerator: u128, denominator: u128) -> u64 {
    if denominator == 0 {
        return u64::MAX;
    }
    let q = numerator.div_ceil(denominator);
    u64::try_from(q).unwrap_or(u64::MAX)
}

/// Computes effective conditional likelihoods `P_eff(o | h)` after optional conservative
/// shared-failure-domain discounting toward an uninformative uniform channel.
///
/// Guarantees exact column normalization: for every `h`, `sum_o P_eff(o | h) == PPM_SCALE`.
fn effective_likelihoods(
    probe: &VoiProbe,
    hypotheses: &[&VoiHypothesis],
    discount_ppm: u32,
) -> BTreeMap<String, BTreeMap<String, u32>> {
    let outcome_ids: Vec<&String> = probe.likelihood_ppm.keys().collect();
    if discount_ppm == 0 || outcome_ids.is_empty() {
        return probe.likelihood_ppm.clone();
    }
    let outcome_count = outcome_ids.len() as u128;
    let keep = PPM_U128.saturating_sub(u128::from(discount_ppm));
    let disc = u128::from(discount_ppm);
    let mut out: BTreeMap<String, BTreeMap<String, u32>> = outcome_ids
        .iter()
        .map(|o| ((*o).clone(), BTreeMap::new()))
        .collect();

    for hyp in hypotheses {
        let mut column: Vec<u32> = Vec::with_capacity(outcome_ids.len());
        let mut sum: u32 = 0;
        for outcome_id in &outcome_ids {
            let raw = probe
                .likelihood_ppm
                .get(*outcome_id)
                .and_then(|m| m.get(&hyp.hypothesis_id))
                .copied()
                .unwrap_or(0);
            // P_eff = (keep * raw + disc * (PPM / |O|)) / PPM
            let blended = (keep
                .saturating_mul(u128::from(raw))
                .saturating_add(disc.saturating_mul(PPM_U128) / outcome_count))
                / PPM_U128;
            let val = u32::try_from(blended).unwrap_or(PPM_SCALE);
            sum = sum.saturating_add(val);
            column.push(val);
        }
        // Distribute any exact integer rounding remainder deterministically across the first
        // outcomes in canonical key order so sum_o P_eff(o | h) == PPM_SCALE holds identically.
        let mut rem = PPM_SCALE.saturating_sub(sum);
        for slot in &mut column {
            if rem == 0 {
                break;
            }
            *slot = slot.saturating_add(1);
            rem -= 1;
        }
        for (outcome_id, val) in outcome_ids.iter().zip(column) {
            if let Some(map) = out.get_mut(*outcome_id) {
                map.insert(hyp.hypothesis_id.clone(), val);
            }
        }
    }
    out
}

/// Evaluates expected decision loss and value of information for `request` deterministically.
///
/// Hard safety/privacy/authority/coverage clamps and protected high-loss world ceilings are
/// enforced strictly prior to optimization. Input slices may appear in any order; all internal
/// structures are canonically sorted so output rankings and `decision_digest` are invariant to
/// input permutation.
pub fn schedule_voi(request: &VoiScheduleRequest) -> Result<VoiDecision, VoiSchedulerError> {
    check_id_bounded(&request.investigation_id, 128, "investigation_id")?;
    if request.hypotheses.len() < 2 || request.hypotheses.len() > MAX_VOI_HYPOTHESES {
        return Err(VoiSchedulerError::Malformed("hypotheses_count"));
    }
    if request.actions.is_empty() || request.actions.len() > MAX_VOI_ACTIONS {
        return Err(VoiSchedulerError::Malformed("actions_count"));
    }
    if request.probes.len() > MAX_VOI_PROBES {
        return Err(VoiSchedulerError::Malformed("probes_count"));
    }
    if request.stop_policy.shared_domain_discount_ppm > PPM_SCALE {
        return Err(VoiSchedulerError::Malformed("shared_domain_discount_ppm"));
    }

    // 1. Canonicalize and validate hypotheses & exact prior normalization.
    let mut hyp_map: BTreeMap<String, &VoiHypothesis> = BTreeMap::new();
    let mut prior_sum: u64 = 0;
    for hyp in &request.hypotheses {
        check_id_bounded(&hyp.hypothesis_id, 128, "hypothesis_id")?;
        if hyp.prior_ppm == 0 || hyp.prior_ppm > PPM_SCALE {
            return Err(VoiSchedulerError::Malformed("hypothesis_prior_range"));
        }
        if hyp.shared_failure_domains.len() > MAX_VOI_DOMAINS {
            return Err(VoiSchedulerError::Malformed("hypothesis_domains_bound"));
        }
        if hyp_map.insert(hyp.hypothesis_id.clone(), hyp).is_some() {
            return Err(VoiSchedulerError::DuplicateIdentifier {
                kind: "hypothesis",
                id: hyp.hypothesis_id.clone(),
            });
        }
        prior_sum = prior_sum.saturating_add(u64::from(hyp.prior_ppm));
    }
    if prior_sum != u64::from(PPM_SCALE) {
        return Err(VoiSchedulerError::UnnormalizedPrior {
            actual_sum_ppm: prior_sum,
        });
    }
    let ordered_hyps: Vec<&VoiHypothesis> = hyp_map.values().copied().collect();
    let protected_worlds_retained: Vec<String> = ordered_hyps
        .iter()
        .filter(|h| h.protected_high_loss)
        .map(|h| h.hypothesis_id.clone())
        .collect();

    // 2. Canonicalize and validate actions & complete loss matrix.
    let mut action_map: BTreeMap<String, &VoiAction> = BTreeMap::new();
    for action in &request.actions {
        check_id_bounded(&action.action_id, 128, "action_id")?;
        if action.hard_clamps.len() > MAX_VOI_CLAMPS {
            return Err(VoiSchedulerError::Malformed("action_clamps_bound"));
        }
        if action.loss_micro_by_hypothesis.len() != hyp_map.len()
            || !hyp_map
                .keys()
                .all(|hid| action.loss_micro_by_hypothesis.contains_key(hid))
        {
            return Err(VoiSchedulerError::IncompleteLossMatrix {
                action_id: action.action_id.clone(),
            });
        }
        if action_map
            .insert(action.action_id.clone(), action)
            .is_some()
        {
            return Err(VoiSchedulerError::DuplicateIdentifier {
                kind: "action",
                id: action.action_id.clone(),
            });
        }
    }

    // 3. Canonicalize and validate probes & exact conditional likelihood normalization.
    let mut probe_map: BTreeMap<String, &VoiProbe> = BTreeMap::new();
    for probe in &request.probes {
        check_id_bounded(&probe.probe_id, 128, "probe_id")?;
        check_id_bounded(&probe.discriminator_id, 128, "discriminator_id")?;
        if probe.hard_clamps.len() > MAX_VOI_CLAMPS {
            return Err(VoiSchedulerError::Malformed("probe_clamps_bound"));
        }
        if probe.shared_failure_domains.len() > MAX_VOI_DOMAINS {
            return Err(VoiSchedulerError::Malformed("probe_domains_bound"));
        }
        if probe.likelihood_ppm.is_empty()
            || probe.likelihood_ppm.len() > MAX_VOI_OUTCOMES_PER_PROBE
        {
            return Err(VoiSchedulerError::Malformed("probe_outcomes_count"));
        }
        for (outcome_id, row) in &probe.likelihood_ppm {
            check_id_bounded(outcome_id, 128, "outcome_id")?;
            if row.len() != hyp_map.len() || !hyp_map.keys().all(|hid| row.contains_key(hid)) {
                return Err(VoiSchedulerError::Malformed("probe_likelihood_hypotheses"));
            }
        }
        for hyp in &ordered_hyps {
            let mut col_sum: u64 = 0;
            for row in probe.likelihood_ppm.values() {
                let p = row.get(&hyp.hypothesis_id).copied().unwrap_or(0);
                if p > PPM_SCALE {
                    return Err(VoiSchedulerError::Malformed("probe_likelihood_range"));
                }
                col_sum = col_sum.saturating_add(u64::from(p));
            }
            if col_sum != u64::from(PPM_SCALE) {
                return Err(VoiSchedulerError::UnnormalizedLikelihood {
                    probe_id: probe.probe_id.clone(),
                    hypothesis_id: hyp.hypothesis_id.clone(),
                    actual_sum_ppm: col_sum,
                });
            }
        }
        if probe_map.insert(probe.probe_id.clone(), probe).is_some() {
            return Err(VoiSchedulerError::DuplicateIdentifier {
                kind: "probe",
                id: probe.probe_id.clone(),
            });
        }
    }

    let basis_digest = request.contract_basis.basis_digest();

    // 4. Stale anchor / expired deadline gate: refuse optimization fail-closed.
    if request.now_ns > request.anchor_valid_until_ns
        || request.now_ns > request.decision_deadline_ns
    {
        let reason = if request.now_ns > request.anchor_valid_until_ns {
            "anchor_stale_resnapshot_required"
        } else {
            "decision_deadline_expired"
        };
        let recommendation = VoiRecommendation::AbstainStaleOrExpired { reason };
        let decision_digest = seal_decision_digest(
            request,
            basis_digest,
            &protected_worlds_retained,
            None,
            &[],
            &[],
            &[],
            &recommendation,
        );
        return Ok(VoiDecision {
            contract_basis_digest: basis_digest,
            authority_root: request.basis_anchor.state_root,
            world_envelope_digest: request.world_envelope_digest,
            investigation_id: request.investigation_id.clone(),
            investigation_revision: request.investigation_revision,
            grants_effect_authority: false,
            protected_worlds_retained,
            current_bayes_risk_micro: None,
            current_bayes_risk_ppm: None,
            admissible_actions: Vec::new(),
            clamped_actions: Vec::new(),
            evaluated_probes: Vec::new(),
            recommendation,
            decision_digest,
        });
    }

    // 5. Hard-clamp filtering on actions BEFORE expected-loss optimization.
    let mut admissible_actions: Vec<EvaluatedAction> = Vec::new();
    let mut clamped_actions: Vec<ClampedAction> = Vec::new();
    let mut admissible_action_refs: Vec<&VoiAction> = Vec::new();

    for action in action_map.values().copied() {
        let protected_world_max_loss_micro = ordered_hyps
            .iter()
            .filter(|h| h.protected_high_loss)
            .map(|h| {
                action
                    .loss_micro_by_hypothesis
                    .get(&h.hypothesis_id)
                    .copied()
                    .unwrap_or(u64::MAX)
            })
            .max()
            .unwrap_or(0);

        let mut violations = action.hard_clamps.clone();
        if !protected_worlds_retained.is_empty()
            && protected_world_max_loss_micro > request.stop_policy.max_protected_world_loss_micro
        {
            violations.push(HardClampViolation {
                kind: HardClampKind::ProtectedWorldLoss,
                rule_id: "CLAMP-PROTECTED-WORLD-LOSS-001".to_owned(),
                reason: format!(
                    "worst-case protected-world loss {} exceeds ceiling {}",
                    protected_world_max_loss_micro,
                    request.stop_policy.max_protected_world_loss_micro
                ),
            });
        }
        violations.sort();
        violations.dedup();

        if !violations.is_empty() {
            clamped_actions.push(ClampedAction {
                action_id: action.action_id.clone(),
                protected_world_max_loss_micro,
                violations,
            });
            continue;
        }

        let weighted_loss_ppm: u128 = ordered_hyps.iter().fold(0_u128, |acc, h| {
            let loss = action
                .loss_micro_by_hypothesis
                .get(&h.hypothesis_id)
                .copied()
                .unwrap_or(0);
            acc.saturating_add(u128::from(h.prior_ppm).saturating_mul(u128::from(loss)))
        });
        let expected_loss_micro = div_ceil_u128(weighted_loss_ppm, PPM_U128);
        admissible_actions.push(EvaluatedAction {
            action_id: action.action_id.clone(),
            expected_loss_micro,
            weighted_loss_ppm,
            protected_world_max_loss_micro,
        });
        admissible_action_refs.push(action);
    }

    admissible_actions.sort_by(|a, b| {
        a.weighted_loss_ppm
            .cmp(&b.weighted_loss_ppm)
            .then_with(|| {
                a.protected_world_max_loss_micro
                    .cmp(&b.protected_world_max_loss_micro)
            })
            .then_with(|| a.action_id.cmp(&b.action_id))
    });

    let current_best = admissible_actions.first().cloned();
    let current_bayes_risk_ppm = current_best.as_ref().map(|a| a.weighted_loss_ppm);
    let current_bayes_risk_micro = current_best.as_ref().map(|a| a.expected_loss_micro);

    // 6. Evaluate every candidate probe (clamps, compromised domains, budget, exact EVOI).
    let mut evaluated_probes: Vec<EvaluatedProbe> = Vec::with_capacity(probe_map.len());
    for probe in probe_map.values().copied() {
        let mut violations = probe.hard_clamps.clone();
        violations.sort();
        violations.dedup();

        if !violations.is_empty() {
            evaluated_probes.push(EvaluatedProbe {
                probe_id: probe.probe_id.clone(),
                discriminator_id: probe.discriminator_id.clone(),
                disposition: ProbeDisposition::Clamped,
                shared_domain_discounted: false,
                evoi_micro: 0,
                evoi_ppm2: 0,
                expected_posterior_loss_micro: current_bayes_risk_micro.unwrap_or(0),
                net_gain_micro: -i128::from(probe.cost_loss_equivalent_micro),
                cost: probe.cost,
                violations,
                outcomes: Vec::new(),
            });
            continue;
        }

        if !probe
            .shared_failure_domains
            .is_disjoint(&request.compromised_failure_domains)
        {
            evaluated_probes.push(EvaluatedProbe {
                probe_id: probe.probe_id.clone(),
                discriminator_id: probe.discriminator_id.clone(),
                disposition: ProbeDisposition::CompromisedFailureDomain,
                shared_domain_discounted: false,
                evoi_micro: 0,
                evoi_ppm2: 0,
                expected_posterior_loss_micro: current_bayes_risk_micro.unwrap_or(0),
                net_gain_micro: -i128::from(probe.cost_loss_equivalent_micro),
                cost: probe.cost,
                violations: Vec::new(),
                outcomes: Vec::new(),
            });
            continue;
        }

        if !budget_fits(probe.cost, request.remaining_budget) {
            evaluated_probes.push(EvaluatedProbe {
                probe_id: probe.probe_id.clone(),
                discriminator_id: probe.discriminator_id.clone(),
                disposition: ProbeDisposition::OverBudget,
                shared_domain_discounted: false,
                evoi_micro: 0,
                evoi_ppm2: 0,
                expected_posterior_loss_micro: current_bayes_risk_micro.unwrap_or(0),
                net_gain_micro: -i128::from(probe.cost_loss_equivalent_micro),
                cost: probe.cost,
                violations: Vec::new(),
                outcomes: Vec::new(),
            });
            continue;
        }

        let shared_domain_discounted = !probe
            .shared_failure_domains
            .is_disjoint(&request.prior_evidence_failure_domains)
            && request.stop_policy.shared_domain_discount_ppm > 0;
        let discount = if shared_domain_discounted {
            request.stop_policy.shared_domain_discount_ppm
        } else {
            0
        };
        let eff_likelihoods = effective_likelihoods(probe, &ordered_hyps, discount);

        let mut outcomes: Vec<ProbeOutcomePosterior> = Vec::with_capacity(eff_likelihoods.len());
        let mut posterior_loss_ppm2_sum: u128 = 0;

        for (outcome_id, like_by_hyp) in &eff_likelihoods {
            // Exact marginal P(outcome) = sum_h prior_ppm(h) * P_eff(o | h) / PPM_SCALE
            let marginal_ppm2: u128 = ordered_hyps.iter().fold(0_u128, |acc, h| {
                let p_o_given_h = like_by_hyp.get(&h.hypothesis_id).copied().unwrap_or(0);
                acc.saturating_add(u128::from(h.prior_ppm).saturating_mul(u128::from(p_o_given_h)))
            });
            let marginal_probability_ppm =
                u32::try_from(marginal_ppm2 / PPM_U128).unwrap_or(PPM_SCALE);

            // Best admissible action conditional on observing `outcome_id`.
            let mut best_for_outcome: Option<(u128, u64, &str)> = None;
            for action in &admissible_action_refs {
                let joint_loss_ppm2: u128 = ordered_hyps.iter().fold(0_u128, |acc, h| {
                    let p_o_given_h = like_by_hyp.get(&h.hypothesis_id).copied().unwrap_or(0);
                    let w = u128::from(h.prior_ppm).saturating_mul(u128::from(p_o_given_h));
                    let l = action
                        .loss_micro_by_hypothesis
                        .get(&h.hypothesis_id)
                        .copied()
                        .unwrap_or(0);
                    acc.saturating_add(w.saturating_mul(u128::from(l)))
                });
                let protected_max = ordered_hyps
                    .iter()
                    .filter(|h| h.protected_high_loss)
                    .map(|h| {
                        action
                            .loss_micro_by_hypothesis
                            .get(&h.hypothesis_id)
                            .copied()
                            .unwrap_or(0)
                    })
                    .max()
                    .unwrap_or(0);
                let candidate = (joint_loss_ppm2, protected_max, action.action_id.as_str());
                let replace = match best_for_outcome {
                    None => true,
                    Some(prev) => candidate < prev,
                };
                if replace {
                    best_for_outcome = Some(candidate);
                }
            }

            let (weighted_posterior_loss_ppm2, best_action_id) = match best_for_outcome {
                Some((loss_ppm2, _, aid)) => (loss_ppm2, Some(aid.to_owned())),
                None => (0, None),
            };
            posterior_loss_ppm2_sum =
                posterior_loss_ppm2_sum.saturating_add(weighted_posterior_loss_ppm2);
            outcomes.push(ProbeOutcomePosterior {
                outcome_id: outcome_id.clone(),
                marginal_probability_ppm,
                best_action_id,
                weighted_posterior_loss_ppm2,
            });
        }

        let (evoi_ppm2, evoi_micro, expected_posterior_loss_micro) = match current_bayes_risk_ppm {
            Some(r0_ppm) => {
                let r0_ppm2 = r0_ppm.saturating_mul(PPM_U128);
                let evoi_ppm2 = r0_ppm2.saturating_sub(posterior_loss_ppm2_sum);
                // Conservative exact floor for EVOI so we never over-claim information gain.
                let evoi_micro = u64::try_from(evoi_ppm2 / PPM_SQ_U128).unwrap_or(u64::MAX);
                let expected_posterior_loss_micro =
                    div_ceil_u128(posterior_loss_ppm2_sum, PPM_SQ_U128);
                (evoi_ppm2, evoi_micro, expected_posterior_loss_micro)
            }
            None => (0, 0, 0),
        };
        let net_gain_micro =
            i128::from(evoi_micro).saturating_sub(i128::from(probe.cost_loss_equivalent_micro));

        evaluated_probes.push(EvaluatedProbe {
            probe_id: probe.probe_id.clone(),
            discriminator_id: probe.discriminator_id.clone(),
            disposition: ProbeDisposition::Admissible,
            shared_domain_discounted,
            evoi_micro,
            evoi_ppm2,
            expected_posterior_loss_micro,
            net_gain_micro,
            cost: probe.cost,
            violations: Vec::new(),
            outcomes,
        });
    }

    evaluated_probes.sort_by(|a, b| {
        let rank = |d: ProbeDisposition| match d {
            ProbeDisposition::Admissible => 0_u8,
            ProbeDisposition::OverBudget => 1,
            ProbeDisposition::CompromisedFailureDomain => 2,
            ProbeDisposition::Clamped => 3,
        };
        rank(a.disposition)
            .cmp(&rank(b.disposition))
            .then_with(|| b.net_gain_micro.cmp(&a.net_gain_micro))
            .then_with(|| b.evoi_ppm2.cmp(&a.evoi_ppm2))
            .then_with(|| a.probe_id.cmp(&b.probe_id))
    });

    // 7. Apply stop rules to pick the typed recommendation.
    let probes_remaining = request.stop_policy.probes_executed < request.stop_policy.max_probes;
    let best_probe = evaluated_probes
        .iter()
        .find(|p| p.disposition == ProbeDisposition::Admissible);

    let recommendation = if let Some(best_action) = &current_best {
        if let Some(probe) = best_probe
            && probes_remaining
            && probe.evoi_micro >= request.stop_policy.min_evoi_micro
            && probe.net_gain_micro > 0
        {
            VoiRecommendation::ExecuteProbe {
                probe_id: probe.probe_id.clone(),
                discriminator_id: probe.discriminator_id.clone(),
                evoi_micro: probe.evoi_micro,
                net_gain_micro: probe.net_gain_micro,
            }
        } else if best_action.expected_loss_micro <= request.stop_policy.max_act_expected_loss_micro
        {
            VoiRecommendation::ActNow {
                action_id: best_action.action_id.clone(),
                expected_loss_micro: best_action.expected_loss_micro,
                protected_world_max_loss_micro: best_action.protected_world_max_loss_micro,
            }
        } else if request.stop_policy.allow_wait_or_watch
            && request.now_ns < request.decision_deadline_ns
        {
            VoiRecommendation::WaitOrWatch {
                reason: "expected_loss_above_act_ceiling_and_no_positive_net_probe",
                recheck_before_ns: request
                    .decision_deadline_ns
                    .min(request.anchor_valid_until_ns),
            }
        } else {
            VoiRecommendation::StopAndEscalate {
                reason: "expected_loss_exceeds_stop_ceiling_escalate_to_operator",
            }
        }
    } else {
        VoiRecommendation::StopAndEscalate {
            reason: "no_admissible_action_after_hard_clamps_and_protected_world_floor",
        }
    };

    let decision_digest = seal_decision_digest(
        request,
        basis_digest,
        &protected_worlds_retained,
        current_bayes_risk_ppm,
        &admissible_actions,
        &clamped_actions,
        &evaluated_probes,
        &recommendation,
    );

    Ok(VoiDecision {
        contract_basis_digest: basis_digest,
        authority_root: request.basis_anchor.state_root,
        world_envelope_digest: request.world_envelope_digest,
        investigation_id: request.investigation_id.clone(),
        investigation_revision: request.investigation_revision,
        grants_effect_authority: false,
        protected_worlds_retained,
        current_bayes_risk_micro,
        current_bayes_risk_ppm,
        admissible_actions,
        clamped_actions,
        evaluated_probes,
        recommendation,
        decision_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn seal_decision_digest(
    request: &VoiScheduleRequest,
    basis_digest: ContentDigest,
    protected_worlds: &[String],
    current_bayes_risk_ppm: Option<u128>,
    admissible_actions: &[EvaluatedAction],
    clamped_actions: &[ClampedAction],
    evaluated_probes: &[EvaluatedProbe],
    recommendation: &VoiRecommendation,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("voi-scheduler-decision:v1");
    enc.digest(basis_digest);
    request.mission_id.encode_canonical(&mut enc);
    request.session_id.encode_canonical(&mut enc);
    enc.text(&request.investigation_id);
    enc.u64(request.investigation_revision);
    request.basis_anchor.encode_canonical(&mut enc);
    enc.digest(request.world_envelope_digest);
    enc.i128(request.now_ns.0);
    enc.i128(request.anchor_valid_until_ns.0);
    enc.i128(request.decision_deadline_ns.0);
    encode_budget(request.remaining_budget, &mut enc);
    enc.bool(false); // grants_effect_authority is permanently false.
    enc.u64(protected_worlds.len() as u64);
    for w in protected_worlds {
        enc.text(w);
    }
    enc.bool(current_bayes_risk_ppm.is_some());
    if let Some(r0) = current_bayes_risk_ppm {
        enc.u64((r0 >> 64) as u64);
        enc.u64(r0 as u64);
    }
    enc.u64(admissible_actions.len() as u64);
    for a in admissible_actions {
        enc.text(&a.action_id);
        enc.u64(a.expected_loss_micro);
        enc.u64(a.protected_world_max_loss_micro);
    }
    enc.u64(clamped_actions.len() as u64);
    for c in clamped_actions {
        enc.text(&c.action_id);
        enc.u64(c.violations.len() as u64);
        for v in &c.violations {
            enc.text(v.kind.as_str());
            enc.text(&v.rule_id);
        }
    }
    enc.u64(evaluated_probes.len() as u64);
    for p in evaluated_probes {
        enc.text(&p.probe_id);
        enc.text(&p.discriminator_id);
        enc.text(p.disposition.as_str());
        enc.bool(p.shared_domain_discounted);
        enc.u64(p.evoi_micro);
        enc.i128(p.net_gain_micro);
    }
    enc.text(recommendation.kind_str());
    match recommendation {
        VoiRecommendation::ExecuteProbe {
            probe_id,
            discriminator_id,
            evoi_micro,
            net_gain_micro,
        } => {
            enc.text(probe_id);
            enc.text(discriminator_id);
            enc.u64(*evoi_micro);
            enc.i128(*net_gain_micro);
        }
        VoiRecommendation::ActNow {
            action_id,
            expected_loss_micro,
            protected_world_max_loss_micro,
        } => {
            enc.text(action_id);
            enc.u64(*expected_loss_micro);
            enc.u64(*protected_world_max_loss_micro);
        }
        VoiRecommendation::WaitOrWatch {
            reason,
            recheck_before_ns,
        } => {
            enc.text(reason);
            enc.i128(recheck_before_ns.0);
        }
        VoiRecommendation::StopAndEscalate { reason }
        | VoiRecommendation::AbstainStaleOrExpired { reason } => {
            enc.text(reason);
        }
    }
    ContentDigest::sha256(&enc.finish())
}
