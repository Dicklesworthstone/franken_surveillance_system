#![forbid(unsafe_code)]
//! Monotone submodular Value-of-Information (VOI) probe selection over partition matroids
//! with Minoux lazy-accelerated greedy and Lagrangian primal-dual shadow pricing
//! (`RC-101`, `RC-T94`, Alien Contract A8: Family 27 Submodular Matroids + Family 26 Primal-Dual).
//!
//! Semantic plane: `"cognition"` (strictly advisory; NEVER grants effect authority and NEVER
//! prunes a protected high-loss world from `WorldEnvelope`).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{BudgetVector, CanonicalEncoder, ContentDigest};

/// Hard ceiling on candidate probe ground set (`|V| <= 256`).
pub const MAX_VOI_PROBES: usize = 256;
/// Hard ceiling on Lagrangian dual subgradient iterations (`MAX_DUAL_ITERS = 64`).
pub const MAX_DUAL_ITERS: usize = 64;
/// Fixed-point scale (`1_000_000` = 1.0) for deterministic integer/fixed-point shadow prices.
pub const FP_SCALE: u128 = 1_000_000;

/// Four multidimensional knapsack budget axes coupled to `RC-90`'s conserved `EscrowLedger`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProbeCost {
    /// Prompt/output token cost.
    pub tokens: u64,
    /// Wall/simulated latency cost in milliseconds.
    pub latency_ms: u64,
    /// Energy cost in millijoules.
    pub energy_mj: u64,
    /// Privacy exposure cost in basis points (`0..=10_000`).
    pub privacy_exposure_bps: u64,
}

impl ProbeCost {
    /// Extracts the conserved 4D budget ceiling from an `RC-90` [`BudgetVector`] plus a
    /// privacy-exposure ceiling in basis points.
    #[must_use]
    pub const fn from_budget_vector(v: &BudgetVector, privacy_exposure_bps: u64) -> Self {
        Self {
            tokens: v.tokens,
            latency_ms: v.latency_ms,
            energy_mj: v.energy_millijoules,
            privacy_exposure_bps,
        }
    }

    /// Componentwise saturating addition.
    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        Self {
            tokens: self.tokens.saturating_add(other.tokens),
            latency_ms: self.latency_ms.saturating_add(other.latency_ms),
            energy_mj: self.energy_mj.saturating_add(other.energy_mj),
            privacy_exposure_bps: self
                .privacy_exposure_bps
                .saturating_add(other.privacy_exposure_bps),
        }
    }

    /// Componentwise overflow-checked addition (returns `None` on any `u64` overflow).
    #[must_use]
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        let Some(tokens) = self.tokens.checked_add(other.tokens) else {
            return None;
        };
        let Some(latency_ms) = self.latency_ms.checked_add(other.latency_ms) else {
            return None;
        };
        let Some(energy_mj) = self.energy_mj.checked_add(other.energy_mj) else {
            return None;
        };
        let Some(privacy_exposure_bps) = self
            .privacy_exposure_bps
            .checked_add(other.privacy_exposure_bps)
        else {
            return None;
        };
        Some(Self {
            tokens,
            latency_ms,
            energy_mj,
            privacy_exposure_bps,
        })
    }

    /// Returns `true` iff every cost dimension is `<= budget`.
    #[must_use]
    pub const fn fits_within(self, budget: Self) -> bool {
        self.tokens <= budget.tokens
            && self.latency_ms <= budget.latency_ms
            && self.energy_mj <= budget.energy_mj
            && self.privacy_exposure_bps <= budget.privacy_exposure_bps
    }

    /// Returns `true` iff every dimension of `self` is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.tokens == 0
            && self.latency_ms == 0
            && self.energy_mj == 0
            && self.privacy_exposure_bps == 0
    }
}

/// Partition matroid constraint: at most `max_probes` selected in partition `partition_id`
/// (e.g., per camera, modality, or privacy tier).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatroidPartition {
    /// Canonical partition identifier (e.g. `"cam:north"`, `"modality:vlm"`).
    pub partition_id: String,
    /// Hard cardinality ceiling $k_c \ge 0$ for this partition.
    pub max_probes: usize,
}

/// One candidate information-gathering probe in the ground set $V$.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateProbe {
    /// Canonical stable probe identifier (used for deterministic tie-breaking).
    pub probe_id: String,
    /// Partition matroid bucket to which this probe belongs.
    pub partition_id: String,
    /// Capabilities required to execute this probe (clamped pre-selection!).
    pub required_capabilities: BTreeSet<String>,
    /// True iff this probe violates a hard privacy/safety clamp (always excluded).
    pub safety_clamped: bool,
    /// Multidimensional resource cost $c(e)$.
    pub cost: ProbeCost,
    /// Weighted information atoms / world-pair discriminators resolved by this probe:
    /// `atom_id -> positive integer VOI weight`. Monotone submodular weighted coverage!
    pub information_atoms: BTreeMap<String, u64>,
    /// Optional synergy bonus (used strictly to test non-submodular empirical audit fallback!).
    pub adversarial_synergy_atoms: BTreeMap<(String, String), u64>,
}

/// Shadow price vector $\lambda^* = \partial p^* / \partial B_d$ scaled by [`FP_SCALE`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShadowPriceTable {
    /// Marginal VOI per extra token (scaled by `1e6`).
    pub tokens_fp: u128,
    /// Marginal VOI per extra millisecond (scaled by `1e6`).
    pub latency_ms_fp: u128,
    /// Marginal VOI per extra millijoule (scaled by `1e6`).
    pub energy_mj_fp: u128,
    /// Marginal VOI per extra basis point of privacy exposure (scaled by `1e6`).
    pub privacy_exposure_bps_fp: u128,
}

impl ShadowPriceTable {
    /// Computes $\lambda^\top c(e)$ in fixed-point units (`FP_SCALE`).
    #[must_use]
    pub const fn price_of(&self, cost: ProbeCost) -> u128 {
        self.tokens_fp
            .saturating_mul(cost.tokens as u128)
            .saturating_add(self.latency_ms_fp.saturating_mul(cost.latency_ms as u128))
            .saturating_add(self.energy_mj_fp.saturating_mul(cost.energy_mj as u128))
            .saturating_add(
                self.privacy_exposure_bps_fp
                    .saturating_mul(cost.privacy_exposure_bps as u128),
            )
    }
}

/// One step recorded in the ordered Minoux lazy-greedy selection trace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GreedyTraceStep {
    /// 1-based selection rank.
    pub rank: usize,
    /// Selected probe ID.
    pub probe_id: String,
    /// Partition matroid bucket.
    pub partition_id: String,
    /// Exact marginal VOI gain $\Delta f(e_i \mid S_{i-1})$.
    pub marginal_gain: u64,
    /// Cumulative VOI $f(S_i)$ after selecting this probe.
    pub cumulative_voi: u64,
    /// Probe cost.
    pub cost: ProbeCost,
}

/// Explicit stop/abstain rule explaining why probe selection halted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoiStopReason {
    /// All remaining budget dimensions are zero (`B = 0`) -> clean abstain/wait.
    ZeroBudget,
    /// Every remaining candidate is excluded by capability or safety/privacy clamps.
    AllRemainingClamped,
    /// Partition matroid or knapsack budget cannot admit any further positive-gain probe.
    BudgetOrMatroidSaturated,
    /// Best remaining marginal gain fell below shadow-priced cost $\lambda^\top c(e)$.
    MarginalGainBelowShadowCost,
    /// Non-submodular empirical diminishing-returns violation forced conservative fallback.
    ConservativeNonSubmodularFallback,
    /// Candidate ground set exceeded [`MAX_VOI_PROBES`] (order-invariant fail-closed refusal).
    InputLimitExceeded,
    /// Invalid input (duplicate/empty probe or partition IDs, or VOI weight overflow).
    InvalidInput,
    /// All admissible positive-gain probes selected.
    Complete,
}

impl VoiStopReason {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroBudget => "zero_budget_abstain",
            Self::AllRemainingClamped => "all_remaining_clamped",
            Self::BudgetOrMatroidSaturated => "budget_or_matroid_saturated",
            Self::MarginalGainBelowShadowCost => "marginal_gain_below_shadow_cost",
            Self::ConservativeNonSubmodularFallback => "conservative_non_submodular_fallback",
            Self::InputLimitExceeded => "input_limit_exceeded",
            Self::InvalidInput => "invalid_input",
            Self::Complete => "complete",
        }
    }
}

/// Complete certified VOI selection + Galaxy-Brain transparency card (`RC-101`, `RC-108`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiSelectionCertificate {
    /// Ordered selected probe IDs.
    pub selected_probe_ids: Vec<String>,
    /// Detailed greedy trace proving non-increasing marginal gains.
    pub trace: Vec<GreedyTraceStep>,
    /// Total candidate probes supplied by caller before clamping/filtering.
    pub input_probe_count: usize,
    /// Maximum supported candidate ground-set cardinality ([`MAX_VOI_PROBES`]).
    pub input_probe_limit: usize,
    /// Number of admissible probes remaining after capability/safety/partition clamps.
    pub admissible_probe_count: usize,
    /// Primal achieved VOI $f(S_{\text{greedy}})$.
    pub primal_voi: u64,
    /// Certified Lagrangian dual upper bound $d(\lambda^*) \ge f(S^*)$ (in VOI units, rounded up).
    pub dual_upper_bound: Option<u64>,
    /// Certified duality gap $d(\lambda^*) - f(S_{\text{greedy}})$ (`None` if `dual_gap_unknown`).
    pub duality_gap: Option<u64>,
    /// True when empirical diminishing-returns check failed and safe conservative fallback ran.
    pub dual_gap_unknown: bool,
    /// Empirical curvature $c_f \in [0, 1\_000\_000]$ (fixed-point `FP_SCALE`).
    pub curvature_fp: u64,
    /// Approximation guarantee factor in basis points (`5_000` = 0.50 over general matroid,
    /// up to `6_321` = $1 - 1/e$, or higher when curvature $c_f < 1$).
    pub approx_guarantee_bps: u16,
    /// Learned Lagrangian shadow prices $\lambda_d^*$.
    pub shadow_prices: ShadowPriceTable,
    /// Total resource cost consumed by `selected_probe_ids`.
    pub total_cost: ProbeCost,
    /// Number of probes excluded by hard capability/safety clamps.
    pub clamped_probe_count: usize,
    /// Number of lazy priority-queue evaluations performed (Minoux acceleration telemetry).
    pub lazy_evaluations: usize,
    /// Exact stop/abstain reason.
    pub stop_reason: VoiStopReason,
    /// Plain-language sensitivity describing the exact cost/right change that flips the top probe.
    pub flip_sensitivity: String,
    /// Always `false`: VOI recommendations NEVER grant effect execution authority!
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 certificate digest.
    pub certificate_digest: ContentDigest,
}

/// Evaluates the monotone submodular weighted-coverage VOI objective $f_{\text{VOI}}(S)$
/// (plus any planted adversarial synergy terms so the empirical diminishing-returns audit can
/// detect non-submodularity!).
#[must_use]
pub fn evaluate_voi(probes: &[&CandidateProbe]) -> u64 {
    let mut covered_atoms: BTreeMap<&str, u64> = BTreeMap::new();
    let mut selected_ids: BTreeSet<&str> = BTreeSet::new();
    for p in probes {
        selected_ids.insert(p.probe_id.as_str());
        for (atom, &weight) in &p.information_atoms {
            let entry = covered_atoms.entry(atom.as_str()).or_insert(0);
            if weight > *entry {
                *entry = weight;
            }
        }
    }
    let mut total: u64 = covered_atoms
        .values()
        .fold(0u64, |acc, &w| acc.saturating_add(w));

    // Include any planted adversarial synergy pairs (strictly for non-submodular audit testing!).
    let mut seen_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    for p in probes {
        for ((a, b), &bonus) in &p.adversarial_synergy_atoms {
            if selected_ids.contains(a.as_str())
                && selected_ids.contains(b.as_str())
                && seen_pairs.insert((a.as_str(), b.as_str()))
            {
                total = total.saturating_add(bonus);
            }
        }
    }
    total
}

/// Audits empirical diminishing returns $f(A + e) - f(A) \ge f(B + e) - f(B)$ for $A \subseteq B$
/// across admissible candidate probes. Returns `false` if any non-submodular synergy is detected.
#[must_use]
pub fn audit_diminishing_returns(admissible: &[&CandidateProbe]) -> bool {
    if admissible.len() < 2 {
        return true;
    }
    let mut prefix: Vec<&CandidateProbe> = Vec::with_capacity(admissible.len());
    for (idx, &candidate) in admissible.iter().enumerate() {
        let f_empty = evaluate_voi(&[]);
        let gain_empty = evaluate_voi(&[candidate]).saturating_sub(f_empty);
        if !prefix.is_empty() {
            let f_prefix = evaluate_voi(&prefix);
            let mut with_cand = prefix.clone();
            with_cand.push(candidate);
            let gain_prefix = evaluate_voi(&with_cand).saturating_sub(f_prefix);
            if gain_prefix > gain_empty {
                return false;
            }
        }
        // Keep prefix bounded for O(|V|) audit cost.
        if idx < 16 {
            prefix.push(candidate);
        }
    }
    // Also explicitly test any candidate declaring synergy pairs even when |V| > 16!
    let by_id: BTreeMap<&str, &CandidateProbe> = admissible
        .iter()
        .map(|&p| (p.probe_id.as_str(), p))
        .collect();
    for &p in admissible {
        for (a_id, b_id) in p.adversarial_synergy_atoms.keys() {
            if let (Some(&pa), Some(&pb)) = (by_id.get(a_id.as_str()), by_id.get(b_id.as_str()))
                && pa.probe_id != pb.probe_id
            {
                let gain_b_empty = evaluate_voi(&[pb]);
                let gain_b_given_a = evaluate_voi(&[pa, pb]).saturating_sub(evaluate_voi(&[pa]));
                if gain_b_given_a > gain_b_empty {
                    return false;
                }
            }
        }
    }
    true
}

/// Solves monotone submodular VOI probe selection over partition matroids and 4D knapsack budgets
/// via Minoux lazy greedy + bounded top-K pair seeding + exact rational Lagrangian dual (`RC-101`, `RC-108`).
#[must_use]
pub fn select_voi_probes(
    candidates: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    granted_capabilities: &BTreeSet<String>,
) -> VoiSelectionCertificate {
    let input_probe_count = candidates.len();

    // 1. Check cardinality BEFORE any filtering, clamping, or ranking (order-invariant!).
    if input_probe_count > MAX_VOI_PROBES {
        return finalize_cert(
            Vec::new(),
            Vec::new(),
            input_probe_count,
            0,
            0,
            None,
            true,
            true,
            0,
            ShadowPriceTable::default(),
            ProbeCost::default(),
            0,
            0,
            VoiStopReason::InputLimitExceeded,
            format!(
                "ERR-VOI-INPUT-LIMIT: candidate ground set size {input_probe_count} exceeds maximum {MAX_VOI_PROBES}; refusing silent truncation."
            ),
        );
    }

    // 2. Reject empty or duplicate partition IDs and probe IDs BEFORE ranking (order-invariant!).
    let mut part_caps: BTreeMap<&str, usize> = BTreeMap::new();
    for p in partitions {
        if p.partition_id.is_empty()
            || part_caps
                .insert(p.partition_id.as_str(), p.max_probes)
                .is_some()
        {
            return finalize_cert(
                Vec::new(),
                Vec::new(),
                input_probe_count,
                0,
                0,
                None,
                true,
                true,
                0,
                ShadowPriceTable::default(),
                ProbeCost::default(),
                0,
                0,
                VoiStopReason::InvalidInput,
                format!(
                    "ERR-VOI-INVALID-INPUT: empty or duplicate partition_id `{}`.",
                    p.partition_id
                ),
            );
        }
    }

    let mut seen_probe_ids: BTreeSet<&str> = BTreeSet::new();
    for c in candidates {
        if c.probe_id.is_empty() || !seen_probe_ids.insert(c.probe_id.as_str()) {
            return finalize_cert(
                Vec::new(),
                Vec::new(),
                input_probe_count,
                0,
                0,
                None,
                true,
                true,
                0,
                ShadowPriceTable::default(),
                ProbeCost::default(),
                0,
                0,
                VoiStopReason::InvalidInput,
                format!(
                    "ERR-VOI-INVALID-INPUT: empty or duplicate probe_id `{}`.",
                    c.probe_id
                ),
            );
        }
    }

    // Canonical probe ordering for 100% permutation-invariant tie-breaking.
    let mut ordered: Vec<&CandidateProbe> = candidates.iter().collect();
    ordered.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));

    let mut clamped_probe_count = 0usize;
    let mut admissible: Vec<&CandidateProbe> = Vec::new();
    for p in ordered {
        let cap_ok = p
            .required_capabilities
            .iter()
            .all(|cap| granted_capabilities.contains(cap));
        let part_cap = part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0);
        if p.safety_clamped || !cap_ok || part_cap == 0 {
            clamped_probe_count += 1;
        } else {
            admissible.push(p);
        }
    }
    let admissible_probe_count = admissible.len();

    // Check that summing all distinct atom weights across admissible probes cannot overflow u64.
    if !check_voi_weights_no_overflow(&admissible) {
        return finalize_cert(
            Vec::new(),
            Vec::new(),
            input_probe_count,
            admissible_probe_count,
            0,
            None,
            true,
            true,
            0,
            ShadowPriceTable::default(),
            ProbeCost::default(),
            clamped_probe_count,
            0,
            VoiStopReason::InvalidInput,
            "ERR-VOI-WEIGHT-OVERFLOW: aggregate VOI atom weights exceed u64 range.".to_owned(),
        );
    }

    if budget.is_zero() {
        return finalize_cert(
            Vec::new(),
            Vec::new(),
            input_probe_count,
            admissible_probe_count,
            0,
            Some(0),
            false,
            false,
            0,
            ShadowPriceTable::default(),
            ProbeCost::default(),
            clamped_probe_count,
            0,
            VoiStopReason::ZeroBudget,
            "All resource budgets are zero; replenish EscrowLedger before probing.".to_owned(),
        );
    }

    if admissible.is_empty() {
        return finalize_cert(
            Vec::new(),
            Vec::new(),
            input_probe_count,
            0,
            0,
            Some(0),
            false,
            false,
            0,
            ShadowPriceTable::default(),
            ProbeCost::default(),
            clamped_probe_count,
            0,
            VoiStopReason::AllRemainingClamped,
            "All candidate probes are excluded by capability, safety, or partition clamps."
                .to_owned(),
        );
    }

    // Empirical diminishing-returns audit -> safe conservative fallback if non-submodular!
    if !audit_diminishing_returns(&admissible) {
        return run_conservative_fallback(
            &admissible,
            &part_caps,
            budget,
            input_probe_count,
            clamped_probe_count,
        );
    }

    // Minoux lazy-accelerated submodular greedy over partition matroid + 4D knapsack.
    let mut selected: Vec<&CandidateProbe> = Vec::new();
    let mut selected_set: BTreeSet<&str> = BTreeSet::new();
    let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
    let mut used_cost = ProbeCost::default();
    let mut current_voi = 0u64;
    let mut trace: Vec<GreedyTraceStep> = Vec::new();
    let mut lazy_evaluations = 0usize;

    // Upper bounds for Minoux lazy evaluation: (upper_bound_gain, probe_index).
    let mut upper_bounds: Vec<u64> = admissible
        .iter()
        .map(|p| {
            lazy_evaluations += 1;
            evaluate_voi(&[p])
        })
        .collect();

    loop {
        let mut best_idx: Option<usize> = None;
        let mut best_gain: u64 = 0;
        let mut best_score_num: u128 = 0;
        let mut best_score_den: u128 = 1;

        let mut order: Vec<usize> = (0..admissible.len()).collect();
        order.sort_by(|&i, &j| {
            let si = ratio_key(upper_bounds[i], admissible[i].cost, budget);
            let sj = ratio_key(upper_bounds[j], admissible[j].cost, budget);
            sj.cmp(&si).then_with(|| i.cmp(&j))
        });

        for idx in order {
            let cand = admissible[idx];
            if selected_set.contains(cand.probe_id.as_str()) {
                continue;
            }
            let p_used = part_used
                .get(cand.partition_id.as_str())
                .copied()
                .unwrap_or(0);
            let p_cap = part_caps
                .get(cand.partition_id.as_str())
                .copied()
                .unwrap_or(0);
            if p_used >= p_cap
                || !used_cost
                    .checked_add(cand.cost)
                    .is_some_and(|next| next.fits_within(budget))
            {
                continue;
            }

            let (ub_num, ub_den) = ratio_pair(upper_bounds[idx], cand.cost, budget);
            if best_idx.is_some()
                && ub_num.saturating_mul(best_score_den) < best_score_num.saturating_mul(ub_den)
            {
                break;
            }

            let mut trial = selected.clone();
            trial.push(cand);
            lazy_evaluations += 1;
            let exact_gain = evaluate_voi(&trial).saturating_sub(current_voi);
            upper_bounds[idx] = exact_gain;

            if exact_gain == 0 {
                continue;
            }
            let (cur_num, cur_den) = ratio_pair(exact_gain, cand.cost, budget);
            let better = match best_idx {
                None => true,
                Some(prev_i) => {
                    let lhs = cur_num.saturating_mul(best_score_den);
                    let rhs = best_score_num.saturating_mul(cur_den);
                    lhs > rhs || (lhs == rhs && cand.probe_id < admissible[prev_i].probe_id)
                }
            };
            if better {
                best_idx = Some(idx);
                best_gain = exact_gain;
                best_score_num = cur_num;
                best_score_den = cur_den;
            }
        }

        let Some(chosen_idx) = best_idx else {
            break;
        };
        let chosen = admissible[chosen_idx];
        let Some(next_cost) = used_cost.checked_add(chosen.cost) else {
            break;
        };
        selected.push(chosen);
        selected_set.insert(chosen.probe_id.as_str());
        *part_used.entry(chosen.partition_id.as_str()).or_insert(0) += 1;
        used_cost = next_cost;
        current_voi = current_voi.saturating_add(best_gain);
        trace.push(GreedyTraceStep {
            rank: trace.len() + 1,
            probe_id: chosen.probe_id.clone(),
            partition_id: chosen.partition_id.clone(),
            marginal_gain: best_gain,
            cumulative_voi: current_voi,
            cost: chosen.cost,
        });
    }

    // Also evaluate pure-gain (cost-agnostic) feasible matroid greedy and top-K pair-seeded
    // completion (up to all 256 probes — never silently switching off at 33!).
    let (pure_selected, pure_trace, pure_voi, pure_cost) =
        run_pure_gain_greedy(&admissible, &part_caps, budget);
    if is_better_primal(
        (&pure_selected, pure_voi, pure_cost),
        (&selected, current_voi, used_cost),
        budget,
    ) {
        selected = pure_selected;
        trace = pure_trace;
        current_voi = pure_voi;
        used_cost = pure_cost;
    }
    if let Some((s_sel, s_trace, s_voi, s_cost)) =
        run_pair_seeded_greedy(&admissible, &part_caps, budget)
        && is_better_primal(
            (&s_sel, s_voi, s_cost),
            (&selected, current_voi, used_cost),
            budget,
        )
    {
        selected = s_sel;
        trace = s_trace;
        current_voi = s_voi;
        used_cost = s_cost;
    }

    // Exact u128 check of whether any knapsack budget constraint is active across admissible probes.
    let mut sum_tokens: u128 = 0;
    let mut sum_latency: u128 = 0;
    let mut sum_energy: u128 = 0;
    let mut sum_privacy: u128 = 0;
    for p in &admissible {
        sum_tokens += u128::from(p.cost.tokens);
        sum_latency += u128::from(p.cost.latency_ms);
        sum_energy += u128::from(p.cost.energy_mj);
        sum_privacy += u128::from(p.cost.privacy_exposure_bps);
    }
    let knapsack_active = sum_tokens > u128::from(budget.tokens)
        || sum_latency > u128::from(budget.latency_ms)
        || sum_energy > u128::from(budget.energy_mj)
        || sum_privacy > u128::from(budget.privacy_exposure_bps);

    // Compute empirical curvature c_f = 1 - min_{e in V} (f(V) - f(V\{e})) / f({e}).
    let curvature_fp = compute_curvature_fp(&admissible);

    // Exact 1D rational coordinate duals + multi-axis Lagrangian subgradient dual.
    let (dual_bound_opt, shadow_prices) =
        solve_lagrangian_dual(&admissible, &part_caps, budget, current_voi);

    let selected_ids: Vec<String> = selected.iter().map(|p| p.probe_id.clone()).collect();
    let selected_id_set: BTreeSet<&str> = selected_ids.iter().map(String::as_str).collect();
    let mut final_part_used: BTreeMap<&str, usize> = BTreeMap::new();
    for p in &selected {
        *final_part_used.entry(p.partition_id.as_str()).or_insert(0) += 1;
    }
    let any_remaining_fits = admissible.iter().any(|cand| {
        if selected_id_set.contains(cand.probe_id.as_str()) {
            return false;
        }
        let p_used = final_part_used
            .get(cand.partition_id.as_str())
            .copied()
            .unwrap_or(0);
        let p_cap = part_caps
            .get(cand.partition_id.as_str())
            .copied()
            .unwrap_or(0);
        p_used < p_cap
            && used_cost
                .checked_add(cand.cost)
                .is_some_and(|next| next.fits_within(budget))
    });
    let stop_reason = if selected.len() == admissible.len() {
        VoiStopReason::Complete
    } else if !any_remaining_fits {
        VoiStopReason::BudgetOrMatroidSaturated
    } else {
        VoiStopReason::MarginalGainBelowShadowCost
    };

    let flip_sensitivity = compute_flip_sensitivity(&admissible, &selected, &shadow_prices);

    finalize_cert(
        selected_ids,
        trace,
        input_probe_count,
        admissible_probe_count,
        current_voi,
        dual_bound_opt.map(|d| d.max(current_voi)),
        dual_bound_opt.is_none(),
        knapsack_active,
        curvature_fp,
        shadow_prices,
        used_cost,
        clamped_probe_count,
        lazy_evaluations,
        stop_reason,
        flip_sensitivity,
    )
}

fn check_voi_weights_no_overflow(admissible: &[&CandidateProbe]) -> bool {
    let mut atoms: BTreeMap<&str, u64> = BTreeMap::new();
    for p in admissible {
        for (atom, &w) in &p.information_atoms {
            let entry = atoms.entry(atom.as_str()).or_insert(0);
            if w > *entry {
                *entry = w;
            }
        }
    }
    let mut total: u64 = 0;
    for w in atoms.into_values() {
        let Some(next) = total.checked_add(w) else {
            return false;
        };
        total = next;
    }
    true
}

fn normalized_cost_fp(cost: ProbeCost, budget: ProbeCost) -> u128 {
    let mut norm_cost: u128 = 0;
    if budget.tokens > 0 {
        norm_cost = norm_cost
            .saturating_add((u128::from(cost.tokens) * FP_SCALE) / u128::from(budget.tokens));
    }
    if budget.latency_ms > 0 {
        norm_cost = norm_cost.saturating_add(
            (u128::from(cost.latency_ms) * FP_SCALE) / u128::from(budget.latency_ms),
        );
    }
    if budget.energy_mj > 0 {
        norm_cost = norm_cost
            .saturating_add((u128::from(cost.energy_mj) * FP_SCALE) / u128::from(budget.energy_mj));
    }
    if budget.privacy_exposure_bps > 0 {
        norm_cost = norm_cost.saturating_add(
            (u128::from(cost.privacy_exposure_bps) * FP_SCALE)
                / u128::from(budget.privacy_exposure_bps),
        );
    }
    norm_cost
}

fn is_better_primal(
    cand: (&[&CandidateProbe], u64, ProbeCost),
    cur: (&[&CandidateProbe], u64, ProbeCost),
    budget: ProbeCost,
) -> bool {
    let (cand_sel, cand_voi, cand_cost) = cand;
    let (cur_sel, cur_voi, cur_cost) = cur;
    if cand_voi != cur_voi {
        return cand_voi > cur_voi;
    }
    let cand_norm = normalized_cost_fp(cand_cost, budget);
    let cur_norm = normalized_cost_fp(cur_cost, budget);
    if cand_norm != cur_norm {
        return cand_norm < cur_norm;
    }
    let cand_ids = cand_sel.iter().map(|p| p.probe_id.as_str());
    let cur_ids = cur_sel.iter().map(|p| p.probe_id.as_str());
    cand_ids.lt(cur_ids)
}

fn run_pure_gain_greedy<'a>(
    admissible: &[&'a CandidateProbe],
    part_caps: &BTreeMap<&str, usize>,
    budget: ProbeCost,
) -> (
    Vec<&'a CandidateProbe>,
    Vec<GreedyTraceStep>,
    u64,
    ProbeCost,
) {
    let mut selected: Vec<&'a CandidateProbe> = Vec::new();
    let mut selected_set: BTreeSet<&str> = BTreeSet::new();
    let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
    let mut used_cost = ProbeCost::default();
    let mut current_voi = 0u64;
    let mut trace = Vec::new();

    loop {
        let mut best: Option<(&'a CandidateProbe, u64)> = None;
        for &cand in admissible {
            if selected_set.contains(cand.probe_id.as_str()) {
                continue;
            }
            let p_used = part_used
                .get(cand.partition_id.as_str())
                .copied()
                .unwrap_or(0);
            let p_cap = part_caps
                .get(cand.partition_id.as_str())
                .copied()
                .unwrap_or(0);
            if p_used >= p_cap
                || !used_cost
                    .checked_add(cand.cost)
                    .is_some_and(|next| next.fits_within(budget))
            {
                continue;
            }
            let mut trial = selected.clone();
            trial.push(cand);
            let gain = evaluate_voi(&trial).saturating_sub(current_voi);
            if gain == 0 {
                continue;
            }
            if match best {
                None => true,
                Some((prev, prev_gain)) => {
                    gain > prev_gain || (gain == prev_gain && cand.probe_id < prev.probe_id)
                }
            } {
                best = Some((cand, gain));
            }
        }
        let Some((chosen, gain)) = best else {
            break;
        };
        let Some(next_cost) = used_cost.checked_add(chosen.cost) else {
            break;
        };
        selected.push(chosen);
        selected_set.insert(chosen.probe_id.as_str());
        *part_used.entry(chosen.partition_id.as_str()).or_insert(0) += 1;
        used_cost = next_cost;
        current_voi = current_voi.saturating_add(gain);
        trace.push(GreedyTraceStep {
            rank: trace.len() + 1,
            probe_id: chosen.probe_id.clone(),
            partition_id: chosen.partition_id.clone(),
            marginal_gain: gain,
            cumulative_voi: current_voi,
            cost: chosen.cost,
        });
    }
    (selected, trace, current_voi, used_cost)
}

type PrimalCandidate<'a> = (
    Vec<&'a CandidateProbe>,
    Vec<GreedyTraceStep>,
    u64,
    ProbeCost,
);

fn run_pair_seeded_greedy<'a>(
    admissible: &[&'a CandidateProbe],
    part_caps: &BTreeMap<&str, usize>,
    budget: ProbeCost,
) -> Option<PrimalCandidate<'a>> {
    // Select a deterministic bounded seed pool of up to 48 individually feasible candidates:
    // top 24 by singleton gain union top 24 by gain/cost ratio (exact tie-break by probe_id).
    // Works uniformly across n = 2..=256 (never degrades when padded past 32 fillers!).
    let singletons: Vec<u64> = admissible.iter().map(|p| evaluate_voi(&[p])).collect();
    let feasible_indices: Vec<usize> = (0..admissible.len())
        .filter(|&i| {
            singletons[i] > 0
                && admissible[i].cost.fits_within(budget)
                && part_caps
                    .get(admissible[i].partition_id.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 0
        })
        .collect();

    let mut by_gain = feasible_indices.clone();
    by_gain.sort_by(|&a, &b| singletons[b].cmp(&singletons[a]).then_with(|| a.cmp(&b)));

    let mut by_ratio = feasible_indices;
    by_ratio.sort_by(|&a, &b| {
        let (na, da) = ratio_pair(singletons[a], admissible[a].cost, budget);
        let (nb, db) = ratio_pair(singletons[b], admissible[b].cost, budget);
        let lhs = nb.saturating_mul(da);
        let rhs = na.saturating_mul(db);
        lhs.cmp(&rhs).then_with(|| a.cmp(&b))
    });

    let mut seed_set: BTreeSet<usize> = BTreeSet::new();
    for idx in by_gain.into_iter().take(24) {
        seed_set.insert(idx);
    }
    for idx in by_ratio.into_iter().take(24) {
        seed_set.insert(idx);
    }
    let seeds: Vec<usize> = seed_set.into_iter().collect();

    let mut best: Option<PrimalCandidate<'a>> = None;
    let m = seeds.len();
    for a in 0..m {
        for b in (a + 1)..m {
            let p1 = admissible[seeds[a]];
            let p2 = admissible[seeds[b]];
            let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
            *part_used.entry(p1.partition_id.as_str()).or_insert(0) += 1;
            *part_used.entry(p2.partition_id.as_str()).or_insert(0) += 1;
            let matroid_ok = part_used
                .iter()
                .all(|(&part, &cnt)| cnt <= part_caps.get(part).copied().unwrap_or(0));
            let Some(mut used_cost) = p1.cost.checked_add(p2.cost) else {
                continue;
            };
            if !matroid_ok || !used_cost.fits_within(budget) {
                continue;
            }
            let g1 = singletons[seeds[a]];
            let mut selected = vec![p1, p2];
            let mut current_voi = evaluate_voi(&selected);
            let g2 = current_voi.saturating_sub(g1);
            let mut selected_set: BTreeSet<&str> =
                BTreeSet::from([p1.probe_id.as_str(), p2.probe_id.as_str()]);
            let mut trace = vec![
                GreedyTraceStep {
                    rank: 1,
                    probe_id: p1.probe_id.clone(),
                    partition_id: p1.partition_id.clone(),
                    marginal_gain: g1,
                    cumulative_voi: g1,
                    cost: p1.cost,
                },
                GreedyTraceStep {
                    rank: 2,
                    probe_id: p2.probe_id.clone(),
                    partition_id: p2.partition_id.clone(),
                    marginal_gain: g2,
                    cumulative_voi: current_voi,
                    cost: p2.cost,
                },
            ];
            // Complete from the seed pool (plus any zero-cost remaining probes if budget stays tight).
            loop {
                let mut next_best: Option<(&'a CandidateProbe, u64, u128, u128)> = None;
                for &idx in &seeds {
                    let cand = admissible[idx];
                    if selected_set.contains(cand.probe_id.as_str()) {
                        continue;
                    }
                    let p_used = part_used
                        .get(cand.partition_id.as_str())
                        .copied()
                        .unwrap_or(0);
                    let p_cap = part_caps
                        .get(cand.partition_id.as_str())
                        .copied()
                        .unwrap_or(0);
                    if p_used >= p_cap
                        || !used_cost
                            .checked_add(cand.cost)
                            .is_some_and(|next| next.fits_within(budget))
                    {
                        continue;
                    }
                    let mut trial = selected.clone();
                    trial.push(cand);
                    let gain = evaluate_voi(&trial).saturating_sub(current_voi);
                    if gain == 0 {
                        continue;
                    }
                    let (cn, cd) = ratio_pair(gain, cand.cost, budget);
                    let better = match next_best {
                        None => true,
                        Some((prev, _, pn, pd)) => {
                            let lhs = cn.saturating_mul(pd);
                            let rhs = pn.saturating_mul(cd);
                            lhs > rhs || (lhs == rhs && cand.probe_id < prev.probe_id)
                        }
                    };
                    if better {
                        next_best = Some((cand, gain, cn, cd));
                    }
                }
                let Some((chosen, gain, _, _)) = next_best else {
                    break;
                };
                let Some(next_cost) = used_cost.checked_add(chosen.cost) else {
                    break;
                };
                selected.push(chosen);
                selected_set.insert(chosen.probe_id.as_str());
                *part_used.entry(chosen.partition_id.as_str()).or_insert(0) += 1;
                used_cost = next_cost;
                current_voi = current_voi.saturating_add(gain);
                trace.push(GreedyTraceStep {
                    rank: trace.len() + 1,
                    probe_id: chosen.probe_id.clone(),
                    partition_id: chosen.partition_id.clone(),
                    marginal_gain: gain,
                    cumulative_voi: current_voi,
                    cost: chosen.cost,
                });
            }
            if best.as_ref().is_none_or(|b| {
                is_better_primal(
                    (&selected, current_voi, used_cost),
                    (&b.0, b.2, b.3),
                    budget,
                )
            }) {
                best = Some((selected, trace, current_voi, used_cost));
            }
        }
    }
    best
}

fn run_conservative_fallback(
    admissible: &[&CandidateProbe],
    part_caps: &BTreeMap<&str, usize>,
    budget: ProbeCost,
    input_probe_count: usize,
    clamped_probe_count: usize,
) -> VoiSelectionCertificate {
    // Deterministic cost-sorted conservative fallback when submodularity fails.
    let mut sorted = admissible.to_vec();
    sorted.sort_by(|a, b| {
        a.cost
            .tokens
            .cmp(&b.cost.tokens)
            .then_with(|| a.cost.latency_ms.cmp(&b.cost.latency_ms))
            .then_with(|| a.probe_id.cmp(&b.probe_id))
    });
    let mut selected: Vec<&CandidateProbe> = Vec::new();
    let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
    let mut used_cost = ProbeCost::default();
    let mut trace = Vec::new();
    let mut cur_voi = 0u64;

    for cand in sorted {
        let p_used = part_used
            .get(cand.partition_id.as_str())
            .copied()
            .unwrap_or(0);
        let p_cap = part_caps
            .get(cand.partition_id.as_str())
            .copied()
            .unwrap_or(0);
        let Some(next_cost) = used_cost.checked_add(cand.cost) else {
            continue;
        };
        if p_used >= p_cap || !next_cost.fits_within(budget) {
            continue;
        }
        let mut trial = selected.clone();
        trial.push(cand);
        let next_voi = evaluate_voi(&trial);
        let gain = next_voi.saturating_sub(cur_voi);
        selected.push(cand);
        *part_used.entry(cand.partition_id.as_str()).or_insert(0) += 1;
        used_cost = next_cost;
        cur_voi = next_voi;
        trace.push(GreedyTraceStep {
            rank: trace.len() + 1,
            probe_id: cand.probe_id.clone(),
            partition_id: cand.partition_id.clone(),
            marginal_gain: gain,
            cumulative_voi: cur_voi,
            cost: cand.cost,
        });
    }

    let ids: Vec<String> = selected.iter().map(|p| p.probe_id.clone()).collect();
    finalize_cert(
        ids,
        trace,
        input_probe_count,
        admissible.len(),
        cur_voi,
        None,
        true,
        true,
        FP_SCALE as u64,
        ShadowPriceTable::default(),
        used_cost,
        clamped_probe_count,
        admissible.len(),
        VoiStopReason::ConservativeNonSubmodularFallback,
        "Non-submodular probe synergy detected; conservative cost-sorted selection active (dual_gap_unknown)."
            .to_owned(),
    )
}

/// Solves $\min_{\lambda \ge 0} d(\lambda)$ where
/// $d(\lambda) = \max_{S \in \mathcal{I}} (\sum_{e \in S} f(\{e\}) - \lambda^\top c(S)) + \lambda^\top B$.
///
/// Combines:
/// 1. Exact 1D rational coordinate dual minimization along EVERY active budget dimension
///    (evaluating exact rational slopes $\lambda_d = f(\{e\}) / c_d(e)$ in overflow-checked `u128`
///    arithmetic — achieving the exact LP fractional-knapsack + partition-matroid bound on every axis);
/// 2. Multi-axis projected subgradient refinement for joint multi-dimensional constraints.
///
/// Every evaluated dual is a provably sound weak-duality upper bound $d(\lambda) \ge f(S^*)$.
/// Returns `None` if exact arithmetic would overflow (explicit `dual_gap_unknown`, never silent truncation!).
fn solve_lagrangian_dual(
    admissible: &[&CandidateProbe],
    part_caps: &BTreeMap<&str, usize>,
    budget: ProbeCost,
    primal_voi: u64,
) -> (Option<u64>, ShadowPriceTable) {
    let singletons: Vec<u64> = admissible.iter().map(|p| evaluate_voi(&[p])).collect();
    let mut best_dual_u64: Option<u64> = None;
    let mut best_lambda = ShadowPriceTable::default();

    // 1. Evaluate lambda = 0 (pure partition matroid modular upper bound).
    if let Some(d0) = eval_exact_1d_dual(admissible, &singletons, part_caps, 0, 1, 0, |_| 0) {
        best_dual_u64 = Some(d0);
    }

    // 2. Exact 1D rational coordinate dual along each of the 4 resource axes.
    type CostAxisGetter = fn(ProbeCost) -> u64;
    let axes: [(u8, u64, CostAxisGetter); 4] = [
        (0, budget.tokens, |c| c.tokens),
        (1, budget.latency_ms, |c| c.latency_ms),
        (2, budget.energy_mj, |c| c.energy_mj),
        (3, budget.privacy_exposure_bps, |c| c.privacy_exposure_bps),
    ];
    for (axis_idx, axis_budget, get_dim) in axes {
        for (i, &p) in admissible.iter().enumerate() {
            let cost_d = get_dim(p.cost);
            if cost_d == 0 || singletons[i] == 0 {
                continue;
            }
            if let Some(d_val) = eval_exact_1d_dual(
                admissible,
                &singletons,
                part_caps,
                u128::from(singletons[i]),
                u128::from(cost_d),
                axis_budget,
                get_dim,
            ) && best_dual_u64.is_none_or(|cur| d_val < cur)
            {
                best_dual_u64 = Some(d_val);
                let slope_fp = ((u128::from(singletons[i]).saturating_mul(FP_SCALE))
                    / u128::from(cost_d))
                .min(FP_SCALE * 1_000_000);
                let mut tab = ShadowPriceTable::default();
                match axis_idx {
                    0 => tab.tokens_fp = slope_fp,
                    1 => tab.latency_ms_fp = slope_fp,
                    2 => tab.energy_mj_fp = slope_fp,
                    _ => tab.privacy_exposure_bps_fp = slope_fp,
                }
                best_lambda = tab;
            }
        }
    }

    // 3. Multi-axis Lagrangian subgradient refinement seeded from the best 1D shadow price.
    let mut lambda = best_lambda;
    for iter in 0..MAX_DUAL_ITERS {
        let mut by_part: BTreeMap<&str, Vec<(i128, usize)>> = BTreeMap::new();
        let mut overflow = false;
        for (i, &p) in admissible.iter().enumerate() {
            let Some(val_fp) = u128::from(singletons[i]).checked_mul(FP_SCALE) else {
                overflow = true;
                break;
            };
            let cost_fp = lambda.price_of(p.cost);
            if val_fp > cost_fp {
                let diff = val_fp - cost_fp;
                let Ok(red_i128) = i128::try_from(diff) else {
                    overflow = true;
                    break;
                };
                by_part
                    .entry(p.partition_id.as_str())
                    .or_default()
                    .push((red_i128, i));
            }
        }
        if overflow {
            break;
        }

        let mut max_reduced_fp: u128 = 0;
        let mut chosen_tokens: u128 = 0;
        let mut chosen_latency: u128 = 0;
        let mut chosen_energy: u128 = 0;
        let mut chosen_privacy: u128 = 0;
        for (part, mut items) in by_part {
            items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let cap = part_caps.get(part).copied().unwrap_or(0);
            for (red, idx) in items.into_iter().take(cap) {
                let Some(next) = max_reduced_fp.checked_add(red as u128) else {
                    overflow = true;
                    break;
                };
                max_reduced_fp = next;
                chosen_tokens += u128::from(admissible[idx].cost.tokens);
                chosen_latency += u128::from(admissible[idx].cost.latency_ms);
                chosen_energy += u128::from(admissible[idx].cost.energy_mj);
                chosen_privacy += u128::from(admissible[idx].cost.privacy_exposure_bps);
            }
            if overflow {
                break;
            }
        }
        if overflow {
            break;
        }

        let Some(budget_term) = checked_price_of(&lambda, budget) else {
            break;
        };
        if let Some(dual_fp) = max_reduced_fp.checked_add(budget_term)
            && let Ok(dual_int) = u64::try_from(dual_fp.div_ceil(FP_SCALE))
            && best_dual_u64.is_none_or(|cur| dual_int < cur)
        {
            best_dual_u64 = Some(dual_int);
            best_lambda = lambda;
        }

        let g_tok = (chosen_tokens as i128) - i128::from(budget.tokens);
        let g_lat = (chosen_latency as i128) - i128::from(budget.latency_ms);
        let g_eng = (chosen_energy as i128) - i128::from(budget.energy_mj);
        let g_prv = (chosen_privacy as i128) - i128::from(budget.privacy_exposure_bps);
        if g_tok <= 0 && g_lat <= 0 && g_eng <= 0 && g_prv <= 0 {
            break;
        }
        let step_num = (FP_SCALE as i128) / i128::from((iter + 2) as u64);
        lambda.tokens_fp = update_dual_coord(lambda.tokens_fp, g_tok, budget.tokens, step_num);
        lambda.latency_ms_fp =
            update_dual_coord(lambda.latency_ms_fp, g_lat, budget.latency_ms, step_num);
        lambda.energy_mj_fp =
            update_dual_coord(lambda.energy_mj_fp, g_eng, budget.energy_mj, step_num);
        lambda.privacy_exposure_bps_fp = update_dual_coord(
            lambda.privacy_exposure_bps_fp,
            g_prv,
            budget.privacy_exposure_bps,
            step_num,
        );
    }

    (best_dual_u64.map(|d| d.max(primal_voi)), best_lambda)
}

fn checked_price_of(lambda: &ShadowPriceTable, cost: ProbeCost) -> Option<u128> {
    let t = lambda.tokens_fp.checked_mul(u128::from(cost.tokens))?;
    let l = lambda
        .latency_ms_fp
        .checked_mul(u128::from(cost.latency_ms))?;
    let e = lambda
        .energy_mj_fp
        .checked_mul(u128::from(cost.energy_mj))?;
    let p = lambda
        .privacy_exposure_bps_fp
        .checked_mul(u128::from(cost.privacy_exposure_bps))?;
    t.checked_add(l)?.checked_add(e)?.checked_add(p)
}

fn eval_exact_1d_dual(
    admissible: &[&CandidateProbe],
    singletons: &[u64],
    part_caps: &BTreeMap<&str, usize>,
    lam_num: u128,
    lam_den: u128,
    axis_budget: u64,
    get_dim: fn(ProbeCost) -> u64,
) -> Option<u64> {
    if lam_den == 0 {
        return None;
    }
    let mut by_part: BTreeMap<&str, Vec<(u128, usize)>> = BTreeMap::new();
    for (i, &p) in admissible.iter().enumerate() {
        let val_scaled = u128::from(singletons[i]).checked_mul(lam_den)?;
        let cost_scaled = lam_num.checked_mul(u128::from(get_dim(p.cost)))?;
        if val_scaled > cost_scaled {
            by_part
                .entry(p.partition_id.as_str())
                .or_default()
                .push((val_scaled - cost_scaled, i));
        }
    }
    let mut sum_reduced: u128 = 0;
    for (part, mut items) in by_part {
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let cap = part_caps.get(part).copied().unwrap_or(0);
        for (red, _) in items.into_iter().take(cap) {
            sum_reduced = sum_reduced.checked_add(red)?;
        }
    }
    let budget_scaled = lam_num.checked_mul(u128::from(axis_budget))?;
    let total_scaled = sum_reduced.checked_add(budget_scaled)?;
    u64::try_from(total_scaled.div_ceil(lam_den)).ok()
}

fn update_dual_coord(cur: u128, grad: i128, budget_dim: u64, step_fp: i128) -> u128 {
    let denom = i128::from(budget_dim.max(1));
    let delta = (step_fp.saturating_mul(grad)) / denom;
    let next = (cur as i128).saturating_add(delta);
    if next <= 0 {
        0
    } else {
        (next as u128).min(FP_SCALE * 1_000_000)
    }
}

fn compute_curvature_fp(admissible: &[&CandidateProbe]) -> u64 {
    if admissible.is_empty() {
        return 0;
    }
    let full = evaluate_voi(admissible);
    let mut min_ratio_fp = FP_SCALE;
    for (i, &p) in admissible.iter().enumerate() {
        let single = evaluate_voi(&[p]);
        if single == 0 {
            continue;
        }
        let without: Vec<&CandidateProbe> = admissible
            .iter()
            .enumerate()
            .filter_map(|(j, &q)| (j != i).then_some(q))
            .collect();
        let marg = full.saturating_sub(evaluate_voi(&without));
        let ratio_fp = (u128::from(marg) * FP_SCALE) / u128::from(single);
        if ratio_fp < min_ratio_fp {
            min_ratio_fp = ratio_fp;
        }
    }
    FP_SCALE.saturating_sub(min_ratio_fp) as u64
}

fn compute_flip_sensitivity(
    admissible: &[&CandidateProbe],
    selected: &[&CandidateProbe],
    shadow: &ShadowPriceTable,
) -> String {
    let Some(top) = selected.first() else {
        return "No probe admitted under current budget/clamps; raise tightest shadow-priced budget dimension."
            .to_owned();
    };
    let sel_ids: BTreeSet<&str> = selected.iter().map(|p| p.probe_id.as_str()).collect();
    let runner_up = admissible
        .iter()
        .find(|p| !sel_ids.contains(p.probe_id.as_str()));
    match runner_up {
        Some(alt) => format!(
            "Top probe `{}` (tokens={}) flips to `{}` (tokens={}) if token shadow price rises above {}e-6 or `{}` capability is revoked.",
            top.probe_id,
            top.cost.tokens,
            alt.probe_id,
            alt.cost.tokens,
            shadow.tokens_fp,
            top.probe_id
        ),
        None => format!(
            "All {} admissible probes selected; revoking `{}` capability removes it from matroid.",
            selected.len(),
            top.probe_id
        ),
    }
}

fn ratio_pair(gain: u64, cost: ProbeCost, budget: ProbeCost) -> (u128, u128) {
    // Normalized multidimensional cost weight in [1, 4*FP_SCALE].
    let mut norm_cost: u128 = 0;
    if budget.tokens > 0 {
        norm_cost += (u128::from(cost.tokens) * FP_SCALE) / u128::from(budget.tokens);
    }
    if budget.latency_ms > 0 {
        norm_cost += (u128::from(cost.latency_ms) * FP_SCALE) / u128::from(budget.latency_ms);
    }
    if budget.energy_mj > 0 {
        norm_cost += (u128::from(cost.energy_mj) * FP_SCALE) / u128::from(budget.energy_mj);
    }
    if budget.privacy_exposure_bps > 0 {
        norm_cost += (u128::from(cost.privacy_exposure_bps) * FP_SCALE)
            / u128::from(budget.privacy_exposure_bps);
    }
    (u128::from(gain) * FP_SCALE, norm_cost.max(1))
}

fn ratio_key(gain: u64, cost: ProbeCost, budget: ProbeCost) -> u128 {
    let (n, d) = ratio_pair(gain, cost, budget);
    n / d
}

#[allow(clippy::too_many_arguments)]
fn finalize_cert(
    selected_probe_ids: Vec<String>,
    trace: Vec<GreedyTraceStep>,
    input_probe_count: usize,
    admissible_probe_count: usize,
    primal_voi: u64,
    dual_upper_bound: Option<u64>,
    dual_gap_unknown: bool,
    knapsack_active: bool,
    curvature_fp: u64,
    shadow_prices: ShadowPriceTable,
    total_cost: ProbeCost,
    clamped_probe_count: usize,
    lazy_evaluations: usize,
    stop_reason: VoiStopReason,
    flip_sensitivity: String,
) -> VoiSelectionCertificate {
    let duality_gap = dual_upper_bound.map(|d| d.saturating_sub(primal_voi));
    // Sound approximation certificate in basis points:
    // - When a knapsack constraint is active across admissible probes, the pure-matroid
    //   1 / (1 + c_f) formula does NOT hold (even modular 0-1 knapsack is not 100% optimal under
    //   greedy!). Certify strictly by the provably sound weak-duality ratio floor(primal / dual).
    // - When no knapsack constraint binds (pure partition matroid), both 1 / (1 + c_f) and the
    //   weak-duality ratio are mathematically valid, so we report their maximum.
    let approx_guarantee_bps = if dual_gap_unknown {
        0
    } else {
        let dual_cert_bps = match dual_upper_bound {
            Some(0) => 10_000,
            Some(dual) => {
                ((u128::from(primal_voi) * 10_000u128) / u128::from(dual.max(primal_voi)))
                    .min(10_000) as u16
            }
            None => 0,
        };
        if knapsack_active {
            dual_cert_bps
        } else {
            let denom = FP_SCALE + u128::from(curvature_fp);
            let matroid_bps = ((10_000u128 * FP_SCALE) / denom).clamp(5_000, 10_000) as u16;
            matroid_bps.max(dual_cert_bps)
        }
    };

    let mut enc = CanonicalEncoder::new();
    enc.text("fss.voi_selection_certificate.v1");
    enc.u64(input_probe_count as u64);
    enc.u64(MAX_VOI_PROBES as u64);
    enc.u64(admissible_probe_count as u64);
    enc.u64(selected_probe_ids.len() as u64);
    for id in &selected_probe_ids {
        enc.text(id);
    }
    enc.u64(primal_voi);
    enc.bool(dual_gap_unknown);
    enc.u64(dual_upper_bound.unwrap_or(0));
    enc.u64(curvature_fp);
    enc.text(stop_reason.as_str());
    let certificate_digest = ContentDigest::sha256(&enc.finish());

    VoiSelectionCertificate {
        selected_probe_ids,
        trace,
        input_probe_count,
        input_probe_limit: MAX_VOI_PROBES,
        admissible_probe_count,
        primal_voi,
        dual_upper_bound,
        duality_gap,
        dual_gap_unknown,
        curvature_fp,
        approx_guarantee_bps,
        shadow_prices,
        total_cost,
        clamped_probe_count,
        lazy_evaluations,
        stop_reason,
        flip_sensitivity,
        grants_effect_authority: false,
        certificate_digest,
    }
}

/// Exact brute-force optimum oracle over small ground sets (`|V| <= 16`) for unit/proof verification.
#[must_use]
pub fn brute_force_optimal_voi(
    candidates: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    granted_capabilities: &BTreeSet<String>,
) -> u64 {
    let part_caps: BTreeMap<&str, usize> = partitions
        .iter()
        .map(|p| (p.partition_id.as_str(), p.max_probes))
        .collect();
    let admissible: Vec<&CandidateProbe> = candidates
        .iter()
        .take(16)
        .filter(|p| {
            !p.safety_clamped
                && p.required_capabilities
                    .iter()
                    .all(|cap| granted_capabilities.contains(cap))
                && part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0) > 0
        })
        .collect();

    let n = admissible.len();
    let mut best = 0u64;
    for mask in 0u32..(1u32 << n) {
        let mut subset = Vec::new();
        let mut used_cost = ProbeCost::default();
        let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
        let mut ok = true;
        for (i, &p) in admissible.iter().enumerate() {
            if (mask & (1u32 << i)) != 0 {
                let c = part_used.entry(p.partition_id.as_str()).or_insert(0);
                *c += 1;
                let cap = part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0);
                if *c > cap {
                    ok = false;
                    break;
                }
                used_cost = used_cost.add(p.cost);
                if !used_cost.fits_within(budget) {
                    ok = false;
                    break;
                }
                subset.push(p);
            }
        }
        if ok {
            best = best.max(evaluate_voi(&subset));
        }
    }
    best
}
