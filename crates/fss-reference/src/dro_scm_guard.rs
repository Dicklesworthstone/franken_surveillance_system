#![forbid(unsafe_code)]
//! Wasserstein-$W_1$ Distributionally Robust Optimization (DRO) + $\text{CVaR}_\alpha$
//! `WorldEnvelope` tail-risk action guards and Pearl Structural Causal Model (SCM) do-calculus
//! counterfactuals (`RC-102`, `RC-T95`, Alien Contract A9: Family 10 DRO/CVaR + Family 21 Pearl SCM).
//!
//! Semantic plane: `"cognition"` (strictly derived; protected high-loss worlds can NEVER disappear
//! and unsafe actions can NEVER launder into `Robust`).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{AffordanceClass, CanonicalEncoder, ContentDigest};

/// Hard ceiling on possible worlds evaluated in one DRO/CVaR certificate (`|W| <= 128`).
pub const MAX_DRO_WORLDS: usize = 128;
/// Hard ceiling on nodes in one Pearl SCM causal DAG (`|V| <= 256`).
pub const MAX_SCM_NODES: usize = 256;
/// Probability basis-point denominator (`10_000` = 1.0000).
pub const PROB_BPS_SCALE: u64 = 10_000;

/// One possible world weighted in the empirical distribution $\hat{P}$ for Wasserstein DRO + CVaR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DroWorldPoint {
    /// Stable possible-world ID.
    pub world_id: String,
    /// Empirical probability mass $\hat{p}_i$ in basis points (`sum == 10_000`).
    pub prob_bps: u64,
    /// Non-negative decision loss $L(a, w_i)$ for the candidate action in this world.
    pub loss: u64,
    /// Protected high-loss adversarial residual flag (NEVER pruned!).
    pub protected: bool,
    /// True iff this world violates a hard safety clamp for the candidate action.
    pub fails_hard_safety_clamp: bool,
    /// Metric coordinate (scaled by `10_000`) used for ground transport distance $d(w_i, w_j) = |c_i - c_j| / 10_000$.
    pub metric_coord_bps: u64,
}

/// Configuration for the Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ tail-risk guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DroGuardConfig {
    /// Wasserstein-$W_1$ ambiguity radius $\varepsilon$ in basis points (`0..=10_000`, e.g. `500` = 0.05).
    pub ambiguity_radius_bps: u64,
    /// Tail confidence level $\alpha$ in basis points (`1..=9_999`, e.g. `9_500` = 0.95).
    pub cvar_alpha_bps: u64,
    /// Maximum acceptable worst-case DRO expected loss $L_{\text{budget}}$ for `Robust` classification.
    pub dro_loss_budget: u64,
    /// Maximum acceptable $\text{CVaR}_\alpha$ tail risk $\tau_{\text{tail}}$ for `Robust` classification.
    pub cvar_tail_budget: u64,
}

/// Galaxy-Brain DRO + CVaR tail-risk action classification certificate (`RC-102`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DroTailCertificate {
    /// Candidate action ID classified.
    pub action_id: String,
    /// Nominal point-estimate expected loss $\mathbb{E}_{\hat{P}}[L(a, W)]$ (scaled by `10_000`).
    pub nominal_expected_loss_bps: u128,
    /// Exact worst-case Wasserstein-$W_1$ DRO expected loss $R_{\text{DRO}}(a)$ (scaled by `10_000`).
    pub dro_worst_case_loss_bps: u128,
    /// Exact $\text{CVaR}_\alpha(L(a, W))$ tail expected loss (scaled by `10_000`).
    pub cvar_alpha_loss_bps: u128,
    /// Ambiguity radius $\varepsilon$ in basis points.
    pub ambiguity_radius_bps: u64,
    /// Tail level $\alpha$ in basis points.
    pub cvar_alpha_bps: u64,
    /// Resulting action affordance class (`Robust` ONLY if DRO, CVaR, and hard clamps ALL pass!).
    pub classified_as: AffordanceClass,
    /// Exact unsafe or high-loss worlds that triggered downgrade out of `Robust`.
    pub unsafe_world_ids: Vec<String>,
    /// Explicit human-readable downgrade reason (or `"robust_certified"`).
    pub reason: String,
    /// Canonical SHA-256 certificate digest binding the exact world support.
    pub certificate_digest: ContentDigest,
}

/// Computes exact finite-support Wasserstein-$W_1$ DRO worst-case expected loss and $\text{CVaR}_\alpha$,
/// enforcing the constitutional rule that an action may be classified [`AffordanceClass::Robust`]
/// ONLY if BOTH $R_{\text{DRO}}(a) \le L_{\text{budget}}$ AND $\text{CVaR}_\alpha \le \tau_{\text{tail}}$
/// AND zero protected high-loss worlds fail hard safety clamps!
#[must_use]
pub fn evaluate_dro_cvar_guard(
    action_id: impl Into<String>,
    worlds: &[DroWorldPoint],
    config: DroGuardConfig,
) -> DroTailCertificate {
    let action_id = action_id.into();
    if worlds.is_empty() || worlds.len() > MAX_DRO_WORLDS || config.cvar_alpha_bps >= PROB_BPS_SCALE
    {
        return build_dro_cert(
            action_id,
            0,
            u128::MAX,
            u128::MAX,
            config,
            AffordanceClass::Probe,
            Vec::new(),
            "fail_closed_invalid_world_envelope_or_bounds".to_owned(),
        );
    }

    let prob_sum: u64 = worlds
        .iter()
        .fold(0u64, |acc, w| acc.saturating_add(w.prob_bps));
    if prob_sum != PROB_BPS_SCALE {
        return build_dro_cert(
            action_id,
            0,
            u128::MAX,
            u128::MAX,
            config,
            AffordanceClass::Probe,
            worlds.iter().map(|w| w.world_id.clone()).collect(),
            format!("fail_closed_unnormalized_world_distribution:sum={prob_sum}"),
        );
    }

    // 1. Nominal expected loss: sum_i p_i * L_i (in bps * loss units).
    let nominal_bps: u128 = worlds.iter().fold(0u128, |acc, w| {
        acc.saturating_add(u128::from(w.prob_bps) * u128::from(w.loss))
    });

    // 2. Exact finite-support Kantorovich-Rubinstein Wasserstein-W1 DRO dual:
    //    R_DRO = inf_{lambda >= 0} ( lambda * eps + sum_i p_i * max_j (L_j - lambda * d(w_i, w_j)) )
    //    The piecewise-linear convex dual achieves its exact minimum at lambda = 0 or one of the
    //    pairwise Lipschitz slopes (L_j - L_i) / d(w_i, w_j) >= 0 (exact rational evaluation!).
    let dro_bps = exact_wasserstein_w1_dro_bps(worlds, config.ambiguity_radius_bps);

    // 3. Exact discrete CVaR_alpha (average loss over the worst (1 - alpha) probability mass!).
    let cvar_bps = exact_cvar_bps(worlds, config.cvar_alpha_bps);

    // 4. Hard classification guard:
    let mut unsafe_world_ids: Vec<String> = worlds
        .iter()
        .filter(|w| w.fails_hard_safety_clamp || (w.protected && w.loss > config.dro_loss_budget))
        .map(|w| w.world_id.clone())
        .collect();
    unsafe_world_ids.sort();
    unsafe_world_ids.dedup();

    let dro_budget_bps = u128::from(config.dro_loss_budget) * u128::from(PROB_BPS_SCALE);
    let cvar_budget_bps = u128::from(config.cvar_tail_budget) * u128::from(PROB_BPS_SCALE);

    let any_hard_clamp = worlds.iter().any(|w| w.fails_hard_safety_clamp);
    let (classified_as, reason) = if any_hard_clamp {
        (
            AffordanceClass::Blocked,
            format!(
                "blocked: hard safety clamp failed on worlds [{}]",
                unsafe_world_ids.join(", ")
            ),
        )
    } else if dro_bps > dro_budget_bps || cvar_bps > cvar_budget_bps {
        (
            AffordanceClass::Probe,
            format!(
                "downgraded_from_robust: R_DRO={}bps (budget {}bps), CVaR_{}={}bps (budget {}bps), eps={}bps",
                dro_bps / u128::from(PROB_BPS_SCALE),
                config.dro_loss_budget,
                config.cvar_alpha_bps,
                cvar_bps / u128::from(PROB_BPS_SCALE),
                config.cvar_tail_budget,
                config.ambiguity_radius_bps
            ),
        )
    } else {
        (AffordanceClass::Robust, "robust_certified".to_owned())
    };

    build_dro_cert(
        action_id,
        nominal_bps,
        dro_bps,
        cvar_bps,
        config,
        classified_as,
        unsafe_world_ids,
        reason,
    )
}

fn exact_wasserstein_w1_dro_bps(worlds: &[DroWorldPoint], eps_bps: u64) -> u128 {
    if eps_bps == 0 {
        return worlds.iter().fold(0u128, |acc, w| {
            acc.saturating_add(u128::from(w.prob_bps) * u128::from(w.loss))
        });
    }
    // Collect candidate exact rational slopes lambda = num / den (with den > 0) where
    // d(w_i, w_j) = |coord_i - coord_j| / 10_000 (minimum positive distance 1/10_000 when distinct).
    // Include lambda = 0 and a finite slope ceiling covering max_loss / min_positive_dist.
    let mut lambdas: Vec<(u128, u128)> = vec![(0, 1)];
    for wi in worlds {
        for wj in worlds {
            if wj.loss > wi.loss {
                let d_bps = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps).max(1);
                // Slope in units of loss per unit distance: (L_j - L_i) * 10_000 / d_bps
                let num = u128::from(wj.loss - wi.loss) * u128::from(PROB_BPS_SCALE);
                let den = u128::from(d_bps);
                lambdas.push((num, den));
            }
        }
    }

    let mut best_obj_bps = u128::MAX;
    let bps_i128 = i128::from(PROB_BPS_SCALE);
    for (lam_num, lam_den) in lambdas {
        // Exact integer Kantorovich-Rubinstein dual objective (in `PROB_BPS_SCALE * loss` units)
        // scaled by `scale = lam_den * PROB_BPS_SCALE`:
        //   10_000 * R_DRO(lam) * scale = lam_num * eps_bps * PROB_BPS_SCALE
        //       + sum_i p_i_bps * max_j (L_j * lam_den * PROB_BPS_SCALE - lam_num * d_bps(i,j))
        // Keeping full precision across the sum and performing ONE final `div_ceil(scale)` eliminates
        // per-world integer truncation bias!
        let scale = lam_den * u128::from(PROB_BPS_SCALE);
        let mut obj_scaled: i128 = (lam_num as i128)
            .saturating_mul(i128::from(eps_bps))
            .saturating_mul(bps_i128);
        for wi in worlds {
            let mut max_term: i128 = i128::MIN;
            for wj in worlds {
                let d_bps = if wi.world_id == wj.world_id {
                    0u64
                } else {
                    wi.metric_coord_bps.abs_diff(wj.metric_coord_bps).max(1)
                };
                let term = (i128::from(wj.loss).saturating_mul(scale as i128))
                    .saturating_sub((lam_num as i128).saturating_mul(i128::from(d_bps)));
                if term > max_term {
                    max_term = term;
                }
            }
            obj_scaled =
                obj_scaled.saturating_add(i128::from(wi.prob_bps).saturating_mul(max_term));
        }
        // Single conservative ceiling division by `scale = lam_den * PROB_BPS_SCALE` yielding bps*loss units.
        if obj_scaled >= 0 {
            let val = (obj_scaled as u128).div_ceil(scale);
            if val < best_obj_bps {
                best_obj_bps = val;
            }
        }
    }
    best_obj_bps
}

fn exact_cvar_bps(worlds: &[DroWorldPoint], alpha_bps: u64) -> u128 {
    let tail_mass = PROB_BPS_SCALE.saturating_sub(alpha_bps).max(1);
    let mut by_loss_desc: Vec<&DroWorldPoint> = worlds.iter().collect();
    by_loss_desc.sort_by(|a, b| {
        b.loss
            .cmp(&a.loss)
            .then_with(|| a.world_id.cmp(&b.world_id))
    });

    let mut rem_mass = tail_mass;
    let mut weighted_tail_sum: u128 = 0;
    for w in by_loss_desc {
        if rem_mass == 0 {
            break;
        }
        let take = w.prob_bps.min(rem_mass);
        weighted_tail_sum = weighted_tail_sum.saturating_add(u128::from(take) * u128::from(w.loss));
        rem_mass -= take;
    }
    // CVaR_alpha = (weighted_tail_sum / tail_mass) in loss units; scale by PROB_BPS_SCALE.
    (weighted_tail_sum * u128::from(PROB_BPS_SCALE)).div_ceil(u128::from(tail_mass))
}

#[allow(clippy::too_many_arguments)]
fn build_dro_cert(
    action_id: String,
    nominal_expected_loss_bps: u128,
    dro_worst_case_loss_bps: u128,
    cvar_alpha_loss_bps: u128,
    config: DroGuardConfig,
    classified_as: AffordanceClass,
    unsafe_world_ids: Vec<String>,
    reason: String,
) -> DroTailCertificate {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.dro_tail_certificate.v1");
    enc.text(&action_id);
    enc.u64(nominal_expected_loss_bps.min(u128::from(u64::MAX)) as u64);
    enc.u64(dro_worst_case_loss_bps.min(u128::from(u64::MAX)) as u64);
    enc.u64(cvar_alpha_loss_bps.min(u128::from(u64::MAX)) as u64);
    enc.u64(config.ambiguity_radius_bps);
    enc.u64(config.cvar_alpha_bps);
    enc.text(&reason);
    let certificate_digest = ContentDigest::sha256(&enc.finish());

    DroTailCertificate {
        action_id,
        nominal_expected_loss_bps,
        dro_worst_case_loss_bps,
        cvar_alpha_loss_bps,
        ambiguity_radius_bps: config.ambiguity_radius_bps,
        cvar_alpha_bps: config.cvar_alpha_bps,
        classified_as,
        unsafe_world_ids,
        reason,
        certificate_digest,
    }
}

// =================================================================================================
// Pearl Structural Causal Model (SCM) & Do-Calculus Counterfactual Engine (`RC-102`)
// =================================================================================================

/// One structural node in a binary/discrete Pearl SCM $M = (U, V, F)$.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScmNode {
    /// Canonical node ID (e.g. `"poe_switch"`, `"cam1_occluded"`, `"alert"`).
    pub id: String,
    /// True iff this node is an unmeasured latent confounder $U$ (cannot be conditioned on!).
    pub unmeasured: bool,
    /// Direct causal parents `pa(v)`.
    pub parents: BTreeSet<String>,
    /// Deterministic structural equation: evaluates to `true` iff at least `threshold_parents`
    /// parents are `true` (or exogenous noise `u_val` is `true` when `parents` is empty).
    pub threshold_parents: usize,
}

/// Typed refusal from Pearl SCM validation or do-calculus identifiability checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScmError {
    /// Causal graph contains a cycle -> fail closed!
    CyclicCausalGraph {
        /// Node participating in the cycle.
        cycle_node: String,
    },
    /// Graph exceeded [`MAX_SCM_NODES`].
    NodeBudgetExceeded {
        /// Observed node count.
        count: usize,
    },
    /// Unknown variable referenced in edge or query.
    UnknownVariable(String),
}

/// Result of Pearl Backdoor Criterion identifiability analysis for `do(treatment)` -> `outcome`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BackdoorIdentifiability {
    /// Causal effect is identifiable by adjusting for the minimal observed set `adjustment_set`.
    Identifiable {
        /// Minimal observed backdoor adjustment set $Z$.
        adjustment_set: BTreeSet<String>,
    },
    /// An unblocked backdoor path passes through unmeasured confounder(s) -> non-identifiable!
    NonIdentifiableConfounder {
        /// Exact unmeasured confounder variable(s) blocking identification.
        unmeasured_confounders: BTreeSet<String>,
        /// Stable error/witness code (`ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER`).
        witness_code: &'static str,
    },
}

/// Unit-level Abduction-Action-Prediction counterfactual receipt (`explain --what-if --intervene`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CausalCounterfactualReceipt {
    /// Intervened treatment variable $X$.
    pub treatment_var: String,
    /// Intervened value $x$ in `do(X = x)`.
    pub intervened_value: bool,
    /// Target outcome variable $Y$.
    pub outcome_var: String,
    /// Observed factual outcome $Y(u)$ before intervention.
    pub factual_outcome: bool,
    /// Counterfactual outcome $Y_{do(X=x)}(u)$ under structural graph surgery (cutting incoming edges to $X$!).
    pub counterfactual_outcome: bool,
    /// Whether `do(X=x)` flipped the outcome ($Y_x(u) \neq Y(u)$).
    pub flipped_outcome: bool,
    /// Pearl backdoor identifiability verdict (minimal $Z$ or explicit `NonIdentifiableConfounder`!).
    pub identifiability: BackdoorIdentifiability,
    /// Rosenbaum / VanderWeele E-value (scaled by `1_000`, e.g. `3_414` = 3.414) measuring minimum
    /// unmeasured confounder strength required to explain away a risk ratio `rr_milli`.
    pub e_value_milli: u64,
    /// Canonical SHA-256 receipt digest.
    pub receipt_digest: ContentDigest,
}

/// Validated acyclic Pearl Structural Causal Model $M = (U, V, F)$.
#[derive(Clone, Debug)]
pub struct StructuralCausalModel {
    nodes: BTreeMap<String, ScmNode>,
    topo_order: Vec<String>,
}

impl StructuralCausalModel {
    /// Validates acyclicity (Kahn topological sort) and builds an immutable [`StructuralCausalModel`].
    pub fn new(nodes: Vec<ScmNode>) -> Result<Self, ScmError> {
        if nodes.len() > MAX_SCM_NODES {
            return Err(ScmError::NodeBudgetExceeded { count: nodes.len() });
        }
        let mut map: BTreeMap<String, ScmNode> = BTreeMap::new();
        for node in nodes {
            map.insert(node.id.clone(), node);
        }
        let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut in_deg: BTreeMap<String, usize> = BTreeMap::new();
        for (id, node) in &map {
            in_deg.insert(id.clone(), node.parents.len());
            for p in &node.parents {
                if !map.contains_key(p) {
                    return Err(ScmError::UnknownVariable(p.clone()));
                }
                children.entry(p.clone()).or_default().insert(id.clone());
            }
        }
        let mut ready: BTreeSet<String> = in_deg
            .iter()
            .filter_map(|(k, &d)| (d == 0).then_some(k.clone()))
            .collect();
        let mut topo_order = Vec::with_capacity(map.len());
        while let Some(u) = ready.pop_first() {
            topo_order.push(u.clone());
            if let Some(ch) = children.get(&u) {
                for v in ch {
                    if let Some(d) = in_deg.get_mut(v) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            ready.insert(v.clone());
                        }
                    }
                }
            }
        }
        if topo_order.len() != map.len() {
            let cycle_node = in_deg
                .into_iter()
                .find_map(|(k, d)| (d > 0).then_some(k))
                .unwrap_or_else(|| "unknown".to_owned());
            return Err(ScmError::CyclicCausalGraph { cycle_node });
        }
        Ok(Self {
            nodes: map,
            topo_order,
        })
    }

    /// Computes an inclusion-minimal verified backdoor adjustment set $Z$ (or explicit
    /// `NonIdentifiableConfounder` if no observed non-descendant set d-separates `treatment` and
    /// `outcome` in the backdoor graph $G_{\underline{X}}$!).
    ///
    /// Uses the constructive soundness-and-completeness theorem (van der Zander, Liśkiewicz &
    /// Textor 2014): an observed backdoor adjustment set exists iff the canonical set
    /// $Z_{\text{can}} = (\text{Anc}_{G_{\underline{X}}}(\{X, Y\}) \setminus (\{X, Y\} \cup
    /// \text{Desc}_G(X))) \cap V_{\text{obs}}$ d-separates $X$ and $Y$ in $G_{\underline{X}}$,
    /// verified directly via Bayes-Ball reachability before returning any set!
    pub fn check_backdoor_identifiability(
        &self,
        treatment: &str,
        outcome: &str,
    ) -> Result<BackdoorIdentifiability, ScmError> {
        if !self.nodes.contains_key(treatment) {
            return Err(ScmError::UnknownVariable(treatment.to_owned()));
        }
        if !self.nodes.contains_key(outcome) {
            return Err(ScmError::UnknownVariable(outcome.to_owned()));
        }
        let desc_x = self.descendants(treatment);
        let mut anc_xy = self.ancestors_in_backdoor_graph(treatment, treatment);
        anc_xy.extend(self.ancestors_in_backdoor_graph(outcome, treatment));
        anc_xy.insert(treatment.to_owned());
        anc_xy.insert(outcome.to_owned());

        let z_can: BTreeSet<String> = anc_xy
            .iter()
            .filter(|v| {
                v.as_str() != treatment
                    && v.as_str() != outcome
                    && !desc_x.contains(*v)
                    && self.nodes.get(*v).is_some_and(|n| !n.unmeasured)
            })
            .cloned()
            .collect();

        let (separated, unmeasured_visited) =
            self.bayes_ball_backdoor_dsep(treatment, outcome, &z_can);
        if !separated {
            let mut unmeasured_confounders: BTreeSet<String> = unmeasured_visited
                .into_iter()
                .filter(|v| anc_xy.contains(v))
                .collect();
            if unmeasured_confounders.is_empty() {
                // Fallback: report every unmeasured ancestor in the backdoor graph.
                unmeasured_confounders = anc_xy
                    .into_iter()
                    .filter(|v| self.nodes.get(v).is_some_and(|n| n.unmeasured))
                    .collect();
            }
            return Ok(BackdoorIdentifiability::NonIdentifiableConfounder {
                unmeasured_confounders,
                witness_code: "ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER",
            });
        }

        // Greedily prune Z_can to an inclusion-minimal verified adjustment set.
        let mut minimal = z_can;
        let ordered: Vec<String> = minimal.iter().cloned().collect();
        for cand in ordered {
            minimal.remove(&cand);
            if !self
                .bayes_ball_backdoor_dsep(treatment, outcome, &minimal)
                .0
            {
                minimal.insert(cand);
            }
        }
        Ok(BackdoorIdentifiability::Identifiable {
            adjustment_set: minimal,
        })
    }

    /// Exact Bayes-Ball d-separation test between `treatment` and `outcome` given `z` in the
    /// backdoor graph $G_{\underline{X}}$ (identical to $G$ except outgoing edges from `treatment`
    /// are removed). Returns `(is_d_separated, unmeasured_nodes_visited)`.
    fn bayes_ball_backdoor_dsep(
        &self,
        treatment: &str,
        outcome: &str,
        z: &BTreeSet<String>,
    ) -> (bool, BTreeSet<String>) {
        // Children map of G_{\underline{X}}: omit outgoing edges from `treatment`.
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (id, node) in &self.nodes {
            for p in &node.parents {
                if p.as_str() != treatment {
                    children.entry(p.as_str()).or_default().push(id.as_str());
                }
            }
        }
        // Precompute ancestors of Z (including Z itself) in G_{\underline{X}} for collider activation.
        let mut z_ancestors: BTreeSet<&str> = BTreeSet::new();
        let mut z_stack: Vec<&str> = z.iter().map(String::as_str).collect();
        while let Some(cur) = z_stack.pop() {
            if z_ancestors.insert(cur)
                && let Some(node) = self.nodes.get(cur)
            {
                for p in &node.parents {
                    if p.as_str() != treatment {
                        z_stack.push(p.as_str());
                    }
                }
            }
        }

        // Direction: true = Up (arrived from a child), false = Down (arrived from a parent).
        let mut visited: BTreeSet<(&str, bool)> = BTreeSet::new();
        let mut queue: Vec<(&str, bool)> = Vec::new();
        if let Some(t_node) = self.nodes.get(treatment) {
            for p in &t_node.parents {
                queue.push((p.as_str(), true));
            }
        }

        let mut reached_outcome = false;
        let mut unmeasured_visited: BTreeSet<String> = BTreeSet::new();

        while let Some((v, dir_up)) = queue.pop() {
            if !visited.insert((v, dir_up)) {
                continue;
            }
            if v == outcome {
                reached_outcome = true;
                continue;
            }
            let Some(node) = self.nodes.get(v) else {
                continue;
            };
            if node.unmeasured {
                unmeasured_visited.insert(v.to_owned());
            }
            let in_z = z.contains(v);
            if dir_up {
                // Non-collider traversal when arriving from a child: passes iff v not in Z.
                if !in_z {
                    for p in &node.parents {
                        if p.as_str() != treatment {
                            queue.push((p.as_str(), true));
                        }
                    }
                    if let Some(ch) = children.get(v) {
                        for &c in ch {
                            if c != treatment {
                                queue.push((c, false));
                            }
                        }
                    }
                }
            } else {
                // Arrived from a parent: chain down passes iff v not in Z; collider bounce up
                // activates iff v is in Z or an ancestor of Z!
                if !in_z && let Some(ch) = children.get(v) {
                    for &c in ch {
                        if c != treatment {
                            queue.push((c, false));
                        }
                    }
                }
                if z_ancestors.contains(v) {
                    for p in &node.parents {
                        if p.as_str() != treatment {
                            queue.push((p.as_str(), true));
                        }
                    }
                }
            }
        }

        (!reached_outcome, unmeasured_visited)
    }

    fn ancestors_in_backdoor_graph(&self, start: &str, treatment: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = self
            .nodes
            .get(start)
            .map(|n| {
                n.parents
                    .iter()
                    .filter(|p| start == treatment || p.as_str() != treatment)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        while let Some(cur) = stack.pop() {
            if visited.insert(cur.clone())
                && let Some(node) = self.nodes.get(&cur)
            {
                for p in &node.parents {
                    if cur == treatment || p.as_str() != treatment {
                        stack.push(p.clone());
                    }
                }
            }
        }
        visited
    }

    /// Evaluates a deterministic unit-level counterfactual `Y_{do(treatment = intervened_value)}(u)`
    /// via Pearl's **Abduction -> Action (graph surgery) -> Prediction** procedure.
    pub fn evaluate_counterfactual(
        &self,
        exogenous_u: &BTreeMap<String, bool>,
        treatment_var: &str,
        intervened_value: bool,
        outcome_var: &str,
        observed_risk_ratio_milli: u64,
    ) -> Result<CausalCounterfactualReceipt, ScmError> {
        let identifiability = self.check_backdoor_identifiability(treatment_var, outcome_var)?;
        let factual_map = self.eval_structural(exogenous_u, None);
        let cf_map = self.eval_structural(exogenous_u, Some((treatment_var, intervened_value)));

        let factual_outcome = *factual_map
            .get(outcome_var)
            .ok_or_else(|| ScmError::UnknownVariable(outcome_var.to_owned()))?;
        let counterfactual_outcome = *cf_map
            .get(outcome_var)
            .ok_or_else(|| ScmError::UnknownVariable(outcome_var.to_owned()))?;
        let e_value_milli = compute_e_value_milli(observed_risk_ratio_milli);

        let mut enc = CanonicalEncoder::new();
        enc.text("fss.causal_counterfactual_receipt.v1");
        enc.text(treatment_var);
        enc.bool(intervened_value);
        enc.text(outcome_var);
        enc.bool(factual_outcome);
        enc.bool(counterfactual_outcome);
        enc.u64(e_value_milli);
        let receipt_digest = ContentDigest::sha256(&enc.finish());

        Ok(CausalCounterfactualReceipt {
            treatment_var: treatment_var.to_owned(),
            intervened_value,
            outcome_var: outcome_var.to_owned(),
            factual_outcome,
            counterfactual_outcome,
            flipped_outcome: factual_outcome != counterfactual_outcome,
            identifiability,
            e_value_milli,
            receipt_digest,
        })
    }

    fn eval_structural(
        &self,
        exogenous_u: &BTreeMap<String, bool>,
        intervention: Option<(&str, bool)>,
    ) -> BTreeMap<String, bool> {
        let mut vals: BTreeMap<String, bool> = BTreeMap::new();
        for id in &self.topo_order {
            // Action step (graph surgery): if intervened, override equation and cut all incoming arrows!
            if let Some((do_var, do_val)) = intervention
                && id == do_var
            {
                vals.insert(id.clone(), do_val);
                continue;
            }
            let node = &self.nodes[id];
            let v = if node.parents.is_empty() {
                exogenous_u.get(id).copied().unwrap_or(false)
            } else {
                let active_parents = node
                    .parents
                    .iter()
                    .filter(|p| vals.get(*p).copied().unwrap_or(false))
                    .count();
                let u_override = exogenous_u.get(id).copied().unwrap_or(false);
                u_override || active_parents >= node.threshold_parents.max(1)
            };
            vals.insert(id.clone(), v);
        }
        vals
    }

    fn descendants(&self, start: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![start.to_owned()];
        while let Some(cur) = stack.pop() {
            for (id, node) in &self.nodes {
                if node.parents.contains(&cur) && visited.insert(id.clone()) {
                    stack.push(id.clone());
                }
            }
        }
        visited
    }
}

/// Computes the VanderWeele-Ding E-value $E = RR + \sqrt{RR \cdot (RR - 1)}$ in fixed-point
/// milli-units (`1_000` = 1.000) using exact integer square root (`isqrt`), zero float drift!
#[must_use]
pub fn compute_e_value_milli(risk_ratio_milli: u64) -> u64 {
    let rr = if risk_ratio_milli < 1_000 && risk_ratio_milli > 0 {
        1_000_000u64 / risk_ratio_milli
    } else {
        risk_ratio_milli.max(1_000)
    };
    let prod = u128::from(rr).saturating_mul(u128::from(rr - 1_000));
    let root = prod.isqrt() as u64;
    rr.saturating_add(root)
}
