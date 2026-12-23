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

/// One transfer entry in an independently verifiable finite-support Wasserstein-$W_1$ transport plan.
///
/// Probability mass moved from `from_world_id` to `to_world_id` is the exact reduced rational
/// `mass_bps_num / mass_bps_den` in basis points (`10_000` = 1.0000 total probability mass).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DroTransportTransfer {
    /// Origin world ID in the empirical distribution $\hat{P}$.
    pub from_world_id: String,
    /// Destination world ID in the worst-case distribution $Q^*$.
    pub to_world_id: String,
    /// Exact numerator of transported probability mass (in basis-point units).
    pub mass_bps_num: u128,
    /// Exact positive denominator of transported probability mass (`gcd(num, den) == 1`).
    pub mass_bps_den: u128,
    /// Exact ground metric distance $|c_{\text{from}} - c_{\text{to}}|$ in basis-point units.
    pub distance_bps: u64,
}

/// Galaxy-Brain DRO + CVaR tail-risk action classification certificate (`RC-102`, `RC-107`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DroTailCertificate {
    /// Candidate action ID classified.
    pub action_id: String,
    /// Nominal point-estimate expected loss $\mathbb{E}_{\hat{P}}[L(a, W)]$ (scaled by `10_000`).
    pub nominal_expected_loss_bps: u128,
    /// Conservative ceiling of worst-case Wasserstein-$W_1$ DRO expected loss $R_{\text{DRO}}(a)$ (scaled by `10_000`).
    pub dro_worst_case_loss_bps: u128,
    /// Exact floor of worst-case Wasserstein-$W_1$ DRO expected loss (scaled by `10_000`).
    pub dro_worst_case_loss_floor_bps: u128,
    /// Exact reduced rational numerator of $10{,}000 \cdot R_{\text{DRO}}(a)$ (`num / den`).
    pub dro_worst_case_loss_num: u128,
    /// Exact reduced positive denominator of $10{,}000 \cdot R_{\text{DRO}}(a)$ (`0` when unresolved/failed).
    pub dro_worst_case_loss_den: u128,
    /// Exact reduced rational numerator of optimal Kantorovich-Rubinstein dual price $\lambda^*$ (loss per unit distance).
    pub dual_price_num: u128,
    /// Exact reduced positive denominator of optimal dual price $\lambda^*$ (`0` when unresolved/failed).
    pub dual_price_den: u128,
    /// Independently verifiable feasible primal transport plan achieving $R_{\text{DRO}}(a)$.
    pub transport_plan: Vec<DroTransportTransfer>,
    /// True iff primal transport plan feasibility AND exact primal == dual equality were certified.
    pub primal_dual_certified: bool,
    /// Exact $\text{CVaR}_\alpha(L(a, W))$ tail expected loss (conservative ceiling, scaled by `10_000`).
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
    /// Number of worlds supplied to the guard (`<= MAX_DRO_WORLDS` when certified).
    pub candidate_count: usize,
    /// Deterministic count of exact slope/dual comparisons executed during solving.
    pub comparison_count: u64,
    /// Peak temporary working-set bytes allocated by the DRO hull/plan solver.
    pub peak_temp_bytes: usize,
    /// Canonical SHA-256 certificate digest binding the exact world support, plan, and dual witness.
    pub certificate_digest: ContentDigest,
}

fn collect_unsafe_worlds(worlds: &[DroWorldPoint], dro_loss_budget: u64) -> (Vec<String>, bool) {
    let mut unsafe_world_ids: Vec<String> = worlds
        .iter()
        .filter(|w| w.fails_hard_safety_clamp || (w.protected && w.loss > dro_loss_budget))
        .map(|w| w.world_id.clone())
        .collect();
    unsafe_world_ids.sort();
    unsafe_world_ids.dedup();
    let any_hard_clamp = worlds.iter().any(|w| w.fails_hard_safety_clamp);
    (unsafe_world_ids, any_hard_clamp)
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
    let candidate_count = worlds.len();

    // Preserve hard-clamp & protected-world evidence on EVERY exit — including invalid configs!
    let (unsafe_world_ids, any_hard_clamp) = collect_unsafe_worlds(worlds, config.dro_loss_budget);
    let fail_closed_class = if any_hard_clamp {
        AffordanceClass::Blocked
    } else {
        AffordanceClass::Probe
    };

    if worlds.is_empty() {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            "ERR-DRO-INVALID-SUPPORT: empty world envelope".to_owned(),
            &[],
        );
    }

    if worlds.len() > MAX_DRO_WORLDS {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            format!(
                "ERR-DRO-SUPPORT-LIMIT: world count {} exceeds maximum {MAX_DRO_WORLDS}",
                worlds.len()
            ),
            &[],
        );
    }

    if config.ambiguity_radius_bps > PROB_BPS_SCALE {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            format!(
                "ERR-DRO-OUT-OF-DOMAIN: ambiguity_radius_bps={} exceeds maximum {PROB_BPS_SCALE}",
                config.ambiguity_radius_bps
            ),
            &[],
        );
    }

    if config.cvar_alpha_bps == 0 || config.cvar_alpha_bps >= PROB_BPS_SCALE {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            format!(
                "ERR-DRO-OUT-OF-DOMAIN: cvar_alpha_bps={} must lie in 1..{PROB_BPS_SCALE}",
                config.cvar_alpha_bps
            ),
            &[],
        );
    }

    // Reject empty or duplicate world IDs before canonicalizing.
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for w in worlds {
        if w.world_id.is_empty() || !seen_ids.insert(w.world_id.as_str()) {
            return build_dro_cert(
                action_id,
                0,
                ExactDroSolution::unresolved(candidate_count),
                u128::MAX,
                config,
                fail_closed_class,
                unsafe_world_ids,
                format!("fail_closed_invalid_or_duplicate_world_id:{}", w.world_id),
                &[],
            );
        }
    }

    // Canonicalize order by `world_id` so every permutation produces the exact same plan and digest.
    let mut ordered: Vec<&DroWorldPoint> = worlds.iter().collect();
    ordered.sort_by(|a, b| a.world_id.cmp(&b.world_id));

    let mut prob_sum: u64 = 0;
    for w in &ordered {
        let Some(next) = prob_sum.checked_add(w.prob_bps) else {
            return build_dro_cert(
                action_id,
                0,
                ExactDroSolution::unresolved(candidate_count),
                u128::MAX,
                config,
                fail_closed_class,
                unsafe_world_ids,
                "fail_closed_probability_overflow".to_owned(),
                &ordered,
            );
        };
        prob_sum = next;
    }
    if prob_sum != PROB_BPS_SCALE {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            format!("fail_closed_unnormalized_world_distribution:sum={prob_sum}"),
            &ordered,
        );
    }

    // 1. Nominal expected loss: sum_i p_i * L_i (checked u128, in bps * loss units).
    let Some(nominal_bps) = ordered.iter().try_fold(0u128, |acc, w| {
        let term = u128::from(w.prob_bps).checked_mul(u128::from(w.loss))?;
        acc.checked_add(term)
    }) else {
        return build_dro_cert(
            action_id,
            0,
            ExactDroSolution::unresolved(candidate_count),
            u128::MAX,
            config,
            fail_closed_class,
            unsafe_world_ids,
            "fail_closed_nominal_loss_overflow".to_owned(),
            &ordered,
        );
    };

    // 2. Exact finite-support Wasserstein-W1 DRO via per-origin upper concave hulls + strong duality.
    let dro_sol = match solve_exact_wasserstein_w1_dro(&ordered, config.ambiguity_radius_bps) {
        Ok(sol) => sol,
        Err(err_reason) => {
            return build_dro_cert(
                action_id,
                nominal_bps,
                ExactDroSolution::unresolved(candidate_count),
                u128::MAX,
                config,
                fail_closed_class,
                unsafe_world_ids,
                format!("fail_closed_dro_unresolved:{err_reason}"),
                &ordered,
            );
        }
    };

    // 3. Exact discrete CVaR_alpha (average loss over the worst (1 - alpha) probability mass!).
    let Some((cvar_num_weighted, tail_mass, cvar_bps)) =
        exact_cvar_rational(&ordered, config.cvar_alpha_bps)
    else {
        let cls = if any_hard_clamp {
            AffordanceClass::Blocked
        } else {
            AffordanceClass::Probe
        };
        return build_dro_cert(
            action_id,
            nominal_bps,
            dro_sol,
            u128::MAX,
            config,
            cls,
            unsafe_world_ids,
            "fail_closed_cvar_overflow".to_owned(),
            &ordered,
        );
    };

    // 4. Exact rational threshold comparison (ZERO rounding distortion at boundary equality!).
    let dro_budget_bps = u128::from(config.dro_loss_budget) * u128::from(PROB_BPS_SCALE);
    let dro_exceeds_budget = match dro_budget_bps.checked_mul(dro_sol.loss_den) {
        Some(rhs) => dro_sol.loss_num > rhs,
        None => true,
    };
    let cvar_exceeds_budget = match u128::from(config.cvar_tail_budget).checked_mul(tail_mass) {
        Some(rhs) => cvar_num_weighted > rhs,
        None => true,
    };

    let (classified_as, reason) = if any_hard_clamp {
        (
            AffordanceClass::Blocked,
            format!(
                "blocked: hard safety clamp failed on worlds [{}]",
                unsafe_world_ids.join(", ")
            ),
        )
    } else if dro_exceeds_budget || cvar_exceeds_budget {
        (
            AffordanceClass::Probe,
            format!(
                "downgraded_from_robust: R_DRO={}/{}bps (budget {}bps), CVaR_{}={}bps (budget {}bps), eps={}bps",
                dro_sol.loss_num,
                dro_sol.loss_den,
                dro_budget_bps,
                config.cvar_alpha_bps,
                cvar_bps,
                u128::from(config.cvar_tail_budget) * u128::from(PROB_BPS_SCALE),
                config.ambiguity_radius_bps
            ),
        )
    } else {
        (AffordanceClass::Robust, "robust_certified".to_owned())
    };

    build_dro_cert(
        action_id,
        nominal_bps,
        dro_sol,
        cvar_bps,
        config,
        classified_as,
        unsafe_world_ids,
        reason,
        &ordered,
    )
}

#[derive(Clone, Debug)]
struct ExactDroSolution {
    loss_num: u128,
    loss_den: u128,
    loss_ceil_bps: u128,
    loss_floor_bps: u128,
    dual_price_num: u128,
    dual_price_den: u128,
    transport_plan: Vec<DroTransportTransfer>,
    primal_dual_certified: bool,
    candidate_count: usize,
    comparison_count: u64,
    peak_temp_bytes: usize,
}

impl ExactDroSolution {
    fn unresolved(candidate_count: usize) -> Self {
        Self {
            loss_num: 0,
            loss_den: 0,
            loss_ceil_bps: u128::MAX,
            loss_floor_bps: u128::MAX,
            dual_price_num: 0,
            dual_price_den: 0,
            transport_plan: Vec::new(),
            primal_dual_certified: false,
            candidate_count,
            comparison_count: 0,
            peak_temp_bytes: 0,
        }
    }
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn reduce_rat(num: u128, den: u128) -> Result<(u128, u128), &'static str> {
    if den == 0 {
        return Err("zero_denominator");
    }
    if num == 0 {
        return Ok((0, 1));
    }
    let g = gcd_u128(num, den);
    Ok((num / g, den / g))
}

fn add_rat(a: (u128, u128), b: (u128, u128)) -> Result<(u128, u128), &'static str> {
    let g = gcd_u128(a.1, b.1);
    let a_den_g = a.1 / g;
    let b_den_g = b.1 / g;
    let den = a_den_g.checked_mul(b.1).ok_or("rational_den_overflow")?;
    let lhs = a.0.checked_mul(b_den_g).ok_or("rational_lhs_overflow")?;
    let rhs = b.0.checked_mul(a_den_g).ok_or("rational_rhs_overflow")?;
    let num = lhs.checked_add(rhs).ok_or("rational_sum_overflow")?;
    reduce_rat(num, den)
}

#[derive(Clone, Copy, Debug)]
struct HullVertex {
    dest_idx: usize,
    dist_bps: u64,
    loss: u64,
}

#[derive(Clone, Copy, Debug)]
struct HullEdge {
    origin_idx: usize,
    from_dest_idx: usize,
    to_dest_idx: usize,
    delta_dist: u64,
    delta_loss: u64,
    full_cost_bps2: u128,
}

/// Exact upper-concave-hull + greedy fractional transport solver for finite Wasserstein-$W_1$ DRO.
///
/// Constructs both a feasible primal transport plan $T$ and an optimal dual price $\lambda^*$
/// in exact `u128`/`i128` rational arithmetic and verifies:
/// 1. Row probability conservation $\sum_j T_{ij} = p_i$ for every origin $i$;
/// 2. Transport cost feasibility $\sum_{i,j} T_{ij} d(i, j) \le \varepsilon$;
/// 3. Exact strong duality $\text{Primal}(T) \equiv \text{Dual}(\lambda^*)$.
fn solve_exact_wasserstein_w1_dro(
    ordered: &[&DroWorldPoint],
    eps_bps: u64,
) -> Result<ExactDroSolution, &'static str> {
    let n = ordered.len();
    let budget_bps2 = u128::from(eps_bps)
        .checked_mul(u128::from(PROB_BPS_SCALE))
        .ok_or("budget_overflow")?;

    // Per-origin initial destination (best loss at distance 0) and upper concave hull edges.
    let mut origin_dest: Vec<usize> = vec![0; n];
    let mut all_edges: Vec<HullEdge> = Vec::new();
    let mut max_edge_slope: Option<(u128, u128)> = None;
    let mut comparison_count: u64 = 0;
    let mut peak_temp_bytes: usize = n * std::mem::size_of::<usize>();

    for (i, wi) in ordered.iter().enumerate() {
        // Group destinations by exact distance |c_i - c_j|; keep max loss at each distance
        // (canonical tie-break by smallest world_id, already guaranteed by `ordered` order!).
        let mut by_dist: BTreeMap<u64, HullVertex> = BTreeMap::new();
        for (j, wj) in ordered.iter().enumerate() {
            comparison_count = comparison_count.saturating_add(1);
            let d = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
            by_dist
                .entry(d)
                .and_modify(|cur| {
                    if wj.loss > cur.loss {
                        *cur = HullVertex {
                            dest_idx: j,
                            dist_bps: d,
                            loss: wj.loss,
                        };
                    }
                })
                .or_insert(HullVertex {
                    dest_idx: j,
                    dist_bps: d,
                    loss: wj.loss,
                });
        }

        let Some(&base) = by_dist.get(&0) else {
            return Err("missing_zero_distance_origin");
        };
        origin_dest[i] = base.dest_idx;
        if wi.prob_bps == 0 {
            continue;
        }

        // Build strictly increasing upper concave hull starting at (0, base.loss).
        let mut hull: Vec<HullVertex> = vec![base];
        for (&d, &cand) in &by_dist {
            if d == 0 {
                continue;
            }
            comparison_count = comparison_count.saturating_add(1);
            if cand.loss <= hull[hull.len() - 1].loss {
                continue;
            }
            while hull.len() >= 2 {
                comparison_count = comparison_count.saturating_add(1);
                let a = hull[hull.len() - 2];
                let b = hull[hull.len() - 1];
                // Pop b if slope(a->b) <= slope(b->cand), i.e. (Lb-La)*(dc-db) <= (Lc-Lb)*(db-da).
                let lhs = u128::from(b.loss - a.loss) * u128::from(cand.dist_bps - b.dist_bps);
                let rhs = u128::from(cand.loss - b.loss) * u128::from(b.dist_bps - a.dist_bps);
                if lhs <= rhs {
                    hull.pop();
                } else {
                    break;
                }
            }
            hull.push(cand);
        }

        let cur_temp_bytes = origin_dest.len() * std::mem::size_of::<usize>()
            + by_dist.len() * (std::mem::size_of::<u64>() + std::mem::size_of::<HullVertex>())
            + hull.len() * std::mem::size_of::<HullVertex>()
            + all_edges.len() * std::mem::size_of::<HullEdge>();
        peak_temp_bytes = peak_temp_bytes.max(cur_temp_bytes);

        for seg in hull.windows(2) {
            let u = seg[0];
            let v = seg[1];
            let delta_dist = v.dist_bps - u.dist_bps;
            let delta_loss = v.loss - u.loss;
            let full_cost_bps2 = u128::from(wi.prob_bps)
                .checked_mul(u128::from(delta_dist))
                .ok_or("edge_cost_overflow")?;
            let slope = (u128::from(delta_loss), u128::from(delta_dist));
            if max_edge_slope.is_none_or(|(mn, md)| slope.0 * md > mn * slope.1) {
                max_edge_slope = Some(slope);
            }
            all_edges.push(HullEdge {
                origin_idx: i,
                from_dest_idx: u.dest_idx,
                to_dest_idx: v.dest_idx,
                delta_dist,
                delta_loss,
                full_cost_bps2,
            });
        }
    }

    // Sort all hull edges descending by exact slope (delta_loss / delta_dist).
    // Equal-slope edges preserve canonical origin/destination order.
    all_edges.sort_by(|a, b| {
        comparison_count = comparison_count.saturating_add(1);
        let lhs = u128::from(b.delta_loss) * u128::from(a.delta_dist);
        let rhs = u128::from(a.delta_loss) * u128::from(b.delta_dist);
        lhs.cmp(&rhs)
            .then_with(|| a.origin_idx.cmp(&b.origin_idx))
            .then_with(|| a.from_dest_idx.cmp(&b.from_dest_idx))
            .then_with(|| a.to_dest_idx.cmp(&b.to_dest_idx))
    });

    // Greedy primal fill over decreasing slopes (fractional cut allowed on the final active edge).
    let mut rem_budget = budget_bps2;
    let mut split_origin: Option<(usize, usize, usize, u128, u128)> = None;
    let mut dual_slope_per_bps: (u128, u128) = (0, 1);

    if rem_budget == 0 {
        if let Some((mn, md)) = max_edge_slope {
            dual_slope_per_bps = reduce_rat(mn, md)?;
        }
    } else {
        let mut hit_cut = false;
        for edge in &all_edges {
            if rem_budget >= edge.full_cost_bps2 {
                origin_dest[edge.origin_idx] = edge.to_dest_idx;
                rem_budget -= edge.full_cost_bps2;
                if rem_budget == 0 {
                    dual_slope_per_bps =
                        reduce_rat(u128::from(edge.delta_loss), u128::from(edge.delta_dist))?;
                    hit_cut = true;
                    break;
                }
            } else {
                // Fractional transfer along this edge:
                // move mass = rem_budget / delta_dist (in bps units) from `from_dest` to `to_dest`.
                let (move_num, move_den) = reduce_rat(rem_budget, u128::from(edge.delta_dist))?;
                split_origin = Some((
                    edge.origin_idx,
                    edge.from_dest_idx,
                    edge.to_dest_idx,
                    move_num,
                    move_den,
                ));
                dual_slope_per_bps =
                    reduce_rat(u128::from(edge.delta_loss), u128::from(edge.delta_dist))?;
                hit_cut = true;
                break;
            }
        }
        if !hit_cut {
            // Budget saturated at global max loss -> optimal dual price is 0.
            dual_slope_per_bps = (0, 1);
        }
    }

    // Materialize exact canonical transport plan T and independently verify feasibility + primal loss.
    let mut transport_plan: Vec<DroTransportTransfer> = Vec::with_capacity(n + 1);
    let mut primal_loss: (u128, u128) = (0, 1);
    let mut primal_cost: (u128, u128) = (0, 1);

    for (i, wi) in ordered.iter().enumerate() {
        if wi.prob_bps == 0 {
            continue;
        }
        let mut row_mass_sum: (u128, u128) = (0, 1);
        if let Some((si, u_idx, v_idx, move_num, move_den)) = split_origin
            && si == i
        {
            let p_num = u128::from(wi.prob_bps)
                .checked_mul(move_den)
                .ok_or("split_mass_overflow")?;
            let stay_raw = p_num.checked_sub(move_num).ok_or("split_mass_underflow")?;
            let (stay_num, stay_den) = reduce_rat(stay_raw, move_den)?;
            for (dest_idx, m_num, m_den) in
                [(u_idx, stay_num, stay_den), (v_idx, move_num, move_den)]
            {
                if m_num == 0 {
                    continue;
                }
                let wj = ordered[dest_idx];
                let d_bps = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
                transport_plan.push(DroTransportTransfer {
                    from_world_id: wi.world_id.clone(),
                    to_world_id: wj.world_id.clone(),
                    mass_bps_num: m_num,
                    mass_bps_den: m_den,
                    distance_bps: d_bps,
                });
                row_mass_sum = add_rat(row_mass_sum, (m_num, m_den))?;
                let term_loss = reduce_rat(
                    m_num
                        .checked_mul(u128::from(wj.loss))
                        .ok_or("primal_loss_overflow")?,
                    m_den,
                )?;
                primal_loss = add_rat(primal_loss, term_loss)?;
                let term_cost = reduce_rat(
                    m_num
                        .checked_mul(u128::from(d_bps))
                        .ok_or("primal_cost_overflow")?,
                    m_den,
                )?;
                primal_cost = add_rat(primal_cost, term_cost)?;
            }
        } else {
            let dest_idx = origin_dest[i];
            let wj = ordered[dest_idx];
            let d_bps = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
            let m_num = u128::from(wi.prob_bps);
            transport_plan.push(DroTransportTransfer {
                from_world_id: wi.world_id.clone(),
                to_world_id: wj.world_id.clone(),
                mass_bps_num: m_num,
                mass_bps_den: 1,
                distance_bps: d_bps,
            });
            row_mass_sum = (m_num, 1);
            let term_loss = (
                m_num
                    .checked_mul(u128::from(wj.loss))
                    .ok_or("primal_loss_overflow")?,
                1,
            );
            primal_loss = add_rat(primal_loss, term_loss)?;
            let term_cost = (
                m_num
                    .checked_mul(u128::from(d_bps))
                    .ok_or("primal_cost_overflow")?,
                1,
            );
            primal_cost = add_rat(primal_cost, term_cost)?;
        }
        // Assert exact row conservation: sum_j T_{ij} == p_i.
        if row_mass_sum != (u128::from(wi.prob_bps), 1) {
            return Err("primal_row_conservation_failed");
        }
    }

    // Assert exact transport budget feasibility: sum_{i,j} T_{ij} d(i, j) <= budget_bps2.
    let budget_rhs = budget_bps2
        .checked_mul(primal_cost.1)
        .ok_or("budget_check_overflow")?;
    if primal_cost.0 > budget_rhs {
        return Err("primal_budget_feasibility_failed");
    }

    // Independently evaluate the exact Kantorovich-Rubinstein dual at `dual_slope_per_bps = (ln, ld)`:
    //   Dual * ld = ln * budget_bps2 + sum_i p_i * max_j (L_j * ld - ln * d(i, j)).
    let (lam_num, lam_den) = dual_slope_per_bps;
    let mut dual_scaled: i128 = i128::try_from(
        lam_num
            .checked_mul(budget_bps2)
            .ok_or("dual_budget_term_overflow")?,
    )
    .map_err(|_| "dual_budget_i128_overflow")?;

    for wi in ordered {
        if wi.prob_bps == 0 {
            continue;
        }
        let mut row_max: Option<i128> = None;
        for wj in ordered {
            comparison_count = comparison_count.saturating_add(1);
            let d_bps = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
            let lj_scaled = i128::try_from(
                u128::from(wj.loss)
                    .checked_mul(lam_den)
                    .ok_or("dual_loss_term_overflow")?,
            )
            .map_err(|_| "dual_loss_i128_overflow")?;
            let dist_scaled = i128::try_from(
                lam_num
                    .checked_mul(u128::from(d_bps))
                    .ok_or("dual_dist_term_overflow")?,
            )
            .map_err(|_| "dual_dist_i128_overflow")?;
            let val = lj_scaled
                .checked_sub(dist_scaled)
                .ok_or("dual_sub_overflow")?;
            row_max = Some(match row_max {
                None => val,
                Some(cur) => cur.max(val),
            });
        }
        let best_row = row_max.ok_or("dual_empty_row")?;
        let weighted = i128::from(wi.prob_bps)
            .checked_mul(best_row)
            .ok_or("dual_row_mul_overflow")?;
        dual_scaled = dual_scaled
            .checked_add(weighted)
            .ok_or("dual_sum_overflow")?;
    }

    if dual_scaled < 0 {
        return Err("dual_negative_loss");
    }
    let dual_loss = reduce_rat(dual_scaled as u128, lam_den)?;

    // Exact strong duality self-audit: Primal(T) MUST equal Dual(lambda*) to the exact rational digit!
    if primal_loss != dual_loss {
        return Err("strong_duality_gap_nonzero");
    }

    // Export optimal dual price in standard units (loss per unit distance = slope_per_bps * 10_000).
    let (dual_price_num, dual_price_den) = reduce_rat(
        lam_num
            .checked_mul(u128::from(PROB_BPS_SCALE))
            .ok_or("dual_price_scale_overflow")?,
        lam_den,
    )?;

    let loss_ceil_bps = primal_loss.0.div_ceil(primal_loss.1);
    let loss_floor_bps = primal_loss.0 / primal_loss.1;

    let plan_bytes = transport_plan.len() * std::mem::size_of::<DroTransportTransfer>()
        + all_edges.len() * std::mem::size_of::<HullEdge>();
    peak_temp_bytes = peak_temp_bytes.max(plan_bytes);

    Ok(ExactDroSolution {
        loss_num: primal_loss.0,
        loss_den: primal_loss.1,
        loss_ceil_bps,
        loss_floor_bps,
        dual_price_num,
        dual_price_den,
        transport_plan,
        primal_dual_certified: true,
        candidate_count: n,
        comparison_count,
        peak_temp_bytes,
    })
}

fn exact_cvar_rational(worlds: &[&DroWorldPoint], alpha_bps: u64) -> Option<(u128, u128, u128)> {
    let tail_mass = u128::from(PROB_BPS_SCALE.checked_sub(alpha_bps)?.max(1));
    let mut by_loss_desc: Vec<&DroWorldPoint> = worlds.to_vec();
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
        let take = u128::from(w.prob_bps).min(rem_mass);
        let term = take.checked_mul(u128::from(w.loss))?;
        weighted_tail_sum = weighted_tail_sum.checked_add(term)?;
        rem_mass -= take;
    }
    let scaled = weighted_tail_sum.checked_mul(u128::from(PROB_BPS_SCALE))?;
    let cvar_ceil_bps = scaled.div_ceil(tail_mass);
    Some((weighted_tail_sum, tail_mass, cvar_ceil_bps))
}

#[allow(clippy::too_many_arguments)]
fn build_dro_cert(
    action_id: String,
    nominal_expected_loss_bps: u128,
    dro_sol: ExactDroSolution,
    cvar_alpha_loss_bps: u128,
    config: DroGuardConfig,
    classified_as: AffordanceClass,
    unsafe_world_ids: Vec<String>,
    reason: String,
    ordered_worlds: &[&DroWorldPoint],
) -> DroTailCertificate {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.dro_tail_certificate.v1");
    enc.text(&action_id);
    enc.u64(ordered_worlds.len() as u64);
    for w in ordered_worlds {
        enc.text(&w.world_id);
        enc.u64(w.prob_bps);
        enc.u64(w.loss);
        enc.bool(w.protected);
        enc.bool(w.fails_hard_safety_clamp);
        enc.u64(w.metric_coord_bps);
    }
    enc.u64(nominal_expected_loss_bps.min(u128::from(u64::MAX)) as u64);
    enc.u64(dro_sol.loss_ceil_bps.min(u128::from(u64::MAX)) as u64);
    enc.text(&format!("{}/{}", dro_sol.loss_num, dro_sol.loss_den));
    enc.text(&format!(
        "{}/{}",
        dro_sol.dual_price_num, dro_sol.dual_price_den
    ));
    enc.bool(dro_sol.primal_dual_certified);
    enc.u64(dro_sol.transport_plan.len() as u64);
    for tr in &dro_sol.transport_plan {
        enc.text(&tr.from_world_id);
        enc.text(&tr.to_world_id);
        enc.text(&format!("{}/{}", tr.mass_bps_num, tr.mass_bps_den));
        enc.u64(tr.distance_bps);
    }
    enc.u64(cvar_alpha_loss_bps.min(u128::from(u64::MAX)) as u64);
    enc.u64(config.ambiguity_radius_bps);
    enc.u64(config.cvar_alpha_bps);
    enc.u64(config.dro_loss_budget);
    enc.u64(config.cvar_tail_budget);
    enc.text(&reason);
    let certificate_digest = ContentDigest::sha256(&enc.finish());

    DroTailCertificate {
        action_id,
        nominal_expected_loss_bps,
        dro_worst_case_loss_bps: dro_sol.loss_ceil_bps,
        dro_worst_case_loss_floor_bps: dro_sol.loss_floor_bps,
        dro_worst_case_loss_num: dro_sol.loss_num,
        dro_worst_case_loss_den: dro_sol.loss_den,
        dual_price_num: dro_sol.dual_price_num,
        dual_price_den: dro_sol.dual_price_den,
        transport_plan: dro_sol.transport_plan,
        primal_dual_certified: dro_sol.primal_dual_certified,
        cvar_alpha_loss_bps,
        ambiguity_radius_bps: config.ambiguity_radius_bps,
        cvar_alpha_bps: config.cvar_alpha_bps,
        classified_as,
        unsafe_world_ids,
        reason,
        candidate_count: dro_sol.candidate_count,
        comparison_count: dro_sol.comparison_count,
        peak_temp_bytes: dro_sol.peak_temp_bytes,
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

    /// Deterministic canonical SHA-256 fingerprint of this validated causal DAG structure
    /// (sorted node IDs, unmeasured flags, parent sets, and parent thresholds).
    #[must_use]
    pub fn graph_fingerprint(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.scm_graph_fingerprint.v1");
        enc.u64(self.nodes.len() as u64);
        for (id, node) in &self.nodes {
            enc.text(id);
            enc.bool(node.unmeasured);
            enc.u64(node.threshold_parents as u64);
            enc.u64(node.parents.len() as u64);
            for p in &node.parents {
                enc.text(p);
            }
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies whether a candidate adjustment set `candidate_z` satisfies Pearl's Backdoor
    /// Criterion for `(treatment, outcome)`:
    /// - every node in `candidate_z` exists in the DAG, is observed (`!unmeasured`), is neither
    ///   `treatment` nor `outcome`, and is NOT a descendant of `treatment`; and
    /// - `candidate_z` d-separates `treatment` and `outcome` in $G_{\underline{X}}$.
    pub fn verify_backdoor_separator(
        &self,
        treatment: &str,
        outcome: &str,
        candidate_z: &BTreeSet<String>,
    ) -> Result<bool, ScmError> {
        if !self.nodes.contains_key(treatment) {
            return Err(ScmError::UnknownVariable(treatment.to_owned()));
        }
        if !self.nodes.contains_key(outcome) {
            return Err(ScmError::UnknownVariable(outcome.to_owned()));
        }
        let desc_x = self.descendants(treatment);
        for z in candidate_z {
            let node = self
                .nodes
                .get(z)
                .ok_or_else(|| ScmError::UnknownVariable(z.clone()))?;
            if node.unmeasured || z == treatment || z == outcome || desc_x.contains(z) {
                return Ok(false);
            }
        }
        Ok(self
            .bayes_ball_backdoor_dsep(treatment, outcome, candidate_z)
            .0)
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
        enc.text("fss.causal_counterfactual_receipt.v2");
        enc.digest(self.graph_fingerprint());
        enc.u64(exogenous_u.len() as u64);
        for (k, &v) in exogenous_u {
            enc.text(k);
            enc.bool(v);
        }
        enc.text(treatment_var);
        enc.bool(intervened_value);
        enc.text(outcome_var);
        enc.bool(factual_outcome);
        enc.bool(counterfactual_outcome);
        enc.u64(e_value_milli);
        match &identifiability {
            BackdoorIdentifiability::Identifiable { adjustment_set } => {
                enc.bool(true);
                enc.u64(adjustment_set.len() as u64);
                for z in adjustment_set {
                    enc.text(z);
                }
            }
            BackdoorIdentifiability::NonIdentifiableConfounder {
                unmeasured_confounders,
                witness_code,
            } => {
                enc.bool(false);
                enc.text(witness_code);
                enc.u64(unmeasured_confounders.len() as u64);
                for u in unmeasured_confounders {
                    enc.text(u);
                }
            }
        }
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
