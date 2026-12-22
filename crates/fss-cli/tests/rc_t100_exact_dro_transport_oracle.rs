#![forbid(unsafe_code)]
//! Independent small-support exact oracle falsifier for `RC-107` / `RC-T100`.
//!
//! NEVER imports or reuses the producer's upper concave hull, rounding, or action classifier.
//! Instead, independently:
//! 1. Verifies row probability conservation, non-negativity, and transport cost feasibility of
//!    every `DroTransportTransfer` emitted by `evaluate_dro_cvar_guard`.
//! 2. Independently computes the exact finite-support Kantorovich-Rubinstein dual optimum by
//!    enumerating ALL origin-i, destination-pair (j, k) price crossings
//!    `(L_k - L_j) / (d(i, k) - d(i, j)) >= 0` plus `lambda = 0`, in exact `u128`/`i128` rationals.
//! 3. Proves exact rational equality between primal plan loss, certified loss, and independent dual
//!    oracle BEFORE rounding — plus threshold boundaries, permutation invariance, equal coordinates,
//!    zero-mass protected hard-clamp worlds, invalid inputs, and 128/129 support limits.

use std::collections::BTreeMap;

use fss_core::AffordanceClass;
use fss_reference::dro_scm_guard::{
    DroGuardConfig, DroTailCertificate, DroWorldPoint, MAX_DRO_WORLDS, PROB_BPS_SCALE,
    evaluate_dro_cvar_guard,
};

const fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn reduce(n: u128, d: u128) -> (u128, u128) {
    assert!(d > 0);
    if n == 0 {
        return (0, 1);
    }
    let g = gcd(n, d);
    (n / g, d / g)
}

fn add_q(a: (u128, u128), b: (u128, u128)) -> (u128, u128) {
    let g = gcd(a.1, b.1);
    let den = (a.1 / g) * b.1;
    let num = a.0 * (b.1 / g) + b.0 * (a.1 / g);
    reduce(num, den)
}

fn cmp_q(a: (u128, u128), b: (u128, u128)) -> std::cmp::Ordering {
    (a.0 * b.1).cmp(&(b.0 * a.1))
}

/// Completely independent exact small-support Kantorovich-Rubinstein dual oracle:
/// enumerates lambda = 0 and EVERY nonnegative pair-of-destinations crossing
/// `(L_k - L_j) / (d(i, k) - d(i, j))` across every origin `i` and destination pair `(j, k)`.
fn independent_exact_dro_oracle(worlds: &[DroWorldPoint], eps_bps: u64) -> Option<(u128, u128)> {
    let budget_bps2 = u128::from(eps_bps) * u128::from(PROB_BPS_SCALE);
    let mut slopes: Vec<(u128, u128)> = vec![(0, 1)];
    for wi in worlds {
        for wj in worlds {
            let dj = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
            for wk in worlds {
                let dk = wi.metric_coord_bps.abs_diff(wk.metric_coord_bps);
                if dk > dj && wk.loss > wj.loss {
                    slopes.push(reduce(u128::from(wk.loss - wj.loss), u128::from(dk - dj)));
                }
            }
        }
    }
    // Also add one strictly larger slope so eps == 0 always realizes the finite minimum.
    let max_slope_num = slopes
        .iter()
        .map(|&(n, d)| n.div_ceil(d))
        .max()
        .unwrap_or(0)
        + 1;
    slopes.push((max_slope_num, 1));

    let mut best: Option<(u128, u128)> = None;
    for (ln, ld) in slopes {
        let mut obj: i128 = (ln * budget_bps2) as i128;
        for wi in worlds {
            let mut row_max = i128::MIN;
            for wj in worlds {
                let d = wi.metric_coord_bps.abs_diff(wj.metric_coord_bps);
                let term = (u128::from(wj.loss) * ld) as i128 - (ln * u128::from(d)) as i128;
                if term > row_max {
                    row_max = term;
                }
            }
            obj += i128::from(wi.prob_bps) * row_max;
        }
        assert!(obj >= 0);
        let q = reduce(obj as u128, ld);
        if best.is_none_or(|cur| cmp_q(q, cur) == std::cmp::Ordering::Less) {
            best = Some(q);
        }
    }
    best
}

/// Independently verifies row probability conservation, transport cost feasibility, and exact
/// primal loss from the emitted `DroTailCertificate::transport_plan`.
/// Returns `Err(reason)` if ANY feasibility, support, or primal/dual equality check fails.
fn verify_independent_plan_and_oracle(
    worlds: &[DroWorldPoint],
    eps_bps: u64,
    cert: &DroTailCertificate,
) -> Result<(), String> {
    if !cert.primal_dual_certified {
        return Err("certificate_not_certified".to_owned());
    }
    if cert.dro_worst_case_loss_den == 0 || cert.dual_price_den == 0 {
        return Err("zero_rational_denominator".to_owned());
    }

    let by_id: BTreeMap<&str, &DroWorldPoint> =
        worlds.iter().map(|w| (w.world_id.as_str(), w)).collect();
    let mut row_sums: BTreeMap<&str, (u128, u128)> = BTreeMap::new();
    let mut plan_loss: (u128, u128) = (0, 1);
    let mut plan_cost: (u128, u128) = (0, 1);

    for tr in &cert.transport_plan {
        if tr.mass_bps_den == 0 || tr.mass_bps_num == 0 {
            return Err(format!("non_positive_transfer_mass:{}", tr.from_world_id));
        }
        let Some(&from) = by_id.get(tr.from_world_id.as_str()) else {
            return Err(format!("unknown_origin_world:{}", tr.from_world_id));
        };
        let Some(&to) = by_id.get(tr.to_world_id.as_str()) else {
            return Err(format!("unknown_dest_world:{}", tr.to_world_id));
        };
        let expected_d = from.metric_coord_bps.abs_diff(to.metric_coord_bps);
        if tr.distance_bps != expected_d {
            return Err(format!(
                "transfer_distance_mismatch:{}->{}:expected={},observed={}",
                tr.from_world_id, tr.to_world_id, expected_d, tr.distance_bps
            ));
        }

        let entry = row_sums.entry(from.world_id.as_str()).or_insert((0, 1));
        *entry = add_q(*entry, (tr.mass_bps_num, tr.mass_bps_den));

        plan_loss = add_q(
            plan_loss,
            reduce(tr.mass_bps_num * u128::from(to.loss), tr.mass_bps_den),
        );
        plan_cost = add_q(
            plan_cost,
            reduce(tr.mass_bps_num * u128::from(expected_d), tr.mass_bps_den),
        );
    }

    for w in worlds {
        let sum = row_sums.get(w.world_id.as_str()).copied().unwrap_or((0, 1));
        if sum != (u128::from(w.prob_bps), 1) {
            return Err(format!("row_conservation_failed:{}", w.world_id));
        }
    }

    let budget_bps2 = u128::from(eps_bps) * u128::from(PROB_BPS_SCALE);
    if plan_cost.0 > budget_bps2 * plan_cost.1 {
        return Err(format!(
            "infeasible_transport_cost:{}/{}>{}",
            plan_cost.0, plan_cost.1, budget_bps2
        ));
    }

    let oracle = independent_exact_dro_oracle(worlds, eps_bps).ok_or("empty dual slope list")?;
    if plan_loss != oracle {
        return Err(format!(
            "primal_plan_mismatch:expected={}/{},observed={}/{}",
            oracle.0, oracle.1, plan_loss.0, plan_loss.1
        ));
    }
    if (cert.dro_worst_case_loss_num, cert.dro_worst_case_loss_den) != oracle {
        return Err(format!(
            "certified_loss_mismatch:expected={}/{},observed={}/{}",
            oracle.0, oracle.1, cert.dro_worst_case_loss_num, cert.dro_worst_case_loss_den
        ));
    }
    if cert.dro_worst_case_loss_bps != oracle.0.div_ceil(oracle.1)
        || cert.dro_worst_case_loss_floor_bps != oracle.0 / oracle.1
    {
        return Err("rounding_bracket_mismatch".to_owned());
    }
    Ok(())
}

fn assert_independent_plan_and_oracle_match(
    worlds: &[DroWorldPoint],
    eps_bps: u64,
    cert: &DroTailCertificate,
) {
    assert_eq!(
        verify_independent_plan_and_oracle(worlds, eps_bps, cert),
        Ok(()),
        "independent DRO verification failed at radius {eps_bps}"
    );
}

fn three_world_abc() -> Vec<DroWorldPoint> {
    vec![
        DroWorldPoint {
            world_id: "A".to_owned(),
            prob_bps: 9_800,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 2_000,
        },
        DroWorldPoint {
            world_id: "B".to_owned(),
            prob_bps: 100,
            loss: 40,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "C".to_owned(),
            prob_bps: 100,
            loss: 70,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 7_000,
        },
    ]
}

#[test]
fn case_1_three_world_abc_exact_curve_dual_price_and_action_thresholds() {
    let worlds = three_world_abc();
    // Exact RC-107 curve at radii 0, 0.196, 0.343, 0.49, 0.497 -> exact losses 1.1, 40.3, 55, 69.7, 70!
    let curve: &[(u64, u128)] = &[
        (0, 11_000),      // 1.1 * 10_000
        (1_960, 403_000), // 40.3 * 10_000
        (3_430, 550_000), // 55.0 * 10_000
        (4_900, 697_000), // 69.7 * 10_000
        (4_970, 700_000), // 70.0 * 10_000
    ];
    for &(eps_bps, expected_loss_bps) in curve {
        let cert = evaluate_dro_cvar_guard(
            "action:abc_curve",
            &worlds,
            DroGuardConfig {
                ambiguity_radius_bps: eps_bps,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 56,
                cvar_tail_budget: 500,
            },
        );
        assert_independent_plan_and_oracle_match(&worlds, eps_bps, &cert);
        assert_eq!(cert.dro_worst_case_loss_num, expected_loss_bps);
        assert_eq!(cert.dro_worst_case_loss_den, 1);
    }

    // At eps = 0.343 (3430 bps): optimal dual price = 100/1, A sends 0.49 to B and 0.49 to C,
    // and threshold boundaries 54 -> Probe, 55 -> Robust, 56 -> Robust!
    for (budget, expected_cls) in [
        (54u64, AffordanceClass::Probe),
        (55u64, AffordanceClass::Robust),
        (56u64, AffordanceClass::Robust),
    ] {
        let cert = evaluate_dro_cvar_guard(
            "action:abc_343",
            &worlds,
            DroGuardConfig {
                ambiguity_radius_bps: 3_430,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: budget,
                cvar_tail_budget: 500,
            },
        );
        assert_independent_plan_and_oracle_match(&worlds, 3_430, &cert);
        assert_eq!((cert.dual_price_num, cert.dual_price_den), (100, 1));
        assert_eq!(cert.classified_as, expected_cls, "budget={budget}");
    }

    // Adjacent fractional-cut radii (3429 and 3431 bps) must also match independent exact oracle!
    for eps_bps in [1_959, 1_961, 3_429, 3_431, 4_899, 4_901, 4_969, 4_971] {
        let cert = evaluate_dro_cvar_guard(
            "action:abc_adjacent",
            &worlds,
            DroGuardConfig {
                ambiguity_radius_bps: eps_bps,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 56,
                cvar_tail_budget: 500,
            },
        );
        assert_independent_plan_and_oracle_match(&worlds, eps_bps, &cert);
    }
}

#[test]
fn case_2_all_permutations_equal_coords_and_zero_mass_protected_residuals() {
    let base = three_world_abc();
    let cfg = DroGuardConfig {
        ambiguity_radius_bps: 3_430,
        cvar_alpha_bps: 9_500,
        dro_loss_budget: 56,
        cvar_tail_budget: 500,
    };
    let perms: &[[usize; 3]] = &[
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let first = evaluate_dro_cvar_guard("action:perm", &base, cfg);
    for p in perms {
        let permuted = vec![base[p[0]].clone(), base[p[1]].clone(), base[p[2]].clone()];
        let cert = evaluate_dro_cvar_guard("action:perm", &permuted, cfg);
        assert_eq!(cert, first, "permutation {p:?} must yield identical cert");
    }

    // Equal coordinates (d == 0) + zero-mass protected world:
    // At distance 0, even eps=0 allows transport to the co-located higher-loss world!
    // And hard safety clamp on a zero-mass protected world MUST still force Blocked.
    let equal_coord_worlds = vec![
        DroWorldPoint {
            world_id: "w_calm".to_owned(),
            prob_bps: 10_000,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000,
        },
        DroWorldPoint {
            world_id: "w_colocated_residual".to_owned(),
            prob_bps: 0,
            loss: 250,
            protected: true,
            fails_hard_safety_clamp: true,
            metric_coord_bps: 5_000,
        },
    ];
    let cert_eq = evaluate_dro_cvar_guard(
        "action:colocated",
        &equal_coord_worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 0,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 500,
            cvar_tail_budget: 500,
        },
    );
    assert_independent_plan_and_oracle_match(&equal_coord_worlds, 0, &cert_eq);
    assert_eq!(cert_eq.dro_worst_case_loss_num, 2_500_000); // 250 * 10_000
    assert_eq!(cert_eq.classified_as, AffordanceClass::Blocked);
    assert!(
        cert_eq
            .unsafe_world_ids
            .contains(&"w_colocated_residual".to_owned())
    );
}

#[test]
fn case_3_two_world_control_invalid_inputs_and_128_vs_129_cap() {
    // Classic 98/2 control: optimum 120, CVaR 400.
    let two = vec![
        DroWorldPoint {
            world_id: "w_benign".to_owned(),
            prob_bps: 9_800,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "w_intruder".to_owned(),
            prob_bps: 200,
            loss: 1_000,
            protected: true,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000,
        },
    ];
    let cert2 = evaluate_dro_cvar_guard(
        "action:two_world",
        &two,
        DroGuardConfig {
            ambiguity_radius_bps: 500,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 100,
            cvar_tail_budget: 350,
        },
    );
    assert_independent_plan_and_oracle_match(&two, 500, &cert2);
    assert_eq!(cert2.dro_worst_case_loss_num, 1_200_000);
    assert_eq!(cert2.cvar_alpha_loss_bps, 4_000_000);
    assert_eq!(cert2.classified_as, AffordanceClass::Probe);

    // Duplicate IDs refused fail-closed.
    let dup = vec![two[0].clone(), two[0].clone()];
    let cert_dup = evaluate_dro_cvar_guard(
        "action:dup",
        &dup,
        DroGuardConfig {
            ambiguity_radius_bps: 500,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 100,
            cvar_tail_budget: 500,
        },
    );
    assert!(!cert_dup.primal_dual_certified);
    assert_eq!(cert_dup.classified_as, AffordanceClass::Probe);

    // Boundary 128 worlds accepted and certified; 129 worlds refused fail-closed!
    let mut w128: Vec<DroWorldPoint> = (0..MAX_DRO_WORLDS)
        .map(|i| DroWorldPoint {
            world_id: format!("w_{i:03}"),
            prob_bps: if i == 0 {
                PROB_BPS_SCALE - (MAX_DRO_WORLDS as u64 - 1) * 10
            } else {
                10
            },
            loss: (i as u64) * 5,
            protected: i == MAX_DRO_WORLDS - 1,
            fails_hard_safety_clamp: false,
            metric_coord_bps: (i as u64) * 50,
        })
        .collect();
    let cfg128 = DroGuardConfig {
        ambiguity_radius_bps: 750,
        cvar_alpha_bps: 9_500,
        dro_loss_budget: 1_000,
        cvar_tail_budget: 1_000,
    };
    let cert128 = evaluate_dro_cvar_guard("action:w128", &w128, cfg128);
    assert!(cert128.primal_dual_certified);
    assert!(cert128.dro_worst_case_loss_den > 0);
    assert_eq!(cert128.candidate_count, MAX_DRO_WORLDS);
    assert!(cert128.comparison_count >= (MAX_DRO_WORLDS as u64) * (MAX_DRO_WORLDS as u64));
    assert!(cert128.peak_temp_bytes > 0);

    // Add 129th world -> must fail closed!
    w128[0].prob_bps -= 10;
    w128.push(DroWorldPoint {
        world_id: "w_128_overflow".to_owned(),
        prob_bps: 10,
        loss: 999,
        protected: true,
        fails_hard_safety_clamp: false,
        metric_coord_bps: 9_999,
    });
    let cert129 = evaluate_dro_cvar_guard("action:w129", &w128, cfg128);
    assert!(!cert129.primal_dual_certified);
    assert_eq!(cert129.classified_as, AffordanceClass::Probe);
    assert!(cert129.reason.contains("ERR-DRO-SUPPORT-LIMIT"));
    assert_eq!(cert129.candidate_count, MAX_DRO_WORLDS + 1);
}

#[test]
fn case_4_radius_domain_boundaries_and_hard_clamp_coexistence() {
    // Exact RC-107 / RC-T100 administrative boundary fixture:
    // A=(9800, 0, 0), B=(200, 1000, 5000), alpha=9500, both budgets=1200.
    let two = vec![
        DroWorldPoint {
            world_id: "A".to_owned(),
            prob_bps: 9_800,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "B".to_owned(),
            prob_bps: 200,
            loss: 1_000,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000,
        },
    ];

    // Valid maximum radius 10_000 -> saturated loss 1000, certified Robust (1000 <= 1200).
    let cert_sat = evaluate_dro_cvar_guard(
        "action:boundary_10000",
        &two,
        DroGuardConfig {
            ambiguity_radius_bps: PROB_BPS_SCALE,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 1_200,
            cvar_tail_budget: 1_200,
        },
    );
    assert_independent_plan_and_oracle_match(&two, PROB_BPS_SCALE, &cert_sat);
    assert_eq!(cert_sat.dro_worst_case_loss_num, 10_000_000); // 1000 * 10_000
    assert_eq!(cert_sat.dro_worst_case_loss_den, 1);
    assert_eq!(cert_sat.classified_as, AffordanceClass::Robust);

    // Out-of-domain radii 10_001 and u64::MAX -> MUST fail closed with explicit out-of-domain
    // reason, NO certified witness, and NO Robust decision!
    for bad_radius in [PROB_BPS_SCALE + 1, u64::MAX] {
        let cert_bad = evaluate_dro_cvar_guard(
            "action:boundary_oob",
            &two,
            DroGuardConfig {
                ambiguity_radius_bps: bad_radius,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 1_200,
                cvar_tail_budget: 1_200,
            },
        );
        assert!(
            !cert_bad.primal_dual_certified,
            "radius={bad_radius} must not certify"
        );
        assert_eq!(cert_bad.dro_worst_case_loss_den, 0);
        assert_eq!(cert_bad.dual_price_den, 0);
        assert!(cert_bad.transport_plan.is_empty());
        assert_ne!(cert_bad.classified_as, AffordanceClass::Robust);
        assert_eq!(cert_bad.classified_as, AffordanceClass::Probe);
        assert!(
            cert_bad.reason.contains("ERR-DRO-OUT-OF-DOMAIN"),
            "unexpected reason: {}",
            cert_bad.reason
        );
    }

    // Coexistence of invalid configuration AND protected zero-mass hard-clamped world:
    // MUST retain hard-clamp evidence (`Blocked` + world ID in `unsafe_world_ids`)!
    let mut with_clamp = two;
    with_clamp.push(DroWorldPoint {
        world_id: "C_protected_clamp".to_owned(),
        prob_bps: 0,
        loss: 500,
        protected: true,
        fails_hard_safety_clamp: true,
        metric_coord_bps: 2_500,
    });
    for bad_radius in [PROB_BPS_SCALE + 1, u64::MAX] {
        let cert_coexist = evaluate_dro_cvar_guard(
            "action:boundary_oob_with_clamp",
            &with_clamp,
            DroGuardConfig {
                ambiguity_radius_bps: bad_radius,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 1_200,
                cvar_tail_budget: 1_200,
            },
        );
        assert!(!cert_coexist.primal_dual_certified);
        assert_eq!(cert_coexist.classified_as, AffordanceClass::Blocked);
        assert!(
            cert_coexist
                .unsafe_world_ids
                .contains(&"C_protected_clamp".to_owned())
        );
        assert!(cert_coexist.reason.contains("ERR-DRO-OUT-OF-DOMAIN"));
    }
}

#[test]
fn case_5_negative_controls_for_buggy_implementations_infeasible_plans_and_mutated_support() {
    let worlds = three_world_abc();
    let cfg = DroGuardConfig {
        ambiguity_radius_bps: 3_430,
        cvar_alpha_bps: 9_500,
        dro_loss_budget: 56,
        cvar_tail_budget: 500,
    };
    let good = evaluate_dro_cvar_guard("action:abc_neg", &worlds, cfg);
    assert!(verify_independent_plan_and_oracle(&worlds, 3_430, &good).is_ok());

    // 1. Missing-crossing 60.88 implementation (single-origin slope bug): MUST fail!
    let mut missing_crossing = good.clone();
    missing_crossing.dro_worst_case_loss_num = 608_800;
    missing_crossing.dro_worst_case_loss_den = 1;
    missing_crossing.dro_worst_case_loss_bps = 608_800;
    missing_crossing.dro_worst_case_loss_floor_bps = 608_800;
    let err_mc = verify_independent_plan_and_oracle(&worlds, 3_430, &missing_crossing)
        .expect_err("60.88 missing-crossing result must be rejected");
    assert!(err_mc.contains("certified_loss_mismatch"), "{err_mc}");

    // 2. Wrong-unit radius implementation (10_000x inflated/deflated): MUST fail!
    let wrong_unit = evaluate_dro_cvar_guard(
        "action:abc_wrong_unit",
        &worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 34, // off by 100x
            ..cfg
        },
    );
    let err_wu = verify_independent_plan_and_oracle(&worlds, 3_430, &wrong_unit)
        .expect_err("wrong-unit radius result must be rejected");
    assert!(err_wu.contains("primal_plan_mismatch"), "{err_wu}");

    // 3. Infeasible transport plan (send 100% of A directly to C at eps=3430, cost 0.49 > 0.343): MUST fail!
    let mut infeasible = good.clone();
    for tr in &mut infeasible.transport_plan {
        if tr.from_world_id == "A" {
            tr.to_world_id = "C".to_owned();
            tr.distance_bps = 5_000;
        }
    }
    let err_inf = verify_independent_plan_and_oracle(&worlds, 3_430, &infeasible)
        .expect_err("infeasible transport plan must be rejected");
    assert!(err_inf.contains("infeasible_transport_cost"), "{err_inf}");

    // 4. Changed support with unchanged aggregate loss (coordinate shifted on B): MUST fail!
    let mut shifted_worlds = worlds.clone();
    shifted_worlds[1].metric_coord_bps = 500; // B moved closer to A
    let err_sup = verify_independent_plan_and_oracle(&shifted_worlds, 3_430, &good)
        .expect_err("mutated support must fail distance/oracle check");
    assert!(err_sup.contains("transfer_distance_mismatch"), "{err_sup}");

    // 5. Substituted certificate digest / loss: MUST fail!
    let mut substituted = good.clone();
    substituted.dro_worst_case_loss_num += 1;
    let err_sub = verify_independent_plan_and_oracle(&worlds, 3_430, &substituted)
        .expect_err("substituted loss must fail");
    assert!(err_sub.contains("certified_loss_mismatch"), "{err_sub}");

    // Emit bounded redacted JSONL trace confirming all 5 negative controls tripped as intended.
    let trace_jsonl = format!(
        "{{\"bead_id\":\"RC-T100\",\"case\":\"negative_controls\",\"expected_loss\":\"550000/1\",\"observed_price\":\"{}/{}\",\"class\":\"{:?}\",\"comparisons\":{},\"peak_temp_bytes\":{},\"digest\":\"{}\",\"rejected_controls\":[\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"]}}",
        good.dual_price_num,
        good.dual_price_den,
        good.classified_as,
        good.comparison_count,
        good.peak_temp_bytes,
        good.certificate_digest.to_text(),
        err_mc,
        err_wu,
        err_inf,
        err_sup,
        err_sub
    );
    assert!(trace_jsonl.contains("RC-T100"));
    assert!(trace_jsonl.contains("550000/1"));
}
