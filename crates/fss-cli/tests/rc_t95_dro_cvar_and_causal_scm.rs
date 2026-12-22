#![forbid(unsafe_code)]
//! Zero-mock adversarial proof suite for `RC-102` / `RC-T95`:
//! 1. Rare 2% catastrophic intruder (`L=1000`) vs 98% benign wildlife (`L=0`): Wasserstein DRO
//!    (`eps=0.05`) + `CVaR_0.95` force `dismiss` out of `Robust` while nominal expected loss is low
//! 2. Classic Causal DAG Suite (Fork, Chain, Collider, M-Bias): exact backdoor sets (never
//!    conditioning on colliders!), `do(X)` graph surgery, and E-value sensitivity bounds
//! 3. Shared unobserved PoE/lighting confounder between two cameras -> `NonIdentifiableConfounder`
//! 4. Malformed cyclic DAG fail-closed refusal + `eps=0` exact reduction to nominal + CVaR
//! 5. Plan-digest invalidation when shift radius `eps` increases between plan and commit

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::AffordanceClass;
use fss_reference::dro_scm_guard::{
    BackdoorIdentifiability, DroGuardConfig, DroWorldPoint, ScmError, ScmNode,
    StructuralCausalModel, compute_e_value_milli, evaluate_dro_cvar_guard,
};

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[test]
fn case_1_rare_catastrophic_intruder_blocked_from_robust_dismissal_by_dro_and_cvar() {
    let t0 = Instant::now();
    let worlds = vec![
        DroWorldPoint {
            world_id: "world:benign_wildlife".to_owned(),
            prob_bps: 9_800, // 98%
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "world:crawling_intruder".to_owned(),
            prob_bps: 200, // 2%
            loss: 1_000,
            protected: true,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000, // distance 0.50
        },
    ];
    let config = DroGuardConfig {
        ambiguity_radius_bps: 500, // eps = 0.05
        cvar_alpha_bps: 9_500,     // alpha = 0.95
        dro_loss_budget: 50,       // nominal expected loss is only 20 (< 50)!
        cvar_tail_budget: 100,
    };

    let cert = evaluate_dro_cvar_guard("action:dismiss_alert", &worlds, config);
    // Nominal expected loss = 0.02 * 1000 = 20 (would fool naive point-estimate ranking!).
    assert_eq!(cert.nominal_expected_loss_bps, 20 * 10_000);
    // Wasserstein-W1 DRO with eps=0.05 and d=0.50 shifts 0.05/0.50 = 0.10 mass -> R_DRO = 120 EXACTLY!
    assert_eq!(
        cert.dro_worst_case_loss_bps,
        120 * 10_000,
        "DRO worst-case loss must equal exact Kantorovich-Rubinstein value 120: got {}",
        cert.dro_worst_case_loss_bps
    );
    // Tiny radius eps=0.0001 (1 bp) shifts 0.0002 mass -> R_DRO = 20.2 EXACTLY (202_000 bps*loss)!
    let cert_tiny = evaluate_dro_cvar_guard(
        "action:dismiss_alert",
        &worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 1,
            ..config
        },
    );
    assert_eq!(cert_tiny.dro_worst_case_loss_bps, 202_000);
    // Saturation radius eps=0.50 (5_000 bp) shifts all 0.98 mass -> R_DRO = 1_000 EXACTLY!
    let cert_sat = evaluate_dro_cvar_guard(
        "action:dismiss_alert",
        &worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 5_000,
            ..config
        },
    );
    assert_eq!(cert_sat.dro_worst_case_loss_bps, 1_000 * 10_000);
    // CVaR_0.95 over worst 5% mass (2% at 1000 + 3% at 0) = 400 (> tail budget 100)!
    assert_eq!(cert.cvar_alpha_loss_bps, 400 * 10_000);
    // MUST downgrade out of Robust and preserve the unsafe protected world ID!
    assert_ne!(cert.classified_as, AffordanceClass::Robust);
    assert!(
        cert.unsafe_world_ids
            .contains(&"world:crawling_intruder".to_owned())
    );

    let jsonl = format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"case1_rare_catastrophic_dro\",\"dro_radius\":{},\"dro_worst_loss\":{},\"cvar_95\":{},\"elapsed_us\":{}}}",
        now_ns(),
        cert.ambiguity_radius_bps,
        cert.dro_worst_case_loss_bps,
        cert.cvar_alpha_loss_bps,
        t0.elapsed().as_micros()
    );
    assert!(jsonl.contains("case1_rare_catastrophic_dro"));
}

#[test]
fn case_2_classic_causal_dag_suite_fork_chain_collider_and_m_bias() {
    // (a) Fork: Z -> X, Z -> Y (observed confounder Z must be in backdoor adjustment set!)
    let fork = StructuralCausalModel::new(vec![
        ScmNode {
            id: "Z_lighting".into(),
            unmeasured: false,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "X_cam1".into(),
            unmeasured: false,
            parents: BTreeSet::from(["Z_lighting".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y_alert".into(),
            unmeasured: false,
            parents: BTreeSet::from(["Z_lighting".into(), "X_cam1".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("fork");
    assert_eq!(
        fork.check_backdoor_identifiability("X_cam1", "Y_alert")
            .expect("fork bd"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::from(["Z_lighting".into()]),
        }
    );

    // (b) Chain: X -> M -> Y (empty backdoor set; do(X=true) flips Y from false to true!)
    let chain = StructuralCausalModel::new(vec![
        ScmNode {
            id: "X_intruder".into(),
            unmeasured: false,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "M_detector".into(),
            unmeasured: false,
            parents: BTreeSet::from(["X_intruder".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y_alert".into(),
            unmeasured: false,
            parents: BTreeSet::from(["M_detector".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("chain");
    assert_eq!(
        chain
            .check_backdoor_identifiability("X_intruder", "Y_alert")
            .expect("chain bd"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::new(),
        }
    );
    let u = BTreeMap::from([("X_intruder".into(), false)]);
    let cf = chain
        .evaluate_counterfactual(&u, "X_intruder", true, "Y_alert", 3_000)
        .expect("cf");
    assert!(!cf.factual_outcome);
    assert!(cf.counterfactual_outcome);
    assert!(cf.flipped_outcome);
    // E-value for RR=3.0 is 3 + sqrt(3*2) = 3 + 2.449 = 5.449 -> 5_449 milli!
    assert_eq!(cf.e_value_milli, compute_e_value_milli(3_000));
    assert!((5_448..=5_450).contains(&cf.e_value_milli));

    // (c) Collider: X -> C <- Y (MUST NOT condition on collider C; backdoor set is EMPTY!)
    let collider = StructuralCausalModel::new(vec![
        ScmNode {
            id: "X_cam1".into(),
            unmeasured: false,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y_cam2".into(),
            unmeasured: false,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "C_dashboard_view".into(),
            unmeasured: false,
            parents: BTreeSet::from(["X_cam1".into(), "Y_cam2".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("collider");
    assert_eq!(
        collider
            .check_backdoor_identifiability("X_cam1", "Y_cam2")
            .expect("collider bd"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::new(),
        }
    );

    // (d) M-Bias: U1 -> X, U1 -> C, U2 -> C, U2 -> Y (C is a collider, U1/U2 not common ancestors -> empty set!)
    let m_bias = StructuralCausalModel::new(vec![
        ScmNode {
            id: "U1".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "U2".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "X".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U1".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U2".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "C_collider".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U1".into(), "U2".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("m_bias");
    assert_eq!(
        m_bias
            .check_backdoor_identifiability("X", "Y")
            .expect("m_bias bd"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::new(),
        }
    );
}

#[test]
fn case_3_shared_unobserved_poe_confounder_flags_non_identifiable() {
    let scm = StructuralCausalModel::new(vec![
        ScmNode {
            id: "U_shared_poe_switch".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "cam1_occluded".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U_shared_poe_switch".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "cam2_alert".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U_shared_poe_switch".into(), "cam1_occluded".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("poe scm");

    let verdict = scm
        .check_backdoor_identifiability("cam1_occluded", "cam2_alert")
        .expect("identifiability");
    assert_eq!(
        verdict,
        BackdoorIdentifiability::NonIdentifiableConfounder {
            unmeasured_confounders: BTreeSet::from(["U_shared_poe_switch".into()]),
            witness_code: "ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER",
        }
    );
}

#[test]
fn case_4_and_5_cyclic_dag_refusal_zero_radius_limit_and_plan_digest_invalidation() {
    // Case 4a: Cyclic DAG fails closed (zero panics!).
    let cyclic = StructuralCausalModel::new(vec![
        ScmNode {
            id: "A".into(),
            unmeasured: false,
            parents: BTreeSet::from(["B".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "B".into(),
            unmeasured: false,
            parents: BTreeSet::from(["A".into()]),
            threshold_parents: 1,
        },
    ]);
    assert!(matches!(cyclic, Err(ScmError::CyclicCausalGraph { .. })));

    // Case 4b: Zero-radius limit (eps = 0) reduces R_DRO identically to nominal expected loss!
    let worlds = vec![
        DroWorldPoint {
            world_id: "w1".into(),
            prob_bps: 9_000,
            loss: 10,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "w2".into(),
            prob_bps: 1_000,
            loss: 100,
            protected: true,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 10_000,
        },
    ];
    let c_zero = evaluate_dro_cvar_guard(
        "action:log_only",
        &worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 0,
            cvar_alpha_bps: 9_000,
            dro_loss_budget: 25,
            cvar_tail_budget: 150,
        },
    );
    assert_eq!(
        c_zero.dro_worst_case_loss_bps,
        c_zero.nominal_expected_loss_bps
    );
    assert_eq!(c_zero.classified_as, AffordanceClass::Robust);

    // Case 5: Increasing shift radius eps between plan and commit changes certificate digest
    // AND downgrades Robust -> Probe, cleanly invalidating the prepared plan!
    let c_shifted = evaluate_dro_cvar_guard(
        "action:log_only",
        &worlds,
        DroGuardConfig {
            ambiguity_radius_bps: 2_000, // eps = 0.20 shift!
            cvar_alpha_bps: 9_000,
            dro_loss_budget: 25,
            cvar_tail_budget: 150,
        },
    );
    assert_eq!(c_shifted.dro_worst_case_loss_bps, 37 * 10_000);
    assert_ne!(c_zero.certificate_digest, c_shifted.certificate_digest);
    assert_ne!(c_shifted.classified_as, AffordanceClass::Robust);
}

#[test]
fn case_6_unobserved_confounder_blocked_only_by_observed_mediator_m_returns_m_not_empty() {
    // Hidden U, observed M, X, Y with U -> M -> X -> Y and U -> Y:
    // Empty adjustment set leaves backdoor path X <- M <- U -> Y OPEN!
    // Valid minimal backdoor adjustment set MUST be {"M"}, NEVER empty!
    let scm = StructuralCausalModel::new(vec![
        ScmNode {
            id: "U".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "M".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "X".into(),
            unmeasured: false,
            parents: BTreeSet::from(["M".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y".into(),
            unmeasured: false,
            parents: BTreeSet::from(["X".into(), "U".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("u_m_x_y scm");

    assert_eq!(
        scm.check_backdoor_identifiability("X", "Y")
            .expect("backdoor"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::from(["M".into()]),
        }
    );

    // If M is also unmeasured, no observed set blocks X <- M <- U -> Y -> NonIdentifiableConfounder!
    let scm_unobs = StructuralCausalModel::new(vec![
        ScmNode {
            id: "U".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "M".into(),
            unmeasured: true,
            parents: BTreeSet::from(["U".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "X".into(),
            unmeasured: false,
            parents: BTreeSet::from(["M".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y".into(),
            unmeasured: false,
            parents: BTreeSet::from(["X".into(), "U".into()]),
            threshold_parents: 1,
        },
    ])
    .expect("u_m_unobs scm");

    assert!(matches!(
        scm_unobs
            .check_backdoor_identifiability("X", "Y")
            .expect("backdoor unobs"),
        BackdoorIdentifiability::NonIdentifiableConfounder { .. }
    ));
}
