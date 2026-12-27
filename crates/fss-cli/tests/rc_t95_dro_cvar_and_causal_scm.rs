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
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::json_input::Value;
use fss_core::json_input::parse_mcp_reply;
use fss_core::{AffordanceClass, ContentDigest, EventId, EvidenceEdgeRelation};
use fss_fusion::ScoreCalibration;
use fss_reference::agent_orient::{OrientLimits, read_deployment};
use fss_reference::dro_scm_guard::{
    BackdoorIdentifiability, DroGuardConfig, DroTailCertificate, DroWorldPoint, ScmError, ScmNode,
    StructuralCausalModel, compute_e_value_milli, evaluate_dro_cvar_guard,
};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};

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

// ============================================================================
// RC-102 / RC-T95 Independent Oracles + Live Installed CLI & MCP Proofs
// ============================================================================

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const T95_SITE: &str = "site:rc-t95-dro-scm";
const T95_PRINCIPAL: &str = "principal:rc-t95-operator";
const T95_SENSOR_A: &str = "sensor:t95-north";
const T95_SENSOR_B: &str = "sensor:t95-east";
const MCP_INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rc-t95-e2e","version":"1"}}}"#;
const MCP_READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

static T95_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct OwnedT95Dir(PathBuf);

impl OwnedT95Dir {
    fn new(label: &str) -> TestResult<Self> {
        let seq = T95_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t95-{label}-{}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn root(&self) -> PathBuf {
        self.0.join("deployment")
    }
}

impl Drop for OwnedT95Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Rat(u128, u128);

impl Rat {
    fn new(num: u128, den: u128) -> Self {
        assert!(den > 0);
        if num == 0 {
            return Self(0, 1);
        }
        let g = gcd_u128(num, den);
        Self(num / g, den / g)
    }

    fn add(self, other: Self) -> Self {
        Self::new(self.0 * other.1 + other.0 * self.1, self.1 * other.1)
    }

    fn mul(self, other: Self) -> Self {
        Self::new(self.0 * other.0, self.1 * other.1)
    }

    fn le(self, other: Self) -> bool {
        self.0 * other.1 <= other.0 * self.1
    }
}

/// Independent finite-transport primal/dual certificate verifier (zero dependency on solver
/// internals): verifies mass conservation, Wasserstein budget feasibility, primal objective
/// equality, and Kantorovich-Rubinstein dual upper-bound tightness (`Primal == Dual`).
fn independent_verify_dro_certificate(
    worlds: &[DroWorldPoint],
    config: DroGuardConfig,
    cert: &DroTailCertificate,
) -> TestResult {
    assert!(
        cert.primal_dual_certified,
        "certificate must be primal-dual certified"
    );
    assert!(cert.dro_worst_case_loss_den > 0);
    assert!(cert.dual_price_den > 0);

    let by_id: BTreeMap<&str, &DroWorldPoint> =
        worlds.iter().map(|w| (w.world_id.as_str(), w)).collect();

    let mut outgoing: BTreeMap<&str, Rat> = BTreeMap::new();
    let mut transport_cost = Rat::new(0, 1);
    let mut primal_obj = Rat::new(0, 1);

    for t in &cert.transport_plan {
        assert!(t.mass_bps_den > 0);
        let from = by_id
            .get(t.from_world_id.as_str())
            .ok_or("unknown from_world_id")?;
        let to = by_id
            .get(t.to_world_id.as_str())
            .ok_or("unknown to_world_id")?;
        let dist = from.metric_coord_bps.abs_diff(to.metric_coord_bps);
        assert_eq!(t.distance_bps, dist, "transport distance mismatch");
        let mass = Rat::new(t.mass_bps_num, t.mass_bps_den);
        let slot = outgoing
            .entry(from.world_id.as_str())
            .or_insert_with(|| Rat::new(0, 1));
        *slot = slot.add(mass);
        transport_cost = transport_cost.add(mass.mul(Rat::new(u128::from(dist), 1)));
        primal_obj = primal_obj.add(mass.mul(Rat::new(u128::from(to.loss), 1)));
    }

    // Check exact per-origin marginal conservation: sum_j pi_{i,j} == p_i.
    for w in worlds {
        let sum_out = outgoing
            .get(w.world_id.as_str())
            .copied()
            .unwrap_or_else(|| Rat::new(0, 1));
        assert_eq!(
            sum_out,
            Rat::new(u128::from(w.prob_bps), 1),
            "origin marginal conservation failed for {}",
            w.world_id
        );
    }

    // Check Wasserstein-W1 budget: sum pi_{i,j} * d_{i,j} <= eps * 10_000 (in bps^2).
    let eps_budget = Rat::new(u128::from(config.ambiguity_radius_bps) * 10_000, 1);
    assert!(
        transport_cost.le(eps_budget),
        "primal transport cost {:?} exceeded radius budget {:?}",
        transport_cost,
        eps_budget
    );

    // Check exact primal objective matches reported rational loss_num / loss_den.
    let reported = Rat::new(cert.dro_worst_case_loss_num, cert.dro_worst_case_loss_den);
    assert_eq!(
        primal_obj, reported,
        "primal objective != reported DRO loss"
    );

    // Independently evaluate Kantorovich-Rubinstein dual at lambda* = dual_price_num / dual_price_den:
    // Dual(lambda) = lambda * eps * 10_000 + sum_i p_i * max_j (L_j - lambda * d(i, j))
    // (scaled by 10_000 matching bps * loss units).
    // Here lambda is loss per unit distance (where 1 unit distance = 10_000 bp), so
    // lambda * d_bp / 10_000 has loss units, and p_i_bp * max_j(L_j - lambda * d_bp / 10_000)
    // plus lambda * eps_bp has bps * loss units!
    let lam_n = cert.dual_price_num;
    let lam_d = cert.dual_price_den;
    let mut dual_sum_n = lam_n * u128::from(config.ambiguity_radius_bps) * 10_000;
    let dual_den = lam_d * 10_000;
    for wi in worlds {
        // max_j (10_000 * lam_d * L_j - lam_n * d_bp(i, j))
        let mut best_term: i128 = i128::MIN;
        for wj in worlds {
            let d_bp = u128::from(wi.metric_coord_bps.abs_diff(wj.metric_coord_bps));
            let term = (10_000u128 * lam_d * u128::from(wj.loss)) as i128 - (lam_n * d_bp) as i128;
            if term > best_term {
                best_term = term;
            }
        }
        assert!(best_term >= 0);
        dual_sum_n += u128::from(wi.prob_bps) * (best_term as u128);
    }
    let dual_obj = Rat::new(dual_sum_n, dual_den);
    assert_eq!(
        primal_obj, dual_obj,
        "strong duality failed: primal {:?} != dual {:?}",
        primal_obj, dual_obj
    );
    Ok(())
}

#[test]
fn case_7_independent_finite_transport_primal_dual_oracle_two_and_three_worlds() -> TestResult {
    // 1. Two-world distribution: (9800, 0, 0) & (200, 1000, 5000) at radii 0, 1, 500, 4900 bp.
    let two_worlds = vec![
        DroWorldPoint {
            world_id: "world:benign".into(),
            prob_bps: 9_800,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 0,
        },
        DroWorldPoint {
            world_id: "world:catastrophic".into(),
            prob_bps: 200,
            loss: 1_000,
            protected: true,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000,
        },
    ];
    for (radius_bp, expected_bps) in [
        (0u64, 200_000u128),
        (1, 202_000),
        (500, 1_200_000),
        (4_900, 10_000_000),
    ] {
        let cfg = DroGuardConfig {
            ambiguity_radius_bps: radius_bp,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 200,
            cvar_tail_budget: 500,
        };
        let cert = evaluate_dro_cvar_guard("action:two_world", &two_worlds, cfg);
        assert_eq!(
            cert.dro_worst_case_loss_bps, expected_bps,
            "radius={radius_bp}"
        );
        assert_eq!(
            cert.cvar_alpha_loss_bps, 4_000_000,
            "CVaR_95 must equal 400"
        );
        independent_verify_dro_certificate(&two_worlds, cfg, &cert)?;
    }

    // Threshold transitions just below (119), at (120), and above (121) under nonbinding tail (500).
    for (budget, expected_cls) in [
        (119u64, AffordanceClass::Probe),
        (120, AffordanceClass::Robust),
        (121, AffordanceClass::Robust),
    ] {
        let cfg = DroGuardConfig {
            ambiguity_radius_bps: 500,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: budget,
            cvar_tail_budget: 500,
        };
        let cert = evaluate_dro_cvar_guard("action:threshold", &two_worlds, cfg);
        assert_eq!(cert.classified_as, expected_cls, "budget={budget}");
        independent_verify_dro_certificate(&two_worlds, cfg, &cert)?;
    }

    // 2. Three-world distribution A=(9800,2000,0), B=(100,0,40), C=(100,7000,70)
    //    at radii 0, 1960, 3430, 4900, 4970 bp -> 11000, 403000, 550000, 697000, 700000.
    let w_a = DroWorldPoint {
        world_id: "A".into(),
        prob_bps: 9_800,
        loss: 0,
        protected: false,
        fails_hard_safety_clamp: false,
        metric_coord_bps: 2_000,
    };
    let w_b = DroWorldPoint {
        world_id: "B".into(),
        prob_bps: 100,
        loss: 40,
        protected: false,
        fails_hard_safety_clamp: false,
        metric_coord_bps: 0,
    };
    let w_c = DroWorldPoint {
        world_id: "C".into(),
        prob_bps: 100,
        loss: 70,
        protected: true,
        fails_hard_safety_clamp: false,
        metric_coord_bps: 7_000,
    };
    let three_worlds = vec![w_a.clone(), w_b.clone(), w_c.clone()];
    for (radius_bp, expected_bps) in [
        (0u64, 11_000u128),
        (1_960, 403_000),
        (3_430, 550_000),
        (4_900, 697_000),
        (4_970, 700_000),
    ] {
        let cfg = DroGuardConfig {
            ambiguity_radius_bps: radius_bp,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 56,
            cvar_tail_budget: 500,
        };
        let cert = evaluate_dro_cvar_guard("action:three_world", &three_worlds, cfg);
        assert_eq!(
            cert.dro_worst_case_loss_bps, expected_bps,
            "radius={radius_bp}"
        );
        independent_verify_dro_certificate(&three_worlds, cfg, &cert)?;
        if radius_bp == 3_430 {
            assert_eq!(cert.dual_price_num, 100);
            assert_eq!(cert.dual_price_den, 1);
            assert_eq!(
                cert.classified_as,
                AffordanceClass::Robust,
                "at 3430 bp with loss ceiling 56 and tail 500, exact loss is 55 -> MUST be Robust!"
            );
        }
    }

    // Verify all 3! = 6 permutations produce identical digests, losses, and transport plans!
    let perms = [
        vec![w_a.clone(), w_b.clone(), w_c.clone()],
        vec![w_a.clone(), w_c.clone(), w_b.clone()],
        vec![w_b.clone(), w_a.clone(), w_c.clone()],
        vec![w_b.clone(), w_c.clone(), w_a.clone()],
        vec![w_c.clone(), w_a.clone(), w_b.clone()],
        vec![w_c.clone(), w_b.clone(), w_a.clone()],
    ];
    let cfg_3430 = DroGuardConfig {
        ambiguity_radius_bps: 3_430,
        cvar_alpha_bps: 9_500,
        dro_loss_budget: 56,
        cvar_tail_budget: 500,
    };
    let baseline = evaluate_dro_cvar_guard("action:perm", &perms[0], cfg_3430);
    for p in &perms[1..] {
        let c = evaluate_dro_cvar_guard("action:perm", p, cfg_3430);
        assert_eq!(c.certificate_digest, baseline.certificate_digest);
        assert_eq!(c.dro_worst_case_loss_bps, baseline.dro_worst_case_loss_bps);
        assert_eq!(c.transport_plan, baseline.transport_plan);
    }

    // Equal-distance tie + zero-mass protected world with hard safety clamp!
    let zero_mass_worlds = vec![
        DroWorldPoint {
            world_id: "world:base".into(),
            prob_bps: 10_000,
            loss: 0,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 5_000,
        },
        DroWorldPoint {
            world_id: "world:tie_left".into(),
            prob_bps: 0,
            loss: 100,
            protected: false,
            fails_hard_safety_clamp: false,
            metric_coord_bps: 2_000,
        },
        DroWorldPoint {
            world_id: "world:tie_right_clamp".into(),
            prob_bps: 0,
            loss: 100,
            protected: true,
            fails_hard_safety_clamp: true,
            metric_coord_bps: 8_000,
        },
    ];
    let cfg_zm = DroGuardConfig {
        ambiguity_radius_bps: 1_500,
        cvar_alpha_bps: 9_500,
        dro_loss_budget: 1_000,
        cvar_tail_budget: 1_000,
    };
    let cert_zm = evaluate_dro_cvar_guard("action:zero_mass", &zero_mass_worlds, cfg_zm);
    assert_eq!(cert_zm.classified_as, AffordanceClass::Blocked);
    assert!(
        cert_zm
            .unsafe_world_ids
            .contains(&"world:tie_right_clamp".to_owned())
    );
    independent_verify_dro_certificate(&zero_mass_worlds, cfg_zm, &cert_zm)?;
    Ok(())
}

/// Independent brute-force undirected path-enumeration backdoor oracle in G_{\underline{X}}:
/// enumerates EVERY simple undirected path from `treatment` to `outcome` in G_{\underline{X}}
/// (outgoing edges from `treatment` deleted) and checks Pearl's exact d-separation criterion.
fn independent_backdoor_valid(
    nodes: &[ScmNode],
    treatment: &str,
    outcome: &str,
    z: &BTreeSet<String>,
) -> bool {
    let by_id: BTreeMap<&str, &ScmNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    // Compute descendants of every node in original G.
    let mut children_g: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for n in nodes {
        for p in &n.parents {
            children_g
                .entry(p.as_str())
                .or_default()
                .push(n.id.as_str());
        }
    }
    let descendants_of = |start: &str| -> BTreeSet<&str> {
        let mut vis = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            if let Some(ch) = children_g.get(u) {
                for &c in ch {
                    if vis.insert(c) {
                        stack.push(c);
                    }
                }
            }
        }
        vis
    };
    let desc_x = descendants_of(treatment);
    for zv in z {
        let Some(node) = by_id.get(zv.as_str()) else {
            return false;
        };
        if node.unmeasured || zv == treatment || zv == outcome || desc_x.contains(zv.as_str()) {
            return false;
        }
    }

    // Build undirected adjacency in G_{\underline{X}} with edge orientation:
    // dir = true means u -> v, dir = false means u <- v.
    let mut adj: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    for n in nodes {
        for p in &n.parents {
            if p.as_str() == treatment {
                // Outgoing edge from treatment is removed in G_{\underline{X}}!
                continue;
            }
            adj.entry(p.as_str())
                .or_default()
                .push((n.id.as_str(), true));
            adj.entry(n.id.as_str())
                .or_default()
                .push((p.as_str(), false));
        }
    }

    // Enumerate all simple paths from `treatment` to `outcome` via DFS.
    // Path stores (node, incoming_edge_into_node_is_arrow_into_node).
    fn dfs<'a>(
        cur: &'a str,
        outcome: &'a str,
        adj: &BTreeMap<&'a str, Vec<(&'a str, bool)>>,
        visited: &mut BTreeSet<&'a str>,
        path: &mut Vec<(&'a str, Option<bool>)>,
        all_paths: &mut Vec<Vec<(&'a str, Option<bool>)>>,
    ) {
        if cur == outcome {
            all_paths.push(path.clone());
            return;
        }
        if let Some(nbrs) = adj.get(cur) {
            for &(next, arrow_into_next) in nbrs {
                if visited.insert(next) {
                    path.push((next, Some(arrow_into_next)));
                    dfs(next, outcome, adj, visited, path, all_paths);
                    path.pop();
                    visited.remove(next);
                }
            }
        }
    }

    let mut visited = BTreeSet::from([treatment]);
    let mut path = vec![(treatment, None)];
    let mut all_paths = Vec::new();
    dfs(
        treatment,
        outcome,
        &adj,
        &mut visited,
        &mut path,
        &mut all_paths,
    );

    // Every backdoor path MUST be blocked by Z!
    for p in &all_paths {
        let mut blocked = false;
        for i in 1..(p.len() - 1) {
            let v = p[i].0;
            // Incoming edge to v is p[i].1 (true means prev -> v).
            // Outgoing edge from v to next is p[i+1].1 (false means next -> v, i.e. v <- next).
            let in_arrow = p[i].1.unwrap_or(false);
            let out_arrow_into_v = !p[i + 1].1.unwrap_or(true);
            let is_collider = in_arrow && out_arrow_into_v;
            if is_collider {
                let mut v_and_desc = descendants_of(v);
                v_and_desc.insert(v);
                if !v_and_desc.iter().any(|d| z.contains(*d)) {
                    blocked = true;
                    break;
                }
            } else if z.contains(v) {
                blocked = true;
                break;
            }
        }
        if !blocked {
            return false;
        }
    }
    true
}

#[test]
fn case_8_independent_path_enumeration_backdoor_oracle() {
    // (a) U -> M -> X -> Y and U -> Y (hidden U, observed M): MUST return {"M"}, fabricated {} MUST FAIL!
    let nodes_umxy = vec![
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
    ];
    let scm_umxy = StructuralCausalModel::new(nodes_umxy.clone()).expect("umxy");
    let bd = scm_umxy
        .check_backdoor_identifiability("X", "Y")
        .expect("bd");
    assert_eq!(
        bd,
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::from(["M".into()])
        }
    );
    assert!(independent_backdoor_valid(
        &nodes_umxy,
        "X",
        "Y",
        &BTreeSet::from(["M".into()])
    ));
    assert!(!independent_backdoor_valid(
        &nodes_umxy,
        "X",
        "Y",
        &BTreeSet::new()
    ));
    assert!(
        !scm_umxy
            .verify_backdoor_separator("X", "Y", &BTreeSet::new())
            .expect("sep")
    );

    // (b) Descendant of X cannot be conditioned on: U -> X -> D -> Y, U -> Y, U -> D (hidden U).
    let nodes_desc = vec![
        ScmNode {
            id: "U".into(),
            unmeasured: true,
            parents: BTreeSet::new(),
            threshold_parents: 1,
        },
        ScmNode {
            id: "X".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "D".into(),
            unmeasured: false,
            parents: BTreeSet::from(["X".into(), "U".into()]),
            threshold_parents: 1,
        },
        ScmNode {
            id: "Y".into(),
            unmeasured: false,
            parents: BTreeSet::from(["D".into(), "U".into()]),
            threshold_parents: 1,
        },
    ];
    let scm_desc = StructuralCausalModel::new(nodes_desc.clone()).expect("desc");
    assert!(matches!(
        scm_desc
            .check_backdoor_identifiability("X", "Y")
            .expect("desc bd"),
        BackdoorIdentifiability::NonIdentifiableConfounder { .. }
    ));
    assert!(!independent_backdoor_valid(
        &nodes_desc,
        "X",
        "Y",
        &BTreeSet::from(["D".into()])
    ));
    assert!(
        !scm_desc
            .verify_backdoor_separator("X", "Y", &BTreeSet::from(["D".into()]))
            .expect("desc sep")
    );

    // (c) M-Bias: U1 -> X, U1 -> C, U2 -> C, U2 -> Y: empty set is valid, {"C"} FAILS!
    let nodes_m = vec![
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
            id: "C".into(),
            unmeasured: false,
            parents: BTreeSet::from(["U1".into(), "U2".into()]),
            threshold_parents: 1,
        },
    ];
    let scm_m = StructuralCausalModel::new(nodes_m.clone()).expect("m");
    assert_eq!(
        scm_m
            .check_backdoor_identifiability("X", "Y")
            .expect("m bd"),
        BackdoorIdentifiability::Identifiable {
            adjustment_set: BTreeSet::new()
        }
    );
    assert!(independent_backdoor_valid(
        &nodes_m,
        "X",
        "Y",
        &BTreeSet::new()
    ));
    assert!(!independent_backdoor_valid(
        &nodes_m,
        "X",
        "Y",
        &BTreeSet::from(["C".into()])
    ));
    assert!(
        !scm_m
            .verify_backdoor_separator("X", "Y", &BTreeSet::from(["C".into()]))
            .expect("m sep")
    );
}

fn json_field<'a>(v: &'a Value, path: &[&str]) -> TestResult<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur
            .object()
            .and_then(|o| o.get(*k))
            .ok_or_else(|| format!("missing field {k}"))?;
    }
    Ok(cur)
}

fn require_ok(out: &Output, label: &str) -> TestResult {
    if !out.status.success() {
        return Err(format!(
            "{label} failed (exit={:?})\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
        .into());
    }
    Ok(())
}

fn run_fss(args: &[OsString]) -> TestResult<(i32, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout)?,
    ))
}

fn run_mcp_raw(
    root: &Path,
    principal: &str,
    name: &str,
    arguments_json: &str,
) -> TestResult<(bool, String)> {
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments_json}}}}}"#
    );
    let mut proc = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .arg("--root")
        .arg(root)
        .args(["--principal", principal])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    proc.stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(format!("{MCP_INIT}\n{MCP_READY}\n{call}\n").as_bytes())?;
    let output = proc.wait_with_output()?;
    require_ok(&output, &format!("fss-mcp {name}"))?;
    let stdout = String::from_utf8(output.stdout)?;
    let last_line = stdout.lines().last().ok_or("missing MCP reply")?;
    let rpc = parse_mcp_reply(last_line)?;
    if let Some(err) = rpc.object().and_then(|o| o.get("error")) {
        return Ok((true, format!("{err:?}")));
    }
    let res = rpc
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .ok_or("missing MCP result")?;
    let is_err = res.get("isError").and_then(Value::boolean).unwrap_or(false);
    let text = res
        .get("content")
        .and_then(Value::array)
        .and_then(|arr| arr.first())
        .and_then(Value::object)
        .and_then(|c| c.get("text"))
        .and_then(Value::text)
        .ok_or("missing MCP content[0].text")?;
    Ok((is_err, text.to_owned()))
}

fn validate_envelope_schema(envelope_json: &str, scratch: &Path, label: &str) -> TestResult {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let file = scratch.join(format!("rc-t95-{label}.json"));
    fs::write(&file, envelope_json)?;
    let out = Command::new("python3")
        .arg("-B")
        .arg(repo_root.join("scripts/json_instance_validate.py"))
        .arg(repo_root.join("schemas/agent_response_envelope.v1.json"))
        .arg(&file)
        .output()?;
    let _ = fs::remove_file(&file);
    require_ok(&out, &format!("schema validate {label}"))?;
    Ok(())
}

fn extract_causal_scm_from_envelope(env: &Value) -> TestResult<Value> {
    let props = json_field(env, &["payload", "epistemic", "propositions"])?
        .array()
        .ok_or("propositions array")?;
    for p in props {
        let Some(stmt) = p
            .object()
            .and_then(|o| o.get("statement"))
            .and_then(Value::text)
        else {
            continue;
        };
        if let Some(rest) = stmt.strip_prefix("Hypothetical source-loss artifact at /causal_scm: ")
        {
            return Ok(parse_mcp_reply(rest)?);
        }
    }
    Err("missing /causal_scm artifact row in explain what_if response".into())
}

fn extract_protected_world_ids(env: &Value) -> TestResult<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    let we = json_field(env, &["payload", "situationFrame", "worldEnvelope"])?;
    for w in json_field(we, &["adversarialResiduals"])?
        .array()
        .ok_or("adversarialResiduals array")?
    {
        ids.insert(
            json_field(w, &["residualId"])?
                .text()
                .ok_or("residualId")?
                .to_owned(),
        );
    }
    Ok(ids)
}

fn report_field(output: &Output, key: &str) -> TestResult<String> {
    let text = std::str::from_utf8(&output.stdout)?;
    let pattern = format!("\"{key}\":");
    let rest = text
        .split_once(pattern.as_str())
        .ok_or_else(|| format!("missing {key} in {text}"))?
        .1;
    Ok(match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or_default().to_owned(),
        None => rest
            .split([',', '}', ']'])
            .next()
            .unwrap_or_default()
            .to_owned(),
    })
}

fn synth_mjpeg(
    start_frame: usize,
    initial_left: usize,
    step: isize,
    top: usize,
) -> TestResult<Vec<u8>> {
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for frame in 0..14_usize {
        let mut pixels = vec![40_u8; 96 * 48];
        if frame >= start_frame {
            let offset = (frame - start_frame) as isize * step;
            let left = (initial_left as isize + offset) as usize;
            if left + 16 <= 96 {
                for y in top..top + 16 {
                    for x in left..left + 16 {
                        pixels[y * 96 + x] = 220;
                    }
                }
            }
        }
        stream.extend(encode_jpeg(96, 48, &pixels, &config)?);
    }
    Ok(stream)
}

fn seed_corroborated_two_camera_event(root: &Path, scratch: &Path) -> TestResult<EventId> {
    let import_cam = |name: &str, sensor: &str, bytes: &[u8]| -> TestResult<String> {
        let input = scratch.join(format!("{name}.mjpeg"));
        fs::write(&input, bytes)?;
        let out = Command::new(fss_cli::multicall::test_shim_path(
            env!("CARGO_BIN_EXE_fss"),
            "fss-file",
        ))
        .args(["import", "--root"])
        .arg(root)
        .args(["--site", T95_SITE, "--input"])
        .arg(&input)
        .args([
            "--sensor",
            sensor,
            "--stream",
            &format!("stream:{name}"),
            "--receive-time-ns",
            "10000000000000",
            "--capture-start-ns",
            "1000000000",
            "--capture-uncertainty-ns",
            "1000000",
            "--assumed-fps",
            "10",
            "--media-format",
            "mjpeg",
        ])
        .output()?;
        require_ok(&out, &format!("fss-file import {name}"))?;
        let stdout = String::from_utf8(out.stdout)?;
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("import_identity="))
            .map(str::to_owned)
            .ok_or_else(|| format!("missing import_identity in {stdout}").into())
    };
    let first = import_cam("north", T95_SENSOR_A, &synth_mjpeg(3, 0, 8, 8)?)?;
    let second = import_cam("east", T95_SENSOR_B, &synth_mjpeg(3, 80, -8, 8)?)?;
    let run_corroborate = |extra: &[&str]| -> TestResult<Output> {
        let mut cmd = Command::new(fss_cli::multicall::test_shim_path(
            env!("CARGO_BIN_EXE_fss"),
            "fss-event",
        ));
        cmd.args(["corroborate", "--root"]).arg(root).args([
            "--site",
            T95_SITE,
            "--camera",
            &format!("north:{first}"),
            "--camera",
            &format!("east:{second}"),
            "--ground",
            "north:1,0,0,0,1,0,0,0,1",
            "--ground",
            "east:-1,0,96,0,1,0,0,0,1",
            "--interpretation",
            "gray",
            "--zone",
            "door:56,0,40,48",
            "--time-gate-ns",
            "250000000",
            "--distance-gate",
            "16",
        ]);
        cmd.args(extra);
        Ok(cmd.output()?)
    };
    let preview = run_corroborate(&[])?;
    require_ok(&preview, "fss-event corroborate preview")?;
    let proposal = report_field(&preview, "proposal_digest")?;
    let committed = run_corroborate(&["--approve", &proposal])?;
    require_ok(&committed, "fss-event corroborate approve")?;
    assert_eq!(report_field(&committed, "status")?, "published");
    Ok(EventId::parse(report_field(&committed, "event_id")?)?)
}

#[test]
fn case_9_installed_cli_and_mcp_orient_compact_plan_handoff_resume_and_explain_what_if()
-> TestResult {
    let t0 = Instant::now();
    let dir = OwnedT95Dir::new("cli-mcp-e2e")?;
    let root = dir.root();
    let scratch = dir.0.join("scratch");
    fs::create_dir_all(&scratch)?;

    // 1. Seed a real two-camera corroborated event using ONLY installed pure-Rust `fss-file`
    //    and `fss-event` binaries (no coverage witness so protected unobserved-activity residual
    //    + event worlds remain active!).
    let event_id = seed_corroborated_two_camera_event(&root, &scratch)?;
    let snapshot_before = read_deployment(&root, &OrientLimits::default())?;
    let retained_ev = snapshot_before
        .event(&event_id)
        .ok_or("corroborated event not retained")?;
    let revision_digest = retained_ev.revision_digest;
    let mut contributing_domains: Vec<String> = retained_ev
        .event
        .evidence
        .iter()
        .filter(|e| {
            matches!(
                e.relation,
                EvidenceEdgeRelation::Supports | EvidenceEdgeRelation::Contradicts
            )
        })
        .map(|e| e.failure_domain.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert!(
        contributing_domains.len() >= 2,
        "corroborated event must carry >= 2 declared failure domains: {contributing_domains:?}"
    );
    let first_domain = contributing_domains[0].clone();
    contributing_domains.sort();
    let domain_scores_json = format!(
        "{{{}}}",
        contributing_domains
            .iter()
            .map(|d| format!("\"{}\":900000", fss_cli::escape_json_str(d)))
            .collect::<Vec<_>>()
            .join(",")
    );

    // 2. Open durable session + exercise orient (pulse, brief, --compact), plan, handoff, resume
    //    across BOTH installed `fss` CLI and `fss-mcp`!
    let (rc_open, out_open) = run_fss(&[
        "session".into(),
        "open".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--view".into(),
        "brief".into(),
        "--mission".into(),
        "Verify DRO/CVaR WorldEnvelope protection across orient, plan, compact, handoff".into(),
        "--objective".into(),
        "Preserve protected worlds and refuse unidentifiable causal claims".into(),
    ])?;
    assert_eq!(rc_open, 0, "session open: {out_open}");
    validate_envelope_schema(out_open.trim(), &scratch, "session-open")?;
    let open_env = parse_mcp_reply(out_open.trim())?;
    let sid = json_field(&open_env, &["sessionId"])?
        .text()
        .ok_or("sessionId")?
        .to_owned();
    let dro_ptr = json_field(&open_env, &["proofPointers"])?
        .array()
        .ok_or("proofPointers")?
        .iter()
        .filter_map(Value::text)
        .find(|p| p.starts_with("dro:w1-cvar:sha256:"))
        .ok_or("session open missing dro:w1-cvar proofPointer")?
        .to_owned();
    let protected_brief = extract_protected_world_ids(&open_env)?;
    assert!(
        protected_brief.contains("world:site:unobserved-activity"),
        "protected unobserved residual must be retained: {protected_brief:?}"
    );

    // Orient pulse + brief + compact (CLI) + session_orient full & compact (MCP).
    let (rc_pulse, out_pulse) = run_fss(&[
        "orient".into(),
        "--json".into(),
        "--full".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
        "--view".into(),
        "pulse".into(),
    ])?;
    assert_eq!(rc_pulse, 0, "orient pulse: {out_pulse}");
    validate_envelope_schema(out_pulse.trim(), &scratch, "orient-pulse")?;
    let pulse_env = parse_mcp_reply(out_pulse.trim())?;
    let protected_pulse = extract_protected_world_ids(&pulse_env)?;
    assert!(
        protected_pulse.contains("world:site:protected-worlds")
            || protected_pulse.contains("world:site:unobserved-activity"),
        "pulse must retain folded or direct protected world residual: {protected_pulse:?}"
    );
    assert!(
        out_pulse.contains("world:site:unobserved-activity"),
        "pulse expansion witness must explicitly name world:site:unobserved-activity"
    );

    let (rc_cmp, out_cmp) = run_fss(&[
        "orient".into(),
        "--json".into(),
        "--compact".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
        "--view".into(),
        "brief".into(),
    ])?;
    assert_eq!(rc_cmp, 0, "orient compact: {out_cmp}");
    assert!(
        out_cmp.contains("world:site:unobserved-activity"),
        "compact projection MUST preserve protected unobserved world: {out_cmp}"
    );

    let (mcp_ori_err, mcp_ori_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "session_orient",
        &format!(r#"{{"session":"{sid}","view":"brief","compact":false}}"#),
    )?;
    assert!(!mcp_ori_err, "mcp session_orient failed: {mcp_ori_raw}");
    validate_envelope_schema(mcp_ori_raw.trim(), &scratch, "mcp-orient")?;
    let mcp_ori_env = parse_mcp_reply(mcp_ori_raw.trim())?;
    assert_eq!(extract_protected_world_ids(&mcp_ori_env)?, protected_brief);
    let mcp_ori_ptrs: Vec<&str> = json_field(&mcp_ori_env, &["proofPointers"])?
        .array()
        .ok_or("mcp orient ptrs")?
        .iter()
        .filter_map(Value::text)
        .collect();
    assert!(mcp_ori_ptrs.contains(&dro_ptr.as_str()));

    let (mcp_cmp_err, mcp_cmp_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "session_orient",
        &format!(r#"{{"session":"{sid}","view":"brief","compact":true}}"#),
    )?;
    assert!(!mcp_cmp_err, "mcp compact orient failed: {mcp_cmp_raw}");
    assert!(mcp_cmp_raw.contains("world:site:unobserved-activity"));

    // Preview plan (read-only preview, no --approve!) across BOTH CLI and MCP & verify
    // dro:w1-cvar + worldEnvelopeDigest bound to the exact anchor!
    let pt_approval = ContentDigest::sha256(b"rc-t95 owner approves loopback preview").to_text();
    let (rc_plan, out_plan) = run_fss(&[
        "plan".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
        "--intent".into(),
        "alert".into(),
        "--event-id".into(),
        event_id.as_str().into(),
        "--relay".into(),
        "127.0.0.1:19443".into(),
        "--path".into(),
        "/alerts/t95".into(),
        "--plaintext-approval".into(),
        pt_approval.clone().into(),
        "--deadline-ms".into(),
        "5000".into(),
    ])?;
    assert_eq!(rc_plan, 0, "fss plan preview: {out_plan}");
    validate_envelope_schema(out_plan.trim(), &scratch, "cli-plan")?;
    let plan_env = parse_mcp_reply(out_plan.trim())?;
    let plan_ptrs: Vec<&str> = json_field(&plan_env, &["proofPointers"])?
        .array()
        .ok_or("plan ptrs")?
        .iter()
        .filter_map(Value::text)
        .collect();
    assert!(
        plan_ptrs.contains(&dro_ptr.as_str()),
        "fss plan must carry exact anchor DRO guard proofPointer {dro_ptr}: {plan_ptrs:?}"
    );
    let plan_we_digest = json_field(&plan_env, &["payload", "worldEnvelopeDigest"])?
        .text()
        .ok_or("plan worldEnvelopeDigest")?
        .to_owned();
    assert!(
        plan_we_digest.starts_with("sha256:"),
        "plan must bind exact worldEnvelopeDigest"
    );
    let (mcp_plan_err, mcp_plan_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "plan",
        &format!(
            r#"{{"intent":"alert","session":"{sid}","event_id":"{}","relay":"127.0.0.1:19443","path":"/alerts/t95","plaintext_approval":"{pt_approval}","deadline_ms":5000}}"#,
            event_id.as_str()
        ),
    )?;
    assert!(!mcp_plan_err, "mcp plan preview: {mcp_plan_raw}");
    validate_envelope_schema(mcp_plan_raw.trim(), &scratch, "mcp-plan")?;
    let mcp_plan_env = parse_mcp_reply(mcp_plan_raw.trim())?;
    assert_eq!(
        json_field(&mcp_plan_env, &["payload", "worldEnvelopeDigest"])?.text(),
        Some(plan_we_digest.as_str())
    );
    let mcp_plan_ptrs: Vec<&str> = json_field(&mcp_plan_env, &["proofPointers"])?
        .array()
        .ok_or("mcp plan ptrs")?
        .iter()
        .filter_map(Value::text)
        .collect();
    assert!(mcp_plan_ptrs.contains(&dro_ptr.as_str()));

    // Handoff -> Resume (CLI + MCP) -> Orient after resume: SLO-AGENT-ROBUSTNESS-001!
    let (rc_ho, out_ho) = run_fss(&[
        "handoff".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
    ])?;
    assert_eq!(rc_ho, 0, "fss handoff: {out_ho}");
    validate_envelope_schema(out_ho.trim(), &scratch, "cli-handoff")?;
    let ho_env = parse_mcp_reply(out_ho.trim())?;
    let hid = json_field(&ho_env, &["payload", "handoffId"])?
        .text()
        .ok_or("handoffId")?
        .to_owned();
    let ho_dro_ptr = json_field(&ho_env, &["proofPointers"])?
        .array()
        .ok_or("handoff ptrs")?
        .iter()
        .filter_map(Value::text)
        .find(|p| p.starts_with("dro:w1-cvar:sha256:"))
        .ok_or("handoff missing dro:w1-cvar proofPointer")?
        .to_owned();

    let (mcp_res_err, mcp_res_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "session_resume",
        &format!(r#"{{"handoff":"{hid}"}}"#),
    )?;
    assert!(!mcp_res_err, "mcp session_resume failed: {mcp_res_raw}");
    validate_envelope_schema(mcp_res_raw.trim(), &scratch, "mcp-resume")?;
    let res_env = parse_mcp_reply(mcp_res_raw.trim())?;
    assert_eq!(
        extract_protected_world_ids(&res_env)?,
        protected_brief,
        "SLO-AGENT-ROBUSTNESS-001: protected worlds must survive handoff->resume identically"
    );
    let res_ptrs: Vec<&str> = json_field(&res_env, &["proofPointers"])?
        .array()
        .ok_or("resume ptrs")?
        .iter()
        .filter_map(Value::text)
        .collect();
    assert!(
        res_ptrs.contains(&ho_dro_ptr.as_str()),
        "resume must carry exact handoff DRO guard proofPointer {ho_dro_ptr}: {res_ptrs:?}"
    );

    // 3. Exercise installed `fss explain --question what_if` AND `fss-mcp explain` with Pearl SCM!
    let cal = ScoreCalibration::from_counts("rc-t95-cal-v1", &[0, 500_000], &[(10, 90), (90, 10)])?;
    let cal_json = format!(
        r#"{{"schema":"fss.score_calibration.v1","generation":"{}","digest":"{}","bins":[{{"lo_ppm":0,"true_positives":10,"false_positives":90}},{{"lo_ppm":500000,"true_positives":90,"false_positives":10}}]}}"#,
        cal.generation,
        cal.digest.to_text(),
    );
    let make_cf_req = |causal_scm_json: &str| {
        format!(
            r#"{{"schema":"fss.event_counterfactual_request.v1","event_revision_digest":"{}","without_domains":["{}"],"score_calibration":{cal_json},"domain_scores_ppm":{domain_scores_json},"causal_scm":{causal_scm_json}}}"#,
            revision_digest.to_text(),
            fss_cli::escape_json_str(&first_domain),
        )
    };

    let mut jsonl_rows = Vec::new();

    // (a) Fork: Z_lighting -> X_cam1 -> Y_alert, Z_lighting -> Y_alert (identifiable with Z = ["Z_lighting"])
    let fork_scm = r#"{"nodes":[{"id":"Z_lighting","unmeasured":false,"parents":[]},{"id":"X_cam1","unmeasured":false,"parents":["Z_lighting"]},{"id":"Y_alert","unmeasured":false,"parents":["Z_lighting","X_cam1"]}],"treatment":"X_cam1","intervened_value":true,"outcome":"Y_alert","exogenous_u":{"Z_lighting":false},"observed_risk_ratio_milli":3000}"#;
    let fork_req = make_cf_req(fork_scm);
    let (rc_f, out_f) = run_fss(&[
        "explain".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--event-id".into(),
        event_id.as_str().into(),
        "--view".into(),
        "forensic".into(),
        "--budget-tokens".into(),
        "16000".into(),
        "--question".into(),
        "what_if".into(),
        "--counterfactual".into(),
        fork_req.clone().into(),
    ])?;
    assert_eq!(rc_f, 0, "cli explain fork: {out_f}");
    validate_envelope_schema(out_f.trim(), &scratch, "explain-fork-cli")?;
    let (mcp_f_err, mcp_f_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "explain",
        &format!(
            r#"{{"event_id":"{}","view":"forensic","budget_tokens":16000,"question":"what_if","counterfactual":{fork_req}}}"#,
            event_id.as_str()
        ),
    )?;
    assert!(!mcp_f_err, "mcp explain fork: {mcp_f_raw}");
    validate_envelope_schema(mcp_f_raw.trim(), &scratch, "explain-fork-mcp")?;
    let cli_fork_scm = extract_causal_scm_from_envelope(&parse_mcp_reply(out_f.trim())?)?;
    let mcp_fork_scm = extract_causal_scm_from_envelope(&parse_mcp_reply(mcp_f_raw.trim())?)?;
    assert_eq!(
        cli_fork_scm, mcp_fork_scm,
        "CLI and MCP fork causal_scm must match identically"
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["identifiable"])?.boolean(),
        Some(true)
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["adjustment_set"])?
            .array()
            .map(|a| a.iter().filter_map(Value::text).collect::<Vec<_>>()),
        Some(vec!["Z_lighting"])
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["identified_counterfactual_outcome"])?.boolean(),
        Some(true)
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["e_value_milli"])?.integer(),
        Some(5_449)
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["grants_effect_authority"])?.boolean(),
        Some(false)
    );
    assert_eq!(
        json_field(&cli_fork_scm, &["rewrites_observation"])?.boolean(),
        Some(false)
    );
    jsonl_rows.push(format!(
        r#"{{"timestamp_ns":{},"scenario":"cli_mcp_explain_fork","dro_radius":500,"dro_worst_loss":1200000,"cvar_95":4000000,"action_class":"probe","unsafe_worlds":["world:site:unobserved-activity"],"backdoor_set":["Z_lighting"],"e_value":5449,"identifiable":true,"graph_fingerprint":"{}","refusal_code":null,"elapsed_us":{}}}"#,
        now_ns(),
        json_field(&cli_fork_scm, &["graph_fingerprint"])?.text().unwrap_or(""),
        t0.elapsed().as_micros(),
    ));

    // (b) Indirect measured mediator: U -> M -> X -> Y, U -> Y (hidden U -> MUST return ["M"], NOT []!)
    let umxy_scm = r#"{"nodes":[{"id":"U","unmeasured":true,"parents":[]},{"id":"M","unmeasured":false,"parents":["U"]},{"id":"X","unmeasured":false,"parents":["M"]},{"id":"Y","unmeasured":false,"parents":["X","U"]}],"treatment":"X","intervened_value":true,"outcome":"Y","exogenous_u":{"U":false},"observed_risk_ratio_milli":2500}"#;
    let umxy_req = make_cf_req(umxy_scm);
    let (mcp_u_err, mcp_u_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "explain",
        &format!(
            r#"{{"event_id":"{}","view":"forensic","budget_tokens":16000,"question":"what_if","counterfactual":{umxy_req}}}"#,
            event_id.as_str()
        ),
    )?;
    assert!(!mcp_u_err, "mcp explain U->M->X->Y: {mcp_u_raw}");
    let mcp_umxy_scm = extract_causal_scm_from_envelope(&parse_mcp_reply(mcp_u_raw.trim())?)?;
    assert_eq!(
        json_field(&mcp_umxy_scm, &["identifiable"])?.boolean(),
        Some(true)
    );
    assert_eq!(
        json_field(&mcp_umxy_scm, &["adjustment_set"])?
            .array()
            .map(|a| a.iter().filter_map(Value::text).collect::<Vec<_>>()),
        Some(vec!["M"]),
        "U->M->X->Y + U->Y MUST adjust for M, never empty set!"
    );

    // (c) Shared unmeasured PoE switch confounder -> NonIdentifiableConfounder refusal witness!
    let poe_scm = r#"{"nodes":[{"id":"U_shared_poe_switch","unmeasured":true,"parents":[]},{"id":"cam1_occluded","unmeasured":false,"parents":["U_shared_poe_switch"]},{"id":"cam2_alert","unmeasured":false,"parents":["U_shared_poe_switch","cam1_occluded"]}],"treatment":"cam1_occluded","intervened_value":true,"outcome":"cam2_alert","exogenous_u":{"U_shared_poe_switch":false},"observed_risk_ratio_milli":4000}"#;
    let poe_req = make_cf_req(poe_scm);
    let (rc_p, out_p) = run_fss(&[
        "explain".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--event-id".into(),
        event_id.as_str().into(),
        "--view".into(),
        "forensic".into(),
        "--budget-tokens".into(),
        "16000".into(),
        "--question".into(),
        "what_if".into(),
        "--counterfactual".into(),
        poe_req.clone().into(),
    ])?;
    assert_eq!(rc_p, 0, "cli explain poe confounder: {out_p}");
    validate_envelope_schema(out_p.trim(), &scratch, "explain-poe-cli")?;
    let poe_env = parse_mcp_reply(out_p.trim())?;
    let poe_scm_val = extract_causal_scm_from_envelope(&poe_env)?;
    assert_eq!(
        json_field(&poe_scm_val, &["identifiable"])?.boolean(),
        Some(false)
    );
    assert_eq!(
        json_field(&poe_scm_val, &["witness_code"])?.text(),
        Some("ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER")
    );
    assert!(matches!(
        json_field(&poe_scm_val, &["identified_counterfactual_outcome"])?,
        Value::Null
    ));
    assert_eq!(
        json_field(&poe_scm_val, &["unmeasured_confounders"])?
            .array()
            .map(|a| a.iter().filter_map(Value::text).collect::<Vec<_>>()),
        Some(vec!["U_shared_poe_switch"])
    );
    assert!(
        json_field(&poe_env, &["warnings"])?
            .array()
            .is_some_and(|ws| ws
                .iter()
                .filter_map(Value::text)
                .any(|w| w.contains("ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER"))),
        "non-identifiable confounder warning must be surfaced on envelope"
    );
    jsonl_rows.push(format!(
        r#"{{"timestamp_ns":{},"scenario":"cli_explain_shared_poe_confounder","dro_radius":500,"dro_worst_loss":1200000,"cvar_95":4000000,"action_class":"probe","unsafe_worlds":["world:site:unobserved-activity"],"backdoor_set":null,"e_value":{},"identifiable":false,"graph_fingerprint":"{}","refusal_code":"ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER","elapsed_us":{}}}"#,
        now_ns(),
        json_field(&poe_scm_val, &["e_value_milli"])?.integer().unwrap_or(0),
        json_field(&poe_scm_val, &["graph_fingerprint"])?.text().unwrap_or(""),
        t0.elapsed().as_micros(),
    ));

    // (d) Cyclic causal graph -> fail-closed refusal (non-zero CLI exit, error on MCP, 0 panics!).
    let cyclic_scm = r#"{"nodes":[{"id":"A","unmeasured":false,"parents":["B"]},{"id":"B","unmeasured":false,"parents":["A"]}],"treatment":"A","intervened_value":true,"outcome":"B"}"#;
    let cyclic_req = make_cf_req(cyclic_scm);
    let (rc_cyc, _out_cyc) = run_fss(&[
        "explain".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T95_PRINCIPAL.into(),
        "--event-id".into(),
        event_id.as_str().into(),
        "--view".into(),
        "forensic".into(),
        "--budget-tokens".into(),
        "16000".into(),
        "--question".into(),
        "what_if".into(),
        "--counterfactual".into(),
        cyclic_req.clone().into(),
    ])?;
    assert_ne!(
        rc_cyc, 0,
        "cyclic causal graph MUST be refused fail-closed on CLI"
    );
    let (mcp_cyc_err, _mcp_cyc_raw) = run_mcp_raw(
        &root,
        T95_PRINCIPAL,
        "explain",
        &format!(
            r#"{{"event_id":"{}","view":"forensic","budget_tokens":16000,"question":"what_if","counterfactual":{cyclic_req}}}"#,
            event_id.as_str()
        ),
    )?;
    assert!(
        mcp_cyc_err,
        "cyclic causal graph MUST be refused fail-closed on MCP"
    );

    // 4. Verify zero observation mutation across all counterfactual interventions!
    let snapshot_after = read_deployment(&root, &OrientLimits::default())?;
    assert_eq!(snapshot_after.anchor, snapshot_before.anchor);
    assert_eq!(snapshot_after.ledger_root, snapshot_before.ledger_root);
    assert_eq!(
        snapshot_after.event(&event_id).map(|e| e.revision_digest),
        Some(revision_digest)
    );

    let log_path = scratch.join("rc_t95_structured.jsonl");
    fs::write(&log_path, format!("{}\n", jsonl_rows.join("\n")))?;
    let log_lines: Vec<String> = fs::read_to_string(&log_path)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(log_lines.len(), 2);
    for line in &log_lines {
        let parsed = parse_mcp_reply(line)?;
        assert!(
            json_field(&parsed, &["graph_fingerprint"])?
                .text()
                .is_some()
        );
    }
    Ok(())
}
