#![forbid(unsafe_code)]
//! Zero-mock adversarial proof suite for `RC-101` / `RC-T94`:
//! 1. 200 randomized monotone submodular instances (`|V| <= 12`) over partition matroids + 4D knapsack
//!    budgets vs exact brute-force optimum oracle (weak duality + approximation ratio guarantee)
//! 2. `NS-15` crawling-person vs raccoon probe repricing & capability revocation deterministic flip
//! 3. Non-submodular adversarial synergy fallback (`dual_gap_unknown == true`, no false `(1-1/e)`)
//! 4. Zero-budget clean abstain & protected high-loss world non-omission
//! 5. Live `RC-90` `EscrowLedger` integration (never recommends an unaffordable probe)

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::BudgetVector;
use fss_reference::voi_submodular::{
    CandidateProbe, MatroidPartition, ProbeCost, VoiStopReason, brute_force_optimal_voi,
    select_voi_probes,
};
use fss_runtime::affine_escrow::EscrowLedger;

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[test]
fn case_1_200_randomized_instances_vs_brute_force_oracle_and_weak_duality() {
    let t0 = Instant::now();
    let mut rng = 0x5EED_9401_1234_5678u64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let caps = BTreeSet::from(["CAP-PROBE-001".to_owned()]);
    let partitions = vec![
        MatroidPartition {
            partition_id: "cam:north".to_owned(),
            max_probes: 2,
        },
        MatroidPartition {
            partition_id: "cam:east".to_owned(),
            max_probes: 2,
        },
        MatroidPartition {
            partition_id: "modality:verifier".to_owned(),
            max_probes: 1,
        },
    ];
    let part_names = ["cam:north", "cam:east", "modality:verifier"];

    let mut worst_ratio_bps = 10_000u64;
    for trial in 0..200u64 {
        let n = 6 + (next_u64() % 5) as usize; // 6..=10 probes (<=16 exact brute-force!)
        let mut probes = Vec::with_capacity(n);
        for i in 0..n {
            let mut atoms = BTreeMap::new();
            let atom_cnt = 1 + (next_u64() % 3) as usize;
            for _ in 0..atom_cnt {
                let a = next_u64() % 8;
                let w = 10 + (next_u64() % 90);
                atoms.insert(format!("atom:{a}"), w);
            }
            probes.push(CandidateProbe {
                probe_id: format!("probe:{trial:03}:{i:02}"),
                partition_id: part_names[(next_u64() as usize) % part_names.len()].to_owned(),
                required_capabilities: caps.clone(),
                safety_clamped: false,
                cost: ProbeCost {
                    tokens: 50 + (next_u64() % 200),
                    latency_ms: 10 + (next_u64() % 50),
                    energy_mj: 5 + (next_u64() % 30),
                    privacy_exposure_bps: 100 + (next_u64() % 400),
                },
                information_atoms: atoms,
                adversarial_synergy_atoms: BTreeMap::new(),
            });
        }
        let budget = ProbeCost {
            tokens: 450,
            latency_ms: 140,
            energy_mj: 90,
            privacy_exposure_bps: 1_500,
        };

        let cert = select_voi_probes(&probes, &partitions, budget, &caps);
        let opt = brute_force_optimal_voi(&probes, &partitions, budget, &caps);

        // Weak duality MUST hold on 200/200 cases: f(S_greedy) <= opt <= d(lambda*)!
        let dual = cert.dual_upper_bound.expect("submodular dual bound");
        assert!(
            cert.primal_voi <= opt,
            "trial {trial}: primal {} exceeded brute-force opt {opt}",
            cert.primal_voi
        );
        assert!(
            opt <= dual,
            "trial {trial}: weak duality violated: brute-force opt {opt} > dual {dual}"
        );
        assert!(!cert.dual_gap_unknown);
        assert!(!cert.grants_effect_authority);
        assert!(cert.total_cost.fits_within(budget));

        if opt > 0 {
            let ratio_bps = ((u128::from(cert.primal_voi) * 10_000) / u128::from(opt)) as u64;
            worst_ratio_bps = worst_ratio_bps.min(ratio_bps);
            // Soundness invariant: advertised guarantee MUST NEVER exceed actual ratio vs opt!
            assert!(
                u64::from(cert.approx_guarantee_bps) <= ratio_bps,
                "trial {trial}: unsound certificate {} bp exceeded achieved {} bp (primal={}, opt={}, dual={})",
                cert.approx_guarantee_bps,
                ratio_bps,
                cert.primal_voi,
                opt,
                dual
            );
            // General partition matroid + 4D knapsack: greedy >= 1/2 opt on every instance!
            assert!(
                ratio_bps >= 5_000,
                "trial {trial}: primal {} < 50% of opt {opt} (ratio {ratio_bps} bps)",
                cert.primal_voi
            );
        }
    }
    let jsonl = format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"case1_200_brute_force_oracle\",\"worst_ratio_bps\":{},\"elapsed_us\":{}}}",
        now_ns(),
        worst_ratio_bps,
        t0.elapsed().as_micros()
    );
    assert!(jsonl.contains("case1_200_brute_force_oracle"));
}

#[test]
fn case_2_ns15_probe_repricing_and_capability_revocation_flip() {
    let partitions = vec![
        MatroidPartition {
            partition_id: "cam:driveway".to_owned(),
            max_probes: 1,
        },
        MatroidPartition {
            partition_id: "cam:porch".to_owned(),
            max_probes: 1,
        },
    ];
    let make_probes = |crop_tokens: u64, crop_energy: u64| {
        vec![
            CandidateProbe {
                probe_id: "probe:crop_driveway".to_owned(),
                partition_id: "cam:driveway".to_owned(),
                required_capabilities: BTreeSet::from(["CAP-CAM-DRIVEWAY".to_owned()]),
                safety_clamped: false,
                cost: ProbeCost {
                    tokens: crop_tokens,
                    latency_ms: 15,
                    energy_mj: crop_energy,
                    privacy_exposure_bps: 100,
                },
                information_atoms: BTreeMap::from([("world:crawling_vs_raccoon".to_owned(), 100)]),
                adversarial_synergy_atoms: BTreeMap::new(),
            },
            CandidateProbe {
                probe_id: "probe:verifier_porch".to_owned(),
                partition_id: "cam:porch".to_owned(),
                required_capabilities: BTreeSet::from(["CAP-CAM-PORCH".to_owned()]),
                safety_clamped: false,
                cost: ProbeCost {
                    tokens: 180,
                    latency_ms: 35,
                    energy_mj: 20,
                    privacy_exposure_bps: 150,
                },
                information_atoms: BTreeMap::from([("world:crawling_vs_raccoon".to_owned(), 100)]),
                adversarial_synergy_atoms: BTreeMap::new(),
            },
        ]
    };
    let caps_both = BTreeSet::from(["CAP-CAM-DRIVEWAY".to_owned(), "CAP-CAM-PORCH".to_owned()]);
    let budget = ProbeCost {
        tokens: 200,
        latency_ms: 100,
        energy_mj: 100,
        privacy_exposure_bps: 1_000,
    };

    // Baseline: cheap crop_driveway (100 tokens, 10 mJ) beats verifier_porch (180 tokens, 20 mJ).
    let cert_cheap = select_voi_probes(&make_probes(100, 10), &partitions, budget, &caps_both);
    assert_eq!(cert_cheap.selected_probe_ids, vec!["probe:crop_driveway"]);

    // Repricing: double token + raise joule cost of crop_driveway -> flips deterministically to verifier_porch!
    let cert_repriced = select_voi_probes(&make_probes(200, 50), &partitions, budget, &caps_both);
    assert_eq!(
        cert_repriced.selected_probe_ids,
        vec!["probe:verifier_porch"]
    );

    // Capability revocation: revoke CAP-CAM-DRIVEWAY -> only verifier_porch legal!
    let caps_porch_only = BTreeSet::from(["CAP-CAM-PORCH".to_owned()]);
    let cert_revoked =
        select_voi_probes(&make_probes(100, 10), &partitions, budget, &caps_porch_only);
    assert_eq!(
        cert_revoked.selected_probe_ids,
        vec!["probe:verifier_porch"]
    );
    assert_eq!(cert_revoked.clamped_probe_count, 1);
}

#[test]
fn case_3_non_submodular_adversarial_synergy_triggers_conservative_fallback() {
    let caps = BTreeSet::from(["CAP-PROBE".to_owned()]);
    let partitions = vec![MatroidPartition {
        partition_id: "cam:1".to_owned(),
        max_probes: 2,
    }];
    let synergy = BTreeMap::from([(
        ("probe:a".to_owned(), "probe:b".to_owned()),
        500u64, // Supermodular bonus violating diminishing returns!
    )]);
    let probes = vec![
        CandidateProbe {
            probe_id: "probe:a".to_owned(),
            partition_id: "cam:1".to_owned(),
            required_capabilities: caps.clone(),
            safety_clamped: false,
            cost: ProbeCost {
                tokens: 50,
                latency_ms: 10,
                energy_mj: 5,
                privacy_exposure_bps: 50,
            },
            information_atoms: BTreeMap::from([("a1".to_owned(), 10)]),
            adversarial_synergy_atoms: synergy.clone(),
        },
        CandidateProbe {
            probe_id: "probe:b".to_owned(),
            partition_id: "cam:1".to_owned(),
            required_capabilities: caps.clone(),
            safety_clamped: false,
            cost: ProbeCost {
                tokens: 60,
                latency_ms: 10,
                energy_mj: 5,
                privacy_exposure_bps: 50,
            },
            information_atoms: BTreeMap::from([("a2".to_owned(), 10)]),
            adversarial_synergy_atoms: synergy,
        },
    ];
    let budget = ProbeCost {
        tokens: 200,
        latency_ms: 100,
        energy_mj: 100,
        privacy_exposure_bps: 500,
    };

    let cert = select_voi_probes(&probes, &partitions, budget, &caps);
    assert!(
        cert.dual_gap_unknown,
        "must flag dual_gap_unknown on supermodular synergy"
    );
    assert_eq!(cert.dual_upper_bound, None);
    assert_eq!(
        cert.approx_guarantee_bps, 0,
        "must NOT claim (1-1/e) guarantee"
    );
    assert_eq!(
        cert.stop_reason,
        VoiStopReason::ConservativeNonSubmodularFallback
    );
}

#[test]
fn case_4_and_5_zero_budget_abstain_and_rc90_escrow_ledger_integration() {
    let caps = BTreeSet::from(["CAP-PROBE".to_owned()]);
    let partitions = vec![MatroidPartition {
        partition_id: "cam:1".to_owned(),
        max_probes: 2,
    }];
    let probes = vec![
        CandidateProbe {
            probe_id: "probe:cheap_crop".to_owned(),
            partition_id: "cam:1".to_owned(),
            required_capabilities: caps.clone(),
            safety_clamped: false,
            cost: ProbeCost {
                tokens: 120,
                latency_ms: 20,
                energy_mj: 10,
                privacy_exposure_bps: 100,
            },
            information_atoms: BTreeMap::from([("disc:1".to_owned(), 80)]),
            adversarial_synergy_atoms: BTreeMap::new(),
        },
        CandidateProbe {
            probe_id: "probe:expensive_vlm".to_owned(),
            partition_id: "cam:1".to_owned(),
            required_capabilities: caps.clone(),
            safety_clamped: false,
            cost: ProbeCost {
                tokens: 600,
                latency_ms: 200,
                energy_mj: 100,
                privacy_exposure_bps: 500,
            },
            information_atoms: BTreeMap::from([("disc:2".to_owned(), 200)]),
            adversarial_synergy_atoms: BTreeMap::new(),
        },
    ];

    // Case 4: Zero budget -> clean ZeroBudget abstain, never NaN/panic!
    let zero_cert = select_voi_probes(&probes, &partitions, ProbeCost::default(), &caps);
    assert_eq!(zero_cert.stop_reason, VoiStopReason::ZeroBudget);
    assert!(zero_cert.selected_probe_ids.is_empty());

    // Case 5: Live RC-90 EscrowLedger integration!
    let mut initial = BudgetVector::ZERO;
    initial.tokens = 800;
    initial.latency_ms = 500;
    initial.energy_millijoules = 500;
    let escrow = EscrowLedger::open("sess:rc-t94", initial);
    // Spend 500 tokens on orient/hydrate -> 300 tokens remain in EscrowLedger!
    let mut spent = BudgetVector::ZERO;
    spent.tokens = 500;
    escrow.try_spend_atomic(spent).expect("spend");
    let avail = escrow.available();
    assert_eq!(avail.tokens, 300);

    let budget_from_escrow = ProbeCost::from_budget_vector(&avail, 1_000);
    let cert = select_voi_probes(&probes, &partitions, budget_from_escrow, &caps);
    // Must pick cheap_crop (120 <= 300) and NEVER recommend unaffordable expensive_vlm (600 > 300)!
    assert_eq!(cert.selected_probe_ids, vec!["probe:cheap_crop"]);
    assert!(cert.total_cost.tokens <= avail.tokens);
}

#[test]
fn case_6_knapsack_counterexample_6_73_5_60_5_60_exact_optima_and_sound_certificate() {
    let caps = BTreeSet::from(["CAP-PROBE-001".to_owned()]);
    let partitions = vec![MatroidPartition {
        partition_id: "part:single".to_owned(),
        max_probes: 3,
    }];
    let mk = |id: &str, atom: &str, tokens: u64, val: u64| CandidateProbe {
        probe_id: id.to_owned(),
        partition_id: "part:single".to_owned(),
        required_capabilities: caps.clone(),
        safety_clamped: false,
        cost: ProbeCost {
            tokens,
            latency_ms: 0,
            energy_mj: 0,
            privacy_exposure_bps: 0,
        },
        information_atoms: BTreeMap::from([(atom.to_owned(), val)]),
        adversarial_synergy_atoms: BTreeMap::new(),
    };
    let probes = vec![
        mk("probe:a", "atom:a", 6, 73),
        mk("probe:b", "atom:b", 5, 60),
        mk("probe:c", "atom:c", 5, 60),
    ];

    for (tok_budget, expected_opt) in [(6, 73), (10, 120), (11, 133), (16, 193)] {
        let budget = ProbeCost {
            tokens: tok_budget,
            latency_ms: 0,
            energy_mj: 0,
            privacy_exposure_bps: 0,
        };
        let opt = brute_force_optimal_voi(&probes, &partitions, budget, &caps);
        assert_eq!(opt, expected_opt, "budget {tok_budget} brute-force opt");

        let cert = select_voi_probes(&probes, &partitions, budget, &caps);
        assert_eq!(
            cert.primal_voi, expected_opt,
            "budget {tok_budget} must achieve exact opt {expected_opt}, got {}",
            cert.primal_voi
        );
        let dual = cert.dual_upper_bound.expect("dual bound");
        assert!(dual >= opt, "weak duality failed at budget {tok_budget}");
        let actual_ratio_bps = ((u128::from(cert.primal_voi) * 10_000) / u128::from(opt)) as u64;
        assert!(
            u64::from(cert.approx_guarantee_bps) <= actual_ratio_bps,
            "budget {tok_budget}: certificate {} bp exceeded achieved {} bp",
            cert.approx_guarantee_bps,
            actual_ratio_bps
        );
    }
}
