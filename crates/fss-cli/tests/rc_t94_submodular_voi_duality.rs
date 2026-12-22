#![forbid(unsafe_code)]
//! Zero-mock adversarial proof suite for `RC-101` / `RC-T94`:
//! 1. 200 randomized monotone submodular instances (`|V| <= 12`) over partition matroids + 4D knapsack
//!    budgets vs exact brute-force optimum oracle (weak duality + approximation ratio guarantee)
//! 2. `NS-15` crawling-person vs raccoon probe repricing & capability revocation deterministic flip
//! 3. Non-submodular adversarial synergy fallback (`dual_gap_unknown == true`, no false `(1-1/e)`)
//! 4. Zero-budget clean abstain & protected high-loss world non-omission
//! 5. Live `RC-90` `EscrowLedger` integration (never recommends an unaffordable probe)

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::json_input::{Value, parse};
use fss_core::json_input::parse_mcp_reply;
use fss_core::{
    AgentView, BudgetVector, ContentDigest, ContextAuthority, OperationId, PrincipalId,
    RootAuthoritySpec,
};
use fss_reference::agent_orient::{
    OrientCaseBrief, OrientLimits, OrientRequest, OrientSessionBinding, VoiPlannerMode,
    orient_deployment_with_voi_mode, read_deployment,
};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::voi_submodular::{
    CandidateProbe, MatroidPartition, ProbeCost, VoiStopReason, brute_force_optimal_voi,
    select_voi_probes,
};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};
use fss_runtime::affine_escrow::EscrowLedger;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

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

/// Completely independent exhaustive subset oracle (`|V| <= 16`) that never calls into
/// `voi_submodular::brute_force_optimal_voi` or `evaluate_voi`.
fn independent_exhaustive_optimal_subset(
    probes: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    granted_capabilities: &BTreeSet<String>,
) -> (u64, Vec<String>) {
    assert!(probes.len() <= 16, "exhaustive oracle bounded to 16 probes");
    let mut sorted: Vec<&CandidateProbe> = probes.iter().collect();
    sorted.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));
    let part_caps: BTreeMap<&str, usize> = partitions
        .iter()
        .map(|p| (p.partition_id.as_str(), p.max_probes))
        .collect();

    let n = sorted.len();
    let mut best_val = 0_u64;
    let mut best_ids: Vec<String> = Vec::new();
    let mask_limit = 1_usize << n;

    for mask in 1..mask_limit {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut cost = ProbeCost::default();
        let mut feasible = true;
        let mut union_atoms: BTreeMap<&str, u64> = BTreeMap::new();
        let mut ids = Vec::new();

        for (bit, probe) in sorted.iter().enumerate() {
            if (mask & (1_usize << bit)) == 0 {
                continue;
            }
            if probe.safety_clamped
                || !probe
                    .required_capabilities
                    .iter()
                    .all(|cap| granted_capabilities.contains(cap))
            {
                feasible = false;
                break;
            }
            let cap = part_caps
                .get(probe.partition_id.as_str())
                .copied()
                .unwrap_or(0);
            let used = counts.entry(probe.partition_id.as_str()).or_insert(0);
            *used += 1;
            if *used > cap {
                feasible = false;
                break;
            }
            let Some(next_cost) = cost.checked_add(probe.cost) else {
                feasible = false;
                break;
            };
            if !next_cost.fits_within(budget) {
                feasible = false;
                break;
            }
            cost = next_cost;
            for (atom, &w) in &probe.information_atoms {
                let entry = union_atoms.entry(atom.as_str()).or_insert(0);
                if w > *entry {
                    *entry = w;
                }
            }
            ids.push(probe.probe_id.clone());
        }
        if !feasible {
            continue;
        }
        let val: u64 = union_atoms
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
        if val > best_val || (val == best_val && (best_ids.is_empty() || ids < best_ids)) {
            best_val = val;
            best_ids = ids;
        }
    }
    (best_val, best_ids)
}

#[test]
fn case_7_independent_exhaustive_subset_oracle_through_16_probes_zero_shared_skewed_and_clamps() {
    let caps = BTreeSet::from(["CAP-A".to_owned(), "CAP-B".to_owned()]);
    let partitions = vec![
        MatroidPartition {
            partition_id: "p:0".to_owned(),
            max_probes: 2,
        },
        MatroidPartition {
            partition_id: "p:1".to_owned(),
            max_probes: 2,
        },
        MatroidPartition {
            partition_id: "p:2".to_owned(),
            max_probes: 1,
        },
        MatroidPartition {
            partition_id: "p:3".to_owned(),
            max_probes: 2,
        },
    ];

    // 16 probes mixing zero-cost probes, shared overlapping atoms, skewed 4D costs, partition
    // conflicts, safety clamp, and capability clamp.
    let mut probes = Vec::with_capacity(16);
    for idx in 0..16_usize {
        let part = format!("p:{}", idx % 4);
        let req_cap = if idx == 14 {
            BTreeSet::from(["CAP-REVOKED".to_owned()])
        } else if idx % 2 == 0 {
            BTreeSet::from(["CAP-A".to_owned()])
        } else {
            BTreeSet::from(["CAP-B".to_owned()])
        };
        let cost = match idx {
            0 | 1 => ProbeCost::default(), // Zero-cost probes!
            2 | 3 => ProbeCost {
                tokens: 600,
                latency_ms: 5,
                energy_mj: 10,
                privacy_exposure_bps: 50,
            }, // Skewed token-heavy
            4 | 5 => ProbeCost {
                tokens: 5,
                latency_ms: 450,
                energy_mj: 10,
                privacy_exposure_bps: 50,
            }, // Skewed latency-heavy
            _ => ProbeCost {
                tokens: 40 + ((idx as u64) * 23) % 180,
                latency_ms: 15 + ((idx as u64) * 19) % 90,
                energy_mj: 5 + ((idx as u64) * 11) % 60,
                privacy_exposure_bps: 50 + ((idx as u64) * 37) % 300,
            },
        };
        let mut atoms = BTreeMap::new();
        atoms.insert(format!("shared:{}", idx % 5), 35 + ((idx as u64) % 4) * 15);
        atoms.insert(format!("unique:{idx:02}"), 20 + ((idx as u64) * 7) % 55);
        probes.push(CandidateProbe {
            probe_id: format!("probe:n16:{idx:02}"),
            partition_id: part,
            required_capabilities: req_cap,
            safety_clamped: idx == 15,
            cost,
            information_atoms: atoms,
            adversarial_synergy_atoms: BTreeMap::new(),
        });
    }

    let budget = ProbeCost {
        tokens: 650,
        latency_ms: 500,
        energy_mj: 200,
        privacy_exposure_bps: 1_200,
    };

    let (opt, _opt_ids) =
        independent_exhaustive_optimal_subset(&probes, &partitions, budget, &caps);
    let cert = select_voi_probes(&probes, &partitions, budget, &caps);
    assert_eq!(
        cert.clamped_probe_count, 2,
        "safety_clamped + missing-capability probes must both be hard-clamped"
    );
    assert!(cert.total_cost.fits_within(budget));
    assert!(
        !cert.selected_probe_ids.contains(&"probe:n16:14".to_owned())
            && !cert.selected_probe_ids.contains(&"probe:n16:15".to_owned())
    );
    let dual = cert.dual_upper_bound.expect("submodular dual upper bound");
    assert!(cert.primal_voi <= opt);
    assert!(opt <= dual);
    let achieved_bps = ((u128::from(cert.primal_voi) * 10_000) / u128::from(opt)) as u64;
    assert!(
        u64::from(cert.approx_guarantee_bps) <= achieved_bps,
        "advertised {} bp exceeded achieved {} bp (primal={}, opt={}, dual={})",
        cert.approx_guarantee_bps,
        achieved_bps,
        cert.primal_voi,
        opt,
        dual
    );

    // Independent witness check on a=(6,73), b=c=(5,60), P=3 across caps 6, 10, 11, 16.
    let single_part = vec![MatroidPartition {
        partition_id: "p:witness".to_owned(),
        max_probes: 3,
    }];
    let mk_witness = |id: &str, atom: &str, tokens: u64, val: u64| CandidateProbe {
        probe_id: id.to_owned(),
        partition_id: "p:witness".to_owned(),
        required_capabilities: BTreeSet::from(["CAP-A".to_owned()]),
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
    let witness_probes = vec![
        mk_witness("probe:a", "atom:a", 6, 73),
        mk_witness("probe:b", "atom:b", 5, 60),
        mk_witness("probe:c", "atom:c", 5, 60),
    ];
    for (cap, expected_opt) in [(6, 73), (10, 120), (11, 133), (16, 193)] {
        let b = ProbeCost {
            tokens: cap,
            latency_ms: 0,
            energy_mj: 0,
            privacy_exposure_bps: 0,
        };
        let (ind_opt, _) =
            independent_exhaustive_optimal_subset(&witness_probes, &single_part, b, &caps);
        assert_eq!(ind_opt, expected_opt);
        let c = select_voi_probes(&witness_probes, &single_part, b, &caps);
        assert_eq!(c.primal_voi, expected_opt);
        let d = c.dual_upper_bound.expect("dual bound");
        assert!(c.primal_voi <= ind_opt && ind_opt <= d);
        let ratio_bps = ((u128::from(c.primal_voi) * 10_000) / u128::from(ind_opt)) as u64;
        assert!(u64::from(c.approx_guarantee_bps) <= ratio_bps);
    }
}

struct OwnedVoiDir(PathBuf);

impl OwnedVoiDir {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-rc-t94-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("could not allocate temp dir".into())
    }

    fn root(&self) -> PathBuf {
        self.0.join("deployment")
    }
}

impl Drop for OwnedVoiDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn moving_box_mjpeg() -> TestResult<Vec<u8>> {
    let (width, height) = (96_u32, 48_u32);
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for index in 0..14_usize {
        let mut pixels = vec![40_u8; (width * height) as usize];
        if index >= 3 {
            let left = (index - 3) * 8;
            for y in 8..24 {
                for x in left..left + 16 {
                    pixels[y * width as usize + x] = 220;
                }
            }
        }
        stream.extend(encode_jpeg(width, height, &pixels, &config)?);
    }
    Ok(stream)
}

fn require_ok(output: &Output, label: &str) -> TestResult {
    if !output.status.success() {
        return Err(format!(
            "{label} failed (rc={:?}): stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn extract_json_str_field(text: &str, key: &str) -> TestResult<String> {
    let pat = format!("\"{key}\":\"");
    let start = text
        .find(&pat)
        .ok_or_else(|| format!("missing {key} in {text}"))?
        + pat.len();
    let rest = &text[start..];
    let end = rest.find('"').ok_or("unterminated json string")?;
    Ok(rest[..end].to_owned())
}

fn run_fss_cmd(args: &[OsString]) -> TestResult<(i32, String)> {
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    let combined = if stdout.is_empty() && !stderr.is_empty() {
        stderr
    } else {
        stdout
    };
    Ok((output.status.code().unwrap_or(-1), combined))
}

fn run_mcp_tool(root: &Path, principal: &str, name: &str, arguments: &str) -> TestResult<String> {
    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t94-voi","version":"1"}}}"#;
    const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
    );
    let requests = format!("{INIT}\n{READY}\n{call}\n");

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
        .write_all(requests.as_bytes())?;
    let output = proc.wait_with_output()?;
    require_ok(&output, &format!("fss-mcp {name}"))?;
    let stdout = String::from_utf8(output.stdout)?;
    let last_line = stdout
        .lines()
        .last()
        .ok_or("missing JSON-RPC response line")?;
    let rpc = parse_mcp_reply(last_line)?;
    let content = rpc
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|r| r.get("content"))
        .and_then(Value::array)
        .ok_or("missing MCP result.content")?;
    let semantic = content
        .first()
        .and_then(Value::object)
        .and_then(|c| c.get("text"))
        .and_then(Value::text)
        .ok_or("missing MCP content[0].text")?;
    Ok(semantic.to_owned())
}

fn field<'a>(v: &'a Value, path: &[&str]) -> TestResult<&'a Value> {
    let mut cur = v;
    for key in path {
        cur = cur
            .object()
            .and_then(|o| o.get(*key))
            .ok_or_else(|| format!("missing field {key}"))?;
    }
    Ok(cur)
}

fn find_affordance<'a>(list: &'a Value, id: &str) -> TestResult<&'a Value> {
    list.array()
        .ok_or("affordances not array")?
        .iter()
        .find(|item| {
            item.object()
                .and_then(|o| o.get("affordanceId"))
                .and_then(Value::text)
                == Some(id)
        })
        .ok_or_else(|| format!("missing affordance {id}").into())
}

fn parse_sensitivity_map(aff: &Value) -> TestResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for entry in field(aff, &["sensitivity"])?
        .array()
        .ok_or("sensitivity not array")?
    {
        if let Some(text) = entry.text()
            && let Some((k, v)) = text.split_once('=')
        {
            out.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(out)
}

fn top_affordance_ids(envelope: &Value) -> TestResult<Vec<String>> {
    Ok(field(envelope, &["affordances"])?
        .array()
        .ok_or("top affordances not array")?
        .iter()
        .filter_map(|item| {
            item.object()
                .and_then(|o| o.get("affordanceId"))
                .and_then(Value::text)
                .map(ToOwned::to_owned)
        })
        .collect())
}

fn validate_envelope_schema(envelope_json: &str, scratch: &Path, label: &str) -> TestResult {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let file = scratch.join(format!("rc-t94-{label}.json"));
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

#[test]
fn case_8_installed_cli_and_stdio_mcp_funded_vs_one_token_short_and_ablation_control() -> TestResult
{
    const SITE: &str = "site:rc-t94-live";
    const PRINCIPAL: &str = "operator:rc-t94";
    const CASE_ID: &str = "case:rc-t94-door";

    let dir = OwnedVoiDir::new("cli-mcp-live")?;
    let root = dir.root();
    let scratch = dir.0.join("scratch");
    fs::create_dir_all(&scratch)?;

    // 1. Create a real deployment with one published watch event (explain probe costs 900 tokens,
    //    doctor probe costs 120 tokens, open case probe costs 300 tokens).
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:rc-t94".to_owned(),
        operation_id: OperationId::parse("operation:rc-t94")?,
        principal: PRINCIPAL.to_owned(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_string()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"rc-t94-live"),
        generation: 1,
    })?;
    let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority,
        dir.0.join("cx"),
    )?);
    drop(ReferenceDeployment::open(&root, SITE, &cx)?);

    let mjpeg_bytes = moving_box_mjpeg()?;
    let fixture_sha = ContentDigest::sha256(&mjpeg_bytes).to_text();
    let input_path = dir.0.join("east.mjpeg");
    fs::write(&input_path, &mjpeg_bytes)?;

    let fss_bin_path = Path::new(env!("CARGO_BIN_EXE_fss"));
    let mcp_bin_path = Path::new(env!("CARGO_BIN_EXE_fss-mcp"));
    let fss_sha = ContentDigest::sha256(&fs::read(fss_bin_path)?).to_text();
    let mcp_sha = ContentDigest::sha256(&fs::read(mcp_bin_path)?).to_text();

    let imp = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-file",
    ))
    .args(["import", "--root"])
    .arg(&root)
    .args(["--site", SITE, "--input"])
    .arg(&input_path)
    .args([
        "--sensor",
        "sensor:east",
        "--stream",
        "stream:sensor:east",
        "--media-format",
        "mjpeg",
        "--receive-time-ns",
        "1000000000",
    ])
    .output()?;
    require_ok(&imp, "fss-file import")?;
    let import_id = String::from_utf8(imp.stdout)?
        .lines()
        .find_map(|l| l.strip_prefix("import_identity=").map(str::to_owned))
        .ok_or("import_identity missing")?;

    let watch_base = || {
        let mut cmd = Command::new(fss_cli::multicall::test_shim_path(
            env!("CARGO_BIN_EXE_fss"),
            "fss-event",
        ));
        cmd.args(["watch", "--root"]).arg(&root).args([
            "--site",
            SITE,
            "--import-id",
            &import_id,
            "--interpretation",
            "gray",
            "--zone",
            "door:64,0,32,32",
        ]);
        cmd
    };
    let prep = watch_base().output()?;
    require_ok(&prep, "fss-event watch prepare")?;
    let proposal = extract_json_str_field(&String::from_utf8(prep.stdout)?, "proposal_digest")?;
    let pub_out = watch_base().args(["--approve", &proposal]).output()?;
    require_ok(&pub_out, "fss-event watch publish")?;
    let event_id = extract_json_str_field(&String::from_utf8(pub_out.stdout)?, "event_id")?;
    let explain_aff_id = format!("affordance:explain:{event_id}");
    let funded_case_id = format!("{CASE_ID}-funded");
    let short_case_id = format!("{CASE_ID}-short");
    let funded_case_aff_id = format!("affordance:investigate:{funded_case_id}");
    let short_case_aff_id = format!("affordance:investigate:{short_case_id}");

    // 2. Open two durable sessions at the exact same ledger anchor:
    //    - funded: 1,320 tokens (exact sum of explain=900 + investigate=300 + doctor=120!)
    //    - one-token-short: 899 tokens (>= Brief target 800, 1 token short of explain=900!)
    let open_session = |budget_tokens: u64, mission_suffix: &str| -> TestResult<String> {
        let (rc, out) = run_fss_cmd(&[
            "session".into(),
            "open".into(),
            "--json".into(),
            "--root".into(),
            root.as_os_str().to_owned(),
            "--principal".into(),
            PRINCIPAL.into(),
            "--view".into(),
            "brief".into(),
            "--budget-tokens".into(),
            budget_tokens.to_string().into(),
            "--mission".into(),
            format!("Monitor east door ({mission_suffix}).").into(),
            "--objective".into(),
            "Discriminate intrusion from artifact under active budget.".into(),
        ])?;
        assert_eq!(rc, 0, "session open {budget_tokens}: {out}");
        let env = parse(out.trim_end())?;
        Ok(field(&env, &["sessionId"])?
            .text()
            .ok_or("sessionId text")?
            .to_owned())
    };
    let funded_sid = open_session(1_320, "funded")?;
    let short_sid = open_session(899, "one-token-short")?;

    // Open an identically structured investigation case in EACH session (cases are mission-scoped!).
    for (sid, cid) in [(&funded_sid, &funded_case_id), (&short_sid, &short_case_id)] {
        let case_file = dir.0.join(format!("case-draft-{cid}.json"));
        fs::write(
            &case_file,
            format!(
                r#"{{"caseId":"{cid}","question":"Was east door motion a person or shadow?","decisionInformed":"Whether to escalate door alert","hypotheses":[{{"hypothesisId":"hyp:intruder","description":"Person entered east door","epistemicState":"unknown","predictions":["secondary sensor detects motion"]}},{{"hypothesisId":"hyp:artifact","description":"Lighting flicker artifact","epistemicState":"estimated","predictions":["no secondary motion"]}}],"knowns":[{{"statementId":"k:east-cam","text":"East door camera covers doorway","basis":["sensor:east"]}}],"unknowns":[{{"statementId":"u:corroboration","text":"Whether secondary sensor observed entry"}}],"discriminators":[{{"discriminatorId":"d:east-crop","description":"Inspect east door frames","separates":["hyp:intruder","hyp:artifact"],"expectedOutcomes":["person silhouette","lighting shadow"]}}],"probes":["probe:east-crop"],"stopRules":["independent corroboration or refutation"],"decisionWindowNs":3600000000000}}"#
            ),
        )?;
        let (rc, out) = run_fss_cmd(&[
            "investigate".into(),
            "--json".into(),
            "--root".into(),
            root.as_os_str().to_owned(),
            "--principal".into(),
            PRINCIPAL.into(),
            "--session".into(),
            sid.into(),
            "--transition".into(),
            "open".into(),
            "--case-file".into(),
            case_file.as_os_str().to_owned(),
        ])?;
        assert_eq!(rc, 0, "investigate open {sid} ({cid}): {out}");
    }

    // 3. Execute BOTH installed CLI and stdio MCP on BOTH orient and investigate, for BOTH funded
    //    (1320) and one-token-short (899) sessions, recording seeded JSONL rows!
    let mut jsonl_rows = Vec::new();
    let mut funded_residuals_json = None;

    for (label, sid, case_aff_id, budget_tokens, expect_explain_selected) in [
        ("funded", &funded_sid, &funded_case_aff_id, 1_320_u64, true),
        (
            "one_token_short",
            &short_sid,
            &short_case_aff_id,
            899_u64,
            false,
        ),
    ] {
        let t_cli_orient = Instant::now();
        let (rc_co, cli_orient_raw) = run_fss_cmd(&[
            "orient".into(),
            "--json".into(),
            "--full".into(),
            "--root".into(),
            root.as_os_str().to_owned(),
            "--principal".into(),
            PRINCIPAL.into(),
            "--session".into(),
            sid.into(),
            "--view".into(),
            "brief".into(),
        ])?;
        let cli_orient_us = t_cli_orient.elapsed().as_micros();
        assert_eq!(rc_co, 0, "cli orient {label}: {cli_orient_raw}");
        validate_envelope_schema(&cli_orient_raw, &scratch, &format!("cli-orient-{label}"))?;

        let t_mcp_orient = Instant::now();
        let mcp_orient_raw = run_mcp_tool(
            &root,
            PRINCIPAL,
            "session_orient",
            &format!(r#"{{"session":"{sid}","view":"brief","compact":false}}"#),
        )?;
        let mcp_orient_us = t_mcp_orient.elapsed().as_micros();
        validate_envelope_schema(&mcp_orient_raw, &scratch, &format!("mcp-orient-{label}"))?;

        let t_cli_inv = Instant::now();
        let (rc_ci, cli_inv_raw) = run_fss_cmd(&[
            "investigate".into(),
            "--json".into(),
            "--root".into(),
            root.as_os_str().to_owned(),
            "--principal".into(),
            PRINCIPAL.into(),
            "--session".into(),
            sid.into(),
            "--transition".into(),
            "list".into(),
        ])?;
        let cli_inv_us = t_cli_inv.elapsed().as_micros();
        assert_eq!(rc_ci, 0, "cli investigate {label}: {cli_inv_raw}");
        validate_envelope_schema(&cli_inv_raw, &scratch, &format!("cli-inv-{label}"))?;

        let t_mcp_inv = Instant::now();
        let mcp_inv_raw = run_mcp_tool(
            &root,
            PRINCIPAL,
            "investigate",
            &format!(r#"{{"session":"{sid}","transition":"list"}}"#),
        )?;
        let mcp_inv_us = t_mcp_inv.elapsed().as_micros();
        validate_envelope_schema(&mcp_inv_raw, &scratch, &format!("mcp-inv-{label}"))?;

        let cli_orient = parse_mcp_reply(cli_orient_raw.trim_end())?;
        let mcp_orient = parse_mcp_reply(mcp_orient_raw.trim_end())?;
        let cli_inv = parse_mcp_reply(cli_inv_raw.trim_end())?;
        let mcp_inv = parse_mcp_reply(mcp_inv_raw.trim_end())?;

        // Check protected worlds are never dropped across budget boundaries!
        let residuals = field(
            &cli_orient,
            &[
                "payload",
                "situationFrame",
                "worldEnvelope",
                "adversarialResiduals",
            ],
        )?;
        assert!(
            !residuals.array().ok_or("residuals array")?.is_empty(),
            "protected adversarial residuals must stay non-empty"
        );
        if let Some(prev) = &funded_residuals_json {
            assert_eq!(
                format!("{residuals:?}"),
                *prev,
                "one-token-short budget must NEVER drop a protected world"
            );
        } else {
            funded_residuals_json = Some(format!("{residuals:?}"));
        }

        // Check CLI & MCP orient affordances + VOI witnesses.
        let cli_o_next = top_affordance_ids(&cli_orient)?;
        let mcp_o_next = top_affordance_ids(&mcp_orient)?;
        assert_eq!(cli_o_next, mcp_o_next, "CLI and MCP orient next must match");
        assert_eq!(
            cli_o_next.contains(&explain_aff_id),
            expect_explain_selected,
            "{label} orient explain selection mismatch: {cli_o_next:?}"
        );
        assert!(
            cli_o_next.contains(case_aff_id),
            "{label} orient case probe (300 tokens) must remain selected: {cli_o_next:?}"
        );

        let cli_o_explain = find_affordance(
            field(&cli_orient, &["payload", "affordances"])?,
            &explain_aff_id,
        )?;
        let mcp_o_explain = find_affordance(
            field(&mcp_orient, &["payload", "affordances"])?,
            &explain_aff_id,
        )?;
        let cli_o_meta = parse_sensitivity_map(cli_o_explain)?;
        let mcp_o_meta = parse_sensitivity_map(mcp_o_explain)?;
        assert_eq!(
            cli_o_meta, mcp_o_meta,
            "CLI and MCP orient VOI sensitivity witnesses must match identically"
        );
        assert_eq!(
            cli_o_meta.get("voi_planner").map(String::as_str),
            Some("submodular_matroid_primal_dual_v1")
        );
        assert_eq!(
            cli_o_meta.get("voi_selected").map(String::as_str),
            Some(if expect_explain_selected {
                "true"
            } else {
                "false"
            })
        );
        assert_eq!(
            cli_o_meta.get("voi_budget_tokens").map(String::as_str),
            Some(budget_tokens.to_string().as_str())
        );
        assert_eq!(
            cli_o_meta
                .get("voi_grants_effect_authority")
                .map(String::as_str),
            Some("false")
        );
        if !expect_explain_selected {
            assert_eq!(
                cli_o_meta.get("voi_stop_reason").map(String::as_str),
                Some("budget_or_matroid_saturated")
            );
        }

        // Proof pointer must include the exact VOI certificate digest!
        let cert_digest = cli_o_meta
            .get("voi_certificate_digest")
            .ok_or("missing voi_certificate_digest")?;
        let expected_ptr = format!("voi:cert:{cert_digest}");
        for (tag, env) in [
            ("cli_orient", &cli_orient),
            ("mcp_orient", &mcp_orient),
            ("cli_inv", &cli_inv),
            ("mcp_inv", &mcp_inv),
        ] {
            let ptrs: Vec<&str> = field(env, &["proofPointers"])?
                .array()
                .ok_or("proofPointers array")?
                .iter()
                .filter_map(Value::text)
                .collect();
            assert!(
                ptrs.contains(&expected_ptr.as_str()),
                "{tag} ({label}) missing VOI proof pointer {expected_ptr} in {ptrs:?}"
            );
        }

        // Check CLI & MCP investigate next affordances match orient identically!
        let cli_i_next = top_affordance_ids(&cli_inv)?;
        let mcp_i_next = top_affordance_ids(&mcp_inv)?;
        assert_eq!(
            cli_i_next, mcp_i_next,
            "CLI and MCP investigate next must match"
        );
        assert_eq!(
            cli_i_next.contains(&explain_aff_id),
            expect_explain_selected,
            "{label} investigate explain selection mismatch: {cli_i_next:?}"
        );
        let cli_i_case = find_affordance(field(&cli_inv, &["affordances"])?, case_aff_id)?;
        let mcp_i_case = find_affordance(field(&mcp_inv, &["affordances"])?, case_aff_id)?;
        let cli_i_meta = parse_sensitivity_map(cli_i_case)?;
        let mcp_i_meta = parse_sensitivity_map(mcp_i_case)?;
        assert_eq!(cli_i_meta, mcp_i_meta);
        assert_eq!(
            cli_i_meta.get("voi_certificate_digest"),
            Some(cert_digest),
            "investigate and orient at the same anchor + budget must produce identical VOI certificate"
        );

        // Emit seeded JSONL telemetry for all 4 calls!
        for (transport, bin_sha, elapsed_us, chosen) in [
            ("cli_orient", &fss_sha, cli_orient_us, &cli_o_next),
            ("mcp_orient", &mcp_sha, mcp_orient_us, &mcp_o_next),
            ("cli_investigate", &fss_sha, cli_inv_us, &cli_i_next),
            ("mcp_investigate", &mcp_sha, mcp_inv_us, &mcp_i_next),
        ] {
            jsonl_rows.push(format!(
                "{{\"timestamp_ns\":{},\"seed\":9408,\"scenario\":\"case8_{label}\",\"transport\":\"{transport}\",\"fixture_sha256\":\"{fixture_sha}\",\"binary_sha256\":\"{bin_sha}\",\"budget_tokens\":{budget_tokens},\"remaining_allowance\":{budget_tokens},\"chosen_ids\":{:?},\"total_cost_tokens\":{},\"primal_voi\":{},\"dual_upper_bound\":{},\"guarantee_bps\":{},\"stop_reason\":\"{}\",\"certificate_digest\":\"{cert_digest}\",\"elapsed_us\":{elapsed_us}}}",
                now_ns(),
                chosen,
                cli_o_meta.get("voi_total_cost_tokens").map_or("0", String::as_str),
                cli_o_meta.get("voi_primal").map_or("0", String::as_str),
                cli_o_meta.get("voi_dual_upper_bound").map_or("0", String::as_str),
                cli_o_meta.get("voi_guarantee_bps").map_or("0", String::as_str),
                cli_o_meta.get("voi_stop_reason").map_or("unknown", String::as_str),
            ));
        }
    }

    // 4. Independent reconstruction + planner ablation control at the exact same anchor (`RC-101`):
    //    Removing/disabling the planner MUST change/degrade the returned choice at 899 tokens
    //    WITHOUT losing a single protected world!
    let limits = OrientLimits::default();
    let snapshot = read_deployment(&root, &limits)?;
    let principal_id = PrincipalId::parse(PRINCIPAL)?;
    let binding = OrientSessionBinding {
        mission_id: fss_core::MissionId::parse("mission:rc-t94-ablation")?,
        session_id: fss_core::SessionId::parse(short_sid)?,
        mission: None,
        mission_progress: None,
        cases: vec![OrientCaseBrief {
            case_id: CASE_ID.to_owned(),
            state: "draft".to_owned(),
            revision: 1,
            live_hypotheses: vec!["hyp:artifact".to_owned(), "hyp:intruder".to_owned()],
            rebase_required: false,
        }],
        plans: Vec::new(),
        claims: Vec::new(),
        findings: Vec::new(),
        supervisions: Some(Vec::new()),
        trauma_warnings: Some(Vec::new()),
        captured_learning: Some(Vec::new()),
        available_tokens: Some(899),
        spent_tokens: Some(0),
        capabilities: None,
    };
    let req = OrientRequest {
        view: AgentView::Brief,
        principal: principal_id,
        budget_tokens: Some(899),
    };
    let enabled = orient_deployment_with_voi_mode(
        &snapshot,
        &req,
        &limits,
        Some(&binding),
        VoiPlannerMode::Enabled,
    )?;
    let disabled = orient_deployment_with_voi_mode(
        &snapshot,
        &req,
        &limits,
        Some(&binding),
        VoiPlannerMode::DisabledUncertified,
    )?;
    // Independent recomputation directly from enabled.voi_plan inputs must match identically!
    let indep = select_voi_probes(
        &enabled.voi_plan.candidates,
        &enabled.voi_plan.partitions,
        enabled.voi_plan.budget,
        &enabled.voi_plan.granted_capabilities,
    );
    assert_eq!(indep, enabled.voi_plan.certificate);
    assert!(
        !enabled.capsule().frame.next.contains(&explain_aff_id),
        "enabled planner at 899 tokens must drop 900-token explain probe"
    );
    assert!(
        disabled.capsule().frame.next.contains(&explain_aff_id),
        "disabled uncertified baseline must differ by keeping unaffordable explain probe"
    );
    assert_ne!(enabled.capsule().frame.next, disabled.capsule().frame.next);
    assert!(disabled.voi_plan.certificate.dual_gap_unknown);
    assert!(
        disabled
            .degradation
            .iter()
            .any(|d| d.contains("VOI probe planner disabled")),
        "ablation must explicitly record degradation"
    );
    assert_eq!(
        enabled.capsule().frame.world_envelope,
        disabled.capsule().frame.world_envelope,
        "planner ablation must NEVER lose any protected world"
    );

    let jsonl_path = scratch.join("rc_t94_cli_mcp_proof.jsonl");
    fs::write(&jsonl_path, format!("{}\n", jsonl_rows.join("\n")))?;
    let written = fs::read_to_string(&jsonl_path)?;
    assert_eq!(written.lines().count(), 8);
    assert!(written.contains("case8_funded") && written.contains("case8_one_token_short"));
    Ok(())
}
