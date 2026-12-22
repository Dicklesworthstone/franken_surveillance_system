#![forbid(unsafe_code)]
//! Independent exhaustive numeric oracle falsifier for `RC-108` / `RC-T101`.
//!
//! NEVER imports or reuses `brute_force_optimal_voi` or `ProbeCost::add`!
//! Directly recomputes union atom weights, checked 4D cost feasibility, partition caps,
//! exact optima, and sound guarantee invariants:
//!   `selected_voi <= opt <= dual_upper_bound` AND
//!   `approx_guarantee_bps <= floor(10_000 * selected_voi / opt)` for `opt > 0`.
//!
//! Exercises:
//! 1. `a=(6,73), b=(5,60), c=(5,60)` at budgets 6, 10, 11, 16 -> exact optima 73, 120, 133, 193.
//! 2. Padded ground sets at cardinalities 3, 31, 32, 33, 255, and 256 with `(10, 1)` fillers
//!    at token budget 10 -> EVERY ONE selects `{b, c}` (`primal_voi == 120`), tight dual bound `121`,
//!    sound `approx_guarantee_bps == 9_917 >= 6_321 (1 - 1/e)`.
//! 3. `257` inputs with 256 clamped probes before `a` AND reversed -> BOTH orders return identical
//!    order-invariant `InputLimitExceeded` refusal (`primal_voi == 0`, `approx_guarantee_bps == 0`,
//!    `dual_gap_unknown == true`).
//! 4. Duplicate IDs, `u64::MAX` cost overflow refusal, `u64::MAX` VOI weight overflow refusal,
//!    all permutations of tiny inputs, and independent feasibility checks across all 4 axes.

use std::collections::{BTreeMap, BTreeSet};

use fss_reference::voi_submodular::{
    CandidateProbe, MAX_VOI_PROBES, MatroidPartition, ProbeCost, VoiSelectionCertificate,
    VoiStopReason, select_voi_probes,
};

fn make_probe(
    id: &str,
    part: &str,
    tokens: u64,
    atom: &str,
    weight: u64,
    clamped: bool,
) -> CandidateProbe {
    CandidateProbe {
        probe_id: id.to_owned(),
        partition_id: part.to_owned(),
        required_capabilities: BTreeSet::from(["cap:probe".to_owned()]),
        safety_clamped: clamped,
        cost: ProbeCost {
            tokens,
            latency_ms: 0,
            energy_mj: 0,
            privacy_exposure_bps: 0,
        },
        information_atoms: BTreeMap::from([(atom.to_owned(), weight)]),
        adversarial_synergy_atoms: BTreeMap::new(),
    }
}

/// 100% independent union-weight and checked-feasibility evaluator (no producer helpers!).
fn independent_eval_and_check(
    candidates: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    caps: &BTreeSet<String>,
    selected_ids: &[String],
) -> u64 {
    let by_id: BTreeMap<&str, &CandidateProbe> = candidates
        .iter()
        .map(|p| (p.probe_id.as_str(), p))
        .collect();
    let part_caps: BTreeMap<&str, usize> = partitions
        .iter()
        .map(|p| (p.partition_id.as_str(), p.max_probes))
        .collect();

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut part_used: BTreeMap<&str, usize> = BTreeMap::new();
    let mut tot_tok: u128 = 0;
    let mut tot_lat: u128 = 0;
    let mut tot_eng: u128 = 0;
    let mut tot_prv: u128 = 0;
    let mut atoms: BTreeMap<&str, u64> = BTreeMap::new();

    for id in selected_ids {
        assert!(seen.insert(id.as_str()), "duplicate selected probe {id}");
        let p = by_id[id.as_str()];
        assert!(!p.safety_clamped, "selected safety-clamped probe {id}");
        assert!(
            p.required_capabilities.iter().all(|c| caps.contains(c)),
            "selected unauthorized probe {id}"
        );
        let used = part_used.entry(p.partition_id.as_str()).or_insert(0);
        *used += 1;
        assert!(
            *used <= part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0),
            "partition cap exceeded for {}",
            p.partition_id
        );
        tot_tok += u128::from(p.cost.tokens);
        tot_lat += u128::from(p.cost.latency_ms);
        tot_eng += u128::from(p.cost.energy_mj);
        tot_prv += u128::from(p.cost.privacy_exposure_bps);
        for (k, &w) in &p.information_atoms {
            let e = atoms.entry(k.as_str()).or_insert(0);
            if w > *e {
                *e = w;
            }
        }
    }
    assert!(
        tot_tok <= u128::from(budget.tokens),
        "token budget exceeded"
    );
    assert!(
        tot_lat <= u128::from(budget.latency_ms),
        "latency budget exceeded"
    );
    assert!(
        tot_eng <= u128::from(budget.energy_mj),
        "energy budget exceeded"
    );
    assert!(
        tot_prv <= u128::from(budget.privacy_exposure_bps),
        "privacy budget exceeded"
    );
    atoms.values().copied().sum()
}

/// 100% independent exhaustive subset oracle for small ground sets (`<= 16`).
fn independent_exhaustive_opt(
    candidates: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    caps: &BTreeSet<String>,
) -> u64 {
    let part_caps: BTreeMap<&str, usize> = partitions
        .iter()
        .map(|p| (p.partition_id.as_str(), p.max_probes))
        .collect();
    let eligible: Vec<&CandidateProbe> = candidates
        .iter()
        .filter(|p| {
            !p.safety_clamped
                && p.required_capabilities.iter().all(|c| caps.contains(c))
                && part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0) > 0
        })
        .collect();
    assert!(eligible.len() <= 16);
    let mut best = 0u64;
    for mask in 0u32..(1u32 << eligible.len()) {
        let mut p_used: BTreeMap<&str, usize> = BTreeMap::new();
        let (mut t, mut l, mut e, mut pr) = (0u128, 0u128, 0u128, 0u128);
        let mut atoms: BTreeMap<&str, u64> = BTreeMap::new();
        let mut ok = true;
        for (i, &p) in eligible.iter().enumerate() {
            if (mask & (1u32 << i)) != 0 {
                let c = p_used.entry(p.partition_id.as_str()).or_insert(0);
                *c += 1;
                if *c > part_caps.get(p.partition_id.as_str()).copied().unwrap_or(0) {
                    ok = false;
                    break;
                }
                t += u128::from(p.cost.tokens);
                l += u128::from(p.cost.latency_ms);
                e += u128::from(p.cost.energy_mj);
                pr += u128::from(p.cost.privacy_exposure_bps);
                if t > u128::from(budget.tokens)
                    || l > u128::from(budget.latency_ms)
                    || e > u128::from(budget.energy_mj)
                    || pr > u128::from(budget.privacy_exposure_bps)
                {
                    ok = false;
                    break;
                }
                for (k, &w) in &p.information_atoms {
                    let ent = atoms.entry(k.as_str()).or_insert(0);
                    if w > *ent {
                        *ent = w;
                    }
                }
            }
        }
        if ok {
            best = best.max(atoms.values().copied().sum());
        }
    }
    best
}

fn assert_sound_certificate(
    candidates: &[CandidateProbe],
    partitions: &[MatroidPartition],
    budget: ProbeCost,
    caps: &BTreeSet<String>,
    cert: &VoiSelectionCertificate,
    known_opt: u64,
) {
    assert!(!cert.grants_effect_authority);
    let recomputed = independent_eval_and_check(
        candidates,
        partitions,
        budget,
        caps,
        &cert.selected_probe_ids,
    );
    assert_eq!(cert.primal_voi, recomputed);
    assert!(cert.primal_voi <= known_opt);
    let dual = cert.dual_upper_bound.expect("sound dual bound required");
    assert!(
        known_opt <= dual,
        "unsound dual upper bound: OPT={known_opt} > dual={dual}"
    );
    if known_opt > 0 {
        let true_ratio_bps =
            ((u128::from(cert.primal_voi) * 10_000) / u128::from(known_opt)) as u16;
        assert!(
            u16::from(cert.approx_guarantee_bps) <= true_ratio_bps,
            "OVERSTATED GUARANTEE: claimed {}bp > true {}bp (primal={}, opt={}, dual={})",
            cert.approx_guarantee_bps,
            true_ratio_bps,
            cert.primal_voi,
            known_opt,
            dual
        );
    }
}

#[test]
fn case_1_base_and_padded_3_31_32_33_255_256_all_find_exact_120_with_tight_sound_bound() {
    let caps = BTreeSet::from(["cap:probe".to_owned()]);
    let parts = vec![MatroidPartition {
        partition_id: "p0".to_owned(),
        max_probes: 3,
    }];
    let base = vec![
        make_probe("a", "p0", 6, "atom_a", 73, false),
        make_probe("b", "p0", 5, "atom_b", 60, false),
        make_probe("c", "p0", 5, "atom_c", 60, false),
    ];

    // Budgets 6, 10, 11, 16 -> exact optima 73, 120, 133, 193!
    for &(tok, expected_opt) in &[(6u64, 73u64), (10, 120), (11, 133), (16, 193)] {
        let budget = ProbeCost {
            tokens: tok,
            ..ProbeCost::default()
        };
        let opt = independent_exhaustive_opt(&base, &parts, budget, &caps);
        assert_eq!(opt, expected_opt);
        let cert = select_voi_probes(&base, &parts, budget, &caps);
        assert_sound_certificate(&base, &parts, budget, &caps, &cert, opt);
        assert_eq!(cert.primal_voi, expected_opt, "budget={tok}");
    }

    // Pad with independent (10, 1) fillers to totals 3, 31, 32, 33, 255, and 256 at budget 10!
    // Each filler costs 10 tokens for value 1, so unique OPT remains b+c = 120 at ALL sizes!
    let budget10 = ProbeCost {
        tokens: 10,
        ..ProbeCost::default()
    };
    for total_n in [3usize, 31, 32, 33, 255, 256] {
        let mut probes = base.clone();
        for i in 0..(total_n - 3) {
            probes.push(make_probe(
                &format!("d_{i:03}"),
                "p0",
                10,
                &format!("filler_atom_{i:03}"),
                1,
                false,
            ));
        }
        let cert = select_voi_probes(&probes, &parts, budget10, &caps);
        assert_eq!(cert.input_probe_count, total_n);
        assert_eq!(cert.input_probe_limit, MAX_VOI_PROBES);
        assert_sound_certificate(&probes, &parts, budget10, &caps, &cert, 120);
        assert_eq!(
            cert.primal_voi, 120,
            "padded n={total_n} MUST retain exact optimum b+c=120"
        );
        assert_eq!(
            cert.dual_upper_bound,
            Some(121),
            "padded n={total_n} must produce exact 1D LP dual bound 121"
        );
        assert_eq!(cert.approx_guarantee_bps, 9_917);
        assert!(cert.approx_guarantee_bps >= 6_321);

        // Reversed input order must yield byte-identical selection & certificate digest!
        let mut rev = probes;
        rev.reverse();
        let cert_rev = select_voi_probes(&rev, &parts, budget10, &caps);
        assert_eq!(cert_rev.selected_probe_ids, cert.selected_probe_ids);
        assert_eq!(cert_rev.primal_voi, cert.primal_voi);
        assert_eq!(cert_rev.certificate_digest, cert.certificate_digest);
    }
}

#[test]
fn case_2_257_inputs_is_order_invariant_fail_closed_refusal_never_truncates() {
    let caps = BTreeSet::from(["cap:probe".to_owned()]);
    let parts = vec![MatroidPartition {
        partition_id: "p0".to_owned(),
        max_probes: 3,
    }];
    let budget = ProbeCost {
        tokens: 10,
        ..ProbeCost::default()
    };

    // Place 256 clamped probes BEFORE permitted `a=(6,73)`, then reverse!
    let mut forward: Vec<CandidateProbe> = (0..256)
        .map(|i| {
            make_probe(
                &format!("clamped_{i:03}"),
                "p0",
                1,
                &format!("c_atom_{i:03}"),
                1,
                true,
            )
        })
        .collect();
    forward.push(make_probe("a_permitted", "p0", 6, "atom_a", 73, false));
    assert_eq!(forward.len(), 257);

    let mut reversed = forward.clone();
    reversed.reverse();

    let c_fwd = select_voi_probes(&forward, &parts, budget, &caps);
    let c_rev = select_voi_probes(&reversed, &parts, budget, &caps);

    for cert in [&c_fwd, &c_rev] {
        assert_eq!(cert.stop_reason, VoiStopReason::InputLimitExceeded);
        assert_eq!(cert.input_probe_count, 257);
        assert_eq!(cert.input_probe_limit, 256);
        assert!(cert.selected_probe_ids.is_empty());
        assert_eq!(cert.primal_voi, 0);
        assert_eq!(cert.dual_upper_bound, None);
        assert!(cert.dual_gap_unknown);
        assert_eq!(cert.approx_guarantee_bps, 0);
        assert!(!cert.grants_effect_authority);
    }
    assert_eq!(
        c_fwd, c_rev,
        "257-input refusal MUST be 100% order-invariant"
    );
}

#[test]
fn case_3_overflow_and_duplicate_id_guards_and_tiny_permutations() {
    let caps = BTreeSet::from(["cap:probe".to_owned()]);
    let parts = vec![MatroidPartition {
        partition_id: "p0".to_owned(),
        max_probes: 3,
    }];

    // 1. u64::MAX cost overflow guard: two probes summing past u64::MAX must NEVER both be chosen!
    let overflow_budget = ProbeCost {
        tokens: u64::MAX,
        ..ProbeCost::default()
    };
    let overflow_probes = vec![
        make_probe("p_huge_1", "p0", u64::MAX - 5, "a1", 100, false),
        make_probe("p_huge_2", "p0", 10, "a2", 90, false),
    ];
    let c_ov = select_voi_probes(&overflow_probes, &parts, overflow_budget, &caps);
    let opt_ov = independent_exhaustive_opt(&overflow_probes, &parts, overflow_budget, &caps);
    assert_eq!(opt_ov, 100);
    assert_sound_certificate(
        &overflow_probes,
        &parts,
        overflow_budget,
        &caps,
        &c_ov,
        opt_ov,
    );
    assert_eq!(c_ov.selected_probe_ids, vec!["p_huge_1".to_owned()]);

    // 2. Duplicate probe ID refused fail-closed regardless of clamping!
    let dup_probes = vec![
        make_probe("dup_id", "p0", 2, "a1", 50, false),
        make_probe("dup_id", "p0", 2, "a2", 60, true),
    ];
    let c_dup = select_voi_probes(
        &dup_probes,
        &parts,
        ProbeCost {
            tokens: 10,
            ..ProbeCost::default()
        },
        &caps,
    );
    assert_eq!(c_dup.stop_reason, VoiStopReason::InvalidInput);
    assert!(c_dup.dual_gap_unknown);
    assert_eq!(c_dup.approx_guarantee_bps, 0);

    // 3. VOI atom weight sum overflow (> u64::MAX) refused fail-closed!
    let weight_ov = vec![
        make_probe("w1", "p0", 1, "atom1", u64::MAX - 5, false),
        make_probe("w2", "p0", 1, "atom2", 10, false),
    ];
    let c_wov = select_voi_probes(
        &weight_ov,
        &parts,
        ProbeCost {
            tokens: 10,
            ..ProbeCost::default()
        },
        &caps,
    );
    assert_eq!(c_wov.stop_reason, VoiStopReason::InvalidInput);
    assert!(c_wov.dual_gap_unknown);
    assert_eq!(c_wov.approx_guarantee_bps, 0);

    // 4. All 6 permutations of overlapping tiny probes produce identical selection & digest!
    let mut p_a = make_probe("alpha", "p0", 4, "shared", 40, false);
    p_a.information_atoms.insert("only_a".to_owned(), 30);
    let mut p_b = make_probe("beta", "p0", 4, "shared", 40, false);
    p_b.information_atoms.insert("only_b".to_owned(), 30);
    let p_c = make_probe("gamma", "p0", 3, "only_c", 45, false);
    let base3 = [p_a, p_b, p_c];
    let b7 = ProbeCost {
        tokens: 7,
        ..ProbeCost::default()
    };
    let opt3 = independent_exhaustive_opt(&base3, &parts, b7, &caps);
    let ref_cert = select_voi_probes(&base3, &parts, b7, &caps);
    assert_sound_certificate(&base3, &parts, b7, &caps, &ref_cert, opt3);
    for perm in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let inp = vec![
            base3[perm[0]].clone(),
            base3[perm[1]].clone(),
            base3[perm[2]].clone(),
        ];
        let c = select_voi_probes(&inp, &parts, b7, &caps);
        assert_eq!(c.selected_probe_ids, ref_cert.selected_probe_ids);
        assert_eq!(c.primal_voi, ref_cert.primal_voi);
        assert_eq!(c.certificate_digest, ref_cert.certificate_digest);
    }
}
