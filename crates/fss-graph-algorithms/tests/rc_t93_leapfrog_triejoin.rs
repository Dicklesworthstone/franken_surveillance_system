#![forbid(unsafe_code)]
//! `RC-T93` — Independent zero-mock proof suite for `RC-100` (`ALG-LEAPFROG-001`):
//! 1. 500 randomized 3-way, 4-way, and 5-way cyclic/acyclic joins verified byte-for-byte
//!    against `canonical_sort_merge_oracle` (exact digest + CGSE lexicographic order + Z-set weights).
//! 2. Skewed dense 5-way overlap / 4-clique benchmark proving >= 10x intermediate-work reduction
//!    vs pairwise hash join and warm p95 <= 100 ms (`SLO-QUERY-001`).
//! 3. Roaring container boundary fuzz (`Array` < 4096, `Bitset` > 4096, `Runs`, multi-chunk,
//!    empty/full) against `BTreeSet<u32>` oracle.
//! 4. Budget cap exhaustion (`max_seeks = 10`, `max_trie_bytes`, `max_output_rows`) and mid-gallop
//!    cooperative `Cx` cancellation with zero panics or partial un-anchored outputs.
//! 5. Coverage-gap anti-laundering (`absence_certifiable == false` + preserved `CoverageGapWitness`)
//!    and registered `GraphAlgorithmWitness` verification.
//! 6. Structured JSONL telemetry + `env.json` / `manifest.json` / `repro.lock` repro pack validation.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, LedgerAnchor};
use fss_graph_algorithms::graph::GraphError;
use fss_graph_algorithms::leapfrog_join::{
    CoverageGapRecord, FallbackReason, IDENTITY, LeapfrogBudget, LeapfrogJoinProblem,
    LeapfrogJoinWitness, RoaringMask, TrieRelation, canonical_sort_merge_oracle, digest_join_rows,
    execute_leapfrog_join,
};

const RANDOMIZED_SEED: u64 = 0x0002_0A9D_5213_0093;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, bound: u32) -> u32 {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % u64::from(bound)) as u32
    }
}

fn never_cancelled() -> bool {
    false
}

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn current_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let rest = line.strip_prefix("VmRSS:")?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
        })
        .unwrap_or(0)
}

fn jsonl_row(
    scenario: &str,
    relation_count: usize,
    witness: &LeapfrogJoinWitness,
    naive_tuples: u64,
    oracle_digest: ContentDigest,
    elapsed_us: u128,
) -> String {
    format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"{}\",\"relation_count\":{},\"agm_bound\":{},\"leapfrog_seeks\":{},\"naive_tuples\":{},\"output_digest\":\"{}\",\"oracle_digest\":\"{}\",\"fallback_used\":{},\"elapsed_us\":{},\"rss_kb\":{}}}",
        now_ns(),
        scenario,
        relation_count,
        witness.agm_bound.agm_bound_rows,
        witness.trie_seeks,
        naive_tuples,
        witness.output_digest.to_text(),
        oracle_digest.to_text(),
        witness.fallback_reason.is_some(),
        elapsed_us,
        current_rss_kb()
    )
}

fn write_repro_pack(dir: &Path, jsonl_lines: &[String]) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let jsonl_body = format!("{}\n", jsonl_lines.join("\n"));
    let jsonl_path = dir.join("telemetry.jsonl");
    fs::write(jsonl_path, jsonl_body.as_bytes())?;

    let env_json = format!(
        "{{\"test_suite\":\"rc_t93_leapfrog_triejoin\",\"algorithm_id\":\"{}\",\"implementation_id\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\"}}\n",
        IDENTITY.algorithm_id,
        IDENTITY.implementation_id,
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let env_path = dir.join("env.json");
    fs::write(env_path, env_json.as_bytes())?;

    let repro_lock = format!(
        "{{\"seed\":{RANDOMIZED_SEED},\"randomized_cases\":500,\"slo_query_p95_ms\":100,\"min_speedup_ratio\":10}}\n"
    );
    let repro_path = dir.join("repro.lock");
    fs::write(repro_path, repro_lock.as_bytes())?;

    let manifest_json = format!(
        "{{\"files\":[{{\"path\":\"telemetry.jsonl\",\"sha256\":\"{}\"}},{{\"path\":\"env.json\",\"sha256\":\"{}\"}},{{\"path\":\"repro.lock\",\"sha256\":\"{}\"}}]}}\n",
        ContentDigest::sha256(jsonl_body.as_bytes()).to_text(),
        ContentDigest::sha256(env_json.as_bytes()).to_text(),
        ContentDigest::sha256(repro_lock.as_bytes()).to_text(),
    );
    fs::write(dir.join("manifest.json"), manifest_json.as_bytes())
}

#[test]
fn rc_t93_01_five_hundred_randomized_cyclic_and_acyclic_joins_match_oracle()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SplitMix64::new(RANDOMIZED_SEED);
    let mut telemetry = Vec::with_capacity(500);

    // Schema templates covering 3-way triangles, 4-way squares/4-cliques, 5-way cyclic & acyclic
    // multi-camera schemas, including unsorted input variable orders to exercise column permutation.
    let templates: [&[&[u16]]; 5] = [
        // 3-way triangle
        &[&[0, 1], &[1, 2], &[2, 0]],
        // 4-way 4-cycle + chord
        &[&[0, 1], &[1, 2], &[2, 3], &[3, 0], &[0, 2]],
        // 4-way 4-clique
        &[&[0, 1], &[1, 2], &[2, 3], &[0, 2], &[1, 3], &[0, 3]],
        // 5-way multi-camera cyclic surveillance hypergraph
        &[&[0, 1, 2], &[0, 3, 4], &[1, 2, 3], &[3, 4], &[0, 1, 3]],
        // 5-way acyclic chain + star
        &[&[0, 1], &[1, 2], &[2, 3], &[3, 4], &[1, 4]],
    ];

    for case_idx in 0..500_usize {
        let template = templates[case_idx % templates.len()];
        let num_vars = template
            .iter()
            .flat_map(|cols| cols.iter().copied())
            .max()
            .map_or(1, |m| m + 1);
        let domain_size = 3 + rng.gen_range(8); // dense enough for frequent cyclic hits
        let mut relations = Vec::with_capacity(template.len());

        for (rel_idx, &cols) in template.iter().enumerate() {
            let row_count = if case_idx % 37 == 0 && rel_idx == 1 {
                0 // exercise empty-relation short-circuit inside randomized corpus
            } else {
                1 + rng.gen_range(28) as usize
            };
            let mut tuples = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let tuple: Vec<u32> = (0..cols.len())
                    .map(|_| rng.gen_range(domain_size))
                    .collect();
                // Signed Z-set weights in {-2, -1, +1, +2} to test cancellations & multi-set products.
                let weight = match rng.gen_range(4) {
                    0 => -2,
                    1 => -1,
                    2 => 1,
                    _ => 2,
                };
                tuples.push((tuple, weight));
            }
            let rel = TrieRelation::from_weighted_tuples(
                format!("r_{case_idx}_{rel_idx}"),
                cols,
                tuples,
            )?;
            relations.push(rel);
        }

        let problem = LeapfrogJoinProblem {
            num_vars,
            relations,
            coverage_verified: true,
            coverage_gaps: Vec::new(),
        };

        let start = Instant::now();
        let lf = execute_leapfrog_join(&problem, LeapfrogBudget::default(), &never_cancelled)?;
        let elapsed_us = start.elapsed().as_micros();
        let (oracle_rows, naive_tuples) = canonical_sort_merge_oracle(&problem, &never_cancelled)?;
        let oracle_digest = digest_join_rows(problem.num_vars, &oracle_rows);

        assert_eq!(
            lf.rows, oracle_rows,
            "case {case_idx} row mismatch between Leapfrog and sort-merge oracle"
        );
        assert_eq!(
            lf.witness.output_digest, oracle_digest,
            "case {case_idx} digest mismatch"
        );
        // Verify strict CGSE ascending lexicographic ordering & zero-free multiplicities.
        for window in lf.rows.windows(2) {
            assert!(
                window[0].0 < window[1].0,
                "case {case_idx} violated strict CGSE ordering"
            );
        }
        assert!(
            lf.rows.iter().all(|(_, w)| *w != 0),
            "case {case_idx} emitted zero-weight tuple"
        );
        assert!(
            (lf.rows.len() as u64) <= lf.witness.agm_bound.agm_bound_rows,
            "case {case_idx} output {} exceeded AGM bound {}",
            lf.rows.len(),
            lf.witness.agm_bound.agm_bound_rows
        );

        if case_idx < 10 {
            telemetry.push(jsonl_row(
                &format!("randomized_{case_idx}"),
                problem.relations.len(),
                &lf.witness,
                naive_tuples,
                oracle_digest,
                elapsed_us,
            ));
        }
    }

    let out_dir = std::env::temp_dir().join(format!("rc_t93_repro_{}", std::process::id()));
    write_repro_pack(&out_dir, &telemetry)?;
    let read_back = fs::read_to_string(out_dir.join("telemetry.jsonl"))?;
    assert_eq!(read_back.lines().count(), 10);
    assert!(read_back.lines().eq(telemetry.iter().map(String::as_str)));
    assert!(out_dir.join("env.json").exists());
    assert!(out_dir.join("manifest.json").exists());
    assert!(out_dir.join("repro.lock").exists());
    let repro_lock = fs::read_to_string(out_dir.join("repro.lock"))?;
    assert_eq!(
        repro_lock,
        "{\"seed\":574620756541587,\"randomized_cases\":500,\"slo_query_p95_ms\":100,\"min_speedup_ratio\":10}\n"
    );
    let _ = fs::remove_dir_all(&out_dir);
    Ok(())
}

#[test]
fn rc_t93_02_adversarial_skewed_5way_clique_speedup_and_slo_p95() {
    // Classic WCOJ skew adversary over 5 variables (sensor, time_bucket, tracklet, zone, domain):
    // R0(0,1): heavy fan-out hub at var1=0 for 400 sensors + a small clique on {1000..1005}
    // R1(1,2): heavy fan-out hub at var1=0 for 400 tracklets + small clique on {1000..1005}
    //   -> Binary hash join on R0 ⋈ R1 explodes to 400 * 400 = 160,000 intermediate pairs!
    // R2(0,2): only connects the 6 clique nodes (var0=var2 in 1000..1005) — NO hub edges!
    // R3(2,3,4): maps clique tracklets to zones & failure domains
    // R4(0,3,4): confirms sensor covers (zone, failure_domain)
    let mut r0_rows = Vec::with_capacity(420);
    let mut r1_rows = Vec::with_capacity(420);
    for i in 1..=400_u32 {
        r0_rows.push(vec![i, 0]);
        r1_rows.push(vec![0, i]);
    }
    let mut r2_rows = Vec::new();
    let mut r3_rows = Vec::new();
    let mut r4_rows = Vec::new();
    for c in 1000..1006_u32 {
        r0_rows.push(vec![c, c]);
        r1_rows.push(vec![c, c]);
        r2_rows.push(vec![c, c]);
        r3_rows.push(vec![c, c + 10, c + 20]);
        r4_rows.push(vec![c, c + 10, c + 20]);
    }

    let problem = LeapfrogJoinProblem {
        num_vars: 5,
        relations: vec![
            TrieRelation::from_tuples("r0_sensor_time", &[0, 1], r0_rows).expect("r0"),
            TrieRelation::from_tuples("r1_time_tracklet", &[1, 2], r1_rows).expect("r1"),
            TrieRelation::from_tuples("r2_sensor_tracklet", &[0, 2], r2_rows).expect("r2"),
            TrieRelation::from_tuples("r3_tracklet_zone_domain", &[2, 3, 4], r3_rows).expect("r3"),
            TrieRelation::from_tuples("r4_sensor_zone_domain", &[0, 3, 4], r4_rows).expect("r4"),
        ],
        coverage_verified: true,
        coverage_gaps: Vec::new(),
    };

    // Measure pairwise binary hash-join intermediate tuple explosion.
    let (oracle_rows, naive_tuples) =
        canonical_sort_merge_oracle(&problem, &never_cancelled).expect("oracle");
    let oracle_digest = digest_join_rows(problem.num_vars, &oracle_rows);
    assert_eq!(oracle_rows.len(), 6);
    assert!(
        naive_tuples >= 160_000,
        "expected quadratic binary-join explosion >= 160,000, got {naive_tuples}"
    );

    // Measure warm Leapfrog Triejoin latencies across 20 runs and verify p95 <= 100 ms (`SLO-QUERY-001`).
    let mut samples_us = Vec::with_capacity(20);
    let mut last_result = None;
    for _ in 0..20 {
        let t0 = Instant::now();
        let res = execute_leapfrog_join(&problem, LeapfrogBudget::default(), &never_cancelled)
            .expect("leapfrog skewed");
        samples_us.push(t0.elapsed().as_micros());
        assert_eq!(res.rows, oracle_rows);
        assert_eq!(res.witness.output_digest, oracle_digest);
        last_result = Some(res);
    }
    samples_us.sort_unstable();
    let p95_us = samples_us[18];
    let res = last_result.expect("result");

    let work_units = res.witness.trie_seeks.max(1);
    let speedup_ratio = naive_tuples / work_units;
    assert!(
        speedup_ratio >= 10,
        "expected >= 10x intermediate-work reduction, got {speedup_ratio}x (naive={naive_tuples}, seeks={})",
        res.witness.trie_seeks
    );
    assert!(
        p95_us <= 100_000,
        "SLO-QUERY-001 violated: warm p95 {p95_us} us > 100,000 us (100 ms)"
    );
    assert!(
        res.witness
            .transparency_card
            .equation
            .contains("|Join(R_1..R_5)|"),
        "transparency card equation missing"
    );
}

#[test]
fn rc_t93_03_roaring_container_boundary_fuzz_against_btreeset() {
    let mut rng = SplitMix64::new(0x524F_4152_494E_4701);

    // Explicit boundary masks:
    // - empty
    // - sparse Array (< 4096)
    // - exact Array threshold (4096)
    // - Bitset threshold (4097 non-contiguous)
    // - contiguous Runs across multiple high 16-bit chunks
    let empty_set: BTreeSet<u32> = BTreeSet::new();
    let sparse_set: BTreeSet<u32> = (0..500).map(|i| i * 13).collect();
    let threshold_array_set: BTreeSet<u32> = (0..4096).map(|i| i * 3).collect();
    let threshold_bitset_set: BTreeSet<u32> = (0..4097).map(|i| i * 3).collect();
    let runs_set: BTreeSet<u32> = (100..6500)
        .chain(70_000..78_000)
        .chain(131_072..135_000)
        .collect();
    let mut full_chunk_set: BTreeSet<u32> = (0..65_536).collect();
    full_chunk_set.insert(70_500);

    let masks_and_sets = vec![
        ("empty", RoaringMask::new(), empty_set),
        (
            "sparse_array",
            RoaringMask::from_iter_values(sparse_set.iter().copied()),
            sparse_set,
        ),
        (
            "exact_4096_array",
            RoaringMask::from_iter_values(threshold_array_set.iter().copied()),
            threshold_array_set,
        ),
        (
            "exact_4097_bitset",
            RoaringMask::from_iter_values(threshold_bitset_set.iter().copied()),
            threshold_bitset_set,
        ),
        (
            "multi_chunk_runs",
            RoaringMask::from_iter_values(runs_set.iter().copied()).optimize_runs(),
            runs_set,
        ),
        (
            "full_chunk_bitset_runs",
            RoaringMask::from_iter_values(full_chunk_set.iter().copied()).optimize_runs(),
            full_chunk_set,
        ),
    ];

    assert_eq!(masks_and_sets[2].1.stats().array_containers, 1);
    assert_eq!(masks_and_sets[3].1.stats().bitset_containers, 1);
    assert!(masks_and_sets[4].1.stats().run_containers >= 2);
    assert!(masks_and_sets[5].1.stats().run_containers >= 1);

    // Pairwise intersection, union, contains, seek, and representation-independent digest parity.
    let mut ops = 0_u64;
    for (name_a, mask_a, set_a) in &masks_and_sets {
        assert_eq!(mask_a.len(), set_a.len() as u64, "len mismatch {name_a}");
        assert_eq!(
            mask_a.to_vec(),
            set_a.iter().copied().collect::<Vec<u32>>(),
            "to_vec mismatch {name_a}"
        );
        // Representation-independent digest: unoptimized vs run-optimized must hash identically.
        assert_eq!(
            mask_a.digest(),
            mask_a.clone().optimize_runs().digest(),
            "digest changed after optimize_runs on {name_a}"
        );
        for _ in 0..40 {
            let probe = rng.gen_range(140_000);
            assert_eq!(mask_a.contains(probe), set_a.contains(&probe));
            let expected_seek = set_a.range(probe..).next().copied();
            assert_eq!(mask_a.seek(probe), expected_seek);
        }

        for (name_b, mask_b, set_b) in &masks_and_sets {
            let inter = mask_a.intersect(mask_b, &mut ops);
            let expected_inter: Vec<u32> = set_a.intersection(set_b).copied().collect();
            assert_eq!(
                inter.to_vec(),
                expected_inter,
                "intersect mismatch {name_a} & {name_b}"
            );

            let uni = mask_a.union(mask_b, &mut ops);
            let expected_uni: Vec<u32> = set_a.union(set_b).copied().collect();
            assert_eq!(
                uni.to_vec(),
                expected_uni,
                "union mismatch {name_a} | {name_b}"
            );
        }
    }
    assert!(ops > 0);
}

#[test]
fn rc_t93_04_cap_exhaustion_and_cx_cancellation_mid_gallop() {
    // Construct a 3-way join requiring > 10 seeks.
    let r0 = TrieRelation::from_tuples("r0", &[0, 1], (0..200).map(|i| vec![i, i])).expect("r0");
    let r1 = TrieRelation::from_tuples("r1", &[1, 2], (0..200).map(|i| vec![i, i])).expect("r1");
    let r2 = TrieRelation::from_tuples("r2", &[0, 2], (0..200).map(|i| vec![i, i])).expect("r2");
    let problem = LeapfrogJoinProblem {
        num_vars: 3,
        relations: vec![r0, r1, r2],
        coverage_verified: true,
        coverage_gaps: Vec::new(),
    };
    let (oracle_rows, _) = canonical_sort_merge_oracle(&problem, &never_cancelled).expect("oracle");
    let oracle_digest = digest_join_rows(3, &oracle_rows);

    // 1. max_seeks = 10 with allow_oracle_fallback = true -> deterministic fallback with exact output.
    let fallback_budget = LeapfrogBudget {
        max_seeks: 10,
        max_trie_bytes: 16 * 1024 * 1024,
        max_output_rows: 100_000,
        allow_oracle_fallback: true,
    };
    let fb = execute_leapfrog_join(&problem, fallback_budget, &never_cancelled)
        .expect("fallback succeeds");
    assert_eq!(
        fb.witness.fallback_reason,
        Some(FallbackReason::SeekBudgetExceeded { limit: 10 })
    );
    assert_eq!(fb.rows, oracle_rows);
    assert_eq!(fb.witness.output_digest, oracle_digest);

    // 2. max_seeks = 10 with allow_oracle_fallback = false -> clean BudgetExhausted error.
    let strict_budget = LeapfrogBudget {
        allow_oracle_fallback: false,
        ..fallback_budget
    };
    let err = execute_leapfrog_join(&problem, strict_budget, &never_cancelled)
        .expect_err("strict budget must fail closed");
    assert_eq!(
        err,
        GraphError::BudgetExhausted {
            dimension: "trie_seeks",
            limit: 10,
        }
    );

    // 3. max_trie_bytes exceeded -> clean deterministic fallback.
    let tiny_mem_budget = LeapfrogBudget {
        max_trie_bytes: 16,
        allow_oracle_fallback: true,
        ..LeapfrogBudget::default()
    };
    let mem_fb =
        execute_leapfrog_join(&problem, tiny_mem_budget, &never_cancelled).expect("mem fallback");
    assert!(matches!(
        mem_fb.witness.fallback_reason,
        Some(FallbackReason::TrieBytesExceeded { limit: 16, .. })
    ));
    assert_eq!(mem_fb.rows, oracle_rows);

    // 4. Cooperative Cx cancellation injected mid-gallop (triggers on 7th checkpoint).
    let polls = AtomicU64::new(0);
    let mid_cancel = || polls.fetch_add(1, Ordering::Relaxed) >= 7;
    let cancel_err = execute_leapfrog_join(&problem, LeapfrogBudget::default(), &mid_cancel)
        .expect_err("mid-gallop cancellation must fail closed");
    assert_eq!(cancel_err, GraphError::Cancelled);
    assert!(polls.load(Ordering::Relaxed) >= 8);
}

#[test]
fn rc_t93_05_coverage_gap_anti_laundering_and_registered_graph_witness() {
    // Disjoint relations -> empty join result.
    let r0 = TrieRelation::from_tuples("r0", &[0, 1], vec![vec![1, 10]]).expect("r0");
    let r1 = TrieRelation::from_tuples("r1", &[1, 2], vec![vec![99, 2]]).expect("r1");

    let gap = CoverageGapRecord {
        sensor_id: "cam-garage".to_owned(),
        zone_id: "south-door".to_owned(),
        time_bucket_start: 100,
        time_bucket_end: 150,
        witness_digest: ContentDigest::sha256(b"coverage-gap-garage-100-150"),
        reason: "not_observable:hot_unplug_gap".to_owned(),
    };

    // Case A: empty join + recorded coverage gap => absence_certifiable MUST be false.
    let gapped_problem = LeapfrogJoinProblem {
        num_vars: 3,
        relations: vec![r0.clone(), r1.clone()],
        coverage_verified: true,
        coverage_gaps: vec![gap.clone()],
    };
    let res = execute_leapfrog_join(&gapped_problem, LeapfrogBudget::default(), &never_cancelled)
        .expect("gapped join");
    assert!(res.rows.is_empty());
    assert!(!res.witness.coverage_witness.absence_certifiable);
    assert_eq!(res.witness.coverage_witness.overlapping_gaps, vec![gap]);

    // Case B: empty join + unverified coverage (no gap list) => absence_certifiable MUST STILL be false.
    let unverified_problem = LeapfrogJoinProblem {
        num_vars: 3,
        relations: vec![r0, r1],
        coverage_verified: false,
        coverage_gaps: Vec::new(),
    };
    let unverified = execute_leapfrog_join(
        &unverified_problem,
        LeapfrogBudget::default(),
        &never_cancelled,
    )
    .expect("unverified join");
    assert!(unverified.rows.is_empty());
    assert!(!unverified.witness.coverage_witness.absence_certifiable);

    // Verify registered GraphAlgorithmWitness construction from LeapfrogJoinWitness.
    let anchor = LedgerAnchor {
        site_lineage: "site:rc-t93".to_owned(),
        ledger_epoch: 1,
        commit_sequence: 42,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(b"state-root-42"),
    };
    let graph_witness = res
        .witness
        .to_graph_algorithm_witness("proj:rc-t93-test:v1", anchor, res.rows.len() as u64)
        .expect("graph algorithm witness");
    assert_eq!(graph_witness.algorithm_id(), IDENTITY.algorithm_id);
    assert_eq!(
        graph_witness.implementation_id(),
        IDENTITY.implementation_id
    );
    assert_eq!(graph_witness.output_digest(), res.witness.output_digest);
    assert_eq!(graph_witness.input_digest(), res.witness.input_digest);
}
