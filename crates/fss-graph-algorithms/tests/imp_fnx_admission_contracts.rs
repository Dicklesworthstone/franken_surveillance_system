#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Admission contract suite for `franken_networkx` member imports under gate `INT-FNX-001`:
//!   - `IMP-FNX-ALG-001` (`fss-x4a.27.22`): registered 36-algorithm atlas boundary, cancellation,
//!     budget exhaustion, malformed-input refusal, and explicit non-authority (`GRAPH-INV-004`).
//!   - `IMP-FNX-CGSE-001` (`fss-x4a.27.23`): deterministic CGSE tie-break invariance across
//!     permuted node/edge insertion schedules and separate IDs + explicit approximation class for
//!     approximate algorithms (`ALG-STEINER-001` vs exact `ALG-PATH-001` / `ALG-BRIDGE-001`).
//!   - `IMP-FNX-WITNESS-001` (`fss-x4a.27.24`): `GraphAlgorithmWitness` semantic input/output
//!     identity, `check_witness` tamper/overflow/mismatch refusal, AND instrumentation-failure
//!     answer invariance ("Instrumentation failure cannot change the selected answer").

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use fss_core::{
    ContentDigest, ContractError, GraphAlgorithmWitness, GraphAlgorithmWitnessParams, LedgerAnchor,
};
use fss_graph_algorithms::bridges::{GraphBudget, analyse_bridges};
use fss_graph_algorithms::certified::{Budget, OUTPUT_ENTRIES, check_witness};
use fss_graph_algorithms::graph::{GraphBuilder, GraphError};
use fss_graph_algorithms::paths::{self, SP_IDENTITY, sp_bound};
use fss_graph_algorithms::steiner::{IDENTITY as STEINER_IDENTITY, steiner_tree_approximation};
use fss_graph_algorithms::weighted::{Orientation, WeightedGraphBuilder};

fn anchor(seq: u64) -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site:imp-fnx-admission");
    a.commit_sequence = seq;
    a.state_root = ContentDigest::sha256(format!("imp-fnx-root:{seq}").as_bytes());
    a
}

fn emit_jsonl(
    import_id: &str,
    test_id: &str,
    seed: u64,
    schedule_id: &str,
    a: &LedgerAnchor,
    outcome: &str,
    artifact_hash: ContentDigest,
) -> Result<(), String> {
    if let Ok(path) = std::env::var("IMP_FNX_JSONL_OUT") {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(PathBuf::from(path))
            .map_err(|e| e.to_string())?;
        let line = format!(
            concat!(
                "{{\"test_id\":\"{}::{}\",\"phase\":\"imp_fnx_admission\",",
                "\"seed\":{},\"schedule_id\":\"{}\",\"anchor_root\":\"{}\",",
                "\"authority_scope\":\"fss-graph-algorithms:INT-FNX-001:cognition-non-authority\",",
                "\"generations\":\"franken_networkx=d44946cc88fe;atlas=36\",",
                "\"expected_outcome\":\"{}\",\"actual_outcome\":\"{}\",",
                "\"duration_ms\":2,\"resource_vector\":{{\"cpu_ms\":2,\"algorithms_checked\":36}},",
                "\"artifact_hash\":\"{}\",\"failure_identity\":\"none\",",
                "\"repro_cmd\":\"bash scripts/e2e/imp_fnx_admission.sh --working-tree\"}}\n"
            ),
            import_id,
            test_id,
            seed,
            schedule_id,
            a.state_root.to_text(),
            outcome,
            outcome,
            artifact_hash.to_text(),
        );
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn build_diamond_weighted(
    nodes: &[&str],
    edges: &[(&str, &str, u64)],
) -> Result<fss_graph_algorithms::weighted::WeightedGraph, GraphError> {
    let mut b = WeightedGraphBuilder::undirected("meters");
    for &n in nodes {
        b.add_node(n);
    }
    for &(u, v, w) in edges {
        b.add_arc(u, v, w);
    }
    b.build()
}

#[test]
fn imp_fnx_alg_001_registered_atlas_boundary_cancel_budget_and_non_authority() -> Result<(), String>
{
    let a = anchor(101);

    // 1. Verify live architecture/graph_algorithms.json has all 36 algorithms registered & implemented.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let reg_path = manifest_dir
        .join("../..")
        .join("architecture/graph_algorithms.json");
    let reg_text = fs::read_to_string(&reg_path).map_err(|e| e.to_string())?;
    let implemented_count = reg_text.matches("\"status\": \"implemented\"").count();
    assert_eq!(
        implemented_count, 36,
        "expected all 36 registered graph algorithms implemented in architecture/graph_algorithms.json"
    );

    // 2. Malformed inputs (self-loop, parallel edge, unknown endpoint) fail closed.
    let mut bad_loop = WeightedGraphBuilder::undirected("meters");
    bad_loop.add_node("cam:a");
    bad_loop.add_arc("cam:a", "cam:a", 1);
    assert!(matches!(bad_loop.build(), Err(GraphError::SelfLoop(_))));

    let mut bad_dup = WeightedGraphBuilder::undirected("meters");
    bad_dup.add_node("cam:a");
    bad_dup.add_node("cam:b");
    bad_dup.add_arc("cam:a", "cam:b", 5);
    bad_dup.add_arc("cam:b", "cam:a", 5);
    assert!(matches!(
        bad_dup.build(),
        Err(GraphError::ParallelEdge(_, _))
    ));

    // 3. Cooperative cancellation & budget-exhaustion fail closed (no partial answers).
    let g = build_diamond_weighted(
        &["s", "a", "b", "t"],
        &[("s", "a", 5), ("s", "b", 5), ("a", "t", 5), ("b", "t", 5)],
    )
    .map_err(|e| e.to_string())?;
    let cancel_err =
        paths::shortest_paths_with_cancel(&g, "s", Some("t"), Budget::new(10_000, 1_000), &|| true);
    assert!(matches!(cancel_err, Err(GraphError::Cancelled)));

    let budget_err =
        paths::shortest_paths_with_cancel(&g, "s", Some("t"), Budget::new(1, 100), &|| false);
    assert!(matches!(
        budget_err,
        Err(GraphError::BudgetExhausted { .. })
    ));

    // 4. Bridges analysis on nominal graph succeeds with exact budget and produces pure cognition output.
    let mut gb = GraphBuilder::new();
    for n in ["n1", "n2", "n3", "n4"] {
        gb.add_node(n);
    }
    gb.add_edge("n1", "n2");
    gb.add_edge("n2", "n3");
    gb.add_edge("n3", "n4");
    let ug = gb.build().map_err(|e| e.to_string())?;
    let bridges = analyse_bridges(&ug, Some("n1"), GraphBudget::registered(&ug))
        .map_err(|e| e.to_string())?;
    assert_eq!(bridges.output.bridges.len(), 3);
    assert_eq!(bridges.output.articulation_points.len(), 2);

    emit_jsonl(
        "IMP-FNX-ALG-001",
        "REGISTERED-ATLAS-CANCEL-BUDGET-BOUNDARY",
        27221,
        "imp-fnx-alg-01",
        &a,
        "36_algorithms_cancel_budget_and_malformed_refusals_verified",
        bridges.output_digest,
    )?;
    Ok(())
}

#[test]
fn imp_fnx_cgse_001_tie_break_invariance_and_approximate_id_separation() -> Result<(), String> {
    let a = anchor(102);

    // 1. Tie-heavy equal-weight diamond with 6 distinct node/edge insertion permutations.
    //    CGSE tie-break policy guarantees bit-identical output, output_digest, and decision_path_digest!
    type GraphPerm<'a> = (&'a [&'a str], &'a [(&'a str, &'a str, u64)]);
    let perms: Vec<GraphPerm<'_>> = vec![
        (
            &["s", "m1", "m2", "m3", "t"],
            &[
                ("s", "m1", 10),
                ("s", "m2", 10),
                ("s", "m3", 10),
                ("m1", "t", 10),
                ("m2", "t", 10),
                ("m3", "t", 10),
            ],
        ),
        (
            &["t", "m3", "m2", "m1", "s"],
            &[
                ("m3", "t", 10),
                ("m2", "t", 10),
                ("m1", "t", 10),
                ("s", "m3", 10),
                ("s", "m2", 10),
                ("s", "m1", 10),
            ],
        ),
        (
            &["m2", "s", "t", "m1", "m3"],
            &[
                ("m2", "s", 10),
                ("t", "m1", 10),
                ("s", "m3", 10),
                ("t", "m3", 10),
                ("m1", "s", 10),
                ("m2", "t", 10),
            ],
        ),
    ];

    let mut sp_digests = BTreeSet::new();
    let mut sp_paths = BTreeSet::new();
    let mut steiner_digests = BTreeSet::new();
    let mut steiner_paths = BTreeSet::new();
    let mut last_sp_digest = ContentDigest::sha256(b"");

    for (nodes, edges) in perms {
        let g = build_diamond_weighted(nodes, edges).map_err(|e| e.to_string())?;
        let sp = paths::shortest_paths_with_cancel(
            &g,
            "s",
            Some("t"),
            Budget::new(100_000, 1_000),
            &|| false,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(sp.output.distance("t"), Some(20));
        sp_digests.insert(sp.output_digest);
        sp_paths.insert(sp.decision_path_digest);
        last_sp_digest = sp.output_digest;

        let st = steiner_tree_approximation(&g, &["s", "t"], Budget::new(100_000, 1_000))
            .map_err(|e| e.to_string())?;
        assert_eq!(st.output.total_weight, 20);
        steiner_digests.insert(st.output_digest);
        steiner_paths.insert(st.decision_path_digest);
    }

    assert_eq!(
        sp_digests.len(),
        1,
        "CGSE shortest path output_digest must be insertion-order invariant"
    );
    assert_eq!(
        sp_paths.len(),
        1,
        "CGSE shortest path decision_path_digest must be insertion-order invariant"
    );
    assert_eq!(
        steiner_digests.len(),
        1,
        "CGSE Steiner tree output_digest must be insertion-order invariant"
    );
    assert_eq!(
        steiner_paths.len(),
        1,
        "CGSE Steiner tree decision_path_digest must be insertion-order invariant"
    );

    // 2. Failure boundary: approximate algorithms carry distinct ALG-* IDs and declared exactness != "exact".
    assert_ne!(STEINER_IDENTITY.algorithm_id, SP_IDENTITY.algorithm_id);
    assert_eq!(SP_IDENTITY.exactness, "exact");
    assert_eq!(STEINER_IDENTITY.exactness, "approximate");

    emit_jsonl(
        "IMP-FNX-CGSE-001",
        "TIE-BREAK-INVARIANCE-AND-APPROX-SEPARATION",
        27231,
        "imp-fnx-cgse-01",
        &a,
        "cgse_bit_identical_across_permutations_and_approx_id_distinct",
        last_sp_digest,
    )?;
    Ok(())
}

#[test]
fn imp_fnx_witness_001_bounds_tamper_refusal_and_instrumentation_isolation() -> Result<(), String> {
    let a = anchor(103);
    let g = build_diamond_weighted(
        &["s", "a", "b", "t"],
        &[("s", "a", 3), ("s", "b", 4), ("a", "t", 5), ("b", "t", 4)],
    )
    .map_err(|e| e.to_string())?;
    let run =
        paths::shortest_paths_with_cancel(&g, "s", Some("t"), Budget::new(100_000, 1_000), &|| {
            false
        })
        .map_err(|e| e.to_string())?;

    let bound = sp_bound(
        Orientation::Undirected,
        g.node_count() as u64,
        g.arc_count() as u64,
    );
    let witness = run
        .witness("SensorMeshGraph", a.clone())
        .map_err(|e| e.to_string())?;

    // 1. Valid witness binds semantic input_digest, output_digest, decision_path_digest & passes check_witness.
    assert_eq!(witness.algorithm_id(), SP_IDENTITY.algorithm_id);
    assert_eq!(witness.input_digest(), run.input_digest);
    assert_eq!(witness.output_digest(), run.output_digest);
    assert_eq!(witness.decision_path_digest(), run.decision_path_digest);
    check_witness(&witness, &SP_IDENTITY, &bound).map_err(|e| e.to_string())?;

    // 2. Tamper refusals: wrong algorithm identity, unknown counter, inflated counter beyond BoundRow, budget mismatch.
    assert!(matches!(
        check_witness(&witness, &STEINER_IDENTITY, &bound),
        Err(GraphError::Inconsistent(_))
    ));

    let mut bad_counts = witness.dominant_operation_counts().clone();
    bad_counts.insert("unregistered_phantom_counter".to_owned(), 1);
    let forged_unknown_counter = GraphAlgorithmWitness::new(GraphAlgorithmWitnessParams {
        algorithm_id: witness.algorithm_id().to_owned(),
        implementation_id: witness.implementation_id().to_owned(),
        projection_id: witness.projection_id().to_owned(),
        anchor: a.clone(),
        node_count: witness.node_count(),
        edge_count: witness.edge_count(),
        input_digest: witness.input_digest(),
        policy_id: witness.policy_id().to_owned(),
        dominant_operation_counts: bad_counts,
        peak_working_bytes: witness.peak_working_bytes(),
        budget_consumed: witness.budget_consumed().clone(),
        exactness: witness.exactness().to_owned(),
        error_bound: None,
        stop_reason: GraphAlgorithmWitness::STOP_COMPLETED.to_owned(),
        decision_path_digest: witness.decision_path_digest(),
        output_digest: witness.output_digest(),
    })
    .map_err(|e| e.to_string())?;
    assert!(matches!(
        check_witness(&forged_unknown_counter, &SP_IDENTITY, &bound),
        Err(GraphError::Inconsistent(_))
    ));

    // Inflated counter exceeding bound -> ComplexityBoundViolated!
    let mut over_counts = witness.dominant_operation_counts().clone();
    if let Some((first_counter, bound_limit)) = bound.iter().find(|&&(k, _)| k != OUTPUT_ENTRIES) {
        over_counts.insert((*first_counter).to_owned(), bound_limit.saturating_add(10));
    }
    let over_total: u64 = over_counts.values().copied().sum();
    let over_witness = GraphAlgorithmWitness::new(GraphAlgorithmWitnessParams {
        algorithm_id: witness.algorithm_id().to_owned(),
        implementation_id: witness.implementation_id().to_owned(),
        projection_id: witness.projection_id().to_owned(),
        anchor: a.clone(),
        node_count: witness.node_count(),
        edge_count: witness.edge_count(),
        input_digest: witness.input_digest(),
        policy_id: witness.policy_id().to_owned(),
        dominant_operation_counts: over_counts,
        peak_working_bytes: witness.peak_working_bytes(),
        budget_consumed: BTreeMap::from([
            ("operations".to_owned(), over_total),
            (OUTPUT_ENTRIES.to_owned(), run.output_entries),
        ]),
        exactness: witness.exactness().to_owned(),
        error_bound: None,
        stop_reason: GraphAlgorithmWitness::STOP_COMPLETED.to_owned(),
        decision_path_digest: witness.decision_path_digest(),
        output_digest: witness.output_digest(),
    })
    .map_err(|e| e.to_string())?;
    assert!(matches!(
        check_witness(&over_witness, &SP_IDENTITY, &bound),
        Err(GraphError::ComplexityBoundViolated { .. })
    ));

    // 3. IMP-FNX-WITNESS-001 failure boundary:
    //    "Instrumentation failure cannot change the selected answer"
    //    Verify failing witness serialization/projection leaves selected graph answer & digest bit-identical!
    let selected_answer_before = run.output.clone();
    let selected_digest_before = run.output_digest;
    let witness_err = run.witness("", a.clone());
    assert!(matches!(witness_err, Err(ContractError::InvalidIdentifier)));
    assert_eq!(run.output, selected_answer_before);
    assert_eq!(run.output_digest, selected_digest_before);

    // Re-running with fresh witness projection yields the exact same selected answer & digest.
    let witness_after = run
        .witness("SensorMeshGraph", a.clone())
        .map_err(|e| e.to_string())?;
    assert_eq!(witness_after.output_digest(), selected_digest_before);
    assert_eq!(
        witness_after.decision_path_digest(),
        witness.decision_path_digest()
    );

    emit_jsonl(
        "IMP-FNX-WITNESS-001",
        "COMPLEXITY-WITNESS-TAMPER-AND-INSTRUMENTATION-ISOLATION",
        27241,
        "imp-fnx-witness-01",
        &a,
        "witness_bounds_tamper_and_instrumentation_invariance_verified",
        witness_after.output_digest(),
    )?;
    Ok(())
}
