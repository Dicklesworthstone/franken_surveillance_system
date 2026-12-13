#![forbid(unsafe_code)]
//! GRAPH-INV-002. Never turn parallel relations into a single point of failure.

#[path = "common/temporal_snapshot.rs"]
pub mod journal;
use fss_core::{
    ContentDigest, GraphAlgorithmWitness, LedgerAnchor, Plane, reference_contract_basis,
};
use fss_graph_algorithms::{
    GraphBuilder, GraphError,
    bridges::GraphBudget,
    certified::Budget,
    projection::{
        AbsenceBoundary, GraphUniverse, ImmutableGraphProjection, ProjectionAuthorityScope,
        ProjectionEdgeSpec, ProjectionNodeSpec, ProjectionOrientation,
    },
    projection_runner::{
        AuthorizedRunError, run_bridges_on_snapshot, run_shortest_paths_on_snapshot,
    },
    reference::reference_bridges,
    snapshot_view::GraphSnapshotCatalog,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const IDS: [&str; 4] = ["a", "b", "c", "d"];
fn nodes(digest: ContentDigest) -> Vec<ProjectionNodeSpec> {
    IDS.map(|id| ProjectionNodeSpec {
        node_id: id.into(),
        plane: Plane::Cognition,
        payload_digest: digest,
    })
    .into()
}
fn edge(a: &str, b: &str, relation: &str, weight: u64) -> ProjectionEdgeSpec {
    ProjectionEdgeSpec {
        source_id: a.into(),
        target_id: b.into(),
        relation: relation.into(),
        weight,
    }
}
fn gap() -> AbsenceBoundary {
    AbsenceBoundary::UncertifiedOrRedacted {
        redacted_node_count: 0,
        suppressed_edge_count: 0,
        reason: "coverage_gap".into(),
    }
}

#[test]
fn parallel_relations_do_not_become_one_bridge() -> Test {
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GSensor, 1, 1);
    let root = ContentDigest::sha256(b"parallel");
    let build = |edges| {
        ImmutableGraphProjection::build(
            GraphUniverse::GSensor,
            ProjectionOrientation::Undirected,
            LedgerAnchor::genesis("site:test"),
            root,
            &scope,
            nodes(root),
            edges,
            gap(),
            false,
        )
    };
    let primary = edge("a", "b", "primary", 0);
    let spare = edge("b", "a", "alternate", u64::MAX);
    let p = build(vec![primary.clone(), spare.clone()])?;
    assert_eq!(p, build(vec![spare, primary.clone()])?);
    assert!(build(vec![primary.clone(), primary]).is_err());
    assert!(build(vec![edge("a", "a", "loop", 1)]).is_err());
    assert_eq!(p.edge_count(), 2);
    assert!(matches!(
        p.to_weighted_graph("ms", None),
        Err(GraphError::ParallelEdge(..))
    ));
    let filtered = p.to_weighted_graph("ms", Some("primary"))?;
    assert!(filtered.arc_count() > 0);
    assert!(filtered.arcs().iter().all(|arc| arc.weight == 0));
    let mut catalog = GraphSnapshotCatalog::new();
    catalog.publish(p, &scope, false)?;
    let view = catalog.acquire_view(GraphUniverse::GSensor, &scope, false)?;
    let budget = GraphBudget {
        max_operations: 64,
        max_output_entries: 64,
    };
    let run = run_bridges_on_snapshot(&view, &catalog, &scope, None, budget, &|| false);
    assert!(
        matches!(
            run,
            Err(AuthorizedRunError::Algorithm(GraphError::ParallelEdge(..)))
        ),
        "two independent relations became a single bridge"
    );
    Ok(())
}

#[test]
fn all_four_node_topologies_match_independent_deletion_oracle() -> Test {
    let basis = reference_contract_basis();
    let lab = journal::Journal::new("topologies")?;
    let mut ledger = lab.open()?;
    let mut catalog = GraphSnapshotCatalog::new();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GSensor, 7, 1);
    let pairs = [
        ("a", "b"),
        ("a", "c"),
        ("a", "d"),
        ("b", "c"),
        ("b", "d"),
        ("c", "d"),
    ];
    let mut previous = None;
    for mask in 0..64_u32 {
        let mut topology = GraphBuilder::new();
        for id in IDS {
            topology.add_node(id);
        }
        let mut links = Vec::new();
        for (i, (a, b)) in pairs.iter().copied().enumerate() {
            if mask & (1 << i) != 0 {
                topology.add_edge(a, b);
                links.push(edge(a, b, "link", 1));
            }
        }
        let graph = topology.build()?;
        let batch = journal::commit_revision(
            &mut ledger,
            graph.digest(),
            &format!("shape-{mask}"),
            "object:topology",
            "sensor_topology",
        )?;
        let head = ledger.authoritative_ledger()?;
        let (committed, history) = head.committed_roots().ok_or("missing roots")?;
        assert_eq!(committed, batch.computed_digest());
        let build = |ids, edges| {
            ImmutableGraphProjection::build(
                GraphUniverse::GSensor,
                ProjectionOrientation::Undirected,
                head.anchor().clone(),
                history,
                &scope,
                ids,
                edges,
                gap(),
                false,
            )
        };
        let mut ids = nodes(batch.deltas[0].payload_digest);
        let p = build(ids.clone(), links.clone())?;
        ids.reverse();
        links.reverse();
        assert_eq!(p, build(ids, links)?);
        let wire = p.to_canonical_bytes()?;
        let rebuilt = ImmutableGraphProjection::from_canonical_bytes(&wire)?;
        assert_eq!(p, rebuilt);
        assert_eq!(rebuilt.to_undirected_simple_graph()?, graph);
        assert!(ImmutableGraphProjection::from_canonical_bytes(&wire[..wire.len() - 1]).is_err());
        catalog.publish(rebuilt, &scope, false)?;
        let view = catalog.acquire_view(GraphUniverse::GSensor, &scope, false)?;
        let budget = GraphBudget::registered(&graph);
        let run =
            |v, b, cancel| run_bridges_on_snapshot(v, &catalog, &scope, Some("a"), b, &|| cancel);
        if let Some(old) = previous.as_ref() {
            assert!(matches!(
                run(old, budget, false),
                Err(AuthorizedRunError::StaleSnapshot(_))
            ));
        }
        assert!(matches!(
            run(&view, budget, true),
            Err(AuthorizedRunError::Cancelled)
        ));
        let exhausted = GraphBudget {
            max_operations: 0,
            ..budget
        };
        assert!(matches!(
            run(&view, exhausted, false),
            Err(AuthorizedRunError::Algorithm(
                GraphError::BudgetExhausted { .. }
            ))
        ));
        let mut denied = scope.clone();
        denied.redacted_node_ids.insert("b".into());
        assert!(catalog.require_current(&view, &denied).is_err());
        let receipt = run(&view, budget, false)?;
        assert!(!receipt.grants_effect_authority && !receipt.absence_boundary.certifies_absence());
        assert_eq!(receipt.result.output, reference_bridges(&graph, Some("a"))?);
        assert_eq!(receipt.result.input_digest, batch.deltas[0].payload_digest);
        let witness = receipt.witness()?;
        let json = witness.to_canonical_json("generation:clock-1", "generation:topology-1")?;
        assert_eq!(GraphAlgorithmWitness::from_json(&json)?, witness);
        println!(
            concat!(
                "SHAPE {{\"seed\":{},\"basis\":\"{}\",\"batch\":\"{}\",\"history\":\"{}\",",
                "\"projection\":\"{}\",\"publication\":{},\"authorityGeneration\":{},",
                "\"operationsLimit\":{},\"outputLimit\":{},\"bridges\":{},\"cutVertices\":{},",
                "\"proof\":\"{}\",\"algorithm\":{}}}"
            ),
            mask,
            basis.basis_digest(),
            committed,
            receipt.history_root,
            receipt.projection_generation.projection_digest,
            receipt.view_generation,
            receipt.projection_generation.authority_generation,
            budget.max_operations,
            budget.max_output_entries,
            receipt.result.output.bridges.len(),
            receipt.result.output.articulation_points.len(),
            witness.digest(),
            json
        );
        previous = Some(view);
    }
    Ok(())
}

#[test]
fn temporal_views_cannot_be_routed_as_static_graphs() -> Test {
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GTime, 1, 1);
    let root = ContentDigest::sha256(b"time");
    for orientation in [
        ProjectionOrientation::Directed,
        ProjectionOrientation::Undirected,
    ] {
        let p = ImmutableGraphProjection::build(
            GraphUniverse::GTime,
            orientation,
            LedgerAnchor::genesis("site:test"),
            root,
            &scope,
            nodes(root),
            vec![edge("a", "b", "transit", 1)],
            gap(),
            false,
        )?;
        let mut catalog = GraphSnapshotCatalog::new();
        catalog.publish(p, &scope, false)?;
        let view = catalog.acquire_view(GraphUniverse::GTime, &scope, false)?;
        let run = run_shortest_paths_on_snapshot(
            &view,
            &catalog,
            &scope,
            "ms",
            Some("transit"),
            "a",
            Some("b"),
            Budget::new(100, 100),
            &|| false,
        );
        assert!(
            matches!(
                run,
                Err(AuthorizedRunError::Algorithm(
                    GraphError::PreconditionFailed(_)
                ))
            ),
            "static path bypassed the temporal departure window"
        );
        assert!(view.projection().to_undirected_simple_graph().is_err());
    }
    Ok(())
}
