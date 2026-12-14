#![forbid(unsafe_code)]
//! INV-038. Hold the visible input, requesting scope and anchor fixed.
#[path = "common/temporal_snapshot.rs"]
pub mod journal;
use fss_core::{ContentDigest, LedgerAnchor, Plane};
use fss_graph_algorithms::{
    certified::Budget,
    min_cost_flow,
    projection::{
        AbsenceBoundary, GraphUniverse, ImmutableGraphProjection, ProjectionAuthorityScope,
        ProjectionEdgeSpec, ProjectionNodeSpec, ProjectionOrientation,
    },
    projection_runner::{self as runner, AuthorizedRunError},
    snapshot_view::{GraphSnapshotCatalog, GraphSnapshotView},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const UNIVERSE: GraphUniverse = GraphUniverse::GAssoc;
const MASKED: &str = "masked-relay";

fn authority() -> ProjectionAuthorityScope {
    let mut auth = ProjectionAuthorityScope::active_for(UNIVERSE, 9, 7);
    auth.redacted_node_ids.insert(MASKED.into());
    auth.allowed_planes.remove(&Plane::Effect);
    auth
}

fn project(hidden_degree: Option<usize>, gap: bool) -> Result<ImmutableGraphProjection> {
    let node = |id: &str, plane| ProjectionNodeSpec {
        node_id: id.into(),
        plane,
        payload_digest: ContentDigest::sha256(id.as_bytes()),
    };
    let edge = |a: &str, b: &str| ProjectionEdgeSpec {
        source_id: a.into(),
        target_id: b.into(),
        relation: "link".into(),
        weight: 1,
    };
    let mut nodes = vec![
        node("a", Plane::Cognition),
        node("b", Plane::Cognition),
        node("c", Plane::Cognition),
    ];
    let mut edges = vec![edge("a", "b"), edge("b", "c")];
    if let Some(degree) = hidden_degree {
        nodes.push(node(MASKED, Plane::Cognition));
        nodes.push(node("hidden-plane", Plane::Effect));
        for id in ["a", "c", "b"].into_iter().take(degree) {
            edges.push(edge(id, MASKED));
            edges.push(edge("hidden-plane", id));
        }
    }
    let boundary = if gap {
        AbsenceBoundary::UncertifiedOrRedacted {
            redacted_node_count: 0,
            suppressed_edge_count: 0,
            reason: "coverage_gap".into(),
        }
    } else {
        AbsenceBoundary::CertifiedComplete {
            coverage_witness_digest: ContentDigest::sha256(b"fixture-coverage"),
        }
    };
    Ok(ImmutableGraphProjection::build(
        UNIVERSE,
        ProjectionOrientation::Directed,
        LedgerAnchor::genesis("synthetic"),
        ContentDigest::sha256(b"one-history"),
        &authority(),
        nodes,
        edges,
        boundary,
        false,
    )?)
}

fn open(hidden: Option<usize>, gap: bool) -> Result<(GraphSnapshotCatalog, GraphSnapshotView)> {
    let mut catalog = GraphSnapshotCatalog::new();
    catalog.publish(project(hidden, gap)?, &authority(), false)?;
    let view = catalog.acquire_view(UNIVERSE, &authority(), false)?;
    Ok((catalog, view))
}

#[test]
fn public_snapshot_cannot_reveal_hidden_presence_or_degree() -> Result {
    let (baseline, visible) = open(None, false)?;
    for degree in [0, 1, 2, 3] {
        let (catalog, view) = open(Some(degree), false)?;
        assert!(
            catalog.history_for(UNIVERSE) == baseline.history_for(UNIVERSE),
            "scope-limited receipt disclosed a hidden change"
        );
        assert_eq!(view.generation(), visible.generation());
        assert!(!view.absence_boundary().certifies_absence());
        assert_eq!(
            view.projection().to_canonical_bytes()?,
            visible.projection().to_canonical_bytes()?
        );
    }
    assert!(!visible.absence_boundary().certifies_absence());
    Ok(())
}

#[test]
fn republishing_identical_content_invalidates_the_other_flow_input() -> Result {
    let (mut catalog, prior) = open(None, false)?;
    catalog.publish(project(None, false)?, &authority(), false)?;
    let current = catalog.acquire_view(UNIVERSE, &authority(), false)?;
    assert_eq!(prior.generation(), current.generation());
    assert_ne!(prior.view_generation(), current.view_generation());
    let flow = |second| {
        runner::run_min_cost_flow_on_snapshots(
            &current,
            second,
            &catalog,
            &authority(),
            "cost",
            "capacity",
            "a",
            "c",
            1,
            Budget::registered(&min_cost_flow::bound(3, 2, 1)),
            &|| false,
        )
    };
    assert_eq!(flow(&current)?.result.output.total_cost, 2);
    assert!(matches!(
        flow(&prior),
        Err(AuthorizedRunError::StaleSnapshot(_))
    ));
    Ok(())
}

#[test]
fn denied_requests_never_echo_a_redacted_identity() -> Result {
    let (catalog, view) = open(Some(3), false)?;
    let err = runner::run_shortest_paths_on_snapshot(
        &view,
        &catalog,
        &authority(),
        "cost",
        None,
        MASKED,
        None,
        Budget::new(0, 0),
        &|| false,
    )
    .err()
    .ok_or("redacted source was accepted")?;
    assert!(matches!(err, AuthorizedRunError::Snapshot(_)));
    assert!(!format!("{err:?} {err}").contains(MASKED));
    Ok(())
}

use fss_graph_algorithms::factorized_planner::{
    FactorizedQueryPlanReceipt, FactorizedQueryPlanner, GraphRelationalQuery, RelationPredicate,
};

fn pattern() -> GraphRelationalQuery {
    let link = |left: &str, right: &str| RelationPredicate {
        predicate_name: format!("link-{left}"),
        left_var: left.into(),
        right_var: right.into(),
        relation_filter: Some("link".into()),
        min_weight: 0,
        max_weight: 4,
    };
    GraphRelationalQuery {
        query_id: "lab:route".into(),
        variables: vec!["x".into(), "y".into(), "z".into()],
        predicates: vec![link("x", "y"), link("y", "z")],
    }
}

#[test]
fn search_and_receipts_are_independent_of_hidden_topology() -> Result {
    let q = pattern();
    let mut first = None;
    let budget = Budget::new(2048, 256);
    for hidden in [None, Some(0), Some(1), Some(2), Some(3)] {
        let (catalog, view) = open(hidden, false)?;
        let run = runner::run_factorized_query_on_snapshot(
            &view,
            &catalog,
            &authority(),
            &q,
            budget,
            &|| false,
        )?;
        assert!(!run.grants_effect_authority);
        assert_eq!(run.projection_generation, view.generation());
        assert!(matches!(
            run.absence_boundary,
            AbsenceBoundary::ScopeLimited {
                coverage_uncertain: false
            }
        ));
        let result = &run.result;
        assert_eq!(run.witness.anchor(), view.anchor());
        assert_eq!(
            run.witness.output_digest(),
            result.certified_run.output_digest
        );
        let reference =
            FactorizedQueryPlanner::execute_reference_oracle(view.projection(), &q, 256, false)?;
        assert_eq!(result.canonical_tuples, reference);
        assert_eq!(result.canonical_tuples, vec![vec!["a", "b", "c"]]);
        assert!(!result.receipt.is_exhaustive_empty());
        let bytes = result.receipt.to_canonical_bytes()?;
        assert_eq!(
            FactorizedQueryPlanReceipt::from_canonical_bytes(&bytes)?,
            result.receipt
        );
        assert!(
            FactorizedQueryPlanReceipt::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err()
        );
        let signature = (
            bytes,
            result.plan.estimated_cardinalities.clone(),
            result.certified_run.counters.clone(),
        );
        assert_eq!(&signature, first.get_or_insert_with(|| signature.clone()));
        println!(
            "FSS167 search hidden_arm={} anchor={} projection={} receipt={} operations={} output={} work_bytes={} absence=false",
            hidden.map_or(0, |d| d + 1),
            view.anchor().commit_sequence,
            view.generation().projection_digest,
            result.receipt.receipt_digest,
            result.certified_run.operations,
            result.certified_run.output_entries,
            result.certified_run.peak_working_bytes
        );
    }
    Ok(())
}

#[test]
fn scoped_search_checks_authority_before_planning_and_cancels_during_work() -> Result {
    // A valid grant for a different universe cannot change the registered input family.
    let other = ProjectionAuthorityScope::active_for(GraphUniverse::GObject, 9, 7);
    let other_projection = ImmutableGraphProjection::build_for_query(
        GraphUniverse::GObject,
        ProjectionOrientation::Directed,
        LedgerAnchor::genesis("other"),
        ContentDigest::sha256(b"other"),
        &other,
        vec![],
        vec![],
        AbsenceBoundary::UncertifiedOrRedacted {
            redacted_node_count: 0,
            suppressed_edge_count: 0,
            reason: "coverage_gap".into(),
        },
        false,
    )?;
    let mut unrelated = GraphSnapshotCatalog::new();
    unrelated.publish(other_projection, &other, false)?;
    let other_view = unrelated.acquire_view(GraphUniverse::GObject, &other, false)?;
    assert!(matches!(
        runner::run_factorized_query_on_snapshot(
            &other_view,
            &unrelated,
            &other,
            &pattern(),
            Budget::new(0, 0),
            &|| false
        ),
        Err(AuthorizedRunError::Algorithm(_))
    ));
    let (mut catalog, view) = open(Some(2), false)?;
    let q = pattern();
    let budget = Budget::new(2048, 256);
    let search = |cat: &GraphSnapshotCatalog,
                  auth: &ProjectionAuthorityScope,
                  query: &GraphRelationalQuery,
                  b,
                  stop: &dyn Fn() -> bool| {
        runner::run_factorized_query_on_snapshot(&view, cat, auth, query, b, stop)
    };
    let mut invalid = q.clone();
    invalid.variables.clear();
    assert!(matches!(
        search(&catalog, &authority(), &invalid, budget, &|| false),
        Err(AuthorizedRunError::Planner(_))
    ));
    for change in 0..6 {
        let mut auth = authority();
        match change {
            0 => auth.capability_active = false,
            1 => auth.privacy_active = false,
            2 => auth.privacy_epoch += 1,
            3 => auth.authority_generation += 1,
            4 => auth.redacted_node_ids.clear(),
            _ => auth.allowed_universes.clear(),
        }
        assert!(matches!(
            search(&catalog, &auth, &invalid, budget, &|| false),
            Err(AuthorizedRunError::Snapshot(_))
        ));
    }
    let polls = std::cell::Cell::new(0);
    let success = search(&catalog, &authority(), &q, budget, &|| {
        polls.set(polls.get() + 1);
        false
    })?;
    let total = polls.get();
    assert!(total > 12);
    for cut in 1..=total {
        polls.set(0);
        let stop = || {
            polls.set(polls.get() + 1);
            polls.get() >= cut
        };
        assert!(matches!(
            search(&catalog, &authority(), &q, budget, &stop),
            Err(AuthorizedRunError::Cancelled)
        ));
    }
    let used = &success.result.certified_run;
    assert!(matches!(
        search(
            &catalog,
            &authority(),
            &q,
            Budget::new(used.operations - 1, 256),
            &|| false
        ),
        Err(AuthorizedRunError::Planner(_))
    ));
    let retry = search(&catalog, &authority(), &q, budget, &|| false)?;
    assert_eq!(success.result.receipt, retry.result.receipt);
    catalog.publish(project(Some(2), false)?, &authority(), false)?;
    assert!(matches!(
        search(&catalog, &authority(), &q, budget, &|| false),
        Err(AuthorizedRunError::StaleSnapshot(_))
    ));
    println!(
        "FSS167 refusals cancelled_cuts={total} withdrawn_scopes=6 budget=refused stale=refused retry=identical"
    );
    Ok(())
}

#[test]
fn admission_preserves_owner_records_and_independent_coverage_uncertainty() -> Result {
    for gap in [false, true] {
        let owner = project(Some(3), gap)?;
        assert!(matches!(
            owner.absence_boundary(),
            AbsenceBoundary::UncertifiedOrRedacted {
                redacted_node_count: 2,
                suppressed_edge_count: 6,
                ..
            }
        ));
        let owner_bytes = owner.to_canonical_bytes()?;
        let mut cat = GraphSnapshotCatalog::new();
        cat.publish(
            ImmutableGraphProjection::from_canonical_bytes(&owner_bytes)?,
            &authority(),
            false,
        )?;
        let first = cat.acquire_view(UNIVERSE, &authority(), false)?;
        let bytes = first.projection().to_canonical_bytes()?;
        assert_ne!(first.generation(), owner.generation());
        assert_eq!(
            first.absence_boundary(),
            &AbsenceBoundary::ScopeLimited {
                coverage_uncertain: gap
            }
        );
        let mut restarted = GraphSnapshotCatalog::new();
        restarted.publish(
            ImmutableGraphProjection::from_canonical_bytes(&bytes)?,
            &authority(),
            false,
        )?;
        let current = restarted.acquire_view(UNIVERSE, &authority(), false)?;
        assert_eq!(current.generation(), first.generation());
        assert!(restarted.require_current(&first, &authority()).is_err());
        assert!(restarted.require_current(&current, &authority()).is_ok());
    }
    Ok(())
}

#[test]
fn masked_unknown_and_plane_filtered_side_inputs_have_the_same_refusal() -> Result {
    use fss_graph_algorithms::assignment::{AssignmentProblemBuilder, NonAssignment};
    use fss_graph_algorithms::snapshot_view::{CommittedGraphRead, SnapshotViewError};
    let (catalog, view) = open(Some(3), false)?;
    let lab = journal::Journal::new("domain")?;
    let mut ledger = lab.open()?;
    let basis = fss_core::reference_contract_basis();
    let policy = NonAssignment::MaximumCardinality;
    let mut visible = AssignmentProblemBuilder::new("score");
    visible.add_left("b").add_right("a").allow("b", "a", 1);
    let batch = journal::commit_revision(
        &mut ledger,
        visible.build()?.record_digest(&basis, policy)?,
        "domain",
        "object:matching",
        "assignment_projection",
    )?;
    let head = ledger.authoritative_ledger()?;
    let read = CommittedGraphRead {
        head: &head,
        basis: &basis,
        at: fss_core::TimestampNs(15),
    };
    let mut scope = authority();
    scope.privacy_epoch = head.anchor().privacy_epoch;
    let mut publications = GraphSnapshotCatalog::new();
    let mut expected = None;
    for id in [MASKED, "hidden-plane", "not-in-domain"] {
        let mut builder = AssignmentProblemBuilder::new("score");
        builder.add_left(id).add_right("a").allow(id, "a", 1);
        let err = publications
            .publish_assignment(
                read,
                &batch,
                &batch.deltas[0].object_id,
                builder.build()?,
                policy,
                &scope,
                &|| false,
            )
            .err()
            .ok_or("out-of-scope assignment expanded")?;
        assert!(matches!(err, SnapshotViewError::AuthorityMismatch(_)));
        assert_eq!(&err, expected.get_or_insert_with(|| err.clone()));
    }
    assert!(matches!(
        runner::run_optimal_assignment_on_snapshot(
            &view,
            &catalog,
            &authority(),
            read,
            Budget::new(0, 0),
            &|| false
        ),
        Err(AuthorizedRunError::Snapshot(_))
    ));
    Ok(())
}
