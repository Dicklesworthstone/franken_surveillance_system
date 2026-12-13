#![forbid(unsafe_code)]
//! Failure, replay and differential contracts for GRAPH-INV-005.

use std::cell::Cell;
use std::collections::BTreeSet;

use fss_core::{
    BatchId, CanonicalEncoder, CaptureInterval, Completeness, ContentDigest, CoverageContinuity,
    CoverageStopReason, CoverageWitness, EvidenceDelta, GraphAlgorithmWitness, LedgerAnchor,
    ObjectId, Plane, ReferenceLedger, TimestampNs, reference_contract_basis,
};
use fss_graph_algorithms::certified::Budget;
use fss_graph_algorithms::projection::{
    AbsenceBoundary, GraphUniverse, ImmutableGraphProjection, ProjectionAuthorityScope,
    ProjectionEdgeSpec, ProjectionNodeSpec, ProjectionOrientation,
};
use fss_graph_algorithms::projection_runner::{
    AuthorizedRunError,
    absence::{
        AbsenceGap, GraphDecision, GraphQuestion, GraphReviewRequest, SearchMode,
        review_on_snapshot,
    },
};
use fss_graph_algorithms::snapshot_view::{GraphSnapshotCatalog, GraphSnapshotView};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const LIMIT: Budget = Budget::new(100_000, 1_000);
const ROUTE: GraphQuestion<'static> = GraphQuestion::Route {
    source: "a",
    target: "c",
};
const CASES: [(GraphUniverse, GraphQuestion<'static>, &str, &str, &str); 4] = [
    (GraphUniverse::GPhys, ROUTE, "a", "c", "walk:1"),
    (
        GraphUniverse::HVis,
        GraphQuestion::Coverage("cell/c"),
        "factor/a",
        "cell/c",
        "covers_cell",
    ),
    (
        GraphUniverse::GAssoc,
        GraphQuestion::Association("a"),
        "a",
        "c",
        "assoc:1",
    ),
    (
        GraphUniverse::GEvidence,
        GraphQuestion::Support("c"),
        "a",
        "c",
        "supports",
    ),
];

fn edge(src: &str, dst: &str, label: &str, weight: u64) -> ProjectionEdgeSpec {
    ProjectionEdgeSpec {
        source_id: src.into(),
        target_id: dst.into(),
        relation: label.into(),
        weight,
    }
}

fn anchor(nodes: &[&str], edges: &[ProjectionEdgeSpec]) -> Result<(LedgerAnchor, ContentDigest)> {
    let mut input = CanonicalEncoder::new();
    for id in nodes.iter().copied().collect::<BTreeSet<_>>() {
        input.text(id);
    }
    let mut ordered: Vec<_> = edges
        .iter()
        .map(|e| (&e.source_id, &e.target_id, &e.relation, e.weight))
        .collect();
    ordered.sort();
    for (src, dst, rel, w) in ordered {
        input.text(src);
        input.text(dst);
        input.text(rel);
        input.u64(w);
    }
    let root = ContentDigest::sha256(&input.finish_checked()?);
    let mut ledger = ReferenceLedger::new("site:graph-absence");
    let batch = ledger.prepare_batch(
        BatchId::parse("batch:graph-absence")?,
        vec![EvidenceDelta {
            delta_id: "delta:graph-absence".into(),
            family: "fixture_graph".into(),
            object_id: ObjectId::parse("object:graph-absence")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
            plane: Plane::Cognition,
            payload_digest: root,
            witness_digest: None,
            operation_id: None,
        }],
        [root],
    )?;
    let digest = batch.batch_digest;
    Ok((ledger.append(batch)?.anchor.clone(), digest))
}

fn gap() -> AbsenceBoundary {
    AbsenceBoundary::UncertifiedOrRedacted {
        redacted_node_count: 0,
        suppressed_edge_count: 0,
        reason: "coverage_gap".into(),
    }
}

fn publish(
    p: ImmutableGraphProjection,
    scope: &ProjectionAuthorityScope,
) -> Result<(GraphSnapshotCatalog, GraphSnapshotView)> {
    let mut catalog = GraphSnapshotCatalog::new();
    let universe = p.universe();
    catalog.publish(p, scope, false)?;
    let view = catalog.acquire_view(universe, scope, false)?;
    Ok((catalog, view))
}

fn fixture(
    scope: &ProjectionAuthorityScope,
    question: GraphQuestion<'_>,
    nodes: &[&str],
    edges: &[ProjectionEdgeSpec],
    change: impl FnOnce(&mut CoverageWitness),
) -> Result<(GraphSnapshotCatalog, GraphSnapshotView, CoverageWitness)> {
    let (anchor, history) = anchor(nodes, edges)?;
    let universe = *scope.allowed_universes.first().ok_or("missing graph")?;
    let build = |absence| {
        ImmutableGraphProjection::build_for_query(
            universe,
            ProjectionOrientation::Directed,
            anchor.clone(),
            history,
            scope,
            nodes
                .iter()
                .map(|id| ProjectionNodeSpec {
                    node_id: (*id).into(),
                    plane: Plane::Cognition,
                    payload_digest: ContentDigest::sha256(id.as_bytes()),
                })
                .collect(),
            edges.to_vec(),
            absence,
            false,
        )
    };
    let domain = BTreeSet::from([build(gap())?.coverage_domain()?]);
    let mut w = CoverageWitness {
        anchor: anchor.clone(),
        authorized_domain: domain.clone(),
        observed_domain: domain,
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: scope.authority_generation,
        observed_generation: scope.authority_generation,
        negative_predicate: question.negative_predicate(&reference_contract_basis(), 1)?,
    };
    change(&mut w);
    let p = build(AbsenceBoundary::CertifiedComplete {
        coverage_witness_digest: w.witness_digest(),
    })?;
    let wire = p.to_canonical_bytes()?;
    let (catalog, view) = publish(
        ImmutableGraphProjection::from_canonical_bytes(&wire)?,
        scope,
    )?;
    Ok((catalog, view, w))
}

#[test]
fn even_a_pinned_witness_cannot_cover_another_domain_predicate_basis_epoch_or_generation() -> Result
{
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GPhys, 7, 1);
    let basis = reference_contract_basis();
    let mut other = basis.clone();
    other.view_registry_digest = ContentDigest::sha256(b"different");
    let changes: [fn(&mut CoverageWitness); 9] = [
        |w| {
            w.authorized_domain = BTreeSet::from(["G_phys:unrelated".into()]);
            w.observed_domain = w.authorized_domain.clone();
        },
        |w| w.anchor.policy_epoch += 1,
        |w| w.anchor.state_root = ContentDigest::sha256(b"different"),
        |w| {
            w.authorized_generation += 1;
            w.observed_generation += 1;
        },
        |w| w.continuity = CoverageContinuity::Gapped,
        |w| w.stop_reason = CoverageStopReason::BudgetExhausted,
        |w| {
            w.excluded_domain.insert("x".into());
        },
        |w| w.observed_domain.clear(),
        |w| w.negative_predicate.push('x'),
    ];
    for change in changes {
        let (catalog, view, w) = fixture(&scope, ROUTE, &["a", "c"], &[], change)?;
        let q = GraphReviewRequest {
            question: ROUTE,
            basis: &basis,
            coverage: Some(&w),
            mode: SearchMode::Exact,
            budget: LIMIT,
        };
        assert_eq!(
            review_on_snapshot(&view, &catalog, &scope, q, &|| false)?.decision(),
            GraphDecision::UncertifiedAbsence(AbsenceGap::Coverage)
        );
    }
    let (mut catalog, view, w) = fixture(&scope, ROUTE, &["a", "c"], &[], |_| {})?;
    let q = GraphReviewRequest {
        question: ROUTE,
        basis: &basis,
        coverage: Some(&w),
        mode: SearchMode::Exact,
        budget: LIMIT,
    };
    let mut substituted = w.clone();
    substituted.anchor.commit_sequence += 1;
    for req in [
        GraphReviewRequest { basis: &other, ..q },
        GraphReviewRequest {
            question: GraphQuestion::Route {
                source: "c",
                target: "a",
            },
            ..q
        },
        GraphReviewRequest {
            coverage: Some(&substituted),
            ..q
        },
    ] {
        assert_eq!(
            review_on_snapshot(&view, &catalog, &scope, req, &|| false)?.decision(),
            GraphDecision::UncertifiedAbsence(AbsenceGap::Coverage)
        );
    }
    catalog.publish(view.projection().clone(), &scope, false)?;
    assert_eq!(
        review_on_snapshot(&view, &catalog, &scope, q, &|| false)?.decision(),
        GraphDecision::UncertifiedAbsence(AbsenceGap::StaleSnapshot)
    );
    let next = catalog.acquire_view(view.universe(), &scope, false)?;
    assert_eq!(
        review_on_snapshot(&next, &catalog, &scope, q, &|| false)?.decision(),
        GraphDecision::UncertifiedAbsence(AbsenceGap::Coverage)
    );
    Ok(())
}

#[test]
fn decisions_at_the_published_snapshot_boundary() -> Result {
    let basis = reference_contract_basis();
    for (universe, question, a, c, label) in CASES {
        let scope = ProjectionAuthorityScope::active_for(universe, 7, 1);
        for (scenario, mode, budget, expected) in [
            ("match", SearchMode::Exact, LIMIT, None),
            ("negative", SearchMode::Exact, LIMIT, None),
            (
                "missing",
                SearchMode::Exact,
                LIMIT,
                Some(AbsenceGap::Coverage),
            ),
            (
                "sampled",
                SearchMode::Sampled,
                LIMIT,
                Some(AbsenceGap::Sampled),
            ),
            (
                "approximate",
                SearchMode::Approximate,
                LIMIT,
                Some(AbsenceGap::Approximate),
            ),
            (
                "exhausted",
                SearchMode::Exact,
                Budget::new(1, 1),
                Some(AbsenceGap::Budget),
            ),
            (
                "stale",
                SearchMode::Exact,
                LIMIT,
                Some(AbsenceGap::StaleSnapshot),
            ),
        ] {
            let edges = if scenario == "match" {
                vec![edge(a, c, label, 1)]
            } else {
                vec![]
            };
            let (mut catalog, view, w) = fixture(&scope, question, &[a, c], &edges, |_| {})?;
            if scenario == "stale" {
                catalog.publish(view.projection().clone(), &scope, false)?;
            }
            let req = GraphReviewRequest {
                question,
                basis: &basis,
                coverage: (scenario != "missing").then_some(&w),
                mode,
                budget,
            };
            let result = review_on_snapshot(&view, &catalog, &scope, req, &|| false)?;
            let expected = match expected {
                Some(gap) => GraphDecision::UncertifiedAbsence(gap),
                None if scenario == "match" => GraphDecision::Match,
                None => GraphDecision::CertifiedAbsence(w.witness_digest()),
            };
            assert_eq!(result.decision(), expected);
            assert_eq!(result.absence_boundary(), view.absence_boundary());
            assert_eq!(result.view_generation(), view.view_generation());
            assert!(!result.grants_effect_authority());
            let algorithm = if let Some(witness) = result.algorithm() {
                let json = witness.to_canonical_json(
                    "generation:fixture-device-1",
                    "generation:fixture-stream-1",
                )?;
                assert_eq!(GraphAlgorithmWitness::from_json(&json)?, *witness);
                assert!(!witness.grants_effect_authority());
                assert!(result.proof_digest().is_some());
                json
            } else {
                assert!(result.proof_digest().is_none());
                "null".into()
            };
            let proof = result
                .proof_digest()
                .map_or_else(|| "null".into(), |digest| format!("\"{digest}\""));
            let decision = match result.decision() {
                GraphDecision::Match => "Match",
                GraphDecision::CertifiedAbsence(_) => "CertifiedAbsence",
                GraphDecision::UncertifiedAbsence(_) => "UncertifiedAbsence",
            };
            let generation = view.generation();
            let anchor = view.anchor();
            println!(
                concat!(
                    "INV5 {{\"universe\":\"{}\",\"scenario\":\"{}\",\"outcome\":\"{}\",",
                    "\"basis\":\"{}\",\"history\":\"{}\",\"stateRoot\":\"{}\",\"sequence\":{},",
                    "\"site\":\"{}\",\"ledgerEpoch\":{},\"adapterEpoch\":{},\"schemaEpoch\":{},",
                    "\"policyEpoch\":{},\"privacyEpoch\":{},\"authorityGeneration\":{},\"publication\":{},",
                    "\"projection\":\"{}\",\"predicate\":\"{}\",\"coverage\":\"{}\",\"nodes\":{},\"edges\":{},",
                    "\"operationsLimit\":{},\"outputLimit\":{},\"reserved\":{},\"proof\":{},\"algorithm\":{}}}"
                ),
                universe.as_str(),
                scenario,
                decision,
                basis.basis_digest(),
                view.history_root(),
                anchor.state_root,
                anchor.commit_sequence,
                anchor.site_lineage,
                anchor.ledger_epoch,
                anchor.adapter_registry_epoch,
                anchor.schema_epoch,
                anchor.policy_epoch,
                generation.privacy_epoch,
                generation.authority_generation,
                result.view_generation(),
                generation.projection_digest,
                w.negative_predicate,
                w.witness_digest(),
                view.projection().node_count(),
                view.projection().edge_count(),
                budget.max_operations,
                budget.max_output_entries,
                result.reserved_operations(),
                proof,
                algorithm
            );
        }
    }
    Ok(())
}

#[test]
fn every_three_node_route_graph_matches_transitive_closure_under_reordering() -> Result {
    let basis = reference_contract_basis();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GPhys, 7, 1);
    let ids = ["a", "b", "c"];
    for bits in 0..64 {
        let mut edges = Vec::new();
        let mut reach = [[false; 3]; 3];
        for (bit, (i, j)) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)]
            .into_iter()
            .enumerate()
        {
            if bits & (1 << bit) != 0 {
                edges.push(edge(ids[i], ids[j], "walk:x", 0));
                reach[i][j] = true;
            }
        }
        for k in 0..3 {
            for i in 0..3 {
                for j in 0..3 {
                    reach[i][j] |= reach[i][k] && reach[k][j];
                }
            }
        }
        let mut previous = None;
        for nodes in [ids, ["b", "c", "a"]] {
            let (catalog, view, w) = fixture(&scope, ROUTE, &nodes, &edges, |_| {})?;
            let req = GraphReviewRequest {
                question: ROUTE,
                basis: &basis,
                coverage: Some(&w),
                mode: SearchMode::Exact,
                budget: LIMIT,
            };
            let review = review_on_snapshot(&view, &catalog, &scope, req, &|| false)?;
            let expected = if reach[0][2] {
                GraphDecision::Match
            } else {
                GraphDecision::CertifiedAbsence(w.witness_digest())
            };
            assert_eq!(review.decision(), expected, "mask {bits}");
            if let Some(first) = previous {
                assert_eq!(first, review);
            }
            previous = Some(review);
            edges.reverse();
        }
    }
    Ok(())
}

#[test]
fn cancellation_at_every_checkpoint_and_revocation_yield_no_review() -> Result {
    let basis = reference_contract_basis();
    for (universe, question, a, c, _) in CASES {
        let scope = ProjectionAuthorityScope::active_for(universe, 7, 1);
        let (catalog, view, w) = fixture(&scope, question, &[a, c], &[], |_| {})?;
        let req = GraphReviewRequest {
            question,
            basis: &basis,
            coverage: Some(&w),
            mode: SearchMode::Exact,
            budget: LIMIT,
        };
        let count = Cell::new(0);
        let run = |at| {
            count.set(0);
            review_on_snapshot(&view, &catalog, &scope, req, &|| {
                count.set(count.get() + 1);
                count.get() == at
            })
        };
        let baseline = run(0)?;
        let steps = count.get();
        assert!(steps > 5);
        for step in 1..=steps {
            assert_eq!(run(step), Err(AuthorizedRunError::Cancelled));
        }
        assert_eq!(run(0)?, baseline);
        let mut denied = scope.clone();
        denied.capability_active = false;
        assert!(matches!(
            review_on_snapshot(&view, &catalog, &denied, req, &|| false),
            Err(AuthorizedRunError::Snapshot(_))
        ));
    }
    Ok(())
}

#[test]
fn redaction_neither_discloses_hidden_identity_nor_certifies_a_negative() -> Result {
    let basis = reference_contract_basis();
    let mut scope = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    scope.redacted_node_ids.insert("secret".into());
    let question = GraphQuestion::Support("c");
    let (catalog, view, w) = fixture(
        &scope,
        question,
        &["secret", "c"],
        &[edge("secret", "c", "supports", 1)],
        |_| {},
    )?;
    let req = GraphReviewRequest {
        question,
        basis: &basis,
        coverage: Some(&w),
        mode: SearchMode::Exact,
        budget: LIMIT,
    };
    assert!(matches!(
        view.absence_boundary(),
        AbsenceBoundary::ScopeLimited { .. }
    ));
    assert_eq!(
        review_on_snapshot(&view, &catalog, &scope, req, &|| false)?.decision(),
        GraphDecision::UncertifiedAbsence(AbsenceGap::Coverage)
    );
    let lookup = |id| {
        review_on_snapshot(
            &view,
            &catalog,
            &scope,
            GraphReviewRequest {
                question: GraphQuestion::Support(id),
                ..req
            },
            &|| false,
        )
    };
    let denial = lookup("secret");
    assert_eq!(denial, lookup("unknown"));
    assert!(denial.is_err());
    assert!(!format!("{denial:?}").contains("secret"));
    Ok(())
}

#[test]
fn empty_domain_invalid_relations_overflow_and_parallel_arcs_never_turn_into_negatives() -> Result {
    use fss_graph_algorithms::GraphError;
    let basis = reference_contract_basis();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GPhys, 7, 1);
    let run = |nodes: &[&str], edges: &[ProjectionEdgeSpec], budget| -> Result<_> {
        let (catalog, view, w) = fixture(&scope, ROUTE, nodes, edges, |_| {})?;
        let req = GraphReviewRequest {
            question: ROUTE,
            basis: &basis,
            coverage: Some(&w),
            mode: SearchMode::Exact,
            budget,
        };
        Ok(review_on_snapshot(&view, &catalog, &scope, req, &|| false))
    };
    for ids in [&[][..], &["a"][..]] {
        assert_eq!(
            run(ids, &[], LIMIT)??.decision(),
            GraphDecision::UncertifiedAbsence(AbsenceGap::MissingEndpoint)
        );
    }
    let nodes = ["a", "b", "c"];
    let edges = [
        edge("a", "b", "walk:1", u64::MAX),
        edge("b", "c", "walk:2", 1),
    ];
    assert!(matches!(
        run(&nodes, &edges, LIMIT)?,
        Err(AuthorizedRunError::Algorithm(
            GraphError::ArithmeticOverflow(_)
        ))
    ));
    let repeated = [edge("a", "b", "walk:1", 2), edge("a", "b", "walk:2", 1)];
    assert!(matches!(
        run(&nodes, &repeated, LIMIT)?,
        Err(AuthorizedRunError::Algorithm(GraphError::ParallelEdge(..)))
    ));
    for budget in [Budget::new(14, 20), Budget::new(100, 1)] {
        assert_eq!(
            run(&nodes, &[], budget)??.decision(),
            GraphDecision::UncertifiedAbsence(AbsenceGap::Budget)
        );
    }
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GAssoc, 7, 1);
    let question = GraphQuestion::Association("c");
    let (catalog, view, w) = fixture(
        &scope,
        question,
        &nodes,
        &[edge("a", "c", "assoc:", 1)],
        |_| {},
    )?;
    let req = GraphReviewRequest {
        question,
        basis: &basis,
        coverage: Some(&w),
        mode: SearchMode::Exact,
        budget: LIMIT,
    };
    assert!(review_on_snapshot(&view, &catalog, &scope, req, &|| false).is_err());
    let mut wire = view.projection().to_canonical_bytes()?;
    let split = wire.len() / 2;
    wire[split] ^= 1;
    assert!(ImmutableGraphProjection::from_canonical_bytes(&wire).is_err());
    assert!(ImmutableGraphProjection::from_canonical_bytes(&wire[..split]).is_err());
    Ok(())
}

#[test]
fn incremental_evidence_addition_invalidates_the_negative_and_matches_a_full_rebuild() -> Result {
    use fss_core::Generation;
    use fss_graph_algorithms::typed_universes::g_evidence::{
        CausalEvidenceGraph, EvidenceEdgeKind, EvidenceEffectOutcome, EvidenceGraphDelta,
        EvidenceGraphEdge, EvidenceGraphNode, EvidenceGraphNodeKind,
    };
    use fss_graph_algorithms::typed_universes::g_world::{
        WorldHypothesisDisposition, WorldKnowledgeState, WorldProvenanceClass,
    };
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    let (anchor, history) = anchor(&["a", "c"], &[])?;
    let nodes = ["a", "c"].map(|id| EvidenceGraphNode {
        node_id: id.into(),
        kind: EvidenceGraphNodeKind::Detection,
        knowledge_state: WorldKnowledgeState::Observed,
        provenance_class: WorldProvenanceClass::DerivedCognition,
        disposition: WorldHypothesisDisposition::ActiveAlternative,
        effect_outcome: EvidenceEffectOutcome::NotAnEffect,
        artifact_generation: Generation(1),
        plane: Plane::Cognition,
    });
    let link = EvidenceGraphEdge {
        source_id: "a".into(),
        target_id: "c".into(),
        kind: EvidenceEdgeKind::Supports,
    };
    let build = |edges, coverage| {
        CausalEvidenceGraph::build(
            "projection:review",
            Generation(1),
            anchor.clone(),
            history,
            &scope,
            nodes.to_vec(),
            edges,
            coverage,
            || false,
        )
    };
    let draft = build(vec![], gap())?;
    let domain = BTreeSet::from([draft.projection().coverage_domain()?]);
    let basis = reference_contract_basis();
    let question = GraphQuestion::Support("c");
    let w = CoverageWitness {
        anchor: anchor.clone(),
        authorized_domain: domain.clone(),
        observed_domain: domain,
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 7,
        observed_generation: 7,
        negative_predicate: question.negative_predicate(&basis, 1)?,
    };
    let original = build(
        vec![],
        AbsenceBoundary::CertifiedComplete {
            coverage_witness_digest: w.witness_digest(),
        },
    )?;
    let (mut catalog, first) = publish(original.projection().clone(), &scope)?;
    let req = GraphReviewRequest {
        question,
        basis: &basis,
        coverage: Some(&w),
        mode: SearchMode::Exact,
        budget: LIMIT,
    };
    assert_eq!(
        review_on_snapshot(&first, &catalog, &scope, req, &|| false)?.decision(),
        GraphDecision::CertifiedAbsence(w.witness_digest())
    );
    let updated = original.apply_deltas(
        anchor.clone(),
        history,
        Generation(1),
        &scope,
        &[EvidenceGraphDelta::AppendEdge(link.clone())],
        gap(),
        || false,
    )?;
    let rebuilt = build(vec![link], gap())?;
    assert_eq!(updated, rebuilt);
    catalog.publish(updated.projection().clone(), &scope, false)?;
    assert_eq!(
        review_on_snapshot(&first, &catalog, &scope, req, &|| false)?.decision(),
        GraphDecision::UncertifiedAbsence(AbsenceGap::StaleSnapshot)
    );
    let current = catalog.acquire_view(GraphUniverse::GEvidence, &scope, false)?;
    assert_eq!(
        review_on_snapshot(&current, &catalog, &scope, req, &|| false)?.decision(),
        GraphDecision::Match
    );
    Ok(())
}
