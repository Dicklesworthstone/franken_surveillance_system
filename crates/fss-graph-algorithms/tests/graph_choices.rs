#![forbid(unsafe_code)]
//! GRAPH-INV-003. Check the full ordered answer, including the unmatched choice.
#[path = "common/temporal_snapshot.rs"]
pub mod journal;

use fss_core::{ContentDigest, GraphAlgorithmWitness, TimestampNs, reference_contract_basis};
use fss_graph_algorithms::{
    GraphError,
    assignment::{
        Assignment, AssignmentProblem, AssignmentProblemBuilder, NonAssignment, match_bound,
        multimatch_bound,
    },
    certified::Budget,
    oracles::{all_assignments, assignment_key},
    projection::{GraphUniverse, ProjectionAuthorityScope},
    projection_runner::{
        AuthorizedRunError, run_k_best_assignments_on_snapshot as prefix,
        run_optimal_assignment_on_snapshot as optimum,
    },
    snapshot_view::{CommittedGraphRead, GraphSnapshotCatalog, SnapshotViewError},
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const MAX: NonAssignment = NonAssignment::MaximumCardinality;
const FREE: NonAssignment = NonAssignment::Priced { left: 0, right: 0 };
const LEFT: [&str; 2] = ["track:10", "track:2"];
const RIGHT: [&str; 2] = ["event:a", "event:z"];

fn matrix(
    mask: u32,
    reversed: bool,
    unit: &str,
    cost: u64,
) -> Result<AssignmentProblem, GraphError> {
    let mut builder = AssignmentProblemBuilder::new(unit);
    let order = if reversed { [1, 0] } else { [0, 1] };
    for i in order {
        builder.add_left(LEFT[i]).add_right(RIGHT[i]);
        for j in order {
            if mask & (1 << (2 * i + j)) != 0 {
                builder.allow(LEFT[i], RIGHT[j], cost);
            }
        }
    }
    builder.build()
}

// Materialize the independent enumerator's tuple without the solver's square reduction.
fn expected(tuple: &[Option<u32>]) -> Assignment {
    let mut pairs = Vec::new();
    let mut unassigned_left = Vec::new();
    for (left, slot) in LEFT.iter().zip(tuple) {
        if let Some(right) = slot {
            pairs.push(((*left).into(), RIGHT[*right as usize].into(), 0));
        } else {
            unassigned_left.push((*left).into());
        }
    }
    let unassigned_right = RIGHT
        .iter()
        .enumerate()
        .filter(|(i, _)| !tuple.contains(&Some(*i as u32)))
        .map(|(_, s)| (*s).into())
        .collect();
    Assignment {
        pairs,
        unassigned_left,
        unassigned_right,
        matched_cost: 0,
        non_assignment_cost: 0,
        objective: 0,
    }
}

fn witness(w: &GraphAlgorithmWitness) -> Test<String> {
    let json = w.to_canonical_json("generation:clock-1", "generation:choices-1")?;
    assert_eq!(GraphAlgorithmWitness::from_json(&json)?, *w);
    Ok(json)
}

#[test]
fn every_two_by_two_domain_including_free_private_dummies() -> Test {
    let lab = journal::Journal::new("choices")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GAssoc, 7, 1);
    let mut catalog = GraphSnapshotCatalog::new();
    let mut previous = None;
    for seed in 0..32_u32 {
        let mask = seed & 15;
        let (policy, mode) = if seed < 16 {
            (MAX, "maximum_cardinality")
        } else {
            (FREE, "zero_prices")
        };
        let problem = matrix(mask, false, "score", 0)?;
        let reversed = matrix(mask, true, "score", 0)?;
        assert_eq!(problem, reversed);
        let mut tuples = all_assignments(&problem);
        let key = |t: &Vec<Option<u32>>| assignment_key(&problem, policy, t);
        tuples.sort_by_key(key);
        let tied = tuples.len() > 1 && key(&tuples[0]).0 == key(&tuples[1]).0;
        let ordered: Vec<_> = tuples.iter().map(|t| expected(t)).collect();
        let batch = journal::commit_revision(
            &mut ledger,
            problem.record_digest(&basis, policy)?,
            &format!("tie-{seed}"),
            "object:matching",
            "assignment_projection",
        )?;
        let head = ledger.authoritative_ledger()?;
        let read = CommittedGraphRead {
            head: &head,
            basis: &basis,
            at: TimestampNs(15),
        };
        let m = u64::from(mask.count_ones());
        let limit = Budget::registered(&match_bound(4, m));
        let many = Budget::registered(&multimatch_bound(4, m, 8));
        if let Some(old) = previous.as_ref() {
            assert!(matches!(
                optimum(old, &catalog, &scope, read, limit, &|| false),
                Err(AuthorizedRunError::StaleSnapshot(_))
            ));
        }
        catalog.publish_assignment(
            read,
            &batch,
            &batch.deltas[0].object_id,
            reversed,
            policy,
            &scope,
            &|| false,
        )?;
        let view = catalog.acquire_view(GraphUniverse::GAssoc, &scope, false)?;
        if let Some(old) = previous.as_ref() {
            assert!(matches!(
                prefix(old, &catalog, &scope, read, 8, many, &|| false),
                Err(AuthorizedRunError::StaleSnapshot(_))
            ));
        }
        let best = optimum(&view, &catalog, &scope, read, limit, &|| false)?;
        let one = prefix(
            &view,
            &catalog,
            &scope,
            read,
            1,
            Budget::registered(&multimatch_bound(4, m, 1)),
            &|| false,
        )?;
        let all = prefix(&view, &catalog, &scope, read, 8, many, &|| false)?;
        assert!(all.result.output.exhausted && !one.result.output.exhausted);
        assert_eq!(best.result.output.assignment, ordered[0]);
        assert_eq!(one.result.output.assignments, ordered[..1]);
        assert_eq!(all.result.output.assignments, ordered);
        assert_eq!(best.result.output.policy, policy);
        assert_eq!(all.result.output.policy, policy);
        assert!(!best.grants_effect_authority && !all.grants_effect_authority);
        assert!(
            !best.absence_boundary.certifies_absence() && !all.absence_boundary.certifies_absence()
        );
        let a = best.witness()?;
        let b = all.witness()?;
        println!(
            concat!(
                "CHOICE {{\"seed\":{},\"basis\":\"{}\",\"batch\":\"{}\",\"history\":\"{}\",",
                "\"projection\":\"{}\",\"publication\":{},\"authorityGeneration\":{},",
                "\"mode\":\"{}\",\"tied\":{},\"count\":{},\"operationsLimit\":{},\"outputLimit\":{},",
                "\"prefixOperationsLimit\":{},\"prefixOutputLimit\":{},",
                "\"proof\":\"{}\",\"prefixProof\":\"{}\",\"best\":{},\"prefix\":{}}}"
            ),
            seed,
            basis.basis_digest(),
            batch.computed_digest(),
            best.history_root,
            best.projection_generation.projection_digest,
            best.view_generation,
            best.projection_generation.authority_generation,
            mode,
            tied,
            ordered.len(),
            limit.max_operations,
            limit.max_output_entries,
            many.max_operations,
            many.max_output_entries,
            a.digest(),
            b.digest(),
            witness(&a)?,
            witness(&b)?
        );
        previous = Some(view);
    }
    Ok(())
}

#[test]
fn rejected_replacements_and_expired_reads_never_issue_a_choice() -> Test {
    let lab = journal::Journal::new("choice-faults")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GAssoc, 7, 1);
    let mut catalog = GraphSnapshotCatalog::new();
    let original = matrix(15, false, "score", 0)?;
    let batch = journal::commit_revision(
        &mut ledger,
        original.record_digest(&basis, MAX)?,
        "full",
        "object:matching",
        "assignment_projection",
    )?;
    let head = ledger.authoritative_ledger()?;
    let read = CommittedGraphRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(10),
    };
    let object = &batch.deltas[0].object_id;
    catalog.publish_assignment(read, &batch, object, original.clone(), MAX, &scope, &|| {
        false
    })?;
    let view = catalog.acquire_view(GraphUniverse::GAssoc, &scope, false)?;
    for (problem, policy) in [
        (original.clone(), FREE),
        (matrix(15, false, "score", 1)?, MAX),
        (matrix(14, false, "score", 0)?, MAX),
        (matrix(15, false, "ms", 0)?, MAX),
    ] {
        assert!(matches!(
            catalog.publish_assignment(read, &batch, object, problem, policy, &scope, &|| false),
            Err(SnapshotViewError::AuthorityMismatch(_))
        ));
    }
    let mut hidden = scope.clone();
    hidden.redacted_node_ids.insert(LEFT[1].into());
    assert!(
        catalog
            .publish_assignment(
                read,
                &batch,
                object,
                original.clone(),
                MAX,
                &hidden,
                &|| false
            )
            .is_err()
    );
    let polls = std::cell::Cell::new(0);
    assert!(matches!(
        catalog.publish_assignment(read, &batch, object, original, MAX, &scope, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 6
        }),
        Err(SnapshotViewError::Cancelled)
    ));
    let limit = Budget::registered(&match_bound(4, 4));
    let many = Budget::registered(&multimatch_bound(4, 4, 8));
    let mut drift = basis.clone();
    drift.operation_registry_digest = ContentDigest::sha256(b"drift");
    for wrong in [
        CommittedGraphRead {
            at: TimestampNs(9),
            ..read
        },
        CommittedGraphRead {
            at: TimestampNs(21),
            ..read
        },
        CommittedGraphRead {
            basis: &drift,
            ..read
        },
    ] {
        assert!(optimum(&view, &catalog, &scope, wrong, limit, &|| false).is_err());
        assert!(prefix(&view, &catalog, &scope, wrong, 8, many, &|| false).is_err());
    }
    assert!(optimum(&view, &catalog, &hidden, read, limit, &|| false).is_err());
    assert!(matches!(
        prefix(&view, &catalog, &scope, read, 8, many, &|| true),
        Err(AuthorizedRunError::Cancelled)
    ));
    assert!(matches!(
        optimum(&view, &catalog, &scope, read, Budget::new(0, 4), &|| false),
        Err(AuthorizedRunError::Algorithm(
            GraphError::BudgetExhausted { .. }
        ))
    ));
    assert!(
        prefix(
            &view,
            &catalog,
            &scope,
            read,
            8,
            Budget::new(many.max_operations, 1),
            &|| false
        )
        .is_err()
    );
    catalog.require_current(&view, &scope)?;
    assert_eq!(
        optimum(&view, &catalog, &scope, read, limit, &|| false)?
            .result
            .output
            .assignment
            .pairs
            .len(),
        2
    );
    Ok(())
}

#[test]
fn empty_domain_and_unrepresentable_totals_never_claim_a_match() -> Test {
    let lab = journal::Journal::new("choice-bounds")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let scope = ProjectionAuthorityScope::active_for(GraphUniverse::GAssoc, 7, 1);
    let mut catalog = GraphSnapshotCatalog::new();
    for (label, problem) in [
        ("empty", AssignmentProblemBuilder::new("score").build()?),
        ("overflow", matrix(15, false, "score", u64::MAX)?),
    ] {
        let batch = journal::commit_revision(
            &mut ledger,
            problem.record_digest(&basis, MAX)?,
            label,
            "object:matching",
            "assignment_projection",
        )?;
        let head = ledger.authoritative_ledger()?;
        let read = CommittedGraphRead {
            head: &head,
            basis: &basis,
            at: TimestampNs(20),
        };
        let published = catalog.publish_assignment(
            read,
            &batch,
            &batch.deltas[0].object_id,
            problem,
            MAX,
            &scope,
            &|| false,
        );
        if label == "empty" {
            assert!(published.is_err());
            continue;
        }
        published?;
        let view = catalog.acquire_view(GraphUniverse::GAssoc, &scope, false)?;
        assert!(matches!(
            optimum(
                &view,
                &catalog,
                &scope,
                read,
                Budget::registered(&match_bound(4, 4)),
                &|| false
            ),
            Err(AuthorizedRunError::Algorithm(
                GraphError::ArithmeticOverflow(_)
            ))
        ));
    }
    Ok(())
}
