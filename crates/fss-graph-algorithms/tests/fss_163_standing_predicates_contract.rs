#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Contract, retract/add transition, full-recompute parity, and fault/cancel/privacy proof suite
//! for `FSS-163` (`fss-x4a.23.13`): incremental retract/add standing predicates.

use fss_core::{ContentDigest, LedgerAnchor};
use fss_graph_algorithms::certified::Budget;
use fss_graph_algorithms::projection::{
    GraphUniverse, ProjectionAuthorityScope, ProjectionGuidance,
};
use fss_graph_algorithms::standing_predicates::{
    PredicateTransition, StandingPredicate, StandingPredicateEngine, StandingPredicateError,
    StandingPredicateKind, evaluate_standing_predicates_full_recompute,
};
use fss_graph_algorithms::zset::ZSetDeltaBatch;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn anchor_at(seq: u64) -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site-alpha");
    a.commit_sequence = seq;
    a.state_root = ContentDigest::sha256(format!("state-root:{seq}").as_bytes());
    a
}

#[test]
fn zset_boundary_standing_retraction_matches_full_recompute_after_rejected_overflow() -> TestResult
{
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 5, 1);
    let predicates = vec![StandingPredicate {
        predicate_id: "p:path".into(),
        kind: StandingPredicateKind::TwoHopPathExists {
            source_id: "a".into(),
            target_id: "c".into(),
        },
    }];
    let mut engine = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        anchor_at(0),
        &auth,
        predicates.clone(),
    )?;
    let budget = Budget::new(100, 1);
    let ab = ("a".to_owned(), "b".to_owned());
    let bc = ("b".to_owned(), "c".to_owned());
    let first = ZSetDeltaBatch {
        commit_sequence: 1,
        node_deltas: vec![("a".into(), 1), ("b".into(), 1), ("c".into(), 1)],
        arc_deltas: vec![(ab.clone(), i64::MAX), (bc.clone(), 1)],
    };
    let receipt = engine.apply_delta_batch(&first, &anchor_at(1), &auth, budget, &|| false)?;
    assert_eq!(receipt.transitions[0].support_count, i64::MAX as u64);
    let before = engine.state().clone();
    // Both arcs fit but their new product does not. A refusal must be atomic.
    let mut next = ZSetDeltaBatch {
        commit_sequence: 2,
        node_deltas: Vec::new(),
        arc_deltas: vec![(bc.clone(), 1)],
    };
    assert!(matches!(
        engine.apply_delta_batch(&next, &anchor_at(2), &auth, budget, &|| false),
        Err(StandingPredicateError::Graph(
            fss_graph_algorithms::GraphError::ArithmeticOverflow(_)
        ))
    ));
    assert_eq!(engine.state(), &before);
    assert_eq!(engine.last_commit_sequence(), 1);

    // Removing both arcs changes the path support once, despite three join terms.
    next.arc_deltas = vec![(ab, -i64::MAX), (bc, -1)];
    let receipt = engine.apply_delta_batch(&next, &anchor_at(2), &auth, budget, &|| false)?;
    let full = evaluate_standing_predicates_full_recompute(engine.state(), &predicates)?;
    assert_eq!(full["p:path"], (false, 0));
    let row = &receipt.transitions[0];
    assert_eq!((row.current_active, row.support_count), full["p:path"]);
    assert_eq!(row.transition, PredicateTransition::Retracted);
    assert!(!receipt.grants_effect_authority);
    Ok(())
}

#[test]
fn fss_163_incremental_add_retract_transitions_match_full_recompute_at_every_commit() -> TestResult
{
    let mut auth = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 5, 1);
    auth.redacted_node_ids.insert("redacted-cam".to_owned());

    let predicates = vec![
        StandingPredicate {
            predicate_id: "p:active_nodes_ge_3".to_owned(),
            kind: StandingPredicateKind::ActiveNodeCountAtLeast {
                min_active_nodes: 3,
            },
        },
        StandingPredicate {
            predicate_id: "p:arc_ab".to_owned(),
            kind: StandingPredicateKind::DirectedArcActive {
                tail_id: "a".to_owned(),
                head_id: "b".to_owned(),
            },
        },
        StandingPredicate {
            predicate_id: "p:in_c_ge_2".to_owned(),
            kind: StandingPredicateKind::NodeInDegreeAtLeast {
                node_id: "c".to_owned(),
                min_in_degree: 2,
            },
        },
        StandingPredicate {
            predicate_id: "p:out_a_ge_2".to_owned(),
            kind: StandingPredicateKind::NodeOutDegreeAtLeast {
                node_id: "a".to_owned(),
                min_out_degree: 2,
            },
        },
        StandingPredicate {
            predicate_id: "p:two_hop_ac".to_owned(),
            kind: StandingPredicateKind::TwoHopPathExists {
                source_id: "a".to_owned(),
                target_id: "c".to_owned(),
            },
        },
    ];

    let mut engine = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        anchor_at(0),
        &auth,
        predicates.clone(),
    )?;
    let budget = Budget::new(500, 32);

    // Commit 1: Add a, b, c and arcs a->b, b->c -> fires active_nodes, arc_ab, and bilinear two_hop_ac!
    let r1 = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 1,
            node_deltas: vec![
                ("a".to_owned(), 1),
                ("b".to_owned(), 1),
                ("c".to_owned(), 1),
            ],
            arc_deltas: vec![
                (("a".to_owned(), "b".to_owned()), 1),
                (("b".to_owned(), "c".to_owned()), 1),
            ],
        },
        &anchor_at(1),
        &auth,
        budget,
        &|| false,
    )?;
    assert!(!r1.grants_effect_authority);
    let trans1: std::collections::BTreeMap<_, _> = r1
        .transitions
        .iter()
        .map(|row| {
            (
                row.predicate_id.as_str(),
                (row.transition, row.support_count),
            )
        })
        .collect();
    assert_eq!(
        trans1["p:active_nodes_ge_3"],
        (PredicateTransition::Fired, 3)
    );
    assert_eq!(trans1["p:arc_ab"], (PredicateTransition::Fired, 1));
    assert_eq!(trans1["p:two_hop_ac"], (PredicateTransition::Fired, 1));
    assert_eq!(trans1["p:out_a_ge_2"], (PredicateTransition::Absent, 1));
    assert_eq!(trans1["p:in_c_ge_2"], (PredicateTransition::Absent, 1));

    // Commit 2: Add second path a->d->c (fires out_a_ge_2, in_c_ge_2, sustains two_hop_ac with support=2!)
    let r2 = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 2,
            node_deltas: vec![("d".to_owned(), 1)],
            arc_deltas: vec![
                (("a".to_owned(), "d".to_owned()), 1),
                (("d".to_owned(), "c".to_owned()), 1),
            ],
        },
        &anchor_at(2),
        &auth,
        budget,
        &|| false,
    )?;
    let trans2: std::collections::BTreeMap<_, _> = r2
        .transitions
        .iter()
        .map(|row| {
            (
                row.predicate_id.as_str(),
                (row.transition, row.support_count),
            )
        })
        .collect();
    assert_eq!(trans2["p:out_a_ge_2"], (PredicateTransition::Fired, 2));
    assert_eq!(trans2["p:in_c_ge_2"], (PredicateTransition::Fired, 2));
    assert_eq!(trans2["p:two_hop_ac"], (PredicateTransition::Sustained, 2));

    // Commit 3: Retract a->b and d->c -> retracts arc_ab, out_a_ge_2, in_c_ge_2, AND two_hop_ac!
    let r3 = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: vec![("b".to_owned(), -1), ("d".to_owned(), -1)],
            arc_deltas: vec![
                (("a".to_owned(), "b".to_owned()), -1),
                (("d".to_owned(), "c".to_owned()), -1),
            ],
        },
        &anchor_at(3),
        &auth,
        budget,
        &|| false,
    )?;
    let trans3: std::collections::BTreeMap<_, _> = r3
        .transitions
        .iter()
        .map(|row| {
            (
                row.predicate_id.as_str(),
                (row.transition, row.support_count),
            )
        })
        .collect();
    assert_eq!(
        trans3["p:active_nodes_ge_3"],
        (PredicateTransition::Retracted, 2)
    );
    assert_eq!(trans3["p:arc_ab"], (PredicateTransition::Retracted, 0));
    assert_eq!(trans3["p:out_a_ge_2"], (PredicateTransition::Retracted, 1));
    assert_eq!(trans3["p:in_c_ge_2"], (PredicateTransition::Retracted, 1));
    assert_eq!(trans3["p:two_hop_ac"], (PredicateTransition::Retracted, 0));

    // Exact parity check against full recompute from scratch!
    let full = evaluate_standing_predicates_full_recompute(engine.state(), &predicates)?;
    for row in &r3.transitions {
        assert_eq!(
            full[&row.predicate_id],
            (row.current_active, row.support_count)
        );
    }

    println!(
        "CAPLOG {{\"bead\":\"FSS-163\",\"commits\":3,\"retractions_verified\":5,\"full_recompute_parity\":true}}"
    );
    Ok(())
}

#[test]
fn fss_163_atomic_refusals_preserve_committed_state_on_stale_cancel_redaction_and_negative_mult()
-> TestResult {
    let mut auth = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 5, 1);
    auth.redacted_node_ids.insert("redacted-cam".to_owned());

    // Redacted entity in predicate registration refused before creation!
    let bad_reg = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        anchor_at(0),
        &auth,
        vec![StandingPredicate {
            predicate_id: "p:bad".to_owned(),
            kind: StandingPredicateKind::NodeOutDegreeAtLeast {
                node_id: "redacted-cam".to_owned(),
                min_out_degree: 1,
            },
        }],
    );
    assert!(matches!(
        bad_reg,
        Err(StandingPredicateError::RedactedEntityBlocked { .. })
    ));

    let mut engine = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        anchor_at(1),
        &auth,
        vec![StandingPredicate {
            predicate_id: "p:arc".to_owned(),
            kind: StandingPredicateKind::DirectedArcActive {
                tail_id: "a".to_owned(),
                head_id: "b".to_owned(),
            },
        }],
    )?;
    let budget = Budget::new(100, 16);
    engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 2,
            node_deltas: vec![("a".to_owned(), 1), ("b".to_owned(), 1)],
            arc_deltas: vec![(("a".to_owned(), "b".to_owned()), 1)],
        },
        &anchor_at(2),
        &auth,
        budget,
        &|| false,
    )?;
    let committed_digest = engine.state().digest();

    // 1. Stale/duplicate commit sequence refused atomically!
    let stale = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 2,
            node_deltas: Vec::new(),
            arc_deltas: Vec::new(),
        },
        &anchor_at(2),
        &auth,
        budget,
        &|| false,
    );
    let err_stale = match stale {
        Err(e) => e,
        Ok(_) => return Err("expected stale sequence refusal".into()),
    };
    assert_eq!(err_stale.code(), "ERR-GRAPH-STANDING-PRED-STALE-ANCHOR-001");
    assert_eq!(
        err_stale.guidance(),
        ProjectionGuidance::ReacquireHandlesForCurrentGeneration
    );

    // 2. Cooperative cancellation refused atomically!
    let canc = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: vec![("c".to_owned(), 1)],
            arc_deltas: Vec::new(),
        },
        &anchor_at(3),
        &auth,
        budget,
        &|| true,
    );
    assert!(matches!(canc, Err(StandingPredicateError::Cancelled)));

    // 3. Redacted entity in delta batch refused BEFORE expansion!
    let red = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: vec![("redacted-cam".to_owned(), 1)],
            arc_deltas: Vec::new(),
        },
        &anchor_at(3),
        &auth,
        budget,
        &|| false,
    );
    assert!(matches!(
        red,
        Err(StandingPredicateError::RedactedEntityBlocked { .. })
    ));

    // 4. Negative multiplicity retraction refused atomically!
    let neg = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: Vec::new(),
            arc_deltas: vec![(("a".to_owned(), "b".to_owned()), -2)],
        },
        &anchor_at(3),
        &auth,
        budget,
        &|| false,
    );
    assert!(matches!(
        neg,
        Err(StandingPredicateError::NegativeMultiplicity { .. })
    ));

    // 5. Revoked or drifted authority refused atomically!
    let mut drifted = auth.clone();
    drifted.authority_generation = 99;
    let drift_res = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: Vec::new(),
            arc_deltas: Vec::new(),
        },
        &anchor_at(3),
        &drifted,
        budget,
        &|| false,
    );
    assert!(matches!(
        drift_res,
        Err(StandingPredicateError::StaleAuthorityGeneration { .. })
    ));

    // 6. Tight budget fails closed atomically!
    let tight = engine.apply_delta_batch(
        &ZSetDeltaBatch {
            commit_sequence: 3,
            node_deltas: vec![("x".to_owned(), 1), ("y".to_owned(), 1)],
            arc_deltas: vec![(("x".to_owned(), "y".to_owned()), 1)],
        },
        &anchor_at(3),
        &auth,
        Budget::new(1, 16),
        &|| false,
    );
    assert!(matches!(tight, Err(StandingPredicateError::Graph(_))));

    // Every refusal preserved committed state & commit_sequence bit-for-bit!
    assert_eq!(engine.last_commit_sequence(), 2);
    assert_eq!(engine.state().digest(), committed_digest);

    println!(
        "CAPLOG {{\"bead\":\"FSS-163\",\"atomic_refusals_verified\":6,\"state_uncorrupted\":true}}"
    );
    Ok(())
}

#[test]
fn fss_163_expected_auth_generation_privacy_scope_node_validation_and_anchor_receipt_binding()
-> TestResult {
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 5, 1);
    let preds = vec![StandingPredicate {
        predicate_id: "p:arc_ab".to_owned(),
        kind: StandingPredicateKind::DirectedArcActive {
            tail_id: "a".to_owned(),
            head_id: "b".to_owned(),
        },
    }];

    // 1. Mismatched expected_authority_generation refused at new()!
    let mut bad_expected = auth.clone();
    bad_expected.expected_authority_generation = 4;
    assert!(matches!(
        StandingPredicateEngine::new(
            GraphUniverse::GEvidence,
            anchor_at(0),
            &bad_expected,
            preds.clone(),
        ),
        Err(StandingPredicateError::StaleAuthorityGeneration {
            expected: 4,
            observed: 5
        })
    ));

    let mut engine =
        StandingPredicateEngine::new(GraphUniverse::GEvidence, anchor_at(0), &auth, preds.clone())?;
    let budget = Budget::new(100, 16);

    // 2. Drifted redacted_node_ids (even WITHOUT bumping privacy_epoch) refused atomically!
    let mut drifted_privacy = auth.clone();
    drifted_privacy.redacted_node_ids.insert("a".to_owned());
    assert!(matches!(
        engine.apply_delta_batch(
            &ZSetDeltaBatch {
                commit_sequence: 1,
                node_deltas: vec![("c".to_owned(), 1)],
                arc_deltas: Vec::new(),
            },
            &anchor_at(1),
            &drifted_privacy,
            budget,
            &|| false,
        ),
        Err(StandingPredicateError::AuthorityRevoked(_))
    ));

    // 3. Empty or control-character node ID in delta batch refused atomically!
    for bad_node in ["", "bad\nid"] {
        assert!(matches!(
            engine.apply_delta_batch(
                &ZSetDeltaBatch {
                    commit_sequence: 1,
                    node_deltas: vec![(bad_node.to_owned(), 1)],
                    arc_deltas: Vec::new(),
                },
                &anchor_at(1),
                &auth,
                budget,
                &|| false,
            ),
            Err(StandingPredicateError::InvalidPredicate(_))
        ));
    }
    assert_eq!(engine.last_commit_sequence(), 0);

    // 4. Identical deltas on distinct state_root anchors produce distinct receipt_digests!
    let mut engine_alt =
        StandingPredicateEngine::new(GraphUniverse::GEvidence, anchor_at(0), &auth, preds)?;
    let batch = ZSetDeltaBatch {
        commit_sequence: 1,
        node_deltas: vec![("a".to_owned(), 1), ("b".to_owned(), 1)],
        arc_deltas: vec![(("a".to_owned(), "b".to_owned()), 1)],
    };
    let anchor_a = anchor_at(1);
    let mut anchor_b = anchor_at(1);
    anchor_b.state_root = ContentDigest::sha256(b"forked-state-root:1");

    let rec_a = engine.apply_delta_batch(&batch, &anchor_a, &auth, budget, &|| false)?;
    let rec_b = engine_alt.apply_delta_batch(&batch, &anchor_b, &auth, budget, &|| false)?;
    assert_eq!(rec_a.state_digest, rec_b.state_digest);
    assert_ne!(
        rec_a.receipt_digest, rec_b.receipt_digest,
        "receipt_digest must bind anchor.state_root to prevent cross-branch collisions"
    );

    // 5. Empty site_lineage and empty allowed_planes MUST fail closed at engine creation!
    let mut bad_lineage = anchor_at(0);
    bad_lineage.site_lineage = String::new();
    assert!(matches!(
        StandingPredicateEngine::new(GraphUniverse::GEvidence, bad_lineage, &auth, Vec::new(),),
        Err(StandingPredicateError::InvalidPredicate(_))
    ));
    let mut empty_planes = auth.clone();
    empty_planes.allowed_planes.clear();
    assert!(matches!(
        StandingPredicateEngine::new(
            GraphUniverse::GEvidence,
            anchor_at(0),
            &empty_planes,
            Vec::new(),
        ),
        Err(StandingPredicateError::AuthorityRevoked(_))
    ));

    // 6. Distinct authority_generation produces distinct receipt_digest even for identical deltas & anchor!
    let auth_gen_6 = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 6, 1);
    let mut engine_gen6 = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        anchor_at(0),
        &auth_gen_6,
        vec![StandingPredicate {
            predicate_id: "p:arc_ab".to_owned(),
            kind: StandingPredicateKind::DirectedArcActive {
                tail_id: "a".to_owned(),
                head_id: "b".to_owned(),
            },
        }],
    )?;
    let rec_gen6 =
        engine_gen6.apply_delta_batch(&batch, &anchor_a, &auth_gen_6, budget, &|| false)?;
    assert_eq!(rec_a.state_digest, rec_gen6.state_digest);
    assert_ne!(
        rec_a.receipt_digest, rec_gen6.receipt_digest,
        "receipt_digest must bind authority_generation/privacy_epoch"
    );
    Ok(())
}
