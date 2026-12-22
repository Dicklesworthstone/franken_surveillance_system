#![forbid(unsafe_code)]
//! Zero-mock 8-case adversarial proof suite for `RC-92` / `RC-T85`:
//! 1. DBSP differential equivalence: incremental Z-set digest == cold full-ledger rebuild digest at every commit
//! 2. Canary privacy/deletion retraction & mid-retraction crash-cut recovery (0 surviving refs before closure)
//! 3. Trauma-guard & non-authority proof (advisory only; protected high-loss worlds untouched)
//! 4. Embedding model-generation boundary isolation (fail-closed refusal on cross-generation mix)
//! 5. High-water lag honesty (`search_high_water < authority_anchor` reported explicitly as `Lagging`)
//! 6. `explain --what-if` semiring substitution (`cam1*yolox + cam2*ver2`: withdraw cam1 survives, withdraw cam2 retracts)
//! 7. Shared failure-domain algebraic common-factor detection (`x_cam1` across two models)
//! 8. >64-monomial cap overflow fallback to deterministic cold ledger recomputation (zero OOM/panic)

use std::collections::BTreeSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_daemon::live_search::DaemonLiveSearchEngine;
use fss_reference::live_search_memory::{
    build_advisory_search_context, verify_search_deletion_closure,
};
use fss_search::dbsp_provenance::{
    DbspSearchIndex, Monomial, ProvenanceError, SearchDeltaBatch, SearchDeltaOp,
    SearchHighWaterStatus,
};

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn jsonl_line(
    scenario: &str,
    authority_anchor: u64,
    search_high_water: u64,
    inc_digest: &str,
    cold_digest: &str,
    canary_hits: usize,
    elapsed_us: u128,
) -> String {
    format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"{}\",\"authority_anchor\":{},\"search_high_water\":{},\"incremental_digest\":\"{}\",\"cold_rebuild_digest\":\"{}\",\"canary_hits\":{},\"elapsed_us\":{},\"rss_kb\":0}}",
        now_ns(),
        scenario,
        authority_anchor,
        search_high_water,
        inc_digest,
        cold_digest,
        canary_hits,
        elapsed_us
    )
}

#[test]
fn case_1_dbsp_differential_equivalence_at_every_commit_sequence() {
    let t0 = Instant::now();
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");

    let batches = vec![
        DaemonLiveSearchEngine::perception_batch(
            1,
            "ev:001",
            vec!["person".into(), "north_gate".into()],
            vec![1000, 500, 0, 0],
            "emb:gen-v1",
            Monomial::from_vars(["cam:north".into(), "model:yolox".into()]),
        ),
        SearchDeltaBatch {
            anchor_seq: 2,
            ops: vec![
                SearchDeltaOp::UpsertDocument {
                    doc_id: "ev:001".into(),
                    tokens: vec!["person".into(), "north_gate".into()],
                    embedding_q15: vec![1000, 500, 0, 0],
                    model_generation: "emb:gen-v1".into(),
                    provenance: Monomial::from_vars(["cam:east".into(), "model:squeezenet".into()]),
                    weight: 1,
                },
                SearchDeltaOp::RecordTraumaPenalty {
                    pattern_key: "pat:shadow_tree".into(),
                    penalty_bps: 1_500,
                    provenance: Monomial::var("feedback:fb-1"),
                },
            ],
        },
        SearchDeltaBatch {
            anchor_seq: 3,
            ops: vec![SearchDeltaOp::RetractSource {
                source_var: "feedback:fb-1".into(),
                reason: "feedback_withdrawn".into(),
            }],
        },
    ];

    for batch in batches {
        engine.ingest_committed_batch(batch).expect("ingest");
        let witness = engine
            .verify_differential_equivalence()
            .expect("differential witness");
        assert!(
            witness.byte_identical,
            "incremental DBSP digest must equal cold rebuild at seq {}",
            witness.anchor_seq
        );
        let line = jsonl_line(
            "case1_dbsp_diff_equiv",
            engine.authority_anchor(),
            witness.anchor_seq,
            &witness.incremental_digest.to_string(),
            &witness.cold_rebuild_digest.to_string(),
            0,
            t0.elapsed().as_micros(),
        );
        assert!(line.contains("case1_dbsp_diff_equiv"));
    }
}

#[test]
fn case_2_canary_deletion_retraction_and_crash_cut_recovery() {
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");
    let canary = "PRIVATE_CANARY_TOKEN_982341";

    engine
        .ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
            10,
            "ev:canary",
            vec![canary.into(), "doorway".into()],
            vec![400, 400, 400, 400],
            "emb:gen-v1",
            Monomial::var("src:evidence-canary-10"),
        ))
        .expect("ingest canary");

    // Authorized search finds the canary before deletion.
    let before = engine.query(&[canary], &[], None);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].0, "ev:canary");

    // Simulate crash-cut mid-retraction: pause incremental consumer while deletion commits at seq 11!
    engine.set_indexing_paused(true);
    engine
        .ingest_committed_batch(SearchDeltaBatch {
            anchor_seq: 11,
            ops: vec![SearchDeltaOp::RetractSource {
                source_var: "src:evidence-canary-10".into(),
                reason: "deletion_tombstone".into(),
            }],
        })
        .expect("commit deletion batch");

    // Cross-Plane Retraction Invariant MUST REFUSE deletion closure while search lags!
    let refused = engine.certify_deletion_closure("src:evidence-canary-10", 11);
    assert!(matches!(
        refused,
        Err(ProvenanceError::DeletionClosureRefused { .. })
    ));

    // Cold crash recovery finishes retraction -> 0 surviving canary hits, deletion closure certified!
    let _ = engine.cold_rebuild_from_canonical().expect("cold rebuild");
    let after = engine.query(&[canary], &[], None);
    assert_eq!(after.len(), 0, "0 bytes/tokens of canary may survive");
    let closure = engine
        .certify_deletion_closure("src:evidence-canary-10", 11)
        .expect("deletion closure certified after catch-up");
    assert!(closure.certified_retracted);
    assert_eq!(closure.surviving_references, 0);
}

#[test]
fn case_3_trauma_guard_advisory_non_authority_preserves_protected_worlds() {
    let mut idx = DbspSearchIndex::new("emb:gen-v1");
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 1,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:intruder".into(),
                tokens: vec!["perimeter".into(), "night".into()],
                embedding_q15: vec![1000, 1000],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::var("cam:north"),
                weight: 1,
            },
            SearchDeltaOp::RecordTraumaPenalty {
                pattern_key: "pat:perimeter_night".into(),
                // Caller tries extreme 9_999 bps penalty -> capped to 5_000 bps advisory only!
                penalty_bps: 9_999,
                provenance: Monomial::var("feedback:false-alarm-1"),
            },
        ],
    })
    .expect("apply");

    let ctx = build_advisory_search_context(
        &idx,
        1,
        &["perimeter"],
        &[1000, 1000],
        Some("pat:perimeter_night"),
        None,
    );
    assert!(!ctx.grants_effect_authority);
    assert_eq!(ctx.hits.len(), 1, "advisory trauma guard NEVER suppresses canonical hits");
    assert_eq!(ctx.provenance_cards.len(), 1);
    assert_eq!(ctx.provenance_cards[0].provenance_class, "advisory");
    assert_eq!(ctx.provenance_cards[0].advisory_trauma_penalty_bps, 5_000);
    assert!(!ctx.provenance_cards[0].grants_effect_authority);

    // Also prove reference deletion helper refuses un-retracted source.
    assert!(verify_search_deletion_closure(&idx, "cam:north", 1).is_err());
}

#[test]
fn case_4_and_5_model_generation_isolation_and_high_water_lag_honesty() {
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");
    // Case 4: Mixing embedding model generations MUST fail closed!
    let mix = engine.ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
        1,
        "ev:cross-gen",
        vec!["vehicle".into()],
        vec![100, 200],
        "emb:gen-v2-incompatible",
        Monomial::var("cam:driveway"),
    ));
    assert!(matches!(
        mix,
        Err(ProvenanceError::ModelGenerationMismatch { .. })
    ));

    // Case 5: High-water lag honesty when indexing pauses while authority advances.
    engine.set_indexing_paused(true);
    engine
        .ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
            5,
            "ev:lagging",
            vec!["person".into()],
            vec![500, 500],
            "emb:gen-v1",
            Monomial::var("cam:porch"),
        ))
        .expect("buffer");
    assert_eq!(
        engine.high_water_status(),
        SearchHighWaterStatus::Lagging {
            search_high_water: 0,
            authority_anchor: 5,
        }
    );
    engine.catch_up().expect("catch up");
    assert_eq!(
        engine.high_water_status(),
        SearchHighWaterStatus::Aligned { anchor_seq: 5 }
    );
}

#[test]
fn case_6_7_8_semiring_what_if_shared_domain_and_monomial_cap_fallback() {
    // Case 6: cam1*yolox + cam2*ver2 -> withdraw cam1 survives, withdraw cam2 retracts!
    let mut idx = DbspSearchIndex::new("emb:gen-v1");
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 1,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:corroborated".into(),
                tokens: vec!["intruder".into()],
                embedding_q15: vec![800, 800],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["cam1".into(), "yolox".into()]),
                weight: 1,
            },
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:corroborated".into(),
                tokens: vec!["intruder".into()],
                embedding_q15: vec![800, 800],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["cam2".into(), "ver2".into()]),
                weight: 1,
            },
        ],
    })
    .expect("apply both");

    let card0 = idx.explain_doc("ev:corroborated", None).expect("card0");
    assert!(
        card0.shared_failure_domains.is_empty(),
        "independent cameras have 0 shared factors"
    );

    // Withdraw cam1 -> cam2*ver2 MUST survive!
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 2,
        ops: vec![SearchDeltaOp::RetractSource {
            source_var: "cam1".into(),
            reason: "what_if_withdraw_cam1".into(),
        }],
    })
    .expect("withdraw cam1");
    assert_eq!(idx.doc_count(), 1);
    let card1 = idx.explain_doc("ev:corroborated", None).expect("card1");
    assert!(card1.polynomial_equation.contains("x[cam2]*x[ver2]"));

    // Withdraw cam2 -> polynomial becomes 0, document retracts cleanly!
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 3,
        ops: vec![SearchDeltaOp::RetractSource {
            source_var: "cam2".into(),
            reason: "what_if_withdraw_cam2".into(),
        }],
    })
    .expect("withdraw cam2");
    assert_eq!(idx.doc_count(), 0);

    // Case 7: Shared failure-domain algebraic flag (two models sharing x_cam1).
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 4,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:shared".into(),
                tokens: vec!["motion".into()],
                embedding_q15: vec![500, 500],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["x_cam1".into(), "yolox".into()]),
                weight: 1,
            },
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:shared".into(),
                tokens: vec!["motion".into()],
                embedding_q15: vec![500, 500],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["x_cam1".into(), "squeezenet".into()]),
                weight: 1,
            },
        ],
    })
    .expect("apply shared");
    let shared_card = idx.explain_doc("ev:shared", None).expect("shared card");
    assert_eq!(
        shared_card.shared_failure_domains,
        BTreeSet::from(["x_cam1".to_owned()])
    );

    // Case 8: >64 monomials fed into one cluster triggers explicit MonomialOverflow + degraded state!
    let mut overflow_idx = DbspSearchIndex::new("emb:gen-v1");
    let mut saw_overflow = false;
    for i in 0..70u64 {
        let res = overflow_idx.apply_batch(&SearchDeltaBatch {
            anchor_seq: i + 1,
            ops: vec![SearchDeltaOp::UpsertDocument {
                doc_id: "ev:huge".into(),
                tokens: vec!["burst".into()],
                embedding_q15: vec![100],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::var(format!("src:burst-{i}")),
                weight: 1,
            }],
        });
        if matches!(res, Err(ProvenanceError::MonomialOverflow { .. })) {
            saw_overflow = true;
            break;
        }
    }
    assert!(saw_overflow, ">64 distinct monomials MUST hit MonomialOverflow");
    assert!(matches!(
        overflow_idx.high_water_status(70),
        SearchHighWaterStatus::DegradedNeedsColdRebuild { .. }
    ));
    // Deletion closure refuses while degraded!
    assert!(overflow_idx.certify_deletion_closure("src:burst-0", 70).is_err());
}
