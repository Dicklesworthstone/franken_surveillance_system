#![forbid(unsafe_code)]
//! GRAPH-INV-007. Rebuild the signed graph at the very same durable prefix.

#[path = "../../fss-graph-algorithms/tests/common/temporal_snapshot.rs"]
pub mod journal;
use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EventId, EventKind, EventState, EvidenceDeltaBatch,
    GraphAlgorithmWitness, LedgerAnchor, SensorId, TimestampNs, reference_contract_basis,
};
use fss_graph_algorithms::GraphError;
use fss_graph_algorithms::{
    certified::Budget,
    projection::{GraphUniverse, ProjectionAuthorityScope},
    standing_predicates::{StandingPredicate, StandingPredicateEngine, StandingPredicateKind},
    zset::{self, ZSet, ZSetDeltaBatch, ZSetGraphState, zset_incremental_maintenance as maintain},
};
use fss_ledger::{DerivedCacheKind, DerivedGenerationPin, DerivedHighWaterState};
use fss_projection_store::{
    EventRevisionPayload, FAMILY_EVENT_REVISION, FAMILY_GRAPH_EDGE, GraphEdgeDeltaPayload,
    InMemoryPayloadResolver, NoopPayloadResolver, PayloadResolver, ProjectionError,
    ProjectionRecordPayload, replay_from_batches,
    snapshot::graph_replay::{GraphRead, GraphReplay, ReplayBudget, ReplayError},
};
use fss_projection_store::{
    FollowCommitSummary, GraphEdgeKey, HistoryChainMode, ProjectionAnchor, ProjectionSnapshot,
    ZSetEdgeDelta,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Budget = Budget::new(100_000, 10_000);

#[test]
fn replacement_emits_every_retraction_and_addition_or_refuses() -> Test {
    let state = ZSetGraphState {
        nodes: ZSet::from_iter_checked([("x".to_string(), 1), ("y".into(), 1)])?,
        arcs: ZSet::from_iter_checked([(("x".into(), "y".into()), 1)])?,
    };
    let batch = ZSetDeltaBatch {
        commit_sequence: 2,
        node_deltas: vec![
            ("a".into(), 1),
            ("b".into(), 1),
            ("x".into(), -1),
            ("y".into(), -1),
        ],
        arc_deltas: vec![
            (("x".into(), "y".into()), -1),
            (("a".into(), "b".into()), 1),
        ],
    };
    let answer = maintain(&state, &batch, LIMIT)?;
    assert_eq!(
        answer.output_entries, 8,
        "lost a node, arc or degree change"
    );
    assert!(maintain(&state, &batch, Budget::new(LIMIT.max_operations, 7)).is_err());
    let mut reversed = batch.clone();
    reversed.arc_deltas.reverse();
    reversed.node_deltas.reverse();
    assert_eq!(answer, maintain(&state, &reversed, LIMIT)?);
    Ok(())
}

#[test]
fn typed_endpoints_and_arc_keys_cannot_alias() -> Test {
    let summary = FollowCommitSummary {
        commit_sequence: 1,
        batch_id: BatchId::parse("batch:typed")?,
        authority_root: ContentDigest::sha256(b"input"),
        families: vec![],
        changed_events: vec![],
        changed_sensors: vec![],
        changed_imports: vec![],
        changed_obligations: vec![],
        zset_deltas: [("a:b", "c"), ("a", "b:c")]
            .map(|(rel, src)| ZSetEdgeDelta {
                key: GraphEdgeKey::new(rel, src, "a:b:c"),
                weight: 1,
                commit_sequence: 1,
            })
            .to_vec(),
    };
    let batch = summary.to_zset_delta_batch();
    assert_ne!(batch.arc_deltas[0].0.0, batch.arc_deltas[1].0.0);
    for ((src, dst), _) in batch.arc_deltas {
        assert_ne!(src, dst);
    }
    let batch = ZSetDeltaBatch {
        commit_sequence: 1,
        node_deltas: vec![],
        arc_deltas: vec![
            (("a->b".into(), "c".into()), 1),
            (("a".into(), "b->c".into()), 1),
        ],
    };
    let run = maintain(&ZSetGraphState::default(), &batch, LIMIT)?;
    let keys: std::collections::BTreeSet<_> = run
        .output
        .delta_records
        .iter()
        .map(|r| &r.tuple_key)
        .collect();
    assert_eq!(keys.len(), 4);
    Ok(())
}

#[test]
fn no_credit_for_skipped_commits_or_changed_epochs() -> Test {
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 5, 1);
    let start = LedgerAnchor::genesis("site:test");
    let mut engine = StandingPredicateEngine::new(
        GraphUniverse::GEvidence,
        start.clone(),
        &auth,
        vec![StandingPredicate {
            predicate_id: "nodes".into(),
            kind: StandingPredicateKind::ActiveNodeCountAtLeast {
                min_active_nodes: 1,
            },
        }],
    )?;
    for (seq, policy) in [(2, 1), (1, 2)] {
        let mut next = start.clone();
        next.commit_sequence = seq;
        next.policy_epoch = policy;
        let delta = ZSetDeltaBatch {
            commit_sequence: seq,
            ..Default::default()
        };
        assert!(
            engine
                .apply_delta_batch(&delta, &next, &auth, LIMIT, &|| false)
                .is_err()
        );
        assert_eq!(engine.last_commit_sequence(), 0);
    }
    Ok(())
}

#[test]
fn missing_follow_history_is_never_an_empty_complete_page() -> Test {
    let mode = HistoryChainMode::V1LedgerOracle;
    let mut head = ProjectionAnchor::genesis(&LedgerAnchor::genesis("site:test"), mode)?;
    head.commit_sequence = 1;
    let missing = ProjectionSnapshot::empty(head, mode);
    assert!(missing.follow_since(0, 1).is_err());
    Ok(())
}

const PAGE: ReplayBudget = ReplayBudget {
    batch_bytes: 1_000_000,
    payload_bytes: 32_768,
    edges: 64,
    algorithm: LIMIT,
};
fn pin() -> DerivedGenerationPin {
    DerivedGenerationPin {
        cache_kind: DerivedCacheKind::Graph,
        cache_id: "graph:follow".into(),
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        adapter_registry_epoch: 0,
        package_generation: 1,
        preprocess_generation: 1,
        numeric_generation: 1,
        kernel_generation: 1,
        memory_generation: 1,
        calibration_generation: 1,
        model_digest: None,
    }
}

fn record(
    payloads: &InMemoryPayloadResolver,
    rows: Vec<(GraphEdgeKey, i64)>,
) -> Test<ContentDigest> {
    Ok(payloads
        .insert_payload(&ProjectionRecordPayload::GraphEdgeDelta(
            GraphEdgeDeltaPayload { edge_deltas: rows },
        ))?
        .0)
}

// Exhaust the 2x2 incidence space in binary order, then mix typed identities,
// event replacement and a commit with no projected payload.
fn history(
    j: &journal::Journal,
    payloads: &InMemoryPayloadResolver,
) -> Test<Vec<EvidenceDeltaBatch>> {
    let mut ledger = j.open()?;
    let mut batches = Vec::new();
    for mask in 0..16_u32 {
        let mut rows = vec![];
        for bit in 0..4 {
            let old = (mask.saturating_sub(1) >> bit) & 1;
            let new = (mask >> bit) & 1;
            let delta = (i64::from(new) - i64::from(old)) * i64::from(bit + 1);
            if delta != 0 {
                rows.push((
                    GraphEdgeKey::new("r", format!("s{}", bit / 2), format!("t{}", bit % 2)),
                    delta,
                ));
            }
        }
        if mask == 0 {
            let k = GraphEdgeKey::new("r", "s0", "t0");
            rows.extend([(k.clone(), 1), (k, -1)]);
        }
        batches.push(journal::commit_revision(
            &mut ledger,
            record(payloads, rows)?,
            &format!("mask-{mask}"),
            "object:edges",
            FAMILY_GRAPH_EDGE,
        )?);
    }
    let digest = record(
        payloads,
        vec![
            (GraphEdgeKey::new("a:b", "c", "a:b:c"), 2),
            (GraphEdgeKey::new("a", "b:c", "a:b:c"), -2),
        ],
    )?;
    batches.push(journal::commit_revision(
        &mut ledger,
        digest,
        "typed",
        "object:edges",
        FAMILY_GRAPH_EDGE,
    )?);
    let mut supersedes = None;
    for (revision, id) in [(1, "a"), (2, "b")] {
        let (digest, _) = payloads.insert_payload(&ProjectionRecordPayload::EventRevision(
            EventRevisionPayload {
                event_id: EventId::parse("event:one")?,
                revision,
                state: EventState::Witnessed,
                kind: EventKind::UnknownPresence,
                zones: vec![format!("zone:{id}")],
                sensor_ids: vec![SensorId::parse(format!("sensor:{id}"))?],
                interval: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
                event_root: ContentDigest::sha256(id.as_bytes()),
                supersedes,
                corroborated: false,
                tamper_open: false,
            },
        ))?;
        batches.push(journal::commit_revision(
            &mut ledger,
            digest,
            &format!("event-{revision}"),
            "object:event",
            FAMILY_EVENT_REVISION,
        )?);
        supersedes = Some(digest);
    }
    batches.push(journal::commit_revision(
        &mut ledger,
        ContentDigest::sha256(b"tick"),
        "tick",
        "object:clock",
        "graph_heartbeat",
    )?);
    Ok(batches)
}

#[test]
fn every_verified_prefix_equals_cold_rebuild_after_reopen() -> Test {
    let j = journal::Journal::new("rebuild")?;
    let resolver = InMemoryPayloadResolver::new();
    let batches = history(&j, &resolver)?;
    let ledger = j.open()?;
    let basis = reference_contract_basis();
    let generation = pin();
    let authority = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    let read = GraphRead {
        ledger: &ledger,
        basis: &basis,
        generation: &generation,
        authority: &authority,
    };
    let mut follower = GraphReplay::new(read)?;
    let mut restarted = GraphReplay::new(read)?;
    for (seed, batch) in batches.iter().enumerate() {
        assert!(matches!(follower.current(read), Err(ReplayError::Behind)));
        let step = follower
            .step(read, &resolver, PAGE, &|| false)?
            .ok_or("missing step")?;
        let again = restarted
            .step(read, &resolver, PAGE, &|| false)?
            .ok_or("missing restart step")?;
        assert_eq!(again.witness, step.witness);
        assert_eq!(again.watermark, step.watermark);
        let cold = replay_from_batches(
            &LedgerAnchor::genesis("site:graph-time"),
            HistoryChainMode::V1LedgerOracle,
            &batches[..=seed],
            &resolver,
        )?;
        let graph = cold.to_zset_graph_state()?;
        assert_eq!(follower.sequence(), seed as u64 + 1);
        assert_eq!(step.remaining_batches, batches.len() - seed - 1);
        assert_eq!(step.anchor, cold.anchor());
        assert_eq!(
            step.anchor.history_root,
            step.watermark.cursor().history_root()
        );
        assert_eq!(step.watermark.cursor().last_anchor(), &batch.new_anchor);
        assert_eq!(step.watermark.derived_state_digest(), graph.digest());
        let empty = cold.follow_since(0, 0)?;
        assert!(empty.commits.is_empty() && empty.has_more);
        let mut bytes = cold.encode_snapshot_bytes()?;
        assert_eq!(
            ProjectionSnapshot::decode_snapshot_bytes(&bytes)?.to_zset_graph_state()?,
            graph
        );
        bytes[0] ^= 1;
        assert!(ProjectionSnapshot::decode_snapshot_bytes(&bytes).is_err());
        let mut seal = step.watermark.to_canonical_bytes()?;
        assert_eq!(
            DerivedHighWaterState::from_canonical_bytes(&seal)?,
            step.watermark
        );
        if let Some(last) = seal.last_mut() {
            *last ^= 1;
        }
        assert!(DerivedHighWaterState::from_canonical_bytes(&seal).is_err());

        let json = step
            .witness
            .to_canonical_json("generation:clock-1", "generation:follow-1")?;
        assert_eq!(GraphAlgorithmWitness::from_json(&json)?, step.witness);
        let records = step
            .delta
            .delta_records
            .iter()
            .map(|row| {
                assert_eq!(row.commit_sequence, step.anchor.commit_sequence);
                assert!(
                    row.tuple_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b":_".contains(&b))
                );
                format!(
                    r#"{{"key":"{}","weight":{}}}"#,
                    row.tuple_key, row.delta_weight
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            concat!(
                "REBUILD {{\"seed\":{},\"basis\":\"{}\",\"batch\":\"{}\",\"history\":\"{}\",",
                "\"publication\":{},\"authorityGeneration\":{},\"generationDigest\":\"{}\",",
                "\"graph\":\"{}\",\"watermark\":\"{}\",\"edgesChecked\":{},\"batchBytes\":{},",
                "\"batchLimit\":{},\"payloadLimit\":{},\"edgeLimit\":{},\"workLimit\":{},\"outputLimit\":{},",
                "\"payloadBytes\":{},\"remainingBatches\":{},\"records\":[{}],\"proof\":\"{}\",\"algorithm\":{}}}"
            ),
            seed,
            basis.basis_digest(),
            batch.batch_digest,
            step.anchor.history_root,
            step.anchor.commit_sequence,
            authority.authority_generation,
            generation.canonical_digest()?,
            graph.digest(),
            step.watermark.watermark_digest(),
            step.edges_checked,
            step.batch_bytes,
            PAGE.batch_bytes,
            PAGE.payload_bytes,
            PAGE.edges,
            PAGE.algorithm.max_operations,
            PAGE.algorithm.max_output_entries,
            step.payload_bytes,
            step.remaining_batches,
            records,
            step.witness.digest(),
            json
        );
        if step.remaining_batches == 0 {
            assert_eq!(follower.current(read)?, &graph);
            assert!(follower.step(read, &resolver, PAGE, &|| false)?.is_none());
        }
    }
    Ok(())
}

struct Corrupt;
impl PayloadResolver for Corrupt {
    fn resolve(&self, _: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        Ok(Some(vec![0; 128]))
    }
}

#[test]
fn refusals_leave_the_verified_prefix_retryable() -> Test {
    let j = journal::Journal::new("limits")?;
    let mut ledger = j.open()?;
    let resolver = InMemoryPayloadResolver::new();
    let digest = record(&resolver, vec![(GraphEdgeKey::new("r", "u", "v"), 1)])?;
    let basis = reference_contract_basis();
    let generation = pin();
    let authority = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    let before = GraphRead {
        ledger: &ledger,
        basis: &basis,
        generation: &generation,
        authority: &authority,
    };
    let mut replay = GraphReplay::new(before)?;
    assert_eq!(replay.current(before)?, &ZSetGraphState::default());
    journal::commit_revision(
        &mut ledger,
        digest,
        "edge",
        "object:edges",
        FAMILY_GRAPH_EDGE,
    )?;
    let read = GraphRead {
        ledger: &ledger,
        basis: &basis,
        generation: &generation,
        authority: &authority,
    };
    for limit in [
        ReplayBudget {
            batch_bytes: 1,
            ..PAGE
        },
        ReplayBudget {
            payload_bytes: 1,
            ..PAGE
        },
        ReplayBudget { edges: 0, ..PAGE },
        ReplayBudget {
            algorithm: Budget::new(0, 100),
            ..PAGE
        },
        ReplayBudget {
            algorithm: Budget::new(1000, 0),
            ..PAGE
        },
    ] {
        assert!(replay.step(read, &resolver, limit, &|| false).is_err());
        assert_eq!(replay.sequence(), 0);
    }
    for bad in [&NoopPayloadResolver as &dyn PayloadResolver, &Corrupt] {
        assert!(matches!(
            replay.step(read, bad, PAGE, &|| false),
            Err(ReplayError::Projection(_))
        ));
    }
    // Cancel at every reachable poll, including the last poll before publication.
    let mut committed = false;
    for stop in 1..128 {
        let count = std::cell::Cell::new(0);
        match replay.step(read, &resolver, PAGE, &|| {
            count.set(count.get() + 1);
            count.get() >= stop
        }) {
            Err(ReplayError::Graph(GraphError::Cancelled)) => assert_eq!(replay.sequence(), 0),
            Ok(Some(_)) => {
                assert!(stop > 5 && count.get() < stop);
                committed = true;
                break;
            }
            other => return Err(format!("unexpected cancellation result {other:?}").into()),
        }
    }
    assert!(committed);
    let mut revoked = authority.clone();
    revoked.capability_active = false;
    let mut hidden = authority.clone();
    hidden.redacted_node_ids.insert("v".into());
    let mut restricted = authority.clone();
    restricted.allowed_planes.remove(&fss_core::Plane::Effect);
    let mut stale = authority.clone();
    stale.expected_authority_generation += 1;
    for scope in [&revoked, &hidden, &restricted, &stale] {
        let denied = GraphRead {
            authority: scope,
            ..read
        };
        assert!(matches!(
            GraphReplay::new(denied),
            Err(ReplayError::Unauthorized)
        ));
        assert!(matches!(
            replay.current(denied),
            Err(ReplayError::Unauthorized)
        ));
        assert!(matches!(
            replay.step(denied, &resolver, PAGE, &|| false),
            Err(ReplayError::Unauthorized)
        ));
    }
    let mut changed = basis.clone();
    changed.schema_catalog_digest = ContentDigest::sha256(b"other schema");
    let mut upgraded = generation.clone();
    upgraded.kernel_generation += 1;
    let branch = journal::Journal::new("fork")?;
    let mut fork = branch.open()?;
    journal::commit_revision(
        &mut fork,
        digest,
        "different",
        "object:edges",
        FAMILY_GRAPH_EDGE,
    )?;
    for invalid in [
        GraphRead {
            basis: &changed,
            ..read
        },
        GraphRead {
            generation: &upgraded,
            ..read
        },
        GraphRead {
            ledger: &fork,
            ..read
        },
    ] {
        assert!(matches!(replay.current(invalid), Err(ReplayError::Rebuild)));
        assert!(matches!(
            replay.step(invalid, &resolver, PAGE, &|| false),
            Err(ReplayError::Rebuild)
        ));
    }
    assert_eq!(replay.sequence(), 1);
    assert_eq!(replay.current(read)?.arcs.len(), 1);
    Ok(())
}

#[test]
fn zset_boundary_durable_replay_narrows_only_the_consolidated_edge() -> Test {
    let key = GraphEdgeKey::new("relation", "source", "target");
    let basis = reference_contract_basis();
    let generation = pin();
    let authority = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    for (limit, sign) in [(i64::MAX, 1), (i64::MIN, -1)] {
        for changes in [[limit, sign, -sign], [-sign, sign, limit]] {
            let journal = journal::Journal::new("zset-boundary")?;
            let resolver = InMemoryPayloadResolver::new();
            let rows = changes.into_iter().map(|w| (key.clone(), w)).collect();
            let batch = journal::commit_revision(
                &mut journal.open()?,
                record(&resolver, rows)?,
                "boundary",
                "object:edges",
                FAMILY_GRAPH_EDGE,
            )?;
            let ledger = journal.open()?;
            let read = GraphRead {
                ledger: &ledger,
                basis: &basis,
                generation: &generation,
                authority: &authority,
            };
            let mut follower = GraphReplay::new(read)?;
            let step = follower
                .step(read, &resolver, PAGE, &|| false)?
                .ok_or("missing step")?;
            let cold = replay_from_batches(
                &LedgerAnchor::genesis("site:graph-time"),
                HistoryChainMode::V1LedgerOracle,
                &[batch],
                &resolver,
            )?;
            let restored =
                ProjectionSnapshot::decode_snapshot_bytes(&cold.encode_snapshot_bytes()?)?;
            let graph = restored.to_zset_graph_state()?;
            assert_eq!(follower.current(read)?, &graph);
            assert_eq!(step.watermark.derived_state_digest(), graph.digest());
            assert_eq!(graph.arcs.len(), 1);
            assert_eq!(graph.arcs.iter().next().map(|(_, w)| *w), Some(limit));
            let page = restored.follow_since(0, 1)?;
            assert_eq!(page.commits[0].zset_deltas.len(), 1);
            assert_eq!(page.commits[0].zset_deltas[0].weight, limit);
        }
    }
    Ok(())
}

#[test]
fn zset_boundary_durable_overflow_cannot_advance_the_watermark() -> Test {
    let journal = journal::Journal::new("zset-overflow")?;
    let resolver = InMemoryPayloadResolver::new();
    let key = GraphEdgeKey::new("r", "s", "t");
    journal::commit_revision(
        &mut journal.open()?,
        record(&resolver, vec![(key.clone(), i64::MAX), (key, 1)])?,
        "overflow",
        "object:edges",
        FAMILY_GRAPH_EDGE,
    )?;
    let ledger = journal.open()?;
    let basis = reference_contract_basis();
    let generation = pin();
    let authority = ProjectionAuthorityScope::active_for(GraphUniverse::GEvidence, 7, 1);
    let read = GraphRead {
        ledger: &ledger,
        basis: &basis,
        generation: &generation,
        authority: &authority,
    };
    let mut follower = GraphReplay::new(read)?;
    for _ in 0..2 {
        assert!(matches!(
            follower.step(read, &resolver, PAGE, &|| false),
            Err(ReplayError::Projection(error))
                if matches!(*error, ProjectionError::ArithmeticOverflow("zset_batch_delta"))
        ));
        assert_eq!(follower.sequence(), 0);
    }
    Ok(())
}

#[test]
fn overflow_is_checked_after_consolidation_and_order_is_canonical() -> Test {
    let empty = ZSetGraphState::default();
    let mut delta = ZSetDeltaBatch {
        commit_sequence: 1,
        node_deltas: vec![("a".into(), i64::MAX), ("a".into(), 1), ("a".into(), -1)],
        arc_deltas: Vec::new(),
    };
    let (state, run) = zset::advance_cancellable(&empty, &delta, LIMIT, &|| false)?;
    delta.node_deltas.reverse();
    assert_eq!(maintain(&empty, &delta, LIMIT)?, run);
    assert!(maintain(&state, &delta, LIMIT).is_err());
    delta.node_deltas.remove(0);
    assert!(maintain(&empty, &delta, LIMIT).is_err());
    Ok(())
}
