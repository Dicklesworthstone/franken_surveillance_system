#![forbid(unsafe_code)]
//! GRAPH-INV-001. Execute the catalog path over real committed ledger records.
#[path = "common/temporal_snapshot.rs"]
mod schedule;

use fss_core::{
    ContentDigest, EvidenceDeltaBatch, GraphAlgorithmWitness, TimestampNs, reference_contract_basis,
};
use fss_graph_algorithms::{
    GraphError,
    certified::Budget,
    oracles,
    projection::{GraphUniverse, ImmutableGraphProjection, ProjectionAuthorityScope},
    projection_runner::{
        AuthorizedRunError, WitnessUse, run_temporal_reachability_on_snapshot as run,
    },
    snapshot_view::{
        GraphSnapshotCatalog, GraphSnapshotView, SnapshotPublicationReceipt, SnapshotViewError,
        TemporalRead,
    },
    temporal::{Reachability, TemporalNetwork, TemporalNetworkBuilder, Transit},
};
use fss_ledger::AppendPhase;
use schedule::{Journal, record};
use std::cell::Cell;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Budget = Budget::new(100_000, 256);

fn scope() -> ProjectionAuthorityScope {
    ProjectionAuthorityScope::active_for(GraphUniverse::GTime, 7, 1)
}

fn network(seed: u64, reverse: bool) -> Test<TemporalNetwork> {
    let mut b = TemporalNetworkBuilder::new("seconds", 12);
    let mut nodes = ["a", "b", "c", "d", "unconnected"];
    let mut arcs = [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"), ("d", "a")];
    if reverse {
        nodes.reverse();
        arcs.reverse();
    }
    for n in nodes {
        b.add_node(n, seed % 3);
    }
    for (a, z) in arcs {
        let open = if z == "d" { seed % 6 } else { 0 };
        b.add_transit(
            a,
            z,
            Transit {
                open,
                close: open + 4,
                min_travel: 1,
                max_travel: 1 + seed % 2,
            },
        );
    }
    Ok(b.build()?)
}

fn publish(
    catalog: &mut GraphSnapshotCatalog,
    read: TemporalRead<'_>,
    batch: &EvidenceDeltaBatch,
    net: TemporalNetwork,
) -> Test<GraphSnapshotView> {
    let receipt = catalog.publish_temporal(
        read,
        batch,
        &batch.deltas[0].object_id,
        net,
        &scope(),
        &|| false,
    )?;
    let bytes = receipt.to_canonical_bytes()?;
    assert_eq!(
        SnapshotPublicationReceipt::from_canonical_bytes(&bytes)?,
        receipt
    );
    let view = catalog.acquire_view(GraphUniverse::GTime, &scope(), false)?;
    assert_eq!(
        view.history_root(),
        read.head.committed_roots().ok_or("missing roots")?.1
    );
    assert_eq!(view.anchor(), read.head.anchor());
    Ok(view)
}

#[test]
fn matching_anchor_and_last_batch_still_require_identical_history() -> Test {
    let basis = reference_contract_basis();
    let journal = Journal::new("one")?;
    let fork = Journal::new("two")?;
    let mut a = journal.open()?;
    let mut b = fork.open()?;
    let net = network(1, false)?;
    let digest = net.record_digest(&basis)?;
    record(&mut a, digest, "left")?;
    record(&mut b, digest, "right")?;
    let batch = record(&mut a, digest, "identical")?;
    assert_eq!(record(&mut b, digest, "identical")?, batch);
    assert_eq!(a.current().anchor, b.current().anchor);
    assert_ne!(a.head_history_root(), b.head_history_root());
    let head = a.authoritative_ledger()?;
    let other = b.authoritative_ledger()?;
    let read = TemporalRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(20),
    };
    let mut catalog = GraphSnapshotCatalog::new();
    let v = publish(&mut catalog, read, &batch, net.clone())?;
    let mut drift = basis.clone();
    drift.operation_registry_digest = ContentDigest::sha256(b"drift");
    for wrong in [
        TemporalRead {
            head: &other,
            ..read
        },
        TemporalRead {
            basis: &drift,
            ..read
        },
        TemporalRead {
            at: TimestampNs(9),
            ..read
        },
        TemporalRead {
            at: TimestampNs(21),
            ..read
        },
    ] {
        assert!(
            run(
                &v,
                &catalog,
                &scope(),
                wrong,
                "a",
                (0, 0),
                8,
                LIMIT,
                &|| false
            )
            .is_err()
        );
    }
    let first = run(&v, &catalog, &scope(), read, "a", (0, 0), 8, LIMIT, &|| {
        false
    })?;
    let new = publish(&mut catalog, read, &batch, net)?;
    assert_eq!(v.generation(), new.generation());
    assert!(matches!(
        run(&v, &catalog, &scope(), read, "a", (0, 0), 8, LIMIT, &|| {
            false
        }),
        Err(AuthorizedRunError::StaleSnapshot(_))
    ));
    let again = run(
        &new,
        &catalog,
        &scope(),
        read,
        "a",
        (0, 0),
        8,
        LIMIT,
        &|| false,
    )?;
    assert_eq!(first.result, again.result);
    assert_ne!(first.view_generation, again.view_generation);
    assert_ne!(first.witness()?.digest(), again.witness()?.digest());
    assert!(matches!(
        first.verify_for_planning(
            &new,
            &catalog,
            &scope(),
            read,
            Some(&first.witness),
            &|| false
        ),
        Err(AuthorizedRunError::StaleSnapshot(_))
    ));
    assert!(
        again
            .verify_for_planning(
                &new,
                &catalog,
                &scope(),
                read,
                Some(&first.witness),
                &|| false
            )
            .is_err()
    );
    let bytes = new.projection().to_canonical_bytes()?;
    catalog.publish(
        ImmutableGraphProjection::from_canonical_bytes(&bytes)?,
        &scope(),
        false,
    )?;
    let generic = catalog.acquire_view(GraphUniverse::GTime, &scope(), false)?;
    assert!(
        run(
            &generic,
            &catalog,
            &scope(),
            read,
            "a",
            (0, 0),
            8,
            LIMIT,
            &|| false
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn cancelled_or_corrupt_replacements_are_atomic_and_execution_cancels_inside_work() -> Test {
    let journal = Journal::new("cancel")?;
    let mut ledger = journal.open()?;
    let basis = reference_contract_basis();
    let net = network(5, false)?;
    let batch = record(&mut ledger, net.record_digest(&basis)?, "valid")?;
    let head = ledger.authoritative_ledger()?;
    let read = TemporalRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(11),
    };
    let mut catalog = GraphSnapshotCatalog::new();
    let view = publish(&mut catalog, read, &batch, net.clone())?;
    let obj = &batch.deltas[0].object_id;
    let mut corrupted = batch.clone();
    corrupted.deltas[0].validity.latest = TimestampNs(19);
    assert!(
        catalog
            .publish_temporal(read, &corrupted, obj, net.clone(), &scope(), &|| false)
            .is_err()
    );
    corrupted.batch_digest = corrupted.computed_digest();
    assert!(
        catalog
            .publish_temporal(read, &corrupted, obj, net.clone(), &scope(), &|| false)
            .is_err()
    );
    let mut revoked = scope();
    revoked.capability_active = false;
    let denied = run(
        &view,
        &catalog,
        &revoked,
        read,
        "sensitive",
        (0, 0),
        8,
        LIMIT,
        &|| false,
    );
    assert!(matches!(denied, Err(AuthorizedRunError::Snapshot(_))));
    assert!(!format!("{denied:?}").contains("sensitive"));
    let count = Cell::new(0);
    let stop = |at| {
        count.set(count.get() + 1);
        count.get() == at
    };
    let mut probe = catalog.clone();
    probe.publish_temporal(read, &batch, obj, net.clone(), &scope(), &|| stop(0))?;
    let total = count.get();
    for at in 1..=total {
        count.set(0);
        assert!(matches!(
            catalog.publish_temporal(read, &batch, obj, net.clone(), &scope(), &|| stop(at)),
            Err(SnapshotViewError::Cancelled)
        ));
        catalog.require_current(&view, &scope())?;
        assert_eq!(catalog.history_for(GraphUniverse::GTime).len(), 1);
    }
    count.set(0);
    run(
        &view,
        &catalog,
        &scope(),
        read,
        "a",
        (0, 0),
        8,
        LIMIT,
        &|| stop(0),
    )?;
    let total = count.get();
    assert!(total > 20);
    for at in 1..=total {
        count.set(0);
        assert_eq!(
            run(
                &view,
                &catalog,
                &scope(),
                read,
                "a",
                (0, 0),
                8,
                LIMIT,
                &|| stop(at)
            ),
            Err(AuthorizedRunError::Cancelled)
        );
    }
    for budget in [Budget::new(1, 100), Budget::new(100_000, 1)] {
        assert!(matches!(
            run(
                &view,
                &catalog,
                &scope(),
                read,
                "a",
                (0, 0),
                8,
                budget,
                &|| false
            ),
            Err(AuthorizedRunError::Algorithm(
                GraphError::BudgetExhausted { .. }
            ))
        ));
    }
    assert!(
        run(
            &view,
            &catalog,
            &scope(),
            read,
            "a",
            (1, 0),
            8,
            LIMIT,
            &|| false
        )
        .is_err()
    );
    assert!(
        run(
            &view,
            &catalog,
            &scope(),
            read,
            "a",
            (0, 0),
            0,
            LIMIT,
            &|| false
        )
        .is_err()
    );
    ledger.fail_journal_after_phase(AppendPhase::CommitWrite);
    assert!(record(&mut ledger, net.record_digest(&basis)?, "pending").is_err());
    assert!(ledger.authoritative_ledger().is_err());
    Ok(())
}

#[test]
fn journal_replay_matches_full_rebuild_and_independent_integer_oracle() -> Test {
    let lab = Journal::new("replay")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let mut catalog = GraphSnapshotCatalog::new();
    let mut prior = None;
    for seed in 0..12 {
        let network = network(seed, false)?;
        let permuted = self::network(seed, true)?;
        assert_eq!(network, permuted);
        let batch = record(
            &mut ledger,
            network.record_digest(&basis)?,
            &format!("case-{seed}"),
        )?;
        let head = ledger.authoritative_ledger()?;
        let read = TemporalRead {
            head: &head,
            basis: &basis,
            at: TimestampNs(15),
        };
        if let Some(view) = prior.as_ref() {
            // Still current in the graph catalog, already stale at the durable ledger.
            catalog.require_current(view, &scope())?;
            assert!(matches!(
                run(
                    view,
                    &catalog,
                    &scope(),
                    read,
                    "a",
                    (0, 1),
                    8,
                    LIMIT,
                    &|| false
                ),
                Err(AuthorizedRunError::StaleSnapshot(_))
            ));
        }
        let view = publish(&mut catalog, read, &batch, network.clone())?;
        assert!(matches!(
            view.projection()
                .to_weighted_graph("seconds", Some("transit")),
            Err(GraphError::PreconditionFailed(_))
        ));
        let receipt = run(
            &view,
            &catalog,
            &scope(),
            read,
            "a",
            (0, 1),
            8,
            LIMIT,
            &|| false,
        )?;
        assert!(!receipt.grants_effect_authority);
        assert!(!receipt.absence_boundary.certifies_absence());
        assert_eq!(receipt.history_root, ledger.head_history_root());
        assert_eq!(receipt.anchor, ledger.current().anchor);
        assert_eq!(receipt.view_generation, seed + 1);
        let oracle =
            oracles::temporal_presence(&network, network.index_of("a").ok_or("source")?, (0, 1));
        for (row, points) in receipt.result.output.rows.iter().zip(&oracle) {
            let mut observed = vec![false; points.len()];
            for &(lo, hi) in &row.presence {
                for t in lo..=hi {
                    observed[t as usize] = true;
                }
            }
            assert_eq!(observed, *points);
        }
        assert_eq!(receipt.result.output.rows.len(), oracle.len());
        assert_eq!(
            receipt
                .result
                .output
                .row("unconnected")
                .ok_or("row")?
                .reachability,
            Reachability::NoPath
        );
        let witness = receipt.witness()?;
        let mut wire = witness.to_canonical_bytes()?;
        assert_eq!(GraphAlgorithmWitness::from_canonical_bytes(&wire)?, witness);
        let end = wire.len() - 1;
        wire[end] ^= 1;
        assert!(GraphAlgorithmWitness::from_canonical_bytes(&wire).is_err());
        let json = witness.to_canonical_json("generation:clock-1", "generation:transit-1")?;
        let decoded = GraphAlgorithmWitness::from_json(&json)?;
        assert_eq!(decoded, receipt.witness);
        let verify =
            |proof| receipt.verify_for_planning(&view, &catalog, &scope(), read, proof, &|| false);
        assert!(matches!(verify(None)?, WitnessUse::AdvisoryOnly));
        let WitnessUse::Witnessed(answer) = verify(Some(&decoded))? else {
            return Err("complete replay did not return the original answer".into());
        };
        assert_eq!(answer.result, receipt.result);
        assert!(!answer.grants_effect_authority);
        assert!(!answer.absence_boundary.certifies_absence());
        // Each substitution parses as a valid witness in isolation. Compare to
        // this execution, including fields the migration compatibility check omits.
        let wrong = ContentDigest::sha256(b"other run").to_text();
        let changes = [
            (witness.input_digest().to_text(), wrong.clone()),
            (witness.output_digest().to_text(), wrong.clone()),
            (witness.decision_path_digest().to_text(), wrong.clone()),
            (witness.policy_id().to_owned(), "policy:other".into()),
            (witness.implementation_id().to_owned(), "impl:other".into()),
            (witness.projection_id().to_owned(), "view:other".into()),
            ("completed".into(), "cancelled".into()),
            (
                format!(r#""operations":{}"#, receipt.result.operations),
                r#""operations":0"#.into(),
            ),
            (
                format!(
                    r#""peakWorkingBytes":{}"#,
                    receipt.result.peak_working_bytes
                ),
                r#""peakWorkingBytes":0"#.into(),
            ),
            (
                format!(r#""capsuleSequence":{}"#, receipt.anchor.commit_sequence),
                r#""capsuleSequence":789"#.into(),
            ),
            (r#""errorBound":null"#.into(), r#""errorBound":0.5"#.into()),
            (
                r#""dominantOperationCounts":{"#.into(),
                r#""dominantOperationCounts":{"extra":0,"#.into(),
            ),
        ];
        for (old, new) in &changes {
            let substituted = GraphAlgorithmWitness::from_json(&json.replacen(old, new, 1))?;
            assert_ne!(substituted, witness);
            assert!(matches!(
                receipt.verify_for_planning(
                    &view,
                    &catalog,
                    &scope(),
                    read,
                    Some(&substituted),
                    &|| false
                ),
                Err(AuthorizedRunError::Algorithm(GraphError::Inconsistent(_)))
            ));
        }
        assert!(matches!(
            receipt.verify_for_planning(&view, &catalog, &scope(), read, Some(&witness), &|| true),
            Err(AuthorizedRunError::Cancelled)
        ));
        assert!(
            receipt
                .verify_for_planning(
                    &view,
                    &catalog,
                    &scope(),
                    TemporalRead {
                        at: TimestampNs(21),
                        ..read
                    },
                    Some(&witness),
                    &|| false
                )
                .is_err()
        );
        for budget in [
            Budget::new(receipt.result.operations - 1, LIMIT.max_output_entries),
            Budget::new(LIMIT.max_operations, receipt.result.output_entries - 1),
        ] {
            assert!(matches!(
                run(
                    &view,
                    &catalog,
                    &scope(),
                    read,
                    "a",
                    (0, 1),
                    8,
                    budget,
                    &|| false
                ),
                Err(AuthorizedRunError::Algorithm(
                    GraphError::BudgetExhausted { .. }
                ))
            ));
        }
        let mut bad = scope();
        bad.privacy_epoch += 1;
        assert!(matches!(
            receipt.verify_for_planning(&view, &catalog, &bad, read, None, &|| false),
            Err(AuthorizedRunError::Snapshot(_))
        ));
        assert!(matches!(
            run(&view, &catalog, &bad, read, "a", (0, 1), 8, LIMIT, &|| {
                false
            }),
            Err(AuthorizedRunError::Snapshot(_))
        ));
        let mut changed = basis.clone();
        changed.cost_registry_digest = ContentDigest::sha256(b"alternative");
        assert!(
            receipt
                .verify_for_planning(
                    &view,
                    &catalog,
                    &scope(),
                    TemporalRead {
                        basis: &changed,
                        ..read
                    },
                    Some(&witness),
                    &|| false
                )
                .is_err()
        );
        let stale = run(
            &view,
            &catalog,
            &scope(),
            TemporalRead {
                basis: &changed,
                ..read
            },
            "a",
            (0, 1),
            8,
            LIMIT,
            &|| false,
        );
        let refusal = stale.err().ok_or("stale basis accepted")?;
        assert!(matches!(
            refusal,
            AuthorizedRunError::Snapshot(SnapshotViewError::AuthorityMismatch(_))
        ));
        // Discard resident state and rebuild from a newly opened committed journal.
        drop(ledger);
        ledger = lab.open()?;
        ledger.verify_durable_head()?;
        let replay_head = ledger.authoritative_ledger()?;
        let replay = TemporalRead {
            head: &replay_head,
            basis: &basis,
            at: TimestampNs(15),
        };
        let current = ledger.batches().last().ok_or("missing replay batch")?;
        let mut fresh = GraphSnapshotCatalog::new();
        let rebuilt = publish(&mut fresh, replay, current, permuted)?;
        assert_eq!(view.projection(), rebuilt.projection());
        let full = run(
            &rebuilt,
            &fresh,
            &scope(),
            replay,
            "a",
            (0, 1),
            8,
            LIMIT,
            &|| false,
        )?;
        assert_eq!(full.result, receipt.result);
        assert_eq!(full.projection_generation, receipt.projection_generation);
        assert_eq!(full.history_root, receipt.history_root);
        // A fresh catalog starts numbering at one. Only equal publications
        // may consume the previous proof, even for byte-identical results.
        assert_eq!(
            full.verify_for_planning(&rebuilt, &fresh, &scope(), replay, Some(&decoded), &|| {
                false
            })
            .is_ok(),
            full.view_generation == receipt.view_generation
        );
        println!(
            r#"CARRY {{"seed":{},"proof":"{}","mutationsRejected":{},"reopenedPublication":{},"reopenedProof":"{}"}}"#,
            seed,
            witness.digest(),
            changes.len(),
            full.view_generation,
            full.witness.digest()
        );
        let generation = receipt.projection_generation;
        println!(
            concat!(
                "ANCHOR {{\"seed\":{},\"basis\":\"{}\",\"batch\":\"{}\",\"history\":\"{}\",",
                "\"record\":\"{}\",\"projection\":\"{}\",\"publication\":{},\"authorityGeneration\":{},",
                "\"privacyEpoch\":{},\"sequence\":{},\"operationsLimit\":{},\"outputLimit\":{},",
                "\"intervalCap\":8,\"asOfNs\":15,\"validThroughNs\":20,\"refusal\":\"{}\",",
                "\"proof\":\"{}\",\"algorithm\":{}}}"
            ),
            seed,
            basis.basis_digest(),
            batch.batch_digest,
            receipt.history_root,
            batch.deltas[0].payload_digest,
            generation.projection_digest,
            receipt.view_generation,
            generation.authority_generation,
            generation.privacy_epoch,
            receipt.anchor.commit_sequence,
            LIMIT.max_operations,
            LIMIT.max_output_entries,
            refusal.code(),
            witness.digest(),
            json
        );
        prior = Some(view);
    }
    Ok(())
}

#[test]
fn equal_schedules_in_one_batch_still_name_the_selected_revision() -> Test {
    let lab = Journal::new("siblings")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let net = network(2, false)?;
    let digest = net.record_digest(&basis)?;
    let template = record(&mut ledger, digest, "template")?;
    let revision = |name: &str, until| -> Test<fss_core::EvidenceDelta> {
        let mut delta = template.deltas[0].clone();
        delta.object_id = fss_core::ObjectId::parse(format!("object:{name}"))?;
        delta.delta_id = format!("delta:{name}");
        delta.validity.latest = TimestampNs(until);
        Ok(delta)
    };
    let short = revision("short", 15)?;
    let long = revision("long", 20)?;
    let mut wrong = revision("other", 20)?;
    wrong.family = "other".into();
    let batch = ledger.prepare_batch(
        fss_core::BatchId::parse("batch:siblings")?,
        vec![short.clone(), long.clone(), wrong.clone()],
        [digest],
    )?;
    ledger.append(batch.clone())?;
    ledger.verify_durable_head()?;
    let head = ledger.authoritative_ledger()?;
    let read = TemporalRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(15),
    };
    let later = TemporalRead {
        at: TimestampNs(16),
        ..read
    };
    let evaluate = |object| -> Test<_> {
        let mut catalog = GraphSnapshotCatalog::new();
        catalog.publish_temporal(read, &batch, object, net.clone(), &scope(), &|| false)?;
        let view = catalog.acquire_view(GraphUniverse::GTime, &scope(), false)?;
        let execute = |r| {
            run(&view, &catalog, &scope(), r, "a", (0, 0), 8, LIMIT, &|| {
                false
            })
        };
        Ok((execute(read)?.witness()?.digest(), execute(later).is_ok()))
    };
    let (a, short_valid) = evaluate(&short.object_id)?;
    let (b, long_valid) = evaluate(&long.object_id)?;
    assert!(!short_valid && long_valid);
    assert!(evaluate(&wrong.object_id).is_err());
    assert_ne!(
        a, b,
        "different committed revisions shared an execution witness"
    );
    Ok(())
}

#[test]
fn every_schedule_coordinate_is_committed_and_no_projection_recovers_a_hidden_record() -> Test {
    let lab = Journal::new("substitution")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let build = |unit: &str, horizon, wait, open, close, min_travel, max_travel, reverse| {
        let mut b = TemporalNetworkBuilder::new(unit, horizon);
        b.add_node("a", wait).add_node("b", 0);
        let (a, b_id) = if reverse { ("b", "a") } else { ("a", "b") };
        b.add_transit(
            a,
            b_id,
            Transit {
                open,
                close,
                min_travel,
                max_travel,
            },
        );
        b.build()
    };
    let good = build("ms", 10, 1, 0, 4, 1, 3, false)?;
    let batch = record(&mut ledger, good.record_digest(&basis)?, "coordinates")?;
    let head = ledger.authoritative_ledger()?;
    let read = TemporalRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(10),
    };
    let mut catalog = GraphSnapshotCatalog::new();
    let view = publish(&mut catalog, read, &batch, good.clone())?;
    let object = &batch.deltas[0].object_id;
    for net in [
        build("s", 10, 1, 0, 4, 1, 3, false)?,
        build("ms", 11, 1, 0, 4, 1, 3, false)?,
        build("ms", 10, 0, 0, 4, 1, 3, false)?,
        build("ms", 10, 1, 1, 4, 1, 3, false)?,
        build("ms", 10, 1, 0, 3, 1, 3, false)?,
        build("ms", 10, 1, 0, 4, 2, 3, false)?,
        build("ms", 10, 1, 0, 4, 1, 4, false)?,
        build("ms", 10, 1, 0, 4, 1, 3, true)?,
        TemporalNetworkBuilder::new("ms", 10).build()?,
    ] {
        assert!(
            catalog
                .publish_temporal(read, &batch, object, net, &scope(), &|| false)
                .is_err()
        );
    }
    let mut clamped = scope();
    clamped.redacted_node_ids.insert("b".into());
    let denied = catalog.publish_temporal(read, &batch, object, good, &clamped, &|| false);
    assert!(matches!(
        denied,
        Err(SnapshotViewError::AuthorityMismatch(_))
    ));
    catalog.require_current(&view, &scope())?;
    let mut parallel = TemporalNetworkBuilder::new("ms", 10);
    parallel.add_node("a", 1).add_node("b", 1);
    for max_travel in [1, 2] {
        parallel.add_transit(
            "a",
            "b",
            Transit {
                open: 0,
                close: 4,
                min_travel: 1,
                max_travel,
            },
        );
    }
    assert!(matches!(
        parallel.build(),
        Err(GraphError::ParallelEdge(..))
    ));
    Ok(())
}
