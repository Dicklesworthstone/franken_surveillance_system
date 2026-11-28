#![forbid(unsafe_code)]
//! Historical batch identity and current object state must share a fully published cut.

use super::*;

use fss_ledger::ReceiptProofBudget;
use fss_projection_store::PackStorePayloadResolver;

#[test]
fn selection_preserves_object_witness_and_original_generation_when_payloads_repeat() -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    let mut first = prepare(&sink, "lookup-original-root")?;
    let witness = b"same immutable media witness";
    let witness_digest = ContentDigest::sha256(witness);
    sink.pack_store()
        .append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, witness)])?;
    first.deltas[0].witness_digest = Some(witness_digest);
    first.children.push(witness_digest);
    first.children.sort_unstable();
    first.batch_digest = first.computed_digest();
    let original = sink.commit_exact_batch(first.clone())?;

    // A different object imports exactly the same payload and witness. Digest equality
    // cannot transfer its commit sequence or object identity to the original import.
    let mut second = prepare(&sink, "lookup-other-root")?;
    second.deltas[0].witness_digest = Some(witness_digest);
    second.children.push(witness_digest);
    second.children.sort_unstable();
    second.batch_digest = second.computed_digest();
    sink.commit_exact_batch(second.clone())?;

    // The original object's newest generation is distinct from its historical batch.
    let mut replacement = first.deltas[0].clone();
    replacement.delta_id = "delta:exact:lookup-new-generation".to_owned();
    replacement.prior_generation = Some(1);
    replacement.new_generation = 2;
    let successor = sink.ledger().prepare_batch(
        BatchId::parse("batch:exact:lookup-new-generation")?,
        vec![replacement.clone()],
        [replacement.payload_digest, witness_digest],
    )?;
    let latest = sink.commit_exact_batch(successor)?;
    let expected_revision = sink
        .ledger()
        .get_object(&first.deltas[0].object_id)
        .cloned()
        .ok_or("missing current canonical revision")?;
    let expected_anchor = sink.projection().head_anchor();
    let canonical_head = sink.ledger().head_anchor().clone();
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let stats = combiner.stats()?;
    let found = combiner
        .verified_batch_at(1, ReceiptProofBudget::default())?
        .ok_or("missing historical canonical batch")?;
    assert_eq!(found.batch, first);
    assert_eq!(found.proof.receipt.sequence, original.commit_sequence);
    assert_eq!(found.proof.receipt.batch_digest, first.batch_digest);
    assert_eq!(found.proof.receipt.history_root, original.history_root);
    assert_eq!(found.proof.head_anchor, canonical_head);
    assert_eq!(found.proof.head_history_root, latest.history_root);
    assert_eq!(found.anchor, expected_anchor);
    assert_eq!(found.anchor.commit_sequence, 3);
    assert_eq!(found.current_revisions.len(), 1);
    assert_eq!(
        found.current_revisions.get(&first.deltas[0].object_id),
        Some(&expected_revision)
    );
    assert_eq!(expected_revision.generation, 2);
    assert_eq!(found.batch.deltas[0].new_generation, 1);
    assert_eq!(found.batch.deltas[0].witness_digest, Some(witness_digest));
    assert!(
        !found
            .current_revisions
            .contains_key(&second.deltas[0].object_id)
    );

    let other = combiner
        .verified_batch_at(2, ReceiptProofBudget::default())?
        .ok_or("missing other canonical import")?;
    assert_eq!(other.batch, second);
    assert_eq!(
        other.batch.deltas[0].payload_digest,
        first.deltas[0].payload_digest
    );
    assert_ne!(other.batch.deltas[0].object_id, first.deltas[0].object_id);
    assert_eq!(other.current_revisions.len(), 1);
    assert_eq!(
        other
            .current_revisions
            .get(&second.deltas[0].object_id)
            .map(|revision| revision.generation),
        Some(1)
    );
    assert_eq!(other.anchor, found.anchor);
    assert!(found.proof.usage.bytes_read > 0);
    assert_eq!(found.proof.usage.records_verified, 3);
    assert_eq!(combiner.stats()?, stats);
    assert_eq!(combiner.pending_len()?, 0);
    let sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().head_anchor(), &canonical_head);
    Ok(())
}

#[test]
fn selected_historical_and_current_batches_wait_for_complete_head_publication() -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    let first = prepare(&sink, "lookup-published")?;
    sink.commit_exact_batch(first.clone())?;
    let second = prepare(&sink, "lookup-unpublished-successor")?;
    let (mut ledger, packs, projection) = sink.into_parts();
    let latest = ledger.append_batch(second.clone())?;
    let combiner = CommitCombiner::new(
        LedgerPackProjectionSink::new(ledger, packs, Arc::clone(&projection)),
        CommitCombinerConfig::default(),
    )?;
    for sequence in [1, 2] {
        assert!(matches!(
            combiner.verified_batch_at(sequence, ReceiptProofBudget::default()),
            Err(CombinerError::Projection(_))
        ));
    }
    assert_eq!(projection.head_anchor().commit_sequence, 1);
    assert_eq!(combiner.stats()?.proposals_committed, 0);
    let sink = combiner.into_sink()?;
    {
        let resolver = PackStorePayloadResolver::new(sink.pack_store());
        sink.projection().apply_delta_batch(&second, &resolver)?;
    }
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let selected = combiner
        .verified_batch_at(1, ReceiptProofBudget::default())?
        .ok_or("historical lookup remains unavailable after publication")?;
    assert_eq!(selected.batch, first);
    assert_eq!(selected.proof.head_anchor, latest.anchor);
    assert_eq!(selected.anchor.history_root, latest.history_root);
    assert_eq!(selected.anchor.high_water_digest, second.batch_digest);
    assert_eq!(selected.anchor.commit_sequence, latest.sequence);
    let zero = ReceiptProofBudget {
        max_epochs: 0,
        max_records: 0,
        max_bytes: 0,
    };
    assert!(matches!(
        combiner.verified_batch_at(2, zero),
        Err(CombinerError::Ledger(
            fss_ledger::EpochLedgerError::ReceiptProofLimitExceeded { .. }
        ))
    ));
    assert!(combiner.verified_batch_at(0, zero)?.is_none());
    assert!(combiner.verified_batch_at(3, zero)?.is_none());
    assert_eq!(combiner.stats()?.proposals_committed, 0);
    Ok(())
}
