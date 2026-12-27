#![forbid(unsafe_code)]
//! Durable retries retain the exact original batch and never redispatch an unknown attempt.

use fss_core::EvidenceDeltaBatch;
use fss_ledger::ReceiptProofBudget;

use crate::control::ForwardBatchReceipt;
use crate::storage::forward_requests::ForwardRequestReservation;
use crate::storage_types::forward_payload_binding;

use super::*;

fn oracle(directory: &Directory, fixture: &Fixture) -> Test<MerkleEpochLedger> {
    Ok(MerkleEpochLedger::open(
        directory.0.join("ledger"),
        &fixture.manifest.site_id,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?)
}

fn prepare(
    fixture: &Fixture,
    oracle: &MerkleEpochLedger,
    label: &str,
    native_tombstone: bool,
    extra_child: Option<ContentDigest>,
) -> Test<EvidenceDeltaBatch> {
    let (family, bytes) = if native_tombstone {
        (
            "deletion_tombstone",
            ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
                target: DeletionTarget::FootageImport(ContentDigest::sha256(
                    b"unrelated forwarded retry target",
                )),
            })
            .encode_bytes()?,
        )
    } else {
        (
            "fixture_forward_retry",
            b"ordinary forwarded retry metadata".to_vec(),
        )
    };
    let digest = ContentDigest::sha256(&bytes);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &bytes,
            digest,
        )])?;
    Ok(oracle.prepare_batch(
        BatchId::parse(format!("batch:forward-retry:{label}"))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:forward-retry:{label}"),
            family: family.to_owned(),
            object_id: ObjectId::parse(format!("obj:forward-retry:{label}"))?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(1)),
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        std::iter::once(digest).chain(extra_child),
    )?)
}

fn reopen(fixture: Fixture) -> Test<Fixture> {
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    storage.shutdown_and_flush()?;
    let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
    Ok(Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    })
}

fn verify_receipt(
    storage: &StorageEngine,
    batch: &EvidenceDeltaBatch,
    receipt: ForwardBatchReceipt,
) -> Test {
    let published = storage
        .combiner
        .verified_batch_at(receipt.commit_sequence, ReceiptProofBudget::default())?
        .ok_or("forwarded receipt has no exact canonical batch")?;
    assert_eq!(published.batch, *batch);
    assert_eq!(published.proof.receipt.batch_digest, batch.batch_digest);
    assert_eq!(published.proof.receipt.history_root, receipt.history_root);
    assert_eq!(
        published.proof.receipt.anchor.state_root,
        receipt.state_root
    );
    Ok(())
}

fn publish_live(fixture: &mut Fixture) -> Test {
    let before = fixture.storage.projection().head_anchor();
    let retained = fixture.stage()?;
    let rows = events(&fixture.outcome)?;
    let receipts = fixture.storage.commit_event_hypotheses_with_privacy(
        &rows,
        &fixture.bindings,
        &retained,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        fixture.storage.projection().head_anchor().commit_sequence,
        before.commit_sequence + 1
    );
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_event(&rows[0].0.event_id)
            .is_some()
    );
    Ok(())
}

#[test]
fn rejected_forwarding_retries_same_bytes_after_reopen_and_missing_child_repair() -> Test {
    let fixture = Fixture::new("forward-retry-reopen")?;
    let preparation = Directory::new("forward-retry-reopen-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let missing_bytes = b"original child retained only after proven refusal";
    let missing = ContentDigest::sha256(missing_bytes);
    let batch = prepare(&fixture, &oracle, "missing-child", true, Some(missing))?;
    let body = encode_batch(&batch)?;
    let key = ContentDigest::sha256(b"forward-retry-reopen-key");
    let request = ContentDigest::sha256(b"forward-retry-reopen-request");
    let before = fixture.storage.projection().head_anchor();
    assert!(fixture.storage.pack_store.lookup(&missing)?.is_none());
    let error = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)
        .err()
        .ok_or("missing original child was accepted")?;
    assert!(
        matches!(error, DaemonError::ForwardBatchNotAppended { ref source }
        if matches!(source.as_ref(), DaemonError::Combiner(error)
            if error.is_definitely_not_appended()))
    );
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        fixture
            .storage
            .combiner
            .receipt_for_exact_batch(&batch, ReceiptProofBudget::default())?
            .is_none()
    );

    // Retry permission is for these exact bytes, not for any new request using the key.
    let mut changed = batch.clone();
    changed.batch_id = BatchId::parse("batch:forward-retry:changed-body")?;
    changed.batch_digest = changed.computed_digest();
    let changed_body = encode_batch(&changed)?;
    let conflict = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &changed_body)
        .err()
        .ok_or("rejected key accepted substituted batch bytes")?;
    assert_eq!(conflict.error_id(), "ERR-IDEMPOTENCY-CONFLICT-001");

    let mut fixture = reopen(fixture)?;
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_RAW_PAYLOAD,
            0,
            missing_bytes,
            missing,
        )])?;
    let receipt = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)?;
    assert!(!receipt.replayed);
    let expected = oracle.append_batch(batch.clone())?;
    assert_eq!(receipt.commit_sequence, expected.sequence);
    assert_eq!(receipt.history_root, expected.history_root);
    assert_eq!(receipt.state_root, expected.anchor.state_root);
    assert_eq!(receipt.commit_sequence, before.commit_sequence + 1);
    verify_receipt(&fixture.storage, &batch, receipt)?;
    let committed = fixture.storage.projection().head_anchor();
    let replay = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)?;
    assert_eq!(
        replay,
        ForwardBatchReceipt {
            replayed: true,
            ..receipt
        }
    );
    assert_eq!(fixture.storage.projection().head_anchor(), committed);
    assert!(deletion_authority_verified(&fixture.storage)?);
    let conflict = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &changed_body)
        .err()
        .ok_or("completed key accepted substituted batch bytes")?;
    assert_eq!(conflict.error_id(), "ERR-IDEMPOTENCY-CONFLICT-001");
    assert_eq!(fixture.storage.projection().head_anchor(), committed);

    publish_live(&mut fixture)?;
    let live_head = fixture.storage.projection().head_anchor();
    let historical = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)?;
    assert_eq!(
        historical,
        ForwardBatchReceipt {
            replayed: true,
            ..receipt
        }
    );
    assert_eq!(fixture.storage.projection().head_anchor(), live_head);
    Ok(())
}

#[test]
fn quota_refusal_retries_same_noncontrol_batch_after_capacity_recovers() -> Test {
    let fixture = Fixture::new("forward-retry-quota")?;
    let preparation = Directory::new("forward-retry-quota-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let batch = prepare(&fixture, &oracle, "quota", false, None)?;
    let body = encode_batch(&batch)?;
    let key = ContentDigest::sha256(b"forward-retry-quota-key");
    let request = ContentDigest::sha256(b"forward-retry-quota-request");
    fixture.storage.quota_pinned.store(true, Ordering::Release);
    fixture.storage.pinned_bytes.store(37, Ordering::Release);
    let before = fixture.storage.projection().head_anchor();
    let error = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)
        .err()
        .ok_or("noncontrol batch bypassed pinned quota")?;
    assert!(
        matches!(error, DaemonError::ForwardBatchNotAppended { ref source }
        if matches!(source.as_ref(), DaemonError::StorageQuotaPinned { pinned_bytes: 37, .. }))
    );
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    fixture.storage.quota_pinned.store(false, Ordering::Release);
    fixture.storage.pinned_bytes.store(0, Ordering::Release);
    let receipt = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)?;
    assert!(!receipt.replayed);
    let expected = oracle.append_batch(batch.clone())?;
    assert_eq!(receipt.commit_sequence, expected.sequence);
    assert_eq!(receipt.history_root, expected.history_root);
    assert_eq!(receipt.state_root, expected.anchor.state_root);
    verify_receipt(&fixture.storage, &batch, receipt)?;
    let after = fixture.storage.projection().head_anchor();
    assert_eq!(after.commit_sequence, before.commit_sequence + 1);
    let replay = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)?;
    assert_eq!(
        replay,
        ForwardBatchReceipt {
            replayed: true,
            ..receipt
        }
    );
    assert_eq!(fixture.storage.projection().head_anchor(), after);
    Ok(())
}

#[test]
fn fresh_forwarding_key_reconciles_a_batch_already_committed_under_another_key() -> Test {
    let fixture = Fixture::new("forward-retry-other-key")?;
    let preparation = Directory::new("forward-retry-other-key-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let batch = prepare(&fixture, &oracle, "other-key", true, None)?;
    let body = encode_batch(&batch)?;
    let first_key = ContentDigest::sha256(b"forward-retry-first-key");
    let second_key = ContentDigest::sha256(b"forward-retry-second-key");
    let request = ContentDigest::sha256(b"forward-retry-other-key-request");
    let receipt = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(first_key, request, &body)?;
    assert!(!receipt.replayed);
    let expected = oracle.append_batch(batch.clone())?;
    assert_eq!(receipt.commit_sequence, expected.sequence);
    assert_eq!(receipt.history_root, expected.history_root);
    assert_eq!(receipt.state_root, expected.anchor.state_root);
    let head = fixture.storage.projection().head_anchor();
    let reconciled = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(second_key, request, &body)?;
    assert_eq!(
        reconciled,
        ForwardBatchReceipt {
            replayed: true,
            ..receipt
        }
    );
    assert_eq!(fixture.storage.projection().head_anchor(), head);
    assert!(deletion_authority_verified(&fixture.storage)?);
    verify_receipt(&fixture.storage, &batch, reconciled)?;
    let replay = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(second_key, request, &body)?;
    assert_eq!(replay, reconciled);
    assert_eq!(fixture.storage.projection().head_anchor(), head);
    Ok(())
}

#[test]
fn unknown_pending_forwarding_attempt_never_redispatches_even_after_reopen() -> Test {
    let fixture = Fixture::new("forward-retry-pending")?;
    let preparation = Directory::new("forward-retry-pending-oracle")?;
    let oracle = oracle(&preparation, &fixture)?;
    let batch = prepare(&fixture, &oracle, "pending", true, None)?;
    let body = encode_batch(&batch)?;
    let key = ContentDigest::sha256(b"forward-retry-pending-key");
    let request = ContentDigest::sha256(b"forward-retry-pending-request");
    let binding = forward_payload_binding(request, &body)?;
    {
        let ForwardRequestReservation::Fresh(_claim) =
            fixture.storage.forward_requests.reserve(key, binding)?
        else {
            return Err("first forwarding reservation was not fresh".into());
        };
    }
    // Losing the attempt owner supplies no terminal evidence. All source bytes are present,
    // so an accidental redispatch would succeed and visibly advance the canonical head.
    let before = fixture.storage.projection().head_anchor();
    let error = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)
        .err()
        .ok_or("unknown pending attempt redispatched")?;
    assert_eq!(error.error_id(), "ERR-OP-RECONCILIATION-REQUIRED-001");
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    let fixture = reopen(fixture)?;
    let error = fixture
        .storage
        .forward_writer()
        .forward_delta_batch_idempotent(key, request, &body)
        .err()
        .ok_or("cold unknown pending attempt redispatched")?;
    assert_eq!(error.error_id(), "ERR-OP-RECONCILIATION-REQUIRED-001");
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        fixture
            .storage
            .combiner
            .receipt_for_exact_batch(&batch, ReceiptProofBudget::default())?
            .is_none()
    );
    Ok(())
}
