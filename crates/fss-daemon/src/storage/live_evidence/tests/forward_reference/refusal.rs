#![forbid(unsafe_code)]
//! Refused exact deletion candidates cannot poison the committed publication owner.

use super::*;

fn publish_unrelated(fixture: &mut Fixture) -> Test {
    let before = fixture.storage.projection().head_anchor();
    let retained = fixture.stage()?;
    let rows = events(&fixture.outcome)?;
    fixture.storage.commit_event_hypotheses_with_privacy(
        &rows,
        &fixture.bindings,
        &retained,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert_eq!(
        fixture.storage.projection().head_anchor().commit_sequence,
        before.commit_sequence + 1,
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

fn rejected_before_append(
    result: Result<(u64, ContentDigest, ContentDigest), DaemonError>,
) -> Test<CombinerError> {
    let error = result
        .err()
        .ok_or("invalid exact candidate was committed")?;
    let DaemonError::Combiner(error) = error else {
        return Err(format!("expected phase-proven combiner refusal: {error}").into());
    };
    assert!(error.is_definitely_not_appended(), "{error}");
    Ok(error)
}

#[test]
fn stale_valid_reference_header_preserves_authority_and_unrelated_live_publication() -> Test {
    let mut fixture = Fixture::new("reference-stale-refusal")?;
    let preparation = Directory::new("reference-stale-refusal-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let bytes = b"source named by an uncommitted stale plan";
    let deleted = ContentDigest::sha256(bytes);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_RAW_PAYLOAD,
            0,
            bytes,
            deleted,
        )])?;
    let controls = setup(&fixture, &mut oracle, deleted)?;
    let offered = header(&oracle, &controls)?;
    // Another genuine canonical write wins before this exact successor is submitted.
    let newer = oracle.prepare_batch(
        BatchId::parse("batch:before-stale-reference-header")?,
        vec![EvidenceDelta {
            delta_id: "delta:before-stale-reference-header".to_owned(),
            family: "fixture_unrelated_metadata".to_owned(),
            object_id: ObjectId::parse("obj:before-stale-reference-header")?,
            prior_generation: None,
            new_generation: 1,
            validity: controls.plan.validity,
            plane: Plane::Authority,
            payload_digest: controls.root,
            witness_digest: None,
            operation_id: None,
        }],
        [controls.root],
    )?;
    forward(&fixture, &mut oracle, &newer)?;
    let custody_before = fixture.storage.source_custody
        .sample(fixture.storage.pack_store.deletion_snapshot())
        .ok_or("reference fixture custody unavailable")?;
    let before = fixture.storage.projection().head_anchor();
    let error = rejected_before_append(
        fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&offered)?),
    )?;
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::Projection(_))
    ));
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(!custody_before.is_current(), "attempted canonical append revokes old work");
    assert!(fixture.storage.source_custody
        .sample(fixture.storage.pack_store.deletion_snapshot()).is_some(),
        "phase-certified refusal permits a newly proved source");
    assert!(
        fixture
            .storage
            .combiner
            .receipt_for_exact_batch(&offered, ReceiptProofBudget::default())?
            .is_none()
    );
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_some()
    );
    publish_unrelated(&mut fixture)?;
    Ok(())
}

#[test]
fn missing_reference_retraction_witness_preserves_committed_prefix_and_live_publication() -> Test {
    let mut fixture = Fixture::new("reference-witness-refusal")?;
    let preparation = Directory::new("reference-witness-refusal-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let bytes = b"source denied by an incomplete verified deletion";
    let deleted = ContentDigest::sha256(bytes);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_RAW_PAYLOAD,
            0,
            bytes,
            deleted,
        )])?;
    let controls = setup(&fixture, &mut oracle, deleted)?;
    let header = header(&oracle, &controls)?;
    forward(&fixture, &mut oracle, &header)?;
    let transitions = transitions(&controls);
    let first = oracle.prepare_batch(
        BatchId::parse(format!(
            "{}:part:0000000001",
            DeletionPlan::record_batch_id(controls.digest),
        ))?,
        vec![transitions[0].clone()],
        [controls.digest],
    )?;
    forward(&fixture, &mut oracle, &first)?;
    let offered = oracle.prepare_batch(
        BatchId::parse(format!(
            "{}:part:0000000002",
            DeletionPlan::record_batch_id(controls.digest),
        ))?,
        vec![transitions[1].clone()],
        [controls.digest],
    )?;
    // The canonical proof still has its original plan metadata. Only its independently
    // checked original witness is now unavailable in native physical custody.
    erase_digest(&fixture.storage, controls.root)?;
    assert!(
        fixture
            .storage
            .pack_store
            .read_verified(&controls.root)
            .is_err()
    );
    let before = fixture.storage.projection().head_anchor();
    let error = rejected_before_append(
        fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&offered)?),
    )?;
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::Pack(_))
    ));
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        !fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_none()
    );
    publish_unrelated(&mut fixture)?;
    Ok(())
}

#[test]
fn native_tombstone_missing_child_does_not_poison_reference_publication_owner() -> Test {
    let mut fixture = Fixture::new("native-child-refusal")?;
    let preparation = Directory::new("native-child-refusal-oracle")?;
    let oracle = oracle(&preparation, &fixture)?;
    let bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::FootageImport(ContentDigest::sha256(b"unrelated native import")),
    })
    .encode_bytes()?;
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
    let offered = oracle.prepare_batch(
        BatchId::parse("batch:native-tombstone-missing-child")?,
        vec![EvidenceDelta {
            delta_id: "delta:native-tombstone-missing-child".to_owned(),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: ObjectId::parse("obj:native-tombstone-missing-child")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(1)),
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest, ContentDigest::sha256(b"unretained native child")],
    )?;
    let before = fixture.storage.projection().head_anchor();
    let error = rejected_before_append(
        fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&offered)?),
    )?;
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::Pack(_))
    ));
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    publish_unrelated(&mut fixture)?;
    Ok(())
}
