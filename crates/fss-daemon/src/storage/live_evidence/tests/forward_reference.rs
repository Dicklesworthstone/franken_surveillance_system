#![forbid(unsafe_code)]
//! Live forwarding of real reference deletion authority through the native exact-batch sink.

use fss_core::{CanonicalEncode, EvidenceDeltaBatch};
use fss_ledger::ReceiptProofBudget;
use fss_object::ObjectManifest;
use fss_projection_store::{CanonicalBatchSource, EvidenceHoldPayload, FAMILY_EVIDENCE_HOLD};
use fss_publication::{
    ROOT_REACHABILITY_FAMILY, ROOT_RETRACTION_FAMILY, SlotName, root_reachability_object_id,
};
use fss_reference::deletion::{
    DeletableObject, DeletionCompletion, DeletionIndex, DeletionPlan, DeletionScope,
    ObjectTombstone, RootRetraction, Unattributed,
};
use fss_reference::reference_deployment::{
    FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD, FAMILY_DELETION_TOMBSTONE,
};

use super::*;

const HOLD: &str = "hold:forward-reference-control";
const SLOT: &str = "forward-reference-source";

struct Controls {
    plan: DeletionPlan,
    digest: ContentDigest,
    target: ObjectId,
    root_object: ObjectId,
    root: ContentDigest,
}

fn oracle(directory: &Directory, fixture: &Fixture) -> Test<MerkleEpochLedger> {
    Ok(MerkleEpochLedger::open(
        directory.0.join("ledger"),
        &fixture.manifest.site_id,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?)
}

fn forward(fixture: &Fixture, oracle: &mut MerkleEpochLedger, batch: &EvidenceDeltaBatch) -> Test {
    let (sequence, history_root, state_root) = fixture
        .storage
        .forward_writer()
        .forward_delta_batch(&encode_batch(batch)?)?;
    let receipt = oracle.append_batch(batch.clone())?;
    assert_eq!(sequence, receipt.sequence);
    assert_eq!(history_root, receipt.history_root);
    assert_eq!(state_root, receipt.anchor.state_root);
    let published = fixture
        .storage
        .combiner
        .verified_batch_at(sequence, ReceiptProofBudget::default())?
        .ok_or("forwarded batch has no exact canonical proof")?;
    assert_eq!(published.batch, *batch);
    assert_eq!(published.proof.receipt.batch_digest, receipt.batch_digest);
    assert_eq!(published.proof.receipt.history_root, receipt.history_root);
    assert_eq!(published.anchor.history_root, history_root);
    assert_eq!(published.anchor.authority_root, state_root);
    assert!(deletion_authority_verified(&fixture.storage)?);
    Ok(())
}

fn setup(
    fixture: &Fixture,
    oracle: &mut MerkleEpochLedger,
    deleted: ContentDigest,
) -> Test<Controls> {
    let deleted_bytes = fixture
        .storage
        .pack_store
        .lookup(&deleted)?
        .ok_or("deletion target was not retained")?
        .len;
    let target = ObjectId::parse("obj:forward-reference-hold")?;
    let slot = SlotName::parse(SLOT)?;
    let root_object = root_reachability_object_id(&slot)?;
    let manifest = ObjectManifest::new("fixture:reference-source", [], Some(deleted))?;
    let root_bytes = manifest.canonical_bytes();
    let hold_bytes = ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
        hold_id: HOLD.to_owned(),
        scope: "fixture:reference-source".to_owned(),
        target_digest: deleted,
        // A released hold remains a projected row until its obsolete metadata is retracted.
        active: false,
    })
    .encode_bytes()?;
    let hold_digest = ContentDigest::sha256(&hold_bytes);
    fixture.storage.pack_store.append_batch(&[
        PackObjectInput::with_digest(PACK_KIND_METADATA, 0, &root_bytes, manifest.root()),
        PackObjectInput::with_digest(PACK_KIND_METADATA, 0, &hold_bytes, hold_digest),
    ])?;
    let validity = CaptureInterval::point(TimestampNs(1));
    let predecessor = oracle.prepare_batch(
        BatchId::parse("batch:forward-reference-predecessor")?,
        vec![
            EvidenceDelta {
                delta_id: "delta:forward-reference-hold".to_owned(),
                family: FAMILY_EVIDENCE_HOLD.to_owned(),
                object_id: target.clone(),
                prior_generation: None,
                new_generation: 1,
                validity,
                plane: Plane::Authority,
                payload_digest: hold_digest,
                witness_digest: None,
                operation_id: None,
            },
            EvidenceDelta {
                delta_id: format!("delta:local-root:{SLOT}"),
                family: ROOT_REACHABILITY_FAMILY.to_owned(),
                object_id: root_object.clone(),
                prior_generation: None,
                new_generation: 1,
                validity,
                plane: Plane::Authority,
                payload_digest: manifest.root(),
                witness_digest: None,
                operation_id: None,
            },
        ],
        [deleted, hold_digest, manifest.root()],
    )?;
    forward(fixture, oracle, &predecessor)?;
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_some()
    );
    let import = ContentDigest::sha256(b"forward reference import");
    let plan = DeletionPlan {
        site_lineage: fixture.manifest.site_id.clone(),
        scope: DeletionScope::Import(import),
        imports: vec![import],
        basis_anchor: oracle.head_anchor().clone(),
        effect_journal_root: ContentDigest::sha256(b"empty-effects"),
        validity,
        scanned_objects: 3,
        scanned_bytes: deleted_bytes + root_bytes.len() as u64 + hold_bytes.len() as u64,
        units: Vec::new(),
        deletable: vec![DeletableObject {
            digest: deleted,
            bytes: deleted_bytes,
        }],
        retained: Vec::new(),
        tombstones: vec![ObjectTombstone {
            object_id: target.as_str().to_owned(),
            prior_generation: 1,
            plane: Plane::Authority,
            validity,
        }],
        retractions: vec![RootRetraction {
            slot: SLOT.to_owned(),
            root: manifest.root(),
            prior_generation: Some(1),
            validity,
        }],
        events: Vec::new(),
        blockers: Vec::new(),
        unknown_copies: Vec::new(),
        unattributed: Unattributed::default(),
    };
    let bytes = plan.canonical_bytes()?;
    let digest = plan.digest()?;
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &bytes,
            digest,
        )])?;
    Ok(Controls {
        plan,
        digest,
        target,
        root_object,
        root: manifest.root(),
    })
}

fn header(oracle: &MerkleEpochLedger, controls: &Controls) -> Test<EvidenceDeltaBatch> {
    Ok(oracle.prepare_batch(
        BatchId::parse(DeletionPlan::record_batch_id(controls.digest))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:deletion:{}", controls.digest.to_text()),
            family: FAMILY_DELETION_RECORD.to_owned(),
            object_id: ObjectId::parse(controls.plan.record_object_id_of(controls.digest))?,
            prior_generation: None,
            new_generation: 1,
            validity: controls.plan.validity,
            plane: Plane::Authority,
            payload_digest: controls.digest,
            witness_digest: None,
            operation_id: None,
        }],
        [controls.digest],
    )?)
}

fn transitions(controls: &Controls) -> [EvidenceDelta; 2] {
    [
        EvidenceDelta {
            delta_id: format!("delta:deletion-tombstone:{}", controls.target),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: controls.target.clone(),
            prior_generation: Some(1),
            new_generation: 2,
            validity: controls.plan.validity,
            plane: Plane::Authority,
            payload_digest: controls.digest,
            witness_digest: None,
            operation_id: None,
        },
        EvidenceDelta {
            delta_id: format!("delta:local-root-retraction:{SLOT}"),
            family: ROOT_RETRACTION_FAMILY.to_owned(),
            object_id: controls.root_object.clone(),
            prior_generation: Some(1),
            new_generation: 2,
            validity: controls.plan.validity,
            plane: Plane::Authority,
            payload_digest: controls.digest,
            witness_digest: Some(controls.root),
            operation_id: None,
        },
    ]
}

fn finish(fixture: &Fixture, oracle: &mut MerkleEpochLedger, controls: &Controls) -> Test {
    finish_from(fixture, oracle, controls, 1)
}

fn finish_from(
    fixture: &Fixture,
    oracle: &mut MerkleEpochLedger,
    controls: &Controls,
    first_pending_part: usize,
) -> Test {
    if !(1..=3).contains(&first_pending_part) {
        return Err("invalid pending reference part ordinal".into());
    }
    for (ordinal, delta) in transitions(controls)
        .into_iter()
        .enumerate()
        .skip(first_pending_part - 1)
    {
        let batch = oracle.prepare_batch(
            BatchId::parse(format!(
                "{}:part:{:010}",
                DeletionPlan::record_batch_id(controls.digest),
                ordinal + 1,
            ))?,
            vec![delta],
            [controls.digest],
        )?;
        forward(fixture, oracle, &batch)?;
        assert!(
            fixture
                .storage
                .projection()
                .snapshot_latest()
                .get_hold(HOLD)
                .is_none()
        );
        let original = fixture
            .storage
            .combiner
            .verified_batch_at(
                batch.new_anchor.commit_sequence,
                ReceiptProofBudget::default(),
            )?
            .ok_or("transition lost its canonical proof")?;
        let revision = original
            .current_revisions
            .get(&batch.deltas[0].object_id)
            .ok_or("transition lost its current revision")?;
        assert_eq!(revision.generation, 2);
        assert_eq!(revision.family, batch.deltas[0].family);
        assert_eq!(revision.payload_digest, controls.digest);
    }
    let completion = DeletionCompletion::of(&controls.plan)?.canonical_bytes()?;
    let digest = ContentDigest::sha256(&completion);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &completion,
            digest,
        )])?;
    let batch = oracle.prepare_batch(
        BatchId::parse(DeletionPlan::completion_batch_id(controls.digest))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:deletion-complete:{}", controls.digest.to_text()),
            family: FAMILY_DELETION_COMPLETION.to_owned(),
            object_id: ObjectId::parse(controls.plan.record_object_id_of(controls.digest))?,
            prior_generation: Some(1),
            new_generation: 2,
            validity: controls.plan.validity,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: Some(controls.digest),
            operation_id: None,
        }],
        [controls.digest, digest],
    )?;
    forward(fixture, oracle, &batch)?;
    let history = oracle.read_batches_range(1, oracle.head_anchor().commit_sequence)?;
    let index = DeletionIndex::from_batches::<Box<dyn std::error::Error>>(&history, |digest| {
        fixture
            .storage
            .pack_store
            .read_verified(&digest)
            .map_err(|_| fss_reference::deletion::DeletionError::RecordMismatch.into())
    })?;
    assert!(
        index
            .plan(controls.digest)
            .ok_or("completed deletion missing")?
            .is_complete()
    );
    Ok(())
}

#[test]
fn live_reference_parts_complete_under_pinned_quota_and_recover_exact_history() -> Test {
    let mut fixture = Fixture::new("forward-reference-quota")?;
    let preparation = Directory::new("forward-reference-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let bytes = b"unrelated retained source";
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
    let before = fixture.storage.projection().head_anchor();
    fixture.storage.quota_pinned.store(true, Ordering::Release);
    fixture.storage.pinned_bytes.store(123, Ordering::Release);
    let ordinary = EvidenceDelta {
        delta_id: "delta:ordinary-under-pressure".to_owned(),
        family: "fixture_ordinary_metadata".to_owned(),
        object_id: ObjectId::parse("obj:ordinary-under-pressure")?,
        prior_generation: None,
        new_generation: 1,
        validity: controls.plan.validity,
        plane: Plane::Authority,
        payload_digest: controls.root,
        witness_digest: None,
        operation_id: None,
    };
    let plain = oracle.prepare_batch(
        BatchId::parse("batch:ordinary-under-pressure")?,
        vec![ordinary.clone()],
        [controls.root],
    )?;
    assert!(matches!(
        fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&plain)?),
        Err(DaemonError::StorageQuotaPinned { .. })
    ));
    let mixed = oracle.prepare_batch(
        offered.batch_id.clone(),
        vec![offered.deltas[0].clone(), ordinary],
        [controls.digest, controls.root],
    )?;
    assert!(
        fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&mixed)?)
            .is_err()
    );
    assert_eq!(fixture.storage.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );

    forward(&fixture, &mut oracle, &offered)?;
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_some()
    );
    assert!(
        !fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    // Header denial precedes transition application and physical retention reclamation.
    assert_eq!(
        fixture.storage.pack_store.read_verified(&deleted)?,
        bytes.to_vec()
    );
    finish(&fixture, &mut oracle, &controls)?;
    assert!(fixture.storage.is_quota_pinned());
    fixture.storage.quota_pinned.store(false, Ordering::Release);
    fixture.storage.pinned_bytes.store(0, Ordering::Release);
    {
        let retained = fixture.stage()?;
        let rows = events(&fixture.outcome)?;
        fixture.storage.commit_event_hypotheses_with_privacy(
            &rows,
            &fixture.bindings,
            &retained,
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        )?;
    }
    let expected_head = fixture.storage.projection().head_anchor();
    let original_batches = oracle.read_batches_range(1, oracle.head_anchor().commit_sequence)?;
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert_eq!(reopened.projection().head_anchor(), expected_head);
    assert!(deletion_authority_verified(&reopened)?);
    assert!(
        !reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    assert!(
        reopened
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_none()
    );
    for original in original_batches {
        let actual = reopened
            .combiner
            .verified_batch_at(
                original.new_anchor.commit_sequence,
                ReceiptProofBudget::default(),
            )?
            .ok_or("reopen lost a forwarded canonical batch")?;
        assert_eq!(actual.batch, original);
    }
    let retained = reopened.retain_perception_evidence(
        outcome.prepare_retained_evidence(&|| Ok(()))?,
        &bindings,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    drop(retained);
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn nonempty_live_reference_header_wins_staged_proof_race_and_stays_denied_after_completion() -> Test
{
    let mut fixture = Fixture::new("forward-reference-race")?;
    let retained = fixture.stage()?;
    let deleted = fixture.outcome.decisions[0]
        .retained_proof()
        .ok_or("staged proof missing")?
        .explanation_digest();
    let preparation = Directory::new("forward-reference-race-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let controls = setup(&fixture, &mut oracle, deleted)?;
    let offered = header(&oracle, &controls)?;
    forward(&fixture, &mut oracle, &offered)?;
    let head = fixture.storage.projection().head_anchor();
    let rows = events(&fixture.outcome)?;
    assert!(matches!(
        fixture.storage.commit_event_hypotheses_with_privacy(
            &rows,
            &fixture.bindings,
            &retained,
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        ),
        Err(DaemonError::Combiner(CombinerError::InvalidProposal(
            "live explanation cites committed reference deletion authority"
        )))
    ));
    assert_eq!(fixture.storage.projection().head_anchor(), head);
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_event(&rows[0].0.event_id)
            .is_none()
    );
    finish(&fixture, &mut oracle, &controls)?;
    drop(retained);
    assert!(fixture.stage().is_err());
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert!(deletion_authority_verified(&reopened)?);
    assert!(
        !reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    assert!(
        reopened
            .retain_perception_evidence(
                outcome.prepare_retained_evidence(&|| Ok(()))?,
                &bindings,
                regions.storage_pack_cx(),
                regions.region_tree(),
            )
            .is_err()
    );
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn graceful_restart_after_reference_tombstone_resumes_exact_pending_controls() -> Test {
    let fixture = Fixture::new("forward-reference-resume")?;
    let preparation = Directory::new("forward-reference-resume-oracle")?;
    let mut oracle = oracle(&preparation, &fixture)?;
    let bytes = b"unrelated source awaiting resumed reference deletion";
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
    forward(&fixture, &mut oracle, &offered)?;
    let [first_delta, pending_delta] = transitions(&controls);
    let first = oracle.prepare_batch(
        BatchId::parse(format!(
            "{}:part:0000000001",
            DeletionPlan::record_batch_id(controls.digest),
        ))?,
        vec![first_delta],
        [controls.digest],
    )?;
    forward(&fixture, &mut oracle, &first)?;
    let before = fixture.storage.projection().head_anchor();
    let expected_pending = oracle.prepare_batch(
        BatchId::parse(format!(
            "{}:part:0000000002",
            DeletionPlan::record_batch_id(controls.digest),
        ))?,
        vec![pending_delta],
        [controls.digest],
    )?;
    let prefix = oracle.read_batches_range(1, oracle.head_anchor().commit_sequence)?;
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    // Exercise a graceful owner restart of a valid incomplete authority prefix. No
    // simulated crash, torn append, physical unlink, or interrupted fsync is claimed.
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert_eq!(reopened.projection().head_anchor(), before);
    assert!(deletion_authority_verified(&reopened)?);
    {
        let authority = reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?;
        assert!(!authority.is_available(deleted));
        assert!(authority.is_available(ContentDigest::sha256(b"unrelated evidence")));
        assert_eq!(authority.usage().history_batches, 2);
    }
    assert!(
        reopened
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_none()
    );
    for original in prefix {
        let actual = reopened
            .combiner
            .verified_batch_at(
                original.new_anchor.commit_sequence,
                ReceiptProofBudget::default(),
            )?
            .ok_or("graceful restart lost an original deletion prefix batch")?;
        assert_eq!(actual.batch, original);
    }
    let fixture = Fixture {
        storage: reopened,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    };
    let retained = fixture.stage()?;
    drop(retained);
    // Resume part 2 and completion from the original sealed plan and unchanged live basis.
    finish_from(&fixture, &mut oracle, &controls, 2)?;
    let resumed = fixture
        .storage
        .combiner
        .verified_batch_at(
            expected_pending.new_anchor.commit_sequence,
            ReceiptProofBudget::default(),
        )?
        .ok_or("resumed root retraction has no canonical proof")?;
    assert_eq!(resumed.batch, expected_pending);
    assert_eq!(
        fixture.storage.projection().head_anchor().commit_sequence,
        before.commit_sequence + 2,
    );
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_hold(HOLD)
            .is_none()
    );
    assert!(
        !fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    fixture.storage.shutdown_and_flush()?;
    Ok(())
}

mod refusal;
