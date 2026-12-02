#![forbid(unsafe_code)]
//! Restart recovery translates exact completed reference-plan transitions before live writes.

use fss_reference::deletion::{
    DeletableObject, DeletionCompletion, DeletionPlan, DeletionScope, ObjectTombstone, Unattributed,
};
use fss_reference::reference_deployment::{
    FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD, FAMILY_DELETION_TOMBSTONE,
};

use super::*;

#[test]
fn restart_after_full_reference_deletion_replays_projection_and_publishes_unrelated_live_event()
-> Test {
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = Fixture::new("full-reference-recovery")?;
    storage.shutdown_and_flush()?;
    let deleted = ContentDigest::sha256(b"already removed unrelated reference source");
    {
        // Existing offline deletion authority is imported while the daemon is closed. This
        // test does not claim that the live forwarding sink can publish new plan transitions.
        let packs = PackStore::open(&directory.0, fss_pack::PackConfig::default())?;
        let mut ledger = MerkleEpochLedger::open(
            directory.0.join("ledger"),
            &manifest.site_id,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let object = ObjectId::parse("obj:obsolete-reference-metadata")?;
        let metadata = b"retained reference authority metadata";
        let metadata_digest = ContentDigest::sha256(metadata);
        packs.append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            metadata,
            metadata_digest,
        )])?;
        let validity = CaptureInterval::point(TimestampNs(1));
        let predecessor = EvidenceDelta {
            delta_id: "delta:obsolete-reference-metadata".to_owned(),
            family: "fixture_reference_metadata".to_owned(),
            object_id: object.clone(),
            prior_generation: None,
            new_generation: 1,
            validity,
            plane: Plane::Authority,
            payload_digest: metadata_digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse("batch:obsolete-reference-metadata")?,
            vec![predecessor],
            [metadata_digest],
        )?;
        ledger.append_batch(batch)?;
        let import = ContentDigest::sha256(b"unrelated reference import");
        let plan = DeletionPlan {
            site_lineage: manifest.site_id.clone(),
            scope: DeletionScope::Import(import),
            imports: vec![import],
            basis_anchor: ledger.head_anchor().clone(),
            effect_journal_root: ContentDigest::sha256(b"empty-effects"),
            validity,
            scanned_objects: 1,
            scanned_bytes: 1,
            units: Vec::new(),
            deletable: vec![DeletableObject {
                digest: deleted,
                bytes: 1,
            }],
            retained: Vec::new(),
            tombstones: vec![ObjectTombstone {
                object_id: object.as_str().to_owned(),
                prior_generation: 1,
                plane: Plane::Authority,
                validity,
            }],
            retractions: Vec::new(),
            events: Vec::new(),
            blockers: Vec::new(),
            unknown_copies: Vec::new(),
            unattributed: Unattributed::default(),
        };
        let plan_bytes = plan.canonical_bytes()?;
        let plan_digest = plan.digest()?;
        let completion_bytes = DeletionCompletion::of(&plan)?.canonical_bytes()?;
        let completion_digest = ContentDigest::sha256(&completion_bytes);
        packs.append_batch(&[
            PackObjectInput::with_digest(PACK_KIND_METADATA, 0, &plan_bytes, plan_digest),
            PackObjectInput::with_digest(
                PACK_KIND_METADATA,
                0,
                &completion_bytes,
                completion_digest,
            ),
        ])?;
        let header = EvidenceDelta {
            delta_id: format!("delta:deletion:{}", plan_digest.to_text()),
            family: FAMILY_DELETION_RECORD.to_owned(),
            object_id: ObjectId::parse(plan.record_object_id_of(plan_digest))?,
            prior_generation: None,
            new_generation: 1,
            validity,
            plane: Plane::Authority,
            payload_digest: plan_digest,
            witness_digest: None,
            operation_id: None,
        };
        let transition = EvidenceDelta {
            delta_id: format!("delta:deletion-tombstone:{object}"),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: object,
            prior_generation: Some(1),
            new_generation: 2,
            validity,
            plane: Plane::Authority,
            payload_digest: plan_digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(DeletionPlan::record_batch_id(plan_digest))?,
            vec![header, transition],
            [plan_digest],
        )?;
        ledger.append_batch(batch)?;
        let completion = EvidenceDelta {
            delta_id: format!("delta:deletion-complete:{}", plan_digest.to_text()),
            family: FAMILY_DELETION_COMPLETION.to_owned(),
            object_id: ObjectId::parse(plan.record_object_id_of(plan_digest))?,
            prior_generation: Some(1),
            new_generation: 2,
            validity,
            plane: Plane::Authority,
            payload_digest: completion_digest,
            witness_digest: Some(plan_digest),
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(DeletionPlan::completion_batch_id(plan_digest))?,
            vec![completion],
            [plan_digest, completion_digest],
        )?;
        ledger.append_batch(batch)?;
    }
    let mut reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert!(deletion_authority_verified(&reopened)?);
    assert!(
        !reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    let retained = reopened.retain_perception_evidence(
        outcome.prepare_retained_evidence(&|| Ok(()))?,
        &bindings,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    let rows = events(&outcome)?;
    let receipts = reopened.commit_event_hypotheses_with_privacy(
        &rows,
        &bindings,
        &retained,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(receipts.len(), 1);
    assert!(
        reopened
            .projection()
            .snapshot_latest()
            .get_event(&rows[0].0.event_id)
            .is_some()
    );
    drop(retained);
    reopened.shutdown_and_flush()?;
    Ok(())
}
