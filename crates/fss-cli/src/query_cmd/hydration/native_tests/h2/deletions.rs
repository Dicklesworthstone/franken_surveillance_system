#![forbid(unsafe_code)]
//! Mixed deletion owners must preserve unrelated native hydration and exact denials.

use fss_reference::deletion::{
    DeletableObject, DeletionCompletion, DeletionPlan, DeletionScope, ObjectTombstone, Unattributed,
};
use fss_reference::reference_deployment::{FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD};

use super::*;

fn reference_plan(
    fixture: &H2Fixture,
    deleted: ContentDigest,
    complete: bool,
) -> Test<ContentDigest> {
    let object = ObjectId::parse("obj:obsolete-reference-source")?;
    fixture.source.append(
        object.clone(),
        "fixture_reference_source",
        ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
            target: DeletionTarget::Object(ObjectId::parse("obj:unrelated-placeholder")?),
        }),
        None,
        &[],
    )?;
    let packs = PackStore::open(&fixture.source.root, PackConfig::default())?;
    let mut ledger = MerkleEpochLedger::open(
        fixture.source.root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let import = ContentDigest::sha256(b"unrelated reference import identity");
    let validity = fixture.source.import.capture_interval;
    let plan = DeletionPlan {
        site_lineage: SITE.to_owned(),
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
    let bytes = plan.canonical_bytes()?;
    let digest = plan.digest()?;
    packs.append_batch(&[PackObjectInput::with_digest(
        PACK_KIND_METADATA,
        0,
        &bytes,
        digest,
    )])?;
    let record = EvidenceDelta {
        delta_id: format!("delta:deletion:{}", digest.to_text()),
        family: FAMILY_DELETION_RECORD.to_owned(),
        object_id: ObjectId::parse(plan.record_object_id_of(digest))?,
        prior_generation: None,
        new_generation: 1,
        validity,
        plane: Plane::Authority,
        payload_digest: digest,
        witness_digest: None,
        operation_id: None,
    };
    let batch = ledger.prepare_batch(
        BatchId::parse(DeletionPlan::record_batch_id(digest))?,
        vec![record],
        [digest],
    )?;
    ledger.append_batch(batch)?;
    if complete {
        let transition = EvidenceDelta {
            delta_id: format!("delta:deletion-tombstone:{object}"),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: object,
            prior_generation: Some(1),
            new_generation: 2,
            validity,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(format!(
                "{}:part:0000000001",
                DeletionPlan::record_batch_id(digest)
            ))?,
            vec![transition],
            [digest],
        )?;
        ledger.append_batch(batch)?;
        let completion = DeletionCompletion::of(&plan)?.canonical_bytes()?;
        let completion_digest = ContentDigest::sha256(&completion);
        packs.append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &completion,
            completion_digest,
        )])?;
        let delta = EvidenceDelta {
            delta_id: format!("delta:deletion-complete:{}", digest.to_text()),
            family: FAMILY_DELETION_COMPLETION.to_owned(),
            object_id: ObjectId::parse(plan.record_object_id_of(digest))?,
            prior_generation: Some(1),
            new_generation: 2,
            validity,
            plane: Plane::Authority,
            payload_digest: completion_digest,
            witness_digest: Some(digest),
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(DeletionPlan::completion_batch_id(digest))?,
            vec![delta],
            [digest, completion_digest],
        )?;
        ledger.append_batch(batch)?;
    }
    Ok(digest)
}

fn unrelated_native_tombstone(fixture: &H2Fixture) -> Test {
    fixture.source.delete(
        DeletionTarget::FootageImport(ContentDigest::sha256(b"unrelated retired native footage")),
        "unrelated-mixed-history",
    )
}

#[test]
fn mixed_deletion_history_preserves_unrelated_native_h2_and_h3() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    unrelated_native_tombstone(&fixture)?;
    reference_plan(
        &fixture,
        ContentDigest::sha256(b"unrelated deleted source"),
        true,
    )?;
    // Ordinary event queries use the projection bridge before H2/H3. Its derived cache
    // may be rebuilt here; freeze the file inventory afterward to check read-only hydration.
    let bridge =
        fss_reference::agent_orient::projection_bridge::ProjectionBridge::open_or_catch_up(
            &fixture.source.root,
            &fss_reference::agent_orient::OrientLimits::default(),
        )?;
    assert_eq!(bridge.site_lineage(), SITE);
    drop(bridge);
    let before = files(&fixture.source.root)?;
    let first = hydrate_h2(&fixture.request()?, &|| false)?;
    let reopened = hydrate_h2(&fixture.request()?, &|| false)?;
    assert_eq!(first, reopened);
    assert_eq!(first.payload_schema(), NATIVE_H2_PAYLOAD_SCHEMA);
    assert_eq!(
        first
            .native_explanation
            .as_ref()
            .ok_or("native explanation")?
            .source
            .producer_revision,
        fixture.event.revision_digest()
    );
    assert_eq!(
        hydrate_h3(&fixture.source.request(vec![0])?, &|| false)?
            .frames
            .len(),
        1
    );
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn mixed_deletion_history_denies_reference_dependencies_before_completion() -> Test {
    for target in ["proof", "logical-frame"] {
        let fixture = H2Fixture::new(false, true)?;
        unrelated_native_tombstone(&fixture)?;
        let deleted = if target == "proof" {
            fixture.artifacts.explanation_digest()
        } else {
            fixture.source.encoded_digest
        };
        reference_plan(&fixture, deleted, false)?;
        let request = fixture.request()?;
        let cx = build_readonly_cx(
            &request.root,
            &request.principal,
            &request.capabilities.granted_capabilities,
        )?;
        let owner = open_readonly_source(&request.root, &cx, &|| false)?;
        let entry = owner
            .snapshot()
            .deletions
            .object(deleted)
            .ok_or("missing logical denial")?;
        assert!(!entry.is_complete());
        let before = files(&fixture.source.root)?;
        assert!(hydrate_h2(&request, &|| false).is_err(), "{target}");
        if target == "logical-frame" {
            assert!(hydrate_h3(&fixture.source.request(vec![0])?, &|| false).is_err());
        }
        assert_eq!(files(&fixture.source.root)?, before);
    }
    Ok(())
}

#[test]
fn mixed_deletion_history_preserves_native_event_and_footage_retractions() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    reference_plan(
        &fixture,
        ContentDigest::sha256(b"unrelated reference deletion"),
        true,
    )?;
    fixture.source.delete(
        DeletionTarget::Event(fixture.event.event_id.clone()),
        "event",
    )?;
    fixture.source.delete(
        DeletionTarget::FootageImport(fixture.source.import.import_id),
        "footage",
    )?;
    let before = files(&fixture.source.root)?;
    assert!(hydrate_h2(&fixture.request()?, &|| false).is_err());
    assert!(hydrate_h3(&fixture.source.request(vec![0])?, &|| false).is_err());
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn mixed_deletion_history_revalidates_incomplete_plan_custody_before_release() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    unrelated_native_tombstone(&fixture)?;
    let plan_digest = reference_plan(
        &fixture,
        ContentDigest::sha256(b"unrelated pending deletion"),
        false,
    )?;
    let request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let armed = AtomicBool::new(false);
    let changed = AtomicBool::new(false);
    let callback = || {
        if armed.swap(false, Ordering::SeqCst) {
            changed.store(
                fixture.source.corrupt(plan_digest).is_ok(),
                Ordering::SeqCst,
            );
        }
        false
    };
    let owner = open_readonly_source(&request.root, &cx, &callback)?;
    assert!(
        fss_reference::retained_source::native::event_explanation(
            &owner,
            &fixture.event.event_id,
            fixture.event.revision_digest(),
        )?
        .is_some()
    );
    armed.store(true, Ordering::SeqCst);
    assert!(owner.revalidate().is_err());
    assert!(changed.load(Ordering::SeqCst));
    Ok(())
}
