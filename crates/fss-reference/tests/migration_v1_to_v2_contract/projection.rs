#![forbid(unsafe_code)]
//! Exact migrated deltas retain original identities while later deltas stay native.

use std::collections::BTreeSet;

use fss_core::ObjectId;
use fss_object::ObjectManifest;
use fss_projection_store::{
    FAMILY_EVENT_REVISION, InMemoryPayloadResolver, PayloadResolver, ProjectionRecordPayload,
};
use fss_reference::migration::{VerifiedMigrationBasis, VerifiedMigrationPayloadResolver};

use super::*;

#[test]
fn migrated_projection_compatibility_is_scoped_to_the_exact_retained_delta() -> TestResult {
    let ws = TempWorkspace::new("projection-migration-scope")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-projection-scope");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let basis = VerifiedMigrationBasis::verify_batches(
        &inspected.genesis_anchor,
        &inspected.batches,
        &receipt,
        &|| false,
    )?;
    let event_delta = inspected
        .batches
        .iter()
        .flat_map(|batch| &batch.deltas)
        .find(|delta| delta.family == FAMILY_EVENT_REVISION)
        .ok_or("missing event revision delta")?;
    let objects = fixture.v1_root.join("objects");
    let root_bytes = fss_publication::read_verified(&objects, event_delta.payload_digest, 4 << 20)?;
    let manifest = ObjectManifest::from_canonical_bytes(&root_bytes)?;
    let metadata_digest = manifest
        .metadata_digest()
        .or_else(|| manifest.children().first().copied())
        .ok_or("event manifest has no metadata")?;
    let metadata_bytes = fss_publication::read_verified(&objects, metadata_digest, 4 << 20)?;
    let expected_bytes = (root_bytes.len() + metadata_bytes.len()) as u64;
    let native = InMemoryPayloadResolver::new();
    assert_eq!(
        native.insert(root_bytes.clone())?,
        event_delta.payload_digest
    );
    assert_eq!(native.insert(metadata_bytes)?, metadata_digest);
    let resolver = VerifiedMigrationPayloadResolver::new(&native, Some(&basis), BTreeSet::new());
    assert_eq!(
        resolver.resolve(&event_delta.payload_digest)?,
        Some(root_bytes)
    );
    let (payload, bytes) = resolver
        .resolve_record_for_delta(event_delta)?
        .ok_or("witnessed event did not project")?;
    let ProjectionRecordPayload::EventRevision(event) = &payload else {
        return Err("expected projected event revision".into());
    };
    assert_eq!(event.event_id, fixture.event_id);
    assert_eq!(event.event_root, event_delta.payload_digest);
    assert_eq!(bytes, expected_bytes);
    let unwitnessed = VerifiedMigrationPayloadResolver::new(&native, None, BTreeSet::new());
    assert!(unwitnessed.resolve_record_for_delta(event_delta).is_err());

    let mut relabelled = event_delta.clone();
    relabelled.object_id = ObjectId::parse("object:event:transplanted")?;
    assert!(!basis.admits_delta(&relabelled));
    assert!(resolver.resolve_record_for_delta(&relabelled).is_err());
    let mut later = event_delta.clone();
    later.prior_generation = Some(later.new_generation);
    later.new_generation += 1;
    assert!(!basis.admits_delta(&later));
    assert!(resolver.resolve_record_for_delta(&later).is_err());

    // A later native generation still uses its own immutable FSPP identity.
    let (native_digest, native_bytes) = native.insert_payload(&payload)?;
    later.payload_digest = native_digest;
    assert_eq!(
        resolver.resolve_record_for_delta(&later)?,
        Some((payload, native_bytes.len() as u64))
    );

    // A retained witness cannot mask a missing event root without verified deletion.
    let witness = event_delta.witness_digest.ok_or("event has no witness")?;
    let witness_only = InMemoryPayloadResolver::new();
    let witness_bytes = fss_publication::read_verified(&objects, witness, 4 << 20)?;
    let witness_len = witness_bytes.len() as u64;
    assert_eq!(witness_only.insert(witness_bytes)?, witness);
    let absent =
        VerifiedMigrationPayloadResolver::new(&witness_only, Some(&basis), BTreeSet::new());
    assert!(absent.resolve_record_for_delta(event_delta)?.is_none());
    let deleted = VerifiedMigrationPayloadResolver::new(
        &witness_only,
        Some(&basis),
        BTreeSet::from([event_delta.payload_digest]),
    );
    let (deleted_payload, bytes) = deleted
        .resolve_record_for_delta(event_delta)?
        .ok_or("deleted event witness did not project")?;
    let ProjectionRecordPayload::EventRevision(deleted_event) = deleted_payload else {
        return Err("expected deleted event's retained revision".into());
    };
    assert_eq!(deleted_event.event_root, event_delta.payload_digest);
    assert_eq!(deleted_event.event_id, fixture.event_id);
    assert_eq!(bytes, witness_len);
    Ok(())
}
