#![forbid(unsafe_code)]
//! Live compatibility requires retained evidence and never reads denied objects.

use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};

use fss_core::effect::{EffectAuthority, EffectIntent, EffectJournal, EffectState};
use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, IdempotencyKey, ObjectId, ObligationId,
    OperationId, Plane, TimestampNs,
};
use fss_object::ObjectManifest;
use fss_projection_store::{
    CoverageStatus, DeletionTarget, DeletionTombstonePayload, FAMILY_ALERT_EFFECT_OUTCOME,
    FAMILY_COVERAGE_WITNESS, FAMILY_DELETION_TOMBSTONE, InMemoryPayloadResolver,
};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn delta(family: &str, payload_digest: ContentDigest) -> TestResult<EvidenceDelta> {
    Ok(EvidenceDelta {
        delta_id: "delta:verified-migration-projection".to_owned(),
        family: family.to_owned(),
        object_id: ObjectId::parse("object:verified-migration-projection")?,
        prior_generation: None,
        new_generation: 1,
        validity: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
        plane: Plane::Authority,
        payload_digest,
        witness_digest: None,
        operation_id: None,
    })
}

fn retain_alert_manifest(
    native: &InMemoryPayloadResolver,
    metadata: Vec<u8>,
) -> TestResult<(ContentDigest, u64)> {
    let metadata_len = metadata.len() as u64;
    let metadata_digest = native.insert(metadata)?;
    let manifest = ObjectManifest::new("alert-effect-outcome", [], Some(metadata_digest))?;
    let bytes = manifest.canonical_bytes();
    let total_len = metadata_len + bytes.len() as u64;
    Ok((native.insert(bytes)?, total_len))
}

#[test]
fn live_effect_replay_requires_a_complete_matching_receipt() -> TestResult {
    let native = InMemoryPayloadResolver::new();
    let resolver = MigrationPayloadResolver::for_verified_replay(&native, BTreeSet::new());
    let operation_id = OperationId::parse("operation:retained-alert")?;
    let obligation_id = ObligationId::parse("obligation:retained-alert")?;
    let mut effect = delta(
        FAMILY_ALERT_EFFECT_OUTCOME,
        ContentDigest::sha256(b"missing receipt"),
    )?;
    effect.operation_id = Some(operation_id.clone());
    assert!(matches!(
        resolver.resolve_record_for_delta(&effect),
        Err(ProjectionError::InvalidPayload { .. })
    ));

    let intent = EffectIntent::new(
        operation_id.clone(),
        IdempotencyKey::parse("idempotency:retained-alert")?,
        "alert.dispatch",
        ContentDigest::sha256(b"request"),
        ContentDigest::sha256(b"precondition"),
    )?;
    let authority = EffectAuthority::new("principal:operator", "cap:alert:dispatch", Some(1))?;
    let mut journal = EffectJournal::new();
    let receipt = journal.prepare_with_authority(
        intent,
        obligation_id.clone(),
        "delivery_proved",
        authority,
        TimestampNs(10),
    )?;
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_alert_outcome.v1");
    receipt.encode_canonical(&mut encoder);
    obligation_id.encode_canonical(&mut encoder);
    let metadata = encoder.finish();
    let (root, total_bytes) = retain_alert_manifest(&native, metadata.clone())?;
    effect.payload_digest = root;
    let (payload, payload_bytes) = resolver
        .resolve_record_for_delta(&effect)?
        .ok_or("retained effect did not project")?;
    let ProjectionRecordPayload::EffectOutcome(outcome) = payload else {
        return Err("expected effect outcome".into());
    };
    assert_eq!(outcome.operation_id, operation_id);
    assert_eq!(outcome.obligation_id, Some(obligation_id));
    assert_eq!(outcome.effect_state, EffectState::Prepared);
    assert_eq!(payload_bytes, total_bytes);

    effect.operation_id = Some(OperationId::parse("operation:another-alert")?);
    assert!(resolver.resolve_record_for_delta(&effect).is_err());
    effect.operation_id = Some(operation_id);
    let mut trailing = metadata;
    trailing.push(0);
    effect.payload_digest = retain_alert_manifest(&native, trailing)?.0;
    assert!(resolver.resolve_record_for_delta(&effect).is_err());

    let missing = ObjectManifest::new(
        "alert-effect-outcome",
        [],
        Some(ContentDigest::sha256(b"absent metadata child")),
    )?;
    effect.payload_digest = native.insert(missing.canonical_bytes())?;
    assert!(resolver.resolve_record_for_delta(&effect).is_err());
    Ok(())
}

#[test]
fn live_raw_deletion_requires_outer_proof_while_native_payloads_remain_supported() -> TestResult {
    let native = InMemoryPayloadResolver::new();
    let raw_digest = native.insert(b"legacy deletion metadata is not proof".to_vec())?;
    let mut tombstone = delta(FAMILY_DELETION_TOMBSTONE, raw_digest)?;
    let resolver = MigrationPayloadResolver::for_verified_replay(&native, BTreeSet::new());
    assert!(matches!(
        resolver.resolve_record_for_delta(&tombstone),
        Err(ProjectionError::InvalidPayload { .. })
    ));
    let payload = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::Object(tombstone.object_id.clone()),
    });
    let (native_digest, native_bytes) = native.insert_payload(&payload)?;
    tombstone.payload_digest = native_digest;
    assert_eq!(
        resolver.resolve_record_for_delta(&tombstone)?,
        Some((payload, native_bytes.len() as u64))
    );
    Ok(())
}

struct DeniedReadResolver {
    reads: AtomicUsize,
}

impl PayloadResolver for DeniedReadResolver {
    fn resolve(&self, _digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Err(ProjectionError::InvalidPayload {
            family: FAMILY_COVERAGE_WITNESS.to_owned(),
            detail: "unexpected denied object read".to_owned(),
        })
    }
}

#[test]
fn live_deleted_coverage_is_unavailable_without_reading_the_denied_root() -> TestResult {
    let denied = ContentDigest::sha256(b"deleted legacy coverage");
    let native = DeniedReadResolver {
        reads: AtomicUsize::new(0),
    };
    let resolver = MigrationPayloadResolver::for_verified_replay(&native, BTreeSet::from([denied]));
    let coverage = delta(FAMILY_COVERAGE_WITNESS, denied)?;
    let (payload, bytes) = resolver
        .resolve_record_for_delta(&coverage)?
        .ok_or("missing unavailable-coverage placeholder")?;
    let ProjectionRecordPayload::CoverageWitness(witness) = payload else {
        return Err("expected coverage witness".into());
    };
    assert_eq!(witness.status, CoverageStatus::NotObservable);
    assert_eq!(witness.active_gaps, 1);
    assert_eq!(bytes, 0);
    assert_eq!(native.reads.load(Ordering::SeqCst), 0);
    Ok(())
}

struct SubstitutedPayloadResolver;

impl PayloadResolver for SubstitutedPayloadResolver {
    fn resolve(&self, _digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        Ok(Some(b"substituted bytes".to_vec()))
    }
}

#[test]
fn live_legacy_reads_recheck_original_object_hashes() -> TestResult {
    let native = SubstitutedPayloadResolver;
    let resolver = MigrationPayloadResolver::for_verified_replay(&native, BTreeSet::new());
    let expected = ContentDigest::sha256(b"original bytes");
    let effect = delta(FAMILY_ALERT_EFFECT_OUTCOME, expected)?;
    assert!(matches!(
        resolver.resolve_record_for_delta(&effect),
        Err(ProjectionError::PayloadDigestMismatch { expected: digest, .. }) if digest == expected
    ));
    Ok(())
}
