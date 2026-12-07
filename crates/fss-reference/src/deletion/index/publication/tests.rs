#![forbid(unsafe_code)]
//! Pure committed-transcript tests. The existing canonical deletion verifier is the oracle.

mod preparation;

use std::collections::BTreeMap;

use fss_core::{BatchId, CaptureInterval, LedgerAnchor, ObjectId, Plane, TimestampNs};
use fss_projection_store::{DeletionTarget, DeletionTombstonePayload};

use super::*;
use crate::deletion::{
    DeletableObject, DeletionCompletion, DeletionIndex, DeletionScope, ObjectTombstone,
    RetainedObject, RootRetraction, Unattributed,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    plan: DeletionPlan,
    batches: Vec<EvidenceDeltaBatch>,
    metadata: BTreeMap<ContentDigest, Vec<u8>>,
}

fn batch(
    id: &str,
    basis: &LedgerAnchor,
    mut deltas: Vec<EvidenceDelta>,
    mut children: Vec<ContentDigest>,
) -> Result<EvidenceDeltaBatch, DeletionError> {
    deltas.sort_by(|a, b| {
        (&a.family, &a.object_id, a.new_generation, &a.delta_id).cmp(&(
            &b.family,
            &b.object_id,
            b.new_generation,
            &b.delta_id,
        ))
    });
    children.sort_unstable();
    children.dedup();
    let mut next = basis.clone();
    next.commit_sequence += 1;
    next.state_root = ContentDigest::sha256(id.as_bytes());
    let mut batch = EvidenceDeltaBatch {
        batch_id: BatchId::parse(id)?,
        basis_anchor: basis.clone(),
        new_anchor: next,
        deltas,
        children,
        batch_digest: ContentDigest::sha256(b"pending"),
    };
    batch.batch_digest = batch.computed_digest();
    Ok(batch)
}

fn fixture() -> Result<Fixture, DeletionError> {
    let import = ContentDigest::sha256(b"import-identity");
    let validity = CaptureInterval::new(TimestampNs(10), TimestampNs(20))?;
    let mut deletable = vec![
        DeletableObject {
            digest: ContentDigest::sha256(b"chunk"),
            bytes: 5,
        },
        DeletableObject {
            digest: ContentDigest::sha256(b"logical-source"),
            bytes: 0,
        },
    ];
    deletable.sort_by_key(|object| object.digest);
    let plan = DeletionPlan {
        site_lineage: "site:publication-deletion".to_owned(),
        scope: DeletionScope::Import(import),
        imports: vec![import],
        basis_anchor: LedgerAnchor {
            site_lineage: "site:publication-deletion".to_owned(),
            ledger_epoch: 1,
            commit_sequence: 7,
            adapter_registry_epoch: 1,
            schema_epoch: 1,
            policy_epoch: 1,
            privacy_epoch: 1,
            state_root: ContentDigest::sha256(b"basis"),
        },
        effect_journal_root: ContentDigest::sha256(b"effects"),
        validity,
        scanned_objects: 4,
        scanned_bytes: 5,
        units: Vec::new(),
        deletable,
        retained: vec![RetainedObject {
            digest: ContentDigest::sha256(b"retained-shared-root"),
            reason: "shared_with_retained_authority".to_owned(),
        }],
        tombstones: vec![ObjectTombstone {
            object_id: "object:file-import:source".to_owned(),
            prior_generation: 1,
            plane: Plane::Authority,
            validity,
        }],
        retractions: vec![RootRetraction {
            slot: "source-slot".to_owned(),
            root: ContentDigest::sha256(b"retained-shared-root"),
            prior_generation: Some(1),
            validity,
        }],
        events: Vec::new(),
        blockers: Vec::new(),
        unknown_copies: Vec::new(),
        unattributed: Unattributed::default(),
    };
    let plan_bytes = plan.canonical_bytes()?;
    let digest = ContentDigest::sha256(&plan_bytes);
    let mut deltas = crate::deletion::commit::record_deltas(&plan, digest)?;
    let header = batch(
        &DeletionPlan::record_batch_id(digest),
        &plan.basis_anchor,
        vec![deltas.remove(0)],
        vec![digest],
    )?;
    // A verified unrelated epoch may sit between the deletion's own batches.
    let mut next_basis = header.new_anchor.clone();
    next_basis.commit_sequence += 4;
    next_basis.state_root = ContentDigest::sha256(b"unrelated-epochs");
    let transitions = batch(
        &format!("{}:part:0000000001", DeletionPlan::record_batch_id(digest)),
        &next_basis,
        deltas,
        vec![digest],
    )?;
    let completion_bytes = DeletionCompletion::of(&plan)?.canonical_bytes()?;
    let completion_digest = ContentDigest::sha256(&completion_bytes);
    let completion = batch(
        &DeletionPlan::completion_batch_id(digest),
        &transitions.new_anchor,
        vec![EvidenceDelta {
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
        }],
        vec![digest, completion_digest],
    )?;
    Ok(Fixture {
        plan,
        batches: vec![header, transitions, completion],
        metadata: BTreeMap::from([(digest, plan_bytes), (completion_digest, completion_bytes)]),
    })
}

impl Fixture {
    fn read(&self, digest: ContentDigest, maximum: usize) -> Result<Vec<u8>, DeletionError> {
        let bytes = self
            .metadata
            .get(&digest)
            .ok_or(DeletionError::RecordMismatch)?;
        if bytes.len() > maximum {
            return Err(DeletionError::Bound {
                limit: "test metadata read",
            });
        }
        Ok(bytes.clone())
    }

    fn observe(
        &self,
        owner: &mut ReferenceDeletionAuthority,
        batch: &EvidenceDeltaBatch,
    ) -> Result<(), DeletionError> {
        owner.observe_verified_batch(
            batch,
            |digest, maximum| self.read(digest, maximum),
            || Ok(()),
        )
    }
}

#[test]
fn every_valid_prefix_denies_exactly_the_existing_index_closure() -> TestResult {
    let fixture = fixture()?;
    let mut owner = ReferenceDeletionAuthority::default();
    for (at, batch) in fixture.batches.iter().enumerate() {
        fixture.observe(&mut owner, batch)?;
        let reference = DeletionIndex::from_batches(&fixture.batches[..=at], |digest| {
            fixture.read(digest, MAX_DELETION_RECORD_BYTES)
        })?;
        assert!(owner.is_verified());
        assert_eq!(owner.denied, reference.deleted_objects());
        assert!(!owner.is_available(ContentDigest::sha256(b"logical-source")));
        assert!(owner.is_available(ContentDigest::sha256(b"unrelated-evidence")));
        assert!(owner.is_available(fixture.plan.imports[0]));
        assert!(owner.is_available(fixture.plan.retained[0].digest));
        assert_eq!(
            reference.entries()[0].is_complete(),
            at + 1 == fixture.batches.len()
        );
    }
    let mut restarted = ReferenceDeletionAuthority::default();
    for batch in &fixture.batches {
        fixture.observe(&mut restarted, batch)?;
    }
    assert_eq!(owner.denied, restarted.denied);
    assert_eq!(owner.usage(), restarted.usage());
    Ok(())
}

#[test]
fn projection_bridge_requires_exact_committed_transition_and_retained_plan_bytes() -> TestResult {
    use crate::deletion::ReferenceDeletionPayloadResolver;
    use fss_projection_store::{InMemoryPayloadResolver, NoopPayloadResolver, PayloadResolver};

    let fixture = fixture()?;
    let transition = fixture.batches[1]
        .deltas
        .iter()
        .find(|delta| delta.family == FAMILY_DELETION_TOMBSTONE)
        .ok_or("missing tombstone transition")?;
    let native = InMemoryPayloadResolver::new();
    native.insert(fixture.read(transition.payload_digest, MAX_DELETION_RECORD_BYTES)?)?;
    let mut owner = ReferenceDeletionAuthority::default();
    fixture.observe(&mut owner, &fixture.batches[0])?;
    // A sealed plan can deny its closure before it authorizes projected successor rows.
    assert!(
        ReferenceDeletionPayloadResolver::from_authority(&native, &owner)
            .resolve_record_for_delta(transition)
            .is_err()
    );
    fixture.observe(&mut owner, &fixture.batches[1])?;
    let bridge = ReferenceDeletionPayloadResolver::from_authority(&native, &owner);
    let (payload, bytes) = bridge
        .resolve_record_for_delta(transition)?
        .ok_or("missing projected tombstone")?;
    assert_eq!(
        payload,
        ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
            target: DeletionTarget::Object(transition.object_id.clone()),
        })
    );
    assert!(bytes > 0);
    let mut altered = transition.clone();
    altered.new_generation += 1;
    assert!(bridge.resolve_record_for_delta(&altered).is_err());
    assert!(
        ReferenceDeletionPayloadResolver::from_authority(&NoopPayloadResolver, &owner)
            .resolve_record_for_delta(transition)
            .is_err()
    );
    owner.invalidate();
    assert!(
        ReferenceDeletionPayloadResolver::from_authority(&native, &owner)
            .resolve_record_for_delta(transition)
            .is_err()
    );
    Ok(())
}

#[test]
fn completed_deletion_cannot_be_erased_by_replacing_its_current_alias() -> TestResult {
    let fixture = fixture()?;
    let mut owner = ReferenceDeletionAuthority::default();
    for batch in &fixture.batches {
        fixture.observe(&mut owner, batch)?;
    }
    let mut alias = fixture.batches[2].deltas[0].clone();
    alias.family = "ordinary_metadata".to_owned();
    alias.prior_generation = Some(2);
    alias.new_generation = 3;
    alias.payload_digest = ContentDigest::sha256(b"new alias");
    let alias = batch(
        "batch:unrelated-alias",
        &fixture.batches[2].new_anchor,
        vec![alias],
        vec![],
    )?;
    let prior_usage = owner.usage();
    owner.observe_verified_batch::<DeletionError>(&alias, |_, _| unreachable_read(), || Ok(()))?;
    assert_eq!(owner.usage(), prior_usage);
    assert!(!owner.is_available(ContentDigest::sha256(b"logical-source")));
    assert!(owner.is_available(ContentDigest::sha256(b"other")));
    Ok(())
}

fn unreachable_read() -> Result<Vec<u8>, DeletionError> {
    Err(DeletionError::Incomplete {
        detail: "an ordinary batch must perform no metadata read".to_owned(),
    })
}

#[test]
fn orphan_reserved_unknown_and_reordered_authority_latch_global_refusal() -> TestResult {
    let fixture = fixture()?;
    let mut unknown = fixture.batches[0].clone();
    unknown.deltas[0].family = "deletion_future_record".to_owned();
    unknown.batch_digest = unknown.computed_digest();
    let reserved = batch(
        "batch:deletion:reserved",
        &fixture.plan.basis_anchor,
        vec![],
        vec![],
    )?;
    let mut orphan = fixture.batches[1].clone();
    orphan.batch_id = BatchId::parse("batch:unrelated-orphan-retraction")?;
    orphan.batch_digest = orphan.computed_digest();
    for invalid in [
        fixture.batches[1].clone(),
        fixture.batches[2].clone(),
        unknown,
        reserved,
        orphan,
    ] {
        let mut owner = ReferenceDeletionAuthority::default();
        assert!(fixture.observe(&mut owner, &invalid).is_err());
        assert!(!owner.is_verified());
        assert!(!owner.is_available(ContentDigest::sha256(b"unrelated")));
        assert!(fixture.observe(&mut owner, &fixture.batches[0]).is_err());
    }
    let mut owner = ReferenceDeletionAuthority::default();
    fixture.observe(&mut owner, &fixture.batches[0])?;
    assert!(fixture.observe(&mut owner, &fixture.batches[2]).is_err());
    assert!(!owner.is_verified());
    Ok(())
}

#[test]
fn missing_corrupt_and_oversized_payloads_never_become_absent_deletions() -> TestResult {
    let fixture = fixture()?;
    for mode in 0..3 {
        let mut owner = ReferenceDeletionAuthority::new(DeletionPublicationLimits {
            max_record_bytes: 16 * 1024,
            ..DeletionPublicationLimits::default()
        });
        let result: Result<(), DeletionError> = owner.observe_verified_batch(
            &fixture.batches[0],
            |digest, maximum| match mode {
                0 => Err(DeletionError::RecordMismatch),
                1 => {
                    let mut bytes = fixture.read(digest, maximum)?;
                    bytes[0] ^= 1;
                    Ok(bytes)
                }
                _ => Ok(vec![0; maximum + 1]),
            },
            || Ok(()),
        );
        assert!(result.is_err());
        assert!(!owner.is_available(ContentDigest::sha256(b"other")));
        assert!(fixture.observe(&mut owner, &fixture.batches[0]).is_err());
    }
    Ok(())
}

#[test]
fn each_resource_dimension_refuses_and_cannot_refill_after_failure() -> TestResult {
    let fixture = fixture()?;
    let mut variants = Vec::new();
    for dimension in 0..8 {
        let mut limits = DeletionPublicationLimits::default();
        match dimension {
            0 => limits.max_history_batches = 0,
            1 => limits.max_history_entries = 0,
            2 => limits.max_history_bytes = 1,
            3 => limits.max_record_bytes = 1,
            4 => limits.max_record_reads = 0,
            5 => limits.max_total_record_bytes = 0,
            6 => limits.max_plan_entries = 0,
            _ => limits.max_denied_objects = 0,
        }
        variants.push(limits);
    }
    for limits in variants {
        let mut owner = ReferenceDeletionAuthority::new(limits);
        assert!(fixture.observe(&mut owner, &fixture.batches[0]).is_err());
        let refused_usage = owner.usage();
        assert!(fixture.observe(&mut owner, &fixture.batches[0]).is_err());
        assert_eq!(owner.usage(), refused_usage);
        assert!(!owner.is_verified());
    }
    let mut owner = ReferenceDeletionAuthority::new(DeletionPublicationLimits {
        max_history_batches: 1,
        ..DeletionPublicationLimits::default()
    });
    fixture.observe(&mut owner, &fixture.batches[0])?;
    assert!(fixture.observe(&mut owner, &fixture.batches[1]).is_err());
    assert_eq!(
        owner.failure(),
        Some(DeletionPublicationFailure::Limit(
            "deletion history batches"
        ))
    );
    Ok(())
}

#[test]
fn cancellation_at_every_reached_checkpoint_preserves_its_error_and_latches() -> TestResult {
    let fixture = fixture()?;
    let calls = Cell::new(0_usize);
    let mut baseline = ReferenceDeletionAuthority::default();
    baseline.observe_verified_batch(
        &fixture.batches[0],
        |digest, max| fixture.read(digest, max),
        || {
            calls.set(calls.get() + 1);
            Ok(())
        },
    )?;
    for cancel_at in 0..calls.get() {
        let mut owner = ReferenceDeletionAuthority::default();
        let mut position = 0;
        let result = owner.observe_verified_batch(
            &fixture.batches[0],
            |digest, max| fixture.read(digest, max),
            || {
                let cancel = position == cancel_at;
                position += 1;
                if cancel {
                    Err(DeletionError::Cancelled {
                        stage: "publication-test",
                    })
                } else {
                    Ok(())
                }
            },
        );
        assert!(matches!(
            result,
            Err(DeletionError::Cancelled {
                stage: "publication-test"
            })
        ));
        assert_eq!(
            owner.failure(),
            Some(DeletionPublicationFailure::Checkpoint)
        );
        assert!(!owner.is_available(ContentDigest::sha256(b"unrelated")));
    }
    Ok(())
}

#[test]
fn exact_native_fspp_tombstones_remain_with_the_native_semantic_owner() -> TestResult {
    let fixture = fixture()?;
    let payload = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::FootageImport(ContentDigest::sha256(b"native-import")),
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&payload);
    let delta = EvidenceDelta {
        delta_id: "delta:native-retention:1".to_owned(),
        family: FAMILY_DELETION_TOMBSTONE.to_owned(),
        object_id: ObjectId::parse("obj:footage:gop:native")?,
        prior_generation: Some(1),
        new_generation: 2,
        validity: fixture.plan.validity,
        plane: Plane::Authority,
        payload_digest: digest,
        witness_digest: None,
        operation_id: None,
    };
    let native = batch(
        "batch:native-retention:1",
        &fixture.plan.basis_anchor,
        vec![delta.clone()],
        vec![digest],
    )?;
    let mut owner = ReferenceDeletionAuthority::new(DeletionPublicationLimits {
        max_history_batches: 0,
        ..DeletionPublicationLimits::default()
    });
    owner.observe_verified_batch::<DeletionError>(
        &native,
        |requested, max| {
            assert_eq!(requested, digest);
            assert!(payload.len() <= max);
            Ok(payload.clone())
        },
        || Ok(()),
    )?;
    assert!(owner.is_verified());
    assert_eq!(owner.usage().history_batches, 0);
    assert_eq!(owner.usage().record_reads, 1);
    let reserved = batch(
        "batch:deletion:disguised-native",
        &fixture.plan.basis_anchor,
        vec![delta],
        vec![digest],
    )?;
    let mut owner = ReferenceDeletionAuthority::default();
    assert!(
        owner
            .observe_verified_batch::<DeletionError>(
                &reserved,
                |_, _| Ok(payload.clone()),
                || Ok(())
            )
            .is_err()
    );
    assert!(!owner.is_verified());
    Ok(())
}

#[test]
fn indeterminate_append_and_cross_site_or_duplicate_candidates_require_recovery() -> TestResult {
    let fixture = fixture()?;
    let mut owner = ReferenceDeletionAuthority::default();
    owner.invalidate();
    assert_eq!(
        owner.failure(),
        Some(DeletionPublicationFailure::IndeterminateAppend)
    );
    assert!(fixture.observe(&mut owner, &fixture.batches[0]).is_err());
    for duplicate in [false, true] {
        let mut owner = ReferenceDeletionAuthority::default();
        fixture.observe(&mut owner, &fixture.batches[0])?;
        let mut next = fixture.batches[usize::from(!duplicate)].clone();
        if !duplicate {
            next.basis_anchor.site_lineage = "site:other".to_owned();
            next.new_anchor.site_lineage = "site:other".to_owned();
            next.batch_digest = next.computed_digest();
        }
        assert!(fixture.observe(&mut owner, &next).is_err());
        let first_failure = owner.failure();
        owner.invalidate();
        assert_eq!(owner.failure(), first_failure);
    }
    Ok(())
}
