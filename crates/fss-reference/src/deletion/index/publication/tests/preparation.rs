#![forbid(unsafe_code)]
//! Prospective proofs never change committed admission without the exact success receipt.

use fss_projection_store::{
    CoalescedCommitReceipt, InMemoryPayloadResolver, NoopPayloadResolver, PayloadResolver,
};

use super::*;
use crate::deletion::ReferenceDeletionPayloadResolver;

fn receipt(batch: &EvidenceDeltaBatch) -> CoalescedCommitReceipt {
    CoalescedCommitReceipt {
        commit_sequence: batch.new_anchor.commit_sequence,
        batch_id: batch.batch_id.clone(),
        authority_root: batch.new_anchor.state_root,
        history_root: ContentDigest::sha256(b"verified receipt history"),
        batch_digest: batch.batch_digest,
        coalesced_count: 1,
        fsyncs_executed: 1,
        checkpoint_failure: None,
        projection_snapshot_failure: None,
        proposal_position: 0,
    }
}

#[test]
fn preparation_rejection_preserves_committed_denial_and_allows_a_valid_retry() -> TestResult {
    let fixture = fixture()?;
    let mut owner = ReferenceDeletionAuthority::default();
    fixture.observe(&mut owner, &fixture.batches[0])?;
    let baseline = owner.usage();
    for case in ["malformed", "missing", "cancelled"] {
        let mut candidate = fixture.batches[1].clone();
        if case == "malformed" {
            candidate.deltas[0].new_generation += 1;
            candidate.batch_digest = candidate.computed_digest();
        }
        let error = owner
            .prepare_verified_batch(
                &candidate,
                |digest, maximum| {
                    if case == "missing" {
                        Err(DeletionError::RecordMismatch)
                    } else {
                        fixture.read(digest, maximum)
                    }
                },
                || {
                    if case == "cancelled" {
                        Err(DeletionError::Cancelled {
                            stage: "prepare-deletion-test",
                        })
                    } else {
                        Ok(())
                    }
                },
            )
            .err()
            .ok_or("invalid preparation was accepted")?;
        if case == "cancelled" {
            assert!(matches!(
                error,
                DeletionError::Cancelled {
                    stage: "prepare-deletion-test"
                }
            ));
        }
        assert!(owner.is_verified(), "{case}");
        assert!(owner.is_available(ContentDigest::sha256(b"unrelated")));
        assert!(!owner.is_available(fixture.plan.deletable[0].digest));
        assert_eq!(owner.usage(), baseline, "{case}");
    }
    let prepared = owner.prepare_verified_batch(
        &fixture.batches[1],
        |digest, maximum| fixture.read(digest, maximum),
        || Ok(()),
    )?;
    prepared.commit_after_success(&receipt(&fixture.batches[1]))?;
    assert_eq!(owner.usage().history_batches, 2);
    assert!(owner.is_verified());
    Ok(())
}

#[test]
fn exhausted_preparation_and_dropped_success_do_not_publish_denial() -> TestResult {
    let fixture = fixture()?;
    let header = &fixture.batches[0];
    let deleted = fixture.plan.deletable[0].digest;
    let mut bounded = ReferenceDeletionAuthority::new(DeletionPublicationLimits {
        max_history_batches: 0,
        ..DeletionPublicationLimits::default()
    });
    assert!(
        bounded
            .prepare_verified_batch(
                header,
                |digest, maximum| fixture.read(digest, maximum),
                || Ok(()),
            )
            .is_err()
    );
    assert!(bounded.is_verified());
    assert!(bounded.is_available(deleted));
    assert_eq!(bounded.usage(), DeletionPublicationUsage::default());

    let mut owner = ReferenceDeletionAuthority::default();
    let prepared = owner.prepare_verified_batch(
        header,
        |digest, maximum| fixture.read(digest, maximum),
        || Ok(()),
    )?;
    assert!(prepared.matches_batch(header));
    assert!(prepared.is_reference_control());
    let mut other = header.clone();
    other.deltas[0].object_id = ObjectId::parse("object:another-candidate")?;
    // Retaining the old claimed digest cannot make a different envelope the prepared batch.
    assert!(!prepared.matches_batch(&other));
    drop(prepared);
    assert!(owner.is_verified());
    assert!(owner.is_available(deleted));
    assert_eq!(owner.usage(), DeletionPublicationUsage::default());

    owner
        .prepare_verified_batch(
            header,
            |digest, maximum| fixture.read(digest, maximum),
            || Ok(()),
        )?
        .commit_after_success(&receipt(header))?;
    assert!(!owner.is_available(deleted));
    assert!(owner.is_available(ContentDigest::sha256(b"unrelated")));
    Ok(())
}

#[test]
fn prepared_projection_maps_only_transitions_in_its_exact_candidate() -> TestResult {
    let fixture = fixture()?;
    let transition = fixture.batches[1]
        .deltas
        .iter()
        .find(|delta| delta.family == FAMILY_DELETION_TOMBSTONE)
        .ok_or("missing reference transition")?;
    let native = InMemoryPayloadResolver::new();
    native.insert(fixture.read(transition.payload_digest, MAX_DELETION_RECORD_BYTES)?)?;
    let mut owner = ReferenceDeletionAuthority::default();
    let prepared = owner.prepare_verified_batch(
        &fixture.batches[0],
        |digest, maximum| fixture.read(digest, maximum),
        || Ok(()),
    )?;
    assert!(
        ReferenceDeletionPayloadResolver::from_prepared(&native, &prepared)
            .resolve_record_for_delta(transition)
            .is_err(),
        "a header's planned but absent transition is not a projection preflight"
    );
    assert!(
        ReferenceDeletionPayloadResolver::from_prepared(&NoopPayloadResolver, &prepared)
            .resolve_record_for_delta(transition)
            .is_err(),
        "an absent successor cannot use the native missing-payload fallback"
    );
    prepared.commit_after_success(&receipt(&fixture.batches[0]))?;

    let prepared = owner.prepare_verified_batch(
        &fixture.batches[1],
        |digest, maximum| fixture.read(digest, maximum),
        || Ok(()),
    )?;
    let resolver = ReferenceDeletionPayloadResolver::from_prepared(&native, &prepared);
    let (payload, length) = resolver
        .resolve_record_for_delta(transition)?
        .ok_or("prepared transition did not resolve")?;
    assert_eq!(
        payload,
        ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
            target: DeletionTarget::Object(transition.object_id.clone()),
        })
    );
    assert!(length > 0);
    let mut altered = transition.clone();
    altered.new_generation += 1;
    assert!(resolver.resolve_record_for_delta(&altered).is_err());
    assert!(
        ReferenceDeletionPayloadResolver::from_prepared(&NoopPayloadResolver, &prepared)
            .resolve_record_for_delta(transition)
            .is_err(),
        "prospective proof does not substitute for retained plan bytes"
    );
    drop(prepared);
    assert_eq!(owner.usage().history_batches, 1);
    assert!(
        ReferenceDeletionPayloadResolver::from_authority(&native, &owner)
            .resolve_record_for_delta(transition)
            .is_err(),
        "dropped preflight cannot authorize a committed projection row"
    );
    Ok(())
}

#[test]
fn exact_success_advances_each_prefix_and_matches_committed_replay() -> TestResult {
    let fixture = fixture()?;
    let mut prepared_owner = ReferenceDeletionAuthority::default();
    let mut replayed = ReferenceDeletionAuthority::default();
    for candidate in &fixture.batches {
        let prepared = prepared_owner.prepare_verified_batch(
            candidate,
            |digest, maximum| fixture.read(digest, maximum),
            || Ok(()),
        )?;
        assert!(prepared.is_reference_control());
        prepared.commit_after_success(&receipt(candidate))?;
        fixture.observe(&mut replayed, candidate)?;
        assert_eq!(prepared_owner.history, replayed.history);
        assert_eq!(prepared_owner.denied, replayed.denied);
        assert_eq!(prepared_owner.usage(), replayed.usage());
    }
    assert!(prepared_owner.is_verified());
    Ok(())
}

#[test]
fn mismatched_receipts_and_uncertain_append_latch_without_publishing_prospective_state() -> TestResult {
    let fixture = fixture()?;
    let header = &fixture.batches[0];
    for mismatch in ["id", "digest", "sequence", "root", "uncertain"] {
        let mut owner = ReferenceDeletionAuthority::default();
        let prepared = owner.prepare_verified_batch(
            header,
            |digest, maximum| fixture.read(digest, maximum),
            || Ok(()),
        )?;
        if mismatch == "uncertain" {
            prepared.invalidate_after_uncertain_append();
        } else {
            let mut wrong = receipt(header);
            match mismatch {
                "id" => wrong.batch_id = BatchId::parse("batch:wrong-receipt")?,
                "digest" => wrong.batch_digest = ContentDigest::sha256(b"wrong-digest"),
                "sequence" => wrong.commit_sequence += 1,
                _ => wrong.authority_root = ContentDigest::sha256(b"wrong-root"),
            }
            assert!(prepared.commit_after_success(&wrong).is_err());
        }
        assert_eq!(
            owner.failure(),
            Some(DeletionPublicationFailure::IndeterminateAppend),
            "{mismatch}"
        );
        assert!(!owner.is_available(ContentDigest::sha256(b"unrelated")));
        assert_eq!(owner.usage(), DeletionPublicationUsage::default());
        assert!(owner.history.is_empty());
        assert!(
            owner
                .prepare_verified_batch(
                    header,
                    |digest, maximum| fixture.read(digest, maximum),
                    || Ok(()),
                )
                .is_err(),
            "a new preparation cannot clear an uncertain append"
        );
    }
    Ok(())
}

#[test]
fn ordinary_and_native_candidates_do_not_acquire_reference_projection_authority() -> TestResult {
    let fixture = fixture()?;
    let mut owner = ReferenceDeletionAuthority::default();
    fixture.observe(&mut owner, &fixture.batches[0])?;
    let before = owner.usage();
    let mut delta = fixture.batches[0].deltas[0].clone();
    delta.delta_id = "delta:ordinary".to_owned();
    delta.family = "ordinary_metadata".to_owned();
    delta.object_id = ObjectId::parse("object:ordinary-preparation")?;
    let ordinary = batch(
        "batch:ordinary",
        &fixture.batches[0].new_anchor,
        vec![delta.clone()],
        vec![delta.payload_digest],
    )?;
    let prepared = owner.prepare_verified_batch::<DeletionError>(
        &ordinary,
        |_, _| panic!("ordinary preparation must not hydrate deletion metadata"),
        || panic!("ordinary preparation must not reconstruct deletion authority"),
    )?;
    assert!(!prepared.is_reference_control());
    prepared.commit_after_success(&receipt(&ordinary))?;
    assert_eq!(owner.usage(), before);

    let bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::FootageImport(ContentDigest::sha256(b"native import")),
    })
    .encode_bytes()?;
    let native = InMemoryPayloadResolver::new();
    let digest = native.insert(bytes.clone())?;
    delta.delta_id = "delta:native-retention".to_owned();
    delta.family = FAMILY_DELETION_TOMBSTONE.to_owned();
    delta.object_id = ObjectId::parse("object:native-preparation")?;
    delta.payload_digest = digest;
    let candidate = batch(
        "batch:native-retention",
        &ordinary.new_anchor,
        vec![delta.clone()],
        vec![digest],
    )?;
    let prepared = owner.prepare_verified_batch::<DeletionError>(
        &candidate,
        |requested, maximum| {
            assert_eq!(requested, digest);
            assert!(bytes.len() <= maximum);
            Ok(bytes.clone())
        },
        || Ok(()),
    )?;
    assert!(!prepared.is_reference_control());
    let (payload, _) = ReferenceDeletionPayloadResolver::from_prepared(&native, &prepared)
        .resolve_record_for_delta(&delta)?
        .ok_or("native payload was lost")?;
    assert_eq!(payload, ProjectionRecordPayload::decode_bytes(&bytes)?);
    prepared.commit_after_success(&receipt(&candidate))?;
    assert_eq!(owner.usage().history_batches, before.history_batches);
    assert!(!owner.is_available(fixture.plan.deletable[0].digest));
    assert!(owner.is_available(ContentDigest::sha256(b"native import")));
    Ok(())
}
