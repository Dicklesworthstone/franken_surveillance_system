#![forbid(unsafe_code)]

use fss_core::{
    BatchId, CaptureInterval, EvidenceDelta, LedgerAnchor, ObjectId, Plane, TimestampNs,
};
use fss_projection_store::{DeletionTarget, DeletionTombstonePayload, ProjectionRecordPayload};

use super::*;
use crate::deletion::DeletionIndex;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixture() -> Test<(EvidenceDeltaBatch, Vec<u8>)> {
    let bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::FootageImport(ContentDigest::sha256(b"native retired source")),
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let basis = LedgerAnchor {
        site_lineage: "site:mixed-deletions".to_owned(),
        ledger_epoch: 1,
        commit_sequence: 7,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(b"basis"),
    };
    let mut next = basis.clone();
    next.commit_sequence += 1;
    next.state_root = ContentDigest::sha256(b"next");
    let mut batch = EvidenceDeltaBatch {
        batch_id: BatchId::parse("batch:native-retention:1")?,
        basis_anchor: basis,
        new_anchor: next,
        deltas: vec![EvidenceDelta {
            delta_id: "delta:native-retention:1".to_owned(),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: ObjectId::parse("obj:native-retention:1")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(10)),
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        children: vec![digest],
        batch_digest: ContentDigest::sha256(b"pending"),
    };
    batch.batch_digest = batch.computed_digest();
    Ok((batch, bytes))
}

#[test]
fn native_index_admits_verified_fspp_without_weakening_strict_reference_replay() -> Test {
    let (batch, bytes) = fixture()?;
    assert!(
        DeletionIndex::from_batches::<DeletionError>(std::slice::from_ref(&batch), |_| Ok(
            bytes.clone()
        ),)
        .is_err()
    );
    let index =
        DeletionIndex::from_native_batches::<DeletionError>(&[batch], |_| Ok(bytes.clone()))?;
    assert!(index.is_empty());
    Ok(())
}

#[test]
fn native_index_refuses_malformed_payloads_and_reserved_reference_identities() -> Test {
    for case in [
        "digest",
        "payload",
        "batch",
        "delta",
        "envelope",
        "unknown-family",
    ] {
        let (mut batch, mut bytes) = fixture()?;
        match case {
            "digest" => bytes.push(0),
            "payload" => {
                bytes.push(0);
                batch.deltas[0].payload_digest = ContentDigest::sha256(&bytes);
                batch.children = vec![batch.deltas[0].payload_digest];
            }
            "batch" => batch.batch_id = BatchId::parse("batch:deletion:pretend-native")?,
            "delta" => {
                batch.deltas[0].delta_id =
                    "delta:deletion-tombstone:obj:native-retention:1".to_owned()
            }
            "envelope" => batch.new_anchor.commit_sequence += 1,
            _ => batch.deltas[0].family = "deletion_unknown_authority".to_owned(),
        }
        batch.batch_digest = batch.computed_digest();
        assert!(
            DeletionIndex::from_native_batches::<DeletionError>(&[batch], |_| Ok(bytes.clone()),)
                .is_err(),
            "{case}"
        );
    }
    Ok(())
}
