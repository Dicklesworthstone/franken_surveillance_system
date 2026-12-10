#![forbid(unsafe_code)]
//! Privacy authority admission must precede canonical commit and preserve the prior policy.

use std::sync::Arc;

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, ObjectId, Plane,
    SensorId, TimestampNs,
};
use fss_pack::{PACK_KIND_METADATA, PackObjectInput};
use fss_projection_store::{
    CanonicalBatchSource, CombinerError, CommitCombiner, CommitCombinerConfig, CommitSink,
    FAMILY_COVERAGE_WITNESS, FAMILY_EVENT_REVISION, FAMILY_PRIVACY_MASK_POLICY,
    GraphEdgeDeltaPayload, LedgerPackProjectionSink, PrivacyMaskPayload, ProjectionRecordPayload,
    ProjectionStore,
};

use super::{TempDir, TestResult, open_sink};

fn prepare_policy_batch(
    sink: &LedgerPackProjectionSink,
    label: &str,
    object_id: &str,
    prior_generation: Option<u64>,
    family: &str,
    plane: Plane,
    payload: &ProjectionRecordPayload,
) -> Result<EvidenceDeltaBatch, Box<dyn std::error::Error>> {
    let bytes = payload.encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    sink.pack_store()
        .append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes)])?;
    Ok(sink.ledger().prepare_batch(
        BatchId::parse(format!("batch:privacy-authority:{label}"))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:privacy-authority:{label}"),
            family: family.to_owned(),
            // Native wrapper producers retain their established object identities.
            object_id: ObjectId::parse(object_id)?,
            prior_generation,
            new_generation: prior_generation.map_or(1, |generation| generation + 1),
            validity: CaptureInterval::new(TimestampNs(0), TimestampNs(1))?,
            plane,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest],
    )?)
}

fn policy_payload(label: &[u8]) -> Result<ProjectionRecordPayload, Box<dyn std::error::Error>> {
    Ok(ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
        sensor_id: SensorId::parse("camera:front")?,
        policy_digest: ContentDigest::sha256(label),
    }))
}

fn assert_refused_replacement(
    family: &str,
    plane: Plane,
    payload: ProjectionRecordPayload,
) -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    let initial = prepare_policy_batch(
        &sink,
        "initial",
        "object:native-mask:front",
        None,
        FAMILY_PRIVACY_MASK_POLICY,
        Plane::Authority,
        &policy_payload(b"retained privacy policy")?,
    )?;
    sink.commit_exact_batch(initial.clone())?;
    let sensor = SensorId::parse("camera:front")?;
    let projection = Arc::clone(sink.projection());
    let prior_anchor = projection.head_anchor();
    let prior_snapshot = projection.try_snapshot_latest()?;
    let prior_mask = prior_snapshot
        .get_privacy_mask(&sensor)
        .cloned()
        .ok_or("initial privacy authority was not projected")?;
    // The canonical ledger forbids changing an existing object's plane. A new cognition
    // or effect object can still carry a wrapper targeting an already protected sensor.
    let (object_id, prior_generation) = if plane == Plane::Authority {
        ("object:native-mask:front", Some(1))
    } else {
        ("object:untrusted-mask:front", None)
    };
    let offered = prepare_policy_batch(
        &sink,
        "replacement",
        object_id,
        prior_generation,
        family,
        plane,
        &payload,
    )?;
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;

    assert!(matches!(
        combiner.submit_exact_batch(offered.clone()),
        Err(CombinerError::RejectedBeforeAppend { ref source })
            if matches!(source.as_ref(), CombinerError::Projection(_))
                && source.to_string().contains("invalid payload")
    ));
    assert_eq!(projection.head_anchor(), prior_anchor);
    assert_eq!(
        projection.try_snapshot_latest()?.get_privacy_mask(&sensor),
        Some(&prior_mask)
    );
    assert!(combiner.receipt_for_exact_head(&offered)?.is_none());

    let mut sink = combiner.into_sink()?;
    assert_eq!(sink.ledger().head_anchor(), &initial.new_anchor);
    assert_eq!(sink.ledger().read_batches_range(1, 1)?, vec![initial]);

    // Rejection consumes neither the batch identity nor the policy's next generation.
    let admitted_payload = policy_payload(b"admitted replacement policy")?;
    let admitted = prepare_policy_batch(
        &sink,
        "replacement",
        "object:native-mask:front",
        Some(1),
        FAMILY_PRIVACY_MASK_POLICY,
        Plane::Authority,
        &admitted_payload,
    )?;
    sink.commit_exact_batch(admitted)?;
    let current_snapshot = projection.try_snapshot_latest()?;
    let current_mask = current_snapshot
        .get_privacy_mask(&sensor)
        .ok_or("replacement privacy authority was not projected")?;
    assert_eq!(current_mask.generation, 2);
    assert_eq!(current_mask.committed_sequence, 2);
    assert_eq!(
        current_mask.policy_digest,
        ContentDigest::sha256(b"admitted replacement policy")
    );
    assert_eq!(prior_snapshot.get_privacy_mask(&sensor), Some(&prior_mask));
    Ok(())
}

#[test]
fn privacy_mask_wrong_plane_preserves_prior_authority() -> TestResult {
    for plane in [Plane::Cognition, Plane::Effect] {
        assert_refused_replacement(
            FAMILY_PRIVACY_MASK_POLICY,
            plane,
            policy_payload(b"wrong-plane policy")?,
        )?;
    }
    Ok(())
}

#[test]
fn privacy_mask_wrong_family_preserves_prior_authority() -> TestResult {
    for family in [FAMILY_EVENT_REVISION, FAMILY_COVERAGE_WITNESS] {
        assert_refused_replacement(
            family,
            Plane::Authority,
            policy_payload(b"wrong-family policy")?,
        )?;
    }
    Ok(())
}

#[test]
fn privacy_family_requires_a_privacy_payload() -> TestResult {
    assert_refused_replacement(
        FAMILY_PRIVACY_MASK_POLICY,
        Plane::Authority,
        ProjectionRecordPayload::GraphEdgeDelta(GraphEdgeDeltaPayload {
            edge_deltas: Vec::new(),
        }),
    )
}
