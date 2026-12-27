#![forbid(unsafe_code)]

use fss_core::{EvidenceDelta, Plane};
use fss_pack::PackObjectInput;
use fss_projection_store::{
    CommitProposal, EvidenceHoldPayload, FAMILY_EVIDENCE_HOLD, OwnedPackObject,
};
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, binding_digest, lineage_bytes};

use super::*;

#[test]
fn separate_event_tamper_vetoes_the_same_failure_domain() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    fixture.proof()?;
    let mut tamper = fixture.event.clone();
    tamper.event_id = EventId::parse("event:other-domain-health")?;
    tamper.kind = EventKind::SensorTamper;
    tamper.state = EventState::Hypothesized;
    tamper.evidence = vec![EventEvidence {
        digest: ContentDigest::sha256(b"independent incident reports a covered sensor"),
        class: EvidenceClass::Derived,
        failure_domain: "power:a".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::SensorTamper,
        capsule_digest: None,
        identity_digest: Some(ContentDigest::sha256(b"sensor:alert-a")),
    }];
    tamper.decision_path = policy_decision_path(
        &tamper.event_id,
        &tamper.evidence,
        tamper.state,
        ReferencePolicyAction::Hold,
    );
    fixture.storage.commit_event_hypothesis(
        &tamper,
        vec![sensors()?[0].clone()],
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert!(fixture.proof().is_err());
    // Changing the target's own projection/decision is unnecessary: canonical history
    // from another incident in its failure domain is an independent hard invalidator.
    assert_eq!(
        fixture
            .storage
            .projection
            .try_snapshot_latest()?
            .get_event(&fixture.event.event_id)
            .ok_or("missing target")?
            .state,
        EventState::Corroborated
    );
    Ok(())
}

fn publish_fence(fixture: &NativeAlertFixture) -> TestResult {
    let bytes = b"test restored deployment fence".to_vec();
    let digest = ContentDigest::sha256(&bytes);
    let object_id = ObjectId::parse(fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;
    fixture.storage.combiner.submit_with_authority(
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        CommitProposal {
            request_digest: digest,
            sensor_scope: "deployment".to_owned(),
            objects: vec![OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes,
                digest,
            )],
            deltas: vec![EvidenceDelta {
                delta_id: "delta:test-restore-fence".to_owned(),
                family: fss_reference::deployment_backup::FAMILY_RESTORE_FENCE.to_owned(),
                object_id,
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::point(TimestampNs(30)),
                plane: Plane::Authority,
                payload_digest: digest,
                witness_digest: None,
                operation_id: None,
            }],
            batch_id_prefix: "test-restore-fence".to_owned(),
        },
    )?;
    Ok(())
}

#[test]
fn restored_deployment_fence_never_authorizes_notification() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    fixture.proof()?;
    publish_fence(&fixture)?;
    assert!(fixture.proof().is_err());
    Ok(())
}

#[test]
fn released_canonical_incident_pin_refuses_even_while_source_bytes_remain() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    let snapshot = fixture.storage.projection.try_snapshot_latest()?;
    let hold = snapshot
        .holds()
        .find(|hold| hold.target_digest == proof.source_digests()[0])
        .ok_or("missing source pin")?;
    let object_id = ObjectId::parse(format!(
        "obj:retention-hold:{}",
        ContentDigest::sha256(hold.hold_id.as_bytes()).to_text()
    ))?;
    let (prior, generation) = fixture.storage.next_object_generation(&object_id)?;
    let bytes = ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
        hold_id: hold.hold_id.clone(),
        scope: hold.scope.clone(),
        target_digest: hold.target_digest,
        active: false,
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    fixture.storage.combiner.submit_with_authority(
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        CommitProposal {
            request_digest: digest,
            sensor_scope: "deployment".to_owned(),
            objects: vec![OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes,
                digest,
            )],
            deltas: vec![EvidenceDelta {
                delta_id: "delta:test-source-pin-release".to_owned(),
                family: FAMILY_EVIDENCE_HOLD.to_owned(),
                object_id,
                prior_generation: prior,
                new_generation: generation,
                validity: CaptureInterval::point(TimestampNs(30)),
                plane: Plane::Authority,
                payload_digest: digest,
                witness_digest: Some(hold.target_digest),
                operation_id: None,
            }],
            batch_id_prefix: "test-source-pin-release".to_owned(),
        },
    )?;
    assert!(
        fixture
            .storage
            .pack_store
            .lookup(&hold.target_digest)?
            .is_some()
    );
    assert!(fixture.proof().is_err());
    Ok(())
}

fn install_policy(
    fixture: &NativeAlertFixture,
    rectangles: &[[u32; 4]],
) -> TestResult<(PrivacyMaskPolicy, u64)> {
    let policy = PrivacyMaskPolicy::new(sensors()?[0].clone(), [32, 32], rectangles)?;
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &policy.to_bytes(),
            policy.digest(),
        )])?;
    let generation = fixture.storage.declare_privacy_policy_for_test(
        &fixture.regions,
        policy.sensor_id(),
        policy.digest(),
    )?;
    Ok((policy, generation))
}

fn retained_derivatives(
    fixture: &NativeAlertFixture,
    policy: &PrivacyMaskPolicy,
    generation: u64,
) -> TestResult<Vec<ContentDigest>> {
    let source = fixture.event.evidence[0]
        .capsule_digest
        .ok_or("missing source")?;
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text("fss.daemon.privacy_frame.v1");
    encoder.text(policy.sensor_id().as_str());
    encoder.text("stream:alert-0:g1");
    encoder.u64(1);
    encoder.u64(1);
    encoder.digest(source);
    encoder.u32(32);
    encoder.u32(32);
    encoder.u8(1);
    encoder.digest(policy.digest());
    encoder.u64(generation);
    encoder.digest(binding_digest(Some(policy.digest())));
    let mut pixels = vec![1_u8; 32 * 32];
    for y in 0..8 {
        pixels[y * 32..y * 32 + 8].fill(16);
    }
    encoder.digest(ContentDigest::sha256(&pixels));
    let bytes = encoder.finish_checked()?;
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
    let mut roots = Vec::new();
    for label in ["daemon_model_receipt", "daemon_cascade_receipt"] {
        let bytes = lineage_bytes(label, ContentDigest::sha256(label.as_bytes()), digest);
        let root = ContentDigest::sha256(&bytes);
        fixture
            .storage
            .pack_store
            .append_batch(&[PackObjectInput::with_digest(
                PACK_KIND_METADATA,
                0,
                &bytes,
                root,
            )])?;
        roots.push(root);
    }
    roots.sort();
    Ok(roots)
}

#[test]
fn masked_support_requires_both_retained_source_bound_derivatives_and_current_generation()
-> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    fixture.proof()?;
    let (policy, generation) = install_policy(&fixture, &[[0, 0, 8, 8]])?;
    assert!(
        fixture.proof().is_err(),
        "new mask invalidates unmasked support"
    );
    let derivatives = retained_derivatives(&fixture, &policy, generation)?;
    fixture.event.supersedes = Some(fixture.event.revision_digest());
    fixture.event.revision += 1;
    fixture.event.model_receipts = derivatives;
    fixture.storage.commit_event_hypothesis(
        &fixture.event,
        sensors()?,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    let masked = fixture.proof()?;
    assert_eq!(masked.event_revision(), 2);
    // A retained policy edit invalidates the exact old generation even though its GOPs,
    // event, source frame and both model lineage objects remain readable.
    let _ = install_policy(&fixture, &[[0, 0, 16, 8]])?;
    assert!(fixture.proof().is_err());
    Ok(())
}

#[test]
fn unbound_corroborated_inbox_candidate_is_not_native_dispatch_authority() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let mut event = fixture.event.clone();
    event.event_id = EventId::parse("event:unbound-support")?;
    for edge in &mut event.evidence {
        edge.identity_digest = None;
        edge.capsule_digest = None;
    }
    event.decision_path = policy_decision_path(
        &event.event_id,
        &event.evidence,
        event.state,
        ReferencePolicyAction::PrepareAlert,
    );
    fixture.storage.commit_event_hypothesis(
        &event,
        sensors()?,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert!(
        fixture
            .storage
            .notification_authority(&event.event_id, &fixture.cx, &fixture.tree)
            .is_err()
    );
    Ok(())
}

fn seal_privacy_receipt(receipt: &mut PerceptionPrivacyReceipt) -> TestResult {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text("fss.daemon.privacy_frame.v1");
    encoder.text(receipt.sensor_id.as_str());
    encoder.text(receipt.stream_id.as_str());
    encoder.u64(receipt.stream_generation);
    encoder.u64(receipt.frame_sequence);
    encoder.digest(receipt.source_digest);
    encoder.u32(receipt.dimensions[0]);
    encoder.u32(receipt.dimensions[1]);
    encoder.u8(receipt.channels);
    encoder.digest(receipt.policy_digest);
    encoder.u64(receipt.policy_generation);
    encoder.digest(receipt.mask_binding_digest);
    encoder.digest(receipt.masked_pixels_digest);
    receipt.receipt_digest = ContentDigest::sha256(&encoder.finish_checked()?);
    receipt.to_bytes()?;
    Ok(())
}

fn single_privacy_receipt(
    fixture: &NativeAlertFixture,
    policy: &PrivacyMaskPolicy,
    generation: u64,
) -> TestResult<PerceptionPrivacyReceipt> {
    let frame = &fixture.frames[0];
    let mut pixels = frame.pixels.as_bytes().to_vec();
    for y in 0..8 {
        pixels[y * 32..y * 32 + 8].fill(16);
    }
    let mut receipt = PerceptionPrivacyReceipt {
        sensor_id: frame.sensor_id.clone(),
        stream_id: frame.stream_id.clone(),
        stream_generation: frame.stream_generation,
        frame_sequence: frame.sequence,
        source_digest: frame.source_digest,
        dimensions: frame.dimensions,
        channels: 1,
        policy_digest: policy.digest(),
        policy_generation: generation,
        mask_binding_digest: binding_digest(Some(policy.digest())),
        masked_pixels_digest: ContentDigest::sha256(&pixels),
        receipt_digest: ContentDigest::sha256(b"unsealed"),
    };
    seal_privacy_receipt(&mut receipt)?;
    Ok(receipt)
}

#[test]
fn single_sensor_dispatch_requires_exact_privacy_receipt_and_current_generation() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let (policy, generation) = install_policy(&fixture, &[[0, 0, 8, 8]])?;
    let receipt = single_privacy_receipt(&fixture, &policy, generation)?;
    assert!(single_standing_intent(&mut fixture, None).is_err());
    for mismatch in 0..5 {
        let mut changed = receipt.clone();
        match mismatch {
            0 => changed.dimensions = [16, 64],
            1 => changed.channels = 3,
            2 => changed.policy_digest = ContentDigest::sha256(b"another privacy policy"),
            3 => changed.policy_generation += 1,
            _ => changed.stream_generation += 1,
        }
        seal_privacy_receipt(&mut changed)?;
        assert!(single_standing_intent(&mut fixture, Some(&changed)).is_err());
    }
    let intent = single_standing_intent(&mut fixture, Some(&receipt))?;
    fixture.storage.with_standing_alert_authority(
        &intent,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        || (),
    )?;
    let (_, next_generation) = install_policy(&fixture, &[[0, 0, 8, 8]])?;
    assert!(
        next_generation > generation,
        "same policy bytes still have a newer authority generation"
    );
    assert_standing_refused(&fixture, &intent)?;
    assert!(single_standing_intent(&mut fixture, Some(&receipt)).is_err());
    Ok(())
}

#[test]
fn single_sensor_restore_fence_refuses_queued_and_new_witnesses() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let intent = single_standing_intent(&mut fixture, None)?;
    publish_fence(&fixture)?;
    assert_standing_refused(&fixture, &intent)?;
    assert!(single_standing_intent(&mut fixture, None).is_err());
    Ok(())
}
