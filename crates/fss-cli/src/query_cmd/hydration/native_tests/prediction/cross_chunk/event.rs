#![forbid(unsafe_code)]
//! An event's out-of-interval sources may support decoding but cannot become output choices.

use fss_core::{
    CaptureInterval, DecisionPath, EventEvidence, EventHypothesis, EventId, EventKind, EventState,
    EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
};
use fss_projection_store::{EvidenceHoldPayload, FAMILY_EVIDENCE_HOLD, ProjectionStore};

use super::*;

struct PredictedEvent {
    source: Fixture,
    chunks: Chunks,
    event: EventHypothesis,
    holds: Vec<EvidenceHoldPayload>,
}

impl PredictedEvent {
    fn new(codec: MediaCodec, bytes: &[u8]) -> Test<Self> {
        let (source, chunks) = split_stream(codec, bytes)?;
        let frame_digest = ContentDigest::sha256(&samples(codec, bytes)[4].0);
        let event = EventHypothesis {
            schema: EventHypothesis::SCHEMA.to_owned(),
            event_id: EventId::parse("event:predicted-tail")?,
            revision: 1,
            supersedes: None,
            state: EventState::Corroborated,
            kind: EventKind::UnknownPresence,
            interval: CaptureInterval::new(TimestampNs(104), TimestampNs(104))?,
            uncertainty_reason: Some("synthetic test clock, no physical coverage assertion".into()),
            zone_ids: vec!["driveway".into()],
            track_ids: vec!["track:native:tail".into()],
            probability: ProbabilityInterval::with_calibration(
                0.6,
                0.9,
                ContentDigest::sha256(b"predicted-tail calibration"),
            )?,
            evidence: vec![
                EventEvidence {
                    digest: ContentDigest::sha256(b"predicted-tail observation"),
                    class: EvidenceClass::Derived,
                    failure_domain: "power:a".into(),
                    supports: true,
                    relation: EvidenceEdgeRelation::Supports,
                    capsule_digest: Some(frame_digest),
                    identity_digest: Some(ContentDigest::sha256(
                        source.import.sensor_id.as_str().as_bytes(),
                    )),
                },
                EventEvidence {
                    // An independent synthetic contact supplies nonvisual support. No
                    // predecessor frame may act as another sensor or output choice.
                    digest: ContentDigest::sha256(b"fixture:gate-contact:open:104"),
                    class: EvidenceClass::Assertion,
                    failure_domain: "battery:gate-contact".into(),
                    supports: true,
                    relation: EvidenceEdgeRelation::Supports,
                    capsule_digest: None,
                    identity_digest: Some(ContentDigest::sha256(b"sensor:gate-contact")),
                },
            ],
            model_receipts: vec![ContentDigest::sha256(b"predicted-tail model")],
            decision_path: DecisionPath {
                policy_generation: ContentDigest::sha256(b"predicted-tail policy"),
                fingerprint: ContentDigest::sha256(b"predicted-tail decision"),
                abstained: false,
                abstention_reason: None,
            },
        };
        let manifest = native_manifest()?;
        let regions =
            DaemonRegionTree::initialize(&manifest, "principal:native-h3", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&manifest, Some(&source.root))?;
        let _ = storage.commit_event_hypothesis(
            &event,
            vec![source.import.sensor_id.clone()],
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let snapshot = storage.projection().snapshot_latest();
        let scope = format!("daemon:event:{}", event.event_id.as_str());
        let holds: Vec<_> = snapshot
            .holds()
            .filter(|hold| hold.active && hold.scope == scope)
            .map(|hold| EvidenceHoldPayload {
                hold_id: hold.hold_id.clone(),
                scope: hold.scope.clone(),
                target_digest: hold.target_digest,
                active: hold.active,
            })
            .collect();
        let held: BTreeSet<_> = holds.iter().map(|hold| hold.target_digest).collect();
        let required: BTreeSet<_> = chunks.iter().map(|(_, import)| import.import_id).collect();
        assert_eq!(
            held, required,
            "the real event publisher must retain the complete codec dependency closure"
        );
        drop(snapshot);
        drop(storage);
        Ok(Self {
            source,
            chunks,
            event,
            holds,
        })
    }

    fn request(&self) -> Test<H3HydrationRequest> {
        let mut request = self.source.request(Vec::new())?;
        request.target = HydrationTarget::Event {
            event_id: self.event.event_id.clone(),
            revision_digest: self.event.revision_digest(),
        };
        request.limits.max_h3_frames = 1;
        Ok(request)
    }
}

#[test]
fn prediction_dependencies_do_not_corroborate_one_domain() -> Test {
    let mut event = PredictedEvent::new(MediaCodec::H264, AVC)?.event;
    event.evidence.truncate(1);
    assert!(matches!(
        event.verify(),
        Err(fss_core::event::EventDecodeError::Contract(
            fss_core::ContractError::CorroborationRequired
        ))
    ));
    Ok(())
}

#[test]
fn native_event_h3_cross_chunk_uses_held_predecessors_without_disclosing_extra_frames() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let fixture = PredictedEvent::new(codec, bytes)?;
        let request = fixture.request()?;
        let before = files(&fixture.source.root)?;
        let answer = hydrate_h3(&request, &|| false)?;
        assert_eq!(answer.frames.len(), 1);
        let frame = &answer.frames[0];
        assert_eq!(
            frame.receipt.source_import_id,
            fixture.source.import.import_id
        );
        assert_eq!(frame.segment_index, 0);
        let source = frame
            .receipt
            .native_source
            .as_ref()
            .ok_or("missing event frame source")?;
        assert_eq!(source.sequence, 5);
        assert_eq!(source.host_receive_ns, 104);
        let chain = source
            .prediction_chain
            .as_ref()
            .ok_or("missing event decode chain")?;
        assert_eq!(chain.len(), fixture.chunks.len());
        for chunk in chain {
            let hold = fixture
                .holds
                .iter()
                .find(|hold| hold.target_digest == chunk.media_chunk_digest)
                .ok_or("missing event dependency hold")?;
            let proof = ContentDigest::sha256(
                &ProjectionRecordPayload::EvidenceHold(hold.clone()).encode_bytes()?,
            );
            assert!(chunk.event_hold_proofs.contains(&proof));
            assert!(answer.proof_pointers.contains(&proof.to_text()));
        }
        assert!(
            answer
                .proof_pointers
                .contains(&fixture.event.revision_digest().to_text())
        );
        let source_bytes: u64 = fixture
            .chunks
            .iter()
            .map(|(_, import)| import.total_bytes)
            .sum();
        assert!(answer.budget.media_bytes_read >= source_bytes * 2);
        assert_eq!(files(&fixture.source.root)?, before);
        let mut outside = request.clone();
        outside.segment_indices = vec![1];
        assert!(
            hydrate_h3(&outside, &|| false).is_err(),
            "an earlier chunk's index cannot select a frame outside the cited event"
        );
        assert_eq!(files(&fixture.source.root)?, before);
    }
    Ok(())
}

#[test]
fn native_event_h3_cross_chunk_requires_every_active_dependency_hold() -> Test {
    let fixture = PredictedEvent::new(MediaCodec::H264, AVC)?;
    assert_eq!(hydrate_h3(&fixture.request()?, &|| false)?.frames.len(), 1);
    let target = fixture.chunks[0].1.import_id;
    let mut released = fixture
        .holds
        .iter()
        .find(|hold| hold.target_digest == target)
        .ok_or("missing first dependency hold")?
        .clone();
    released.active = false;
    let hold_digest = ContentDigest::sha256(released.hold_id.as_bytes());
    let _ = fixture.source.append(
        ObjectId::parse(format!("obj:retention-hold:{}", hold_digest.to_text()))?,
        FAMILY_EVIDENCE_HOLD,
        ProjectionRecordPayload::EvidenceHold(released),
        Some(target),
        &[],
    )?;
    let before = files(&fixture.source.root)?;
    assert!(
        hydrate_h3(&fixture.request()?, &|| false).is_err(),
        "the intact target and surviving source bytes cannot replace a released event hold"
    );
    let ordinary = hydrate_h3(&fixture.source.request(vec![0])?, &|| false)?;
    assert_eq!(ordinary.frames.len(), 1);
    assert!(
        ordinary.frames[0]
            .receipt
            .native_source
            .as_ref()
            .ok_or("missing ordinary source")?
            .prediction_chain
            .as_ref()
            .ok_or("missing ordinary chain")?
            .iter()
            .all(|chunk| chunk.event_hold_proofs.is_empty())
    );
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}
