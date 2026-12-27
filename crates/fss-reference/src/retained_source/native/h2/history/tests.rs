#![forbid(unsafe_code)]

use super::*;
use fss_core::{
    CaptureInterval, DecisionPath, EventEvidence, EventId, EventKind, EventState, EvidenceClass,
    EvidenceEdgeRelation, OperationId, ProbabilityInterval, TimestampNs,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn event() -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let evidence = ["sensor:a", "sensor:b"]
        .into_iter()
        .map(|sensor| EventEvidence {
            digest: ContentDigest::sha256(format!("observation:{sensor}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: sensor.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: Some(ContentDigest::sha256(format!("source:{sensor}").as_bytes())),
            identity_digest: Some(ContentDigest::sha256(sensor.as_bytes())),
        })
        .collect();
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:native-h2")?,
        revision: 1,
        supersedes: None,
        state: EventState::Corroborated,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
        uncertainty_reason: None,
        zone_ids: vec!["zone:door".to_owned()],
        track_ids: vec!["sensor:a:1".to_owned(), "sensor:b:7".to_owned()],
        probability: ProbabilityInterval::new(0.8, 0.9)?,
        evidence,
        model_receipts: vec![ContentDigest::sha256(b"model")],
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"original-policy"),
            fingerprint: ContentDigest::sha256(b"original-decision"),
            abstained: false,
            abstention_reason: None,
        },
    };
    event.verify()?;
    Ok(event)
}

fn summary(
    event: &EventHypothesis,
) -> Result<
    (
        ProjectedRevisionRef,
        EventRevisionPayload,
        EvidenceDelta,
        usize,
    ),
    Box<dyn std::error::Error>,
> {
    let payload = EventRevisionPayload {
        event_id: event.event_id.clone(),
        revision: event.revision,
        state: event.state,
        kind: event.kind,
        zones: event.zone_ids.clone(),
        sensor_ids: vec![SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?],
        interval: event.interval,
        event_root: event.revision_digest(),
        supersedes: event.supersedes,
        corroborated: event.state == EventState::Corroborated,
        tamper_open: false,
    };
    let bytes = ProjectionRecordPayload::EventRevision(payload.clone()).encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let projected = ProjectedRevisionRef {
        event_id: event.event_id.clone(),
        revision: event.revision,
        state: event.state,
        event_root: event.revision_digest(),
        revision_digest: digest,
        supersedes: event.supersedes,
        committed_sequence: 9,
        payload_bytes: bytes.len() as u64,
    };
    let delta = EvidenceDelta {
        delta_id: "delta:event:9".to_owned(),
        family: FAMILY_EVENT_REVISION.to_owned(),
        object_id: ObjectId::parse("obj:event:event_native-h2")?,
        prior_generation: event.revision.checked_sub(1).filter(|prior| *prior > 0),
        new_generation: event.revision,
        validity: event.interval,
        plane: Plane::Cognition,
        payload_digest: digest,
        witness_digest: Some(event.revision_digest()),
        operation_id: None,
    };
    Ok((projected, payload, delta, bytes.len()))
}

#[test]
fn native_producer_history_bound_is_checked_before_any_revision_reads() -> Test {
    assert_eq!(revision_span(1, 1)?, 1);
    assert_eq!(revision_span(64, 1)?, 64);
    assert_eq!(revision_span(u64::MAX, u64::MAX)?, 1);
    assert!(matches!(
        revision_span(65, 1),
        Err(RecordedDecodeError::Limit)
    ));
    assert!(matches!(
        revision_span(u64::MAX, 1),
        Err(RecordedDecodeError::Limit)
    ));
    for (current, producer) in [(0, 1), (1, 0), (2, 3)] {
        assert!(revision_span(current, producer).is_err());
    }
    Ok(())
}

#[test]
fn native_history_keeps_core_witness_and_fspp_summary_identities_distinct() -> Test {
    let event = event()?;
    let (projected, payload, delta, bytes) = summary(&event)?;
    assert_ne!(projected.revision_digest, projected.event_root);
    verify_summary(
        &event,
        &projected,
        &payload,
        &delta,
        &delta.object_id,
        9,
        bytes,
    )?;
    for case in 0..16 {
        let mut p = projected.clone();
        let mut summary = payload.clone();
        let mut d = delta.clone();
        let other = ContentDigest::sha256(b"retargeted");
        match case {
            0 => p.event_root = other,
            1 => p.revision_digest = other,
            2 => p.committed_sequence += 1,
            3 => p.payload_bytes += 1,
            4 => summary.event_root = other,
            5 => summary.supersedes = Some(other),
            6 => summary.sensor_ids.clear(),
            7 => summary.sensor_ids.push(summary.sensor_ids[0].clone()),
            8 => summary.zones = vec!["zone:retargeted".to_owned()],
            9 => d.object_id = ObjectId::parse("object:event:legacy-alias")?,
            10 => d.plane = Plane::Authority,
            11 => d.witness_digest = Some(projected.revision_digest),
            12 => d.prior_generation = Some(1),
            13 => d.new_generation += 1,
            14 => d.operation_id = Some(OperationId::parse("operation:unrelated")?),
            _ => summary.corroborated = false,
        }
        assert!(
            verify_summary(&event, &p, &summary, &d, &delta.object_id, 9, bytes).is_err(),
            "native summary case {case}",
        );
    }
    Ok(())
}

#[test]
fn native_review_link_preserves_original_producer_while_current_state_changes() -> Test {
    let original = event()?;
    let mut reviewed = original.clone();
    reviewed.revision = 2;
    reviewed.supersedes = Some(original.revision_digest());
    reviewed.state = EventState::Adjudicated;
    reviewed.decision_path.policy_generation = ContentDigest::sha256(b"operator-review-policy");
    reviewed.decision_path.fingerprint = ContentDigest::sha256(b"operator-review");
    reviewed.verify()?;
    EventHypothesis::verify_chain(&[original.clone(), reviewed.clone()])?;
    verify_link(&reviewed, &original, 10, 9)?;
    assert_ne!(reviewed.revision_digest(), original.revision_digest());
    assert_eq!(original.state, EventState::Corroborated);
    assert_eq!(reviewed.state, EventState::Adjudicated);
    Ok(())
}

#[test]
fn native_review_history_refuses_skips_aliases_retimestamps_and_source_scope_changes() -> Test {
    let original = event()?;
    let mut reviewed = original.clone();
    reviewed.revision = 2;
    reviewed.supersedes = Some(original.revision_digest());
    reviewed.state = EventState::Adjudicated;
    for case in 0..10 {
        let mut next = reviewed.clone();
        let mut previous = original.clone();
        let mut prior_commit = 9;
        match case {
            0 => next.event_id = EventId::parse("event:alias")?,
            1 => next.revision = 3,
            2 => next.supersedes = Some(ContentDigest::sha256(b"wrong-predecessor")),
            3 => prior_commit = 10,
            4 => next.interval.latest = TimestampNs(201),
            5 => next.zone_ids.push("zone:other".to_owned()),
            6 => next.track_ids.clear(),
            7 => next.model_receipts.clear(),
            8 => next.state = EventState::Hypothesized,
            _ => {
                previous.state = EventState::Resolved;
                next.supersedes = Some(previous.revision_digest());
            }
        }
        assert!(
            verify_link(&next, &previous, 10, prior_commit).is_err(),
            "review link case {case}"
        );
    }
    Ok(())
}
