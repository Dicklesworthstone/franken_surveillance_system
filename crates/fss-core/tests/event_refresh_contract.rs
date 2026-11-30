#![forbid(unsafe_code)]
//! Continuing corroboration updates are immutable revisions, with unchanged evidence gates.

use fss_core::event::{EventHypothesis, EventSupersedeParams};
use fss_core::{
    CaptureInterval, ContentDigest, DecisionPath, EventEvidence, EventId, EventKind, EventState,
    EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval, TimestampNs,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn evidence(look: u64) -> Vec<EventEvidence> {
    ["power:a", "power:b"]
        .into_iter()
        .map(|domain| EventEvidence {
            digest: ContentDigest::sha256(format!("{domain}:look:{look}").as_bytes()),
            class: EvidenceClass::Observed,
            failure_domain: domain.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: Some(ContentDigest::sha256(
                format!("source:{domain}:{look}").as_bytes(),
            )),
            identity_digest: Some(ContentDigest::sha256(domain.as_bytes())),
        })
        .collect()
}

fn first() -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:continuing-corroboration")?,
        revision: 1,
        supersedes: None,
        state: EventState::Corroborated,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(1), TimestampNs(1))?,
        uncertainty_reason: None,
        zone_ids: vec!["entry".to_owned()],
        track_ids: vec!["sensor:a:1".to_owned(), "sensor:b:4".to_owned()],
        probability: ProbabilityInterval::with_calibration(
            0.9,
            0.99,
            ContentDigest::sha256(b"calibration"),
        )?,
        evidence: evidence(1),
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"policy"),
            fingerprint: ContentDigest::sha256(b"decision:1"),
            abstained: false,
            abstention_reason: None,
        },
    })
}

fn refresh(previous: &EventHypothesis) -> EventSupersedeParams {
    let look = previous.revision + 1;
    EventSupersedeParams {
        state: EventState::Corroborated,
        kind: previous.kind,
        interval: CaptureInterval {
            earliest: TimestampNs(i128::from(look)),
            latest: TimestampNs(i128::from(look)),
        },
        uncertainty_reason: None,
        zone_ids: previous.zone_ids.clone(),
        track_ids: previous.track_ids.clone(),
        probability: previous.probability,
        evidence: evidence(look),
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: previous.decision_path.policy_generation,
            fingerprint: ContentDigest::sha256(format!("decision:{look}").as_bytes()),
            abstained: false,
            abstention_reason: None,
        },
    }
}

#[test]
fn corroborated_refresh_preserves_identity_and_exact_immutable_predecessors() -> TestResult {
    let first = first()?;
    let original = first.to_revision_bytes()?;
    let second = first.supersede(refresh(&first), std::slice::from_ref(&first))?;
    assert_eq!(second.event_id, first.event_id);
    assert_eq!(second.revision, 2);
    assert_eq!(second.supersedes, Some(first.revision_digest()));
    let mut chain = vec![first.clone(), second.clone()];
    let third = second.supersede(refresh(&second), &chain)?;
    assert_eq!(third.supersedes, Some(second.revision_digest()));
    chain.push(third);
    EventHypothesis::verify_chain(&chain)?;
    for revision in &chain {
        assert_eq!(
            EventHypothesis::from_revision_bytes(&revision.to_revision_bytes()?)?,
            *revision
        );
    }
    assert_eq!(first.to_revision_bytes()?, original);
    assert!(
        second
            .supersede(refresh(&second), std::slice::from_ref(&second))
            .is_err()
    );
    Ok(())
}

#[test]
fn continuing_corroboration_still_requires_independent_support_and_no_tamper() -> TestResult {
    let first = first()?;
    let mut weak = refresh(&first);
    weak.evidence[1].failure_domain = weak.evidence[0].failure_domain.clone();
    assert!(first.supersede(weak, std::slice::from_ref(&first)).is_err());
    let mut neutral = refresh(&first);
    neutral.evidence[1].supports = false;
    neutral.evidence[1].relation = EvidenceEdgeRelation::DerivedFrom;
    assert!(
        first
            .supersede(neutral, std::slice::from_ref(&first))
            .is_err()
    );
    let mut tampered = refresh(&first);
    tampered.evidence.push(EventEvidence {
        digest: ContentDigest::sha256(b"camera integrity lost"),
        class: EvidenceClass::Derived,
        failure_domain: "power:a".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::SensorTamper,
        capsule_digest: None,
        identity_digest: Some(ContentDigest::sha256(b"sensor:a")),
    });
    assert!(
        first
            .supersede(tampered, std::slice::from_ref(&first))
            .is_err()
    );
    Ok(())
}

#[test]
fn corroborated_refresh_does_not_reopen_terminal_events() -> TestResult {
    let first = first()?;
    let mut rejection = refresh(&first);
    rejection.state = EventState::Rejected;
    let rejected = first.supersede(rejection, std::slice::from_ref(&first))?;
    let chain = vec![first, rejected.clone()];
    EventHypothesis::verify_chain(&chain)?;
    assert!(rejected.supersede(refresh(&rejected), &chain).is_err());
    Ok(())
}

#[test]
fn weaker_continuing_evidence_is_indeterminate_until_independent_support_recovers() -> TestResult {
    let first = first()?;
    let mut hold = refresh(&first);
    hold.state = EventState::Indeterminate;
    hold.probability = ProbabilityInterval::new(0.0, 1.0)?;
    hold.uncertainty_reason = Some("new evidence no longer independently corroborates".to_owned());
    hold.evidence.truncate(1);
    hold.decision_path.abstained = true;
    hold.decision_path.abstention_reason = Some("held for independent support".to_owned());
    let held = first.supersede(hold, std::slice::from_ref(&first))?;
    assert_eq!(held.event_id, first.event_id);
    assert_eq!(held.state, EventState::Indeterminate);
    assert!(held.decision_path.abstained);
    let mut chain = vec![first, held.clone()];
    let mut recovery = refresh(&held);
    recovery.probability = chain[0].probability;
    let restored = held.supersede(recovery, &chain)?;
    assert_eq!(restored.state, EventState::Corroborated);
    assert!(!restored.decision_path.abstained);
    chain.push(restored);
    EventHypothesis::verify_chain(&chain)?;
    Ok(())
}
