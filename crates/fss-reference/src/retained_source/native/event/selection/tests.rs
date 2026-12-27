#![forbid(unsafe_code)]

use super::*;
use fss_core::{
    DecisionPath, EventEvidence, EventId, EventKind, EventState, EvidenceClass,
    EvidenceEdgeRelation, ProbabilityInterval,
};

#[test]
fn selection_bounds_are_checked_before_scanning() {
    assert!(matches!(
        validate_selection(0, &[]),
        Err(RecordedDecodeError::Limit)
    ));
    assert!(matches!(
        validate_selection(5, &[]),
        Err(RecordedDecodeError::Limit)
    ));
    assert!(matches!(
        validate_selection(1, &[0, 1]),
        Err(RecordedDecodeError::Limit)
    ));
    assert!(matches!(
        validate_selection(4, &[2, 2]),
        Err(RecordedDecodeError::InvalidReceipt)
    ));
    assert!(validate_selection(4, &[9, 4, 2, 0]).is_ok());
}

#[test]
fn default_selection_gives_each_source_a_frame_before_repeating() -> Result<(), RecordedDecodeError>
{
    let candidates = vec![vec![2, 4, 6], vec![1, 3], vec![7]];
    assert_eq!(
        select_frames(&candidates, 4, &[])?,
        vec![vec![2, 4], vec![1], vec![7]]
    );
    assert_eq!(
        select_frames(&candidates, 2, &[])?,
        vec![vec![2], vec![1], vec![]]
    );
    Ok(())
}

#[test]
fn default_selection_has_one_global_four_frame_cap() -> Result<(), RecordedDecodeError> {
    let candidates = vec![vec![8, 9], vec![], vec![3], vec![2, 4], vec![7], vec![1]];
    let selected = select_frames(&candidates, 4, &[])?;
    assert_eq!(
        selected,
        vec![vec![8], vec![], vec![3], vec![2], vec![7], vec![]]
    );
    assert_eq!(selected.iter().map(Vec::len).sum::<usize>(), 4);
    assert_eq!(select_frames(&candidates, 4, &[])?, selected);
    Ok(())
}

#[test]
fn explicit_indices_preserve_order_with_one_exact_source() -> Result<(), RecordedDecodeError> {
    let candidates = vec![vec![], vec![2, 4, 8], vec![]];
    assert_eq!(
        select_frames(&candidates, 4, &[8, 2])?,
        vec![vec![], vec![8, 2], vec![]]
    );
    assert!(matches!(
        select_frames(&candidates, 4, &[1]),
        Err(RecordedDecodeError::InvalidReceipt)
    ));
    Ok(())
}

#[test]
fn explicit_indices_refuse_multiple_matching_imports() {
    // A numeric position existing in just one camera does not disambiguate the import.
    let candidates = vec![vec![2], vec![9]];
    assert!(matches!(
        select_frames(&candidates, 4, &[2]),
        Err(RecordedDecodeError::InvalidReceipt)
    ));
    assert!(matches!(
        select_frames(&[vec![2], vec![2]], 4, &[2]),
        Err(RecordedDecodeError::InvalidReceipt)
    ));
}

#[test]
fn absent_cited_frames_are_unavailable() {
    for candidates in [Vec::new(), vec![vec![], vec![]]] {
        assert!(matches!(
            select_frames(&candidates, 4, &[]),
            Err(RecordedDecodeError::Unavailable)
        ));
        assert!(matches!(
            select_frames(&candidates, 4, &[0]),
            Err(RecordedDecodeError::Unavailable)
        ));
    }
}

#[test]
fn raw_frame_citations_require_the_exact_digest_and_event_interval()
-> Result<(), fss_core::ContractError> {
    let frame = ContentDigest::sha256(b"cited raw frame");
    let uncited = ContentDigest::sha256(b"nearby raw frame");
    let import = ContentDigest::sha256(b"whole native chunk");
    let cited = BTreeSet::from([frame]);
    let interval = CaptureInterval::new(TimestampNs(10), TimestampNs(20))?;
    for timestamp in [10, 15, 20] {
        assert!(matches_cited_frame(
            &cited,
            import,
            interval,
            TimestampNs(timestamp),
            frame
        ));
        assert!(!matches_cited_frame(
            &cited,
            import,
            interval,
            TimestampNs(timestamp),
            uncited,
        ));
    }
    for timestamp in [9, 21] {
        assert!(!matches_cited_frame(
            &cited,
            import,
            interval,
            TimestampNs(timestamp),
            frame
        ));
    }
    // Repeated bytes identify concrete candidate positions; they do not prove a unique
    // original detector input, so both positions remain eligible inside the interval.
    assert!(matches_cited_frame(
        &cited,
        import,
        interval,
        TimestampNs(12),
        frame
    ));
    assert!(matches_cited_frame(
        &cited,
        import,
        interval,
        TimestampNs(18),
        frame
    ));
    Ok(())
}

#[test]
fn cited_chunk_does_not_expand_the_event_time_window() -> Result<(), fss_core::ContractError> {
    let import = ContentDigest::sha256(b"cited whole native chunk");
    let other_import = ContentDigest::sha256(b"another native chunk");
    let frame = ContentDigest::sha256(b"frame inside cited chunk");
    let cited = BTreeSet::from([import]);
    let interval = CaptureInterval::new(TimestampNs(100), TimestampNs(100))?;
    assert!(matches_cited_frame(
        &cited,
        import,
        interval,
        TimestampNs(100),
        frame
    ));
    assert!(!matches_cited_frame(
        &cited,
        import,
        interval,
        TimestampNs(99),
        frame
    ));
    assert!(!matches_cited_frame(
        &cited,
        import,
        interval,
        TimestampNs(101),
        frame
    ));
    assert!(!matches_cited_frame(
        &cited,
        other_import,
        interval,
        TimestampNs(100),
        frame
    ));
    Ok(())
}

#[test]
fn sensor_bound_citations_cannot_move_between_cameras() -> Result<(), fss_core::ContractError> {
    let a = SensorId::parse("sensor:camera-a")?;
    let b = SensorId::parse("sensor:camera-b")?;
    let a_frame = ContentDigest::sha256(b"camera a frame");
    let b_frame = ContentDigest::sha256(b"camera b frame");
    let shared = ContentDigest::sha256(b"unattributed cited bytes");
    let identity = |sensor: &SensorId| ContentDigest::sha256(sensor.as_str().as_bytes());
    let edge = |digest, capsule_digest, identity_digest| EventEvidence {
        digest,
        class: EvidenceClass::Derived,
        failure_domain: "fixture:source".to_owned(),
        supports: true,
        relation: EvidenceEdgeRelation::Supports,
        capsule_digest,
        identity_digest,
    };
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:native-selection")?,
        revision: 1,
        supersedes: None,
        state: EventState::Witnessed,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
        uncertainty_reason: None,
        zone_ids: vec![],
        track_ids: vec![],
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence: vec![
            edge(a_frame, Some(a_frame), Some(identity(&a))),
            edge(b_frame, Some(b_frame), Some(identity(&b))),
            edge(shared, Some(shared), None),
            edge(
                ContentDigest::sha256(b"no source"),
                None,
                Some(identity(&a)),
            ),
            edge(a_frame, Some(a_frame), Some(identity(&a))),
        ],
        model_receipts: vec![],
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"policy"),
            fingerprint: ContentDigest::sha256(b"decision"),
            abstained: false,
            abstention_reason: None,
        },
    };
    assert_eq!(
        cited_for_sensor(&event, &a),
        BTreeSet::from([a_frame, shared])
    );
    assert_eq!(
        cited_for_sensor(&event, &b),
        BTreeSet::from([b_frame, shared])
    );
    Ok(())
}
