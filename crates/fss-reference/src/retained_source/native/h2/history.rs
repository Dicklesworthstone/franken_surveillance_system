#![forbid(unsafe_code)]
//! Bounded exact native supersession walk. FSPP payload digests identify summaries, whereas
//! EventHypothesis revision digests identify full events and their supersedes links.

use std::collections::BTreeSet;

use fss_core::event::is_allowed_event_transition;
use fss_core::{ContentDigest, EventHypothesis, EvidenceDelta, ObjectId, Plane, SensorId};
use fss_pack::PACK_KIND_METADATA;
use fss_projection_store::{
    EventRevisionPayload, FAMILY_EVENT_REVISION, PayloadResolver, ProjectedRevisionRef,
    ProjectionRecordPayload,
};

use super::{
    ImmutableRetainedSource, RecordedDecodeError, authority, corrupt, event, explanation_marker,
};
use crate::ingest::live_corroborate::LiveExplanationProof;

const MAX_PRODUCER_REVISIONS: u64 = 64;

pub(super) struct Producer {
    pub(super) event: EventHypothesis,
    pub(super) sensors: Vec<SensorId>,
    pub(super) committed_sequence: u64,
}

pub(super) fn producer(
    owner: &ImmutableRetainedSource<'_>,
    current: &event::NativeEventAdmission<'_>,
    header: &LiveExplanationProof,
    explanation_digest: ContentDigest,
) -> Result<(Producer, BTreeSet<ContentDigest>), RecordedDecodeError> {
    let count = revision_span(current.retained.event.revision, header.event_revision)?;
    if current.retained.event.event_id != header.event_id {
        return Err(corrupt("native explanation belongs to another event lineage").into());
    }
    let authority = &current.authority;
    let mut event = current.retained.event.clone();
    let mut committed_sequence = current.retained.committed_sequence;
    let (mut sensors, wrapper) = admit_summary(
        authority,
        &event,
        committed_sequence,
        &current.declaration.object_id,
    )?;
    let mut pointers = BTreeSet::from([event.revision_digest(), wrapper]);
    for _ in 1..count {
        owner.admit()?;
        let revision = event
            .revision
            .checked_sub(1)
            .ok_or(RecordedDecodeError::InvalidReceipt)?;
        let expected = event
            .supersedes
            .ok_or(RecordedDecodeError::InvalidReceipt)?;
        let prior = authority
            .snapshot
            .get_event_revision(&event.event_id, revision)
            .ok_or_else(|| corrupt("native explanation producer history is unavailable"))?;
        if prior.event_root != expected {
            return Err(
                corrupt("native explanation predecessor differs from exact supersedes").into(),
            );
        }
        let bytes = owner.read_native_object(
            expected,
            PACK_KIND_METADATA,
            event::MAX_NATIVE_EVENT_BYTES,
        )?;
        let older = EventHypothesis::from_revision_bytes(&bytes)?;
        let (older_sensors, wrapper) = admit_summary(
            authority,
            &older,
            prior.committed_sequence,
            &current.declaration.object_id,
        )?;
        verify_link(&event, &older, committed_sequence, prior.committed_sequence)?;
        if sensors != older_sensors || explanation_marker(&older.evidence)? != explanation_digest {
            return Err(
                corrupt("native explanation changed source scope across review history").into(),
            );
        }
        pointers.extend([expected, wrapper]);
        committed_sequence = prior.committed_sequence;
        sensors = older_sensors;
        event = older;
    }
    if event.revision != header.event_revision
        || event.event_id != header.event_id
        || event.supersedes != header.supersedes
        || explanation_marker(&event.evidence)? != explanation_digest
    {
        return Err(corrupt("native explanation has no exact retained producer revision").into());
    }
    Ok((
        Producer {
            event,
            sensors,
            committed_sequence,
        },
        pointers,
    ))
}

fn revision_span(current: u64, producer: u64) -> Result<u64, RecordedDecodeError> {
    if current == 0 || producer == 0 || producer > current {
        return Err(corrupt("native explanation producer revision is invalid").into());
    }
    let count = current
        .checked_sub(producer)
        .and_then(|distance| distance.checked_add(1))
        .ok_or(RecordedDecodeError::Limit)?;
    if count > MAX_PRODUCER_REVISIONS {
        return Err(RecordedDecodeError::Limit);
    }
    Ok(count)
}

fn admit_summary(
    authority: &authority::CurrentProjection,
    event: &EventHypothesis,
    committed_sequence: u64,
    object: &ObjectId,
) -> Result<(Vec<SensorId>, ContentDigest), RecordedDecodeError> {
    let projected = authority
        .snapshot
        .get_event_revision(&event.event_id, event.revision)
        .ok_or_else(|| corrupt("native explanation revision is absent from complete history"))?;
    let bytes = authority
        .resolver
        .resolve(&projected.revision_digest)
        .map_err(|_| corrupt("native explanation revision summary is unavailable"))?
        .ok_or_else(|| corrupt("native explanation revision summary is unavailable"))?;
    let ProjectionRecordPayload::EventRevision(payload) =
        ProjectionRecordPayload::decode_bytes(&bytes)
            .map_err(|_| corrupt("native explanation revision summary is invalid"))?
    else {
        return Err(corrupt("native explanation revision has the wrong payload family").into());
    };
    let delta = authority
        .event_declaration(projected.committed_sequence, projected.revision_digest)
        .ok_or_else(|| corrupt("native explanation revision has no exact native declaration"))?;
    verify_summary(
        event,
        projected,
        &payload,
        delta,
        object,
        committed_sequence,
        bytes.len(),
    )?;
    Ok((payload.sensor_ids, projected.revision_digest))
}

fn verify_summary(
    event: &EventHypothesis,
    projected: &ProjectedRevisionRef,
    payload: &EventRevisionPayload,
    delta: &EvidenceDelta,
    object: &ObjectId,
    committed_sequence: u64,
    payload_bytes: usize,
) -> Result<(), RecordedDecodeError> {
    let digest = event.revision_digest();
    let zones: BTreeSet<_> = event.zone_ids.iter().collect();
    let sensors: BTreeSet<_> = payload.sensor_ids.iter().collect();
    if projected.event_id != event.event_id
        || projected.revision != event.revision
        || projected.state != event.state
        || projected.event_root != digest
        || projected.supersedes != event.supersedes
        || projected.committed_sequence != committed_sequence
        || projected.payload_bytes != payload_bytes as u64
        || payload.event_id != event.event_id
        || payload.revision != event.revision
        || payload.state != event.state
        || payload.kind != event.kind
        || payload.zones.iter().collect::<BTreeSet<_>>() != zones
        || payload.interval != event.interval
        || payload.event_root != digest
        || payload.supersedes != event.supersedes
        || payload.corroborated != (event.state == fss_core::EventState::Corroborated)
        || sensors.is_empty()
        || sensors.len() != payload.sensor_ids.len()
        || delta.family != FAMILY_EVENT_REVISION
        || delta.plane != Plane::Cognition
        || &delta.object_id != object
        || !object.as_str().starts_with("obj:event:")
        || delta.payload_digest != projected.revision_digest
        || delta.witness_digest != Some(digest)
        || delta.validity != event.interval
        || delta.new_generation != event.revision
        || delta.prior_generation != event.revision.checked_sub(1).filter(|prior| *prior > 0)
        || delta.operation_id.is_some()
    {
        return Err(
            corrupt("native explanation revision differs from its complete declaration").into(),
        );
    }
    Ok(())
}

fn verify_link(
    newer: &EventHypothesis,
    older: &EventHypothesis,
    newer_commit: u64,
    older_commit: u64,
) -> Result<(), RecordedDecodeError> {
    if older.event_id != newer.event_id
        || older.revision.checked_add(1) != Some(newer.revision)
        || newer.supersedes != Some(older.revision_digest())
        || older_commit >= newer_commit
        || older.state.is_terminal()
        || !is_allowed_event_transition(
            older.state,
            newer.state,
            newer.is_single_domain_unconfirmed(),
        )
        || older.kind != newer.kind
        || older.interval != newer.interval
        || older.zone_ids != newer.zone_ids
        || older.track_ids != newer.track_ids
        || older.model_receipts != newer.model_receipts
    {
        return Err(
            corrupt("native explanation history is not an exact retained review chain").into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
