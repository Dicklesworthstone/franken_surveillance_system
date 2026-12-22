#![forbid(unsafe_code)]
//! Canonical negative checks must include superseded event and health revisions.

use fss_core::event::{
    MAX_LINEAGE_DEPTH, SensorTamperStatus, apply_evidence_batch, compute_sensor_tamper_status,
};
use fss_core::{EvidenceDelta, Plane};
use fss_projection_store::{
    DeletionTarget, EventRevisionPayload, FAMILY_COVERAGE_WITNESS, FAMILY_DELETION_TOMBSTONE,
    FAMILY_EVENT_REVISION, FAMILY_SENSOR_TAMPER_STATUS,
};

use super::*;
use crate::storage_types::sanitize_object_part;

const MAX_EVENT_LINEAGES: usize = 4096;

impl StorageEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_notification_history(
        &self,
        target: &EventHypothesis,
        sensors: &[SensorId],
        history: &PublishedCanonicalBatchSet,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<BTreeSet<u64>, DaemonError> {
        let mut chains = BTreeMap::<EventId, Vec<EventHypothesis>>::new();
        let mut tamper = SensorTamperStatus::default();
        let domains = target
            .evidence
            .iter()
            .map(|edge| edge.failure_domain.as_str())
            .collect::<BTreeSet<_>>();
        let mut target_sequences = BTreeSet::new();
        let mut current = BTreeMap::new();
        // Retain only the immediately preceding conflict per contributing
        // coverage object. Older release advisories had zero active conflicts.
        let mut holds = BTreeMap::new();
        let mut explicit_tamper = Vec::new();
        for (batch, receipt) in &history.selection.batches {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            for delta in &batch.deltas {
                if cx.is_cancel_requested(tree)? {
                    return Err(fss_projection_store::CombinerError::Cancelled.into());
                }
                current.insert(delta.object_id.clone(), ObjectRevision::from(delta));
                let prior_hold = holds.remove(&delta.object_id);
                match delta.family.as_str() {
                    FAMILY_EVENT_REVISION => {
                        let record = self.notification_history_record(delta, budget, deletions)?;
                        let ProjectionRecordPayload::EventRevision(payload) = record.payload else {
                            return Err(invalid(
                                "native notification event history has a mismatched payload family",
                            ));
                        };
                        if !chains.contains_key(&payload.event_id)
                            && chains.len() >= MAX_EVENT_LINEAGES
                        {
                            return Err(invalid(
                                "native notification event history exceeds its lineage bound",
                            ));
                        }
                        let legacy = record.legacy_event.is_some();
                        let event = match record.legacy_event {
                            Some(event) => event,
                            None => EventHypothesis::from_revision_bytes(
                                &self.notification_metadata(payload.event_root, budget)?,
                            )?,
                        };
                        let chain = chains.entry(payload.event_id.clone()).or_default();
                        if chain.len() >= MAX_LINEAGE_DEPTH
                            || event.revision != chain.len() as u64 + 1
                        {
                            return Err(invalid(
                                "native notification history omits or duplicates an event revision",
                            ));
                        }
                        chain.push(event);
                        if legacy {
                            verify_migrated_revision(delta, &payload, chain)?;
                        } else {
                            verify_native_revision(delta, &payload, chain)?;
                        }
                        let event = chain
                            .last()
                            .ok_or_else(|| invalid("native event history is empty"))?;
                        // Commit order is the shared ledger-wide ordinal. This allows only
                        // later, evidenced, identity-matching restorations to retire a report.
                        apply_evidence_batch(
                            &mut tamper,
                            &event.evidence,
                            receipt.sequence,
                            Some(event.interval),
                        );
                        if event.event_id == target.event_id {
                            target_sequences.insert(receipt.sequence);
                        }
                    }
                    FAMILY_COVERAGE_WITNESS => {
                        let ProjectionRecordPayload::CoverageWitness(coverage) = self
                            .notification_history_record(delta, budget, deletions)?
                            .payload
                        else {
                            return Err(invalid(
                                "native notification health history has a mismatched payload family",
                            ));
                        };
                        if delta.plane != Plane::Authority || delta.validity != coverage.window {
                            return Err(invalid(
                                "native notification health state lacks canonical authority",
                            ));
                        }
                        if !sensors.contains(&coverage.sensor_id) {
                            continue;
                        }
                        let release = prior_hold.is_some_and(|prior| {
                            fss_reference::retained_source::native::extends_health_hold(
                                &prior,
                                &coverage,
                                delta.witness_digest.is_some(),
                            )
                        });
                        if coverage.health_conflicts > 0 || release {
                            let is_current = history.current_revisions.get(&delta.object_id)
                                == Some(&ObjectRevision::from(delta));
                            if coverage.window.overlaps(target.interval) || is_current {
                                return Err(invalid(
                                    "native notification source has a current or historical health conflict",
                                ));
                            }
                            if coverage.health_conflicts > 0 {
                                holds.insert(delta.object_id.clone(), coverage);
                            }
                        }
                        // Offline / NotObservable by itself is not a retroactive health
                        // failure: a clean recorder stop preserves the recorded source.
                    }
                    FAMILY_SENSOR_TAMPER_STATUS => {
                        if history.current_revisions.get(&delta.object_id)
                            != Some(&ObjectRevision::from(delta))
                        {
                            continue;
                        }
                        let ProjectionRecordPayload::SensorTamper(status) = self
                            .notification_history_record(delta, budget, deletions)?
                            .payload
                        else {
                            return Err(invalid(
                                "native notification tamper status has a mismatched payload family",
                            ));
                        };
                        if delta.plane != Plane::Authority {
                            return Err(invalid(
                                "native notification tamper status lacks authority",
                            ));
                        }
                        if status.tamper_open {
                            explicit_tamper.push(status.event_id);
                        }
                    }
                    FAMILY_DELETION_TOMBSTONE => {
                        let ProjectionRecordPayload::DeletionTombstone(deletion) = self
                            .notification_history_record(delta, budget, deletions)?
                            .payload
                        else {
                            return Err(invalid(
                                "native notification deletion history has a mismatched payload family",
                            ));
                        };
                        let deleted = match deletion.target {
                            DeletionTarget::Event(ref event) => event == &target.event_id,
                            DeletionTarget::Object(ref object) => {
                                holds.remove(object);
                                object == &event_object_id(&target.event_id)?
                            }
                            DeletionTarget::Coverage {
                                ref sensor_id,
                                ref zone_id,
                            } => {
                                holds.remove(&crate::storage_types::coverage_object_id(
                                    sensor_id, zone_id,
                                )?);
                                false
                            }
                            _ => false,
                        };
                        if deleted {
                            return Err(invalid(
                                "native notification event has a canonical deletion",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        if current != history.current_revisions {
            return Err(invalid(
                "native notification complete history differs from canonical current objects",
            ));
        }
        for chain in chains.values() {
            EventHypothesis::verify_chain(chain)
                .map_err(|_| invalid("native notification history has invalid event lineage"))?;
        }
        if chains.get(&target.event_id).and_then(|chain| chain.last()) != Some(target) {
            return Err(invalid(
                "native notification event is superseded or absent from complete history",
            ));
        }
        if tamper
            .open_domains
            .iter()
            .any(|domain| domains.contains(domain.as_str()))
        {
            return Err(invalid(
                "native notification failure domain has an open canonical tamper report",
            ));
        }
        for event_id in explicit_tamper {
            let chain = chains
                .get(&event_id)
                .ok_or_else(|| invalid("open tamper status has no complete event lineage"))?;
            if chain
                .iter()
                .flat_map(|event| &event.evidence)
                .any(|edge| domains.contains(edge.failure_domain.as_str()))
            {
                return Err(invalid(
                    "native notification failure domain has an active tamper authority object",
                ));
            }
        }
        Ok(target_sequences)
    }
}

fn verify_native_revision(
    delta: &EvidenceDelta,
    payload: &EventRevisionPayload,
    chain: &[EventHypothesis],
) -> Result<(), DaemonError> {
    let event = chain
        .last()
        .ok_or_else(|| invalid("empty native notification event chain"))?;
    let expected = EventRevisionPayload {
        event_id: event.event_id.clone(),
        revision: event.revision,
        state: event.state,
        kind: event.kind,
        zones: event.zone_ids.clone(),
        sensor_ids: payload.sensor_ids.clone(),
        interval: event.interval,
        event_root: event.revision_digest(),
        supersedes: event.supersedes,
        corroborated: event.state == EventState::Corroborated,
        tamper_open: compute_sensor_tamper_status(chain.iter(), None).has_open_tamper(),
    };
    if payload != &expected
        || delta.object_id != event_object_id(&event.event_id)?
        || delta.plane != Plane::Cognition
        || delta.operation_id.is_some()
        || delta.witness_digest != Some(event.revision_digest())
        || delta.validity != event.interval
        || delta.new_generation != event.revision
        || delta.prior_generation != (event.revision > 1).then_some(event.revision - 1)
        || payload.sensor_ids.is_empty()
        || payload.sensor_ids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid(
            "native notification event history differs from its canonical admission contract",
        ));
    }
    Ok(())
}

fn verify_migrated_revision(
    delta: &EvidenceDelta,
    payload: &EventRevisionPayload,
    chain: &[EventHypothesis],
) -> Result<(), DaemonError> {
    let event = chain
        .last()
        .ok_or_else(|| invalid("empty migrated notification event chain"))?;
    let mut sensors = event
        .evidence
        .iter()
        .filter_map(|edge| SensorId::parse(&edge.failure_domain).ok())
        .collect::<Vec<_>>();
    sensors.sort();
    sensors.dedup();
    let expected = EventRevisionPayload {
        event_id: event.event_id.clone(),
        revision: event.revision,
        state: event.state,
        kind: event.kind,
        zones: event.zone_ids.clone(),
        sensor_ids: sensors,
        interval: event.interval,
        event_root: delta.payload_digest,
        supersedes: event.supersedes,
        corroborated: matches!(
            event.state,
            EventState::Corroborated
                | EventState::Adjudicated
                | EventState::AlertDelivered
                | EventState::Resolved
        ),
        // This is the historical projection adapter's summary, never a tamper clearance.
        // The complete original evidence is applied in ledger order above.
        tamper_open: false,
    };
    if payload != &expected
        || delta.object_id != ObjectId::parse(format!("object:event:{}", event.event_id))?
        || delta.plane != Plane::Authority
        || delta.operation_id.is_some()
        || delta.witness_digest != Some(event.revision_digest())
        || delta.validity != event.interval
        || delta.new_generation != event.revision
        || delta.prior_generation != (event.revision > 1).then_some(event.revision - 1)
    {
        return Err(invalid(
            "migrated notification event differs from its original admission contract",
        ));
    }
    Ok(())
}

fn event_object_id(event: &EventId) -> Result<ObjectId, DaemonError> {
    Ok(ObjectId::parse(format!(
        "obj:event:{}",
        sanitize_object_part(event.as_str())
    ))?)
}
