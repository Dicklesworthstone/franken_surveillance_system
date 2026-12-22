#![forbid(unsafe_code)]
//! Immutable event publication admission against retained canonical history.

#[cfg(test)]
mod tests;

use fss_core::ObjectRevision;
use fss_core::event::{MAX_LINEAGE_DEPTH, compute_sensor_tamper_status};
use fss_ledger::ReceiptProofBudget;
use fss_pack::PackReadBudget;

use super::*;

const MAX_EVENT_OBJECT_BYTES: u64 = 1024 * 1024;
const MAX_EVENT_LINEAGE_READ_BYTES: u64 = 64 * 1024 * 1024;

pub(super) enum EventAdmission {
    Append { tamper_open: bool },
    AlreadyCommitted(StorageCommitReceipt),
}

/// A predecessor from the same verified publication walk as the selected event.
pub(super) struct CommittedPredecessor {
    pub(super) event: EventHypothesis,
    pub(super) receipt: StorageCommitReceipt,
}

impl StorageEngine {
    /// The caller holds the retention/publication gate for this complete check and append.
    /// Query rows select candidates; only exact retained canonical batches authorize them.
    pub(super) fn admit_event_revision(
        &self,
        event: &EventHypothesis,
        sensor_ids: &[SensorId],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<EventAdmission, DaemonError> {
        self.admit_event_revision_with_predecessor(event, sensor_ids, cx, tree, |_| false)
            .map(|(admission, _)| admission)
    }

    /// Retain at most the first matching predecessor of an already committed
    /// revision. No selection escapes before full chain and anchor validation.
    /// The caller holds the same publication gate as for ordinary admission.
    pub(super) fn admit_event_revision_with_predecessor(
        &self,
        event: &EventHypothesis,
        sensor_ids: &[SensorId],
        cx: &AuthorityCx,
        tree: &RegionTree,
        select: impl Fn(&EventHypothesis) -> bool,
    ) -> Result<(EventAdmission, Option<CommittedPredecessor>), DaemonError> {
        event
            .verify()
            .map_err(|_| invalid("invalid event revision"))?;
        if event.revision as u128 > MAX_LINEAGE_DEPTH as u128 {
            return Err(invalid("event lineage exceeds its verified revision bound"));
        }
        let snapshot = self.projection.try_snapshot_latest()?;
        let anchor = snapshot.anchor();
        let object_id = ObjectId::parse(format!(
            "obj:event:{}",
            sanitize_object_part(event.event_id.as_str())
        ))?;
        let Some(head) = snapshot.get_event(&event.event_id) else {
            if event.revision != 1 || event.supersedes.is_some() {
                return Err(invalid("event successor has no committed genesis"));
            }
            if self
                .object_generations
                .lock()
                .map_err(|_| DaemonError::LockPoisoned {
                    component: "object_generations",
                })?
                .contains_key(&object_id)
            {
                return Err(invalid("event object identity is already occupied"));
            }
            EventHypothesis::verify_chain(std::slice::from_ref(event))
                .map_err(|_| invalid("event genesis violates lineage rules"))?;
            return Ok((
                EventAdmission::Append {
                    tamper_open: compute_sensor_tamper_status(std::iter::once(event), None)
                        .has_open_tamper(),
                },
                None,
            ));
        };
        if head.revision == 0
            || head.revision as u128 > MAX_LINEAGE_DEPTH as u128
            || event.revision > head.revision.saturating_add(1)
        {
            return Err(invalid(
                "event publication skips a revision or exceeds its lineage bound",
            ));
        }
        let mut projected_revisions = Vec::with_capacity(head.revision as usize);
        let mut sequences = Vec::with_capacity(head.revision as usize);
        for revision in 1..=head.revision {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let projected = snapshot
                .get_event_revision(&event.event_id, revision)
                .ok_or_else(|| invalid("event lineage has a missing revision"))?;
            sequences.push(projected.committed_sequence);
            projected_revisions.push((revision, projected));
        }
        sequences.sort_unstable();
        sequences.dedup();
        // All selected revisions share one canonical suffix walk and one published-head
        // fence. Busy camera histories are charged once, never once per event revision.
        let history_budget = ReceiptProofBudget {
            max_epochs: MAX_LINEAGE_DEPTH as u64 * 16,
            max_records: 262_144,
            max_bytes: 256 * 1024 * 1024,
        };
        let publication = self
            .combiner
            .verified_batches_at(&sequences, history_budget)
            .map_err(event_history_proof_error)?
            .ok_or_else(|| invalid("event lineage lacks canonical publication"))?;
        if publication.anchor != anchor {
            return Err(invalid(
                "event query and canonical publication anchors differ",
            ));
        }
        let pack_budget = PackReadBudget::new(MAX_EVENT_LINEAGE_READ_BYTES);
        let mut chain = Vec::with_capacity(head.revision as usize + 1);
        let mut replay = None;
        let mut predecessor = None;
        for (revision, projected) in projected_revisions {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let selected_index = publication
                .selection
                .batches
                .binary_search_by_key(&projected.committed_sequence, |(_, receipt)| {
                    receipt.sequence
                })
                .map_err(|_| invalid("event revision lacks canonical publication"))?;
            let (batch, receipt) = &publication.selection.batches[selected_index];
            let stored_bytes = self.read_event_metadata(projected.event_root, &pack_budget)?;
            let stored = EventHypothesis::from_revision_bytes(&stored_bytes)
                .map_err(|_| invalid("retained event revision is invalid"))?;
            if stored.event_id != event.event_id
                || stored.revision != revision
                || projected.event_id != stored.event_id
                || projected.revision != stored.revision
                || projected.state != stored.state
                || projected.supersedes != stored.supersedes
            {
                return Err(invalid("event query revision differs from retained event"));
            }
            let payload_bytes =
                self.read_event_metadata(projected.revision_digest, &pack_budget)?;
            let ProjectionRecordPayload::EventRevision(payload) =
                ProjectionRecordPayload::decode_bytes(&payload_bytes)?
            else {
                return Err(invalid("event projection payload has the wrong family"));
            };
            chain.push(stored);
            let stored = chain.last().ok_or_else(|| invalid("empty event lineage"))?;
            let tamper_open = compute_sensor_tamper_status(chain.iter(), None).has_open_tamper();
            let expected_payload = ProjectionRecordPayload::EventRevision(EventRevisionPayload {
                event_id: stored.event_id.clone(),
                revision: stored.revision,
                state: stored.state,
                kind: stored.kind,
                zones: stored.zone_ids.clone(),
                sensor_ids: payload.sensor_ids.clone(),
                interval: stored.interval,
                event_root: stored.revision_digest(),
                supersedes: stored.supersedes,
                corroborated: stored.state == EventState::Corroborated,
                tamper_open,
            })
            .encode_bytes()?;
            if payload_bytes != expected_payload
                || projected.payload_bytes != payload_bytes.len() as u64
            {
                return Err(invalid(
                    "event publication metadata differs from its complete lineage",
                ));
            }
            let mut matching = batch.deltas.iter().filter(|delta| {
                delta.object_id == object_id
                    && delta.family == FAMILY_EVENT_REVISION
                    && delta.plane == Plane::Cognition
                    && delta.operation_id.is_none()
                    && delta.payload_digest == projected.revision_digest
                    && delta.witness_digest == Some(projected.event_root)
                    && delta.validity == stored.interval
                    && delta.new_generation == revision
                    && delta.prior_generation == (revision > 1).then_some(revision - 1)
            });
            let delta = matching
                .next()
                .ok_or_else(|| invalid("event revision has no exact canonical delta"))?;
            if matching.next().is_some() {
                return Err(invalid("event revision publication is ambiguous"));
            }
            if revision == head.revision
                && (publication.current_revisions.get(&object_id)
                    != Some(&ObjectRevision::from(delta))
                    || head.event_id != stored.event_id
                    || head.event_root != projected.event_root
                    || head.revision_digest != projected.revision_digest
                    || head.committed_sequence != projected.committed_sequence
                    || head.state != stored.state
                    || head.kind != stored.kind
                    || head.interval != stored.interval
                    || head.zones != payload.zones
                    || head.sensor_ids != payload.sensor_ids
                    || head.corroborated != payload.corroborated
                    || head.tamper_open != tamper_open
                    || head.payload_bytes != projected.payload_bytes)
            {
                return Err(invalid(
                    "event head is not the current canonical publication",
                ));
            }
            let original_receipt = || StorageCommitReceipt {
                commit_sequence: receipt.sequence,
                batch_id: receipt.batch_id.clone(),
                authority_root: receipt.anchor.state_root,
                history_root: receipt.history_root,
                batch_digest: receipt.batch_digest,
                checkpoint_failure: None,
                projection_snapshot_failure: None,
                fsyncs_executed: 0,
            };
            if revision == event.revision {
                if event.to_revision_bytes()? != stored_bytes
                    || sensor_ids != payload.sensor_ids.as_slice()
                {
                    return Err(invalid("conflicting immutable event revision"));
                }
                replay = Some(original_receipt());
            } else if revision < event.revision && predecessor.is_none() && select(stored) {
                predecessor = Some((chain.len() - 1, original_receipt()));
            }
        }
        EventHypothesis::verify_chain(&chain)
            .map_err(|_| invalid("committed event lineage violates revision or state rules"))?;
        if self.projection.try_snapshot_latest()?.anchor() != anchor {
            return Err(invalid("event publication anchor changed during admission"));
        }
        if let Some(receipt) = replay {
            let prior = predecessor.map(|(index, receipt)| CommittedPredecessor {
                event: chain.swap_remove(index),
                receipt,
            });
            return Ok((EventAdmission::AlreadyCommitted(receipt), prior));
        }
        chain.push(event.clone());
        EventHypothesis::verify_chain(&chain)
            .map_err(|_| invalid("event successor violates immutable lineage rules"))?;
        Ok((
            EventAdmission::Append {
                tamper_open: compute_sensor_tamper_status(chain.iter(), None).has_open_tamper(),
            },
            None,
        ))
    }

    fn read_event_metadata(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("event revision metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > MAX_EVENT_OBJECT_BYTES {
            return Err(invalid(
                "event revision metadata exceeds its kind or byte bound",
            ));
        }
        self.pack_store
            .read_verified_with_budget(&digest, budget)
            .map_err(|error| match error {
                fss_pack::PackError::ReadLimitExceeded { .. } => {
                    DaemonError::EventHistoryBudgetExhausted
                }
                other => other.into(),
            })
    }
}

fn event_history_proof_error(error: fss_projection_store::CombinerError) -> DaemonError {
    match error {
        fss_projection_store::CombinerError::Ledger(
            fss_ledger::EpochLedgerError::ReceiptProofLimitExceeded { .. },
        ) => DaemonError::EventHistoryBudgetExhausted,
        other => other.into(),
    }
}

fn invalid(detail: &str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
