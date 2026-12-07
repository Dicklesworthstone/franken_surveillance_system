#![forbid(unsafe_code)]
//! Canonical native lineage and immutable operator provenance verification.

use fss_core::event::{MAX_LINEAGE_DEPTH, compute_sensor_tamper_status};

use super::model::{review_object, review_slot};
use super::*;

pub(super) struct NativeRevision {
    pub(super) event: EventHypothesis,
    pub(super) sensors: Vec<SensorId>,
    pub(super) anchor: LedgerAnchor,
    pub(super) receipt: StorageCommitReceipt,
}

pub(super) struct NativeLineage {
    pub(super) revisions: Vec<NativeRevision>,
    pub(super) current_review: Option<NativeReviewRecord>,
    pub(super) review_bases: Vec<NativeReviewBasis>,
}

impl StorageEngine {
    pub(super) fn review_history(
        &self,
    ) -> Result<PublishedCanonicalBatchSet, NativeEventReviewError> {
        let history = self
            .combiner
            .verified_history(HISTORY_BUDGET)
            .map_err(DaemonError::from)?
            .ok_or(ReviewError::CustodyMismatch)?;
        if history.selection.batches.len() > MAX_REVIEW_LEDGER_BATCHES {
            return Err(ReviewError::Limit.into());
        }
        self.review_head_fence(history.anchor, None)?;
        Ok(history)
    }

    pub(super) fn review_metadata(
        &self,
        digest: ContentDigest,
        maximum: u64,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, NativeEventReviewError> {
        let location = self
            .pack_store
            .lookup(&digest)
            .map_err(DaemonError::from)?
            .ok_or(ReviewError::CustodyMismatch)?;
        if location.object_kind != PACK_KIND_METADATA || location.len > maximum {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let bytes = self
            .pack_store
            .read_verified_with_budget(&digest, budget)
            .map_err(DaemonError::from)?;
        if bytes.len() as u64 > maximum || ContentDigest::sha256(&bytes) != digest {
            return Err(ReviewError::CustodyMismatch.into());
        }
        Ok(bytes)
    }

    pub(super) fn review_lineage(
        &self,
        event: &EventId,
        history: &PublishedCanonicalBatchSet,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
    ) -> Result<NativeLineage, NativeEventReviewError> {
        let object = event_object(event)?;
        let snapshot = self
            .projection
            .try_snapshot_latest()
            .map_err(DaemonError::from)?;
        if snapshot.anchor() != history.anchor {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let head = snapshot
            .get_event(event)
            .ok_or(ReviewError::StaleRevision)?;
        let budget = PackReadBudget::new(MAX_REVIEW_HISTORY_BYTES as u64);
        let mut revisions = Vec::new();
        let mut chain = Vec::new();
        let mut latest_delta = None;
        let mut scanned = 0_usize;
        for (batch, receipt) in &history.selection.batches {
            require(
                cx,
                tree,
                event,
                RuntimeGrant::EventReviewPrepare,
                now,
                began,
            )?;
            for delta in &batch.deltas {
                scanned = scanned
                    .checked_add(1)
                    .filter(|count| *count <= MAX_HISTORY_DELTAS)
                    .ok_or(ReviewError::Limit)?;
                if delta.object_id != object {
                    continue;
                }
                if revisions.len() >= MAX_LINEAGE_DEPTH {
                    return Err(ReviewError::Limit.into());
                }
                let revision = revisions.len() as u64 + 1;
                if delta.family != FAMILY_EVENT_REVISION
                    || delta.plane != Plane::Cognition
                    || delta.operation_id.is_some()
                    || delta.new_generation != revision
                    || delta.prior_generation != (revision > 1).then_some(revision - 1)
                    || !batch.children.contains(&delta.payload_digest)
                {
                    return Err(ReviewError::CustodyMismatch.into());
                }
                let root = delta.witness_digest.ok_or(ReviewError::CustodyMismatch)?;
                // Native coalesced batches list delta payloads as children. Event bytes
                // are committed through the delta witness and the FSPP event_root, whose
                // exact digest and complete payload are independently checked below.
                let bytes = self.review_metadata(root, MAX_EVENT_BYTES, &budget)?;
                let stored =
                    EventHypothesis::from_revision_bytes(&bytes).map_err(ReviewError::Contract)?;
                let payload_bytes =
                    self.review_metadata(delta.payload_digest, MAX_EVENT_BYTES, &budget)?;
                let ProjectionRecordPayload::EventRevision(payload) =
                    ProjectionRecordPayload::decode_bytes(&payload_bytes)
                        .map_err(DaemonError::from)?
                else {
                    return Err(ReviewError::CustodyMismatch.into());
                };
                if stored.event_id != *event
                    || stored.revision != revision
                    || stored.revision_digest() != root
                    || stored.interval != delta.validity
                {
                    return Err(ReviewError::CustodyMismatch.into());
                }
                chain.push(stored.clone());
                let expected = ProjectionRecordPayload::EventRevision(EventRevisionPayload {
                    event_id: stored.event_id.clone(),
                    revision: stored.revision,
                    state: stored.state,
                    kind: stored.kind,
                    zones: stored.zone_ids.clone(),
                    sensor_ids: payload.sensor_ids.clone(),
                    interval: stored.interval,
                    event_root: root,
                    supersedes: stored.supersedes,
                    corroborated: stored.state == fss_core::EventState::Corroborated,
                    tamper_open: compute_sensor_tamper_status(chain.iter(), None).has_open_tamper(),
                })
                .encode_bytes()
                .map_err(DaemonError::from)?;
                if expected != payload_bytes {
                    return Err(ReviewError::CustodyMismatch.into());
                }
                let projected = snapshot
                    .get_event_revision(event, revision)
                    .ok_or(ReviewError::CustodyMismatch)?;
                if projected.event_id != *event
                    || projected.revision != revision
                    || projected.event_root != root
                    || projected.revision_digest != delta.payload_digest
                    || projected.state != stored.state
                    || projected.supersedes != stored.supersedes
                    || projected.committed_sequence != receipt.sequence
                    || projected.payload_bytes != payload_bytes.len() as u64
                {
                    return Err(ReviewError::CustodyMismatch.into());
                }
                if revision == head.revision
                    && (head.event_id != *event
                        || head.event_root != root
                        || head.revision_digest != delta.payload_digest
                        || head.state != stored.state
                        || head.kind != stored.kind
                        || head.interval != stored.interval
                        || head.zones != payload.zones
                        || head.sensor_ids != payload.sensor_ids
                        || head.corroborated != payload.corroborated
                        || head.tamper_open != payload.tamper_open
                        || head.committed_sequence != receipt.sequence
                        || head.payload_bytes != payload_bytes.len() as u64)
                {
                    return Err(ReviewError::CustodyMismatch.into());
                }
                latest_delta = Some(ObjectRevision::from(delta));
                revisions.push(NativeRevision {
                    event: stored,
                    sensors: payload.sensor_ids,
                    anchor: receipt.anchor.clone(),
                    receipt: original_receipt(receipt),
                });
            }
        }
        if revisions.is_empty()
            || head.revision != revisions.len() as u64
            || history.current_revisions.get(&object) != latest_delta.as_ref()
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        EventHypothesis::verify_chain(&chain).map_err(ReviewError::Transition)?;
        let mut current_review = None;
        let mut review_bases = Vec::new();
        for (index, revision) in revisions.iter().enumerate() {
            require(
                cx,
                tree,
                event,
                RuntimeGrant::EventReviewPrepare,
                now,
                began,
            )?;
            if revision.event.decision_path.policy_generation != review_policy_digest() {
                continue;
            }
            let retained =
                self.retained_event_review(&revisions, &chain, index, history, &budget)?;
            review_bases.push(retained.basis.clone());
            if index + 1 == revisions.len() {
                current_review = Some(retained);
            }
        }
        self.review_head_fence(history.anchor, None)?;
        Ok(NativeLineage {
            revisions,
            current_review,
            review_bases,
        })
    }

    fn retained_event_review(
        &self,
        revisions: &[NativeRevision],
        chain: &[EventHypothesis],
        index: usize,
        history: &PublishedCanonicalBatchSet,
        budget: &PackReadBudget,
    ) -> Result<NativeReviewRecord, NativeEventReviewError> {
        let predecessor_index = index.checked_sub(1).ok_or(ReviewError::CustodyMismatch)?;
        let predecessor = &revisions[predecessor_index];
        let revision = &revisions[index];
        let provenance = revision.event.decision_path.fingerprint;
        let inner_bytes = self.review_metadata(provenance, MAX_MANIFEST_BYTES, budget)?;
        let inner =
            ObjectManifest::from_canonical_bytes(&inner_bytes).map_err(ReviewError::from)?;
        let previous_root = predecessor.event.revision_digest();
        if inner.root() != provenance
            || inner.children().len() != 2
            || inner.metadata_digest().is_some()
            || !inner.children().contains(&previous_root)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let statement_digest = *inner
            .children()
            .iter()
            .find(|digest| **digest != previous_root)
            .ok_or(ReviewError::CustodyMismatch)?;
        let statement_bytes =
            self.review_metadata(statement_digest, MAX_REVIEW_RECORD_BYTES as u64, budget)?;
        let statement = ReviewRecord::from_bytes(&statement_bytes, statement_digest)?;
        if statement.previous_anchor() != &predecessor.anchor
            || statement.previous_event_root() != previous_root
            || statement.site() != self.site_id
            || statement.provenance_manifest()?.canonical_bytes() != inner_bytes
            || revision.sensors != predecessor.sensors
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let expected = derive_review_successor(statement.clone(), &chain[..index])?;
        if expected.event().to_revision_bytes()? != revision.event.to_revision_bytes()? {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let slot = review_slot(statement_digest)?;
        let object = review_object(statement_digest)?;
        let current = history
            .current_revisions
            .get(&object)
            .ok_or(ReviewError::CustodyMismatch)?;
        let mut publication = None;
        for (batch, receipt) in &history.selection.batches {
            for delta in &batch.deltas {
                if delta.object_id != object {
                    continue;
                }
                if publication.replace((batch, receipt, delta)).is_some() {
                    return Err(ReviewError::CustodyMismatch.into());
                }
            }
        }
        let (batch, receipt, delta) = publication.ok_or(ReviewError::CustodyMismatch)?;
        if *current != ObjectRevision::from(delta)
            || delta.family != ROOT_REACHABILITY_FAMILY
            || delta.delta_id != format!("delta:local-root:{slot}")
            || delta.plane != Plane::Authority
            || delta.prior_generation.is_some()
            || delta.new_generation != 1
            || delta.witness_digest.is_some()
            || delta.operation_id.is_some()
            || delta.validity != revision.event.interval
            || receipt.sequence != revision.receipt.commit_sequence
            || !batch.children.contains(&delta.payload_digest)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let outer_bytes = self.review_metadata(delta.payload_digest, MAX_MANIFEST_BYTES, budget)?;
        let outer =
            ObjectManifest::from_canonical_bytes(&outer_bytes).map_err(ReviewError::from)?;
        if outer.root() != delta.payload_digest
            || outer.kind() != slot.as_str()
            || outer.children().len() != 2
            || outer.metadata_digest().is_some()
            || !outer.children().contains(&provenance)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let record_digest = *outer
            .children()
            .iter()
            .find(|digest| **digest != provenance)
            .ok_or(ReviewError::CustodyMismatch)?;
        let bytes = self.review_metadata(record_digest, MAX_NATIVE_RECORD_BYTES, budget)?;
        let record = NativeReviewRecord::decode(&bytes, record_digest)?;
        if record.statement != statement
            || record.manifest()?.canonical_bytes() != outer_bytes
            || record.basis.site != self.site_id
            || record.basis.head.commit_sequence.checked_add(1) != Some(receipt.sequence)
            || record.basis.head.commit_sequence != batch.basis_anchor.commit_sequence
            || record.basis.head.authority_root != batch.basis_anchor.state_root
            || !history
                .selection
                .batches
                .iter()
                .any(|(_, prior)| anchor(prior) == record.basis.head)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        Ok(record)
    }
}
