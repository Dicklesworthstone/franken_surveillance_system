#![forbid(unsafe_code)]
//! One atomic native commit for the statement's provenance and cognition successor.

use fss_core::EvidenceDelta;
use fss_projection_store::CombinerError;

use super::model::{review_object, review_slot};
use super::*;

impl StorageEngine {
    pub(super) fn publish_event_review(
        &mut self,
        preview: NativeEventReviewPreview,
        effects: &DurableEffectJournal,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
    ) -> Result<NativeEventReviewReport, NativeEventReviewError> {
        let event = preview.review.event();
        let statement = preview.review.record();
        let inner = statement.provenance_manifest()?;
        let outer = preview.native.manifest()?;
        let native_bytes = preview.native.bytes();
        if native_bytes.len() as u64 > MAX_NATIVE_RECORD_BYTES
            || inner.canonical_bytes().len() as u64 > MAX_MANIFEST_BYTES
            || outer.canonical_bytes().len() as u64 > MAX_MANIFEST_BYTES
        {
            return Err(ReviewError::Limit.into());
        }
        NativeReviewRecord::decode(&native_bytes, preview.native.digest())?;
        let event_bytes = event.to_revision_bytes()?;
        if event_bytes.len() as u64 > MAX_EVENT_BYTES {
            return Err(ReviewError::Limit.into());
        }
        let payload_bytes = ProjectionRecordPayload::EventRevision(EventRevisionPayload {
            event_id: event.event_id.clone(),
            revision: event.revision,
            state: event.state,
            kind: event.kind,
            zones: event.zone_ids.clone(),
            sensor_ids: preview.sensors.clone(),
            interval: event.interval,
            event_root: event.revision_digest(),
            supersedes: event.supersedes,
            corroborated: false,
            tamper_open: preview.tamper_open,
        })
        .encode_bytes()
        .map_err(DaemonError::from)?;
        let payload_digest = ContentDigest::sha256(&payload_bytes);
        let object = event_object(&event.event_id)?;
        let slot = review_slot(statement.digest())?;
        let root_object = review_object(statement.digest())?;
        let sequence = self.alloc_delta_seq();
        let prior_generation = event
            .revision
            .checked_sub(1)
            .filter(|generation| *generation != 0)
            .ok_or(ReviewError::CustodyMismatch)?;
        let proposal = CommitProposal {
            request_digest: preview.approval(),
            sensor_scope: format!("event:{}", event.event_id),
            objects: vec![
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    event_bytes,
                    event.revision_digest(),
                ),
                OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, payload_bytes, payload_digest),
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    statement.to_bytes(),
                    statement.digest(),
                ),
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    inner.canonical_bytes(),
                    inner.root(),
                ),
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    native_bytes,
                    preview.native.digest(),
                ),
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    outer.canonical_bytes(),
                    outer.root(),
                ),
            ],
            deltas: vec![
                EvidenceDelta {
                    delta_id: format!("delta:event:{sequence}"),
                    family: FAMILY_EVENT_REVISION.to_owned(),
                    object_id: object.clone(),
                    prior_generation: Some(prior_generation),
                    new_generation: event.revision,
                    validity: event.interval,
                    plane: Plane::Cognition,
                    payload_digest,
                    witness_digest: Some(event.revision_digest()),
                    operation_id: None,
                },
                EvidenceDelta {
                    delta_id: format!("delta:local-root:{slot}"),
                    family: ROOT_REACHABILITY_FAMILY.to_owned(),
                    object_id: root_object.clone(),
                    prior_generation: None,
                    new_generation: 1,
                    validity: event.interval,
                    plane: Plane::Authority,
                    payload_digest: outer.root(),
                    witness_digest: None,
                    operation_id: None,
                },
            ],
            batch_id_prefix: format!("event-review-{sequence}"),
        };
        // Acquire every fallible bookkeeping guard before the durable append. The exclusive
        // effect descriptor remains held through it; this module never writes to that journal.
        let generation_store = Arc::clone(&self.object_generations);
        let mut generations = generation_store
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "object_generations",
            })?;
        if generations.get(&object).copied() != Some(prior_generation)
            || generations.contains_key(&root_object)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        require_commit(cx, tree, &event.event_id, now, began)?;
        effects.verify_read_head_bounded(MAX_EFFECT_BYTES)?;
        require_no_open_effects(effects)?;
        if effects.last_root() != preview.native.basis.effect_root {
            return Err(ReviewError::StaleApproval.into());
        }
        self.review_owner_fence(&preview.native.basis, effects)?;
        self.review_head_fence(
            preview.native.basis.head,
            Some(preview.native.basis.publication_pin),
        )?;
        require_commit(cx, tree, &event.event_id, now, began)?;
        let receipt = match self.combiner.submit_with_authority(cx, tree, proposal) {
            Ok(committed) => receipt_from_coalesced(committed),
            Err(error) => {
                if !matches!(
                    error,
                    CombinerError::InvalidConfig(_)
                        | CombinerError::InvalidProposal(_)
                        | CombinerError::QueueFull { .. }
                        | CombinerError::DuplicateObjectInProposal { .. }
                        | CombinerError::GenerationConflict { .. }
                        | CombinerError::Cancelled
                        | CombinerError::Shutdown
                ) {
                    self.retention_reopen_required = true;
                }
                // In particular, CommittedProjectionFailed keeps its receipt. No fallible
                // reread after success can turn durable publication into a plain refusal.
                return Err(DaemonError::from(error).into());
            }
        };
        generations.insert(object, event.revision);
        generations.insert(root_object, 1);
        drop(generations);
        let _ = self.live_search.ingest_committed_event(
            receipt.commit_sequence,
            receipt.authority_root,
            1,
            1,
            event,
        );
        let retention_refresh_failure = self.refresh_retention_pins().err().map(|error| {
            self.retention_reopen_required = true;
            format!(
                "{}: reopen storage to rebuild retention pins",
                error.error_id()
            )
        });
        Ok(NativeEventReviewReport {
            preview,
            receipt,
            published: true,
            retention_refresh_failure,
        })
    }
}
