#![forbid(unsafe_code)]
//! Canonical discovery and root-last native attestation publication.

use super::*;

impl StorageEngine {
    pub(super) fn reconciliation_publication_locked(
        &self,
        operation: &OperationId,
        kind: NativeNotificationReconciliationSlot,
        history: &PublishedCanonicalBatchSet,
    ) -> Result<Option<NativeNotificationReconciliationPublication>, DaemonError> {
        let slot = slot_name(operation, kind)?;
        let object = root_reachability_object_id(&slot)
            .map_err(|_| invalid("native reconciliation root identity is invalid"))?;
        let Some(revision) = history.current_revisions.get(&object) else {
            // The complete genesis-to-current inventory proves this slot has never existed.
            return Ok(None);
        };
        if revision.generation != 1
            || revision.family != ROOT_REACHABILITY_FAMILY
            || revision.plane != Plane::Authority
        {
            return Err(invalid(
                "native reconciliation slot was changed or retracted",
            ));
        }
        let mut publication_delta = None;
        for (batch, receipt) in &history.selection.batches {
            for delta in &batch.deltas {
                if delta.object_id != object {
                    continue;
                }
                if publication_delta.replace((batch, receipt, delta)).is_some() {
                    return Err(invalid("native reconciliation slot is not append-only"));
                }
            }
        }
        let (batch, receipt, delta) = publication_delta
            .ok_or_else(|| invalid("native reconciliation slot lacks canonical publication"))?;
        if ObjectRevision::from(delta) != *revision
            || delta.delta_id != format!("delta:local-root:{slot}")
            || delta.prior_generation.is_some()
            || delta.witness_digest.is_some()
            || delta.operation_id.is_some()
            || !batch.children.contains(&delta.payload_digest)
        {
            return Err(invalid(
                "native reconciliation root linkage is inconsistent",
            ));
        }
        let budget = PackReadBudget::new(MAX_RECORD_BYTES + MAX_MANIFEST_BYTES);
        let manifest_bytes =
            self.reconciliation_metadata(delta.payload_digest, MAX_MANIFEST_BYTES, &budget)?;
        let manifest = ObjectManifest::from_canonical_bytes(&manifest_bytes)
            .map_err(|_| invalid("native reconciliation manifest is malformed"))?;
        if manifest.root() != delta.payload_digest
            || manifest.kind() != slot.as_str()
            || manifest.children().len() != 1
            || manifest.metadata_digest().is_some()
        {
            return Err(invalid(
                "native reconciliation manifest does not name its immutable record",
            ));
        }
        let digest = manifest.children()[0];
        let bytes = self.reconciliation_metadata(digest, MAX_RECORD_BYTES, &budget)?;
        let record = NativeNotificationReconciliationRecord::from_canonical_bytes(&bytes)
            .map_err(|_| invalid("native reconciliation retained record is malformed"))?;
        if record.record_digest() != digest
            || record.canonical_bytes() != bytes.as_slice()
            || record.operation_id() != operation
            || record.slot() != kind
            || record.basis().operation_id() != operation
            || record.basis().deployment_id() != self.site_id
            || delta.validity != CaptureInterval::point(record.prepared().prepared_at)
        {
            return Err(invalid(
                "native reconciliation record differs from its canonical linkage",
            ));
        }
        let original = record.basis().head();
        let basis_is_retained = history
            .selection
            .batches
            .iter()
            .any(|(_, observed)| anchor(observed) == original);
        if !basis_is_retained
            || original.commit_sequence.checked_add(1) != Some(receipt.sequence)
            || batch.basis_anchor.commit_sequence != original.commit_sequence
            || batch.basis_anchor.state_root != original.authority_root
        {
            return Err(invalid(
                "native reconciliation publication does not extend its exact preview head",
            ));
        }
        Ok(Some(NativeNotificationReconciliationPublication {
            record,
            head: anchor(receipt),
            already_published: true,
        }))
    }

    pub(super) fn publish_reconciliation_locked(
        &self,
        record: &NativeNotificationReconciliationRecord,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
    ) -> Result<NativeNotificationReconciliationPublication, DaemonError> {
        if record.canonical_bytes().len() as u64 > MAX_RECORD_BYTES
            || ContentDigest::sha256(record.canonical_bytes()) != record.record_digest()
        {
            return Err(invalid(
                "native reconciliation record exceeds its immutable byte contract",
            ));
        }
        let slot = slot_name(record.operation_id(), record.slot())?;
        let object = root_reachability_object_id(&slot)
            .map_err(|_| invalid("native reconciliation root identity is invalid"))?;
        let manifest = ObjectManifest::new(slot.as_str(), [record.record_digest()], None)
            .map_err(|_| invalid("native reconciliation record manifest is invalid"))?;
        let manifest_bytes = manifest.canonical_bytes();
        if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(invalid(
                "native reconciliation manifest exceeds its byte bound",
            ));
        }
        let proposal = CommitProposal {
            request_digest: record.record_digest(),
            sensor_scope: "notification:reconciliation".to_owned(),
            objects: vec![
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    record.canonical_bytes().to_vec(),
                    record.record_digest(),
                ),
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    manifest_bytes,
                    manifest.root(),
                ),
            ],
            deltas: vec![EvidenceDelta {
                delta_id: format!("delta:local-root:{slot}"),
                family: ROOT_REACHABILITY_FAMILY.to_owned(),
                object_id: object.clone(),
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::point(record.prepared().prepared_at),
                plane: Plane::Authority,
                payload_digest: manifest.root(),
                witness_digest: None,
                operation_id: None,
            }],
            batch_id_prefix: "native-alert-reconcile".to_owned(),
        };
        // The common sink durably writes both child and manifest before its one authority
        // append, then materializes the matching projection. Ambiguous publication never enters
        // the journal callback; reopening can discover this immutable slot without duplicating it.
        require_commit(cx, tree, record.operation_id(), now, began)?;
        let committed = self.combiner.submit_with_authority(cx, tree, proposal)?;
        self.record_object_generation(object, 1)?;
        let history = self.reconciliation_history()?;
        let mut publication = self
            .reconciliation_publication_locked(record.operation_id(), record.slot(), &history)?
            .ok_or_else(|| invalid("native reconciliation durable publication is missing"))?;
        if publication.record().canonical_bytes() != record.canonical_bytes()
            || publication.head.commit_sequence != committed.commit_sequence
            || publication.head.authority_root != committed.authority_root
            || publication.head.history_root != committed.history_root
            || publication.head.high_water_digest != committed.batch_digest
        {
            return Err(invalid(
                "native reconciliation publication differs from its commit receipt",
            ));
        }
        self.reconciliation_current_fence(&history, Some(record.basis().publication_store_pin()))?;
        publication.already_published = false;
        Ok(publication)
    }
}
