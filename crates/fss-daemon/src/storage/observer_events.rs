#![forbid(unsafe_code)]
//! Native root-last publication of bounded historical observer metadata.
//!
//! Semantic plane: "authority". This boundary retains cognition without promoting it to
//! source custody, current privacy authorization, a physical observation, or effect authority.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fss_core::{
    CanonicalEncoder, ContentDigest, EvidenceDelta, LedgerAnchor, ObjectId, ObjectRevision, Plane,
    RegionTree,
};
use fss_ledger::ReceiptProofBudget;
use fss_pack::{PACK_KIND_METADATA, PACK_RECORD_OVERHEAD_LEN, PackReadBudget};
use fss_projection_store::{
    CombinerError, CommitProposal, HistoryChainMode, OwnedPackObject, ProjectionAnchor,
    ProjectionStore,
};
use fss_reference::observer_cognition::retained::{OBSERVER_EVENT_FAMILY, RetainedObserverEvent};
use fss_runtime::authority::AuthorityCx;

use super::{StorageCommitReceipt, StorageEngine, receipt_from_coalesced};
use crate::error::DaemonError;

/// One drain group stays atomic, including priority lifecycle outcomes and ordinary beats.
pub const MAX_OBSERVER_PUBLICATION_EVENTS: usize = 256;
/// Aggregate canonical metadata allowance for one publication, excluding pack framing.
pub const MAX_OBSERVER_PUBLICATION_BYTES: usize = 1024 * 1024;
/// Canonical identity of the ordered immutable record set submitted to native storage.
const OBSERVER_PUBLICATION_DOMAIN: &str = "fss.observer.native_publication.v1";

struct PreparedObserverRecord {
    bytes: Vec<u8>,
    delta: EvidenceDelta,
}

impl StorageEngine {
    /// Retains one complete bounded drain group through pack -> ledger -> projection publication.
    ///
    /// Exact duplicate records collapse to their shared immutable identity. A repeated complete
    /// group returns its original verified receipt, including after reopen. Mixing previously
    /// committed records with new records refuses instead of splitting the group. This preserves
    /// the catalog's conservative same-commit lifecycle invalidation when priority drains reorder
    /// outcomes. No answer bodies, provider logs, transcript references or media are written.
    ///
    /// An ambiguous append latches its exact request. Only a proven original publication clears
    /// that latch in-process; absence, corruption and exhausted proof budgets never permit resend.
    /// Reopening uses the storage engine's existing canonical recovery and incomplete-tail policy.
    pub fn publish_observer_events_with_authority(
        &mut self,
        events: &[RetainedObserverEvent],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StorageCommitReceipt, DaemonError> {
        checkpoint(cx, tree)?;
        if events.is_empty() || events.len() > MAX_OBSERVER_PUBLICATION_EVENTS {
            return Err(invalid("observer publication event count exceeds its bound"));
        }
        let mut prepared = BTreeMap::new();
        let mut total_bytes = 0_usize;
        for event in events {
            checkpoint(cx, tree)?;
            if event.site_id != self.site_id {
                return Err(invalid("observer publication belongs to another site"));
            }
            let bytes = event
                .encode()
                .map_err(|_| invalid("observer publication metadata is invalid"))?;
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .filter(|total| *total <= MAX_OBSERVER_PUBLICATION_BYTES)
                .ok_or_else(|| invalid("observer publication metadata exceeds its byte bound"))?;
            let digest = ContentDigest::sha256(&bytes);
            let identity = digest.to_text();
            let delta = EvidenceDelta {
                delta_id: format!("delta:observer-event:{identity}"),
                family: OBSERVER_EVENT_FAMILY.to_owned(),
                object_id: ObjectId::parse(format!("obj:observer-event:{identity}"))?,
                prior_generation: None,
                new_generation: 1,
                validity: event.validity(),
                plane: Plane::Cognition,
                payload_digest: digest,
                witness_digest: Some(digest),
                operation_id: None,
            };
            prepared
                .entry(digest)
                .or_insert(PreparedObserverRecord { bytes, delta });
        }

        let mut request = CanonicalEncoder::new();
        request.text(OBSERVER_PUBLICATION_DOMAIN);
        request.u32(prepared.len() as u32);
        for digest in prepared.keys() {
            request.digest(*digest);
        }
        let request_digest = ContentDigest::sha256(&request.finish_checked()?);
        let gate = Arc::clone(&self.retention_gate);
        let deletions = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        checkpoint(cx, tree)?;
        if self
            .pending_observer_request
            .is_some_and(|pending| pending != request_digest)
        {
            return Err(invalid("observer publication requires exact pending reconciliation"));
        }
        if !deletions.is_verified() {
            return Err(invalid("observer publication deletion authority is unverified"));
        }
        for digest in prepared.keys() {
            if !deletions.is_available(*digest) || self.pack_store.object_tombstone(digest)?.is_some() {
                return Err(invalid("observer metadata has committed deletion authority"));
            }
        }
        self.verify_observer_bases(events, cx, tree)?;

        // The generation cache selects a proof path; it never certifies a prior publication.
        let already_known = {
            let generations = self.object_generations.lock().map_err(|_| {
                DaemonError::LockPoisoned {
                    component: "object_generations",
                }
            })?;
            prepared
                .values()
                .any(|record| generations.contains_key(&record.delta.object_id))
        };
        if already_known || self.pending_observer_request.is_some() {
            let receipt = self
                .reconcile_observer_publication(&prepared, cx, tree)?
                .ok_or_else(|| invalid("observer publication has no exact reconciliation proof"))?;
            for record in prepared.values() {
                self.record_object_generation(record.delta.object_id.clone(), 1)?;
            }
            self.pending_observer_request = None;
            return Ok(receipt);
        }
        if self.is_quota_pinned() {
            return Err(DaemonError::StorageQuotaPinned {
                pinned_bytes: self.pinned_bytes.load(Ordering::Acquire),
                cap_bytes: self.retention_config.max_total_deployment_bytes,
            });
        }

        // Staged metadata is not a publication. Verify any existing pack identity before it
        // can be reused; an equal digest with a different kind is not interchangeable custody.
        let budget = metadata_budget();
        for (digest, record) in &prepared {
            checkpoint(cx, tree)?;
            if self.pack_store.lookup(digest)?.is_some() {
                self.verify_observer_metadata(*digest, &record.bytes, &budget)?;
            }
        }
        let proposal = CommitProposal {
            request_digest,
            sensor_scope: "observer:metadata".to_owned(),
            objects: prepared
                .iter()
                .map(|(digest, record)| {
                    OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, record.bytes.clone(), *digest)
                })
                .collect(),
            deltas: prepared.values().map(|record| record.delta.clone()).collect(),
            batch_id_prefix: "observer-events".to_owned(),
        };
        checkpoint(cx, tree)?;
        self.pending_observer_request = Some(request_digest);
        let committed = match self.combiner.submit_with_authority(cx, tree, proposal) {
            Ok(receipt) => receipt,
            Err(error) => {
                if error.is_definitely_not_appended() {
                    self.pending_observer_request = None;
                }
                return Err(error.into());
            }
        };
        for record in prepared.values() {
            self.record_object_generation(record.delta.object_id.clone(), 1)?;
        }
        self.pending_observer_request = None;
        Ok(receipt_from_coalesced(committed))
    }

    fn verify_observer_bases(
        &self,
        events: &[RetainedObserverEvent],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        let snapshot = self.projection.try_snapshot_latest()?;
        let head = snapshot.anchor();
        if snapshot.history_mode != HistoryChainMode::V2MerkleEpoch {
            return Err(invalid("observer publication requires native Merkle history"));
        }
        let genesis = ProjectionAnchor::genesis(
            &LedgerAnchor::genesis(&self.site_id),
            HistoryChainMode::V2MerkleEpoch,
        )?;
        let mut sequences = BTreeSet::new();
        for event in events {
            let basis = event.evidence_basis;
            if basis.commit_sequence > head.commit_sequence
                || (basis.commit_sequence == 0 && basis != genesis)
                || (basis.commit_sequence == head.commit_sequence && basis != head)
            {
                return Err(invalid("observer evidence basis is not a committed native prefix"));
            }
            if basis.commit_sequence > 0 {
                sequences.insert(basis.commit_sequence);
            }
        }
        // Selection already verifies the current canonical head. Do not spend a selection
        // slot on it when all 256 allowed records have distinct historical bases.
        if sequences.is_empty() && head.commit_sequence > 0 {
            sequences.insert(head.commit_sequence);
        }
        if sequences.is_empty() {
            return Ok(());
        }
        checkpoint(cx, tree)?;
        let publication = self
            .combiner
            .verified_batches_at(
                &sequences.into_iter().collect::<Vec<_>>(),
                ReceiptProofBudget::default(),
            )?
            .ok_or_else(|| invalid("observer evidence basis has no canonical receipt"))?;
        if publication.anchor != head {
            return Err(invalid("observer evidence basis changed during admission"));
        }
        for event in events {
            checkpoint(cx, tree)?;
            if event.evidence_basis.commit_sequence == 0 {
                continue;
            }
            let index = publication
                .selection
                .batches
                .binary_search_by_key(&event.evidence_basis.commit_sequence, |(_, receipt)| {
                    receipt.sequence
                })
                .map_err(|_| invalid("observer evidence basis receipt is absent"))?;
            let (_, receipt) = &publication.selection.batches[index];
            let exact = ProjectionAnchor {
                commit_sequence: receipt.sequence,
                authority_root: receipt.anchor.state_root,
                history_root: receipt.history_root,
                high_water_digest: receipt.batch_digest,
            };
            if exact != event.evidence_basis {
                return Err(invalid("observer evidence basis differs from canonical history"));
            }
        }
        Ok(())
    }

    fn reconcile_observer_publication(
        &self,
        prepared: &BTreeMap<ContentDigest, PreparedObserverRecord>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<StorageCommitReceipt>, DaemonError> {
        checkpoint(cx, tree)?;
        let history = self
            .combiner
            .verified_history(ReceiptProofBudget::default())?
            .ok_or_else(|| invalid("observer reconciliation requires complete canonical history"))?;
        let expected: BTreeMap<_, _> = prepared
            .values()
            .map(|record| (record.delta.object_id.clone(), record))
            .collect();
        let mut seen = BTreeSet::new();
        let mut original: Option<StorageCommitReceipt> = None;
        let budget = metadata_budget();
        let expected_ids: BTreeSet<_> = expected.keys().cloned().collect();
        for (batch, receipt) in &history.selection.batches {
            checkpoint(cx, tree)?;
            if batch
                .deltas
                .iter()
                .any(|delta| expected.contains_key(&delta.object_id))
            {
                let observer_ids: BTreeSet<_> = batch
                    .deltas
                    .iter()
                    .filter(|delta| delta.family == OBSERVER_EVENT_FAMILY)
                    .map(|delta| delta.object_id.clone())
                    .collect();
                if observer_ids != expected_ids {
                    return Err(invalid(
                        "observer reconciliation requires the complete original group",
                    ));
                }
            }
            for delta in &batch.deltas {
                let Some(record) = expected.get(&delta.object_id) else {
                    continue;
                };
                if delta != &record.delta
                    || !batch.children.contains(&delta.payload_digest)
                    || history.current_revisions.get(&delta.object_id)
                        != Some(&ObjectRevision::from(delta))
                    || !seen.insert(delta.payload_digest)
                    || original
                        .as_ref()
                        .is_some_and(|prior| prior.commit_sequence != receipt.sequence)
                {
                    return Err(invalid("observer reconciliation found conflicting publication"));
                }
                self.verify_observer_metadata(delta.payload_digest, &record.bytes, &budget)?;
                original = Some(StorageCommitReceipt {
                    commit_sequence: receipt.sequence,
                    batch_id: receipt.batch_id.clone(),
                    authority_root: receipt.anchor.state_root,
                    history_root: receipt.history_root,
                    batch_digest: receipt.batch_digest,
                    checkpoint_failure: None,
                    projection_snapshot_failure: None,
                    fsyncs_executed: 0,
                });
            }
        }
        if !seen.is_empty() && seen.len() != prepared.len() {
            return Err(invalid("observer publication mixes committed and new records"));
        }
        if self.projection.try_snapshot_latest()?.anchor() != history.anchor {
            return Err(invalid("observer reconciliation publication anchor changed"));
        }
        checkpoint(cx, tree)?;
        Ok(original)
    }

    fn verify_observer_metadata(
        &self,
        digest: ContentDigest,
        expected: &[u8],
        budget: &PackReadBudget,
    ) -> Result<(), DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("observer retained metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len != expected.len() as u64 {
            return Err(invalid("observer retained metadata kind or length changed"));
        }
        if self.pack_store.read_verified_with_budget(&digest, budget)? != expected {
            return Err(invalid("observer retained metadata bytes changed"));
        }
        Ok(())
    }
}

fn metadata_budget() -> PackReadBudget {
    PackReadBudget::new(
        MAX_OBSERVER_PUBLICATION_BYTES as u64
            + MAX_OBSERVER_PUBLICATION_EVENTS as u64 * PACK_RECORD_OVERHEAD_LEN as u64,
    )
}

fn checkpoint(cx: &AuthorityCx, tree: &RegionTree) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(CombinerError::Cancelled.into());
    }
    Ok(())
}

fn invalid(reason: &'static str) -> DaemonError {
    CombinerError::InvalidProposal(reason).into()
}

#[cfg(test)]
mod tests;
