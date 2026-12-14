#![forbid(unsafe_code)]
//! Exact source and privacy custody at the observer input boundary.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use fss_core::RegionTree;
use fss_ledger::ReceiptProofBudget;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};
use fss_runtime::authority::AuthorityCx;

use super::{SourceCustodyToken, StorageEngine};
use fss_projection_store::CombinerError;
use crate::error::DaemonError;
use crate::manifest::CameraAdapterKind;
use crate::perception::PerceptionPrivacyReceipt;
use crate::sensor::CameraFrame;

impl StorageEngine {
    /// Verify exact source/privacy custody and return a revocable process-local observation.
    /// Both canonical authority and native pack deletion generations are sampled before
    /// the bounded proof and checked again afterward. Nothing is pinned or revived.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observer_source_custody(
        &self,
        frame: &CameraFrame,
        adapter: CameraAdapterKind,
        receipt: &PerceptionPrivacyReceipt,
        binding: &MaskBinding,
        budget: &PackReadBudget,
        history_budget: &mut ReceiptProofBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<SourceCustodyToken>, DaemonError> {
        checkpoint(cx, tree)?;
        let token = self.source_custody.sample(self.pack_store.deletion_snapshot())
            .ok_or_else(|| invalid("observer source custody is unavailable until storage reopens"))?;
        if !self.observer_source_is_retained_at_cut(
            frame, adapter, receipt, binding, budget, history_budget, cx, tree,
        )? {
            return Ok(None);
        }
        checkpoint(cx, tree)?;
        if !token.is_current() {
            return Err(invalid("observer source or privacy custody changed during admission"));
        }
        Ok(Some(token.bind(frame, receipt)))
    }

    /// Compatibility predicate for immediate test consumers; asynchronous work carries the token.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observer_source_is_retained(
        &self,
        frame: &CameraFrame,
        adapter: CameraAdapterKind,
        receipt: &PerceptionPrivacyReceipt,
        binding: &MaskBinding,
        budget: &PackReadBudget,
        history_budget: &mut ReceiptProofBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<bool, DaemonError> {
        self.observer_source_custody(
            frame, adapter, receipt, binding, budget, history_budget, cx, tree,
        ).map(|token| token.is_some())
    }

    /// Admit only the exact committed original and the retained derivative proof at one
    /// current privacy/deletion cut. No source is flushed, held, republished or revived.
    /// A still-buffered GOP returns false; a digest alone is never source custody.
    ///
    /// The caller shares non-refillable pack and history budgets across all candidates in
    /// the tick. Failed historical proofs consume the remaining history allowance.
    #[allow(clippy::too_many_arguments)]
    fn observer_source_is_retained_at_cut(
        &self,
        frame: &CameraFrame,
        adapter: CameraAdapterKind,
        receipt: &PerceptionPrivacyReceipt,
        binding: &MaskBinding,
        budget: &PackReadBudget,
        history_budget: &mut ReceiptProofBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<bool, DaemonError> {
        checkpoint(cx, tree)?;
        let MaskBinding::Policy(policy) = binding else {
            return Err(PrivacyMaskError::UnmaskedAccessRefused.into());
        };
        if receipt.sensor_id != frame.sensor_id
            || receipt.stream_id != frame.stream_id
            || receipt.stream_generation != frame.stream_generation
            || receipt.frame_sequence != frame.sequence
            || receipt.source_digest != frame.source_digest
            || receipt.dimensions != frame.dimensions
            || receipt.channels != frame.pixels.channels() as u8
            || !matches!(receipt.channels, 1 | 3)
            || policy.policy.sensor_id() != &frame.sensor_id
            || policy.policy.resolution() != frame.dimensions
            || receipt.policy_digest != policy.digest
            || receipt.policy_generation != policy.generation
            || receipt.mask_binding_digest != binding.digest()
        {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let bytes = receipt.to_bytes()?;
        let expected = BTreeMap::from([(frame.sensor_id.clone(), binding.clone())]);
        {
            let deletions = self.retention_gate.lock().map_err(|_| {
                DaemonError::LockPoisoned {
                    component: "retention_gate",
                }
            })?;
            checkpoint(cx, tree)?;
            if !deletions.is_verified() {
                return Err(invalid("observer source requires verified deletion authority"));
            }
            for digest in [
                frame.source_digest,
                receipt.policy_digest,
                receipt.receipt_digest,
            ] {
                if !deletions.is_available(digest)
                    || self.pack_store.object_tombstone(&digest)?.is_some()
                {
                    return Err(invalid("observer source privacy closure has been deleted"));
                }
            }
            self.revalidate_privacy_bindings(&expected, budget, cx, tree)?;
            let location = self
                .pack_store
                .lookup(&receipt.receipt_digest)?
                .ok_or_else(|| invalid("observer derivative receipt is not retained"))?;
            if location.object_kind != PACK_KIND_METADATA
                || location.len != bytes.len() as u64
                || self
                    .pack_store
                    .read_verified_with_budget(&receipt.receipt_digest, budget)?
                    != bytes
            {
                return Err(invalid("observer retained derivative receipt differs"));
            }
            self.require_current_privacy_bindings(&expected)?;
        }

        let Some(observed) = self.verify_snapshot_source_with_budget(
            frame,
            adapter,
            budget,
            history_budget,
            cx,
            tree,
        )? else {
            return Ok(false);
        };

        // The snapshot read holds the same gate internally. Reacquire it and refuse any
        // intervening authority change before binding that proof to current privacy.
        let deletions = self.retention_gate.lock().map_err(|_| {
            DaemonError::LockPoisoned {
                component: "retention_gate",
            }
        })?;
        checkpoint(cx, tree)?;
        if !deletions.is_verified()
            || self.projection.try_snapshot_latest()?.anchor() != observed.anchor
        {
            return Err(invalid("observer source authority changed during admission"));
        }
        for digest in [
            frame.source_digest,
            observed.source.media_chunk_digest,
            observed.source.import_metadata_digest,
            receipt.policy_digest,
            receipt.receipt_digest,
        ] {
            if !deletions.is_available(digest)
                || self.pack_store.object_tombstone(&digest)?.is_some()
            {
                return Err(invalid("observer source closure is no longer available"));
            }
        }
        self.require_current_privacy_bindings(&expected)?;
        let live = self.pack_store.inspect_live_root(&observed.source.root_id, |root| {
            checkpoint(cx, tree)?;
            if root.root_digest != observed.source.media_chunk_digest
                || root.metadata_digest != Some(observed.source.import_metadata_digest)
            {
                return Err(invalid("observer source root changed during admission"));
            }
            Ok::<_, DaemonError>(())
        })?;
        Ok(live.is_some())
    }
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
