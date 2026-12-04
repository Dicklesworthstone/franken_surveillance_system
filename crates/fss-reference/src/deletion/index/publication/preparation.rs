#![forbid(unsafe_code)]
//! Prospective deletion proof bound to one exact candidate and its successful commit receipt.

use fss_core::EvidenceDeltaBatch;
use fss_projection_store::CoalescedCommitReceipt;

use super::{DeletionError, ReferenceDeletionAuthority};

/// A privately prepared successor, usable only for its candidate's projection preflight.
///
/// The exclusive borrow keeps the current owner unchanged and unavailable for another update
/// until this token is consumed. Dropping it means no append occurred. After an append may
/// have occurred, the caller must consume it with either an exact successful receipt or
/// [`Self::invalidate_after_uncertain_append`], while retaining its publication gate.
#[must_use = "finish a possibly committed append or explicitly invalidate its deletion owner"]
pub struct PreparedReferenceDeletion<'a> {
    current: &'a mut ReferenceDeletionAuthority,
    candidate: &'a EvidenceDeltaBatch,
    prospective: Option<ReferenceDeletionAuthority>,
    reference_candidate: bool,
}

impl ReferenceDeletionAuthority {
    /// Prepare deletion semantics without publishing them or changing the current owner.
    ///
    /// The same bounded canonical proof used for committed replay validates a private copy.
    /// A rejected, cancelled, or exhausted preparation leaves current authority unchanged;
    /// the caller's external read/work budget is not refunded. At most one extra bounded
    /// history and denied-digest set are retained. Ordinary batches allocate neither copy.
    /// The canonical writer must still verify this exact candidate's current basis and append.
    pub fn prepare_verified_batch<'a, E: From<DeletionError>>(
        &'a mut self,
        batch: &'a EvidenceDeltaBatch,
        read: impl FnMut(fss_core::ContentDigest, usize) -> Result<Vec<u8>, E>,
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<PreparedReferenceDeletion<'a>, E> {
        if !self.is_verified() {
            return Err(DeletionError::RecordMismatch.into());
        }
        let mut reference_candidate = false;
        let prospective = if Self::is_candidate(batch) {
            checkpoint()?;
            let mut history = Vec::with_capacity(self.history.len());
            for committed in &self.history {
                checkpoint()?;
                history.push(committed.clone());
            }
            let mut denied = std::collections::BTreeSet::new();
            for digest in &self.denied {
                checkpoint()?;
                denied.insert(*digest);
            }
            let mut next = Self {
                limits: self.limits,
                history,
                denied,
                usage: self.usage,
                failure: None,
                migration: self.migration.clone(),
            };
            next.observe_verified_batch(batch, read, checkpoint)?;
            // Native FSPP admission does not extend the reference transcript. Only a batch
            // actually accepted into that transcript can supply reference projection rows.
            reference_candidate = next.history.len() > self.history.len();
            Some(next)
        } else {
            None
        };
        Ok(PreparedReferenceDeletion {
            current: self,
            candidate: batch,
            prospective,
            reference_candidate,
        })
    }
}

impl PreparedReferenceDeletion<'_> {
    /// Whether this is the complete exact candidate whose prospective proof was admitted.
    /// The resolver's owner must check this binding before handing it to an exact-batch sink.
    #[must_use]
    pub fn matches_batch(&self, batch: &EvidenceDeltaBatch) -> bool {
        self.candidate == batch
    }

    /// Whether the exact canonical proof admitted this candidate as reference deletion
    /// control. This includes headers, transitions and completion; native tombstones and
    /// ordinary batches do not acquire this classification from a family spelling alone.
    #[must_use]
    pub const fn is_reference_control(&self) -> bool {
        self.reference_candidate
    }

    /// Exact candidate membership for projection preflight, including delegated native rows.
    /// This private view grants no committed read or expected-successor authority.
    pub(crate) fn projection_batch(&self) -> &EvidenceDeltaBatch {
        self.candidate
    }

    /// Publish the prepared owner only after the canonical writer reports exact success.
    /// A different receipt leaves the old closure intact and latches global refusal, because
    /// that receipt cannot establish whether this candidate became authoritative.
    pub fn commit_after_success(
        self,
        receipt: &CoalescedCommitReceipt,
    ) -> Result<(), DeletionError> {
        if receipt.batch_id != self.candidate.batch_id
            || receipt.batch_digest != self.candidate.batch_digest
            || receipt.commit_sequence != self.candidate.new_anchor.commit_sequence
            || receipt.authority_root != self.candidate.new_anchor.state_root
        {
            self.current.invalidate();
            return Err(DeletionError::RecordMismatch);
        }
        if let Some(next) = self.prospective {
            *self.current = next;
        }
        Ok(())
    }

    /// Preserve current denial and latch refusal when an append may have become durable.
    pub fn invalidate_after_uncertain_append(self) {
        self.current.invalidate();
    }
}
