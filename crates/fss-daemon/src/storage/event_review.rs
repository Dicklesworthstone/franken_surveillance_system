#![forbid(unsafe_code)]
//! Explicit operator lifecycle review of canonical native events.
//!
//! Complete native event history and every earlier operator statement are reverified before
//! a preview. Commit repeats that work under the publication gate and exclusive effect owner.
//! One canonical batch publishes the immutable statement and cognition successor together.
//! No source evidence, model receipt, effect state or retention hold is changed.

mod history;
mod model;
mod publication;
#[cfg(all(test, unix))]
mod tests;

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest, ContractError, EffectState,
    EventHypothesis, EventId, LedgerAnchor, ObjectId, ObjectRevision, Plane, RegionTree,
    RuntimeGrant, SensorId, TimestampNs, reference_contract_basis,
};
use fss_ledger::{CommitReceipt, ReceiptProofBudget};
use fss_object::ObjectManifest;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_projection_store::{
    CommitProposal, EventRevisionPayload, FAMILY_EVENT_REVISION, OwnedPackObject, ProjectionAnchor,
    ProjectionRecordPayload, ProjectionStore, PublishedCanonicalBatchSet,
};
use fss_publication::{ROOT_REACHABILITY_FAMILY, SlotName, root_reachability_object_id};
use fss_reference::event_review::{
    MAX_REVIEW_EFFECT_OPERATIONS, MAX_REVIEW_HISTORY_BYTES, MAX_REVIEW_LEDGER_BATCHES,
    MAX_REVIEW_RECORD_BYTES, ReviewError, ReviewPreview, ReviewRecord, ReviewRequest,
    derive_review_successor, review_policy_digest,
};
use fss_reference::{DurableEffectError, DurableEffectJournal};
use fss_runtime::authority::AuthorityCx;

use super::{StorageCommitReceipt, StorageEngine, receipt_from_coalesced};
use crate::error::DaemonError;
use crate::storage_types::sanitize_object_part;
use model::{NativeReviewBasis, NativeReviewRecord};

const HISTORY_BUDGET: ReceiptProofBudget = ReceiptProofBudget {
    max_epochs: 4096,
    max_records: 262_144,
    max_bytes: 256 * 1024 * 1024,
};
const MAX_HISTORY_DELTAS: usize = 262_144;
const MAX_EVENT_BYTES: u64 = 1024 * 1024;
const MAX_NATIVE_RECORD_BYTES: u64 = 16 * 1024;
const MAX_MANIFEST_BYTES: u64 = 2048;
const MAX_EFFECT_BYTES: usize = crate::notification_delivery::MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES;

/// A verified current event and its original canonical publication, without mutation authority.
#[derive(Clone, Debug)]
pub struct NativeEventReviewInspection {
    /// Exact current retained event. Historical observations remain unchanged by review.
    pub event: EventHypothesis,
    /// Original event receipt, not a newly fabricated publication.
    pub receipt: StorageCommitReceipt,
    /// Latest statement only when the current revision was produced by this review owner.
    pub review: Option<ReviewRecord>,
    /// Canonical head at which the complete inspection was verified.
    pub head: ProjectionAnchor,
}

/// Immutable preview; approval includes the exact native head and physical custody owners.
#[derive(Clone, Debug)]
pub struct NativeEventReviewPreview {
    review: ReviewPreview,
    native: NativeReviewRecord,
    receipt: Option<StorageCommitReceipt>,
    sensors: Vec<SensorId>,
    tamper_open: bool,
}

impl NativeEventReviewPreview {
    /// Shared assertion-only event semantics and source-labelled operator statement.
    #[must_use]
    pub fn review(&self) -> &ReviewPreview {
        &self.review
    }

    /// Exact approval for this statement, successor, canonical head and custody owners.
    #[must_use]
    pub fn approval(&self) -> ContentDigest {
        self.native.approval(&self.review)
    }

    /// Head originally approved; on a verified retry this remains the original basis.
    #[must_use]
    pub fn head(&self) -> ProjectionAnchor {
        self.native.basis.head
    }

    /// True only after the identical current successor and immutable provenance were verified.
    #[must_use]
    pub fn already_published(&self) -> bool {
        self.receipt.is_some()
    }

    /// Physical deployment path identity, without revealing the absolute path.
    #[must_use]
    pub fn deployment_root_digest(&self) -> ContentDigest {
        self.native.basis.root
    }
}

/// A successful new publication or a verified duplicate; neither dispatches an alert.
#[derive(Clone, Debug)]
pub struct NativeEventReviewReport {
    /// Exact preview that was revalidated before the write or duplicate readback.
    pub preview: NativeEventReviewPreview,
    /// Original canonical event receipt, retained even when no new write was necessary.
    pub receipt: StorageCommitReceipt,
    /// True when this call appended the successor and provenance in one batch.
    pub published: bool,
    /// Postcommit cache maintenance failure; the receipt remains durable and requires reopen.
    pub retention_refresh_failure: Option<String>,
}

/// Review refusals retain their semantic identity and any ambiguous canonical commit receipt.
#[derive(Debug)]
pub enum NativeEventReviewError {
    /// Existing registered lifecycle, authority, stale-approval or custody refusal.
    Review(ReviewError),
    /// Native storage refusal; committed projection failures retain their original receipt.
    Storage(DaemonError),
    /// Missing, corrupt, busy or replaced effect custody; never an empty operation set.
    Effects(DurableEffectError),
}
impl NativeEventReviewError {
    /// Stable registered error identity suitable for bounded CLI output.
    #[must_use]
    pub fn error_id(&self) -> &'static str {
        match self {
            Self::Review(error) => error.stable_id(),
            Self::Storage(error) => error.error_id(),
            Self::Effects(_) => "ERR-EVENT-REVIEW-STORAGE-001",
        }
    }
}
impl fmt::Display for NativeEventReviewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Review(error) => error.fmt(formatter),
            Self::Storage(error) => error.fmt(formatter),
            Self::Effects(_) => {
                formatter.write_str("event review effect custody could not be verified")
            }
        }
    }
}
impl std::error::Error for NativeEventReviewError {}
impl From<ReviewError> for NativeEventReviewError {
    fn from(value: ReviewError) -> Self {
        Self::Review(value)
    }
}
impl From<DaemonError> for NativeEventReviewError {
    fn from(value: DaemonError) -> Self {
        Self::Storage(value)
    }
}
impl From<DurableEffectError> for NativeEventReviewError {
    fn from(value: DurableEffectError) -> Self {
        Self::Effects(value)
    }
}
impl From<ContractError> for NativeEventReviewError {
    fn from(value: ContractError) -> Self {
        Self::Review(ReviewError::Contract(value))
    }
}

impl StorageEngine {
    /// Inspect the complete current native lineage and retained operator provenance.
    pub fn inspect_event_review(
        &self,
        event: &EventId,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
    ) -> Result<NativeEventReviewInspection, NativeEventReviewError> {
        let began = Instant::now();
        self.review_universe(cx, tree)?;
        require(
            cx,
            tree,
            event,
            RuntimeGrant::EventReviewPrepare,
            now,
            began,
        )?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let history = self.review_history()?;
        let lineage = self.review_lineage(event, &history, cx, tree, now, began)?;
        let last = lineage.revisions.last().ok_or(ReviewError::StaleRevision)?;
        require(
            cx,
            tree,
            event,
            RuntimeGrant::EventReviewPrepare,
            now,
            began,
        )?;
        self.review_head_fence(history.anchor, None)?;
        Ok(NativeEventReviewInspection {
            event: last.event.clone(),
            receipt: last.receipt.clone(),
            review: lineage.current_review.map(|review| review.statement),
            head: history.anchor,
        })
    }

    /// Prepare a bounded assertion-only successor without publishing or changing effects.
    pub fn preview_event_review(
        &self,
        request: &ReviewRequest,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
    ) -> Result<NativeEventReviewPreview, NativeEventReviewError> {
        let began = Instant::now();
        self.review_universe(cx, tree)?;
        request.validate()?;
        require(
            cx,
            tree,
            &request.event_id,
            RuntimeGrant::EventReviewPrepare,
            now,
            began,
        )?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let effects = self.review_effect_owner()?;
        self.review_preview_locked(request, &effects, cx, tree, now, began)
    }

    /// Revalidate and atomically commit the approved successor and immutable provenance.
    ///
    /// Exact current retries verify the retained original statement and owners, then return
    /// its original receipt without appending. An unrelated later effect does not invalidate
    /// that readback. New reviews require no outstanding deployment effects and the precise
    /// preview head. Neither path modifies the effect journal or releases evidence holds.
    pub fn commit_event_review(
        &mut self,
        request: &ReviewRequest,
        approval: ContentDigest,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
    ) -> Result<NativeEventReviewReport, NativeEventReviewError> {
        let began = Instant::now();
        self.review_universe(cx, tree)?;
        request.validate()?;
        require_commit(cx, tree, &request.event_id, now, began)?;
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        let effects = self.review_effect_owner()?;
        let preview = self.review_preview_locked(request, &effects, cx, tree, now, began)?;
        if preview.approval() != approval {
            return Err(ReviewError::StaleApproval.into());
        }
        require_commit(cx, tree, &request.event_id, now, began)?;
        if let Some(receipt) = preview.receipt.clone() {
            effects.verify_read_head_bounded(MAX_EFFECT_BYTES)?;
            self.review_owner_fence(&preview.native.basis, &effects)?;
            require_commit(cx, tree, &request.event_id, now, began)?;
            return Ok(NativeEventReviewReport {
                preview,
                receipt,
                published: false,
                retention_refresh_failure: None,
            });
        }
        self.publish_event_review(preview, &effects, cx, tree, now, began)
    }

    fn review_preview_locked(
        &self,
        request: &ReviewRequest,
        effects: &DurableEffectJournal,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
    ) -> Result<NativeEventReviewPreview, NativeEventReviewError> {
        require(
            cx,
            tree,
            &request.event_id,
            RuntimeGrant::EventReviewPrepare,
            now,
            began,
        )?;
        if self.retention_reopen_required {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let history = self.review_history()?;
        let fence = ObjectId::parse(fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;
        if history.current_revisions.contains_key(&fence) {
            return Err(ReviewError::Unauthorized.into());
        }
        let lineage = self.review_lineage(&request.event_id, &history, cx, tree, now, began)?;
        let current = lineage.revisions.last().ok_or(ReviewError::StaleRevision)?;
        let retry = current.event.supersedes == Some(request.expected_revision);
        let predecessor = if retry {
            lineage.revisions.get(
                lineage
                    .revisions
                    .len()
                    .checked_sub(2)
                    .ok_or(ReviewError::StaleRevision)?,
            )
        } else if current.event.revision_digest() == request.expected_revision {
            Some(current)
        } else {
            None
        }
        .ok_or(ReviewError::StaleRevision)?;
        let basis = self.review_basis(&history, effects, cx, tree)?;
        if lineage
            .review_bases
            .iter()
            .any(|prior| !basis.same_custody(prior))
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        let prefixes: Vec<_> = lineage
            .review_bases
            .iter()
            .map(|prior| (prior.effect_length, prior.effect_root))
            .collect();
        let record = ReviewRecord::new(
            request.clone(),
            basis.principal.clone(),
            basis.site.clone(),
            predecessor.event.revision_digest(),
            predecessor.anchor.clone(),
        )?;
        let chain: Vec<_> = lineage
            .revisions
            .iter()
            .take(predecessor.event.revision as usize)
            .map(|revision| revision.event.clone())
            .collect();
        let review = derive_review_successor(record, &chain)?;
        let sensors = predecessor.sensors.clone();
        let tamper_open = fss_core::event::compute_sensor_tamper_status(
            chain.iter().chain(std::iter::once(review.event())),
            None,
        )
        .has_open_tamper();
        let (native, receipt) = if retry {
            let retained = lineage.current_review.ok_or(ReviewError::StaleRevision)?;
            if current.event.to_revision_bytes()? != review.event().to_revision_bytes()?
                || retained.statement != *review.record()
                || !basis.same_owner(&retained.basis)
            {
                return Err(ReviewError::StaleRevision.into());
            }
            (retained, Some(current.receipt.clone()))
        } else {
            require_no_open_effects(effects)?;
            (
                NativeReviewRecord {
                    basis,
                    statement: review.record().clone(),
                },
                None,
            )
        };
        if !effects.verify_read_prefixes_bounded(&prefixes, MAX_EFFECT_BYTES)? {
            return Err(ReviewError::CustodyMismatch.into());
        }
        self.review_owner_fence(&native.basis, effects)?;
        self.review_head_fence(history.anchor, Some(native.basis.publication_pin))?;
        require(
            cx,
            tree,
            &request.event_id,
            RuntimeGrant::EventReviewPrepare,
            now,
            began,
        )?;
        Ok(NativeEventReviewPreview {
            review,
            native,
            receipt,
            sensors,
            tamper_open,
        })
    }

    fn review_effect_owner(&self) -> Result<DurableEffectJournal, NativeEventReviewError> {
        Ok(DurableEffectJournal::open_existing_exclusive_bounded(
            self.root_dir
                .join(fss_reference::reference_deployment::RELATIVE_PATH_EFFECTS),
            MAX_EFFECT_BYTES,
        )?)
    }

    fn review_basis(
        &self,
        history: &PublishedCanonicalBatchSet,
        effects: &DurableEffectJournal,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeReviewBasis, NativeEventReviewError> {
        let root = std::path::absolute(&self.root_dir)
            .map_err(|error| DaemonError::io("scope_native_event_review", error))?;
        let authority = &tree.get(cx.region()).map_err(DaemonError::from)?.authority;
        let basis = NativeReviewBasis {
            site: self.site_id.clone(),
            root: fss_ipc::deployment_root_digest(&root),
            contract: reference_contract_basis().basis_digest(),
            manifest: self.manifest_digest,
            principal: authority.principal.clone(),
            head: history.anchor,
            publication_pin: self
                .combiner
                .current_store_pin()
                .map_err(DaemonError::from)?
                .ok_or(ReviewError::CustodyMismatch)?,
            effect_pin: effects.store_pin().ok_or(ReviewError::CustodyMismatch)?,
            effect_root: effects.last_root(),
            effect_length: effects.committed_len(),
        };
        basis.validate()?;
        Ok(basis)
    }

    fn review_universe(
        &self,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), NativeEventReviewError> {
        if tree
            .get(cx.region())
            .map_err(DaemonError::from)?
            .authority
            .anchor_universe
            != self.manifest_digest
        {
            return Err(ReviewError::Unauthorized.into());
        }
        Ok(())
    }

    fn review_owner_fence(
        &self,
        basis: &NativeReviewBasis,
        effects: &DurableEffectJournal,
    ) -> Result<(), NativeEventReviewError> {
        if !effects.store_pin_is_current()
            || effects.store_pin() != Some(basis.effect_pin)
            || self
                .combiner
                .current_store_pin()
                .map_err(DaemonError::from)?
                != Some(basis.publication_pin)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        Ok(())
    }

    fn review_head_fence(
        &self,
        head: ProjectionAnchor,
        pin: Option<ContentDigest>,
    ) -> Result<(), NativeEventReviewError> {
        if self
            .projection
            .try_snapshot_latest()
            .map_err(DaemonError::from)?
            .anchor()
            != head
            || (pin.is_some()
                && self
                    .combiner
                    .current_store_pin()
                    .map_err(DaemonError::from)?
                    != pin)
        {
            return Err(ReviewError::CustodyMismatch.into());
        }
        Ok(())
    }
}

fn require_no_open_effects(effects: &DurableEffectJournal) -> Result<(), NativeEventReviewError> {
    for (ordinal, operation) in effects.operations().enumerate() {
        if ordinal >= MAX_REVIEW_EFFECT_OPERATIONS {
            return Err(ReviewError::Limit.into());
        }
        if !matches!(
            operation.state,
            EffectState::Verified | EffectState::Failed | EffectState::Cancelled
        ) {
            return Err(ReviewError::OpenEffects.into());
        }
    }
    Ok(())
}

fn require(
    cx: &AuthorityCx,
    tree: &RegionTree,
    event: &EventId,
    grant: RuntimeGrant,
    now: TimestampNs,
    began: Instant,
) -> Result<(), NativeEventReviewError> {
    if cx.is_cancel_requested(tree).map_err(DaemonError::from)? {
        return Err(ReviewError::Cancelled.into());
    }
    cx.require_grant_for(grant, event.as_str())
        .map_err(|_| ReviewError::Unauthorized)?;
    let authority = &tree.get(cx.region()).map_err(DaemonError::from)?.authority;
    let elapsed = began.elapsed().as_nanos();
    let elapsed = i128::try_from(elapsed).map_err(|_| ReviewError::Unauthorized)?;
    let current = now
        .0
        .checked_add(elapsed)
        .ok_or(ReviewError::Unauthorized)?;
    if now.0 < 0
        || authority
            .deadline
            .is_some_and(|deadline| current >= deadline.0)
    {
        return Err(ReviewError::Unauthorized.into());
    }
    Ok(())
}

fn require_commit(
    cx: &AuthorityCx,
    tree: &RegionTree,
    event: &EventId,
    now: TimestampNs,
    began: Instant,
) -> Result<(), NativeEventReviewError> {
    for grant in [
        RuntimeGrant::EventReviewPrepare,
        RuntimeGrant::EventReviewCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ] {
        require(cx, tree, event, grant, now, began)?;
    }
    Ok(())
}

fn event_object(event: &EventId) -> Result<ObjectId, ContractError> {
    ObjectId::parse(format!(
        "obj:event:{}",
        sanitize_object_part(event.as_str())
    ))
}

fn anchor(receipt: &CommitReceipt) -> ProjectionAnchor {
    ProjectionAnchor {
        commit_sequence: receipt.sequence,
        authority_root: receipt.anchor.state_root,
        history_root: receipt.history_root,
        high_water_digest: receipt.batch_digest,
    }
}

fn original_receipt(receipt: &CommitReceipt) -> StorageCommitReceipt {
    StorageCommitReceipt {
        commit_sequence: receipt.sequence,
        batch_id: receipt.batch_id.clone(),
        authority_root: receipt.anchor.state_root,
        history_root: receipt.history_root,
        batch_digest: receipt.batch_digest,
        checkpoint_failure: None,
        projection_snapshot_failure: None,
        fsyncs_executed: 0,
    }
}
