#![forbid(unsafe_code)]
//! Immutable native alert attestations, published before any durable effect transition.
//!
//! Reconciliation concerns a historical attempt. It never reuses current event eligibility:
//! corrected incidents, unavailable source footage, and later health or privacy changes do not
//! invalidate an operator's truthful report about that attempt. New authority remains scoped to
//! the exact operation and held deployment owners; read-only inspection conveys no such grant.

mod publication;
#[cfg(all(test, unix))]
mod tests;

use std::sync::Arc;
use std::time::Instant;

use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest,
    ContractError, EvidenceDelta, ObjectId, ObjectRevision, OperationId, Plane, RegionTree,
    RuntimeGrant, TimestampNs, reference_contract_basis,
};
use fss_ledger::{CommitReceipt, ReceiptProofBudget};
use fss_object::ObjectManifest;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_projection_store::{
    CommitProposal, OwnedPackObject, ProjectionAnchor, PublishedCanonicalBatchSet,
};
use fss_publication::{ROOT_REACHABILITY_FAMILY, SlotName, root_reachability_object_id};
use fss_runtime::authority::{AuthorityCx, AuthorityError};

use super::StorageEngine;
use crate::error::DaemonError;
use crate::notification_delivery::reconcile::{
    NativeNotificationReconciliationRecord, NativeNotificationReconciliationSlot,
};

const BASIS_DOMAIN: &str = "fss.daemon.native_notification_reconciliation_basis.v1";
const SLOT_DOMAIN: &str = "fss.daemon.native_notification_reconciliation_slot.v1";
const MAX_IDENTITY_BYTES: usize = 256;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024;
const HISTORY_BUDGET: ReceiptProofBudget = ReceiptProofBudget {
    max_epochs: 1024,
    max_records: 262_144,
    max_bytes: 256 * 1024 * 1024,
};

/// Complete canonical cut of delivery, acknowledgement, and cancellation reconciliation state.
pub(crate) type NotificationReconciliationCut = (
    Option<NativeNotificationReconciliationPublication>,
    Option<NativeNotificationReconciliationPublication>,
    Option<crate::notification_delivery::NativeNotificationCancellationPlan>,
);

/// Exact native publication authority observed by a read-only reconciliation preview.
/// Private fields prevent callers from inventing a head, deployment owner, or principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationReconciliationBasis {
    deployment_id: String,
    deployment_root_digest: ContentDigest,
    contract_basis_digest: ContentDigest,
    principal_id: String,
    operation_id: OperationId,
    head: ProjectionAnchor,
    publication_store_pin: ContentDigest,
}

impl NativeNotificationReconciliationBasis {
    /// Site lineage owning the historical operation.
    #[must_use]
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    /// Exact deployment root approved for mutation.
    #[must_use]
    pub const fn deployment_root_digest(&self) -> ContentDigest {
        self.deployment_root_digest
    }

    /// Registry contract under which this preview was compiled.
    #[must_use]
    pub const fn contract_basis_digest(&self) -> ContentDigest {
        self.contract_basis_digest
    }

    /// Operator who prepared the attestation.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Exact operation to which preview authority was scoped.
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    /// Complete fully published head immediately preceding a new attestation.
    #[must_use]
    pub const fn head(&self) -> ProjectionAnchor {
        self.head
    }

    /// Physical identity of the retained exclusive native ledger owner descriptor.
    #[must_use]
    pub const fn publication_store_pin(&self) -> ContentDigest {
        self.publication_store_pin
    }

    pub(crate) fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(BASIS_DOMAIN);
        encoder.text(&self.deployment_id);
        encoder.digest(self.deployment_root_digest);
        encoder.digest(self.contract_basis_digest);
        encoder.text(&self.principal_id);
        encoder.text(self.operation_id.as_str());
        encoder.u64(self.head.commit_sequence);
        encoder.digest(self.head.authority_root);
        encoder.digest(self.head.history_root);
        encoder.digest(self.head.high_water_digest);
        encoder.digest(self.publication_store_pin);
    }

    pub(crate) fn decode_canonical(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, ContractError> {
        if decoder.text()? != BASIS_DOMAIN {
            return Err(ContractError::InvalidIdentifier);
        }
        let deployment_id = bounded_identity(decoder.text()?)?;
        let deployment_root_digest = decoder.digest()?;
        let contract_basis_digest = decoder.digest()?;
        let principal_id = bounded_identity(decoder.text()?)?;
        let operation_id = OperationId::parse(decoder.text()?)?;
        let head = ProjectionAnchor {
            commit_sequence: decoder.u64()?,
            authority_root: decoder.digest()?,
            history_root: decoder.digest()?,
            high_water_digest: decoder.digest()?,
        };
        if head.commit_sequence == 0 {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Self {
            deployment_id,
            deployment_root_digest,
            contract_basis_digest,
            principal_id,
            operation_id,
            head,
            publication_store_pin: decoder.digest()?,
        })
    }
}

/// Verified canonical attestation and the exact head at which it first became durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeNotificationReconciliationPublication {
    record: NativeNotificationReconciliationRecord,
    head: ProjectionAnchor,
    already_published: bool,
}

impl NativeNotificationReconciliationPublication {
    pub(crate) const fn record(&self) -> &NativeNotificationReconciliationRecord {
        &self.record
    }

    pub(crate) const fn head(&self) -> ProjectionAnchor {
        self.head
    }

    pub(crate) const fn already_published(&self) -> bool {
        self.already_published
    }
}

impl StorageEngine {
    /// Previews exact native publication authority without inspecting current source eligibility.
    pub fn notification_reconciliation_basis(
        &self,
        operation: &OperationId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeNotificationReconciliationBasis, DaemonError> {
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        require(cx, tree, operation, RuntimeGrant::AgentPlanPrepare)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let history = self.reconciliation_history()?;
        refuse_restore(&history)?;
        let basis = self.reconciliation_basis_locked(operation, &history, cx, tree)?;
        require(cx, tree, operation, RuntimeGrant::AgentPlanPrepare)?;
        self.reconciliation_current_fence(&history, Some(basis.publication_store_pin))?;
        Ok(basis)
    }

    /// Reads one complete canonical attestation without granting mutation authority.
    ///
    /// Inspection can use a different principal or deployment path than the original attester.
    /// A moved or restored copy can explain retained history, but cannot resume a mutation whose
    /// preview binds the original physical owners. Missing canonical history is never absence.
    #[cfg(all(test, unix))]
    pub(crate) fn read_notification_reconciliation(
        &self,
        operation: &OperationId,
        slot: NativeNotificationReconciliationSlot,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<NativeNotificationReconciliationPublication>, DaemonError> {
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let history = self.reconciliation_history()?;
        let publication = self.reconciliation_publication_locked(operation, slot, &history)?;
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        self.reconciliation_current_fence(&history, None)?;
        Ok(publication)
    }

    /// Reads delivery, acknowledgement and cancellation at one complete canonical cut for status.
    /// Separate negative reads cannot be combined into a fabricated simultaneous absence.
    pub(crate) fn read_notification_reconciliations(
        &self,
        operation: &OperationId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NotificationReconciliationCut, DaemonError> {
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let history = self.reconciliation_history()?;
        let delivery = self.reconciliation_publication_locked(
            operation,
            NativeNotificationReconciliationSlot::Delivery,
            &history,
        )?;
        let acknowledgement = self.reconciliation_publication_locked(
            operation,
            NativeNotificationReconciliationSlot::Acknowledgement,
            &history,
        )?;
        let cancellation = self.cancellation_publication_locked(operation, &history)?;
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        self.reconciliation_current_fence(&history, None)?;
        Ok((delivery, acknowledgement, cancellation))
    }

    /// Publishes immutable evidence root-last, then permits the exact journal continuation.
    ///
    /// New records require the preview's exact head. An identical previously published record
    /// can resume after unrelated commits; its original basis and publication must still be
    /// proven in complete history. The retained gate covers publication and the bounded callback.
    /// No terminal effect or obligation projection is fabricated before the journal transitions.
    /// `now` and `began` are the caller's live clock pair from before preview/history work;
    /// elapsed time is rechecked at publication and continuation and is never encoded in approval.
    pub(crate) fn with_notification_reconciliation<T, E>(
        &mut self,
        record: &NativeNotificationReconciliationRecord,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
        action: impl FnOnce(&NativeNotificationReconciliationPublication) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DaemonError>,
    {
        require_commit(cx, tree, record.operation_id(), now, began)?;
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        let history = self.reconciliation_history()?;
        require_commit(cx, tree, record.operation_id(), now, began)?;
        refuse_restore(&history)?;
        let current =
            self.reconciliation_basis_locked(record.operation_id(), &history, cx, tree)?;
        if !same_authority(&current, record.basis()) {
            return Err(invalid(
                "native reconciliation deployment, principal, contract or publication owner changed",
            )
            .into());
        }
        let existing =
            self.reconciliation_publication_locked(record.operation_id(), record.slot(), &history)?;
        let publication = if let Some(existing) = existing {
            if existing.record().canonical_bytes() != record.canonical_bytes() {
                return Err(invalid(
                    "native reconciliation slot already contains a different immutable attestation",
                )
                .into());
            }
            self.reconciliation_current_fence(&history, Some(current.publication_store_pin))?;
            existing
        } else {
            if current.head != record.basis().head {
                return Err(invalid("native reconciliation head changed since preview").into());
            }
            require_commit(cx, tree, record.operation_id(), now, began)?;
            self.reconciliation_current_fence(&history, Some(current.publication_store_pin))?;
            self.publish_reconciliation_locked(record, cx, tree, now, began)?
        };
        let current_pin = self
            .combiner
            .current_store_pin()
            .map_err(DaemonError::from)?;
        if current_pin != Some(record.basis().publication_store_pin) {
            return Err(invalid("native reconciliation publication owner lost custody").into());
        }
        require_commit(cx, tree, record.operation_id(), now, began)?;
        action(&publication)
    }

    fn reconciliation_history(&self) -> Result<PublishedCanonicalBatchSet, DaemonError> {
        self.combiner
            .verified_history(HISTORY_BUDGET)?
            .ok_or_else(|| invalid("native reconciliation requires complete retained history"))
    }

    fn reconciliation_basis_locked(
        &self,
        operation: &OperationId,
        history: &PublishedCanonicalBatchSet,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeNotificationReconciliationBasis, DaemonError> {
        let root = std::path::absolute(&self.root_dir)
            .map_err(|error| DaemonError::io("scope_native_reconciliation", error))?;
        let principal = &tree.get(cx.region())?.authority.principal;
        let publication_store_pin = self
            .combiner
            .current_store_pin()?
            .ok_or_else(|| invalid("native reconciliation publication owner is not pinned"))?;
        Ok(NativeNotificationReconciliationBasis {
            deployment_id: bounded_identity(&self.site_id)?,
            deployment_root_digest: fss_ipc::deployment_root_digest(&root),
            contract_basis_digest: reference_contract_basis().basis_digest(),
            principal_id: bounded_identity(principal)?,
            operation_id: operation.clone(),
            head: history.anchor,
            publication_store_pin,
        })
    }

    fn reconciliation_current_fence(
        &self,
        history: &PublishedCanonicalBatchSet,
        expected_pin: Option<ContentDigest>,
    ) -> Result<(), DaemonError> {
        if self.projection.try_snapshot_latest()?.anchor() != history.anchor {
            return Err(invalid(
                "native reconciliation canonical head changed during verification",
            ));
        }
        if let Some(pin) = expected_pin
            && self.combiner.current_store_pin()? != Some(pin)
        {
            return Err(invalid(
                "native reconciliation publication owner lost custody",
            ));
        }
        Ok(())
    }

    fn reconciliation_metadata(
        &self,
        digest: ContentDigest,
        maximum: u64,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("native reconciliation canonical metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > maximum {
            return Err(invalid(
                "native reconciliation metadata exceeds its kind or byte bound",
            ));
        }
        Ok(self.pack_store.read_verified_with_budget(&digest, budget)?)
    }
}

fn bounded_identity(value: &str) -> Result<String, ContractError> {
    if value.is_empty() || value.len() > MAX_IDENTITY_BYTES || value.chars().any(char::is_control) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(value.to_owned())
}

fn same_authority(
    current: &NativeNotificationReconciliationBasis,
    original: &NativeNotificationReconciliationBasis,
) -> bool {
    current.deployment_id == original.deployment_id
        && current.deployment_root_digest == original.deployment_root_digest
        && current.contract_basis_digest == original.contract_basis_digest
        && current.principal_id == original.principal_id
        && current.operation_id == original.operation_id
        && current.publication_store_pin == original.publication_store_pin
}

fn require(
    cx: &AuthorityCx,
    tree: &RegionTree,
    operation: &OperationId,
    grant: RuntimeGrant,
) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(fss_projection_store::CombinerError::Cancelled.into());
    }
    cx.require_grant_for(grant, operation.as_str())
        .map_err(AuthorityError::Grant)?;
    Ok(())
}

fn require_commit(
    cx: &AuthorityCx,
    tree: &RegionTree,
    operation: &OperationId,
    now: TimestampNs,
    began: Instant,
) -> Result<(), DaemonError> {
    for grant in [
        RuntimeGrant::AgentPlanCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ] {
        require(cx, tree, operation, grant)?;
    }
    let elapsed = Instant::now()
        .checked_duration_since(began)
        .and_then(|elapsed| i128::try_from(elapsed.as_nanos()).ok())
        .ok_or_else(|| invalid("native reconciliation monotonic clock is invalid"))?;
    let current = now
        .0
        .checked_add(elapsed)
        .map(TimestampNs)
        .ok_or_else(|| invalid("native reconciliation current time exceeds its bound"))?;
    if now.0 < 0
        || tree
            .get(cx.region())?
            .authority
            .deadline
            .is_some_and(|deadline| current >= deadline)
    {
        return Err(invalid(
            "native reconciliation live commit authority has expired",
        ));
    }
    Ok(())
}

fn refuse_restore(history: &PublishedCanonicalBatchSet) -> Result<(), DaemonError> {
    let fence = ObjectId::parse(fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;
    if history.current_revisions.contains_key(&fence) {
        return Err(invalid(
            "restored deployment history cannot authorize native effect reconciliation",
        ));
    }
    Ok(())
}

fn anchor(receipt: &CommitReceipt) -> ProjectionAnchor {
    ProjectionAnchor {
        commit_sequence: receipt.sequence,
        authority_root: receipt.anchor.state_root,
        history_root: receipt.history_root,
        high_water_digest: receipt.batch_digest,
    }
}

fn slot_name(
    operation: &OperationId,
    slot: NativeNotificationReconciliationSlot,
) -> Result<SlotName, DaemonError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(SLOT_DOMAIN);
    encoder.text(operation.as_str());
    encoder.text(match slot {
        NativeNotificationReconciliationSlot::Delivery => "delivery",
        NativeNotificationReconciliationSlot::Acknowledgement => "acknowledgement",
    });
    let digest = ContentDigest::sha256(&encoder.finish_checked()?).to_text();
    let suffix = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("native reconciliation slot digest is not SHA-256"))?;
    SlotName::parse(&format!("native-alert-reconcile-{suffix}"))
        .map_err(|_| invalid("native reconciliation slot identity is invalid"))
}

fn invalid(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
