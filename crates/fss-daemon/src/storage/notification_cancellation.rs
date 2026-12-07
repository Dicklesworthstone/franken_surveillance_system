#![forbid(unsafe_code)]
//! Root-last custody for requests to cancel an unsent native notification. These records
//! never authorize dispatch; the existing proof-bound effect journal owns terminal state.

use std::sync::Arc;
use std::time::Instant;

use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest,
    ContractError, EvidenceDelta, ObjectId, ObjectRevision, OperationId, Plane, PrincipalId,
    RegionTree, RuntimeGrant, TimestampNs, reference_contract_basis,
};
use fss_ledger::ReceiptProofBudget;
use fss_object::ObjectManifest;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_projection_store::{
    CommitProposal, OwnedPackObject, ProjectionStore, PublishedCanonicalBatchSet,
};
use fss_publication::{ROOT_REACHABILITY_FAMILY, SlotName, root_reachability_object_id};
use fss_runtime::authority::{AuthorityCx, AuthorityError};

use super::StorageEngine;
use crate::error::DaemonError;
use crate::notification_delivery::NativeNotificationCancellationPlan;
use crate::notification_delivery::cancel::{MAX_RECORD_BYTES, valid_digest};

const OWNER_DOMAIN: &str = "fss.daemon.native_notification_cancel_owner.v1";
const SLOT_DOMAIN: &str = "fss.daemon.native_notification_cancel_slot.v1";
const MAX_MANIFEST_BYTES: u64 = 1024;
const HISTORY_BUDGET: ReceiptProofBudget = ReceiptProofBudget {
    max_epochs: 1024,
    max_records: 262_144,
    max_bytes: 256 * 1024 * 1024,
};

/// Immutable authority and physical publication owner, independent of unrelated later heads.
/// Current history is still completely verified and restored deployments are refused on mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeNotificationCancellationOwner {
    pub(crate) deployment_id: String,
    pub(crate) deployment_root_digest: ContentDigest,
    pub(crate) contract_basis_digest: ContentDigest,
    pub(crate) principal_id: String,
    pub(crate) publication_store_pin: ContentDigest,
}

impl NativeNotificationCancellationOwner {
    pub(crate) fn validate(&self) -> Result<(), DaemonError> {
        if self.deployment_id.is_empty()
            || self.deployment_id.len() > 256
            || self.deployment_id.chars().any(char::is_control)
            || self.principal_id.len() > 96
            || self.principal_id.chars().any(char::is_control)
            || PrincipalId::parse(&self.principal_id).is_err()
            || !valid_digest(self.deployment_root_digest)
            || !valid_digest(self.contract_basis_digest)
            || !valid_digest(self.publication_store_pin)
        {
            return Err(invalid("native cancellation owner is malformed"));
        }
        Ok(())
    }

    pub(crate) fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(OWNER_DOMAIN);
        encoder.text(&self.deployment_id);
        encoder.digest(self.deployment_root_digest);
        encoder.digest(self.contract_basis_digest);
        encoder.text(&self.principal_id);
        encoder.digest(self.publication_store_pin);
    }

    pub(crate) fn decode_canonical(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, ContractError> {
        if decoder.text()? != OWNER_DOMAIN {
            return Err(ContractError::InvalidIdentifier);
        }
        let value = Self {
            deployment_id: decoder.text()?.to_owned(),
            deployment_root_digest: decoder.digest()?,
            contract_basis_digest: decoder.digest()?,
            principal_id: decoder.text()?.to_owned(),
            publication_store_pin: decoder.digest()?,
        };
        value
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(value)
    }
}

impl StorageEngine {
    pub(crate) fn notification_cancellation_owner(
        &self,
        operation: &OperationId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeNotificationCancellationOwner, DaemonError> {
        require(cx, tree, operation, RuntimeGrant::ObserveStatus)?;
        require(cx, tree, operation, RuntimeGrant::AgentCancel)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let history = self.cancellation_history()?;
        refuse_restore(&history)?;
        let owner = self.cancellation_owner_locked(cx, tree)?;
        self.cancellation_fence(&history, &owner)?;
        require(cx, tree, operation, RuntimeGrant::AgentCancel)?;
        Ok(owner)
    }

    /// The existing retention/publication gate covers owner revalidation, root-last request
    /// publication and the exact bounded journal continuation. No event eligibility is needed.
    pub(crate) fn with_notification_cancellation<T, E>(
        &mut self,
        plan: &NativeNotificationCancellationPlan,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
        action: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DaemonError>,
    {
        require_commit(cx, tree, plan.operation_id(), now, began)?;
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        let history = self.cancellation_history()?;
        refuse_restore(&history)?;
        let owner = self.cancellation_owner_locked(cx, tree)?;
        if &owner != plan.owner() {
            return Err(invalid(
                "native cancellation deployment, principal, contract or physical owner changed",
            )
            .into());
        }
        self.cancellation_fence(&history, &owner)?;
        if let Some(retained) =
            self.cancellation_publication_locked(plan.operation_id(), &history)?
        {
            if &retained != plan {
                return Err(invalid(
                    "native cancellation slot already retains a different immutable request",
                )
                .into());
            }
        } else {
            require_commit(cx, tree, plan.operation_id(), now, began)?;
            self.publish_cancellation_locked(plan, cx, tree, now, began)?;
        }
        let history = self.cancellation_history()?;
        self.cancellation_fence(&history, &owner)?;
        require_commit(cx, tree, plan.operation_id(), now, began)?;
        action()
    }

    /// Reads from the caller's one complete status snapshot; presence is a request, not a
    /// terminal operation. Moved copies may explain history without acquiring mutation rights.
    pub(super) fn cancellation_publication_locked(
        &self,
        operation: &OperationId,
        history: &PublishedCanonicalBatchSet,
    ) -> Result<Option<NativeNotificationCancellationPlan>, DaemonError> {
        let slot = slot_name(operation)?;
        let object = root_reachability_object_id(&slot)
            .map_err(|_| invalid("native cancellation root identity is invalid"))?;
        let Some(revision) = history.current_revisions.get(&object) else {
            return Ok(None);
        };
        if revision.generation != 1
            || revision.family != ROOT_REACHABILITY_FAMILY
            || revision.plane != Plane::Authority
        {
            return Err(invalid("native cancellation slot was changed or retracted"));
        }
        let mut publication = None;
        for (batch, _) in &history.selection.batches {
            for delta in &batch.deltas {
                if delta.object_id == object && publication.replace((batch, delta)).is_some() {
                    return Err(invalid("native cancellation slot is not append-only"));
                }
            }
        }
        let (batch, delta) = publication
            .ok_or_else(|| invalid("native cancellation slot lacks canonical publication"))?;
        if ObjectRevision::from(delta) != *revision
            || delta.delta_id != format!("delta:local-root:{slot}")
            || delta.prior_generation.is_some()
            || delta.witness_digest.is_some()
            || delta.operation_id.is_some()
            || !batch.children.contains(&delta.payload_digest)
        {
            return Err(invalid("native cancellation root linkage is inconsistent"));
        }
        let budget = PackReadBudget::new(MAX_RECORD_BYTES as u64 + MAX_MANIFEST_BYTES);
        let manifest_bytes =
            self.cancellation_metadata(delta.payload_digest, MAX_MANIFEST_BYTES, &budget)?;
        let manifest = ObjectManifest::from_canonical_bytes(&manifest_bytes)
            .map_err(|_| invalid("native cancellation manifest is malformed"))?;
        if manifest.root() != delta.payload_digest
            || manifest.kind() != slot.as_str()
            || manifest.children().len() != 1
            || manifest.metadata_digest().is_some()
        {
            return Err(invalid(
                "native cancellation manifest does not name its immutable request",
            ));
        }
        let digest = manifest.children()[0];
        let bytes = self.cancellation_metadata(digest, MAX_RECORD_BYTES as u64, &budget)?;
        let plan = NativeNotificationCancellationPlan::from_canonical_bytes(&bytes)
            .map_err(|_| invalid("native cancellation retained request is malformed"))?;
        if plan.evidence_digest() != digest
            || plan.canonical_bytes() != bytes.as_slice()
            || plan.operation_id() != operation
            || plan.owner().deployment_id != self.site_id
            || delta.validity != CaptureInterval::point(plan.prepared().prepared_at)
        {
            return Err(invalid(
                "native cancellation request differs from its canonical linkage",
            ));
        }
        Ok(Some(plan))
    }

    fn publish_cancellation_locked(
        &self,
        plan: &NativeNotificationCancellationPlan,
        cx: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        began: Instant,
    ) -> Result<(), DaemonError> {
        let slot = slot_name(plan.operation_id())?;
        let object = root_reachability_object_id(&slot)
            .map_err(|_| invalid("native cancellation root identity is invalid"))?;
        let manifest = ObjectManifest::new(slot.as_str(), [plan.evidence_digest()], None)
            .map_err(|_| invalid("native cancellation request manifest is invalid"))?;
        let manifest_bytes = manifest.canonical_bytes();
        if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES
            || plan.canonical_bytes().len() > MAX_RECORD_BYTES
        {
            return Err(invalid(
                "native cancellation publication exceeds its byte bound",
            ));
        }
        let proposal = CommitProposal {
            request_digest: plan.evidence_digest(),
            sensor_scope: "notification:cancellation".to_owned(),
            objects: vec![
                OwnedPackObject::with_digest(
                    PACK_KIND_METADATA,
                    0,
                    plan.canonical_bytes().to_vec(),
                    plan.evidence_digest(),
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
                validity: CaptureInterval::point(plan.prepared().prepared_at),
                plane: Plane::Authority,
                payload_digest: manifest.root(),
                witness_digest: None,
                operation_id: None,
            }],
            batch_id_prefix: "native-alert-cancel".to_owned(),
        };
        // The common combiner retains the child and manifest before its canonical root append.
        // An ambiguous publication never enters the journal callback; exact reopen discovers it.
        require_commit(cx, tree, plan.operation_id(), now, began)?;
        let committed = self.combiner.submit_with_authority(cx, tree, proposal)?;
        self.record_object_generation(object, 1)?;
        let history = self.cancellation_history()?;
        let retained = self
            .cancellation_publication_locked(plan.operation_id(), &history)?
            .ok_or_else(|| invalid("native cancellation durable publication is missing"))?;
        if retained != *plan
            || history.anchor.commit_sequence != committed.commit_sequence
            || history.anchor.authority_root != committed.authority_root
            || history.anchor.history_root != committed.history_root
            || history.anchor.high_water_digest != committed.batch_digest
        {
            return Err(invalid(
                "native cancellation publication differs from its commit receipt",
            ));
        }
        self.cancellation_fence(&history, plan.owner())
    }

    fn cancellation_history(&self) -> Result<PublishedCanonicalBatchSet, DaemonError> {
        self.combiner
            .verified_history(HISTORY_BUDGET)?
            .ok_or_else(|| invalid("native cancellation requires complete retained history"))
    }

    fn cancellation_owner_locked(
        &self,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeNotificationCancellationOwner, DaemonError> {
        let root = std::fs::canonicalize(&self.root_dir)
            .map_err(|error| DaemonError::io("scope_native_cancellation", error))?;
        let owner = NativeNotificationCancellationOwner {
            deployment_id: self.site_id.clone(),
            deployment_root_digest: fss_ipc::deployment_root_digest(&root),
            contract_basis_digest: reference_contract_basis().basis_digest(),
            principal_id: tree.get(cx.region())?.authority.principal.clone(),
            publication_store_pin: self
                .combiner
                .current_store_pin()?
                .ok_or_else(|| invalid("native cancellation publication owner is not pinned"))?,
        };
        owner.validate()?;
        Ok(owner)
    }

    fn cancellation_fence(
        &self,
        history: &PublishedCanonicalBatchSet,
        owner: &NativeNotificationCancellationOwner,
    ) -> Result<(), DaemonError> {
        if self.projection.try_snapshot_latest()?.anchor() != history.anchor
            || self.combiner.current_store_pin()? != Some(owner.publication_store_pin)
        {
            return Err(invalid(
                "native cancellation canonical head or physical owner changed",
            ));
        }
        Ok(())
    }

    fn cancellation_metadata(
        &self,
        digest: ContentDigest,
        maximum: u64,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("native cancellation canonical metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > maximum {
            return Err(invalid(
                "native cancellation metadata exceeds its kind or byte bound",
            ));
        }
        Ok(self.pack_store.read_verified_with_budget(&digest, budget)?)
    }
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
        RuntimeGrant::ObserveStatus,
        RuntimeGrant::AgentCancel,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ] {
        require(cx, tree, operation, grant)?;
    }
    let current = i128::try_from(began.elapsed().as_nanos())
        .ok()
        .and_then(|elapsed| now.0.checked_add(elapsed))
        .map(TimestampNs)
        .ok_or_else(|| invalid("native cancellation current time exceeds its bound"))?;
    if now.0 < 0
        || tree
            .get(cx.region())?
            .authority
            .deadline
            .is_some_and(|deadline| current >= deadline)
    {
        return Err(invalid(
            "native cancellation live commit authority has expired",
        ));
    }
    Ok(())
}

fn refuse_restore(history: &PublishedCanonicalBatchSet) -> Result<(), DaemonError> {
    let fence = ObjectId::parse(fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;
    if history.current_revisions.contains_key(&fence) {
        return Err(invalid(
            "restored deployment history cannot authorize native alert cancellation",
        ));
    }
    Ok(())
}

fn slot_name(operation: &OperationId) -> Result<SlotName, DaemonError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(SLOT_DOMAIN);
    encoder.text(operation.as_str());
    let digest = ContentDigest::sha256(&encoder.finish_checked()?).to_text();
    let suffix = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("native cancellation slot digest is not SHA-256"))?;
    SlotName::parse(&format!("native-alert-cancel-{suffix}"))
        .map_err(|_| invalid("native cancellation slot identity is invalid"))
}

fn invalid(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
