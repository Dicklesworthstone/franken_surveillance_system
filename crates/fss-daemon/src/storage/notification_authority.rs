#![forbid(unsafe_code)]
//! Fresh native-v2 incident authority for an explicitly prepared notification.
//!
//! Discovery rows and notification inbox entries cannot construct this proof. The owner checks
//! the exact current event, complete canonical history, source custody, privacy provenance and
//! declared invalidators again while retaining the existing publication/retention gate.

mod custody;
mod history;
mod migration;
mod privacy;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalEncoder, ContentDigest, EventHypothesis, EventId, EventState, ObjectId,
    ObjectRevision, RegionTree, RuntimeGrant, SensorId, reference_contract_basis,
};
use fss_ledger::ReceiptProofBudget;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_projection_store::{
    ProjectionAnchor, ProjectionRecordPayload, ProjectionStore, PublishedCanonicalBatchSet,
};
use fss_reference::deletion::ReferenceDeletionAuthority;
use fss_reference::{ReferencePolicyAction, committed_reference_policy_action};
use fss_runtime::authority::{AuthorityCx, AuthorityError};

use super::StorageEngine;
use super::events::EventAdmission;
use crate::error::DaemonError;

const MAX_METADATA_OBJECT_BYTES: u64 = 1024 * 1024;
const MAX_AUTHORITY_METADATA_BYTES: u64 = 64 * 1024 * 1024;
const HISTORY_BUDGET: ReceiptProofBudget = ReceiptProofBudget {
    max_epochs: 1024,
    max_records: 262_144,
    max_bytes: 256 * 1024 * 1024,
};

/// Opaque, exact native event eligibility proof. It conveys no network or dispatch grant.
/// Its digest binds the deployment, principal, contract, current canonical head and sources.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationAuthority {
    deployment_id: String,
    deployment_root_digest: ContentDigest,
    contract_basis_digest: ContentDigest,
    principal_id: String,
    event_id: EventId,
    event_revision: u64,
    event_digest: ContentDigest,
    decision_fingerprint: ContentDigest,
    head: ProjectionAnchor,
    source_digests: Vec<ContentDigest>,
    sensor_ids: Vec<SensorId>,
    privacy_digest: ContentDigest,
    proof_digest: ContentDigest,
}

impl NativeNotificationAuthority {
    /// Deployment lineage owning this event.
    #[must_use]
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }
    /// Exact absolute deployment root binding.
    #[must_use]
    pub fn deployment_root_digest(&self) -> ContentDigest {
        self.deployment_root_digest
    }
    /// Contract registry basis under which authority was checked.
    #[must_use]
    pub fn contract_basis_digest(&self) -> ContentDigest {
        self.contract_basis_digest
    }
    /// Principal requesting this proof.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }
    /// Current event identity.
    #[must_use]
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }
    /// Exact current revision ordinal.
    #[must_use]
    pub fn event_revision(&self) -> u64 {
        self.event_revision
    }
    /// Retained raw native event revision digest.
    #[must_use]
    pub fn event_digest(&self) -> ContentDigest {
        self.event_digest
    }
    /// Revalidated committed PrepareAlert decision graph identity.
    #[must_use]
    pub fn decision_fingerprint(&self) -> ContentDigest {
        self.decision_fingerprint
    }
    /// Complete current canonical publication, not merely the event's original receipt.
    #[must_use]
    pub fn head(&self) -> ProjectionAnchor {
        self.head
    }
    /// Digest of every immutable field in this proof.
    #[must_use]
    pub fn proof_digest(&self) -> ContentDigest {
        self.proof_digest
    }
    /// Sorted retained native GOP roots protecting the contributing source frames.
    #[must_use]
    pub fn source_digests(&self) -> &[ContentDigest] {
        &self.source_digests
    }
    /// Sorted source sensor identities bound to the event and its retained frames.
    #[must_use]
    pub fn sensor_ids(&self) -> &[SensorId] {
        &self.sensor_ids
    }
}

impl StorageEngine {
    /// Builds a read-only preview under scoped AlertPrepare and explicit media-read authority.
    /// A Corroborated label or an inbox review candidate alone is never sufficient.
    pub fn notification_authority(
        &self,
        event: &EventId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NativeNotificationAuthority, DaemonError> {
        require(cx, tree, event, RuntimeGrant::AlertPrepare)?;
        let guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        self.notification_authority_locked(event, cx, tree, RuntimeGrant::AlertPrepare, &guard)
    }

    /// Rebuilds the entire proof under scoped AlertCommit before invoking a bounded effect.
    ///
    /// The explicit offline owner retains the publication/retention gate through the closure,
    /// including its durable commitment and single bounded attempt. This is not a live worker
    /// scheduling API. Any changed head, source, privacy, principal or deployment refuses the
    /// old preview before the closure runs; callers must not perform network I/O beforehand.
    pub fn with_notification_authority<T, E>(
        &self,
        expected: &NativeNotificationAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
        action: impl FnOnce(&NativeNotificationAuthority) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DaemonError>,
    {
        require(cx, tree, expected.event_id(), RuntimeGrant::AlertCommit)?;
        let guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let current = self.notification_authority_locked(
            expected.event_id(),
            cx,
            tree,
            RuntimeGrant::AlertCommit,
            &guard,
        )?;
        if &current != expected {
            return Err(invalid("native notification authority changed since preview").into());
        }
        require(cx, tree, expected.event_id(), RuntimeGrant::AlertCommit)?;
        action(&current)
    }

    fn notification_authority_locked(
        &self,
        event_id: &EventId,
        cx: &AuthorityCx,
        tree: &RegionTree,
        grant: RuntimeGrant,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<NativeNotificationAuthority, DaemonError> {
        require(cx, tree, event_id, grant)?;
        if !deletions.is_verified() {
            return Err(invalid(
                "native notification deletion authority is unavailable",
            ));
        }
        let snapshot = self.projection.try_snapshot_latest()?;
        let head = snapshot
            .get_event(event_id)
            .ok_or_else(|| invalid("native notification event has no current publication"))?;
        let metadata_budget = PackReadBudget::new(MAX_AUTHORITY_METADATA_BYTES);
        self.require_notification_migration(&metadata_budget)?;
        if !deletions.is_available(head.event_root) {
            return Err(invalid(
                "native notification event has committed deletion authority",
            ));
        }
        let event_bytes = self.notification_metadata(head.event_root, &metadata_budget)?;
        let event = EventHypothesis::from_revision_bytes(&event_bytes)?;
        if event.event_id != *event_id
            || event.revision != head.revision
            || event.revision_digest() != head.event_root
            || event.state != EventState::Corroborated
            || committed_reference_policy_action(&event) != ReferencePolicyAction::PrepareAlert
        {
            return Err(invalid(
                "native event is not an exact current Corroborated PrepareAlert decision",
            ));
        }
        if head.sensor_ids.len() < 2
            || head.sensor_ids.len() > fss_core::MAX_SENSOR_REGIONS
            || head.sensor_ids.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(invalid(
                "native notification lacks distinct ordered source sensor identities",
            ));
        }
        for sensor in &head.sensor_ids {
            cx.require_grant_for(RuntimeGrant::ReadMedia, sensor.as_str())
                .map_err(AuthorityError::Grant)?;
        }
        if !matches!(
            self.admit_event_revision(&event, &head.sensor_ids, cx, tree)?,
            EventAdmission::AlreadyCommitted(_)
        ) {
            return Err(invalid("native notification event has not committed"));
        }
        let history = self
            .combiner
            .verified_history(HISTORY_BUDGET)?
            .ok_or_else(|| {
                invalid("native notification lacks complete retained canonical history")
            })?;
        if history.anchor != snapshot.anchor() {
            return Err(invalid(
                "native notification history and current event anchors differ",
            ));
        }
        let restore_fence =
            ObjectId::parse(fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;
        if history.current_revisions.contains_key(&restore_fence) {
            return Err(invalid(
                "restored deployment history cannot authorize native notification effects",
            ));
        }
        let event_sequences = self.check_notification_history(
            &event,
            &head.sensor_ids,
            &history,
            &metadata_budget,
            deletions,
            cx,
            tree,
        )?;
        let sources = self.notification_source_custody(
            &event,
            &head.sensor_ids,
            &event_sequences,
            &history,
            &metadata_budget,
            cx,
            tree,
        )?;
        let privacy_digest = self.notification_privacy(
            &event,
            &head.sensor_ids,
            &sources.frames,
            &history,
            &metadata_budget,
            deletions,
            cx,
            tree,
        )?;
        self.require_notification_migration(&metadata_budget)?;
        require(cx, tree, event_id, grant)?;
        if self.projection.try_snapshot_latest()?.anchor() != history.anchor {
            return Err(invalid(
                "native notification canonical head changed during verification",
            ));
        }
        let root = std::path::absolute(&self.root_dir)
            .map_err(|error| DaemonError::io("scope_native_notification", error))?;
        let mut proof = NativeNotificationAuthority {
            deployment_id: self.site_id.clone(),
            deployment_root_digest: fss_ipc::deployment_root_digest(&root),
            contract_basis_digest: reference_contract_basis().basis_digest(),
            principal_id: tree.get(cx.region())?.authority.principal.clone(),
            event_id: event.event_id.clone(),
            event_revision: event.revision,
            event_digest: event.revision_digest(),
            decision_fingerprint: event.decision_path.fingerprint,
            head: history.anchor,
            source_digests: sources.roots.into_iter().collect(),
            sensor_ids: head.sensor_ids.clone(),
            privacy_digest,
            proof_digest: ContentDigest::sha256(b"uncomputed native notification proof"),
        };
        proof.proof_digest = proof_digest(&proof)?;
        Ok(proof)
    }

    fn notification_metadata(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("native notification proof metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > MAX_METADATA_OBJECT_BYTES {
            return Err(invalid(
                "native notification proof metadata exceeds its kind or byte bound",
            ));
        }
        Ok(self.pack_store.read_verified_with_budget(&digest, budget)?)
    }

    fn notification_payload(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<ProjectionRecordPayload, DaemonError> {
        Ok(ProjectionRecordPayload::decode_bytes(
            &self.notification_metadata(digest, budget)?,
        )?)
    }
}

fn require(
    cx: &AuthorityCx,
    tree: &RegionTree,
    event: &EventId,
    grant: RuntimeGrant,
) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(fss_projection_store::CombinerError::Cancelled.into());
    }
    cx.require_grant_for(grant, event.as_str())
        .map_err(AuthorityError::Grant)?;
    Ok(())
}

fn proof_digest(proof: &NativeNotificationAuthority) -> Result<ContentDigest, DaemonError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.daemon.native_notification_authority.v1");
    encoder.text(&proof.deployment_id);
    encoder.digest(proof.deployment_root_digest);
    encoder.digest(proof.contract_basis_digest);
    encoder.text(&proof.principal_id);
    encoder.text(proof.event_id.as_str());
    encoder.u64(proof.event_revision);
    encoder.digest(proof.event_digest);
    encoder.digest(proof.decision_fingerprint);
    encoder.u64(proof.head.commit_sequence);
    encoder.digest(proof.head.authority_root);
    encoder.digest(proof.head.history_root);
    encoder.digest(proof.head.high_water_digest);
    encoder.u64(proof.source_digests.len() as u64);
    for source in &proof.source_digests {
        encoder.digest(*source);
    }
    encoder.u64(proof.sensor_ids.len() as u64);
    for sensor in &proof.sensor_ids {
        encoder.text(sensor.as_str());
    }
    encoder.digest(proof.privacy_digest);
    Ok(ContentDigest::sha256(&encoder.finish_checked()?))
}

fn invalid(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
