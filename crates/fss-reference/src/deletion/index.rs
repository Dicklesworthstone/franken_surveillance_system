#![forbid(unsafe_code)]
//! Read side of committed deletions: which imports, objects, units and slots are `deleted`.
//!
//! Built from the append-only ledger alone (the `deletion_record` and `deletion_completion`
//! deltas) plus the retained plan objects they name, so every reader (the locked deployment and
//! the lock-free orient reader) answers identically. A digest named by a committed plan is
//! `deleted` from the moment the record is durable, even while an interrupted commit has not yet
//! unlinked its bytes: content is never served after the tombstone.

mod native;
mod projection;
pub(super) mod proof;
mod publication;

pub use projection::ReferenceDeletionPayloadResolver;

pub use publication::{
    DeletionPublicationFailure, DeletionPublicationLimits, DeletionPublicationUsage,
    PreparedReferenceDeletion, ReferenceDeletionAuthority,
};

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ContentDigest, EvidenceDelta, EvidenceDeltaBatch, LedgerAnchor};

use super::DeletionError;
use super::plan::{DeletionPlan, MAX_DELETION_RECORD_BYTES};
use crate::ReferenceDeployment;

/// One committed deletion record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletionEntry {
    /// Sealed plan identity.
    pub plan_digest: ContentDigest,
    /// The sealed plan.
    pub plan: DeletionPlan,
    /// Completion record identity, once appended.
    pub completion_digest: Option<ContentDigest>,
    /// Verified authority position after the exact completion append. Absent for an
    /// incomplete deletion; a staged completion payload does not establish this position.
    pub completion_anchor: Option<LedgerAnchor>,
}

impl DeletionEntry {
    /// Whether the completion record is durable.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.completion_digest.is_some()
    }
}

/// Every committed deletion of one deployment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeletionIndex {
    entries: Vec<DeletionEntry>,
    imports: BTreeMap<ContentDigest, usize>,
    objects: BTreeMap<ContentDigest, usize>,
    units: BTreeMap<String, usize>,
}

impl DeletionIndex {
    /// Builds the index from verified committed batches and exact retained plan/completion bytes.
    /// Partial authority prefixes deny reads of their whole closure, but never claim completion.
    /// Missing, duplicate, reordered or altered transitions and completion payloads fail closed.
    pub fn from_batches<E: From<DeletionError>>(
        batches: &[EvidenceDeltaBatch],
        read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        Ok(Self::from_entries(proof::read(batches, read)?))
    }

    /// Reconstructs reference deletion authority alongside verified native FSPP tombstones.
    /// Native projection deletions are excluded only after exact payload verification; reserved
    /// reference identities, malformed payloads, and incomplete reference transitions still
    /// pass through the ordinary strict proof. The native projection remains responsible for
    /// applying its own tombstones to current event/import visibility.
    pub fn from_native_batches<E: From<DeletionError>>(
        batches: &[EvidenceDeltaBatch],
        read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        Ok(Self::from_entries(proof::read_native(batches, read)?))
    }

    fn from_entries(entries: Vec<DeletionEntry>) -> Self {
        let mut index = Self::default();
        for entry in entries {
            let position = index.entries.len();
            for import in &entry.plan.imports {
                index.imports.insert(*import, position);
            }
            for object in &entry.plan.deletable {
                index.objects.insert(object.digest, position);
            }
            for unit in &entry.plan.units {
                if unit.class == "deletable_content" {
                    index.units.insert(unit.id.clone(), position);
                }
            }
            index.entries.push(entry);
        }
        index
    }

    /// Exact reference-plan tombstones use the plan bytes, not an FSPP payload. This bridge
    /// is usable only after complete committed proof reconstruction and never infers deletion
    /// from a family name, missing payload, or merely mentioned plan object.
    pub(crate) fn native_projection_tombstone(
        &self,
        delta: &EvidenceDelta,
    ) -> Option<fss_projection_store::DeletionTarget> {
        if delta.family != crate::reference_deployment::FAMILY_DELETION_TOMBSTONE
            || delta.witness_digest.is_some()
            || delta.operation_id.is_some()
            || delta.delta_id != format!("delta:deletion-tombstone:{}", delta.object_id)
        {
            return None;
        }
        let entry = self.plan(delta.payload_digest)?;
        entry
            .plan
            .tombstones
            .iter()
            .any(|tombstone| {
                tombstone.object_id == delta.object_id.as_str()
                    && delta.prior_generation == Some(tombstone.prior_generation)
                    && tombstone.prior_generation.checked_add(1) == Some(delta.new_generation)
                    && tombstone.validity == delta.validity
                    && tombstone.plane == delta.plane
            })
            .then(|| fss_projection_store::DeletionTarget::Object(delta.object_id.clone()))
    }

    /// Verifies migrated v1 deletion records against independently reconstructed v1 bases.
    /// The v2 topology can include native v2 deletions after migration.
    pub(crate) fn deleted_objects_with_v1_bases(
        batches: &[EvidenceDeltaBatch],
        bases: &BTreeMap<u64, LedgerAnchor>,
        read: impl FnMut(ContentDigest) -> Result<Vec<u8>, DeletionError>,
    ) -> Result<BTreeSet<ContentDigest>, DeletionError> {
        let entries = proof::read_with_basis(
            batches,
            read,
            || Ok(()),
            |_| Ok(()),
            |batch, plan| batch == plan || bases.get(&batch.commit_sequence) == Some(plan),
        )?;
        Ok(entries
            .into_iter()
            .flat_map(|entry| entry.plan.deleted_set())
            .collect())
    }

    /// Replays a pack-backed history containing migrated reference plans and native FSPP
    /// tombstones. The caller must reconstruct `bases` from the exact canonical migration
    /// prefix and verify its receipt commitments before providing them. Later reference
    /// updates still require their exact v2 basis; native rows keep their canonical classifier.
    pub(crate) fn deleted_native_objects_with_v1_bases<E: From<DeletionError>>(
        batches: &[EvidenceDeltaBatch],
        bases: &BTreeMap<u64, LedgerAnchor>,
        read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
        checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<BTreeSet<ContentDigest>, E> {
        let entries = proof::read_native_with_basis(
            batches,
            read,
            checkpoint,
            |_| Ok(()),
            |batch, plan| batch == plan || bases.get(&batch.commit_sequence) == Some(plan),
        )?;
        Ok(entries
            .into_iter()
            .flat_map(|entry| entry.plan.deleted_set())
            .collect())
    }

    /// Reads the index of an open deployment.
    pub fn read(deployment: &ReferenceDeployment) -> Result<Self, DeletionError> {
        let batches = deployment.ledger().batches();
        if !has_records(batches) {
            return Ok(Self::default());
        }
        let spool = deployment.publisher().spool();
        Self::from_batches(batches, |digest| {
            spool
                .read_bounded(digest, MAX_DELETION_RECORD_BYTES)
                .map_err(DeletionError::from)
        })
    }

    /// Whether no deletion was ever committed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every committed deletion, in commit order.
    #[must_use]
    pub fn entries(&self) -> &[DeletionEntry] {
        &self.entries
    }

    /// The deletion of `import` (by an import, sensor or event scope), if committed.
    #[must_use]
    pub fn import(&self, import: ContentDigest) -> Option<&DeletionEntry> {
        self.imports.get(&import).map(|at| &self.entries[*at])
    }

    /// The approved expiry deletion of one review root, including a partially applied plan.
    /// Shared payloads may remain, so physical object absence is not the authority for this state.
    #[must_use]
    pub fn review(&self, root: ContentDigest) -> Option<&DeletionEntry> {
        self.entries.iter().find(|entry| match &entry.plan.scope {
            super::DeletionScope::ReviewExpiry(selection) => selection.roots().contains(&root),
            _ => false,
        })
    }

    /// The deletion that removed object `digest`, if any.
    #[must_use]
    pub fn object(&self, digest: ContentDigest) -> Option<&DeletionEntry> {
        self.objects.get(&digest).map(|at| &self.entries[*at])
    }

    /// The deletion whose plan digest is `plan`, if committed.
    #[must_use]
    pub fn plan(&self, plan: ContentDigest) -> Option<&DeletionEntry> {
        self.entries.iter().find(|entry| entry.plan_digest == plan)
    }

    /// Whether unit `id` (a batch identity or `slot:<name>`) was deleted content.
    #[must_use]
    pub fn unit_deleted(&self, id: &str) -> bool {
        self.units.contains_key(id)
    }

    /// Every deleted object digest.
    #[must_use]
    pub fn deleted_objects(&self) -> BTreeSet<ContentDigest> {
        self.objects.keys().copied().collect()
    }
}

/// Whether any deletion-family authority or reserved batch identity exists. Orphan transitions
/// and completions must enter the verifier, even when their initial record is missing.
#[must_use]
pub fn has_records(batches: &[EvidenceDeltaBatch]) -> bool {
    batches.iter().any(proof::candidate)
}
