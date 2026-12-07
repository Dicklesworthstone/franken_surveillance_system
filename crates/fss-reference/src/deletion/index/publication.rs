#![forbid(unsafe_code)]
//! Incremental deletion admission for a publisher of derived evidence.
//!
//! The caller owns verified canonical history and serializes observation with publication.
//! This owner keeps historical deletion batches, not the latest aliases of their objects. Its
//! only semantic proof is the ordinary deletion index verifier. No source bytes are requested.

mod preparation;

pub use preparation::PreparedReferenceDeletion;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::Arc;

use fss_core::{ContentDigest, EvidenceDelta, EvidenceDeltaBatch};
use fss_projection_store::ProjectionRecordPayload;
use fss_publication::ROOT_RETRACTION_FAMILY;

use super::proof;
use crate::deletion::{DeletionError, DeletionPlan, MAX_DELETION_RECORD_BYTES};
use crate::reference_deployment::{
    FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD, FAMILY_DELETION_TOMBSTONE,
};

/// Hard allowances for retained history and one candidate's complete proof reconstruction.
/// Ordinary camera/event commits do not consume these allowances. Each distinct committed
/// deletion update is a new bounded reconstruction, never an implicit retry after refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletionPublicationLimits {
    /// Maximum retained reference-deletion batches.
    pub max_history_batches: usize,
    /// Maximum retained delta and child-reference entries together.
    pub max_history_entries: usize,
    /// Conservative retained-history allocation reservation, including all text lengths.
    pub max_history_bytes: usize,
    /// Maximum bytes returned by one metadata read, capped by the canonical format ceiling.
    pub max_record_bytes: usize,
    /// Maximum metadata read attempts in one update, including native tombstone admission.
    pub max_record_reads: usize,
    /// Maximum bytes read in one update, including native tombstone admission and full replay.
    pub max_total_record_bytes: usize,
    /// Maximum top-level plan entries before expected transitions are allocated.
    pub max_plan_entries: usize,
    /// Maximum distinct deleted digests retained.
    pub max_denied_objects: usize,
}

impl Default for DeletionPublicationLimits {
    fn default() -> Self {
        Self {
            max_history_batches: 4_096,
            max_history_entries: 131_072,
            max_history_bytes: 32 * 1024 * 1024,
            max_record_bytes: MAX_DELETION_RECORD_BYTES,
            max_record_reads: 8_192,
            max_total_record_bytes: 64 * 1024 * 1024,
            max_plan_entries: 131_072,
            max_denied_objects: 65_536,
        }
    }
}

/// Retained history size and the most recent candidate update's logical work reservations.
/// These are not filesystem syscall counts, measured allocation, or lifetime compute totals.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeletionPublicationUsage {
    /// Retained candidate batches, including a candidate whose semantic replay refused.
    pub history_batches: usize,
    /// Retained deltas and child references.
    pub history_entries: usize,
    /// Reserved history bytes: fixed record allowances plus every copied text byte.
    pub history_bytes: usize,
    /// Metadata read attempts in the most recent candidate update.
    pub record_reads: usize,
    /// Successful bytes and unrefunded reservations for failed metadata reads.
    pub record_bytes: usize,
    /// Plan entries admitted in that update.
    pub plan_entries: usize,
    /// Distinct denied digests assembled before success or refusal.
    pub denied_objects: usize,
}

/// Why this owner can no longer certify publication. Reconstruct a fresh owner from verified
/// committed history after repair; no later alias or ordinary successful update clears this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletionPublicationFailure {
    /// Deletion history or canonical metadata did not satisfy the ordinary deletion proof.
    Proof,
    /// The metadata owner refused a bounded read.
    Read,
    /// The caller's cooperative checkpoint refused, including cancellation or deadline expiry.
    Checkpoint,
    /// A named hard bound was exhausted.
    Limit(&'static str),
    /// An append may have committed; only recovery can determine the authoritative prefix.
    IndeterminateAppend,
}

/// A bounded, I/O-free deletion owner for canonical publishers.
///
/// Feed committed batches in order from a verified ledger. Unrelated epochs may be skipped,
/// but every reference deletion candidate must be observed. Hold the same publication gate
/// from canonical append through observation and from availability checks through publication.
/// A committed header denies its complete `DeletionPlan::deleted_set()` immediately; a valid
/// incomplete prefix permits unrelated digests and never certifies deletion completion.
///
/// Native FSPP tombstones belong to the native projection owner. This owner excludes them only
/// after exact canonical payload and SHA verification, never merely by family spelling.
#[derive(Debug)]
pub struct ReferenceDeletionAuthority {
    limits: DeletionPublicationLimits,
    history: Vec<EvidenceDeltaBatch>,
    denied: BTreeSet<ContentDigest>,
    usage: DeletionPublicationUsage,
    failure: Option<DeletionPublicationFailure>,
    migration: Option<Arc<crate::migration::VerifiedMigrationBasis>>,
}

impl Default for ReferenceDeletionAuthority {
    fn default() -> Self {
        Self::new(DeletionPublicationLimits::default())
    }
}

impl ReferenceDeletionAuthority {
    /// Creates an empty owner; only the caller's complete canonical replay establishes that
    /// its initial absence of deletion records applies to a deployment.
    #[must_use]
    pub fn new(limits: DeletionPublicationLimits) -> Self {
        Self {
            limits,
            history: Vec::new(),
            denied: BTreeSet::new(),
            usage: DeletionPublicationUsage::default(),
            failure: None,
            migration: None,
        }
    }

    /// Creates a deletion owner for a receipt-verified migrated prefix. Only exact bases
    /// reconstructed from that prefix can retain their original v1 commitment. Every
    /// later deletion still requires its current v2 basis and the ordinary complete proof.
    #[must_use]
    pub fn with_migration_basis(
        limits: DeletionPublicationLimits,
        migration: Arc<crate::migration::VerifiedMigrationBasis>,
    ) -> Self {
        Self {
            migration: Some(migration),
            ..Self::new(limits)
        }
    }

    /// Whether this exact digest is metadata named by the verified migration prefix.
    /// This permits its original pack kind to be read; bytes, bounds and deletion custody
    /// must still be checked by the storage owner. It does not authorize source media.
    #[must_use]
    pub fn admits_migrated_metadata(&self, digest: ContentDigest) -> bool {
        self.migration
            .as_ref()
            .is_some_and(|basis| basis.admits_metadata(digest))
    }

    /// Shares the already verified prefix with the caller's bounded metadata read owner.
    /// Retaining this witness never creates new publication or filesystem authority.
    #[must_use]
    pub fn migration_basis(&self) -> Option<&Arc<crate::migration::VerifiedMigrationBasis>> {
        self.migration.as_ref()
    }

    /// Digests denied by the admitted reference transcript. A failed owner still refuses
    /// every availability query; this set is only for replaying explicit deleted placeholders.
    #[must_use]
    pub fn deleted_objects(&self) -> &BTreeSet<ContentDigest> {
        &self.denied
    }

    /// Conservative classification before a potentially ambiguous append. Native tombstones
    /// deliberately count here: their separate semantics require a successful bounded read.
    #[must_use]
    pub fn is_candidate(batch: &EvidenceDeltaBatch) -> bool {
        batch.batch_id.as_str().starts_with("batch:deletion:")
            || batch.deltas.iter().any(|delta| {
                delta.family.starts_with("deletion_") || delta.family == ROOT_RETRACTION_FAMILY
            })
    }

    /// True only while every observed candidate has a complete admitted semantic proof.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.failure.is_none()
    }

    /// Checks reference-deletion availability only. Native tombstones, current privacy,
    /// source custody and effect authority remain the responsibility of their own owners.
    #[must_use]
    pub fn is_available(&self, digest: ContentDigest) -> bool {
        self.is_verified() && !self.denied.contains(&digest)
    }

    /// Match only transitions in the admitted committed transcript. A plan's uncommitted
    /// expected successors do not authorize the projection bridge.
    pub(crate) fn native_projection_tombstone(&self, delta: &EvidenceDelta) -> bool {
        self.is_verified()
            && delta.family == FAMILY_DELETION_TOMBSTONE
            && self
                .history
                .iter()
                .any(|batch| batch.deltas.contains(delta))
    }

    /// First refusal, retained for the lifetime of this owner.
    #[must_use]
    pub const fn failure(&self) -> Option<DeletionPublicationFailure> {
        self.failure
    }

    /// Retained state and the last bounded reconstruction's work, including failed work.
    #[must_use]
    pub const fn usage(&self) -> DeletionPublicationUsage {
        self.usage
    }

    /// Latches global refusal after an append with an uncertain durable outcome.
    pub fn invalidate(&mut self) {
        self.failure
            .get_or_insert(DeletionPublicationFailure::IndeterminateAppend);
    }

    /// Observes one verified committed batch without owning filesystem or effect authority.
    /// The reader must enforce its supplied allocation ceiling and return the exact named
    /// metadata. The original reader/checkpoint error is returned without flattening cancellation.
    /// Any error latches global refusal; subsequent calls cannot retry or clear it.
    pub fn observe_verified_batch<E: From<DeletionError>>(
        &mut self,
        batch: &EvidenceDeltaBatch,
        mut read: impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, E>,
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<(), E> {
        if self.failure.is_some() {
            return Err(DeletionError::RecordMismatch.into());
        }
        if !Self::is_candidate(batch) {
            return Ok(());
        }
        let budget = ReplayBudget {
            limits: self.limits,
            usage: Cell::new(DeletionPublicationUsage {
                history_batches: self.usage.history_batches,
                history_entries: self.usage.history_entries,
                history_bytes: self.usage.history_bytes,
                ..DeletionPublicationUsage::default()
            }),
            failure: Cell::new(None),
        };
        let result = self.observe_candidate(batch, &budget, &mut read, &mut checkpoint);
        self.usage = budget.usage.get();
        if result.is_err() {
            self.failure = Some(
                budget
                    .failure
                    .get()
                    .unwrap_or(DeletionPublicationFailure::Proof),
            );
        }
        result
    }

    fn observe_candidate<E: From<DeletionError>>(
        &mut self,
        batch: &EvidenceDeltaBatch,
        budget: &ReplayBudget,
        read: &mut impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, E>,
        checkpoint: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<(), E> {
        budget.checkpoint(checkpoint)?;
        // Bound allocation and digest work before cloning or hashing caller-owned input.
        let entries = batch
            .deltas
            .len()
            .checked_add(batch.children.len())
            .ok_or_else(|| budget.limit::<E>("deletion history entries"))?;
        if entries > self.limits.max_history_entries {
            return Err(budget.limit::<E>("deletion history entries"));
        }
        let bytes = history_reservation(batch)
            .filter(|bytes| *bytes <= self.limits.max_history_bytes)
            .ok_or_else(|| budget.limit::<E>("deletion history bytes"))?;
        if !batch.is_canonically_ordered()
            || batch.computed_digest() != batch.batch_digest
            || batch.basis_anchor.site_lineage != batch.new_anchor.site_lineage
            || batch.basis_anchor.commit_sequence.checked_add(1)
                != Some(batch.new_anchor.commit_sequence)
            || self.history.last().is_some_and(|previous| {
                batch.basis_anchor.commit_sequence < previous.new_anchor.commit_sequence
                    || batch.basis_anchor.site_lineage != previous.new_anchor.site_lineage
            })
        {
            return Err(DeletionError::RecordMismatch.into());
        }
        for delta in &batch.deltas {
            budget.checkpoint(checkpoint)?;
            if delta.family.starts_with("deletion_")
                && !matches!(
                    delta.family.as_str(),
                    FAMILY_DELETION_RECORD | FAMILY_DELETION_COMPLETION | FAMILY_DELETION_TOMBSTONE
                )
            {
                return Err(DeletionError::RecordMismatch.into());
            }
        }
        let reserved = batch.batch_id.as_str().starts_with("batch:deletion:");
        let has_reference_marker = batch.deltas.iter().any(|delta| {
            matches!(
                delta.family.as_str(),
                FAMILY_DELETION_RECORD | FAMILY_DELETION_COMPLETION
            ) || delta.family == ROOT_RETRACTION_FAMILY
        });
        if !reserved && !has_reference_marker {
            let mut native_only = true;
            for delta in &batch.deltas {
                if delta.family == FAMILY_DELETION_TOMBSTONE {
                    budget.checkpoint(checkpoint)?;
                    let bytes = budget.read_record(delta.payload_digest, read)?;
                    budget.checkpoint(checkpoint)?;
                    native_only &= is_native_tombstone(delta, &bytes);
                }
            }
            if native_only {
                budget.checkpoint(checkpoint)?;
                return Ok(());
            }
        }
        budget.charge::<E>(
            1,
            self.limits.max_history_batches,
            "deletion history batches",
            |u| &mut u.history_batches,
        )?;
        budget.charge::<E>(
            entries,
            self.limits.max_history_entries,
            "deletion history entries",
            |u| &mut u.history_entries,
        )?;
        budget.charge::<E>(
            bytes,
            self.limits.max_history_bytes,
            "deletion history bytes",
            |u| &mut u.history_bytes,
        )?;
        self.history.push(batch.clone());
        let recovered = proof::read_with_basis::<E>(
            &self.history,
            |digest| budget.read_record(digest, read),
            || budget.checkpoint(checkpoint),
            |plan| budget.admit_plan(plan),
            |batch, plan| {
                batch == plan
                    || self
                        .migration
                        .as_ref()
                        .is_some_and(|basis| basis.matches_basis(batch, plan))
            },
        )?;
        let mut denied = BTreeSet::new();
        for entry in recovered {
            // Preserve the ordinary index's exact per-digest semantics. Import identities and
            // shared retained roots are not deleted merely because a closure mentions them.
            for object in &entry.plan.deletable {
                budget.checkpoint(checkpoint)?;
                if !denied.contains(&object.digest) {
                    budget.charge::<E>(
                        1,
                        self.limits.max_denied_objects,
                        "deletion denied objects",
                        |u| &mut u.denied_objects,
                    )?;
                    denied.insert(object.digest);
                }
            }
        }
        budget.checkpoint(checkpoint)?;
        self.denied = denied;
        Ok(())
    }
}

struct ReplayBudget {
    limits: DeletionPublicationLimits,
    usage: Cell<DeletionPublicationUsage>,
    failure: Cell<Option<DeletionPublicationFailure>>,
}

impl ReplayBudget {
    fn limit<E: From<DeletionError>>(&self, name: &'static str) -> E {
        self.failure
            .set(Some(DeletionPublicationFailure::Limit(name)));
        DeletionError::Bound { limit: name }.into()
    }

    fn checkpoint<E>(&self, checkpoint: &mut impl FnMut() -> Result<(), E>) -> Result<(), E> {
        checkpoint().inspect_err(|_| {
            self.failure
                .set(Some(DeletionPublicationFailure::Checkpoint))
        })
    }

    fn charge<E: From<DeletionError>>(
        &self,
        count: usize,
        maximum: usize,
        name: &'static str,
        field: fn(&mut DeletionPublicationUsage) -> &mut usize,
    ) -> Result<(), E> {
        let mut usage = self.usage.get();
        let used = field(&mut usage);
        *used = used
            .checked_add(count)
            .filter(|value| *value <= maximum)
            .ok_or_else(|| self.limit::<E>(name))?;
        self.usage.set(usage);
        Ok(())
    }

    fn read_record<E: From<DeletionError>>(
        &self,
        digest: ContentDigest,
        read: &mut impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        self.charge::<E>(
            1,
            self.limits.max_record_reads,
            "deletion record reads",
            |u| &mut u.record_reads,
        )?;
        let remaining = self
            .limits
            .max_total_record_bytes
            .saturating_sub(self.usage.get().record_bytes);
        let allowance = remaining
            .min(self.limits.max_record_bytes)
            .min(MAX_DELETION_RECORD_BYTES);
        if allowance == 0 {
            return Err(self.limit("deletion record bytes"));
        }
        self.charge::<E>(
            allowance,
            self.limits.max_total_record_bytes,
            "deletion record bytes",
            |u| &mut u.record_bytes,
        )?;
        let bytes = read(digest, allowance)
            .inspect_err(|_| self.failure.set(Some(DeletionPublicationFailure::Read)))?;
        if bytes.len() > allowance || ContentDigest::sha256(&bytes) != digest {
            return Err(DeletionError::RecordMismatch.into());
        }
        let mut usage = self.usage.get();
        usage.record_bytes -= allowance - bytes.len();
        self.usage.set(usage);
        Ok(bytes)
    }

    fn admit_plan<E: From<DeletionError>>(&self, plan: &DeletionPlan) -> Result<(), E> {
        for count in [
            plan.imports.len(),
            plan.units.len(),
            plan.deletable.len(),
            plan.retained.len(),
            plan.tombstones.len(),
            plan.retractions.len(),
            plan.events.len(),
            plan.blockers.len(),
            plan.unknown_copies.len(),
        ] {
            self.charge::<E>(
                count,
                self.limits.max_plan_entries,
                "deletion plan entries",
                |u| &mut u.plan_entries,
            )?;
        }
        Ok(())
    }
}

pub(super) fn is_native_tombstone(delta: &EvidenceDelta, bytes: &[u8]) -> bool {
    if delta.family != FAMILY_DELETION_TOMBSTONE
        || delta.delta_id.starts_with("delta:deletion-tombstone:")
        || ContentDigest::sha256(bytes) != delta.payload_digest
    {
        return false;
    }
    match ProjectionRecordPayload::decode_bytes(bytes) {
        Ok(payload @ ProjectionRecordPayload::DeletionTombstone(_)) => {
            payload.encode_bytes().is_ok_and(|encoded| encoded == bytes)
        }
        _ => false,
    }
}

fn history_reservation(batch: &EvidenceDeltaBatch) -> Option<usize> {
    let mut bytes = 512_usize
        .checked_add(batch.batch_id.as_str().len())?
        .checked_add(batch.basis_anchor.site_lineage.len())?
        .checked_add(batch.new_anchor.site_lineage.len())?
        .checked_add(batch.children.len().checked_mul(64)?)?;
    for delta in &batch.deltas {
        bytes = bytes
            .checked_add(256)?
            .checked_add(delta.delta_id.len())?
            .checked_add(delta.family.len())?
            .checked_add(delta.object_id.as_str().len())?
            .checked_add(
                delta
                    .operation_id
                    .as_ref()
                    .map_or(0, |id| id.as_str().len()),
            )?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests;
