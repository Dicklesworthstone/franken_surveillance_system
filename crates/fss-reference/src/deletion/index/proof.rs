#![forbid(unsafe_code)]
//! Recover deletion authority as an exact ordered prefix of the sealed plan.
//!
//! A committed header denies reads immediately, even with no transition parts yet. Completion
//! additionally requires every exact tombstone/retraction and the exact completion payload.
//! This is a metadata-only check: intentionally deleted source bytes are never requested.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ContentDigest, EvidenceDelta, EvidenceDeltaBatch, LedgerAnchor, Plane};
use fss_publication::ROOT_RETRACTION_FAMILY;

use super::{DeletionEntry, DeletionError};
use crate::deletion::{DeletionCompletion, DeletionPlan};
use crate::reference_deployment::{FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD};

fn owned_family(family: &str) -> bool {
    family.starts_with("deletion_") || family == ROOT_RETRACTION_FAMILY
}

pub(super) fn candidate(batch: &EvidenceDeltaBatch) -> bool {
    batch.batch_id.as_str().starts_with("batch:deletion:")
        || batch.deltas.iter().any(|delta| owned_family(&delta.family))
}

struct Progress {
    entry: DeletionEntry,
    expected: Vec<EvidenceDelta>,
    consumed: usize,
    next_part: usize,
    last_sequence: u64,
}

fn mismatch<T>() -> Result<T, DeletionError> {
    Err(DeletionError::RecordMismatch)
}

fn sequence(batch: &EvidenceDeltaBatch, last: u64) -> Result<(), DeletionError> {
    if batch.basis_anchor.commit_sequence < last
        || batch.basis_anchor.commit_sequence.checked_add(1)
            != Some(batch.new_anchor.commit_sequence)
        || batch.basis_anchor.site_lineage != batch.new_anchor.site_lineage
        || batch.computed_digest() != batch.batch_digest
    {
        return mismatch();
    }
    Ok(())
}

impl Progress {
    fn new(plan: DeletionPlan, digest: ContentDigest) -> Result<Self, DeletionError> {
        if !plan.blockers.is_empty() {
            return mismatch();
        }
        let mut expected = crate::deletion::commit::record_deltas(&plan, digest)?;
        expected.sort_by(|a, b| {
            (
                a.family.as_str(),
                a.object_id.as_str(),
                a.new_generation,
                a.delta_id.as_str(),
            )
                .cmp(&(
                    b.family.as_str(),
                    b.object_id.as_str(),
                    b.new_generation,
                    b.delta_id.as_str(),
                ))
        });
        let mut objects = BTreeSet::new();
        if expected
            .iter()
            .any(|delta| !objects.insert(delta.object_id.clone()))
        {
            return mismatch();
        }
        let last_sequence = plan.basis_anchor.commit_sequence;
        Ok(Self {
            entry: DeletionEntry {
                plan_digest: digest,
                plan,
                completion_digest: None,
                completion_anchor: None,
            },
            expected,
            consumed: 0,
            next_part: 1,
            last_sequence,
        })
    }

    fn consume(&mut self, batch: &EvidenceDeltaBatch) -> Result<(), DeletionError> {
        sequence(batch, self.last_sequence)?;
        let end = self
            .consumed
            .checked_add(batch.deltas.len())
            .ok_or(DeletionError::RecordMismatch)?;
        if self.entry.completion_digest.is_some()
            || batch.deltas.is_empty()
            || batch.children != [self.entry.plan_digest]
            || batch.basis_anchor.site_lineage != self.entry.plan.site_lineage
            || self.expected.get(self.consumed..end) != Some(batch.deltas.as_slice())
        {
            return mismatch();
        }
        self.consumed = end;
        self.last_sequence = batch.new_anchor.commit_sequence;
        Ok(())
    }

    fn complete(&mut self, batch: &EvidenceDeltaBatch) -> Result<ContentDigest, DeletionError> {
        sequence(batch, self.last_sequence)?;
        let [delta] = batch.deltas.as_slice() else {
            return mismatch();
        };
        let digest = self.entry.plan_digest;
        let plan = &self.entry.plan;
        let mut children = vec![digest, delta.payload_digest];
        children.sort_unstable();
        children.dedup();
        if self.entry.completion_digest.is_some()
            || self.consumed != self.expected.len()
            || batch.batch_id.as_str() != DeletionPlan::completion_batch_id(digest)
            || batch.basis_anchor.site_lineage != plan.site_lineage
            || batch.children != children
            || delta.family != FAMILY_DELETION_COMPLETION
            || delta.delta_id != format!("delta:deletion-complete:{}", digest.to_text())
            || delta.object_id.as_str() != plan.record_object_id_of(digest)
            || delta.prior_generation != Some(1)
            || delta.new_generation != 2
            || delta.plane != Plane::Authority
            || delta.validity != plan.validity
            || delta.witness_digest != Some(digest)
            || delta.operation_id.is_some()
        {
            return mismatch();
        }
        Ok(delta.payload_digest)
    }
}

pub(super) fn read<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
) -> Result<Vec<DeletionEntry>, E> {
    read_controlled(batches, read, || Ok(()), |_| Ok(()))
}

pub(super) fn read_native<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
) -> Result<Vec<DeletionEntry>, E> {
    read_native_with_basis(
        batches,
        read,
        || Ok(()),
        |_| Ok(()),
        |batch, plan| batch == plan,
    )
}

/// The same canonical proof, with request-owned cancellation and plan admission. The plan
/// callback runs after bounded canonical decoding but BEFORE expected transitions are allocated.
/// No intermediate progress escapes when a callback or the semantic proof refuses.
pub(in crate::deletion) fn read_controlled<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    checkpoint: impl FnMut() -> Result<(), E>,
    admit_plan: impl FnMut(&DeletionPlan) -> Result<(), E>,
) -> Result<Vec<DeletionEntry>, E> {
    read_with_basis(batches, read, checkpoint, admit_plan, |batch, plan| {
        batch == plan
    })
}

/// A migrated plan preserves the v1 basis root. Its owner must independently reconstruct
/// that exact basis. Every other header, transition and completion check is shared.
pub(super) fn read_with_basis<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    checkpoint: impl FnMut() -> Result<(), E>,
    admit_plan: impl FnMut(&DeletionPlan) -> Result<(), E>,
    matches_basis: impl Fn(&LedgerAnchor, &LedgerAnchor) -> bool,
) -> Result<Vec<DeletionEntry>, E> {
    read_with_basis_inner(batches, read, checkpoint, admit_plan, matches_basis, false)
}

/// The native classifier and independently reconstructed migration bases compose with the
/// same exact reference proof. A migrated prefix never exempts later native tombstones from
/// canonical payload checks or lets reserved reference identities bypass their transcript.
pub(super) fn read_native_with_basis<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    checkpoint: impl FnMut() -> Result<(), E>,
    admit_plan: impl FnMut(&DeletionPlan) -> Result<(), E>,
    matches_basis: impl Fn(&LedgerAnchor, &LedgerAnchor) -> bool,
) -> Result<Vec<DeletionEntry>, E> {
    read_with_basis_inner(batches, read, checkpoint, admit_plan, matches_basis, true)
}

fn read_with_basis_inner<E: From<DeletionError>>(
    batches: &[EvidenceDeltaBatch],
    mut read: impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    mut checkpoint: impl FnMut() -> Result<(), E>,
    mut admit_plan: impl FnMut(&DeletionPlan) -> Result<(), E>,
    matches_basis: impl Fn(&LedgerAnchor, &LedgerAnchor) -> bool,
    native_projection: bool,
) -> Result<Vec<DeletionEntry>, E> {
    let mut states: Vec<Progress> = Vec::new();
    let mut plans: BTreeMap<ContentDigest, usize> = BTreeMap::new();
    let mut records: BTreeMap<String, usize> = BTreeMap::new();
    for batch in batches {
        checkpoint()?;
        if !candidate(batch) {
            continue;
        }
        if native_projection && super::native::native_only(batch, &mut read, &mut checkpoint)? {
            continue;
        }
        if let Some(marker) = batch
            .deltas
            .iter()
            .find(|delta| delta.family == FAMILY_DELETION_RECORD)
        {
            let digest = marker.payload_digest;
            let bytes = read(digest)?;
            checkpoint()?;
            let plan = DeletionPlan::decode(&bytes, digest)?;
            admit_plan(&plan)?;
            let object = plan.record_object_id_of(digest);
            if plans.contains_key(&digest)
                || records.contains_key(&object)
                || batch.batch_id.as_str() != DeletionPlan::record_batch_id(digest)
                || !matches_basis(&batch.basis_anchor, &plan.basis_anchor)
                || plan.site_lineage != plan.basis_anchor.site_lineage
            {
                return Err(DeletionError::RecordMismatch.into());
            }
            let mut progress = Progress::new(plan, digest)?;
            // Legacy: every transition in the header. Multipart: a header-only first batch.
            if batch.deltas.len() != 1 && batch.deltas.len() != progress.expected.len() {
                return Err(DeletionError::RecordMismatch.into());
            }
            progress.consume(batch)?;
            plans.insert(digest, states.len());
            records.insert(object, states.len());
            states.push(progress);
        } else if let Some(completion) = batch
            .deltas
            .iter()
            .find(|delta| delta.family == FAMILY_DELETION_COMPLETION)
        {
            let position = records
                .get(completion.object_id.as_str())
                .ok_or(DeletionError::RecordMismatch)?;
            let progress = &mut states[*position];
            let digest = progress.complete(batch)?;
            let bytes = read(digest)?;
            checkpoint()?;
            let completion = DeletionCompletion::decode(&bytes, digest)?;
            if completion != DeletionCompletion::of(&progress.entry.plan)? {
                return Err(DeletionError::RecordMismatch.into());
            }
            progress.entry.completion_digest = Some(digest);
            progress.entry.completion_anchor = Some(batch.new_anchor.clone());
            progress.last_sequence = batch.new_anchor.commit_sequence;
        } else {
            let first = batch.deltas.first().ok_or(DeletionError::RecordMismatch)?;
            let position = plans
                .get(&first.payload_digest)
                .ok_or(DeletionError::RecordMismatch)?;
            let progress = &mut states[*position];
            let expected_id = format!(
                "{}:part:{:010}",
                DeletionPlan::record_batch_id(progress.entry.plan_digest),
                progress.next_part
            );
            if batch.batch_id.as_str() != expected_id {
                return Err(DeletionError::RecordMismatch.into());
            }
            progress.consume(batch)?;
            progress.next_part = progress
                .next_part
                .checked_add(1)
                .ok_or(DeletionError::RecordMismatch)?;
        }
    }
    checkpoint()?;
    Ok(states.into_iter().map(|state| state.entry).collect())
}
