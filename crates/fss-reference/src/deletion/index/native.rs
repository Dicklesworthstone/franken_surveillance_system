#![forbid(unsafe_code)]
//! Admit the native projection owner's deletion payloads without weakening reference proofs.

use fss_core::{ContentDigest, EvidenceDeltaBatch};
use fss_publication::ROOT_RETRACTION_FAMILY;

use super::publication::is_native_tombstone;
use crate::deletion::{DeletionError, MAX_DELETION_RECORD_BYTES};
use crate::reference_deployment::FAMILY_DELETION_TOMBSTONE;

pub(super) fn native_only<E: From<DeletionError>>(
    batch: &EvidenceDeltaBatch,
    read: &mut impl FnMut(ContentDigest) -> Result<Vec<u8>, E>,
    checkpoint: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    if batch.batch_id.as_str().starts_with("batch:deletion:")
        || batch.deltas.iter().any(|delta| {
            (delta.family.starts_with("deletion_") && delta.family != FAMILY_DELETION_TOMBSTONE)
                || delta.family == ROOT_RETRACTION_FAMILY
        })
    {
        return Ok(false);
    }
    if !batch.is_canonically_ordered()
        || batch.computed_digest() != batch.batch_digest
        || batch.basis_anchor.site_lineage != batch.new_anchor.site_lineage
        || batch.basis_anchor.commit_sequence.checked_add(1)
            != Some(batch.new_anchor.commit_sequence)
    {
        return Err(DeletionError::RecordMismatch.into());
    }
    let mut found = false;
    for delta in &batch.deltas {
        if delta.family != FAMILY_DELETION_TOMBSTONE {
            continue;
        }
        checkpoint()?;
        let bytes = read(delta.payload_digest)?;
        checkpoint()?;
        if bytes.len() > MAX_DELETION_RECORD_BYTES || !is_native_tombstone(delta, &bytes) {
            return Err(DeletionError::RecordMismatch.into());
        }
        found = true;
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
