#![forbid(unsafe_code)]
//! Bounded native pack custody for committed replay and prospective reference deletion.
//! The existing retention/publication gate owns the transition through canonical append.

use fss_core::{ContentDigest, EvidenceDeltaBatch};
use fss_pack::{PACK_KIND_METADATA, PackReadBudget, PackStore};
use fss_projection_store::{PayloadResolver, ProjectionError};
use fss_reference::deletion::{
    DeletionError, MAX_DELETION_RECORD_BYTES, PreparedReferenceDeletion, ReferenceDeletionAuthority,
};

const MAX_METADATA_READ_BYTES: u64 = 64 * 1024 * 1024;

/// Prepare only the offered canonical batch. A refusal never changes committed deletion
/// authority. The caller must keep the publication gate until an exact receipt is installed
/// or a possibly committed append has invalidated the owner.
pub(crate) fn prepare<'a>(
    authority: &'a mut ReferenceDeletionAuthority,
    batch: &'a EvidenceDeltaBatch,
    pack: &PackStore,
) -> Result<PreparedReferenceDeletion<'a>, DeletionError> {
    let budget = PackReadBudget::new(MAX_METADATA_READ_BYTES);
    authority.prepare_verified_batch(
        batch,
        |digest, maximum| read_metadata(pack, &budget, digest, maximum),
        || Ok(()),
    )
}

/// Hydrate bounded, digest-verified plan/completion metadata during committed history replay.
/// The caller owns exclusive startup or the existing retention/publication gate.
pub(crate) fn observe(
    authority: &mut ReferenceDeletionAuthority,
    batch: &EvidenceDeltaBatch,
    pack: &PackStore,
) {
    // Pack framing and repeated proof reads consume this same non-refillable allowance.
    let budget = PackReadBudget::new(MAX_METADATA_READ_BYTES);
    let result: Result<(), DeletionError> = authority.observe_verified_batch(
        batch,
        |digest, maximum| read_metadata(pack, &budget, digest, maximum),
        || Ok(()),
    );
    debug_assert!(result.is_ok() || !authority.is_verified());
}

/// Call-owned bounded source of original metadata for exact projection preparation.
/// Its allowance covers every projected row, including repeated shared-plan reads. The
/// combiner separately bounds the owned interpretation cache and verifies physical closure.
pub(crate) struct ForwardDeletionPayloads<'a> {
    pack: &'a PackStore,
    budget: PackReadBudget,
}

impl<'a> ForwardDeletionPayloads<'a> {
    pub(crate) const fn new(pack: &'a PackStore) -> Self {
        Self {
            pack,
            budget: PackReadBudget::new(MAX_METADATA_READ_BYTES),
        }
    }
}

impl PayloadResolver for ForwardDeletionPayloads<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        read_metadata(self.pack, &self.budget, *digest, MAX_DELETION_RECORD_BYTES)
            .map(Some)
            .map_err(|_| {
                ProjectionError::InvalidRequest(
                    "exact deletion projection requires present bounded verified metadata",
                )
            })
    }
}

fn read_metadata(
    pack: &PackStore,
    budget: &PackReadBudget,
    digest: ContentDigest,
    maximum: usize,
) -> Result<Vec<u8>, DeletionError> {
    if pack
        .object_tombstone(&digest)
        .map_err(|_| DeletionError::RecordMismatch)?
        .is_some()
    {
        return Err(DeletionError::RecordMismatch);
    }
    let location = pack
        .lookup(&digest)
        .map_err(|_| DeletionError::RecordMismatch)?
        .ok_or(DeletionError::RecordMismatch)?;
    if location.object_kind != PACK_KIND_METADATA
        || location.len > maximum.min(MAX_DELETION_RECORD_BYTES) as u64
    {
        return Err(DeletionError::RecordMismatch);
    }
    pack.read_verified_with_budget(&digest, budget)
        .map_err(|_| DeletionError::RecordMismatch)
}
