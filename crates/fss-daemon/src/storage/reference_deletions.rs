#![forbid(unsafe_code)]
//! Bounded native pack custody for committed replay and prospective reference deletion.
//! The existing retention/publication gate owns the transition through canonical append.

use std::path::Path;
use std::sync::Arc;

use fss_core::{ContentDigest, EvidenceDeltaBatch};
use fss_ledger::MerkleEpochLedger;
use fss_pack::{PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PackReadBudget, PackStore};
use fss_projection_store::{PayloadResolver, ProjectionError};
use fss_reference::deletion::{
    DeletionError, MAX_DELETION_RECORD_BYTES, PreparedReferenceDeletion, ReferenceDeletionAuthority,
};
use fss_reference::migration::{
    MIGRATION_RECEIPT_FILENAME, MigrationEquivalenceReceipt, VerifiedMigrationBasis,
};

use crate::error::DaemonError;

const MAX_METADATA_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MIGRATION_RECEIPT_BYTES: usize = 16 * 1024 * 1024;

/// Verify compatibility before replaying historical metadata. The original v1 directory
/// is neither required nor consulted; the exact sealed prefix remains in the native ledger.
pub(crate) fn migration_basis(
    root: &Path,
    ledger: &MerkleEpochLedger,
) -> Result<Option<Arc<VerifiedMigrationBasis>>, DaemonError> {
    match std::fs::symlink_metadata(root.join(MIGRATION_RECEIPT_FILENAME)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(DaemonError::io("stat_migration_receipt", error)),
        Ok(_) => {}
    }
    let invalid = |error| DaemonError::InvalidConfig {
        detail: format!("native startup cannot verify the sealed migration prefix: {error}"),
    };
    let receipt = MigrationEquivalenceReceipt::read_from_root(root, MAX_MIGRATION_RECEIPT_BYTES)
        .map_err(invalid)?;
    let basis = VerifiedMigrationBasis::verify(ledger, &receipt, &|| false).map_err(invalid)?;
    Ok(Some(Arc::new(basis)))
}

/// Prepare only the offered canonical batch. A refusal never changes committed deletion
/// authority. The caller must keep the publication gate until an exact receipt is installed
/// or a possibly committed append has invalidated the owner.
#[allow(clippy::result_large_err)]
pub(crate) fn prepare<'a>(
    authority: &'a mut ReferenceDeletionAuthority,
    batch: &'a EvidenceDeltaBatch,
    pack: &PackStore,
) -> Result<PreparedReferenceDeletion<'a>, DeletionError> {
    let budget = PackReadBudget::new(MAX_METADATA_READ_BYTES);
    let migration = authority.migration_basis().cloned();
    authority.prepare_verified_batch(
        batch,
        |digest, maximum| read_metadata(pack, &budget, digest, maximum, migration.as_deref()),
        || Ok(()),
    )
}

/// Hydrate bounded, digest-verified plan/completion metadata during committed history replay.
/// The caller owns exclusive startup or the existing retention/publication gate.
#[allow(clippy::result_large_err)]
pub(crate) fn observe(
    authority: &mut ReferenceDeletionAuthority,
    batch: &EvidenceDeltaBatch,
    pack: &PackStore,
) {
    // Pack framing and repeated proof reads consume this same non-refillable allowance.
    let budget = PackReadBudget::new(MAX_METADATA_READ_BYTES);
    let migration = authority.migration_basis().cloned();
    let result: Result<(), DeletionError> = authority.observe_verified_batch(
        batch,
        |digest, maximum| read_metadata(pack, &budget, digest, maximum, migration.as_deref()),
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
        read_metadata(
            self.pack,
            &self.budget,
            *digest,
            MAX_DELETION_RECORD_BYTES,
            None,
        )
        .map(Some)
        .map_err(|_| {
            ProjectionError::InvalidRequest(
                "exact deletion projection requires present bounded verified metadata",
            )
        })
    }
}

#[allow(clippy::result_large_err)]
fn read_metadata(
    pack: &PackStore,
    budget: &PackReadBudget,
    digest: ContentDigest,
    maximum: usize,
    migration: Option<&VerifiedMigrationBasis>,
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
    if (location.object_kind != PACK_KIND_METADATA
        && !(location.object_kind == PACK_KIND_RAW_PAYLOAD
            && migration.is_some_and(|basis| basis.admits_metadata(digest))))
        || location.len > maximum.min(MAX_DELETION_RECORD_BYTES) as u64
    {
        return Err(DeletionError::RecordMismatch);
    }
    pack.read_verified_with_budget(&digest, budget)
        .map_err(|_| DeletionError::RecordMismatch)
}
