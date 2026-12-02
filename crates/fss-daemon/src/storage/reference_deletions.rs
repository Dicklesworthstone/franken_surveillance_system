#![forbid(unsafe_code)]
//! Adapter from verified canonical commits and native pack custody to the reference
//! deletion-plan owner. A failure denies live proof publication until exact startup replay.

use fss_core::EvidenceDeltaBatch;
use fss_pack::{PACK_KIND_METADATA, PackReadBudget, PackStore};
use fss_reference::deletion::{DeletionError, ReferenceDeletionAuthority};

/// Hydrate only bounded, digest-verified plan/completion metadata. The caller owns the
/// exclusive storage open or holds the existing retention/publication gate through append
/// and this update. No source object is read and no separate writer or lock is acquired.
pub(crate) fn observe(
    authority: &mut ReferenceDeletionAuthority,
    batch: &EvidenceDeltaBatch,
    pack: &PackStore,
) {
    // Record framing is charged by PackStore in addition to the semantic owner's payload
    // limits. This allowance is shared across the complete replay of this update.
    let budget = PackReadBudget::new(64 * 1024 * 1024);
    let result: Result<(), DeletionError> = authority.observe_verified_batch(
        batch,
        |digest, maximum| {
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
            if location.object_kind != PACK_KIND_METADATA || location.len > maximum as u64 {
                return Err(DeletionError::RecordMismatch);
            }
            pack.read_verified_with_budget(&digest, &budget)
                .map_err(|_| DeletionError::RecordMismatch)
        },
        || Ok(()),
    );
    // The owner latches semantic/custody/budget failures itself. Preserve that reason;
    // a successful canonical append must not be reported as uncommitted after this check.
    debug_assert!(result.is_ok() || !authority.is_verified());
}
