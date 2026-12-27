#![forbid(unsafe_code)]
//! Current byte-custody checks at the virtual-root publication boundary.

use std::collections::BTreeSet;

use fss_core::ContentDigest;

use super::PackStore;
use crate::catalog::VirtualRootRecord;
use crate::compaction::ReaderEpochGuard;
use crate::error::PackError;

/// Held through catalog publication, not just until an index lookup succeeds.
///
/// Callers acquire the existing catalog write lock first. Object-deletion paths retain
/// that lock through tombstone commitment, so deletion cannot commit between verification
/// and publication. The epoch prevents concurrent compaction from unlinking a verified pack.
/// This checks the descriptor's direct root and metadata references; graph owners retain
/// responsibility for validating their format-specific child closure and effect authority.
pub(super) struct PublicationCustody<'a> {
    store: &'a PackStore,
    _epoch: ReaderEpochGuard,
}

impl<'a> PublicationCustody<'a> {
    pub(super) fn new(store: &'a PackStore) -> Result<Self, PackError> {
        let epoch = store.reader_epochs.pin()?;
        Ok(Self {
            store,
            _epoch: epoch,
        })
    }

    pub(super) fn verify_root(&self, record: &VirtualRootRecord) -> Result<(), PackError> {
        self.verify_object(record.root_digest)?;
        if let Some(metadata) = record.metadata_digest
            && metadata != record.root_digest
        {
            self.verify_object(metadata)?;
        }
        Ok(())
    }

    /// All aliases in this one catalog transaction share the same guarded
    /// bytes. Keep at most two digest keys per input and no payloads. Visit
    /// in request order so the first failed reference remains deterministic.
    pub(super) fn verify_batch(&self, records: &[VirtualRootRecord]) -> Result<(), PackError> {
        if let [only] = records {
            return self.verify_root(only);
        }
        let mut verified = BTreeSet::new();
        for record in records {
            for digest in [Some(record.root_digest), record.metadata_digest]
                .into_iter()
                .flatten()
            {
                if verified.insert(digest) {
                    self.verify_object(digest)?;
                }
            }
        }
        Ok(())
    }

    fn verify_object(&self, digest: ContentDigest) -> Result<(), PackError> {
        // Use the bounded tombstone/CRC/SHA-256 reader. Drop each payload before the next
        // read; publication retains no media buffers or additional index/tombstone locks.
        let _ = self.store.read_verified(&digest)?;
        Ok(())
    }
}
