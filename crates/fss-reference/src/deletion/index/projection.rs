#![forbid(unsafe_code)]
//! Exact reference-plan transitions alongside ordinary native FSPP projection metadata.

use fss_core::{ContentDigest, EvidenceDelta};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, PayloadResolver, ProjectionError,
    ProjectionRecordPayload,
};

use super::{DeletionIndex, ReferenceDeletionAuthority};

enum VerifiedBasis<'a> {
    Index(&'a DeletionIndex),
    Publication(&'a ReferenceDeletionAuthority),
}

/// Borrows an existing metadata resolver and already verified reference deletion authority.
/// Feed it the same verified committed history used to construct that authority. Every
/// unrelated payload is delegated unchanged; exact reference tombstones still require their
/// original digest-verified retained plan bytes. This grants no append or deletion authority.
pub struct ReferenceDeletionPayloadResolver<'a> {
    native: &'a dyn PayloadResolver,
    basis: VerifiedBasis<'a>,
}

impl<'a> ReferenceDeletionPayloadResolver<'a> {
    /// Adapts an immutable reader's verified deletion index.
    #[must_use]
    pub fn from_index(native: &'a dyn PayloadResolver, index: &'a DeletionIndex) -> Self {
        Self {
            native,
            basis: VerifiedBasis::Index(index),
        }
    }

    /// Adapts the daemon's admitted committed deletion transcript during projection recovery.
    #[must_use]
    pub fn from_authority(
        native: &'a dyn PayloadResolver,
        authority: &'a ReferenceDeletionAuthority,
    ) -> Self {
        Self {
            native,
            basis: VerifiedBasis::Publication(authority),
        }
    }
}

impl PayloadResolver for ReferenceDeletionPayloadResolver<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        self.native.resolve(digest)
    }

    fn resolve_record_for_delta(
        &self,
        delta: &EvidenceDelta,
    ) -> Result<Option<(ProjectionRecordPayload, u64)>, ProjectionError> {
        let target = match &self.basis {
            VerifiedBasis::Index(index) => index.native_projection_tombstone(delta),
            VerifiedBasis::Publication(authority) => authority
                .native_projection_tombstone(delta)
                .then(|| DeletionTarget::Object(delta.object_id.clone())),
        };
        let Some(target) = target else {
            return self.native.resolve_record_for_delta(delta);
        };
        let bytes = self.native.resolve(&delta.payload_digest)?.ok_or_else(|| {
            ProjectionError::MissingPayload {
                digest: delta.payload_digest,
                family: delta.family.clone(),
            }
        })?;
        let actual = ContentDigest::sha256(&bytes);
        if actual != delta.payload_digest {
            return Err(ProjectionError::PayloadDigestMismatch {
                expected: delta.payload_digest,
                actual,
            });
        }
        Ok(Some((
            ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload { target }),
            bytes.len() as u64,
        )))
    }
}
