#![forbid(unsafe_code)]
//! Exact reference-plan transitions alongside ordinary native FSPP projection metadata.

use fss_core::{ContentDigest, EvidenceDelta, EvidenceDeltaBatch};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, PayloadResolver, ProjectionError,
    ProjectionRecordPayload,
};

use super::{DeletionIndex, PreparedReferenceDeletion, ReferenceDeletionAuthority};

enum VerifiedBasis<'a> {
    Index(&'a DeletionIndex),
    Publication(&'a ReferenceDeletionAuthority),
    Prepared {
        batch: &'a EvidenceDeltaBatch,
        reference_control: bool,
    },
}

/// Borrows an existing metadata resolver and exact reference deletion proof.
/// Committed constructors consume the history used to verify their owner; a prepared
/// constructor is restricted to its exact candidate's projection preflight. Unrelated
/// payloads are delegated unchanged, and reference tombstones still require their original
/// digest-verified retained plan bytes. This grants no append or deletion authority.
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

    /// Adapts one admitted candidate solely for its exact-batch projection preflight.
    /// The caller must submit the batch accepted by `prepared.matches_batch`; no expected
    /// but absent successor is mapped, and this resolver grants no committed read authority.
    #[must_use]
    pub fn from_prepared(
        native: &'a dyn PayloadResolver,
        prepared: &'a PreparedReferenceDeletion<'_>,
    ) -> Self {
        Self {
            native,
            basis: VerifiedBasis::Prepared {
                batch: prepared.projection_batch(),
                reference_control: prepared.is_reference_control(),
            },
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
            VerifiedBasis::Prepared {
                batch,
                reference_control,
            } => {
                if !batch.deltas.contains(delta) {
                    return Err(ProjectionError::InvalidPayload {
                        family: delta.family.clone(),
                        detail: "projection delta is outside the exact prepared deletion candidate"
                            .to_owned(),
                    });
                }
                (*reference_control
                    && delta.family == crate::reference_deployment::FAMILY_DELETION_TOMBSTONE)
                    .then(|| DeletionTarget::Object(delta.object_id.clone()))
            }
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
