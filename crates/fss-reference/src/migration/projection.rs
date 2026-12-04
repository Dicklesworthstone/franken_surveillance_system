#![forbid(unsafe_code)]
//! Native projection resolution with narrowly witnessed legacy interpretation.

use std::collections::BTreeSet;

use fss_core::{ContentDigest, EvidenceDelta};
use fss_projection_store::{PayloadResolver, ProjectionError, ProjectionRecordPayload};

use super::VerifiedMigrationBasis;
use super::v1_to_v2::MigrationPayloadResolver;

#[cfg(test)]
mod tests;

/// Resolves migrated projection metadata without changing content-addressed object bytes.
///
/// Only the exact deltas admitted by a verified migration prefix use the legacy decoder.
/// All other deltas retain the native resolver's behavior, including its refusals. The
/// caller owns the underlying read authority and budgets; this adapter performs no hidden
/// filesystem reads. A retained manifest's metadata must therefore be available through
/// the same bounded native resolver before replay.
///
/// Legacy deletion tombstones require an outer reference-deletion resolver backed by a
/// verified deletion index. A migration witness alone does not prove a deletion. Likewise,
/// an effect operation ID does not establish a successful outcome: replay requires its
/// original, complete receipt metadata.
pub struct VerifiedMigrationPayloadResolver<'a> {
    native: &'a dyn PayloadResolver,
    basis: Option<&'a VerifiedMigrationBasis>,
    legacy: MigrationPayloadResolver<'a>,
}

impl<'a> VerifiedMigrationPayloadResolver<'a> {
    /// Borrows a native resolver and an optional exact-prefix witness.
    ///
    /// `deleted_digests` must come from the caller's verified deletion index. It permits
    /// explicit unavailable-coverage placeholders and retained event witnesses for already
    /// deleted legacy objects; it grants neither deletion nor effect authority.
    #[must_use]
    pub fn new(
        native: &'a dyn PayloadResolver,
        basis: Option<&'a VerifiedMigrationBasis>,
        deleted_digests: BTreeSet<ContentDigest>,
    ) -> Self {
        Self {
            native,
            basis,
            legacy: MigrationPayloadResolver::for_verified_replay(native, deleted_digests),
        }
    }
}

impl PayloadResolver for VerifiedMigrationPayloadResolver<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        self.native.resolve(digest)
    }

    fn resolve_record_for_delta(
        &self,
        delta: &EvidenceDelta,
    ) -> Result<Option<(ProjectionRecordPayload, u64)>, ProjectionError> {
        if self.basis.is_some_and(|basis| basis.admits_delta(delta)) {
            self.legacy.resolve_record_for_delta(delta)
        } else {
            self.native.resolve_record_for_delta(delta)
        }
    }
}
