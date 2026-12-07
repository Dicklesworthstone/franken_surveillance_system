#![forbid(unsafe_code)]
//! Exact migrated metadata may explain historical invalidators without granting native effects.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};

use fss_core::{CanonicalDecode, EvidenceDelta};
use fss_object::ObjectManifest;
use fss_pack::{PACK_KIND_OBJECT_MANIFEST, PACK_KIND_RAW_PAYLOAD};
use fss_projection_store::{
    FAMILY_DELETION_TOMBSTONE, FAMILY_EVENT_REVISION, InMemoryPayloadResolver,
    PROJECTION_PAYLOAD_MAGIC, PayloadResolver,
};
use fss_reference::deletion::ReferenceDeletionPayloadResolver;
use fss_reference::migration::{
    MIGRATE_INCOMPLETE_FILENAME, MIGRATION_RECEIPT_FILENAME, MigrationEquivalenceReceipt,
    VerifiedMigrationPayloadResolver,
};

use super::*;

const MAX_MIGRATION_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;

pub(super) struct NotificationHistoryRecord {
    pub(super) payload: ProjectionRecordPayload,
    pub(super) legacy_event: Option<EventHypothesis>,
}

impl StorageEngine {
    /// Startup proves the complete sealed prefix. Each effect preview/commit also requires
    /// its original receipt to remain present and unchanged; a warm view is not its custody.
    pub(super) fn require_notification_migration(
        &self,
        budget: &PackReadBudget,
    ) -> Result<(), DaemonError> {
        let Some(basis) = self.migration_basis.as_deref() else {
            return Ok(());
        };
        match fs::symlink_metadata(self.root_dir.join(MIGRATE_INCOMPLETE_FILENAME)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            _ => return Err(invalid("native notification migration is incomplete")),
        }
        let path = self.root_dir.join(MIGRATION_RECEIPT_FILENAME);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| DaemonError::io("notification_migration_receipt", error))?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_MIGRATION_RECEIPT_BYTES {
            return Err(invalid(
                "native notification migration receipt is not bounded metadata",
            ));
        }
        budget.reserve(metadata.len().saturating_add(1))?;
        let mut bytes = Vec::new();
        File::open(&path)
            .and_then(|file| file.take(metadata.len() + 1).read_to_end(&mut bytes))
            .map_err(|error| DaemonError::io("notification_migration_receipt", error))?;
        if bytes.len() as u64 != metadata.len() {
            return Err(invalid(
                "native notification migration receipt changed during read",
            ));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| invalid("native notification migration receipt is not UTF-8"))?;
        let receipt = MigrationEquivalenceReceipt::from_canonical_json(
            text,
            MAX_MIGRATION_RECEIPT_BYTES as usize,
        )
        .map_err(|_| invalid("native notification migration receipt is invalid"))?;
        if receipt.receipt_digest != basis.receipt_digest() {
            return Err(invalid(
                "native notification migration receipt differs from its prefix",
            ));
        }
        Ok(())
    }

    /// Compatibility is selected by the full original delta, never by a family name or
    /// a familiar payload digest reused after migration. Only bounded hash-verified metadata
    /// enters the existing semantic adapters; no source children are followed.
    pub(super) fn notification_history_record(
        &self,
        delta: &EvidenceDelta,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<NotificationHistoryRecord, DaemonError> {
        let migrated = self
            .migration_basis
            .as_deref()
            .is_some_and(|basis| basis.admits_delta(delta));
        if !migrated && delta.family != FAMILY_DELETION_TOMBSTONE {
            let bytes = self.notification_original_metadata(
                delta.payload_digest,
                budget,
                deletions,
                false,
            )?;
            return Ok(NotificationHistoryRecord {
                payload: ProjectionRecordPayload::decode_bytes(&bytes)?,
                legacy_event: None,
            });
        }
        let resolver = InMemoryPayloadResolver::new();
        let mut legacy_event = None;
        let deleted = !deletions.is_available(delta.payload_digest);
        let root = if deleted && migrated && delta.family == FAMILY_EVENT_REVISION {
            // Deletion retains event history, not source authority. Read only the exact
            // original witness when its manifest has a verified deletion; never probe it.
            Some(delta.witness_digest.ok_or_else(|| {
                invalid("deleted migrated event lacks its retained revision witness")
            })?)
        } else if deleted {
            None
        } else {
            Some(delta.payload_digest)
        };
        if let Some(digest) = root {
            // A resumed verified reference deletion may name an original raw plan after
            // migration. Its exact transition is still admitted only by the deletion owner.
            let original = migrated
                || (delta.family == FAMILY_DELETION_TOMBSTONE
                    && deletions.admits_migrated_metadata(digest));
            let raw = self.notification_original_metadata(digest, budget, deletions, original)?;
            if migrated
                && delta.family == FAMILY_EVENT_REVISION
                && !raw.starts_with(&PROJECTION_PAYLOAD_MAGIC)
            {
                let event = if let Ok(manifest) = ObjectManifest::from_canonical_bytes(&raw) {
                    let metadata = manifest
                        .metadata_digest()
                        .or_else(|| manifest.children().first().copied())
                        .ok_or_else(|| invalid("migrated event has no retained metadata"))?;
                    let bytes =
                        self.notification_original_metadata(metadata, budget, deletions, true)?;
                    let event = EventHypothesis::from_canonical_bytes(&bytes)?;
                    resolver.insert(bytes)?;
                    event
                } else {
                    EventHypothesis::from_canonical_bytes(&raw)
                        .or_else(|_| EventHypothesis::from_revision_bytes(&raw))?
                };
                legacy_event = Some(event);
            }
            resolver.insert(raw)?;
        }
        // All supplied bytes already passed deletion custody. The adapter only needs this
        // delta's unavailable root to select its explicit historical witness/placeholder.
        let deleted_roots = if deleted {
            BTreeSet::from([delta.payload_digest])
        } else {
            BTreeSet::new()
        };
        let migration = VerifiedMigrationPayloadResolver::new(
            &resolver,
            self.migration_basis.as_deref(),
            deleted_roots,
        );
        let resolved = ReferenceDeletionPayloadResolver::from_authority(&migration, deletions)
            .resolve_record_for_delta(delta)?
            .ok_or_else(|| invalid("native notification history metadata is unavailable"))?;
        Ok(NotificationHistoryRecord {
            payload: resolved.0,
            legacy_event,
        })
    }

    pub(super) fn notification_policy_metadata(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<Vec<u8>, DaemonError> {
        let original = self
            .migration_basis
            .as_deref()
            .is_some_and(|basis| basis.admits_metadata(digest));
        self.notification_original_metadata(digest, budget, deletions, original)
    }

    fn notification_original_metadata(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
        original: bool,
    ) -> Result<Vec<u8>, DaemonError> {
        if !deletions.is_available(digest) {
            return Err(invalid(
                "native notification metadata has committed deletion authority",
            ));
        }
        if !original {
            return self.notification_metadata(digest, budget);
        }
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("migrated notification metadata is unavailable"))?;
        if !matches!(
            location.object_kind,
            PACK_KIND_METADATA | PACK_KIND_RAW_PAYLOAD | PACK_KIND_OBJECT_MANIFEST
        ) || location.len > MAX_METADATA_OBJECT_BYTES
        {
            return Err(invalid(
                "migrated notification metadata exceeds its kind or byte bound",
            ));
        }
        // The PackStore reader compares the actual record kind/flags with this pinned
        // index location, so a valid-CRC kind substitution cannot pass a later read.
        Ok(self.pack_store.read_verified_with_budget(&digest, budget)?)
    }
}
