#![forbid(unsafe_code)]
//! Recorded-file payloads in a verified migration. Native GOPs have their
//! own typed source reader. No loose file is a fallback for a missing record.

use super::{
    ContentDigest, FileIngestError, ImmutableRetainedSource, PACK_KIND_OBJECT_MANIFEST,
    PACK_KIND_RAW_PAYLOAD, RootStatus, corrupt, read_error,
};
use crate::ingest::retained::root_binding::check_reachability;
use crate::migration::basis::MAX_MIGRATION_BASIS_OBJECTS;
use fss_object::ObjectManifest;
use fss_publication::{LOCAL_TOMBSTONES_DIR, SlotName};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;

#[derive(Default)]
pub(super) struct RecordedPrefix {
    members: RefCell<Option<BTreeSet<ContentDigest>>>,
    manifests: RefCell<BTreeMap<ContentDigest, ManifestBinding>>,
}

struct ManifestBinding {
    kind: String,
    children: usize,
    metadata: Option<ContentDigest>,
}

impl ImmutableRetainedSource<'_> {
    pub(in crate::retained_source) fn migrated_through(&self) -> Result<u64, FileIngestError> {
        self.history
            .verified_migration_basis()
            .map(crate::migration::VerifiedMigrationBasis::migrated_through)
            .ok_or_else(|| {
                self.invalid_recording("recorded source needs a verified migration prefix")
            })
    }

    fn invalid_recording(&self, detail: &'static str) -> FileIngestError {
        self.budget.fail();
        corrupt(detail)
    }

    /// Both the live deletion log and the denials copied from the V1 site apply.
    /// A positive count requires the legacy directory even for ledger-only denials.
    pub(in crate::retained_source) fn check_migrated_custody(
        &self,
        digest: ContentDigest,
        caller_probe: bool,
    ) -> Result<(), FileIngestError> {
        self.check_native_digest_available(digest, caller_probe)?;
        let witness = self
            .history
            .verified_migration_basis()
            .ok_or_else(|| self.invalid_recording("recorded custody lacks migration evidence"))?;
        let denials = self
            .history
            .replay_objects_root()
            .join(LOCAL_TOMBSTONES_DIR);
        if witness.tombstones_migrated == 0
            && fs::symlink_metadata(denials).is_err_and(|e| e.kind() == ErrorKind::NotFound)
        {
            return Ok(());
        }
        self.history
            .wait_check_tombstone(digest)
            .map_err(|error| read_error(&self.budget, error))
    }

    /// Materialize only on recorded reads. A pack directory, catalog entry or a
    /// later native batch cannot add a payload to the verified V1 child set.
    fn check_recorded_member(&self, digest: ContentDigest) -> Result<(), FileIngestError> {
        let recorded = &self.native.migrated;
        if recorded.members.borrow().is_none() {
            let through = self.migrated_through()?;
            let mut members = BTreeSet::new();
            for batch in self.history.batches_through_head() {
                self.admit()?;
                if batch.new_anchor.commit_sequence > through {
                    break;
                }
                for (index, child) in batch.children.iter().enumerate() {
                    if index % 256 == 0 {
                        self.admit()?;
                    }
                    if members.insert(*child) && members.len() > MAX_MIGRATION_BASIS_OBJECTS {
                        self.budget.exhaust();
                        return Err(FileIngestError::RetainedReadLimit);
                    }
                }
            }
            *recorded.members.borrow_mut() = Some(members);
        }
        if !recorded
            .members
            .borrow()
            .as_ref()
            .is_some_and(|set| set.contains(&digest))
        {
            return Err(
                self.invalid_recording("object is not a child of the migrated ledger prefix")
            );
        }
        Ok(())
    }

    /// Repeat the migration writer's kind classification, then share the native
    /// owner's digest, length, kind and final rehash checks. No unmetered read.
    pub(in crate::retained_source) fn read_migrated_payload(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.check_recorded_member(digest)?;
        let (kind, bytes) = self.read_native_record(digest, maximum, true)?;
        match (kind, ObjectManifest::from_canonical_bytes(&bytes)) {
            (PACK_KIND_OBJECT_MANIFEST, Ok(manifest)) if manifest.root() == digest => {
                self.native.migrated.manifests.borrow_mut().insert(
                    digest,
                    ManifestBinding {
                        kind: manifest.kind().to_owned(),
                        children: manifest.children().len(),
                        metadata: manifest.metadata_digest(),
                    },
                );
            }
            (PACK_KIND_RAW_PAYLOAD, Err(_)) => {}
            _ => {
                return Err(self.invalid_recording("record kind differs from the migrated payload"));
            }
        }
        self.observe_native_object(digest, kind, bytes)
    }

    /// A catalog snapshot alone is insufficient. Bind the current live entry to
    /// both its original canonical manifest and an unretracted V1 publication.
    pub(in crate::retained_source) fn check_migrated_publication(
        &self,
        slot: &SlotName,
        root: ContentDigest,
        children: usize,
    ) -> Result<(), FileIngestError> {
        let through = self.migrated_through()?;
        check_reachability(self, slot, root, through.saturating_add(1))
            .inspect_err(|_| self.budget.fail())?;
        self.check_migrated_custody(root, true)?;
        let catalog = self.native.catalog.borrow();
        let entry = catalog
            .as_ref()
            .and_then(|c| c.get_root(slot.as_str()))
            .ok_or_else(|| self.invalid_recording("migrated publication is missing"))?;
        let record = &entry.record;
        let manifests = self.native.migrated.manifests.borrow();
        let manifest = manifests
            .get(&root)
            .ok_or_else(|| self.invalid_recording("migrated manifest has not been verified"))?;
        if !matches!(entry.status, RootStatus::Live)
            || entry.predecessor.is_some()
            || record.generation != 1
            || record.created_at_ns.0 != 0
            || record.root_id != slot.as_str()
            || record.root_digest != root
            || record.child_count != children as u64
            || manifest.children != children
            || record.kind != manifest.kind
            || record.metadata_digest != manifest.metadata
        {
            return Err(
                self.invalid_recording("migrated publication differs from the original root")
            );
        }
        Ok(())
    }
}
