#![forbid(unsafe_code)]
//! Verified, bounded transfer of immutable pack roots between operator-selected local stores.

mod offline;

use std::collections::BTreeSet;
use std::sync::TryLockError;

use fss_core::{CanonicalDecoder, ContentDigest};
use fss_object::ObjectManifest;
use fss_object::independent_reconstruct::{
    MAX_RECONSTRUCT_DEPTH, MAX_RECONSTRUCT_NODES, MAX_RECONSTRUCT_TOTAL_BYTES,
};

use super::{PackReadBudget, PackStore};
use crate::{
    MEDIA_CHUNK_MAGIC, MediaChunkView, PACK_KIND_MEDIA_CHUNK, PACK_KIND_METADATA,
    PACK_KIND_OBJECT_MANIFEST, PackError, PackLocation, PackObjectInput, RootStatus,
    VirtualRootRecord,
};

/// Exact readback from one local store. This is a point-in-time custody observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackReplicaReceipt {
    /// Identity of the exact catalog descriptor, including generation and metadata.
    pub root_record_digest: ContentDigest,
    /// Digest of the canonical root bytes.
    pub root_digest: ContentDigest,
    /// Unique objects read and verified in the destination.
    pub objects_verified: usize,
    /// Sum of unique verified payload lengths, including the root and metadata.
    pub payload_bytes: u64,
    /// The exact live descriptor was already present before this operation.
    pub already_published: bool,
}

fn invalid(detail: &str) -> PackError {
    PackError::InvalidRootRecord {
        detail: detail.to_owned(),
    }
}

fn read_budget(max_objects: usize, max_read_bytes: u64) -> Result<PackReadBudget, PackError> {
    if !(1..=MAX_RECONSTRUCT_NODES).contains(&max_objects)
        || !(1..=MAX_RECONSTRUCT_TOTAL_BYTES).contains(&max_read_bytes)
    {
        return Err(PackError::InvalidConfig {
            detail: "replica object or byte budget outside reconstruction limits".to_owned(),
        });
    }
    Ok(PackReadBudget::new(max_read_bytes))
}

impl PackStore {
    fn pinned_live_record(
        &self,
        root_id: &str,
        expected: ContentDigest,
    ) -> Result<VirtualRootRecord, PackError> {
        let entry = self
            .get_root(root_id)?
            .ok_or_else(|| PackError::RootNotFound(root_id.to_owned()))?;
        if entry.status != RootStatus::Live {
            return Err(PackError::RootNotLive(root_id.to_owned()));
        }
        let actual = entry.record.record_digest();
        if actual != expected {
            return Err(PackError::DigestMismatch { expected, actual });
        }
        Ok(entry.record)
    }

    /// Verifies the exact live descriptor and every reachable object without a source store.
    /// Supports canonical object-manifest DAGs and daemon media-gop-v2 roots. The latter
    /// verify all frame hashes and attached metadata bytes. Neither verifies ledger history.
    /// The callback checks caller authority/cancellation and must not mutate either store.
    pub fn verify_replica_root(
        &self,
        root_id: &str,
        expected_record: ContentDigest,
        max_objects: usize,
        max_read_bytes: u64,
        mut check: impl FnMut() -> Result<(), PackError>,
    ) -> Result<PackReplicaReceipt, PackError> {
        check()?;
        let budget = read_budget(max_objects, max_read_bytes)?;
        let _source = self
            .catalog_mutation
            .lock()
            .map_err(|_| PackError::LockPoisoned)?;
        let _epoch = self.pin_reader_epoch()?;
        let record = self.pinned_live_record(root_id, expected_record)?;
        let receipt = walk(
            self,
            None,
            &record,
            max_objects,
            &budget,
            &mut check,
            |_, _, _| Ok(()),
        )?;
        check()?;
        Ok(receipt)
    }

    /// Stages a bounded, content-verified closure, re-walks it from destination bytes, and
    /// publishes its descriptor last. Interrupted transfers may leave unreachable objects;
    /// retrying the same pin reuses verified children. A conflicting/retired destination
    /// descriptor is never replaced. A failed retry cannot repair an already-visible replica.
    /// Caller owns the authority/privacy decision on both storage locations. Local readback
    /// proves neither independent hardware failure domains nor provider residency.
    pub fn replicate_root_to(
        &self,
        destination: &PackStore,
        root_id: &str,
        expected_record: ContentDigest,
        max_objects: usize,
        max_read_bytes: u64,
        mut check: impl FnMut() -> Result<(), PackError>,
    ) -> Result<PackReplicaReceipt, PackError> {
        check()?;
        let budget = read_budget(max_objects, max_read_bytes)?;
        if std::ptr::eq(self, destination) {
            return Err(invalid("replica requires a distinct destination store"));
        }
        // Never wait for a second fence while holding the first (reverse transfers can race).
        let _source = self
            .catalog_mutation
            .lock()
            .map_err(|_| PackError::LockPoisoned)?;
        let _source_epoch = self.pin_reader_epoch()?;
        let record = self.pinned_live_record(root_id, expected_record)?;
        destination.copy_verified_replica(self, record, max_objects, &budget, &mut check)
    }

    fn copy_verified_replica(
        &self,
        source: &dyn ReplicaSource,
        record: VirtualRootRecord,
        max_objects: usize,
        budget: &PackReadBudget,
        check: &mut impl FnMut() -> Result<(), PackError>,
    ) -> Result<PackReplicaReceipt, PackError> {
        let _dest = self
            .catalog_mutation
            .try_lock()
            .map_err(|err| match err {
                TryLockError::WouldBlock => PackError::StoreLocked,
                TryLockError::Poisoned(_) => PackError::LockPoisoned,
            })?;
        let _dest_epoch = self.pin_reader_epoch()?;
        let root_id = &record.root_id;
        let already_published = match self.get_root(root_id)? {
            None => false,
            Some(entry) if entry.status == RootStatus::Live && entry.record == record => true,
            Some(_) => return Err(PackError::RootAlreadyExists(root_id.clone())),
        };

        walk(
            source,
            Some(self),
            &record,
            max_objects,
            budget,
            check,
            |digest, location, bytes| {
                let dest = if already_published {
                    self
                        .lookup(&digest)?
                        .ok_or(PackError::MissingObject(digest))?
                } else {
                    let input = PackObjectInput::with_digest(
                        location.object_kind,
                        location.flags,
                        bytes,
                        digest,
                    );
                    self.append_batch(&[input])?[0]
                };
                if dest.object_kind != location.object_kind || dest.flags != location.flags {
                    return Err(invalid(
                        "destination record kind or flags conflict with source",
                    ));
                }
                Ok(())
            },
        )?;

        let mut receipt = walk(
            self,
            None,
            &record,
            max_objects,
            budget,
            check,
            |_, _, _| Ok(()),
        )?;
        check()?;
        if !already_published {
            self
                .catalog
                .write()
                .map_err(|_| PackError::LockPoisoned)?
                .publish_root(record)?;
        }
        receipt.already_published = already_published;
        Ok(receipt)
    }
}

/// Both the open writer's index and an offline catalog must validate deletion before bytes
/// reach the shared manifest and media-member traversal.
trait ReplicaSource {
    fn read_object(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<(PackLocation, Vec<u8>), PackError>;

    fn deletion(&self, digest: ContentDigest) -> Result<Option<ContentDigest>, PackError>;
}

impl ReplicaSource for PackStore {
    fn read_object(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<(PackLocation, Vec<u8>), PackError> {
        let location = self
            .lookup(&digest)?
            .ok_or(PackError::MissingObject(digest))?;
        Ok((location, self.read_verified_with_budget(&digest, budget)?))
    }

    fn deletion(&self, digest: ContentDigest) -> Result<Option<ContentDigest>, PackError> {
        self.object_tombstone(&digest)
    }
}

fn walk(
    store: &dyn ReplicaSource,
    destination: Option<&dyn ReplicaSource>,
    record: &VirtualRootRecord,
    max_objects: usize,
    budget: &PackReadBudget,
    check: &mut impl FnMut() -> Result<(), PackError>,
    mut stage: impl FnMut(ContentDigest, PackLocation, &[u8]) -> Result<(), PackError>,
) -> Result<PackReplicaReceipt, PackError> {
    let mut traversal = Traversal {
        store,
        destination,
        record,
        max_objects,
        budget,
        done: BTreeSet::new(),
        active: BTreeSet::new(),
        payload_bytes: 0,
    };
    traversal.visit(record.root_digest, 0, check, &mut stage)?;
    if record.kind == "media-gop-v2" && traversal.payload_bytes != record.total_payload_bytes {
        return Err(invalid(
            "media root byte count differs from chunk and metadata",
        ));
    }
    Ok(PackReplicaReceipt {
        root_record_digest: record.record_digest(),
        root_digest: record.root_digest,
        objects_verified: traversal.done.len(),
        payload_bytes: traversal.payload_bytes,
        already_published: true,
    })
}

struct Traversal<'a> {
    store: &'a dyn ReplicaSource,
    destination: Option<&'a dyn ReplicaSource>,
    record: &'a VirtualRootRecord,
    max_objects: usize,
    budget: &'a PackReadBudget,
    done: BTreeSet<ContentDigest>,
    active: BTreeSet<ContentDigest>,
    payload_bytes: u64,
}

impl Traversal<'_> {
    fn visit(
        &mut self,
        digest: ContentDigest,
        depth: u32,
        check: &mut impl FnMut() -> Result<(), PackError>,
        stage: &mut impl FnMut(ContentDigest, PackLocation, &[u8]) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        if depth > MAX_RECONSTRUCT_DEPTH {
            return Err(invalid("replica manifest depth exceeds limit"));
        }
        if self.done.contains(&digest) {
            return Ok(());
        }
        if self.active.contains(&digest) {
            return Err(invalid("replica contains a manifest cycle"));
        }
        if self.done.len() + self.active.len() >= self.max_objects {
            return Err(PackError::InvalidConfig {
                detail: "replica closure exceeds object limit".to_owned(),
            });
        }
        self.active.insert(digest);
        check()?;
        let (location, bytes) = self.store.read_object(digest, self.budget)?;
        let frames = self.verify_media_members(location, &bytes, check)?;
        let children = self.children(digest, location, &bytes, depth == 0, frames)?;
        for child in children {
            self.visit(child, depth + 1, check, stage)?;
        }
        check()?;
        stage(digest, location, &bytes)?;
        self.payload_bytes = self
            .payload_bytes
            .checked_add(bytes.len() as u64)
            .ok_or(PackError::ArithmeticOverflow)?;
        self.active.remove(&digest);
        self.done.insert(digest);
        Ok(())
    }

    /// A frame can be permanently deleted even when its enclosing pack object still exists.
    /// Check both owners before staging any chunk bytes, including chunks under event manifests.
    fn verify_media_members(
        &self,
        location: PackLocation,
        bytes: &[u8],
        check: &mut impl FnMut() -> Result<(), PackError>,
    ) -> Result<Option<usize>, PackError> {
        if location.object_kind != PACK_KIND_MEDIA_CHUNK {
            if bytes.starts_with(&MEDIA_CHUNK_MAGIC) {
                return Err(invalid(
                    "media chunk requires a typed record to verify logical deletions",
                ));
            }
            return Ok(None);
        }
        let chunk = MediaChunkView::parse(bytes)?;
        for index in 0..chunk.frame_count() {
            check()?;
            let digest = chunk.frame_entry(index)?.digest;
            for owner in std::iter::once(self.store).chain(self.destination) {
                if let Some(reason_digest) = owner.deletion(digest)? {
                    return Err(PackError::EvidenceDeleted {
                        digest,
                        reason_digest,
                    });
                }
            }
            chunk.frame_bytes_verified(index)?;
        }
        Ok(Some(chunk.frame_count()))
    }

    fn children(
        &self,
        digest: ContentDigest,
        location: PackLocation,
        bytes: &[u8],
        root: bool,
        frame_count: Option<usize>,
    ) -> Result<Vec<ContentDigest>, PackError> {
        // Opaque payloads cannot grant authority to follow additional object digests.
        // A legacy ambiguous child fails closed until its physical kind is established.
        if !root
            && location.object_kind != PACK_KIND_OBJECT_MANIFEST
            && CanonicalDecoder::new(bytes).text().ok() == Some("fss.object_manifest.v1")
        {
            return Err(invalid("opaque child carries an untyped manifest"));
        }
        if self.record.kind == "media-gop-v2" {
            if !root {
                if location.object_kind != PACK_KIND_METADATA {
                    return Err(invalid("media root metadata has the wrong record kind"));
                }
                return Ok(Vec::new());
            }
            let metadata = self
                .record
                .metadata_digest
                .filter(|d| *d != digest)
                .ok_or_else(|| invalid("media root requires distinct attached metadata"))?;
            if frame_count.map(|count| count as u64) != Some(self.record.child_count) {
                return Err(invalid(
                    "media root chunk kind or frame count disagrees with descriptor",
                ));
            }
            return Ok(vec![metadata]);
        }
        if root || location.object_kind == PACK_KIND_OBJECT_MANIFEST {
            let manifest = ObjectManifest::from_canonical_bytes(bytes)
                .map_err(|_| invalid("expected a canonical FSS object manifest"))?;
            if root
                && (manifest.kind() != self.record.kind
                    || manifest.metadata_digest() != self.record.metadata_digest
                    || manifest.children().len() as u64 != self.record.child_count)
            {
                return Err(invalid(
                    "root manifest kind, children or metadata differ from descriptor",
                ));
            }
            return Ok(manifest.children().to_vec());
        }
        Ok(Vec::new())
    }
}
