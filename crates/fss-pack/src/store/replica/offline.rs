#![forbid(unsafe_code)]
//! Cold, non-repairing source view under the native store's shared advisory lock.

use std::collections::BTreeMap;
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::{PackReplicaReceipt, ReplicaSource, invalid, read_budget, walk};
use crate::format::{
    DEFAULT_MAX_OBJECT_BYTES, PACK_FOOTER_ENTRY_LEN, PACK_FOOTER_PREFIX_LEN, PACK_FOOTER_TAIL_LEN,
    PACK_RECORD_HEADER_LEN, PackObjectState, decode_footer_tail, decode_record_header,
    decode_sealed_footer, read_exact_at_bounded, verify_record_slice,
};
use crate::store::StoreLock;
use crate::{
    PackError, PackId, PackIoOperation, PackLocation, PackReadBudget, PackStore,
    ReadonlyCatalogSnapshot, RootStatus, VirtualRootRecord, validate_root_id,
};
use fss_core::ContentDigest;

const MAX_PACKS: usize = 65_536;
const MAX_INVENTORY_RECORDS: usize = 1_048_576;

type Result<T> = std::result::Result<T, PackError>;

fn regular(path: &Path) -> Result<File> {
    let metadata =
        fs::symlink_metadata(path).map_err(|e| PackError::io(PackIoOperation::Metadata, e))?;
    if !metadata.is_file() {
        return Err(invalid("offline input must be an existing regular file"));
    }
    File::open(path).map_err(|e| PackError::io(PackIoOperation::Open, e))
}

fn length(file: &File) -> Result<u64> {
    Ok(file
        .metadata()
        .map_err(|e| PackError::io(PackIoOperation::Metadata, e))?
        .len())
}

fn bytes(file: &File, offset: u64, len: u64, budget: &PackReadBudget) -> Result<Vec<u8>> {
    budget.reserve(len)?;
    let size = usize::try_from(len).map_err(|_| PackError::ArithmeticOverflow)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(size)
        .map_err(|_| invalid("offline read allocation exceeds capacity"))?;
    raw.resize(size, 0);
    read_exact_at_bounded(file, offset, &mut raw)?;
    Ok(raw)
}

fn history(path: &Path, budget: &PackReadBudget) -> Result<Vec<u8>> {
    let file = regular(path)?;
    bytes(&file, 0, length(&file)?, budget)
}

struct Offline {
    catalog: ReadonlyCatalogSnapshot,
    packs: PathBuf,
    locations: BTreeMap<ContentDigest, PackLocation>,
    records: usize,
    _lock: StoreLock,
}

impl PackStore {
    /// Inspect one exact published descriptor through read-only file handles under a shared lock.
    /// The byte ceiling covers catalog, mandatory deletion history, physical inventory and
    /// selected records. Only the selected closure contributes to the returned object/byte counts.
    /// No journal tail, derived index, pack, or compaction staging file is repaired.
    pub fn inspect_replica_offline(
        root: &Path,
        root_id: &str,
        pin: Option<ContentDigest>,
        max_objects: usize,
        max_read_bytes: u64,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<PackReplicaReceipt> {
        check()?;
        let budget = read_budget(max_objects, max_read_bytes)?;
        let (source, record) = Offline::open(root, root_id, pin, &budget, &mut check)?;
        let receipt = walk(
            &source,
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

    /// Copies an exact root from an offline, shared-locked source to this writable store.
    /// Catalog and deletion history are read without recovery. One cumulative byte budget
    /// covers inventory, source records and destination readback. On failure the destination
    /// can contain staged objects, but a new root is only published after complete readback.
    pub fn copy_root_from_offline(
        &self,
        source_root: &Path,
        root_id: &str,
        expected_record: ContentDigest,
        max_objects: usize,
        max_read_bytes: u64,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<PackReplicaReceipt> {
        check()?;
        let budget = read_budget(max_objects, max_read_bytes)?;
        let (source, record) = Offline::open(
            source_root,
            root_id,
            Some(expected_record),
            &budget,
            &mut check,
        )?;
        self.copy_verified_replica(&source, record, max_objects, &budget, &mut check)
    }
}

impl Offline {
    fn open(
        root: &Path,
        root_id: &str,
        pin: Option<ContentDigest>,
        budget: &PackReadBudget,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<(Self, VirtualRootRecord)> {
        validate_root_id(root_id)?;
        let objects = root.join("objects");
        let roots = objects.join("roots");
        let packs = objects.join("packs");
        for directory in [root, &objects, &roots, &packs] {
            if !fs::symlink_metadata(directory).is_ok_and(|m| m.is_dir()) {
                return Err(invalid("offline store directory unavailable"));
            }
        }
        let lock = regular(&root.join("LOCK"))?;
        lock.try_lock_shared().map_err(|e| match e {
            TryLockError::WouldBlock => PackError::StoreLocked,
            TryLockError::Error(err) => PackError::io(PackIoOperation::Lock, err),
        })?;
        let lock = StoreLock(lock);
        let snap_path = roots.join("catalog.snap");
        let snapshot = match fs::symlink_metadata(&snap_path) {
            Ok(_) => Some(history(&snap_path, budget)?),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(PackError::io(PackIoOperation::Metadata, e)),
        };
        let catalog = ReadonlyCatalogSnapshot::decode(
            snapshot.as_deref(),
            &history(&roots.join("catalog.fssr"), budget)?,
            &history(&roots.join("object-tombstones.fssr"), budget)?,
        )?;
        let entry = catalog
            .get_root(root_id)
            .ok_or_else(|| PackError::RootNotFound(root_id.to_owned()))?;
        if entry.status != RootStatus::Live {
            return Err(PackError::RootNotLive(root_id.to_owned()));
        }
        let record = entry.record.clone();
        let actual = record.record_digest();
        if let Some(expected) = pin
            && actual != expected
        {
            return Err(PackError::DigestMismatch { expected, actual });
        }
        let mut source = Self {
            _lock: lock,
            catalog,
            packs,
            locations: BTreeMap::new(),
            records: 0,
        };
        source.scan(budget, check)?;
        Ok((source, record))
    }

    fn insert(&mut self, digest: ContentDigest, location: PackLocation) -> Result<()> {
        if self.records >= MAX_INVENTORY_RECORDS {
            return Err(invalid("offline physical record inventory limit exceeded"));
        }
        self.records += 1;
        if let Some(old) = self.locations.insert(digest, location)
            && (old.object_kind, old.flags, old.len)
                != (location.object_kind, location.flags, location.len)
        {
            return Err(invalid(
                "duplicate physical records disagree about payload type",
            ));
        }
        Ok(())
    }

    fn scan(
        &mut self,
        budget: &PackReadBudget,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        let io = |e| PackError::io(PackIoOperation::ReadDir, e);
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.packs).map_err(io)? {
            check()?;
            let name = entry.map_err(io)?.file_name();
            let id = name
                .to_str()
                .and_then(PackId::parse_file_name)
                .ok_or_else(|| invalid("unrecognized or unfinished physical pack entry"))?;
            if ids.len() >= MAX_PACKS {
                return Err(invalid("offline pack count exceeds inspection limit"));
            }
            ids.push(id);
        }
        ids.sort_unstable();
        let last = ids.last().copied();
        for id in ids {
            check()?;
            let file = regular(&self.packs.join(id.file_name()))?;
            let len = length(&file)?;
            if len >= PACK_FOOTER_TAIL_LEN as u64 {
                let mut tail = [0; PACK_FOOTER_TAIL_LEN];
                budget.reserve(tail.len() as u64)?;
                read_exact_at_bounded(&file, len - tail.len() as u64, &mut tail)?;
                if let Some(footer) = decode_footer_tail(&tail) {
                    let footer_len = len
                        .checked_sub(footer.footer_offset)
                        .ok_or_else(|| invalid("invalid offline footer offset"))?;
                    let fixed = (PACK_FOOTER_PREFIX_LEN + PACK_FOOTER_TAIL_LEN) as u64;
                    let table = footer_len
                        .checked_sub(fixed)
                        .ok_or_else(|| invalid("truncated offline footer"))?;
                    if !table.is_multiple_of(PACK_FOOTER_ENTRY_LEN as u64)
                        || table / PACK_FOOTER_ENTRY_LEN as u64
                            > (MAX_INVENTORY_RECORDS - self.records) as u64
                    {
                        return Err(invalid("invalid or excessive offline footer inventory"));
                    }
                    let raw = bytes(&file, footer.footer_offset, footer_len, budget)?;
                    for entry in decode_sealed_footer(id, footer.footer_offset, &raw)?.entries {
                        check()?;
                        let location = entry.to_sealed_location(id);
                        if location
                            .offset
                            .checked_add(location.record_len()?)
                            .is_none_or(|end| end > footer.footer_offset)
                        {
                            return Err(invalid("offline record exceeds sealed data region"));
                        }
                        self.insert(entry.digest(), location)?;
                    }
                    continue;
                }
            }
            if Some(id) != last {
                return Err(invalid("unsealed pack before final physical pack"));
            }
            let mut offset = 0_u64;
            while offset < len {
                check()?;
                let mut header = [0; PACK_RECORD_HEADER_LEN];
                budget.reserve(header.len() as u64)?;
                read_exact_at_bounded(&file, offset, &mut header)?;
                let header = decode_record_header(id, offset, &header)?;
                let location = PackLocation {
                    pack_id: id,
                    offset,
                    len: header.payload_len,
                    object_kind: header.object_kind,
                    flags: header.flags,
                    state: PackObjectState::Active,
                };
                offset = offset
                    .checked_add(location.record_len()?)
                    .ok_or(PackError::ArithmeticOverflow)?;
                if offset > len {
                    return Err(invalid("truncated active physical pack record"));
                }
                self.insert(header.digest(), location)?;
            }
        }
        Ok(())
    }
}

impl ReplicaSource for Offline {
    fn deletion(&self, digest: ContentDigest) -> Result<Option<ContentDigest>> {
        Ok(self.catalog.deletion_reason(digest))
    }

    fn read_object(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<(PackLocation, Vec<u8>)> {
        if let Some(reason_digest) = self.deletion(digest)? {
            return Err(PackError::EvidenceDeleted {
                digest,
                reason_digest,
            });
        }
        let location = *self
            .locations
            .get(&digest)
            .ok_or(PackError::MissingObject(digest))?;
        if location.len > DEFAULT_MAX_OBJECT_BYTES {
            return Err(PackError::ObjectTooLarge {
                length: location.len,
                maximum: DEFAULT_MAX_OBJECT_BYTES,
            });
        }
        let file = regular(&self.packs.join(location.pack_id.file_name()))?;
        let raw = bytes(&file, location.offset, location.record_len()?, budget)?;
        let (header, body) =
            verify_record_slice(location.pack_id, location.offset, &raw, Some(digest))?;
        if header.object_kind != location.object_kind || header.flags != location.flags {
            return Err(invalid(
                "physical record type differs from offline inventory",
            ));
        }
        Ok((location, body.to_vec()))
    }
}

#[cfg(test)]
mod lock_handoff {
    use super::*;
    use crate::{
        DurabilityMode, PACK_KIND_OBJECT_MANIFEST, PACK_KIND_RAW_PAYLOAD, PackConfig,
        PackObjectInput,
    };
    use fss_core::{CanonicalEncode, TimestampNs};
    use fss_object::ObjectManifest;
    use fss_publication::SlotName;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn inherited_writer_handle() -> TestResult {
        handoff(false)
    }

    #[test]
    fn inherited_shared_reader_handle() -> TestResult {
        handoff(true)
    }

    fn handoff(shared: bool) -> TestResult {
        for durability in [DurabilityMode::Fsync, DurabilityMode::FullSync] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "fss-pack-handoff-{}-{durability:?}-{shared}-{stamp}",
                std::process::id()
            ));
            fs::create_dir(&dir)?;
            let writer = || {
                PackStore::open(
                    &dir,
                    PackConfig {
                        durability,
                        ..PackConfig::default()
                    },
                )
            };
            let owner = writer()?;
            let raw = b"source";
            let leaf = ContentDigest::sha256(raw);
            let manifest = ObjectManifest::new("event", [leaf], None)?;
            owner.append_batch(&[
                PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, raw),
                PackObjectInput::new(PACK_KIND_OBJECT_MANIFEST, 0, &manifest.canonical_bytes()),
            ])?;
            let record = VirtualRootRecord::from_manifest(
                &SlotName::parse("event-1")?,
                &manifest,
                42,
                1,
                TimestampNs(10),
            )?;
            owner.publish_root(record.clone())?;
            let reader = || {
                Offline::open(
                    &dir,
                    &record.root_id,
                    None,
                    &read_budget(8, 1 << 20)?,
                    &mut || Ok(()),
                )
            };
            assert!(matches!(reader(), Err(PackError::StoreLocked)));
            assert!(matches!(writer(), Err(PackError::StoreLocked)));
            // A child between fork and exec retains the same file description.
            let duplicate = if shared {
                drop(owner);
                let (first, _) = reader()?;
                let (other, _) = reader()?;
                let fd = first._lock.0.try_clone()?;
                drop(first);
                assert!(matches!(writer(), Err(PackError::StoreLocked)));
                drop(other);
                fd
            } else {
                let fd = owner._lock.0.try_clone()?;
                drop(owner);
                fd
            };
            let successor = writer()?;
            successor.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, b"new")])?;
            drop(duplicate);
            assert!(matches!(writer(), Err(PackError::StoreLocked)));
            assert!(matches!(reader(), Err(PackError::StoreLocked)));
            assert_eq!(successor.read_verified(&leaf)?, raw);
            drop(successor);
            let cancelled = Offline::open(
                &dir,
                &record.root_id,
                None,
                &read_budget(8, 1 << 20)?,
                &mut || {
                    assert!(matches!(writer(), Err(PackError::StoreLocked)));
                    Err(PackError::Cancelled)
                },
            );
            assert!(matches!(cancelled, Err(PackError::Cancelled)));
            assert_eq!(
                writer()?.read_verified(&ContentDigest::sha256(b"new"))?,
                b"new"
            );
            assert!(dir.join("LOCK").is_file());
        }
        Ok(())
    }
}
