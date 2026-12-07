#![forbid(unsafe_code)]
//! Query-side catalog/deletion verification reuses the writer's codecs without recovery.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, TimestampNs};
use fss_pack::{
    DurabilityMode, ObjectTombstoneLog, QuotaPolicy, ReadonlyCatalogSnapshot, RootStatus,
    VirtualRootCatalog, VirtualRootRecord,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-readonly-catalog-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn observe(directory: &Path) -> Test<ReadonlyCatalogSnapshot> {
    let snapshot = match fs::read(directory.join("catalog.snap")) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    Ok(ReadonlyCatalogSnapshot::decode(
        snapshot.as_deref(),
        &fs::read(directory.join("catalog.fssr"))?,
        &fs::read(directory.join("object-tombstones.fssr"))?,
    )?)
}

#[test]
fn readonly_catalog_observes_publication_compaction_and_permanent_deletion() -> Test {
    let directory = Directory::new()?;
    let mut deleted = ObjectTombstoneLog::open(
        &directory.0.join("object-tombstones.fssr"),
        DurabilityMode::Fsync,
    )?;
    let (mut catalog, _) = VirtualRootCatalog::open(
        directory.0.clone(),
        DurabilityMode::Fsync,
        QuotaPolicy::default(),
    )?;
    let digest = ContentDigest::sha256(b"media");
    let root = VirtualRootRecord::new(
        "gop:test:1:1",
        digest,
        "media-gop-v2",
        1,
        5,
        1,
        TimestampNs(1),
        None,
    )?;
    catalog.publish_root(root.clone())?;
    let initial = observe(&directory.0)?;
    assert_eq!(
        initial.get_root(&root.root_id).ok_or("root absent")?.record,
        root
    );
    assert!(matches!(
        initial.get_root(&root.root_id).ok_or("root absent")?.status,
        RootStatus::Live
    ));
    catalog.compact()?;
    let compacted = observe(&directory.0)?;
    assert_eq!(
        compacted.get_root(&root.root_id),
        initial.get_root(&root.root_id)
    );
    assert_ne!(
        compacted.observation_digest(),
        initial.observation_digest()
    );
    let reason = ContentDigest::sha256(b"authorized deletion");
    catalog.tombstone_root(&root.root_id, reason)?;
    deleted.append_batch(&[(digest, reason)])?;
    let retired = observe(&directory.0)?;
    assert!(matches!(
        retired.get_root(&root.root_id).ok_or("root absent")?.status,
        RootStatus::Tombstoned { .. }
    ));
    assert_eq!(retired.deletion_reason(digest), Some(reason));
    Ok(())
}

#[test]
fn readonly_catalog_refuses_torn_and_corrupt_state_without_repair() -> Test {
    let directory = Directory::new()?;
    let mut deleted = ObjectTombstoneLog::open(
        &directory.0.join("object-tombstones.fssr"),
        DurabilityMode::Fsync,
    )?;
    let (mut catalog, _) = VirtualRootCatalog::open(
        directory.0.clone(),
        DurabilityMode::Fsync,
        QuotaPolicy::default(),
    )?;
    let digest = ContentDigest::sha256(b"media");
    catalog.publish_root(VirtualRootRecord::new(
        "gop:test:1:1",
        digest,
        "media-gop-v2",
        1,
        5,
        1,
        TimestampNs(1),
        None,
    )?)?;
    deleted.append_batch(&[(digest, ContentDigest::sha256(b"reason"))])?;
    let journal = fs::read(directory.0.join("catalog.fssr"))?;
    let tombstones = fs::read(directory.0.join("object-tombstones.fssr"))?;
    for cut in 1..journal.len() {
        assert!(ReadonlyCatalogSnapshot::decode(None, &journal[..cut], &tombstones).is_err());
    }
    for cut in 1..tombstones.len() {
        assert!(ReadonlyCatalogSnapshot::decode(None, &journal, &tombstones[..cut]).is_err());
    }
    let mut corrupt = journal.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(ReadonlyCatalogSnapshot::decode(None, &corrupt, &tombstones).is_err());
    assert_eq!(fs::read(directory.0.join("catalog.fssr"))?, journal);
    assert_eq!(
        fs::read(directory.0.join("object-tombstones.fssr"))?,
        tombstones
    );
    Ok(())
}

#[test]
fn readonly_catalog_rejects_checksummed_root_resurrection_and_invalid_lifecycles() -> Test {
    fn frame(op: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = b"FSSR".to_vec();
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&op.to_be_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&fss_pack::crc32c(&bytes).to_be_bytes());
        bytes
    }

    let root = VirtualRootRecord::new(
        "gop:original",
        ContentDigest::sha256(b"source"),
        "media-gop-v2",
        1,
        6,
        1,
        TimestampNs(1),
        None,
    )?;
    let published = frame(1, 1, &root.try_canonical_bytes()?);
    let mut deletion = CanonicalEncoder::new();
    deletion.text(&root.root_id);
    deletion.digest(ContentDigest::sha256(b"authorized retirement"));
    let deletion = deletion.finish();
    let mut republished = published.clone();
    republished.extend(frame(3, 2, &deletion));
    republished.extend(frame(1, 3, &root.try_canonical_bytes()?));
    assert!(ReadonlyCatalogSnapshot::decode(None, &republished, &[]).is_err());

    let mut duplicate = published.clone();
    duplicate.extend(frame(1, 2, &root.try_canonical_bytes()?));
    assert!(ReadonlyCatalogSnapshot::decode(None, &duplicate, &[]).is_err());
    assert!(ReadonlyCatalogSnapshot::decode(None, &frame(3, 1, &deletion), &[]).is_err());

    let mut supersede = CanonicalEncoder::new();
    supersede.text("gop:missing");
    root.encode_canonical(&mut supersede);
    assert!(
        ReadonlyCatalogSnapshot::decode(None, &frame(2, 1, &supersede.finish()), &[]).is_err()
    );
    Ok(())
}
