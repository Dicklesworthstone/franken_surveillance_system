#![forbid(unsafe_code)]
//! Cross-store transfer, interruption and cold destination-only readback contracts.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{CanonicalEncode, ClockBasis, ContentDigest, TimestampNs};
use fss_object::ObjectManifest;
use fss_pack::{
    MediaChunkBuilder, MediaCodec, PACK_KIND_MEDIA_CHUNK, PACK_KIND_METADATA,
    PACK_KIND_OBJECT_MANIFEST, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, PackConfig,
    PackError, PackObjectInput, PackStore, VirtualRootRecord,
};
use fss_publication::SlotName;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const LIMIT: u64 = 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> std::io::Result<Self> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-pack-replica-{}-{serial}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn open(&self) -> Result<PackStore, PackError> {
        PackStore::open(&self.0, PackConfig::default())
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn append(store: &PackStore, kind: u16, bytes: &[u8]) -> Result<ContentDigest, PackError> {
    store.append_batch(&[PackObjectInput::new(kind, 0, bytes)])?;
    Ok(ContentDigest::sha256(bytes))
}

fn graph(
    source: &PackStore,
    missing: bool,
) -> Result<(VirtualRootRecord, ContentDigest), Box<dyn std::error::Error>> {
    let leaf = if missing {
        ContentDigest::sha256(b"missing frame")
    } else {
        append(source, PACK_KIND_RAW_PAYLOAD, b"shared source frame")?
    };
    let metadata = append(source, PACK_KIND_METADATA, b"metadata")?;
    let nested = ObjectManifest::new("nested", [leaf], None)?;
    let nested_digest = append(source, PACK_KIND_OBJECT_MANIFEST, &nested.canonical_bytes())?;
    let manifest = ObjectManifest::new("event", [leaf, nested_digest], Some(metadata))?;
    append(
        source,
        PACK_KIND_OBJECT_MANIFEST,
        &manifest.canonical_bytes(),
    )?;
    let record = VirtualRootRecord::from_manifest(
        &SlotName::parse("event-1")?,
        &manifest,
        42,
        1,
        TimestampNs(10),
    )?;
    source.publish_root(record.clone())?;
    Ok((record, leaf))
}

#[test]
fn cold_destination_reconstructs_shared_children_after_source_loss_and_detects_corruption()
-> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let dest = b.open()?;
    let (record, leaf) = graph(&source, false)?;
    let pin = record.record_digest();
    let id = &record.root_id;
    let first = source.replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(()))?;
    assert!(!first.already_published);
    assert_eq!(first.objects_verified, 4);
    assert_eq!(first.root_digest, record.root_digest);
    let fsyncs = dest.telemetry_snapshot()?.catalog_fsync_count;
    let retry = source.replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(()))?;
    assert!(retry.already_published);
    assert_eq!(retry.payload_bytes, first.payload_bytes);
    assert_eq!(dest.telemetry_snapshot()?.catalog_fsync_count, fsyncs);
    drop(source);
    drop(a);
    drop(dest);
    let cold = b.open()?;
    assert_eq!(
        cold.verify_replica_root(id, pin, 4, LIMIT, || Ok(()))?,
        retry
    );
    assert_eq!(cold.read_verified(&leaf)?, b"shared source frame");
    let location = cold.lookup(&leaf)?.ok_or("missing leaf")?;
    let path = cold.packs_dir().join(location.pack_id.file_name());
    let mut pack = OpenOptions::new().write(true).open(path)?;
    pack.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    pack.write_all(&[0xff])?;
    pack.sync_all()?;
    assert!(
        cold.verify_replica_root(id, pin, 4, LIMIT, || Ok(()))
            .is_err()
    );
    Ok(())
}

#[test]
fn staged_interruption_and_limits_leave_no_root_and_retry_reuses_children() -> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let dest = b.open()?;
    let (record, _) = graph(&source, false)?;
    let id = &record.root_id;
    let pin = record.record_digest();
    let metadata = record.metadata_digest.ok_or("missing metadata")?;
    let cut = source.replicate_root_to(&dest, id, pin, 4, LIMIT, || {
        if dest.lookup(&metadata)?.is_some() {
            Err(PackError::Cancelled)
        } else {
            Ok(())
        }
    });
    assert!(matches!(cut, Err(PackError::Cancelled)));
    assert!(dest.lookup(&metadata)?.is_some());
    assert!(dest.get_root(id)?.is_none());
    assert!(
        source
            .replicate_root_to(&dest, id, pin, 3, LIMIT, || Ok(()))
            .is_err()
    );
    assert!(matches!(
        source.replicate_root_to(&dest, id, pin, 4, 1, || Ok(())),
        Err(PackError::ReadLimitExceeded { .. })
    ));
    assert!(dest.get_root(id)?.is_none());
    assert!(
        !source
            .replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(()))?
            .already_published
    );
    Ok(())
}

#[test]
fn missing_child_stale_pin_and_retired_descriptor_refuse() -> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let dest = b.open()?;
    let (record, missing) = graph(&source, true)?;
    let id = &record.root_id;
    let pin = record.record_digest();
    assert!(matches!(
        source.replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(())),
        Err(PackError::MissingObject(d)) if d == missing
    ));
    assert!(matches!(
        source.replicate_root_to(&dest, id, record.root_digest, 4, LIMIT, || Ok(())),
        Err(PackError::DigestMismatch { .. })
    ));
    assert!(dest.get_root(id)?.is_none());
    append(&source, PACK_KIND_RAW_PAYLOAD, b"missing frame")?;
    source.replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(()))?;
    dest.tombstone_root(id, missing)?;
    assert!(
        source
            .replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(()))
            .is_err()
    );
    assert!(matches!(
        dest.verify_replica_root(id, pin, 4, LIMIT, || Ok(())),
        Err(PackError::RootNotLive(_))
    ));
    source.tombstone_root(id, missing)?;
    assert!(matches!(
        source.replicate_root_to(&dest, id, pin, 4, LIMIT, || Ok(())),
        Err(PackError::RootNotLive(_))
    ));
    Ok(())
}

#[test]
fn daemon_gop_requires_verified_frames_and_attached_metadata() -> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let dest = b.open()?;
    let mut builder = MediaChunkBuilder::new("cam", MediaCodec::H264, ClockBasis::DeviceMonotonic)?;
    builder.push_frame(1, TimestampNs(42), 0, b"source-frame")?;
    let chunk = builder.build()?;
    let media = append(&source, PACK_KIND_MEDIA_CHUNK, &chunk.bytes)?;
    let metadata = append(&source, PACK_KIND_METADATA, b"metadata")?;
    let record = VirtualRootRecord::new(
        "clip",
        media,
        "media-gop-v2",
        1,
        chunk.bytes.len() as u64 + 8,
        1,
        TimestampNs(42),
        Some(metadata),
    )?;
    source.publish_root(record.clone())?;
    let receipt =
        source.replicate_root_to(&dest, "clip", record.record_digest(), 2, LIMIT, || Ok(()))?;
    assert_eq!(receipt.objects_verified, 2);
    assert_eq!(receipt.payload_bytes, record.total_payload_bytes);
    assert_eq!(dest.read_verified(&media)?, chunk.bytes);
    let bad = VirtualRootRecord {
        root_id: "bad".to_owned(),
        child_count: 2,
        ..record
    };
    source.publish_root(bad.clone())?;
    assert!(
        source
            .replicate_root_to(&dest, "bad", bad.record_digest(), 2, LIMIT, || Ok(()))
            .is_err()
    );
    assert!(dest.get_root("bad")?.is_none());
    Ok(())
}

#[test]
fn transfer_refuses_preexisting_corrupt_destination_leaf_and_publishes_nothing() -> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let dest = b.open()?;
    let (record, leaf) = graph(&source, false)?;
    append(&dest, PACK_KIND_RAW_PAYLOAD, b"shared source frame")?;
    let location = dest
        .lookup(&leaf)?
        .ok_or("missing staged destination leaf")?;
    let mut pack = OpenOptions::new()
        .write(true)
        .open(dest.packs_dir().join(location.pack_id.file_name()))?;
    pack.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    pack.write_all(&[0xff])?;
    pack.sync_all()?;
    assert!(dest.read_verified(&leaf).is_err());
    let result = source.replicate_root_to(
        &dest,
        &record.root_id,
        record.record_digest(),
        4,
        LIMIT,
        || Ok(()),
    );
    assert!(matches!(
        result,
        Err(PackError::CrcMismatch { .. } | PackError::DigestMismatch { .. })
    ));
    assert!(dest.get_root(&record.root_id)?.is_none());
    Ok(())
}

#[test]
fn opaque_child_cannot_expand_the_authorized_transfer_graph() -> TestResult {
    for kind in [PACK_KIND_RAW_PAYLOAD, PACK_KIND_METADATA] {
        let a = Directory::new()?;
        let b = Directory::new()?;
        let source = a.open()?;
        let dest = b.open()?;
        let unrelated = append(
            &source,
            PACK_KIND_RAW_PAYLOAD,
            b"outside the requested recording",
        )?;
        let ambiguous = ObjectManifest::new("untyped-child", [unrelated], None)?;
        let child = append(&source, kind, &ambiguous.canonical_bytes())?;
        let root = ObjectManifest::new("event", [child], None)?;
        append(&source, PACK_KIND_OBJECT_MANIFEST, &root.canonical_bytes())?;
        let record = VirtualRootRecord::from_manifest(
            &SlotName::parse("event-1")?,
            &root,
            1,
            1,
            TimestampNs(1),
        )?;
        source.publish_root(record.clone())?;
        assert!(matches!(
            source.replicate_root_to(
                &dest,
                &record.root_id,
                record.record_digest(),
                4,
                LIMIT,
                || Ok(())
            ),
            Err(PackError::InvalidRootRecord { .. })
        ));
        assert!(dest.lookup(&unrelated)?.is_none());
        assert!(dest.get_root(&record.root_id)?.is_none());
    }
    Ok(())
}

#[test]
fn deletion_of_an_embedded_frame_blocks_cold_verification_and_transfer_before_staging() -> TestResult
{
    // Exercise the daemon root and a media chunk nested under a canonical manifest.
    for nested in [false, true] {
        for delete_at_destination in [false, true] {
            let a = Directory::new()?;
            let b = Directory::new()?;
            let source = a.open()?;
            let mut builder =
                MediaChunkBuilder::new("cam", MediaCodec::H264, ClockBasis::DeviceMonotonic)?;
            builder.push_frame(1, TimestampNs(1), 0, b"retained-first-frame")?;
            let deleted = builder
                .push_frame(2, TimestampNs(2), 0, b"withdrawn-second-frame")?
                .digest;
            let chunk = builder.build()?;
            let media = append(&source, PACK_KIND_MEDIA_CHUNK, &chunk.bytes)?;
            let record = if nested {
                let manifest = ObjectManifest::new("event", [media], None)?;
                append(
                    &source,
                    PACK_KIND_OBJECT_MANIFEST,
                    &manifest.canonical_bytes(),
                )?;
                VirtualRootRecord::from_manifest(
                    &SlotName::parse("recording")?,
                    &manifest,
                    chunk.bytes.len() as u64,
                    1,
                    TimestampNs(2),
                )?
            } else {
                let metadata = append(&source, PACK_KIND_METADATA, b"metadata")?;
                VirtualRootRecord::new(
                    "recording",
                    media,
                    "media-gop-v2",
                    2,
                    chunk.bytes.len() as u64 + 8,
                    1,
                    TimestampNs(2),
                    Some(metadata),
                )?
            };
            source.publish_root(record.clone())?;
            drop(source);
            drop(b.open()?);
            let owner = if delete_at_destination { &b } else { &a };
            let reason = ContentDigest::sha256(b"authorized frame deletion");
            let mut log = fss_pack::ObjectTombstoneLog::open(
                &owner.0.join("objects/roots/object-tombstones.fssr"),
                fss_pack::DurabilityMode::Fsync,
            )?;
            log.append_batch(&[(deleted, reason)])?;
            drop(log);

            let pin = record.record_digest();
            if !delete_at_destination {
                assert!(matches!(
                    PackStore::inspect_replica_offline(&a.0, "recording", Some(pin), 4, LIMIT, || Ok(())),
                    Err(PackError::EvidenceDeleted { digest, reason_digest }) if digest == deleted && reason_digest == reason
                ));
            }
            let source = a.open()?;
            let dest = b.open()?;
            if !delete_at_destination {
                assert!(matches!(
                    source.verify_replica_root("recording", pin, 4, LIMIT, || Ok(())),
                    Err(PackError::EvidenceDeleted { digest, reason_digest }) if digest == deleted && reason_digest == reason
                ));
            }
            assert!(matches!(
                source.replicate_root_to(&dest, "recording", pin, 4, LIMIT, || Ok(())),
                Err(PackError::EvidenceDeleted { digest, reason_digest }) if digest == deleted && reason_digest == reason
            ));
            assert!(dest.lookup(&media)?.is_none());
            assert!(dest.get_root("recording")?.is_none());
        }
    }
    Ok(())
}
#[test]
fn offline_budget_charges_physical_inventory_in_addition_to_the_selected_graph() -> TestResult {
    let directory = Directory::new()?;
    let store = directory.open()?;
    let (record, _) = graph(&store, false)?;
    let pin = record.record_digest();
    let receipt = store.verify_replica_root(&record.root_id, pin, 4, LIMIT, || Ok(()))?;
    let selected_frames = receipt.payload_bytes
        + receipt.objects_verified as u64 * fss_pack::PACK_RECORD_OVERHEAD_LEN as u64;
    assert_eq!(
        store.verify_replica_root(&record.root_id, pin, 4, selected_frames, || Ok(()))?,
        receipt,
    );
    store.seal_active_pack()?;
    drop(store);
    assert!(matches!(
        PackStore::inspect_replica_offline(
            &directory.0,
            &record.root_id,
            Some(pin),
            4,
            selected_frames,
            || Ok(()),
        ),
        Err(PackError::ReadLimitExceeded { .. })
    ));
    assert_eq!(
        PackStore::inspect_replica_offline(
            &directory.0,
            &record.root_id,
            Some(pin),
            4,
            LIMIT,
            || Ok(()),
        )?,
        receipt,
    );
    Ok(())
}

#[test]
fn offline_copy_holds_source_lock_through_publication_and_retries_from_staged_children()
-> TestResult {
    let a = Directory::new()?;
    let b = Directory::new()?;
    let source = a.open()?;
    let (record, leaf) = graph(&source, false)?;
    let dest = b.open()?;
    let id = &record.root_id;
    let pin = record.record_digest();
    assert!(matches!(
        dest.copy_root_from_offline(&a.0, id, pin, 4, LIMIT, || Ok(())),
        Err(PackError::StoreLocked)
    ));
    drop(source);

    let mut observed_lock = false;
    let cut = dest.copy_root_from_offline(&a.0, id, pin, 4, LIMIT, || {
        if dest.lookup(&leaf)?.is_some() {
            observed_lock = matches!(a.open(), Err(PackError::StoreLocked));
            return Err(PackError::Cancelled);
        }
        Ok(())
    });
    assert!(matches!(cut, Err(PackError::Cancelled)));
    assert!(observed_lock);
    assert!(dest.get_root(id)?.is_none());

    let log = a.0.join("objects/roots/object-tombstones.fssr");
    let valid = fs::read(&log)?;
    let mut torn = valid.clone();
    torn.extend_from_slice(&[0xfe, 0xca]);
    fs::write(&log, &torn)?;
    assert!(
        dest.copy_root_from_offline(&a.0, id, pin, 4, LIMIT, || Ok(()))
            .is_err()
    );
    assert_eq!(fs::read(&log)?, torn);
    assert!(dest.get_root(id)?.is_none());
    fs::write(log, valid)?;

    let copied = dest.copy_root_from_offline(&a.0, id, pin, 4, LIMIT, || Ok(()))?;
    assert_eq!(copied.objects_verified, 4);
    assert!(!copied.already_published);
    let retry = dest.copy_root_from_offline(&a.0, id, pin, 4, LIMIT, || Ok(()))?;
    assert!(retry.already_published);
    drop(dest);
    drop(a);
    let cold = PackStore::inspect_replica_offline(&b.0, id, Some(pin), 4, LIMIT, || Ok(()))?;
    assert_eq!(cold, retry);
    Ok(())
}
