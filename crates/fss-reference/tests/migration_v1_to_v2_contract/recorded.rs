#![forbid(unsafe_code)]
//! RC-T184. Read a real file import from the verified prefix after the originals move offline.
use super::*;
use fss_reference::ingest::{FileIngestError, RetainedFileImport, RetainedReadLimits};
use fss_reference::retained_source::{
    ImmutableRetainedReadLimits, ImmutableRetainedSource, RetainedReadUsage, RetainedSource,
};

fn limits() -> ImmutableRetainedReadLimits {
    ImmutableRetainedReadLimits {
        snapshot: fss_reference::agent_orient::OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 8192,
    }
}

fn recover(
    root: &Path,
    import: ContentDigest,
    bounds: ImmutableRetainedReadLimits,
    cancel: &(dyn Fn() -> bool + Sync),
) -> TestResult<(Vec<u8>, RetainedReadUsage)> {
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, root)?;
    let result = (|| {
        let owner = ImmutableRetainedSource::open_cancellable(root, bounds, &cx, cancel)?;
        let read = RetainedReadLimits::default();
        let file = RetainedFileImport::open(&owner, import, read, &cx)?;
        let bytes = file.read_segment(&owner, 0, read, &cx)?;
        owner.revalidate()?;
        Ok((bytes, owner.usage()))
    })();
    cx.drain_and_finalize();
    result
}

#[test]
fn held_and_deleted_imports_stay_distinct_without_the_flat_store() -> TestResult {
    let ws = TempWorkspace::new("migrated-retained")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let expected = fs::read(ws.0.join("held_cam.mjpeg"))?;
    let dest = ws.0.join("packed");
    let read = |root: &Path| recover(root, fixture.held_import, limits(), &|| false);
    assert_eq!(read(&fixture.v1_root)?.0, expected);
    let request = MigrationRequest::new(&fixture.v1_root, &dest);
    let receipt = migrate_v1_to_v2(&request, &|| false)?;
    assert!(receipt.tombstones_migrated > 0);
    fs::rename(&fixture.v1_root, ws.0.join("offline"))?;
    let before = directory_sha256_inventory(&dest)?;
    let (actual, usage) = read(&dest)?;
    assert_eq!(actual, expected);
    eprintln!("packed read usage {usage:?}");
    let denied = recover(&dest, fixture.deleted_import, limits(), &|| false);
    assert!(
        matches!(
            denied.as_ref().err().and_then(|e| e.downcast_ref::<FileIngestError>()),
            Some(FileIngestError::EvidenceDeleted { import_identity, .. }) if *import_identity == fixture.deleted_import
        ),
        "{denied:?}"
    );
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, &dest)?;
    let owner = ImmutableRetainedSource::open(&dest, limits(), &cx)?;
    assert!(
        owner
            .read_object_bounded(fixture.orphan_digest, 4096)
            .is_err()
    );
    drop(owner);
    cx.drain_and_finalize();
    assert_eq!(directory_sha256_inventory(&dest)?, before);
    Ok(())
}

fn simple(ws: &Path) -> TestResult<(PathBuf, ContentDigest, Vec<u8>)> {
    let root = ws.join("v1");
    let dest = ws.join("v2");
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority(&authority, root.clone())?;
    let mut writer = ReferenceDeployment::open(&root, SITE, &cx)?;
    let import = ingest_synthetic_mjpeg(ws, &mut writer, &cx, "porch", 113)?;
    drop(writer);
    cx.drain_and_finalize();
    let bytes = fs::read(ws.join("porch.mjpeg"))?;
    let request = MigrationRequest::new(&root, &dest);
    let receipt = migrate_v1_to_v2(&request, &|| false)?;
    assert_eq!(receipt.tombstones_migrated, 0);
    assert!(!dest.join("objects/tombstones").exists());
    fs::rename(&root, ws.join("offline"))?;
    fs::rename(ws.join("porch.mjpeg"), ws.join("loose"))?;
    Ok((dest, import, bytes))
}

#[test]
fn final_read_cost_is_not_replenished_and_cancellation_is_sticky() -> TestResult {
    let ws = TempWorkspace::new("packed-bounds")?;
    let (root, import, expected) = simple(&ws.0)?;
    let initial = directory_sha256_inventory(&root)?;
    let calls = AtomicUsize::new(0);
    let (bytes, used) = recover(&root, import, limits(), &|| {
        calls.fetch_add(1, Ordering::Relaxed);
        false
    })?;
    assert_eq!(bytes, expected);
    let steps = calls.load(Ordering::Relaxed);
    let exact = ImmutableRetainedReadLimits {
        max_read_bytes: usize::try_from(used.read_bytes)?,
        max_read_objects: usize::try_from(used.read_objects)?,
        ..limits()
    };
    eprintln!("RC-T184 {steps} checkpoints {used:?}");
    assert_eq!(recover(&root, import, exact, &|| false)?, (expected, used));
    for short in [
        ImmutableRetainedReadLimits {
            max_read_bytes: exact.max_read_bytes - 1,
            ..exact
        },
        ImmutableRetainedReadLimits {
            max_read_objects: exact.max_read_objects - 1,
            ..exact
        },
    ] {
        let failure = recover(&root, import, short, &|| false)
            .err()
            .ok_or("short read budget admitted")?;
        assert!(
            matches!(
                failure.downcast_ref::<FileIngestError>(),
                Some(FileIngestError::RetainedReadLimit)
            ),
            "{failure}"
        );
    }
    for stop_at in [1, steps / 2, steps] {
        calls.store(0, Ordering::Relaxed);
        let failure = recover(&root, import, limits(), &|| {
            calls.fetch_add(1, Ordering::Relaxed) + 1 == stop_at
        })
        .err()
        .ok_or("cancelled verification admitted")?;
        assert!(
            matches!(
                failure.downcast_ref::<FileIngestError>(),
                Some(FileIngestError::CancellationRequested { .. })
            ),
            "{stop_at}: {failure}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), stop_at);
    }
    assert_eq!(directory_sha256_inventory(&root)?, initial);
    Ok(())
}

#[test]
fn physical_bytes_do_not_replace_migration_or_live_custody() -> TestResult {
    use fss_pack::{PACK_KIND_RAW_PAYLOAD, PackObjectInput};
    let ws = TempWorkspace::new("packed-membership")?;
    let (root, import, expected) = simple(&ws.0)?;
    let read = || recover(&root, import, limits(), &|| false);
    let receipt = root.join(MIGRATION_RECEIPT_FILENAME);
    let parked = ws.0.join("held-receipt");
    fs::rename(&receipt, &parked)?;
    assert!(read().is_err());
    fs::rename(&parked, &receipt)?;
    assert_eq!(read()?.0, expected);

    let slot = format!("fi-{}", &import.to_text()[7..]);
    let raw = b"unrelated bytes appended after migration";
    {
        let store = PackStore::open(&root, PackConfig::default())?;
        store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, raw)])?;
        store.seal_active_pack()?;
    }
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, &root)?;
    let owner = ImmutableRetainedSource::open(&root, limits(), &cx)?;
    assert!(
        owner
            .read_object_bounded(ContentDigest::sha256(raw), raw.len())
            .is_err()
    );
    assert!(owner.revalidate().is_err());
    drop(owner);
    assert_eq!(read()?.0, expected);
    let owner = ImmutableRetainedSource::open(&root, limits(), &cx)?;
    let live = RetainedFileImport::open(&owner, import, RetainedReadLimits::default(), &cx)?;
    assert_eq!(
        live.read_segment(&owner, 0, RetainedReadLimits::default(), &cx)?,
        expected
    );
    {
        let store = PackStore::open(&root, PackConfig::default())?;
        store.tombstone_root(&slot, ContentDigest::sha256(b"retire-original"))?;
    }
    assert!(owner.revalidate().is_err());
    drop(owner);
    cx.drain_and_finalize();
    let changed = directory_sha256_inventory(&root)?;
    assert!(read().is_err());
    assert_eq!(directory_sha256_inventory(&root)?, changed);
    Ok(())
}

#[test]
fn empty_v1_denial_index_survives_backup_restore_and_remains_required() -> TestResult {
    use fss_reference::deployment_backup::{
        BACKUP_PAYLOAD_DIRECTORY, BackupAccess, BackupAuthority, BackupError, BackupLimits,
        create_backup, inspect_backup, prepare_backup, restore_backup,
    };
    struct Grant<'a> {
        source: &'a Path,
        bundle: &'a Path,
        destination: &'a Path,
        approved: Option<ContentDigest>,
    }
    impl BackupAuthority for Grant<'_> {
        fn permit(&self, access: BackupAccess<'_>) -> bool {
            match access {
                BackupAccess::ReadDeployment { source } => source == self.source,
                BackupAccess::WriteBundle {
                    source,
                    bundle,
                    manifest,
                } => {
                    source == self.source
                        && bundle == self.bundle
                        && Some(manifest) == self.approved
                }
                BackupAccess::ReadBundle { bundle, manifest } => {
                    bundle == self.bundle && Some(manifest) == self.approved
                }
                BackupAccess::RestoreDeployment {
                    bundle,
                    destination,
                    manifest,
                } => {
                    bundle == self.bundle
                        && destination == self.destination
                        && Some(manifest) == self.approved
                }
            }
        }
    }
    let ws = TempWorkspace::new("disposal-index")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    // Fixture-only agent notes are intentionally outside the session backup contract.
    fs::rename(fixture.v1_root.join("agent"), ws.0.join("notes"))?;
    let source = ws.0.join("packed");
    let bundle = ws.0.join("saved");
    let destination = ws.0.join("restored");
    let index = "objects/tombstones";
    let migration = migrate_v1_to_v2(&MigrationRequest::new(&fixture.v1_root, &source), &|| false)?;
    assert!(migration.tombstones_migrated > 0);
    assert!(fs::read_dir(source.join(index))?.next().is_none());
    fs::rename(&fixture.v1_root, ws.0.join("offline"))?;
    let mut grant = Grant {
        source: &source,
        bundle: &bundle,
        destination: &destination,
        approved: None,
    };
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority(&authority, ws.0.clone())?;
    let dep = fss_reference::DeploymentLimits::standard();
    let cap = BackupLimits::default();
    let parked = ws.0.join("parked");
    for path in [index, MIGRATION_RECEIPT_FILENAME] {
        fs::rename(source.join(path), &parked)?;
        assert!(
            prepare_backup(&source, dep, cap, &grant, &cx).is_err(),
            "{path}"
        );
        fs::rename(&parked, source.join(path))?;
    }
    let before = directory_sha256_inventory(&source)?;
    let plan = prepare_backup(&source, dep, cap, &grant, &cx)?;
    assert_eq!(plan.source_anchor(), &migration.dest_v2_anchor);
    let digest = plan.digest();
    assert_eq!(
        create_backup(&source, &bundle, digest, dep, cap, &grant, &cx).err(),
        Some(BackupError::Unauthorized)
    );
    assert!(!bundle.exists());
    grant.approved = Some(digest);
    create_backup(&source, &bundle, digest, dep, cap, &grant, &cx)?;
    assert_eq!(directory_sha256_inventory(&source)?, before);
    fs::rename(&source, ws.0.join("second-offline"))?;
    let copied = bundle.join(BACKUP_PAYLOAD_DIRECTORY).join(index);
    assert!(copied.is_dir());
    fs::rename(&copied, &parked)?;
    assert!(inspect_backup(&bundle, digest, cap, &grant, &cx).is_err());
    assert!(restore_backup(&bundle, &destination, digest, cap, &grant, &cx).is_err());
    assert!(!destination.exists());
    fs::rename(&parked, &copied)?;
    assert_eq!(inspect_backup(&bundle, digest, cap, &grant, &cx)?, plan);
    let receipt = restore_backup(&bundle, &destination, digest, cap, &grant, &cx)?;
    assert_eq!(receipt.manifest(), &plan);
    assert_eq!(
        receipt.destination_anchor().commit_sequence,
        plan.source_anchor().commit_sequence + 1
    );
    grant.source = &destination;
    let next = prepare_backup(&destination, dep, cap, &grant, &cx)?;
    assert_eq!(next.source_anchor(), receipt.destination_anchor());
    assert_ne!(next.digest(), digest);
    eprintln!(
        "RC-T185 {} {} bytes, fence {}, next {} {} bytes",
        digest,
        plan.total_bytes(),
        receipt.fence_digest(),
        next.digest(),
        next.total_bytes()
    );
    let second = ws.0.join("second-bundle");
    grant.bundle = &second;
    grant.approved = Some(next.digest());
    create_backup(&destination, &second, next.digest(), dep, cap, &grant, &cx)?;
    assert_eq!(
        inspect_backup(&second, next.digest(), cap, &grant, &cx)?,
        next
    );
    assert!(destination.join(index).is_dir());
    let read = || recover(&destination, fixture.held_import, limits(), &|| false);
    assert_eq!(read()?.0, fs::read(ws.0.join("held_cam.mjpeg"))?);
    let denied = recover(&destination, fixture.deleted_import, limits(), &|| false);
    assert!(
        matches!(
            denied.as_ref().err().and_then(|e| e.downcast_ref::<FileIngestError>()),
            Some(FileIngestError::EvidenceDeleted { import_identity, .. }) if *import_identity == fixture.deleted_import
        ),
        "{denied:?}"
    );
    fs::rename(destination.join(index), ws.0.join("parked-denials"))?;
    assert!(prepare_backup(&destination, dep, cap, &grant, &cx).is_err());
    cx.drain_and_finalize();
    assert!(
        read().is_err(),
        "an ambiguous older migration must not invent an empty index"
    );
    Ok(())
}

#[test]
fn changes_to_either_deletion_index_revoke_a_previously_read_segment() -> TestResult {
    use fss_pack::ObjectTombstoneLog;
    for mode in ["physical", "pending", "native"] {
        let ws = TempWorkspace::new(mode)?;
        let (root, import, bytes) = simple(&ws.0)?;
        let digest = ContentDigest::sha256(&bytes);
        let authority = make_authority()?;
        let cx = ReplayCx::from_context_authority_read_only(&authority, &root)?;
        let owner = ImmutableRetainedSource::open(&root, limits(), &cx)?;
        let read = RetainedReadLimits::default();
        let file = RetainedFileImport::open(&owner, import, read, &cx)?;
        assert_eq!(file.read_segment(&owner, 0, read, &cx)?, bytes);
        assert_eq!(owner.read_object_bounded(digest, bytes.len())?, bytes);
        if mode == "native" {
            let log = root.join("objects/roots/object-tombstones.fssr");
            let mut tombstones = ObjectTombstoneLog::open(&log, DurabilityMode::Fsync)?;
            assert_eq!(
                tombstones.append_batch(&[(digest, ContentDigest::sha256(b"withdraw"))])?,
                1
            );
        } else {
            let stem = digest.to_text().replacen(':', "-", 1);
            let suffix = if mode == "pending" {
                fss_publication::ROOT_INDETERMINATE_SUFFIX
            } else {
                ""
            };
            let directory = root.join("objects/tombstones");
            fs::create_dir(&directory)?;
            let marker = format!("{stem}{}{suffix}", fss_publication::TOMBSTONE_RECORD_SUFFIX);
            fs::write(directory.join(marker), b"incomplete")?;
        }
        assert!(owner.revalidate().is_err(), "{mode} final");
        drop(owner);
        cx.drain_and_finalize();
        assert!(
            recover(&root, import, limits(), &|| false).is_err(),
            "{mode} fresh"
        );
    }
    Ok(())
}

#[test]
fn reindexed_content_needs_its_original_record_kind() -> TestResult {
    use fss_core::DigestAlgorithm;
    use fss_pack::{PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PackIndex, PackObjectInput};
    let ws = TempWorkspace::new("packed-kind")?;
    let (root, import, expected) = simple(&ws.0)?;
    let media = ContentDigest::sha256(&expected);
    let index = PackIndex::decode_snapshot(&fs::read(root.join("objects/index/pack-index.fssi"))?)?;
    assert_eq!(
        index.get(&media).ok_or("missing media")?.object_kind,
        PACK_KIND_RAW_PAYLOAD
    );
    // Repack once with the same kinds, once with a metadata label on the
    // identical JPEG. Both stores are complete and internally readable.
    for (label, media_kind) in [
        ("control", PACK_KIND_RAW_PAYLOAD),
        ("relabeled", PACK_KIND_METADATA),
    ] {
        let replacement = ws.0.join(label);
        let saved = ws.0.join(format!("prior-{label}"));
        fs::create_dir(&saved)?;
        {
            let reader = PackStore::open(&root, PackConfig::default())?;
            let writer = PackStore::open(&replacement, PackConfig::default())?;
            for (key, location) in index.sorted_entries() {
                let digest = ContentDigest::new(DigestAlgorithm::Sha256, key);
                let bytes = reader.read_verified(&digest)?;
                writer.append_batch(&[PackObjectInput {
                    expected_digest: Some(digest),
                    object_kind: if digest == media {
                        media_kind
                    } else {
                        location.object_kind
                    },
                    flags: location.flags,
                    payload: &bytes,
                }])?;
            }
            let pack = writer.seal_active_pack()?.ok_or("missing sealed pack")?;
            writer.verify_pack(pack.pack_id)?;
            writer.save_index_snapshot()?;
            assert_eq!(writer.read_verified(&media)?, expected);
        }
        for item in ["index", "packs"] {
            let at = root.join("objects").join(item);
            fs::rename(&at, saved.join(item))?;
            fs::rename(replacement.join("objects").join(item), &at)?;
        }
        let before = directory_sha256_inventory(&root)?;
        let observed = recover(&root, import, limits(), &|| false);
        if media_kind == PACK_KIND_RAW_PAYLOAD {
            assert_eq!(observed?.0, expected);
        } else {
            assert!(
                matches!(
                    observed.as_ref().err().and_then(|e| e.downcast_ref::<FileIngestError>()),
                    Some(FileIngestError::CorruptSegment { detail }) if detail == "record kind differs from the migrated payload"
                ),
                "{observed:?}"
            );
        }
        assert_eq!(directory_sha256_inventory(&root)?, before);
    }
    Ok(())
}

#[test]
fn damaged_payload_cannot_be_recovered_from_the_original_or_loose_source() -> TestResult {
    let ws = TempWorkspace::new("damaged-record")?;
    let (root, import, expected) = simple(&ws.0)?;
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, &root)?;
    let owner = ImmutableRetainedSource::open(&root, limits(), &cx)?;
    let digest = ContentDigest::sha256(&expected);
    assert!(
        owner
            .read_object_bounded(digest, expected.len() - 1)
            .is_err()
    );
    drop(owner);
    let owner = ImmutableRetainedSource::open(&root, limits(), &cx)?;
    assert_eq!(owner.read_object_bounded(digest, expected.len())?, expected);
    let mut changed = 0;
    for name in directory_sha256_inventory(&root)?.keys() {
        let path = root.join(name);
        let mut bytes = fs::read(&path)?;
        if let Some(position) = bytes
            .windows(expected.len())
            .position(|piece| piece == expected)
        {
            bytes[position] ^= 1;
            fs::write(&path, bytes)?;
            changed += 1;
        }
    }
    assert_eq!(changed, 1);
    assert!(owner.revalidate().is_err());
    drop(owner);
    cx.drain_and_finalize();
    fs::rename(ws.0.join("offline"), ws.0.join("v1"))?;
    fs::rename(ws.0.join("loose"), ws.0.join("porch.mjpeg"))?;
    assert_eq!(
        recover(&ws.0.join("v1"), import, limits(), &|| false)?.0,
        expected
    );
    let before = directory_sha256_inventory(&root)?;
    assert!(recover(&root, import, limits(), &|| false).is_err());
    assert_eq!(directory_sha256_inventory(&root)?, before);
    Ok(())
}
