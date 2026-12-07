#![forbid(unsafe_code)]
//! Repeated metadata hydration cannot replace the original pack-kind observation.

use std::io::{Read, Seek, SeekFrom, Write};

use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PackConfig, PackStore, encode_record_into,
    verify_record_slice,
};

use super::*;

#[test]
fn migrated_mask_kind_is_pinned_before_repeated_hydration() -> Test {
    let fixture = MigratedFixture::new("mask-kind-custody")?;
    let event = record_native_event(&fixture)?;
    let pack = PackStore::open(&fixture.root, PackConfig::default())?;
    let location = pack
        .lookup(&fixture.mask_digest)?
        .ok_or("migrated mask has no retained pack location")?;
    assert_eq!(location.object_kind, PACK_KIND_RAW_PAYLOAD);
    let path = fixture
        .root
        .join(fss_reference::reference_deployment::RELATIVE_PATH_OBJECTS)
        .join("packs")
        .join(location.pack_id.file_name());
    drop(pack);
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(location.offset))?;
    let mut original = vec![0; usize::try_from(location.record_len()?)?];
    file.read_exact(&mut original)?;
    let (header, payload) = verify_record_slice(
        location.pack_id,
        location.offset,
        &original,
        Some(fixture.mask_digest),
    )?;
    assert_eq!(header.object_kind, PACK_KIND_RAW_PAYLOAD);
    let mut changed = Vec::with_capacity(original.len());
    let _ = encode_record_into(
        header.flags,
        PACK_KIND_METADATA,
        fixture.mask_digest.bytes(),
        payload,
        &mut changed,
    );
    let (changed_header, changed_payload) = verify_record_slice(
        location.pack_id,
        location.offset,
        &changed,
        Some(fixture.mask_digest),
    )?;
    assert_eq!(changed_header.object_kind, PACK_KIND_METADATA);
    assert_eq!(changed_payload, payload);
    assert_eq!(changed.len(), original.len());

    let permission = authority()?;
    let cx = ReplayCx::from_context_authority(&permission, fixture.root.clone())?;
    let owner = ImmutableRetainedSource::open(
        &fixture.root,
        ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: 64 * 1024 * 1024,
            max_read_objects: 16_384,
        },
        &cx,
    )?;
    let sources = event_sources(&owner, &event.event_id, event.revision_digest(), 4, &[])?;
    let masked = sources
        .iter()
        .find(|source| source.source.sensor_id().as_str() == "sensor:a")
        .ok_or("masked native source is absent")?;
    masked.source.revalidate_mask()?;

    // This changes only the kind and its valid record checksum. The exact policy bytes,
    // SHA-256, size, canonical ledger and catalog remain unchanged. A second metadata
    // read must compare with its first observation, not overwrite the tuple before the
    // final revalidation has a chance to detect the substitution.
    file.seek(SeekFrom::Start(location.offset))?;
    file.write_all(&changed)?;
    file.sync_data()?;
    let error = masked
        .source
        .revalidate_mask()
        .expect_err("repeated hydration replaced the original migrated pack kind");
    assert!(
        error
            .to_string()
            .contains("native metadata kind or length changed during hydration"),
        "expected exact custody refusal, got {error}"
    );

    // Repairing the record does not restore a read authority that already refused custody.
    file.seek(SeekFrom::Start(location.offset))?;
    file.write_all(&original)?;
    file.sync_data()?;
    drop(sources);
    assert!(owner.revalidate().is_err());
    drop(owner);
    cx.drain_and_finalize();
    Ok(())
}
