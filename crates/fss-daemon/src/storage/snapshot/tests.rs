#![forbid(unsafe_code)]
//! Snapshot custody is a verified observation of one exact original encoded frame.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::StreamId;
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_reference::ingest::model_pool::FramePixelInput;

use super::*;
use crate::regions::DaemonRegionTree;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-snapshot-custody-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest() -> Result<SiteManifest, DaemonError> {
    SiteManifest::parse_json(
        r#"{
        "schema": "fss.site_manifest.v1", "site_id": "site-snapshot-custody",
        "ring_cap_bytes": 1048576, "retain_hot_ns": 1000,
        "soft_watermark_pct": 75, "hard_watermark_pct": 95,
        "pack_target_bytes": 65536, "scrub_budget_bytes_per_tick": 1048576,
        "cameras": [{
            "sensor_id": "sensor:snapshot", "adapter": "synthetic",
            "endpoint": "synthetic://snapshot", "secret_id": "secret:snapshot:a",
            "priority_tier": "standard", "zone_id": "driveway",
            "dimensions": [32, 32], "failure_domains": ["power:circuit-a"],
            "gop_frames": 4
        }]
    }"#,
    )
}

fn frame(sequence: u64) -> Result<CameraFrame, DaemonError> {
    // Repeated encoded bytes must never let another sequence stand in for the request.
    let encoded_payload = b"unchanged encoded image for every frame".to_vec();
    Ok(CameraFrame {
        sensor_id: SensorId::parse("sensor:snapshot")?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:snapshot:g1")?,
        sequence,
        media_pts_ns: i128::from(sequence),
        host_receive_ns: i128::from(sequence),
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: sequence == 1,
        discontinuity_before: false,
        dimensions: [32, 32],
        source_digest: ContentDigest::sha256(&encoded_payload),
        encoded_payload,
        pixels: FramePixelInput::Luma {
            pixels: vec![0; 32 * 32],
        },
        zone_id: "driveway".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

fn ingest(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    frame: &CameraFrame,
) -> TestResult {
    let _ = storage.ingest_frame(
        Arc::new(frame.clone()),
        CameraAdapterKind::Synthetic,
        4,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    Ok(())
}

fn flush(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    frame: &CameraFrame,
) -> TestResult {
    let _ = storage.flush_camera_gop(
        &frame.sensor_id,
        CameraAdapterKind::Synthetic,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    Ok(())
}

fn verify(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    frame: &CameraFrame,
) -> Result<Option<SnapshotSourceObservation>, DaemonError> {
    storage.verify_snapshot_source(
        frame,
        CameraAdapterKind::Synthetic,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

#[test]
fn exact_readback_distinguishes_repeated_bytes_and_survives_reopen_without_writes() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = frame(1)?;
    let requested = frame(2)?;
    ingest(&mut storage, &regions, &first)?;
    ingest(&mut storage, &regions, &requested)?;
    assert!(verify(&storage, &regions, &requested)?.is_none());
    flush(&mut storage, &regions, &requested)?;
    let head = storage.projection.head_anchor();
    let observed = verify(&storage, &regions, &requested)?.ok_or("missing exact source proof")?;
    assert_eq!(observed.anchor, head);
    assert_eq!(observed.source.frame_index, 1);
    assert_eq!(observed.source.sequence, requested.sequence);
    assert_eq!(observed.source.source_digest, requested.source_digest);
    assert_eq!(
        observed.source.source_bytes,
        requested.encoded_payload.len() as u64
    );
    assert_eq!(observed.source.host_receive_ns, requested.host_receive_ns);
    assert_eq!(
        verify(&storage, &regions, &first)?
            .ok_or("missing first source")?
            .source
            .frame_index,
        0
    );
    assert_eq!(
        verify(&storage, &regions, &requested)?
            .ok_or("repeat source missing")?
            .source,
        observed.source
    );
    assert_eq!(storage.projection.head_anchor(), head);
    drop(storage);
    let reopened = StorageEngine::open(&config, Some(&dir.0))?;
    let recovered = verify(&reopened, &regions, &requested)?.ok_or("reopened source missing")?;
    assert_eq!(recovered.source, observed.source);
    assert_eq!(recovered.anchor, head);
    assert_eq!(reopened.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn earlier_gop_and_same_digest_cannot_replace_an_exact_pending_frame() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let original = frame(1)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let requested = frame(2)?;
    ingest(&mut storage, &regions, &requested)?;
    assert!(verify(&storage, &regions, &requested)?.is_none());
    let mut changed = original.clone();
    changed.sequence = 7;
    assert!(verify(&storage, &regions, &changed)?.is_none());
    changed = original.clone();
    changed.stream_generation = 2;
    assert!(verify(&storage, &regions, &changed)?.is_none());
    changed = original.clone();
    changed.sensor_id = SensorId::parse("sensor:other")?;
    assert!(verify(&storage, &regions, &changed)?.is_none());
    changed = original.clone();
    changed.stream_id = StreamId::parse("stream:snapshot:g2")?;
    assert!(verify(&storage, &regions, &changed)?.is_none());
    changed = original.clone();
    changed.encoded_payload.push(0);
    assert!(verify(&storage, &regions, &changed).is_err());
    changed = original;
    changed.discontinuity_before = true;
    assert!(verify(&storage, &regions, &changed).is_err());
    Ok(())
}

#[test]
fn retired_catalog_or_canonical_import_never_regains_snapshot_custody() -> TestResult {
    for retire_canonical in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let requested = frame(1)?;
        ingest(&mut storage, &regions, &requested)?;
        flush(&mut storage, &regions, &requested)?;
        let observed = verify(&storage, &regions, &requested)?.ok_or("source not published")?;
        if retire_canonical {
            let _ = storage.run_maintenance_tick(
                regions.storage_ledger_cx(),
                regions.region_tree(),
                TimestampNs(10_000),
                false,
            )?;
        } else {
            let _ = storage.pack_store.tombstone_root(
                &observed.source.root_id,
                ContentDigest::sha256(b"test explicit retirement"),
            )?;
        }
        let retired_head = storage.projection.head_anchor();
        assert!(verify(&storage, &regions, &requested)?.is_none());
        assert_eq!(storage.projection.head_anchor(), retired_head);
    }
    Ok(())
}

#[test]
fn changed_disk_bytes_refuse_even_with_live_catalog_and_matching_frame_digest() -> TestResult {
    for corrupt_metadata in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let requested = frame(1)?;
        ingest(&mut storage, &regions, &requested)?;
        flush(&mut storage, &regions, &requested)?;
        let observed = verify(&storage, &regions, &requested)?.ok_or("source not published")?;
        let digest = if corrupt_metadata {
            observed.source.import_metadata_digest
        } else {
            observed.source.media_chunk_digest
        };
        let location = storage
            .pack_store
            .lookup(&digest)?
            .ok_or("missing pack location")?;
        let path = storage
            .pack_store
            .packs_dir()
            .join(location.pack_id.file_name());
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(
            location.offset + PACK_RECORD_HEADER_LEN as u64,
        ))?;
        file.write_all(&[0xff])?;
        file.sync_all()?;
        assert!(verify(&storage, &regions, &requested).is_err());
    }
    Ok(())
}

#[test]
fn incomplete_candidate_search_refuses_instead_of_claiming_source_absence() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let mut requested = frame(1)?;
    for sequence in 1..=65 {
        requested = frame(sequence)?;
        requested.host_receive_ns = 100;
        requested.is_keyframe = true;
        ingest(&mut storage, &regions, &requested)?;
        flush(&mut storage, &regions, &requested)?;
    }
    // No inspected candidate belongs to this generation. Truncation is uncertainty,
    // never permission to infer that omitted source custody does not exist.
    requested.stream_generation = 2;
    assert!(matches!(
        verify(&storage, &regions, &requested),
        Err(DaemonError::Combiner(CombinerError::InvalidProposal(
            "snapshot source query exceeds its import bound"
        )))
    ));
    Ok(())
}

#[test]
fn exact_recent_source_is_provable_without_scanning_all_older_gops() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let mut requested = frame(1)?;
    for sequence in 1..=65 {
        requested = frame(sequence)?;
        requested.is_keyframe = true;
        ingest(&mut storage, &regions, &requested)?;
        flush(&mut storage, &regions, &requested)?;
    }
    let snapshot = storage.projection.try_snapshot_latest()?;
    let (recent, truncated) = snapshot.recent_footage_candidates(
        &requested.sensor_id,
        &requested.stream_id,
        requested.host_receive_ns,
        MAX_SNAPSHOT_IMPORTS,
    )?;
    assert_eq!(recent.len(), MAX_SNAPSHOT_IMPORTS);
    assert!(truncated);
    let observed = verify(&storage, &regions, &requested)?.ok_or("recent exact source missing")?;
    assert_eq!(observed.source.sequence, 65);
    assert_eq!(observed.source.source_digest, requested.source_digest);
    assert_eq!(observed.anchor, snapshot.anchor());
    Ok(())
}

#[test]
fn cancellation_and_foreign_region_tree_refuse_readback() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let mut regions =
        DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let foreign = DaemonRegionTree::initialize(&config, "principal:foreign-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let requested = frame(1)?;
    ingest(&mut storage, &regions, &requested)?;
    flush(&mut storage, &regions, &requested)?;
    assert!(
        storage
            .verify_snapshot_source(
                &requested,
                CameraAdapterKind::Synthetic,
                regions.storage_ledger_cx(),
                foreign.region_tree()
            )
            .is_err()
    );
    regions.request_shutdown(TimestampNs(10))?;
    assert!(matches!(
        verify(&storage, &regions, &requested),
        Err(DaemonError::Combiner(CombinerError::Cancelled))
    ));
    Ok(())
}

#[test]
fn newer_identical_import_cannot_reuse_an_older_catalog_generation() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:snapshot-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let requested = frame(1)?;
    ingest(&mut storage, &regions, &requested)?;
    flush(&mut storage, &regions, &requested)?;
    let original = verify(&storage, &regions, &requested)?.ok_or("source not published")?;
    let root = storage
        .pack_store
        .get_root(&original.source.root_id)?
        .ok_or("missing live root")?;
    assert_eq!(root.record.generation, 1);
    let budget = PackReadBudget::new(MAX_SNAPSHOT_PACK_READ_BYTES);
    let metadata = storage
        .pack_store
        .read_verified_with_budget(&original.source.import_metadata_digest, &budget)?;
    let media = storage
        .pack_store
        .read_verified_with_budget(&original.source.media_chunk_digest, &budget)?;
    storage.combiner.submit(CommitProposal {
        request_digest: ContentDigest::sha256(
            b"new canonical revision of identical snapshot bytes",
        ),
        sensor_scope: requested.sensor_id.as_str().to_owned(),
        batch_id_prefix: "snapshot-identical-reimport".to_owned(),
        objects: vec![
            OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                metadata,
                original.source.import_metadata_digest,
            ),
            OwnedPackObject::with_digest(
                PACK_KIND_MEDIA_CHUNK,
                0,
                media,
                original.source.media_chunk_digest,
            ),
        ],
        deltas: vec![EvidenceDelta {
            delta_id: "delta:snapshot-identical-reimport".to_owned(),
            family: FAMILY_FOOTAGE_IMPORT.to_owned(),
            object_id: ObjectId::parse(format!("obj:footage:{}", original.source.root_id))?,
            prior_generation: Some(1),
            new_generation: 2,
            validity: CaptureInterval::new(
                TimestampNs(requested.host_receive_ns),
                TimestampNs(requested.host_receive_ns),
            )?,
            plane: Plane::Authority,
            payload_digest: original.source.import_metadata_digest,
            witness_digest: Some(original.source.media_chunk_digest),
            operation_id: None,
        }],
    })?;
    let before = storage.projection.head_anchor();
    assert!(before.commit_sequence > original.source.import_commit_sequence);
    assert_eq!(
        storage.pack_store.get_root(&original.source.root_id)?,
        Some(root)
    );
    assert!(matches!(
        verify(&storage, &regions, &requested),
        Err(DaemonError::Combiner(CombinerError::InvalidProposal(
            "snapshot GOP catalog generation differs from canonical import"
        )))
    ));
    assert_eq!(storage.projection.head_anchor(), before);
    Ok(())
}
