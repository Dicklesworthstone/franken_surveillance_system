#![forbid(unsafe_code)]
//! Real daemon GOP publication -> immutable native custody -> privacy-screened H3. These
//! regressions do not need a camera, network, external codec or a writable query projection.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::{
    BatchId, ContentDigest, EvidenceDelta, ObjectId, Plane, PrincipalId, SensorId, StreamId,
    TimestampNs,
};
use fss_daemon::storage::StorageEngine;
use fss_daemon::{CameraAdapterKind, CameraFrame, DaemonRegionTree, SiteManifest};
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{
    DurabilityMode, MediaCodec, ObjectTombstoneLog, PACK_KIND_METADATA, PACK_RECORD_HEADER_LEN,
    PackConfig, PackObjectInput, PackStore, VirtualRootRecord,
};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, FAMILY_DELETION_TOMBSTONE, FAMILY_FOOTAGE_IMPORT,
    FAMILY_PRIVACY_MASK_POLICY, FootageImportPayload, PrivacyMaskPayload, ProjectionRecordPayload,
};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::{MASK_FILL_LUMA, MASK_FILL_RGB, PrivacyMaskPolicy};
use fss_reference::retained_source::native::NativeRetainedImport;
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

use super::h3::{H3HydrationRequest, hydrate_h3};
use super::{
    CAP_AGENT_HYDRATE_H3, CapabilityGrantContext, CropBox, H3Limits, HydrationError,
    HydrationTarget, NATIVE_H3_RECEIPT_DOMAIN, build_readonly_cx, decode_base64,
    open_readonly_source,
};

type Test<T = ()> = Result<T, Box<dyn Error>>;
const SITE: &str = "site-native-h3";
static NEXT: AtomicU64 = AtomicU64::new(0);

mod event_tests;
mod h2;
// Exercise one copy of the actual MCP parser and argument translator across
// H2 and H3. Both transport suites use the same closed JSON value type.
#[path = "../../bin/fss_mcp/json.rs"]
mod json;
#[path = "../../bin/fss_mcp/event_hydration.rs"]
mod mcp_hydration;
mod prediction;

struct Fixture {
    root: PathBuf,
    record: VirtualRootRecord,
    import: FootageImportPayload,
    encoded_digest: ContentDigest,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn jpeg() -> Test<Vec<u8>> {
    let dimensions = [128_u32, 96_u32];
    let mut rgb = vec![220_u8; 128 * 96 * 3];
    for y in 0..96 {
        for x in 64..128 {
            rgb[(y * 128 + x) * 3..(y * 128 + x) * 3 + 3].copy_from_slice(&[80, 120, 170]);
        }
    }
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    Ok(encode_jpeg(
        dimensions[0],
        dimensions[1],
        &rgb,
        ContentDigest::sha256(&rgb).bytes(),
        EncodeConfig {
            quality: 95,
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes())
}

fn native_manifest() -> Test<SiteManifest> {
    Ok(SiteManifest::parse_json(
        r#"{
            "schema":"fss.site_manifest.v1","site_id":"site-native-h3",
            "ring_cap_bytes":10485760,"retain_hot_ns":1000000000,
            "soft_watermark_pct":75,"hard_watermark_pct":95,
            "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
            "cameras":[{
                "sensor_id":"sensor:native","adapter":"synthetic",
                "endpoint":"synthetic://native","secret_id":"secret:native:a",
                "priority_tier":"standard","zone_id":"driveway",
                "dimensions":[128,96],"failure_domains":["power:a"],"gop_frames":4
            }]
        }"#,
    )?)
}

impl Fixture {
    fn new(codec: MediaCodec, encoded: Vec<u8>, keyframe: bool, count: usize) -> Test<Self> {
        Self::from_frames(codec, vec![(encoded, keyframe); count])
    }

    fn from_frames(codec: MediaCodec, frames: Vec<(Vec<u8>, bool)>) -> Test<Self> {
        let count = frames.len();
        Self::from_chunked_frames(codec, frames, count).map(|(fixture, _)| fixture)
    }

    /// Publish the same native stream at real storage chunk boundaries. The selected
    /// import is the final chunk; every preceding import remains available for bounded
    /// decoder replay through the immutable read owner.
    fn from_chunked_frames(
        codec: MediaCodec,
        frames: Vec<(Vec<u8>, bool)>,
        chunk_frames: usize,
    ) -> Test<(Self, Vec<(VirtualRootRecord, FootageImportPayload)>)> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("fss-native-h3-{}-{serial}", std::process::id()));
        fs::create_dir(&root)?;
        let manifest = native_manifest()?;
        let regions =
            DaemonRegionTree::initialize(&manifest, "principal:native-h3", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&manifest, Some(&root))?;
        let encoded_digest = ContentDigest::sha256(&frames.first().ok_or("empty fixture")?.0);
        let adapter = match codec {
            MediaCodec::H264 => CameraAdapterKind::Rtsp,
            MediaCodec::H265 => CameraAdapterKind::RtspHevc,
            MediaCodec::Mjpeg => CameraAdapterKind::Synthetic,
        };
        for (index, (encoded, keyframe)) in frames.into_iter().enumerate() {
            let frame = CameraFrame {
                sensor_id: SensorId::parse("sensor:native")?,
                stream_generation: 1,
                stream_id: StreamId::parse("stream:native:g1")?,
                sequence: index as u64 + 1,
                media_pts_ns: index as i128 + 100,
                host_receive_ns: index as i128 + 100,
                rtt_jitter_ns: 0,
                node_clock_uncertainty_ns: 0,
                codec,
                is_keyframe: keyframe,
                discontinuity_before: false,
                dimensions: [128, 96],
                source_digest: ContentDigest::sha256(&encoded),
                encoded_payload: encoded,
                pixels: FramePixelInput::Luma {
                    pixels: vec![0; 128 * 96],
                },
                zone_id: "driveway".to_owned(),
                synthetic_detections: Vec::new(),
            };
            let _ = storage.ingest_frame(
                Arc::new(frame),
                adapter,
                chunk_frames,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
        }
        let _ = storage.flush_camera_gop(
            &SensorId::parse("sensor:native")?,
            adapter,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let mut chunks = Vec::new();
        for root_id in storage.retention_candidates().keys() {
            let record = storage
                .pack_store()
                .get_root(root_id)?
                .ok_or("missing catalog root")?
                .record;
            let metadata = storage
                .pack_store()
                .read_verified(&record.metadata_digest.ok_or("missing metadata")?)?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else {
                return Err("wrong native import payload".into());
            };
            chunks.push((record, import));
        }
        chunks.sort_by_key(|(_, import)| import.capture_interval.earliest);
        let (record, import) = chunks.last().cloned().ok_or("missing daemon GOP")?;
        drop(storage);
        Ok((
            Self {
                root,
                record,
                import,
                encoded_digest,
            },
            chunks,
        ))
    }

    fn request(&self, indices: Vec<usize>) -> Test<H3HydrationRequest> {
        Ok(H3HydrationRequest {
            root: self.root.clone(),
            principal: PrincipalId::parse("principal:native-h3")?,
            target: HydrationTarget::Import {
                import_id: self.import.import_id,
            },
            segment_indices: indices,
            limits: H3Limits::default(),
            crop_box: None,
            jpeg_quality: 90,
            expected_anchor: None,
            expected_descriptor: None,
            session_id: None,
            session_generation: None,
            capabilities: CapabilityGrantContext {
                granted_capabilities: BTreeSet::from([CAP_AGENT_HYDRATE_H3.to_owned()]),
                allow_visual_hydration: true,
            },
            budget_tokens: None,
        })
    }

    fn append(
        &self,
        object: ObjectId,
        family: &str,
        payload: ProjectionRecordPayload,
        witness: Option<ContentDigest>,
        extra: &[Vec<u8>],
    ) -> Test<u64> {
        self.append_on_plane(object, family, payload, witness, extra, Plane::Authority)
    }

    fn append_on_plane(
        &self,
        object: ObjectId,
        family: &str,
        payload: ProjectionRecordPayload,
        witness: Option<ContentDigest>,
        extra: &[Vec<u8>],
        plane: Plane,
    ) -> Test<u64> {
        let packs = PackStore::open(&self.root, PackConfig::default())?;
        let bytes = payload.encode_bytes()?;
        let digest = ContentDigest::sha256(&bytes);
        let mut objects: Vec<_> = extra
            .iter()
            .map(|raw| PackObjectInput::new(PACK_KIND_METADATA, 0, raw))
            .collect();
        objects.push(PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes));
        let _ = packs.append_batch(&objects)?;
        let mut ledger = MerkleEpochLedger::open(
            self.root.join("ledger"),
            SITE,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let prior = ledger
            .get_object(&object)
            .map(|revision| revision.generation);
        let generation = prior.map_or(1, |prior| prior + 1);
        let delta = EvidenceDelta {
            delta_id: format!("delta:native-test:{}", ledger.commit_sequence() + 1),
            family: family.to_owned(),
            object_id: object,
            prior_generation: prior,
            new_generation: generation,
            validity: self.import.capture_interval,
            plane,
            payload_digest: digest,
            witness_digest: witness,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse(format!(
                "batch:native-test:{}",
                ledger.commit_sequence() + 1
            ))?,
            vec![delta],
            [digest],
        )?;
        let _ = ledger.append_batch(batch)?;
        Ok(generation)
    }

    fn mask(&self, dimensions: [u32; 2]) -> Test<ContentDigest> {
        self.mask_rectangles(dimensions, &[[0, 0, dimensions[0] / 2, dimensions[1]]])
    }

    fn mask_rectangles(
        &self,
        dimensions: [u32; 2],
        rectangles: &[[u32; 4]],
    ) -> Test<ContentDigest> {
        let policy = PrivacyMaskPolicy::new(self.import.sensor_id.clone(), dimensions, rectangles)?;
        let digest = policy.digest();
        let _ = self.append(
            ObjectId::parse("obj:native-privacy")?,
            FAMILY_PRIVACY_MASK_POLICY,
            ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
                sensor_id: self.import.sensor_id.clone(),
                policy_digest: digest,
            }),
            None,
            &[policy.to_bytes()],
        )?;
        Ok(digest)
    }

    fn delete(&self, target: DeletionTarget, suffix: &str) -> Test {
        let _ = self.append(
            ObjectId::parse(format!("obj:delete:{suffix}"))?,
            FAMILY_DELETION_TOMBSTONE,
            ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload { target }),
            None,
            &[],
        )?;
        Ok(())
    }

    fn reimport(&self, suffix: u64) -> Test<String> {
        let root_id = format!("gop:sensor_native:1:{suffix}");
        let generation = self.append(
            ObjectId::parse(format!("obj:footage:{root_id}"))?,
            FAMILY_FOOTAGE_IMPORT,
            ProjectionRecordPayload::FootageImport(self.import.clone()),
            Some(self.import.import_id),
            &[],
        )?;
        let mut record = self.record.clone();
        record.root_id = root_id.clone();
        record.generation = generation;
        let packs = PackStore::open(&self.root, PackConfig::default())?;
        let _ = packs.publish_root(record)?;
        Ok(root_id)
    }

    fn corrupt(&self, digest: ContentDigest) -> Test {
        let packs = PackStore::open(&self.root, PackConfig::default())?;
        let location = packs.lookup(&digest)?.ok_or("missing test object")?;
        let path = self
            .root
            .join("objects/packs")
            .join(location.pack_id.file_name());
        drop(packs);
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let offset = location.offset + PACK_RECORD_HEADER_LEN as u64;
        file.seek(SeekFrom::Start(offset))?;
        let mut byte = [0_u8];
        file.read_exact(&mut byte)?;
        byte[0] ^= 1;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&byte)?;
        file.sync_all()?;
        Ok(())
    }
}

fn files(root: &Path) -> Test<BTreeMap<PathBuf, ContentDigest>> {
    let mut result = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        if fs::symlink_metadata(&path)?.is_dir() {
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        } else {
            result.insert(
                path.strip_prefix(root)?.to_path_buf(),
                ContentDigest::sha256(&fs::read(path)?),
            );
        }
    }
    Ok(result)
}

#[test]
fn native_h3_exact_daemon_jpeg_has_real_provenance_and_performs_no_writes() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 3)?;
    let before = files(&fixture.root)?;
    let answer = hydrate_h3(&fixture.request(vec![2, 0])?, &|| false)?;
    assert_eq!(answer.frames.len(), 2);
    for (frame, sequence) in answer.frames.iter().zip([3, 1]) {
        assert_eq!(frame.receipt.source_capsule_digest, None);
        let source = frame
            .receipt
            .native_source
            .as_ref()
            .ok_or("missing native source")?;
        assert_eq!(source.sequence, sequence);
        assert_eq!(source.source_digest, fixture.encoded_digest);
        assert_eq!(source.media_chunk_digest, fixture.import.import_id);
        assert_eq!(source.root_id, fixture.record.root_id);
        assert_eq!(source.root_generation, fixture.record.generation);
        assert_eq!(source.stream_generation, 1);
        assert!(frame.receipt.to_json().contains(NATIVE_H3_RECEIPT_DOMAIN));
    }
    assert_eq!(files(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_h3_follows_privacy_wrapper_before_crop_and_lossy_encoding() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let policy = fixture.mask([128, 96])?;
    let mut request = fixture.request(vec![0])?;
    request.crop_box = Some(CropBox {
        x: 0,
        y: 0,
        width: 64,
        height: 96,
    });
    let answer = hydrate_h3(&request, &|| false)?;
    let receipt = &answer.frames[0].receipt;
    assert_eq!(receipt.privacy_mask_policy_digest, Some(policy));
    assert_eq!(receipt.privacy_mask_generation, Some(1));
    let output = decode_base64(&answer.frames[0].jpeg_base64)?;
    let limits = DecodeLimits::default();
    let mut budget = DecodeBudget::new(limits.luma_work_bound());
    let decoded = decode_luma(
        &output,
        ContentDigest::sha256(&output).bytes(),
        ComponentInterpretation::YCbCr,
        limits,
        &mut budget,
    )?;
    assert!(
        decoded
            .pixels()
            .iter()
            .all(|pixel| pixel.abs_diff(MASK_FILL_LUMA) <= 2)
    );
    Ok(())
}

#[test]
fn native_h3_refuses_bad_privacy_resolution_and_corrupt_policy() -> Test {
    let wrong = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let _ = wrong.mask([96, 128])?;
    assert!(matches!(
        hydrate_h3(&wrong.request(vec![0])?, &|| false),
        Err(HydrationError::PrivacyRefused { .. })
    ));
    let corrupt = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let policy = corrupt.mask([128, 96])?;
    corrupt.corrupt(policy)?;
    assert!(hydrate_h3(&corrupt.request(vec![0])?, &|| false).is_err());
    Ok(())
}

#[test]
fn native_h3_gates_refuse_before_storage_and_hard_visual_bounds_are_enforced() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    for grant in [false, true] {
        let mut request = fixture.request(vec![0])?;
        request.root = fixture.root.join("does-not-exist");
        if grant {
            request.capabilities.granted_capabilities.clear();
        } else {
            request.capabilities.allow_visual_hydration = false;
        }
        assert!(matches!(
            hydrate_h3(&request, &|| false),
            Err(HydrationError::CapabilityDenied(_))
        ));
    }
    assert!(hydrate_h3(&fixture.request(vec![1])?, &|| false).is_err());
    let mut descriptor = fixture.request(vec![0])?;
    descriptor.expected_descriptor = Some(ContentDigest::sha256(b"unverified descriptor"));
    assert!(matches!(
        hydrate_h3(&descriptor, &|| false),
        Err(HydrationError::InvalidRequest(_))
    ));
    let mut small = fixture.request(vec![0])?;
    small.limits.max_h3_bytes = 128;
    assert!(matches!(
        hydrate_h3(&small, &|| false),
        Err(HydrationError::BoundsExceeded(_))
    ));
    assert!(matches!(
        hydrate_h3(&fixture.request(vec![0])?, &|| true),
        Err(HydrationError::Cancelled)
    ));
    Ok(())
}

#[test]
fn native_h3_corrupt_pack_source_or_metadata_never_falls_back() -> Test {
    for metadata in [false, true] {
        let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
        let digest = if metadata {
            fixture.record.metadata_digest.ok_or("missing metadata")?
        } else {
            fixture.import.import_id
        };
        fixture.corrupt(digest)?;
        let before = files(&fixture.root)?;
        assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err());
        assert_eq!(files(&fixture.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h3_missing_or_torn_catalog_and_deletion_history_refuse_without_repair() -> Test {
    for (name, remove) in [
        ("catalog.fssr", true),
        ("object-tombstones.fssr", true),
        ("object-tombstones.fssr", false),
        ("catalog.fssr", false),
    ] {
        let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
        let path = fixture.root.join("objects/roots").join(name);
        if remove {
            fs::remove_file(&path)?;
        } else {
            OpenOptions::new()
                .append(true)
                .open(&path)?
                .write_all(b"torn")?;
        }
        let before = files(&fixture.root)?;
        assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err());
        assert_eq!(files(&fixture.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h3_retired_catalog_and_named_or_object_deletion_refuse() -> Test {
    for kind in 0..3 {
        let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
        match kind {
            0 => {
                let packs = PackStore::open(&fixture.root, PackConfig::default())?;
                let _ = packs
                    .tombstone_root(&fixture.record.root_id, ContentDigest::sha256(b"retired"))?;
            }
            1 => fixture.delete(
                DeletionTarget::FootageImport(fixture.import.import_id),
                "named",
            )?,
            _ => fixture.delete(
                DeletionTarget::Object(ObjectId::parse(format!(
                    "obj:footage:{}",
                    fixture.record.root_id
                ))?),
                "object",
            )?,
        }
        assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err());
    }
    Ok(())
}

#[test]
fn native_h3_named_deletion_reimport_then_old_object_alias_matches_projection_semantics() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    fixture.delete(
        DeletionTarget::FootageImport(fixture.import.import_id),
        "named",
    )?;
    let new_root = fixture.reimport(99)?;
    let answer = hydrate_h3(&fixture.request(vec![0])?, &|| false)?;
    assert_eq!(
        answer.frames[0]
            .receipt
            .native_source
            .as_ref()
            .ok_or("native source")?
            .root_id,
        new_root
    );
    fixture.delete(
        DeletionTarget::Object(ObjectId::parse(format!(
            "obj:footage:{}",
            fixture.record.root_id
        ))?),
        "old-alias",
    )?;
    assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err());
    Ok(())
}

#[test]
fn native_h3_consumed_object_alias_does_not_retract_a_later_reimport() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let old = ObjectId::parse(format!("obj:footage:{}", fixture.record.root_id))?;
    fixture.delete(DeletionTarget::Object(old.clone()), "first-alias")?;
    let new_root = fixture.reimport(99)?;
    fixture.delete(DeletionTarget::Object(old), "already-consumed-alias")?;
    let answer = hydrate_h3(&fixture.request(vec![0])?, &|| false)?;
    assert_eq!(
        answer.frames[0]
            .receipt
            .native_source
            .as_ref()
            .ok_or("native source")?
            .root_id,
        new_root
    );
    Ok(())
}

#[test]
fn native_h3_current_generation_cannot_reuse_an_older_live_catalog_descriptor() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let generation = fixture.append(
        ObjectId::parse(format!("obj:footage:{}", fixture.record.root_id))?,
        FAMILY_FOOTAGE_IMPORT,
        ProjectionRecordPayload::FootageImport(fixture.import.clone()),
        Some(fixture.import.import_id),
        &[],
    )?;
    assert_eq!(generation, 2);
    assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err());
    Ok(())
}

#[test]
fn native_h3_final_revalidation_refuses_new_object_deletion_and_read_budget_exhaustion() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let request = fixture.request(vec![0])?;
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let cancelled = || false;
    let owner = open_readonly_source(&fixture.root, &cx, &cancelled)?;
    let native =
        NativeRetainedImport::open(&owner, fixture.import.import_id)?.ok_or("native source")?;
    let _ = native.decode_frame(0, &cancelled)?;
    let mut log = ObjectTombstoneLog::open(
        &fixture.root.join("objects/roots/object-tombstones.fssr"),
        DurabilityMode::Fsync,
    )?;
    let _ = log.append_batch(&[(
        fixture.import.import_id,
        ContentDigest::sha256(b"deleted during decode"),
    )])?;
    drop(log);
    assert!(owner.revalidate().is_err());
    let fresh = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let cx = build_readonly_cx(
        &fresh.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let limits = ImmutableRetainedReadLimits {
        snapshot: fss_reference::agent_orient::OrientLimits::default(),
        max_read_bytes: 1024 * 1024,
        max_read_objects: 3,
    };
    let result = ImmutableRetainedSource::open_cancellable(&fresh.root, limits, &cx, &cancelled);
    // Opening metadata itself may consume the deliberately tiny allowance.
    if let Ok(owner) = result {
        assert!(NativeRetainedImport::open(&owner, fresh.import.import_id).is_err());
    }
    Ok(())
}

fn independent_avc() -> Test<Vec<u8>> {
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fss-codec-h264/tests/fixtures/baseline_i64.h264"
    ));
    let mut result = Vec::new();
    let mut frame = false;
    for nal in fss_codec_h264::annex_b_nal_units(source) {
        let kind = nal[0] & 31;
        if (1..=5).contains(&kind) {
            if frame {
                break;
            }
            frame = true;
            assert_eq!(kind, 5);
        }
        result.extend_from_slice(&[0, 0, 0, 1]);
        result.extend_from_slice(nal);
    }
    Ok(result)
}

fn independent_hevc() -> Test<Vec<u8>> {
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fss-codec-h265/tests/fixtures/decode/i_64x64_lossless.h265"
    ));
    let mut result = Vec::new();
    let mut frame = false;
    for nal in fss_codec_h265::annex_b_nal_units(source) {
        let kind = (nal[0] >> 1) & 63;
        if kind < 32 {
            if frame {
                break;
            }
            frame = true;
            assert!((16..=21).contains(&kind));
        }
        result.extend_from_slice(&[0, 0, 0, 1]);
        result.extend_from_slice(nal);
    }
    Ok(result)
}

#[test]
fn native_h3_decodes_self_contained_avc_idr_and_hevc_irap() -> Test {
    for (codec, source) in [
        (MediaCodec::H264, independent_avc()?),
        (MediaCodec::H265, independent_hevc()?),
    ] {
        let fixture = Fixture::new(codec, source, true, 1)?;
        let answer = hydrate_h3(&fixture.request(vec![0])?, &|| false)?;
        assert_eq!(answer.frames.len(), 1);
        assert_eq!(
            answer.frames[0]
                .receipt
                .native_source
                .as_ref()
                .ok_or("native source")?
                .codec,
            codec
        );
        assert!(!decode_base64(&answer.frames[0].jpeg_base64)?.is_empty());
    }
    Ok(())
}

#[test]
fn native_h3_refuses_inter_prediction_even_if_the_source_claims_keyframe() -> Test {
    for (codec, mut source, inter) in [
        (
            MediaCodec::H264,
            independent_avc()?,
            vec![0, 0, 0, 1, 0x41, 0x80],
        ),
        (
            MediaCodec::H265,
            independent_hevc()?,
            vec![0, 0, 0, 1, 0x02, 0x01, 0x80],
        ),
    ] {
        source.extend_from_slice(&inter);
        let fixture = Fixture::new(codec, source, true, 1)?;
        assert!(matches!(
            hydrate_h3(&fixture.request(vec![0])?, &|| false),
            Err(HydrationError::CodecFailure(_))
        ));
    }
    Ok(())
}

#[test]
fn native_h3_last_caller_probe_cannot_hide_a_new_privacy_declaration() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 1)?;
    let request = fixture.request(vec![0])?;
    let probes = AtomicU64::new(0);
    let _ = hydrate_h3(&request, &|| {
        let _ = probes.fetch_add(1, Ordering::SeqCst);
        false
    })?;
    let last = probes.load(Ordering::SeqCst);
    assert!(last > 0);
    let catalog = fs::read(fixture.root.join("objects/roots/catalog.fssr"))?;
    let calls = AtomicU64::new(0);
    let committed = AtomicBool::new(false);
    let result = hydrate_h3(&request, &|| {
        let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == last {
            let success = fixture.mask([128, 96]).is_ok();
            committed.store(success, Ordering::SeqCst);
            return !success;
        }
        false
    });
    assert!(
        committed.load(Ordering::SeqCst),
        "test must commit the new privacy authority"
    );
    assert!(
        result.is_err(),
        "the complete derivative must be withheld after policy change"
    );
    assert_eq!(
        fs::read(fixture.root.join("objects/roots/catalog.fssr"))?,
        catalog
    );
    Ok(())
}

#[test]
fn native_h3_video_masks_shared_chroma_before_any_rgb_or_crop() -> Test {
    for (codec, source) in [
        (MediaCodec::H264, independent_avc()?),
        (MediaCodec::H265, independent_hevc()?),
    ] {
        let fixture = Fixture::new(codec, source, true, 1)?;
        let request = fixture.request(vec![0])?;
        let cx = build_readonly_cx(
            &fixture.root,
            &request.principal,
            &request.capabilities.granted_capabilities,
        )?;
        let cancelled = || false;
        let decode = || -> Test<_> {
            let owner = open_readonly_source(&fixture.root, &cx, &cancelled)?;
            let native = NativeRetainedImport::open(&owner, fixture.import.import_id)?
                .ok_or("native source")?;
            let frame = native.decode_frame(0, &cancelled)?;
            owner.revalidate()?;
            Ok(frame)
        };
        let unmasked = decode()?;
        let [width, height] = unmasked.dimensions;
        let offset = |x: u32, y: u32| (y as usize * width as usize + x as usize) * 3;
        // Mask only the odd lower-right pixel of a coloured 2x2 cell. Its other
        // three pixels must lose the shared chroma even though they are outside
        // the exact luma rectangle; filling only the masked RGB pixel fails here.
        let mut cell = None;
        'cells: for y in (0..height.saturating_sub(1)).step_by(2) {
            for x in (0..width.saturating_sub(1)).step_by(2) {
                let neighbours = [(x, y), (x + 1, y), (x, y + 1)];
                if neighbours.iter().any(|&(x, y)| {
                    let at = offset(x, y);
                    let rgb = &unmasked.rgb[at..at + 3];
                    rgb[0] != rgb[1] || rgb[1] != rgb[2]
                }) {
                    cell = Some((x, y));
                    break 'cells;
                }
            }
        }
        let (x, y) = cell.ok_or("video fixture must contain a coloured chroma cell")?;
        let _ = fixture.mask_rectangles(unmasked.dimensions, &[[x + 1, y + 1, 1, 1]])?;
        let masked = decode()?;
        for (x, y) in [(x, y), (x + 1, y), (x, y + 1)] {
            let at = offset(x, y);
            let rgb = &masked.rgb[at..at + 3];
            assert_eq!(rgb[0], rgb[1]);
            assert_eq!(rgb[1], rgb[2]);
        }
        let at = offset(x + 1, y + 1);
        assert_eq!(&masked.rgb[at..at + 3], &MASK_FILL_RGB);
        assert_ne!(
            masked.provenance.decoder_identity,
            unmasked.provenance.decoder_identity
        );
        assert_eq!(
            masked.provenance.source_digest,
            unmasked.provenance.source_digest
        );
        assert_eq!(
            masked.provenance.masked_rgb_sha256,
            ContentDigest::sha256(&masked.rgb)
        );
    }
    Ok(())
}

#[test]
fn native_h3_preexisting_logical_frame_tombstone_refuses_surviving_chunk_bytes() -> Test {
    let fixture = Fixture::new(MediaCodec::Mjpeg, jpeg()?, true, 2)?;
    // Establish that this exact source and both requested coordinates are accessible.
    // A later refusal must be caused by deletion, not a broken fixture or admission gate.
    for index in [0, 1] {
        let answer = hydrate_h3(&fixture.request(vec![index])?, &|| false)?;
        assert_eq!(answer.frames.len(), 1);
        let source = answer.frames[0]
            .receipt
            .native_source
            .as_ref()
            .ok_or("native provenance")?;
        assert_eq!(source.frame_index, index);
        assert_eq!(source.source_digest, fixture.encoded_digest);
    }
    // The frame is an FSMC member, not a standalone pack object. Its content deletion
    // still forbids hydration, even though the chunk's own digest remains available.
    let path = fixture.root.join("objects/roots/object-tombstones.fssr");
    let mut log = ObjectTombstoneLog::open(&path, DurabilityMode::Fsync)?;
    let reason = ContentDigest::sha256(b"delete exact encoded frame");
    let _ = log.append_batch(&[(fixture.encoded_digest, reason)])?;
    drop(log);
    let before = files(&fixture.root)?;
    for index in [0, 1] {
        assert!(
            hydrate_h3(&fixture.request(vec![index])?, &|| false).is_err(),
            "a surviving chunk must not bypass its selected frame's tombstone"
        );
    }
    assert_eq!(
        files(&fixture.root)?,
        before,
        "read refusal must not repair or mutate custody"
    );
    Ok(())
}
