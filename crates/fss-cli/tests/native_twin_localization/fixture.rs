#![forbid(unsafe_code)]
//! Real daemon publication and the existing synthetic raw-camera localization oracle.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::{
    BatchId, BudgetVector, ContentDigest, ContextAuthority, EvidenceDelta, ObjectId, OperationId,
    Plane, RootAuthoritySpec, SensorId, StreamId, TimestampNs,
};
use fss_daemon::storage::StorageEngine;
use fss_daemon::{CameraAdapterKind, CameraFrame, DaemonRegionTree, SiteManifest};
use fss_geometry::{GeometryBasis, PinholeIntrinsics, PoseSolverOptions, WorkBudget};
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_pack::{MediaCodec, PACK_KIND_METADATA, PackConfig, PackObjectInput, PackStore};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, FAMILY_DELETION_TOMBSTONE,
    FAMILY_PRIVACY_MASK_POLICY, FootageImportPayload, PrivacyMaskPayload, ProjectionRecordPayload,
};
use fss_reference::ReplayCx;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;
use fss_reference::retained_source::ImmutableRetainedReadLimits;
use fss_twin::atlas_archive::{ReferenceProvenance, encode_atlas};
use fss_twin::localization::native::{
    ExtractionOptions, GrayImage, ImageLocalizationOptions, extract_gray,
};
use fss_twin::localization::{
    AtlasBinding, AtlasLandmark, AtlasReference, ImageIdentity, LocalizationAtlas, MatchOptions,
};
use fss_twin::rectification::{LensDistortion, LumaRange, RectificationSpec};
use fss_twin::{ImportExpectation, ImportLimits, PropertyTwin, import_twin};

#[path = "../../../fss-reference/tests/recorded_twin_localization/archive_fixture.rs"]
mod archive_fixture;

pub type Test<T = ()> = Result<T, Box<dyn Error>>;
pub const SITE: &str = "site-native-localization";
pub const JPEG: &[u8] = include_bytes!("../../../../tests/fixtures/media/jpeg/brown_luma_q100.jpg");
static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Fixture {
    pub directory: PathBuf,
    pub root: PathBuf,
    pub import: FootageImportPayload,
    writer: Option<StorageEngine>,
}

impl Fixture {
    pub fn new() -> Test<Self> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "fss-native-localization-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        let root = directory.join("deployment");
        fs::create_dir(&root)?;
        let manifest = SiteManifest::parse_json(
            r#"{
                "schema":"fss.site_manifest.v1","site_id":"site-native-localization",
                "ring_cap_bytes":10485760,"retain_hot_ns":1000000000,
                "soft_watermark_pct":75,"hard_watermark_pct":95,
                "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
                "cameras":[{
                    "sensor_id":"sensor:native-localization","adapter":"synthetic",
                    "endpoint":"synthetic://localization","secret_id":"secret:localize:a",
                    "priority_tier":"standard","zone_id":"driveway",
                    "dimensions":[96,96],"failure_domains":["power:a"],"gop_frames":1
                }]
            }"#,
        )?;
        let regions = DaemonRegionTree::initialize(
            &manifest,
            "principal:native-localization",
            TimestampNs(0),
        )?;
        let mut writer = StorageEngine::open(&manifest, Some(&root))?;
        let luma = decode_luma(
            JPEG,
            ContentDigest::sha256(JPEG).bytes(),
            ComponentInterpretation::Grayscale,
            DecodeLimits::default(),
            &mut DecodeBudget::new(100_000_000),
        )?;
        let frame = CameraFrame {
            sensor_id: SensorId::parse("sensor:native-localization")?,
            stream_generation: 1,
            stream_id: StreamId::parse("stream:native-localization:g1")?,
            sequence: 1,
            media_pts_ns: 100,
            host_receive_ns: 100,
            rtt_jitter_ns: 0,
            node_clock_uncertainty_ns: 0,
            codec: MediaCodec::Mjpeg,
            is_keyframe: true,
            discontinuity_before: false,
            dimensions: [96, 96],
            source_digest: ContentDigest::sha256(JPEG),
            encoded_payload: JPEG.to_vec(),
            pixels: FramePixelInput::Luma {
                pixels: luma.pixels().to_vec(),
            },
            zone_id: "driveway".to_owned(),
            synthetic_detections: Vec::new(),
        };
        let _ = writer.ingest_frame(
            Arc::new(frame),
            CameraAdapterKind::Synthetic,
            1,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let root_id = writer
            .retention_candidates()
            .keys()
            .next()
            .ok_or("no native root")?;
        let record = writer
            .pack_store()
            .get_root(root_id)?
            .ok_or("missing root")?
            .record;
        let metadata = writer
            .pack_store()
            .read_verified(&record.metadata_digest.ok_or("missing source metadata")?)?;
        let ProjectionRecordPayload::FootageImport(import) =
            ProjectionRecordPayload::decode_bytes(&metadata)?
        else {
            return Err("wrong native source payload".into());
        };
        Ok(Self {
            directory,
            root,
            import,
            writer: Some(writer),
        })
    }

    pub fn close_writer(&mut self) {
        drop(self.writer.take());
    }

    pub fn context(&self) -> Test<ReplayCx> {
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:native-localization".into(),
            operation_id: OperationId::parse("operation:native-localization")?,
            principal: "principal:native-localization".into(),
            capabilities: vec!["ADP-REPLAY-001".into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(128 * 1024 * 1024)
                .storage_operations(65_536)
                .build()?,
            privacy_scope: "privacy:test".into(),
            retention_scope: "retention:test".into(),
            anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
            generation: 1,
        })?;
        Ok(ReplayCx::from_context_authority(
            &authority,
            self.root.clone(),
        )?)
    }

    pub fn mask(&self, rectangles: &[[u32; 4]]) -> Test<ContentDigest> {
        append_mask(&self.root, &self.import, rectangles)
    }

    pub fn delete(&self) -> Test {
        append(
            &self.root,
            &self.import,
            "obj:delete-native-localization",
            FAMILY_DELETION_TOMBSTONE,
            ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
                target: DeletionTarget::FootageImport(self.import.import_id),
            }),
            &[],
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.writer.take());
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub fn read_limits() -> ImmutableRetainedReadLimits {
    ImmutableRetainedReadLimits {
        snapshot: Default::default(),
        max_read_bytes: 128 * 1024 * 1024,
        max_read_objects: 65_536,
    }
}

pub fn append_mask(
    root: &Path,
    import: &FootageImportPayload,
    rectangles: &[[u32; 4]],
) -> Test<ContentDigest> {
    let policy = PrivacyMaskPolicy::new(import.sensor_id.clone(), [96, 96], rectangles)?;
    let digest = policy.digest();
    append(
        root,
        import,
        "obj:privacy-native-localization",
        FAMILY_PRIVACY_MASK_POLICY,
        ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
            sensor_id: import.sensor_id.clone(),
            policy_digest: digest,
        }),
        &[policy.to_bytes()],
    )?;
    Ok(digest)
}

fn append(
    root: &Path,
    import: &FootageImportPayload,
    object: &str,
    family: &str,
    payload: ProjectionRecordPayload,
    extra: &[Vec<u8>],
) -> Test {
    let packs = PackStore::open(root, PackConfig::default())?;
    let bytes = payload.encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let mut objects: Vec<_> = extra
        .iter()
        .map(|raw| PackObjectInput::new(PACK_KIND_METADATA, 0, raw))
        .collect();
    objects.push(PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes));
    let _ = packs.append_batch(&objects)?;
    let mut ledger = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let object = ObjectId::parse(object)?;
    let prior = ledger
        .get_object(&object)
        .map(|revision| revision.generation);
    let serial = ledger.commit_sequence() + 1;
    let delta = EvidenceDelta {
        delta_id: format!("delta:native-localization:{serial}"),
        family: family.to_owned(),
        object_id: object,
        prior_generation: prior,
        new_generation: prior.map_or(1, |value| value + 1),
        validity: import.capture_interval,
        plane: Plane::Authority,
        payload_digest: digest,
        witness_digest: None,
        operation_id: None,
    };
    let batch = ledger.prepare_batch(
        BatchId::parse(format!("batch:native-localization:{serial}"))?,
        vec![delta],
        [digest],
    )?;
    let _ = ledger.append_batch(batch)?;
    Ok(())
}

pub fn snapshot(root: &Path) -> Test<BTreeMap<PathBuf, ContentDigest>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        if fs::symlink_metadata(&path)?.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else {
            files.insert(
                path.strip_prefix(root)?.to_owned(),
                ContentDigest::sha256(&fs::read(path)?),
            );
        }
    }
    Ok(files)
}

pub fn options() -> ImageLocalizationOptions {
    ImageLocalizationOptions {
        extraction: ExtractionOptions {
            maximum_features: 200,
            ..Default::default()
        },
        matching: MatchOptions::default(),
        solving: PoseSolverOptions {
            ransac_trials: 0,
            ..Default::default()
        },
    }
}

pub struct Archives {
    pub twin: PropertyTwin,
    pub atlas: LocalizationAtlas,
    pub image: RectificationSpec,
    pub twin_bytes: Vec<u8>,
    pub atlas_bytes: Vec<u8>,
}

impl Archives {
    pub fn new() -> Test<Self> {
        Self::with_basis(GeometryBasis::new(1, 1)?)
    }

    pub fn with_basis(basis: GeometryBasis) -> Test<Self> {
        let mut budget = WorkBudget::new(2_000_000_000);
        let twin_bytes = archive_fixture::twin_archive(&[0.0], None)?;
        let twin = import_twin(
            &twin_bytes,
            ImportExpectation {
                package_sha256: ContentDigest::sha256(&twin_bytes).bytes(),
                source_scene_sha256: [1; 32],
                basis,
            },
            ImportLimits::default(),
            &mut budget,
        )?;
        // Identical undistorted LCG texture and landmark construction to the existing
        // recorded_twin_localization_contract raw JPEG differential, not query matches.
        let mut state = 1973_u32;
        let pixels: Vec<_> = (0..96 * 96)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                20 + ((state >> 16) % 180) as u8
            })
            .collect();
        let allowed = vec![1; pixels.len()];
        let image = GrayImage::new(
            ImageIdentity {
                exposure: [1; 32],
                pixels: ContentDigest::sha256(&pixels).bytes(),
                image_domain: [9; 32],
                dimensions: [96, 96],
            },
            &pixels,
            &allowed,
            &mut budget,
        )?;
        let frame = extract_gray(&image, options().extraction, &mut budget)?.frame;
        let mut landmarks = Vec::new();
        let mut bindings = Vec::new();
        for (index, point) in frame.features().iter().enumerate() {
            let depth = 6.0 + (index % 7) as f64 * 0.5;
            let id = index as u64 + 1;
            landmarks.push(AtlasLandmark {
                id,
                physical_group: id,
                feature: 0,
                world: [
                    (point.pixel[0] - 48.0) * depth / 80.0,
                    (point.pixel[1] - 48.0) * depth / 80.0,
                    depth,
                ],
                evidence: [8; 32],
                error: None,
            });
            bindings.push(AtlasBinding {
                landmark: id,
                reference: 1,
                image_feature: point.id,
            });
        }
        let atlas = LocalizationAtlas::new(
            &twin,
            landmarks,
            vec![AtlasReference { id: 1, frame }],
            bindings,
            &mut budget,
        )?;
        let atlas_bytes = encode_atlas(
            &atlas,
            [7; 32],
            &[ReferenceProvenance {
                reference: 1,
                source_record: [6; 32],
                allowed_mask: [5; 32],
            }],
            &mut budget,
        )?;
        let camera = PinholeIntrinsics::new(96, 96, 80.0, 80.0, 48.0, 48.0)?;
        Ok(Self {
            twin,
            atlas,
            twin_bytes,
            atlas_bytes,
            image: RectificationSpec {
                source: camera,
                target: camera,
                distortion: LensDistortion::BrownConrady {
                    radial: [-0.1, 0.001, 0.0001],
                    tangential: [0.001, -0.001],
                },
                maximum_radius: 1.0,
                source_domain: [3; 32],
                calibration: [4; 32],
                range: LumaRange::Full,
            },
        })
    }
}
