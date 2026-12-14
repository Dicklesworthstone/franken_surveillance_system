#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{ContentDigest, SensorId, StreamId, TimestampNs};
use fss_pack::{MediaCodec, PackObjectInput};
use fss_projection_store::ProjectionStore;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

use super::*;
use crate::manifest::SiteManifest;
use crate::perception::{PerceptionConfig, PerceptionEngine};
use crate::regions::DaemonRegionTree;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-observer-source-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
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

fn fixture() -> TestResult<(
    TestDirectory,
    SiteManifest,
    DaemonRegionTree,
    StorageEngine,
    BTreeMap<SensorId, MaskBinding>,
)> {
    let directory = TestDirectory::new()?;
    let manifest = SiteManifest::parse_json(
        r#"{
            "schema": "fss.site_manifest.v1", "site_id": "site-observer-source",
            "ring_cap_bytes": 1048576, "retain_hot_ns": 1000,
            "soft_watermark_pct": 75, "hard_watermark_pct": 95,
            "pack_target_bytes": 65536, "scrub_budget_bytes_per_tick": 1048576,
            "cameras": [{
                "sensor_id": "sensor:observer", "adapter": "synthetic",
                "endpoint": "synthetic://observer", "zone_id": "yard",
                "dimensions": [32, 32], "failure_domains": ["power:observer"],
                "gop_frames": 4
            }]
        }"#,
    )?;
    let regions =
        DaemonRegionTree::initialize(&manifest, "principal:observer-source", TimestampNs(0))?;
    let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
    let sensor = SensorId::parse("sensor:observer")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 32]])?;
    storage.pack_store.append_batch(&[PackObjectInput::with_digest(
        PACK_KIND_METADATA, 0, &policy.to_bytes(), policy.digest(),
    )])?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    let bindings = storage.resolve_privacy_bindings(
        &[sensor], &PackReadBudget::new(1024 * 1024),
        regions.storage_pack_cx(), regions.region_tree(),
    )?;
    Ok((directory, manifest, regions, storage, bindings))
}

fn frame(sequence: u64) -> TestResult<CameraFrame> {
    // Identical bytes must not let a previous frame substitute for this exact sequence.
    let encoded_payload = b"repeated original encoded observer fixture".to_vec();
    Ok(CameraFrame {
        sensor_id: SensorId::parse("sensor:observer")?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:observer:g1")?,
        sequence,
        media_pts_ns: i128::from(sequence) * 100_000_000,
        host_receive_ns: i128::from(sequence) * 100_000_000,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: sequence == 1,
        discontinuity_before: false,
        dimensions: [32, 32],
        source_digest: ContentDigest::sha256(&encoded_payload),
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels: vec![80; 32 * 32] },
        zone_id: "yard".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

fn privacy(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    manifest: &SiteManifest,
    bindings: &BTreeMap<SensorId, MaskBinding>,
    frame: &CameraFrame,
    retain: bool,
) -> TestResult<PerceptionPrivacyReceipt> {
    let mut engine = PerceptionEngine::new(manifest, PerceptionConfig::default())?;
    engine.synchronize_privacy(bindings)?;
    let outcome = engine
        .probe_frames(&[Arc::new(frame.clone())])?
        .ok_or("privacy epoch missing")?;
    let receipt = outcome.privacy_receipts.first().ok_or("privacy proof missing")?.clone();
    if retain {
        storage.retain_perception_privacy_objects(
            &outcome.retained_privacy_objects()?, bindings,
            regions.storage_pack_cx(), regions.region_tree(),
        )?;
    }
    Ok(receipt)
}

fn admit(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    frame: &CameraFrame,
    receipt: &PerceptionPrivacyReceipt,
    bindings: &BTreeMap<SensorId, MaskBinding>,
    budget: &PackReadBudget,
) -> Result<bool, DaemonError> {
    storage.observer_source_is_retained(
        frame,
        CameraAdapterKind::Synthetic,
        receipt,
        bindings.get(&frame.sensor_id).ok_or(PrivacyMaskError::InvalidRecord)?,
        budget,
        &mut ReceiptProofBudget::default(),
        regions.storage_pack_cx(),
        regions.region_tree(),
    )
}

fn custody(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    frame: &CameraFrame,
    receipt: &PerceptionPrivacyReceipt,
    bindings: &BTreeMap<SensorId, MaskBinding>,
) -> TestResult<SourceCustodyToken> {
    storage.observer_source_custody(
        frame, CameraAdapterKind::Synthetic, receipt,
        bindings.get(&frame.sensor_id).ok_or("policy binding missing")?,
        &PackReadBudget::new(64 * 1024 * 1024),
        &mut ReceiptProofBudget::default(),
        regions.storage_pack_cx(), regions.region_tree(),
    )?.ok_or_else(|| "exact committed source custody missing".into())
}

fn ingest(storage: &mut StorageEngine, regions: &DaemonRegionTree, frame: &CameraFrame)
-> TestResult {
    let _ = storage.ingest_frame(
        Arc::new(frame.clone()), CameraAdapterKind::Synthetic, 4,
        regions.storage_ledger_cx(), regions.region_tree(),
    )?;
    Ok(())
}

fn flush(storage: &mut StorageEngine, regions: &DaemonRegionTree, frame: &CameraFrame)
-> TestResult {
    let _ = storage.flush_camera_gop(
        &frame.sensor_id, CameraAdapterKind::Synthetic,
        regions.storage_ledger_cx(), regions.region_tree(),
    )?;
    Ok(())
}

#[test]
fn only_the_exact_committed_source_admits_and_unfinished_gops_are_not_forced() -> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    let before = storage.projection.head_anchor();
    let budget = PackReadBudget::new(64 * 1024 * 1024);
    assert!(!admit(&storage, &regions, &original, &receipt, &bindings, &budget)?);
    assert_eq!(storage.projection.head_anchor(), before);
    flush(&mut storage, &regions, &original)?;
    let committed = storage.projection.head_anchor();
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &budget)?);
    assert_eq!(storage.projection.head_anchor(), committed);

    let pending = frame(2)?;
    assert_eq!(pending.source_digest, original.source_digest);
    let pending_receipt = privacy(&storage, &regions, &manifest, &bindings, &pending, true)?;
    ingest(&mut storage, &regions, &pending)?;
    assert!(!admit(&storage, &regions, &pending, &pending_receipt, &bindings, &budget)?);
    assert_eq!(storage.projection.head_anchor(), committed);
    Ok(())
}

#[test]
fn privacy_proof_binding_and_current_generation_are_required() -> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let head = storage.projection.head_anchor();
    let mut forged = receipt.clone();
    forged.frame_sequence += 1;
    let budget = PackReadBudget::new(64 * 1024 * 1024);
    assert!(admit(&storage, &regions, &original, &forged, &bindings, &budget).is_err());
    assert!(
        storage.observer_source_is_retained(
            &original, CameraAdapterKind::Synthetic, &receipt, &MaskBinding::NoPolicy,
            &budget, &mut ReceiptProofBudget::default(),
            regions.storage_pack_cx(), regions.region_tree(),
        ).is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);

    let before_policy = custody(&storage, &regions, &original, &receipt, &bindings)?;
    assert!(before_policy.is_current());
    storage.declare_privacy_policy_for_test(
        &regions, &original.sensor_id, receipt.policy_digest,
    )?;
    assert!(!before_policy.is_current(), "canonical privacy change revokes queued work");
    let advanced = storage.projection.head_anchor();
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &budget).is_err());
    assert_eq!(storage.projection.head_anchor(), advanced);
    Ok(())
}

#[test]
fn missing_receipt_and_exhausted_shared_pack_allowance_refuse_without_writes() -> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, false)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let head = storage.projection.head_anchor();
    assert!(
        admit(
            &storage, &regions, &original, &receipt, &bindings,
            &PackReadBudget::new(64 * 1024 * 1024),
        ).is_err()
    );
    storage.retain_perception_privacy_objects(
        &[(receipt.receipt_digest, receipt.to_bytes()?)], &bindings,
        regions.storage_pack_cx(), regions.region_tree(),
    )?;
    let calibration = PackReadBudget::new(64 * 1024 * 1024);
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &calibration)?);
    let exact = PackReadBudget::new(calibration.used_bytes());
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &exact)?);
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &exact).is_err());
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn retired_source_never_reenters_observer_input_and_cancellation_does_not_read() -> TestResult {
    let (_directory, manifest, mut regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let observed = storage.verify_snapshot_source(
        &original, CameraAdapterKind::Synthetic,
        regions.storage_pack_cx(), regions.region_tree(),
    )?.ok_or("committed source missing")?;
    let before_delete = custody(&storage, &regions, &original, &receipt, &bindings)?;
    storage.pack_store.tombstone_root(
        &observed.source.root_id, ContentDigest::sha256(b"observer source retirement"),
    )?;
    assert!(!before_delete.is_current(), "raw PackStore deletion also revokes an issued token");
    let head = storage.projection.head_anchor();
    assert!(!admit(
        &storage, &regions, &original, &receipt, &bindings,
        &PackReadBudget::new(64 * 1024 * 1024),
    )?);
    assert_eq!(storage.projection.head_anchor(), head);
    regions.request_shutdown(TimestampNs(3))?;
    let cancelled = PackReadBudget::new(64 * 1024 * 1024);
    assert!(admit(&storage, &regions, &original, &receipt, &bindings, &cancelled).is_err());
    assert_eq!(cancelled.used_bytes(), 0);
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn historical_source_proofs_share_the_tick_allowance_and_failed_scans_cannot_refill()
-> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    storage.commit_coverage_and_liveness(
        &original.sensor_id,
        &original.zone_id,
        fss_projection_store::CoverageStatus::Covered,
        fss_projection_store::SensorLivenessStatus::Online,
        0,
        TimestampNs(original.host_receive_ns),
        TimestampNs(original.host_receive_ns),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let head = storage.projection.head_anchor();
    let binding = bindings.get(&original.sensor_id).ok_or("policy binding missing")?;
    let budget = PackReadBudget::new(64 * 1024 * 1024);
    let mut history = ReceiptProofBudget::default();
    let before = history.max_bytes;
    assert!(storage.observer_source_is_retained(
        &original, CameraAdapterKind::Synthetic, &receipt, binding, &budget,
        &mut history, regions.storage_pack_cx(), regions.region_tree(),
    )?);
    assert!(history.max_bytes < before, "a historical proof must charge the shared allowance");

    history.max_records = 0;
    assert!(storage.observer_source_is_retained(
        &original, CameraAdapterKind::Synthetic, &receipt, binding, &budget,
        &mut history, regions.storage_pack_cx(), regions.region_tree(),
    ).is_err());
    assert_eq!(history.max_epochs, 0);
    assert_eq!(history.max_records, 0);
    assert_eq!(history.max_bytes, 0);
    assert!(storage.observer_source_is_retained(
        &original, CameraAdapterKind::Synthetic, &receipt, binding, &budget,
        &mut history, regions.storage_pack_cx(), regions.region_tree(),
    ).is_err());
    assert_eq!(storage.projection.head_anchor(), head);
    Ok(())
}

#[test]
fn source_token_is_bound_to_exact_frame_and_privacy_generation() -> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let token = custody(&storage, &regions, &original, &receipt, &bindings)?;
    let binding = bindings.get(&original.sensor_id).ok_or("policy binding missing")?;
    assert!(token.matches_source(&original, binding));
    assert!(!token.matches_source(&frame(2)?, binding), "same digest cannot replace sequence");
    let mut changed = original.clone();
    changed.stream_generation += 1;
    assert!(!token.matches_source(&changed, binding));
    changed = original.clone();
    changed.host_receive_ns += 1;
    assert!(!token.matches_source(&changed, binding), "custody time cannot be relabeled");
    assert!(!token.matches_source(&original, &MaskBinding::NoPolicy));
    let mut changed_binding = binding.clone();
    if let MaskBinding::Policy(policy) = &mut changed_binding {
        policy.generation += 1;
    }
    assert!(!token.matches_source(&original, &changed_binding));
    Ok(())
}

#[test]
fn canonical_retirement_revokes_before_physical_deletion_without_pinning_source() -> TestResult {
    let (directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let token = custody(&storage, &regions, &original, &receipt, &bindings)?;
    let source = storage.verify_snapshot_source(
        &original, CameraAdapterKind::Synthetic,
        regions.storage_pack_cx(), regions.region_tree(),
    )?.ok_or("committed source missing")?;
    let batch = match fss_pack::plan_retention(
        &storage.retention_config,
        &storage.retention_plan_candidates_for_eviction()?,
        TimestampNs(1_000_000_000),
    )? {
        fss_pack::RetentionPlanOutcome::Evict(batch) => batch,
        fss_pack::RetentionPlanOutcome::QuotaPinned { partial_eviction: Some(batch), .. } => batch,
        _ => return Err("source token unexpectedly prevented source retirement".into()),
    };
    {
        let gate = Arc::clone(&storage.retention_gate);
        let _guard = gate.lock().map_err(|_| "retention gate poisoned")?;
        storage.commit_retention_deletions(
            &batch, regions.storage_ledger_cx(), regions.region_tree(),
        )?;
    }
    assert!(!token.is_current());
    assert!(storage.pack_store.object_tombstone(&source.source.media_chunk_digest)?.is_none(),
        "canonical invalidation precedes physical deletion");
    assert!(!admit(
        &storage, &regions, &original, &receipt, &bindings,
        &PackReadBudget::new(64 * 1024 * 1024),
    )?);
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert!(!token.is_current(), "reopen never revives an old owner's token");
    assert!(reopened.pack_store.object_tombstone(&source.source.media_chunk_digest)?.is_some());
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn unrelated_canonical_progress_preserves_a_verified_token() -> TestResult {
    let (_directory, manifest, regions, mut storage, bindings) = fixture()?;
    let original = frame(1)?;
    let receipt = privacy(&storage, &regions, &manifest, &bindings, &original, true)?;
    ingest(&mut storage, &regions, &original)?;
    flush(&mut storage, &regions, &original)?;
    let token = custody(&storage, &regions, &original, &receipt, &bindings)?;
    storage.commit_coverage_and_liveness(
        &original.sensor_id, &original.zone_id,
        fss_projection_store::CoverageStatus::Covered,
        fss_projection_store::SensorLivenessStatus::Online,
        0, TimestampNs(original.host_receive_ns), TimestampNs(original.host_receive_ns),
        regions.storage_ledger_cx(), regions.region_tree(),
    )?;
    assert!(token.is_current());
    storage.run_maintenance_tick(
        regions.storage_ledger_cx(), regions.region_tree(), TimestampNs(0), false,
    )?;
    assert!(token.is_current(), "maintenance without deletion must not starve observer work");
    storage.shutdown_and_flush()?;
    assert!(!token.is_current());
    Ok(())
}
