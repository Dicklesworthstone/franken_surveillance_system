#![forbid(unsafe_code)]
//! Canonical repair-debt contracts using real pack, ledger and projection storage.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{ContentDigest, ObligationState, TimestampNs};
use fss_ipc::ActiveScrubStatus;
use fss_pack::{
    PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, PackId, PackObjectInput, ScrubFailureKind,
    ScrubFinding, ScrubVerdict,
};
use fss_projection_store::{CombinerError, ProjectionStore};
use fss_reference::agent_orient::projection_bridge::PROJECTION_SUBDIR;

use super::{finding_identity, finding_witness};
use crate::{DaemonError, DaemonRegionTree, SiteManifest, StorageEngine};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-integrity-obligation-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(
    label: &str,
) -> TestResult<(TestDirectory, SiteManifest, DaemonRegionTree, StorageEngine)> {
    let directory = TestDirectory::new(label)?;
    let manifest = SiteManifest::parse_json(
        r#"{
            "schema": "fss.site_manifest.v1",
            "site_id": "site-integrity-tests",
            "ring_cap_bytes": 16777216,
            "retain_hot_ns": 1000000000,
            "soft_watermark_pct": 75,
            "hard_watermark_pct": 95,
            "pack_target_bytes": 1048576,
            "scrub_budget_bytes_per_tick": 1048576,
            "cameras": [{
                "sensor_id": "sensor:integrity",
                "adapter": "synthetic",
                "endpoint": "synthetic://integrity",
                "secret_id": "secret:integrity",
                "priority_tier": "standard",
                "zone_id": "test",
                "dimensions": [32, 32],
                "failure_domains": ["power:integrity"],
                "gop_frames": 1
            }]
        }"#,
    )?;
    let regions =
        DaemonRegionTree::initialize(&manifest, "principal:integrity-test", TimestampNs(0))?;
    let storage = StorageEngine::open(&manifest, Some(directory.path()))?;
    Ok((directory, manifest, regions, storage))
}

fn sealed_raw_pack(storage: &StorageEngine) -> TestResult<(PathBuf, Vec<u8>, ContentDigest)> {
    let payload = [0x5a; 256];
    let locations = storage.pack_store().append_batch(&[PackObjectInput::new(
        PACK_KIND_RAW_PAYLOAD,
        0,
        &payload,
    )])?;
    let pack_id = locations
        .first()
        .ok_or("append returned no location")?
        .pack_id;
    assert!(storage.pack_store().seal_active_pack()?.is_some());
    let path = storage.pack_store().packs_dir().join(pack_id.file_name());
    let original = fs::read(&path)?;
    Ok((path, original, ContentDigest::sha256(&payload)))
}

fn corrupt_payload(path: &Path, original: &[u8]) -> TestResult {
    let mut damaged = original.to_vec();
    damaged[PACK_RECORD_HEADER_LEN + 1] ^= 1;
    fs::write(path, damaged)?;
    Ok(())
}

#[test]
fn finding_identity_ignores_diagnostics_but_binds_site_pack_offset_kind_and_object() -> TestResult {
    let finding = ScrubFinding {
        pack_id: PackId::new(3, 8),
        digest: Some(ContentDigest::sha256(b"source")),
        offset: 52,
        kind: ScrubFailureKind::CrcMismatch,
        detail: "first observation".to_owned(),
    };
    let expected = finding_identity("site:a", &finding)?;
    let mut changed = finding.clone();
    changed.detail = "different filesystem diagnostic on retry".to_owned();
    assert_eq!(finding_identity("site:a", &changed)?, expected);
    assert_ne!(finding_identity("site:b", &finding)?, expected);
    for changed in [
        ScrubFinding {
            pack_id: PackId::new(3, 9),
            ..finding.clone()
        },
        ScrubFinding {
            offset: 53,
            ..finding.clone()
        },
        ScrubFinding {
            kind: ScrubFailureKind::ObjectDigestMismatch,
            ..finding.clone()
        },
        ScrubFinding {
            digest: None,
            ..finding.clone()
        },
        ScrubFinding {
            digest: Some(ContentDigest::sha256(b"other")),
            ..finding.clone()
        },
    ] {
        assert_ne!(finding_identity("site:a", &changed)?, expected);
    }
    Ok(())
}

#[test]
fn failed_scrub_debt_is_durable_deduplicated_and_never_cleared_by_clean_coverage() -> TestResult {
    let (directory, manifest, regions, mut storage) = fixture("durable")?;
    let (path, original, source_digest) = sealed_raw_pack(&storage)?;
    corrupt_payload(&path, &original)?;
    assert!(storage.pack_store().read_verified(&source_digest).is_err());
    let cx = regions.storage_pack_cx();
    let tree = regions.region_tree();
    let first = storage.run_maintenance_tick(cx, tree, TimestampNs(1), true)?;
    let report = first.scrub_report.ok_or("missing failed scrub report")?;
    assert_eq!(report.verdict, ScrubVerdict::Failed);
    assert!(report.requires_obligation);
    assert!(matches!(
        first.scrub_status,
        ActiveScrubStatus::Failed { .. }
    ));
    let mut obligation_ids = BTreeSet::new();
    for finding in &report.findings {
        let (_, obligation_id, _) = finding_identity(&manifest.site_id, finding)?;
        let snapshot = storage.projection().snapshot_latest();
        let pending = snapshot
            .get_obligation(&obligation_id)
            .ok_or("missing obligation")?;
        assert_eq!(pending.state, ObligationState::Pending);
        assert!(
            pending.proof_digest.is_none(),
            "diagnosis is not a repair proof"
        );
        let witness = finding_witness(&manifest.site_id, &report, finding)?;
        assert_eq!(
            storage
                .pack_store()
                .read_verified(&ContentDigest::sha256(&witness))?,
            witness,
            "exact diagnosis must be durable even though its source cannot be read",
        );
        obligation_ids.insert(obligation_id);
    }
    assert!(!obligation_ids.is_empty());
    assert_eq!(
        storage
            .projection()
            .snapshot_latest()
            .orient_summary()
            .open_obligations,
        obligation_ids.len(),
    );
    let committed_sequence = storage.head_snapshot()?.commit_sequence;
    let next_delta_seq = storage.next_delta_seq;
    let repeated = storage.run_maintenance_tick(cx, tree, TimestampNs(2), true)?;
    assert_eq!(
        repeated
            .scrub_report
            .ok_or("missing repeated report")?
            .verdict,
        ScrubVerdict::Failed,
    );
    assert_eq!(storage.head_snapshot()?.commit_sequence, committed_sequence);
    assert_eq!(
        storage.next_delta_seq, next_delta_seq,
        "dedup must not consume sequence IDs"
    );

    // Restoring these synthetic test bytes can make a scan clean. Only a separate
    // explicit resolution can supply the terminal proof of the pending repair debt.
    fs::write(&path, &original)?;
    let clean = storage.run_maintenance_tick(cx, tree, TimestampNs(3), true)?;
    assert_eq!(
        clean.scrub_report.ok_or("missing clean report")?.verdict,
        ScrubVerdict::Clean
    );
    assert_eq!(storage.head_snapshot()?.commit_sequence, committed_sequence);
    assert_eq!(
        storage
            .projection()
            .snapshot_latest()
            .orient_summary()
            .open_obligations,
        obligation_ids.len(),
    );

    storage.shutdown_and_flush()?;
    fs::remove_dir_all(directory.path().join(PROJECTION_SUBDIR))?;
    let mut reopened = StorageEngine::open(&manifest, Some(directory.path()))?;
    let rebuilt = reopened.projection().snapshot_latest();
    for id in &obligation_ids {
        assert_eq!(
            rebuilt
                .get_obligation(id)
                .ok_or("rebuild lost repair obligation")?
                .state,
            ObligationState::Pending,
        );
    }
    // A restarted scrubber sees the same immutable defect, without appending duplicate debt.
    corrupt_payload(&path, &original)?;
    let replayed = reopened.run_maintenance_tick(cx, tree, TimestampNs(4), true)?;
    assert_eq!(
        replayed
            .scrub_report
            .ok_or("missing restarted report")?
            .verdict,
        ScrubVerdict::Failed
    );
    assert_eq!(
        reopened.head_snapshot()?.commit_sequence,
        committed_sequence
    );
    fs::write(path, original)?;
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn missing_pack_failure_persists_debt_before_reclamation_returns_an_error() -> TestResult {
    let (_directory, manifest, regions, mut storage) = fixture("missing")?;
    let (path, _, _) = sealed_raw_pack(&storage)?;
    let pack_id = PackId::parse_file_name(
        path.file_name()
            .ok_or("missing file name")?
            .to_str()
            .ok_or("non-UTF8 pack name")?,
    )
    .ok_or("invalid pack name")?;
    fs::remove_file(path)?;
    // Reclamation cannot read this missing pack. The earlier bounded scrub must still
    // durably record its diagnosis and expose Failed before that maintenance error returns.
    assert!(
        storage
            .run_maintenance_tick(
                regions.storage_pack_cx(),
                regions.region_tree(),
                TimestampNs(1),
                true,
            )
            .is_err()
    );
    let missing = ScrubFinding {
        pack_id,
        digest: None,
        offset: 0,
        kind: ScrubFailureKind::MissingPackFile,
        detail: String::new(),
    };
    let (_, obligation_id, _) = finding_identity(&manifest.site_id, &missing)?;
    let snapshot = storage.projection().snapshot_latest();
    let obligation = snapshot
        .get_obligation(&obligation_id)
        .ok_or("missing repair debt")?;
    assert_eq!(obligation.state, ObligationState::Pending);
    assert!(obligation.proof_digest.is_none());
    assert!(matches!(
        storage.head_snapshot()?.scrub_status,
        ActiveScrubStatus::Failed { .. },
    ));
    Ok(())
}

#[test]
fn a_heavily_corrupt_pass_publishes_all_findings_in_bounded_canonical_batches() -> TestResult {
    let (_directory, manifest, regions, mut storage) = fixture("many-findings")?;
    // A payload-byte change produces both CRC and digest findings. This exceeds the
    // combiner's 4096-object limit if all findings are put in one two-object proposal.
    let payloads: Vec<_> = (0_u64..1050).map(u64::to_be_bytes).collect();
    let inputs: Vec<_> = payloads
        .iter()
        .map(|payload| PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, payload))
        .collect();
    let locations = storage.pack_store().append_batch(&inputs)?;
    assert!(storage.pack_store().seal_active_pack()?.is_some());
    let mut offsets = BTreeMap::<PackId, Vec<u64>>::new();
    for location in locations {
        offsets
            .entry(location.pack_id)
            .or_default()
            .push(location.offset);
    }
    assert_eq!(offsets.len(), 1, "fixture must fit all records in one pack");
    for (pack_id, offsets) in offsets {
        let path = storage.pack_store().packs_dir().join(pack_id.file_name());
        let mut bytes = fs::read(&path)?;
        for offset in offsets {
            let offset = usize::try_from(offset)?;
            bytes[offset + PACK_RECORD_HEADER_LEN] ^= 1;
        }
        fs::write(path, bytes)?;
    }

    let before = storage.head_snapshot()?.commit_sequence;
    let tick = storage.run_maintenance_tick(
        regions.storage_pack_cx(),
        regions.region_tree(),
        TimestampNs(1),
        true,
    )?;
    let report = tick.scrub_report.ok_or("missing corrupt report")?;
    assert_eq!(report.verdict, ScrubVerdict::Failed);
    assert!(
        report.findings.len() * 2 > fss_projection_store::DEFAULT_MAX_OBJECTS_PER_BATCH,
        "fixture did not exercise the previous proposal capacity failure",
    );
    let snapshot = storage.projection().snapshot_latest();
    let mut ids = BTreeSet::new();
    for finding in &report.findings {
        let (_, id, _) = finding_identity(&manifest.site_id, finding)?;
        assert_eq!(
            snapshot
                .get_obligation(&id)
                .ok_or("finding omitted from canonical debt")?
                .state,
            ObligationState::Pending,
        );
        ids.insert(id);
    }
    assert_eq!(snapshot.orient_summary().open_obligations, ids.len());
    assert!(
        storage.head_snapshot()?.commit_sequence > before + 1,
        "many diagnoses must be split into bounded commits",
    );
    Ok(())
}

#[test]
fn obligation_publication_failure_propagates_and_replaces_an_old_completed_ipc_status() -> TestResult
{
    let (_directory, _manifest, regions, mut storage) = fixture("publication-failure")?;
    let (path, original, _) = sealed_raw_pack(&storage)?;
    let cx = regions.storage_pack_cx();
    let tree = regions.region_tree();
    let clean = storage.run_maintenance_tick(cx, tree, TimestampNs(1), true)?;
    assert!(matches!(
        clean.scrub_status,
        ActiveScrubStatus::Completed { .. }
    ));
    let before = storage.head_snapshot()?.commit_sequence;
    corrupt_payload(&path, &original)?;
    // A deterministic admission failure exercises the actual maintenance propagation path.
    let _ = storage.combiner.shutdown()?;
    assert!(matches!(
        storage.run_maintenance_tick(cx, tree, TimestampNs(2), true),
        Err(DaemonError::Combiner(CombinerError::Shutdown)),
    ));
    assert_eq!(storage.head_snapshot()?.commit_sequence, before);
    assert!(matches!(
        storage.head_snapshot()?.scrub_status,
        ActiveScrubStatus::Failed { .. },
    ));
    assert_eq!(
        storage
            .projection()
            .snapshot_latest()
            .orient_summary()
            .open_obligations,
        0
    );
    Ok(())
}
