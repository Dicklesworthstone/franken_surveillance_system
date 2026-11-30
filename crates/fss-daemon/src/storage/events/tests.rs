#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    DecisionPath, EventEvidence, EventId, EventKind, EvidenceClass, EvidenceEdgeRelation,
    ProbabilityInterval,
};
use fss_pack::PACK_RECORD_HEADER_LEN;

use super::*;
use crate::regions::DaemonRegionTree;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-event-lineage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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
        "schema": "fss.site_manifest.v1", "site_id": "site-event-lineage",
        "ring_cap_bytes": 1048576, "retain_hot_ns": 1000,
        "soft_watermark_pct": 75, "hard_watermark_pct": 95,
        "pack_target_bytes": 65536, "scrub_budget_bytes_per_tick": 1048576,
        "cameras": [{
            "sensor_id": "sensor:event", "adapter": "synthetic",
            "endpoint": "synthetic://event", "secret_id": "secret:event:a",
            "priority_tier": "standard", "zone_id": "yard", "dimensions": [32, 32],
            "failure_domains": ["power:a"], "gop_frames": 4
        }]
    }"#,
    )
}

fn genesis() -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:continuing-test")?,
        revision: 1,
        supersedes: None,
        state: EventState::Indeterminate,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(1), TimestampNs(1))?,
        uncertainty_reason: Some("independent support unavailable".to_owned()),
        zone_ids: vec!["yard".to_owned()],
        track_ids: vec!["sensor:event:1".to_owned()],
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence: vec![EventEvidence {
            digest: ContentDigest::sha256(b"held fusion decision"),
            class: EvidenceClass::Derived,
            failure_domain: "fusion:held".to_owned(),
            supports: false,
            relation: EvidenceEdgeRelation::DerivedFrom,
            capsule_digest: None,
            identity_digest: None,
        }],
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"event-test-policy"),
            fingerprint: ContentDigest::sha256(b"event-test-hold"),
            abstained: true,
            abstention_reason: Some("uncalibrated".to_owned()),
        },
    })
}

fn successor(prior: &EventHypothesis) -> EventHypothesis {
    let mut next = prior.clone();
    next.revision += 1;
    next.supersedes = Some(prior.revision_digest());
    next.interval = CaptureInterval {
        earliest: TimestampNs(next.revision as i128),
        latest: TimestampNs(next.revision as i128),
    };
    next.evidence[0].digest =
        ContentDigest::sha256(format!("held look {}", next.revision).as_bytes());
    next
}

fn commit(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
) -> Result<StorageCommitReceipt, DaemonError> {
    storage.commit_event_hypothesis(
        event,
        vec![SensorId::parse("sensor:event")?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )
}

#[test]
fn immutable_event_retries_return_original_receipts_across_reopen() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:event-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = genesis()?;
    let first_receipt = commit(&mut storage, &regions, &first)?;
    let second = successor(&first);
    let second_receipt = commit(&mut storage, &regions, &second)?;
    let head = storage.projection.head_anchor();
    for (event, receipt) in [(&first, &first_receipt), (&second, &second_receipt)] {
        let replay = commit(&mut storage, &regions, event)?;
        assert_eq!(replay.commit_sequence, receipt.commit_sequence);
        assert_eq!(replay.batch_id, receipt.batch_id);
        assert_eq!(replay.batch_digest, receipt.batch_digest);
        assert_eq!(replay.authority_root, receipt.authority_root);
        assert_eq!(replay.history_root, receipt.history_root);
        assert_eq!(replay.fsyncs_executed, 0);
        assert_eq!(storage.projection.head_anchor(), head);
    }
    drop(storage);
    let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
    assert_eq!(
        commit(&mut reopened, &regions, &first)?.commit_sequence,
        first_receipt.commit_sequence
    );
    assert_eq!(
        commit(&mut reopened, &regions, &second)?.commit_sequence,
        second_receipt.commit_sequence
    );
    assert_eq!(reopened.projection.head_anchor(), head);
    let third = successor(&second);
    commit(&mut reopened, &regions, &third)?;
    let snapshot = reopened.projection.try_snapshot_latest()?;
    assert_eq!(
        snapshot
            .get_event(&first.event_id)
            .ok_or("missing head")?
            .revision,
        3
    );
    assert_eq!(
        snapshot
            .get_event_revision(&first.event_id, 1)
            .ok_or("missing immutable genesis")?
            .event_root,
        first.revision_digest()
    );
    Ok(())
}

#[test]
fn orphans_conflicts_skipped_links_and_terminal_reopens_never_publish() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:event-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let first = genesis()?;
    let second = successor(&first);
    let initial = storage.projection.head_anchor();
    assert!(commit(&mut storage, &regions, &second).is_err());
    assert_eq!(storage.projection.head_anchor(), initial);
    commit(&mut storage, &regions, &first)?;
    let committed = storage.projection.head_anchor();
    let mut conflicting = first.clone();
    conflicting.uncertainty_reason = Some("rewritten immutable genesis".to_owned());
    let mut wrong_link = second.clone();
    wrong_link.supersedes = Some(ContentDigest::sha256(b"foreign predecessor"));
    let skipped = successor(&second);
    for invalid in [&conflicting, &wrong_link, &skipped] {
        assert!(commit(&mut storage, &regions, invalid).is_err());
        assert_eq!(storage.projection.head_anchor(), committed);
    }
    assert!(
        storage
            .commit_event_hypothesis(
                &first,
                Vec::new(),
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )
            .is_err(),
        "retry may not rewrite the sensor binding"
    );
    assert_eq!(storage.projection.head_anchor(), committed);
    commit(&mut storage, &regions, &second)?;
    let mut rejected = successor(&second);
    rejected.state = EventState::Rejected;
    commit(&mut storage, &regions, &rejected)?;
    let terminal_head = storage.projection.head_anchor();
    let mut resumed = successor(&rejected);
    resumed.state = EventState::Indeterminate;
    assert!(commit(&mut storage, &regions, &resumed).is_err());
    assert_eq!(storage.projection.head_anchor(), terminal_head);
    Ok(())
}

#[test]
fn event_history_corruption_refuses_retry_and_successor_without_writes() -> TestResult {
    for corrupt_projection in [false, true] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:event-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let first = genesis()?;
        commit(&mut storage, &regions, &first)?;
        let second = successor(&first);
        commit(&mut storage, &regions, &second)?;
        let snapshot = storage.projection.try_snapshot_latest()?;
        let row = snapshot
            .get_event_revision(&first.event_id, 1)
            .ok_or("missing row")?;
        let digest = if corrupt_projection {
            row.revision_digest
        } else {
            row.event_root
        };
        let location = storage
            .pack_store
            .lookup(&digest)?
            .ok_or("missing event object")?;
        let path = storage
            .pack_store
            .packs_dir()
            .join(location.pack_id.file_name());
        let head = snapshot.anchor();
        drop(snapshot);
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(
            location.offset + PACK_RECORD_HEADER_LEN as u64,
        ))?;
        file.write_all(&[0xff])?;
        file.sync_all()?;
        assert!(commit(&mut storage, &regions, &first).is_err());
        assert!(commit(&mut storage, &regions, &successor(&second)).is_err());
        assert_eq!(storage.projection.head_anchor(), head);
    }
    Ok(())
}

#[test]
fn event_publication_preserves_open_tamper_across_held_revisions() -> TestResult {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions = DaemonRegionTree::initialize(&config, "principal:event-test", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let mut first = genesis()?;
    first.evidence.push(EventEvidence {
        digest: ContentDigest::sha256(b"sensor cover witnessed"),
        class: EvidenceClass::Derived,
        failure_domain: "power:a".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::SensorTamper,
        capsule_digest: None,
        identity_digest: Some(ContentDigest::sha256(b"sensor:event")),
    });
    commit(&mut storage, &regions, &first)?;
    let second = successor(&first);
    commit(&mut storage, &regions, &second)?;
    assert!(
        storage
            .projection
            .try_snapshot_latest()?
            .get_event(&first.event_id)
            .ok_or("missing held event")?
            .tamper_open
    );
    assert!(commit(&mut storage, &regions, &first)?.commit_sequence > 0);
    Ok(())
}
