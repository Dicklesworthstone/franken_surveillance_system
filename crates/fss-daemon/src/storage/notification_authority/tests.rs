#![forbid(unsafe_code)]
//! Real native ledger, GOP custody, event pins and authority invalidation regressions.

mod invalidation;

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BudgetVector, CaptureInterval, EventEvidence, EventKind, EvidenceClass, EvidenceEdgeRelation,
    OperationId, ProbabilityInterval, RegionId, RegionKind, RootAuthoritySpec, StreamId,
    TimestampNs,
};
use fss_pack::{MediaCodec, PACK_RECORD_HEADER_LEN};
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::policy::policy_decision_path;

use super::*;
use crate::{CameraAdapterKind, CameraFrame, DaemonRegionTree, SiteManifest};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(crate) struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-native-notification-{}-{}",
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

/// Shared production-storage fixture for the real TLS delivery contract tests.
pub(crate) struct NativeAlertFixture {
    pub(crate) storage: StorageEngine,
    pub(crate) event: EventHypothesis,
    pub(crate) regions: DaemonRegionTree,
    pub(crate) cx: AuthorityCx,
    pub(crate) tree: RegionTree,
    pub(crate) manifest: SiteManifest,
    directory: TestDirectory,
}

impl NativeAlertFixture {
    pub(crate) fn new() -> TestResult<Self> {
        let directory = TestDirectory::new()?;
        let manifest = SiteManifest::parse_json(
            r#"{
            "schema":"fss.site_manifest.v1", "site_id":"site-native-notification",
            "ring_cap_bytes":1048576, "retain_hot_ns":1000000,
            "soft_watermark_pct":75, "hard_watermark_pct":95,
            "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
            "cameras":[
                {"sensor_id":"sensor:alert-a","adapter":"synthetic","endpoint":"synthetic://alert-a","zone_id":"yard","dimensions":[32,32],"failure_domains":["power:a"],"gop_frames":1},
                {"sensor_id":"sensor:alert-b","adapter":"synthetic","endpoint":"synthetic://alert-b","zone_id":"yard","dimensions":[32,32],"failure_domains":["power:b"],"gop_frames":1}
            ]
        }"#,
        )?;
        let regions =
            DaemonRegionTree::initialize(&manifest, "principal:native-alert-test", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&manifest, Some(&directory.0))?;
        let mut evidence = Vec::new();
        for (index, name) in ["sensor:alert-a", "sensor:alert-b"].into_iter().enumerate() {
            let sensor = SensorId::parse(name)?;
            let pixels = vec![index as u8 + 1; 32 * 32];
            let mut encoded_payload = b"FSSA".to_vec();
            encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
            encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
            encoded_payload.extend_from_slice(&pixels);
            let source_digest = ContentDigest::sha256(&encoded_payload);
            let frame = CameraFrame {
                sensor_id: sensor.clone(),
                stream_generation: 1,
                stream_id: StreamId::parse(format!("stream:alert-{index}:g1"))?,
                sequence: 1,
                media_pts_ns: 10 + index as i128,
                host_receive_ns: 10 + index as i128,
                rtt_jitter_ns: 0,
                node_clock_uncertainty_ns: 0,
                codec: MediaCodec::H264,
                is_keyframe: true,
                discontinuity_before: false,
                dimensions: [32, 32],
                encoded_payload,
                pixels: FramePixelInput::Luma { pixels },
                source_digest,
                zone_id: "yard".to_owned(),
                synthetic_detections: Vec::new(),
            };
            storage
                .ingest_frame(
                    Arc::new(frame),
                    CameraAdapterKind::Synthetic,
                    1,
                    regions.storage_ledger_cx(),
                    regions.region_tree(),
                )?
                .ok_or("native fixture GOP did not publish")?;
            storage.commit_coverage_and_liveness(
                &sensor,
                "yard",
                CoverageStatus::Covered,
                SensorLivenessStatus::Online,
                0,
                TimestampNs(10),
                TimestampNs(11),
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            evidence.push(EventEvidence {
                digest: ContentDigest::sha256(format!("native observation {name}").as_bytes()),
                class: EvidenceClass::Derived,
                failure_domain: format!("power:{}", if index == 0 { "a" } else { "b" }),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: Some(source_digest),
                identity_digest: Some(ContentDigest::sha256(name.as_bytes())),
            });
        }
        let event_id = EventId::parse("event:native-alert")?;
        let event = EventHypothesis {
            schema: EventHypothesis::SCHEMA.to_owned(),
            event_id: event_id.clone(),
            revision: 1,
            supersedes: None,
            state: EventState::Corroborated,
            kind: EventKind::UnknownPresence,
            interval: CaptureInterval::new(TimestampNs(10), TimestampNs(11))?,
            uncertainty_reason: None,
            zone_ids: vec!["yard".to_owned()],
            track_ids: Vec::new(),
            probability: ProbabilityInterval::new(0.0, 1.0)?,
            decision_path: policy_decision_path(
                &event_id,
                &evidence,
                EventState::Corroborated,
                ReferencePolicyAction::PrepareAlert,
            ),
            evidence,
            model_receipts: Vec::new(),
        };
        storage.commit_event_hypothesis(
            &event,
            sensors()?,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let (cx, tree) = authority(&[
            RuntimeGrant::AlertPrepare,
            RuntimeGrant::AlertCommit,
            RuntimeGrant::ReadMedia,
            RuntimeGrant::ObserveStatus,
            RuntimeGrant::AdapterNet,
            RuntimeGrant::AdapterAuth,
            RuntimeGrant::AgentPlanPrepare,
            RuntimeGrant::AgentPlanCommit,
            RuntimeGrant::LedgerAppend,
            RuntimeGrant::ObjectStage,
            RuntimeGrant::ObjectPublish,
        ])?;
        Ok(Self {
            storage,
            event,
            regions,
            cx,
            tree,
            manifest,
            directory,
        })
    }

    pub(crate) fn proof(&self) -> Result<NativeNotificationAuthority, DaemonError> {
        self.storage
            .notification_authority(&self.event.event_id, &self.cx, &self.tree)
    }

    pub(crate) fn root(&self) -> &Path {
        &self.directory.0
    }
}

fn sensors() -> Result<Vec<SensorId>, DaemonError> {
    Ok(vec![
        SensorId::parse("sensor:alert-a")?,
        SensorId::parse("sensor:alert-b")?,
    ])
}

fn authority(grants: &[RuntimeGrant]) -> TestResult<(AuthorityCx, RegionTree)> {
    let budget = BudgetVector::builder()
        .bytes(1_u64 << 32)
        .storage_operations(10_000)
        .cpu_millis(100_000)
        .build()?;
    Ok(AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:native-alert".to_owned(),
            operation_id: OperationId::parse("op:native-alert-test")?,
            principal: "principal:native-alert-test".to_owned(),
            capabilities: grants
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            deadline: None,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:site-local".to_owned(),
            retention_scope: "retention:site-ring".to_owned(),
            anchor_universe: ContentDigest::sha256(b"native alert test authority"),
            generation: 1,
        },
        RegionId::new("region:native-alert")?,
        RegionKind::Process,
        budget,
        TimestampNs(0),
    )?)
}

#[test]
fn native_proof_binds_real_source_closure_and_rechecks_before_action() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    assert_eq!(proof.event_digest(), fixture.event.revision_digest());
    assert_eq!(proof.sensor_ids(), sensors()?);
    assert_eq!(proof.source_digests().len(), 2);
    assert_eq!(proof.principal_id(), "principal:native-alert-test");
    assert_eq!(
        proof.contract_basis_digest(),
        reference_contract_basis().basis_digest()
    );
    let value: Result<_, DaemonError> = fixture.storage.with_notification_authority(
        &proof,
        &fixture.cx,
        &fixture.tree,
        |observed| {
            assert_eq!(observed, &proof);
            Ok(7)
        },
    );
    assert_eq!(value?, 7);
    assert_eq!(fixture.storage.projection.head_anchor(), proof.head());
    Ok(())
}

#[test]
fn clean_recorder_stop_and_reopen_preserve_historical_positive_authority() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    for sensor in sensors()? {
        fixture.storage.commit_recorder_boundary(
            &sensor,
            "yard",
            SensorLivenessStatus::Offline,
            0,
            CaptureInterval::point(TimestampNs(20)),
            Some(TimestampNs(11)),
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        )?;
    }
    let stopped = fixture.proof()?;
    fixture.storage.shutdown_and_flush()?;
    fixture.storage = StorageEngine::open_for_event_hold_management(
        &fixture.manifest,
        Some(&fixture.directory.0),
    )?;
    assert_eq!(fixture.proof()?, stopped);
    Ok(())
}

#[test]
fn head_change_or_terminal_successor_never_enters_effect_closure() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let original = fixture.proof()?;
    fixture.storage.commit_coverage_and_liveness(
        &sensors()?[0],
        "yard",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(30),
        TimestampNs(31),
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    let mut entered = false;
    let refused: Result<(), DaemonError> =
        fixture
            .storage
            .with_notification_authority(&original, &fixture.cx, &fixture.tree, |_| {
                entered = true;
                Ok(())
            });
    assert!(refused.is_err());
    assert!(!entered);
    fixture.event.supersedes = Some(fixture.event.revision_digest());
    fixture.event.revision += 1;
    fixture.event.state = EventState::Rejected;
    fixture.event.decision_path = policy_decision_path(
        &fixture.event.event_id,
        &fixture.event.evidence,
        fixture.event.state,
        ReferencePolicyAction::Hold,
    );
    fixture.storage.commit_event_hypothesis(
        &fixture.event,
        sensors()?,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert!(fixture.proof().is_err());
    Ok(())
}

#[test]
fn scoped_grants_owner_binding_and_cancellation_precede_action() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    let (prepare, prepare_tree) =
        authority(&[RuntimeGrant::AlertPrepare, RuntimeGrant::ReadMedia])?;
    assert_eq!(
        fixture
            .storage
            .notification_authority(&fixture.event.event_id, &prepare, &prepare_tree)?,
        proof
    );
    let refused: Result<(), DaemonError> =
        fixture
            .storage
            .with_notification_authority(&proof, &prepare, &prepare_tree, |_| Ok(()));
    assert!(matches!(refused, Err(DaemonError::Authority(_))));
    let (mut scoped, scoped_tree) =
        authority(&[RuntimeGrant::AlertPrepare, RuntimeGrant::ReadMedia])?;
    scoped.narrow_grants(scoped.grants().clone().with_scope(
        RuntimeGrant::AlertPrepare,
        BTreeSet::from(["event:another".to_owned()]),
    ))?;
    assert!(
        fixture
            .storage
            .notification_authority(&fixture.event.event_id, &scoped, &scoped_tree)
            .is_err()
    );
    assert!(
        fixture
            .storage
            .notification_authority(&fixture.event.event_id, &prepare, &scoped_tree)
            .is_err()
    );
    let (cancelled, mut cancelled_tree) =
        authority(&[RuntimeGrant::AlertPrepare, RuntimeGrant::ReadMedia])?;
    cancelled.request_cancellation(&mut cancelled_tree, TimestampNs(20))?;
    assert!(
        fixture
            .storage
            .notification_authority(&fixture.event.event_id, &cancelled, &cancelled_tree)
            .is_err()
    );
    Ok(())
}

#[test]
fn source_corruption_refuses_before_commit_closure() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    let location = fixture
        .storage
        .pack_store
        .lookup(&proof.source_digests()[0])?
        .ok_or("missing source")?;
    let mut file = OpenOptions::new().write(true).open(
        fixture
            .storage
            .pack_store
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    let mut entered = false;
    let refused: Result<(), DaemonError> =
        fixture
            .storage
            .with_notification_authority(&proof, &fixture.cx, &fixture.tree, |_| {
                entered = true;
                Ok(())
            });
    assert!(refused.is_err());
    assert!(!entered);
    Ok(())
}

#[test]
fn active_or_cleared_historical_health_conflict_refuses_without_rewriting_source() -> TestResult {
    for historical in [false, true] {
        let mut fixture = NativeAlertFixture::new()?;
        let start = if historical { 10 } else { 100 };
        fixture.storage.commit_health_coverage_and_liveness(
            &sensors()?[0],
            "yard",
            CoverageStatus::NotObservable,
            SensorLivenessStatus::Online,
            0,
            1,
            TimestampNs(start),
            TimestampNs(start + 1),
            b"retained test health conflict",
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        )?;
        if historical {
            fixture.storage.commit_coverage_and_liveness(
                &sensors()?[0],
                "yard",
                CoverageStatus::Covered,
                SensorLivenessStatus::Online,
                0,
                TimestampNs(100),
                TimestampNs(101),
                fixture.regions.storage_ledger_cx(),
                fixture.regions.region_tree(),
            )?;
        }
        assert!(fixture.proof().is_err());
    }
    Ok(())
}
