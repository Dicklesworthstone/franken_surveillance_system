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
use fss_projection_store::ProjectionStore;
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::policy_decision_path;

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
    pub(crate) frames: Vec<Arc<CameraFrame>>,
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
        let mut frames = Vec::new();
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
            let frame = Arc::new(frame);
            frames.push(Arc::clone(&frame));
            storage
                .ingest_frame(
                    frame,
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
            frames,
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

    pub(crate) fn advance_head(&mut self) -> TestResult {
        self.storage.commit_coverage_and_liveness(
            &sensors()?[0],
            "yard",
            CoverageStatus::Covered,
            SensorLivenessStatus::Online,
            0,
            TimestampNs(30),
            TimestampNs(31),
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        Ok(())
    }

    pub(crate) fn reject_event(&mut self) -> TestResult {
        self.event.supersedes = Some(self.event.revision_digest());
        self.event.revision += 1;
        self.event.state = EventState::Rejected;
        self.event.decision_path = policy_decision_path(
            &self.event.event_id,
            &self.event.evidence,
            self.event.state,
            ReferencePolicyAction::Hold,
        );
        self.storage.commit_event_hypothesis(
            &self.event,
            sensors()?,
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        Ok(())
    }

    pub(crate) fn change_privacy(&mut self) -> TestResult {
        use fss_pack::PackObjectInput;
        use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

        let policy = PrivacyMaskPolicy::new(sensors()?[0].clone(), [32, 32], &[[0, 0, 8, 8]])?;
        self.storage
            .pack_store
            .append_batch(&[PackObjectInput::with_digest(
                PACK_KIND_METADATA,
                0,
                &policy.to_bytes(),
                policy.digest(),
            )])?;
        self.storage.declare_privacy_policy_for_test(
            &self.regions,
            policy.sensor_id(),
            policy.digest(),
        )?;
        Ok(())
    }

    fn source_root_id(&self) -> TestResult<String> {
        let frame = &self.frames[0];
        self.storage
            .candidates
            .iter()
            .find(|(root_id, candidate)| {
                candidate.sensor_id == frame.sensor_id.as_str()
                    && self
                        .storage
                        .candidate_roots
                        .get(*root_id)
                        .is_some_and(|root| {
                            root.capture_interval.earliest.0 <= frame.host_receive_ns
                                && frame.host_receive_ns <= root.capture_interval.latest.0
                        })
            })
            .map(|(root_id, _)| root_id.clone())
            .ok_or_else(|| "missing exact fixture source root".into())
    }

    pub(crate) fn lose_source_root(&mut self) -> TestResult {
        let root_id = self.source_root_id()?;
        self.storage.candidate_roots.remove(&root_id);
        Ok(())
    }

    pub(crate) fn delete_source(&self) -> TestResult {
        use fss_pack::{RetentionPlanOutcome, RetentionRingConfig, plan_retention};

        let root_id = self.source_root_id()?;
        let mut candidate = self
            .storage
            .candidates
            .get(&root_id)
            .ok_or("missing retained source")?
            .clone();
        candidate.held_by.clear();
        candidate.active_obligation_ids.clear();
        candidate.active_event_ids.clear();
        let config = RetentionRingConfig::new(1, 1_000_000, 1_000_000, 75, 95)?;
        let RetentionPlanOutcome::Evict(batch) =
            plan_retention(&config, &[candidate], TimestampNs(2_000_000))?
        else {
            return Err("source fixture did not select eviction".into());
        };
        // Exercise the independent pack tombstone fence directly, even while an old
        // canonical event and source index remain in memory.
        self.storage
            .pack_store
            .commit_eviction_tombstones(&batch, Some(1))?;
        Ok(())
    }

    pub(crate) fn corrupt_source(&self) -> TestResult {
        let root_id = self.source_root_id()?;
        let root = self
            .storage
            .candidate_roots
            .get(&root_id)
            .ok_or("missing source root")?;
        let location = self
            .storage
            .pack_store
            .lookup(&root.media_digest)?
            .ok_or("missing source bytes")?;
        let mut file = OpenOptions::new().write(true).open(
            self.storage
                .pack_store
                .packs_dir()
                .join(location.pack_id.file_name()),
        )?;
        file.seek(SeekFrom::Start(
            location.offset + PACK_RECORD_HEADER_LEN as u64,
        ))?;
        file.write_all(&[0xff])?;
        file.sync_all()?;
        Ok(())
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
            None,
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

#[test]
fn released_health_interval_invalidates_only_overlapping_source_support() -> TestResult {
    // The event spans [10, 11]. Older writers recorded a hold [1, 3], then an
    // extended blind window with zero *remaining* conflicts, then a clear point.
    for (sensor, end, refused) in [
        ("sensor:alert-a", 9, false),
        ("sensor:alert-a", 10, true),
        ("sensor:alert-a", 15, true),
        ("sensor:unrelated", 15, false),
    ] {
        let mut fixture = NativeAlertFixture::new()?;
        let id = SensorId::parse(sensor)?;
        for (time, conflicts) in [(3, 1), (end, 0)] {
            fixture.storage.commit_health_window(
                &id,
                "yard",
                CoverageStatus::NotObservable,
                SensorLivenessStatus::Degraded,
                1,
                conflicts,
                TimestampNs(time),
                CaptureInterval::new(TimestampNs(1), TimestampNs(time))?,
                b"legacy health transition",
                fixture.regions.storage_ledger_cx(),
                fixture.regions.region_tree(),
            )?;
        }
        fixture.storage.commit_coverage_and_liveness(
            &id,
            "yard",
            CoverageStatus::Covered,
            SensorLivenessStatus::Online,
            0,
            TimestampNs(20),
            TimestampNs(20),
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        )?;
        let result = fixture.proof();
        if refused {
            let error = result
                .err()
                .ok_or("released interval incorrectly admitted")?;
            assert!(
                error.to_string().contains("historical health conflict"),
                "{error}"
            );
        } else {
            result?;
        }
    }
    Ok(())
}

#[test]
fn standing_fixture_requires_a_scoped_secret_handle() -> TestResult<()> {
    assert!(fss_vault::SecretId::parse("secret:native-standing").is_err());
    fss_vault::SecretId::parse("secret:fixture:native-standing")?;
    Ok(())
}

fn standing_test_engine(
    basis: AlertPolicyBasis,
) -> TestResult<crate::standing_alerts::StandingAlertEngine> {
    use crate::standing_alerts::{StandingAlertEngine, StandingAlertRule};

    let mut rule = StandingAlertRule {
        rule_id: "rule:native-standing".to_owned(),
        policy_basis: basis,
        enabled: true,
        revoked: false,
        zones: BTreeSet::from(["yard".to_owned()]),
        kinds: BTreeSet::new(),
        target_id: "hook-native-standing".to_owned(),
        webhook_url: "https://hooks.example.test/fss".to_owned(),
        secret_id: fss_vault::SecretId::parse("secret:fixture:native-standing")?,
        pin_spki: None,
        ca_pem_path: None,
        ca_pem_digest: None,
        use_system_roots: true,
        visual_approval: None,
        cooldown_ns: 10_000_000_000,
        burst_capacity: 2,
        refill_period_ns: 60_000_000_000,
        max_retries: 3,
        circuit_breaker_threshold: 2,
        circuit_breaker_cooldown_ns: 30_000_000_000,
        timeout_ms: 5_000,
        include_feedback_link: true,
        approval_digest: ContentDigest::sha256(b"placeholder"),
    };
    rule.approval_digest = rule.commitment_digest();
    rule.validate_structure("native standing test")?;
    Ok(StandingAlertEngine::new(vec![rule]))
}

fn standing_intent(fixture: &NativeAlertFixture) -> TestResult<StandingAlertIntent> {
    // The native fixture has two independent retained sensor supports. Admission proof
    // replay has its own contracts; this fixture isolates the later custody/effect boundary.
    fixture.proof()?;
    let mut engine = standing_test_engine(AlertPolicyBasis::CorroboratedTwoSensor)?;
    engine.evaluate_and_enqueue(
        &fixture.event,
        fixture.storage.head_snapshot()?.state_root,
        fixture.event.revision_digest(),
        100,
    );
    engine
        .pop_pending()
        .ok_or_else(|| "native standing intent was not admitted".into())
}

fn single_standing_intent(
    fixture: &mut NativeAlertFixture,
    privacy: Option<&PerceptionPrivacyReceipt>,
) -> TestResult<StandingAlertIntent> {
    let witness = ContentDigest::sha256(b"retained single-sensor witness");
    let event_id = EventId::parse("evt:single:native-standing")?;
    let frame = Arc::clone(&fixture.frames[0]);
    let source = fixture.storage.prepare_standing_single_sensor_source(
        &frame,
        privacy,
        witness,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    let mut engine = standing_test_engine(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    engine.evaluate_single_sensor_witness_and_enqueue(
        &event_id,
        EventKind::UnknownPresence,
        &["yard".to_owned()],
        fixture.storage.head_snapshot()?.state_root,
        witness,
        100,
    );
    engine.bind_single_sensor_source(&event_id, witness, source);
    engine
        .pop_pending()
        .ok_or_else(|| "single-sensor standing intent was not admitted".into())
}

fn assert_standing_refused(
    fixture: &NativeAlertFixture,
    intent: &StandingAlertIntent,
) -> TestResult {
    let mut entered = false;
    let refused = fixture.storage.with_standing_alert_authority(
        intent,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        || {
            entered = true;
        },
    );
    assert!(refused.is_err());
    assert!(!entered, "invalid authority entered the effect boundary");
    Ok(())
}

#[test]
fn standing_dispatch_allows_unrelated_head_but_refuses_event_successor() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let intent = standing_intent(&fixture)?;
    fixture.advance_head()?;
    assert_ne!(
        intent.event_root,
        fixture.storage.head_snapshot()?.state_root
    );
    let delivered = fixture.storage.with_standing_alert_authority(
        &intent,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        || {
            assert!(fixture.storage.retention_gate.try_lock().is_err());
            7
        },
    )?;
    assert_eq!(delivered, 7);
    fixture.reject_event()?;
    assert_standing_refused(&fixture, &intent)
}

#[test]
fn standing_dispatch_refuses_source_loss_corruption_deletion_and_changed_privacy() -> TestResult {
    for invalidator in 0..4 {
        let mut fixture = NativeAlertFixture::new()?;
        let intent = standing_intent(&fixture)?;
        match invalidator {
            0 => fixture.lose_source_root()?,
            1 => fixture.corrupt_source()?,
            2 => fixture.delete_source()?,
            _ => fixture.change_privacy()?,
        }
        assert_standing_refused(&fixture, &intent)?;
    }
    Ok(())
}

#[test]
fn retained_single_sensor_dispatch_keeps_explicit_policy_and_exact_witness_binding() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let intent = single_standing_intent(&mut fixture, None)?;
    assert_eq!(intent.corroboration, "none_single_sensor");
    fixture.advance_head()?;
    fixture.storage.with_standing_alert_authority(
        &intent,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        || {
            assert!(fixture.storage.retention_gate.try_lock().is_err());
        },
    )?;
    let mut missing = intent.clone();
    missing.single_sensor_source = None;
    assert_standing_refused(&fixture, &missing)?;
    let mut upgraded = intent.clone();
    upgraded.policy_basis = AlertPolicyBasis::CorroboratedTwoSensor;
    assert_standing_refused(&fixture, &upgraded)?;
    let mut substituted = intent;
    substituted.event_revision_digest = ContentDigest::sha256(b"another witness");
    assert_standing_refused(&fixture, &substituted)
}

#[test]
fn retained_single_sensor_dispatch_refuses_custody_and_privacy_invalidation() -> TestResult {
    for invalidator in 0..4 {
        let mut fixture = NativeAlertFixture::new()?;
        let intent = single_standing_intent(&mut fixture, None)?;
        match invalidator {
            0 => fixture.lose_source_root()?,
            1 => fixture.corrupt_source()?,
            2 => fixture.delete_source()?,
            _ => fixture.change_privacy()?,
        }
        assert_standing_refused(&fixture, &intent)?;
    }
    Ok(())
}

#[test]
fn single_sensor_preparation_publishes_buffered_source_and_rejects_generation_aliases() -> TestResult
{
    let mut fixture = NativeAlertFixture::new()?;
    let mut frame = (*fixture.frames[0]).clone();
    frame.sequence = 2;
    frame.host_receive_ns = 40;
    frame.media_pts_ns = 40;
    frame.encoded_payload[12..20].copy_from_slice(&2_u64.to_be_bytes());
    frame.source_digest = ContentDigest::sha256(&frame.encoded_payload);
    let frame = Arc::new(frame);
    assert!(
        fixture
            .storage
            .ingest_frame(
                Arc::clone(&frame),
                CameraAdapterKind::Synthetic,
                2,
                fixture.regions.storage_ledger_cx(),
                fixture.regions.region_tree(),
            )?
            .is_none()
    );
    fixture.frames[0] = frame;
    let intent = single_standing_intent(&mut fixture, None)?;
    fixture.storage.with_standing_alert_authority(
        &intent,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
        || (),
    )?;
    let mut alias = (*fixture.frames[0]).clone();
    alias.stream_generation += 1;
    let rejected = fixture.storage.prepare_standing_single_sensor_source(
        &alias,
        None,
        ContentDigest::sha256(b"aliased reconnect"),
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    );
    assert!(rejected.is_err());
    Ok(())
}

#[test]
fn standing_dispatch_requires_the_current_canonical_projection() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let corroborated = standing_intent(&fixture)?;
    let single = single_standing_intent(&mut fixture, None)?;
    let empty_directory = TestDirectory::new()?;
    let empty = StorageEngine::open(&fixture.manifest, Some(&empty_directory.0))?;
    // Preserve original history and packs while removing their current projection owner.
    fixture.storage.projection = Arc::clone(&empty.projection);
    assert_standing_refused(&fixture, &corroborated)?;
    assert_standing_refused(&fixture, &single)?;
    assert!(single_standing_intent(&mut fixture, None).is_err());
    Ok(())
}
