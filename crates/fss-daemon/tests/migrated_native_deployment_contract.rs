#![forbid(unsafe_code)]
//! A migrated deployment must continue recording and explaining native events without v1 custody.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, DecisionPath, EventHypothesis, EventId,
    EventKind, EventState, LedgerAnchor, OperationId, ProbabilityInterval, SensorId, StreamId,
    TimestampNs,
};
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, PerceptionConfig, SensorDriver, SiteManifest,
    SyntheticCameraControl, SyntheticCameraDriver,
};
use fss_fusion::ScoreCalibration;
use fss_projection_store::ProjectionStore;
use fss_reference::agent_orient::OrientLimits;
use fss_reference::agent_orient::projection_bridge::PROJECTION_SUBDIR;
use fss_reference::deletion::holds::{
    CAP_HOLD_COMMIT, CAP_HOLD_PREPARE, HoldRequest, HoldState, commit_hold, preview_hold,
};
use fss_reference::deletion::{CommitOutcome, approval_digest, commit_deletion, plan_deletion};
use fss_reference::ingest::osd_mask::ImageRect;
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, declare_mask, preview_mask};
use fss_reference::ingest::{FileFormatHint, FileIngestAdapter, FileIngestRequest};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::migration::{
    MIGRATE_INCOMPLETE_FILENAME, MIGRATION_RECEIPT_FILENAME, MigrationRequest, migrate_v1_to_v2,
};
use fss_reference::retained_source::native::{
    NativeEventExplanation, event_explanation, event_sources,
};
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};
use fss_reference::{
    ReferenceDeployment, ReferencePolicyAction, ReferencePolicyDecision, ReplayCx,
};

// Reuse the executable package already used by native privacy/calibration tests.
// Synthetic hints deliberately cannot authorize observations through a mask.
#[path = "../src/perception/calibration_fixture.rs"]
mod detector_fixture;

#[path = "migrated_native_deployment_contract/kind_custody.rs"]
mod kind_custody;

#[path = "migrated_native_deployment_contract/notifications.rs"]
mod notifications;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SITE: &str = "site-migrated-native-contract";
const PRINCIPAL: &str = "principal:migrated-native-contract";
const START: i128 = 10_000_000_000;

struct Workspace(PathBuf);

impl Workspace {
    fn new(label: &str) -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-migrated-daemon-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn authority() -> Test<ContextAuthority> {
    Ok(ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:migrated-native-contract".to_owned(),
        operation_id: OperationId::parse("operation:migrated-native-contract")?,
        principal: PRINCIPAL.to_owned(),
        capabilities: vec![
            "ADP-REPLAY-001".to_owned(),
            CAP_HOLD_PREPARE.to_owned(),
            CAP_HOLD_COMMIT.to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(64 * 1024 * 1024)
            .storage_operations(16_384)
            .build()?,
        privacy_scope: "privacy:test".to_owned(),
        retention_scope: "retention:test".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?)
}

fn import_jpeg(
    root: &Path,
    dep: &mut ReferenceDeployment,
    cx: &ReplayCx,
    name: &str,
    gray: u8,
) -> Test<ContentDigest> {
    let path = root.join(format!("{name}.mjpeg"));
    fs::write(
        &path,
        encode_jpeg(
            16,
            16,
            &[gray; 256],
            &JpegConfig {
                quality: 90,
                subsampling: Subsampling::Grayscale,
                restart_interval: 0,
                custom_markers: Vec::new(),
            },
        )?,
    )?;
    let request = FileIngestRequest::new(
        path,
        SensorId::parse(format!("sensor:{name}"))?,
        StreamId::parse(format!("stream:{name}"))?,
    )
    .with_receive_time(TimestampNs(1_000_000_000))
    .with_format_hint(FileFormatHint::JpegStream);
    Ok(FileIngestAdapter::ingest(request, cx, dep)?.import_identity)
}

struct MigratedFixture {
    root: PathBuf,
    manifest: SiteManifest,
    legacy_event: EventId,
    kept_import: ContentDigest,
    deleted_import: ContentDigest,
    mask_digest: ContentDigest,
    detector_package: PathBuf,
    detector_digest: ContentDigest,
    _workspace: Workspace,
}

impl MigratedFixture {
    fn new(label: &str) -> Test<Self> {
        let workspace = Workspace::new(label)?;
        let v1 = workspace.0.join("v1");
        let permission = authority()?;
        let cx = ReplayCx::from_context_authority(&permission, v1.clone())?;
        let mut dep = ReferenceDeployment::open(&v1, SITE, &cx)?;
        let legacy_event = EventId::parse("event:migrated-legacy")?;
        dep.publish_event(
            &ReferencePolicyDecision {
                event: EventHypothesis {
                    schema: EventHypothesis::SCHEMA.to_owned(),
                    event_id: legacy_event.clone(),
                    revision: 1,
                    supersedes: None,
                    state: EventState::Hypothesized,
                    kind: EventKind::UnknownPresence,
                    interval: CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?,
                    uncertainty_reason: Some("awaiting independent evidence".to_owned()),
                    zone_ids: vec!["entry".to_owned()],
                    track_ids: Vec::new(),
                    probability: ProbabilityInterval::new(0.4, 0.9)?,
                    evidence: Vec::new(),
                    model_receipts: Vec::new(),
                    decision_path: DecisionPath {
                        policy_generation: ContentDigest::sha256(b"legacy policy"),
                        fingerprint: ContentDigest::sha256(b"legacy held decision"),
                        abstained: true,
                        abstention_reason: Some("awaiting evidence".to_owned()),
                    },
                },
                action: ReferencePolicyAction::Hold,
            },
            &cx,
        )?;
        let policy =
            PrivacyMaskPolicy::new(SensorId::parse("sensor:a")?, [32, 32], &[[0, 0, 2, 2]])?;
        let preview = preview_mask(&dep, &policy)?;
        declare_mask(&mut dep, &policy, preview.approval, &cx)?;
        let kept_import = import_jpeg(&workspace.0, &mut dep, &cx, "legacy-kept", 64)?;
        let deleted_import = import_jpeg(&workspace.0, &mut dep, &cx, "legacy-deleted", 192)?;
        let hold = HoldRequest {
            hold_id: "hold-migrated-kept".to_owned(),
            import_identity: kept_import,
            state: HoldState::Held,
            reason: "preserve legacy source while native recording continues".to_owned(),
        };
        let preview = preview_hold(&dep, &hold, &permission, &cx)?;
        commit_hold(&mut dep, &hold, preview.record.approval(), &permission, &cx)?;
        let plan = plan_deletion(&dep, deleted_import, &cx)?;
        assert!(plan.blockers.is_empty());
        let plan_digest = plan.digest()?;
        let completed = commit_deletion(
            &mut dep,
            plan_digest,
            approval_digest(plan_digest, SITE, PRINCIPAL)?,
            PRINCIPAL,
            &cx,
        )?;
        assert_eq!(completed.outcome, CommitOutcome::Completed);
        drop(dep);
        cx.drain_and_finalize();
        let root = workspace.0.join("v2");
        migrate_v1_to_v2(&MigrationRequest::new(&v1, &root), &|| false)?;
        fs::rename(&v1, workspace.0.join("source-offline"))?;
        assert!(!v1.exists());
        let (package, detector_digest) = detector_fixture::build_compact_rgb_detector_fmpk()?;
        let detector_package = workspace.0.join("detector.fmpk");
        fs::write(&detector_package, package)?;
        let manifest = SiteManifest::parse_json(
            r#"{
            "schema":"fss.site_manifest.v1","site_id":"site-migrated-native-contract",
            "ring_cap_bytes":67108864,"retain_hot_ns":86400000000000,
            "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
            "cameras":[
                {"sensor_id":"sensor:a","adapter":"synthetic","endpoint":"synthetic://a",
                 "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:a"],"gop_frames":4},
                {"sensor_id":"sensor:b","adapter":"synthetic","endpoint":"synthetic://b",
                 "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:b"],"gop_frames":4}
            ],
            "topology":{"shared_zones":[
                {"zone_id":"entry","cameras":["sensor:a","sensor:b"],"max_separation_ns":5000000000}
            ]}
        }"#,
        )?;
        Ok(Self {
            root,
            manifest,
            legacy_event,
            kept_import,
            deleted_import,
            mask_digest: policy.digest(),
            detector_package,
            detector_digest,
            _workspace: workspace,
        })
    }

    fn config(&self, now: i128) -> Test<DaemonStartConfig> {
        let mut config = DaemonStartConfig::new(self.manifest.clone());
        config.root_override = Some(self.root.clone());
        config.principal = PRINCIPAL.to_owned();
        config.started_at_ns = now;
        config.enable_ipc = false;
        config.perception_config = PerceptionConfig {
            worker_count: 1,
            detector_package_path: Some(self.detector_package.clone()),
            detector_package_digest: Some(self.detector_digest),
            default_calibration: Some(ScoreCalibration::from_counts(
                "cal:migrated-native",
                &[0, 500_000],
                &[(1, 999), (999, 1)],
            )?),
            ..PerceptionConfig::default()
        };
        Ok(config)
    }

    fn assert_projection(&self, daemon: &DaemonSupervisor) -> Test {
        let snapshot = daemon.storage().projection().snapshot_latest();
        assert!(snapshot.get_event(&self.legacy_event).is_some());
        assert!(snapshot.get_footage_import(&self.kept_import).is_some());
        assert!(snapshot.get_footage_import(&self.deleted_import).is_none());
        let hold = snapshot
            .get_hold("hold-migrated-kept")
            .ok_or("lost legacy hold")?;
        assert!(hold.active);
        assert_eq!(hold.target_digest, self.kept_import);
        assert_eq!(
            snapshot
                .get_privacy_mask(&SensorId::parse("sensor:a")?)
                .ok_or("lost migrated mask")?
                .policy_digest,
            self.mask_digest
        );
        Ok(())
    }

    fn explanation(&self, event: &EventHypothesis) -> Test<NativeEventExplanation> {
        let cx = ReplayCx::from_context_authority(&authority()?, self.root.clone())?;
        let owner = ImmutableRetainedSource::open(
            &self.root,
            ImmutableRetainedReadLimits {
                snapshot: OrientLimits::default(),
                max_read_bytes: 64 * 1024 * 1024,
                max_read_objects: 16_384,
            },
            &cx,
        )?;
        assert!(
            owner
                .snapshot()
                .deletions
                .import(self.deleted_import)
                .is_some()
        );
        assert!(
            owner
                .snapshot()
                .deletions
                .entries()
                .iter()
                .all(|entry| entry.is_complete())
        );
        let explanation = event_explanation(&owner, &event.event_id, event.revision_digest())?
            .ok_or("native explanation missing")?;
        let masked = explanation
            .privacy_bindings
            .iter()
            .find(|binding| binding.sensor_id.as_str() == "sensor:a")
            .ok_or("masked sensor absent")?;
        assert_eq!(masked.policy_digest, Some(self.mask_digest));
        assert_eq!(masked.policy_generation, Some(1));
        assert_eq!(
            owner.native_media_read_bytes(),
            0,
            "H2 must remain metadata-only"
        );
        // A retained legacy hold must not poison the new event's independent native
        // pins. H3 source selection also revalidates the migrated raw policy bytes.
        let sources = event_sources(&owner, &event.event_id, event.revision_digest(), 4, &[])?;
        let sensors: BTreeSet<_> = sources
            .iter()
            .map(|entry| entry.source.sensor_id().as_str().to_owned())
            .collect();
        assert_eq!(
            sensors,
            BTreeSet::from(["sensor:a".to_owned(), "sensor:b".to_owned()])
        );
        for source in &sources {
            assert!(!source.frame_indices.is_empty());
            source.source.revalidate_mask()?;
        }
        drop(sources);
        owner.revalidate()?;
        drop(owner);
        cx.drain_and_finalize();
        Ok(explanation)
    }
}

fn stop(daemon: DaemonSupervisor) -> Test {
    let report = daemon.shutdown_graceful()?;
    assert_eq!(report.region_proof.active_tasks, 0);
    assert_eq!(report.region_proof.leaked_obligations, 0);
    Ok(())
}

fn record_native_event(fixture: &MigratedFixture) -> Test<EventHypothesis> {
    record_native_motion(fixture, 1)
}

fn record_native_motion(fixture: &MigratedFixture, frames: u64) -> Test<EventHypothesis> {
    let mut config = fixture.config(START)?;
    let mut controls = BTreeMap::new();
    for camera in &fixture.manifest.cameras {
        let control = SyntheticCameraControl::new(camera.sensor_id.clone());
        let driver: Box<dyn SensorDriver> =
            Box::new(SyntheticCameraDriver::new(camera, Arc::clone(&control)));
        config
            .custom_drivers
            .insert(camera.sensor_id.clone(), driver);
        controls.insert(camera.sensor_id.clone(), control);
    }
    let mut daemon = DaemonSupervisor::start(config)?;
    fixture.assert_projection(&daemon)?;
    for tick in 1..=2 {
        daemon.step_tick(START + tick * 100_000_000)?;
    }
    let mut lineage = Vec::new();
    for frame in 0..frames {
        for (index, control) in controls.values().enumerate() {
            control.inject_motion(
                ImageRect::new(10 + index as u32, 10, 12, 12)?,
                "person",
                950_000,
                Some([16.0, 22.0]),
                index as u64 + 1,
            );
        }
        let motion = daemon.step_tick(START + (3 + i128::from(frame)) * 100_000_000)?;
        let before = lineage.len();
        lineage.extend(
            motion
                .decisions
                .iter()
                .filter_map(|decision| decision.outcome.event().cloned()),
        );
        assert!(lineage.len() > before, "missing native motion decision");
    }
    EventHypothesis::verify_chain(&lineage)?;
    let event = lineage.pop().ok_or("missing native event")?;
    assert_eq!(event.state, EventState::Corroborated);
    let projected = daemon.storage().projection().snapshot_latest();
    assert_eq!(
        projected
            .get_event(&event.event_id)
            .ok_or("native event not committed")?
            .event_root,
        event.revision_digest()
    );
    assert!(
        daemon
            .storage()
            .pack_store()
            .list_live_roots(None, 128)?
            .entries
            .iter()
            .any(|entry| entry.record.root_id.starts_with("gop:"))
    );
    stop(daemon)?;
    Ok(event)
}

#[test]
fn migrated_daemon_cold_and_warm_reopens_keep_privacy_deletion_and_native_h2_h3() -> Test {
    let fixture = MigratedFixture::new("continue")?;
    // Derived migration output cannot hide a broken canonical startup adapter.
    fs::remove_dir_all(fixture.root.join(PROJECTION_SUBDIR))?;
    let event = record_native_event(&fixture)?;
    let first = fixture.explanation(&event)?;
    assert_eq!(first.current_revision, event.revision_digest());
    assert_eq!(first.producer_revision, event.revision_digest());
    assert!(first.explanation.observations.len() >= 2);

    for (offset, rebuild) in [(1, false), (2, true)] {
        if rebuild {
            fs::remove_dir_all(fixture.root.join(PROJECTION_SUBDIR))?;
        }
        let reopened = DaemonSupervisor::start(fixture.config(START + offset * 1_000_000_000)?)?;
        fixture.assert_projection(&reopened)?;
        assert_eq!(
            reopened
                .storage()
                .projection()
                .snapshot_latest()
                .get_event(&event.event_id)
                .ok_or("lost native event on restart")?
                .event_root,
            event.revision_digest()
        );
        stop(reopened)?;
        let replayed = fixture.explanation(&event)?;
        // The read-cut projection digest may change; original proof and policy do not.
        assert_eq!(replayed.explanation, first.explanation);
        assert_eq!(replayed.privacy_bindings, first.privacy_bindings);
        assert_eq!(replayed.producer_revision, first.producer_revision);
    }
    Ok(())
}

fn head(root: &Path) -> Test<LedgerAnchor> {
    let inspected = fss_ledger::inspect_epochs_readonly(&root.join("ledger"), SITE)?;
    Ok(inspected
        .batches
        .last()
        .map_or(inspected.genesis_anchor.clone(), |batch| {
            batch.new_anchor.clone()
        }))
}

fn refuse_start(fixture: &MigratedFixture, reason: &str) -> Test {
    let before = head(&fixture.root)?;
    match DaemonSupervisor::start(fixture.config(START + 1_000_000_000)?) {
        Err(_) => {}
        Ok(daemon) => {
            stop(daemon)?;
            return Err(format!("warm projection bypassed {reason}").into());
        }
    }
    assert_eq!(
        head(&fixture.root)?,
        before,
        "refused startup appended canonical evidence"
    );
    Ok(())
}

#[test]
fn migrated_daemon_warm_projection_cannot_bypass_receipt_or_incomplete_sentinel() -> Test {
    let fixture = MigratedFixture::new("refuse")?;
    let event = record_native_event(&fixture)?;
    fixture.explanation(&event)?;
    let path = fixture.root.join(MIGRATION_RECEIPT_FILENAME);
    let receipt = fs::read(&path)?;
    fs::remove_file(&path)?;
    // Acquisition may degrade gracefully with an unverifiable historical deletion
    // owner, but a warm derived view cannot grant protected native explanation reads.
    assert!(fixture.explanation(&event).is_err());
    if let Ok(daemon) = DaemonSupervisor::start(fixture.config(START + 1_000_000_000)?) {
        assert!(fixture.explanation(&event).is_err());
        stop(daemon)?;
    }
    fs::write(&path, b"{}")?;
    refuse_start(&fixture, "corrupt migration receipt")?;
    fs::write(&path, receipt)?;
    let sentinel = fixture.root.join(MIGRATE_INCOMPLETE_FILENAME);
    fs::write(&sentinel, b"interrupted migration")?;
    refuse_start(&fixture, "incomplete migration sentinel")?;
    fs::remove_file(sentinel)?;
    let restored = DaemonSupervisor::start(fixture.config(START + 2_000_000_000)?)?;
    fixture.assert_projection(&restored)?;
    stop(restored)
}
