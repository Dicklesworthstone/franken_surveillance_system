#![forbid(unsafe_code)]
//! New native alerts retain their full privacy and invalidator proof after a real migration.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use fss_core::{
    EventEvidence, EvidenceClass, EvidenceEdgeRelation, RegionId, RegionKind, RegionTree,
    RuntimeGrant,
};
use fss_daemon::storage::NativeNotificationAuthority;
use fss_daemon::{DaemonRegionTree, StorageEngine};
use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, encode_record_into,
    verify_record_slice,
};
use fss_reference::ingest::live_corroborate::LIVE_EXPLANATION_FAILURE_DOMAIN;
use fss_runtime::authority::AuthorityCx;

use super::*;

fn notification_context() -> Test<(AuthorityCx, RegionTree)> {
    let budget = BudgetVector::builder()
        .bytes(1_u64 << 32)
        .storage_operations(16_384)
        .cpu_millis(100_000)
        .build()?;
    Ok(AuthorityCx::root(
        RootAuthoritySpec {
            trace_id: "trace:migrated-native-notification".to_owned(),
            operation_id: OperationId::parse("operation:migrated-native-notification")?,
            principal: PRINCIPAL.to_owned(),
            capabilities: [
                RuntimeGrant::AlertPrepare,
                RuntimeGrant::AlertCommit,
                RuntimeGrant::ReadMedia,
            ]
            .iter()
            .map(|grant| grant.as_str().to_owned())
            .collect(),
            deadline: None,
            priority: 0,
            budgets: budget,
            privacy_scope: "privacy:test".to_owned(),
            retention_scope: "retention:test".to_owned(),
            anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
            generation: 1,
        },
        RegionId::new("region:migrated-native-notification")?,
        RegionKind::Process,
        budget,
        TimestampNs(START),
    )?)
}

fn assert_effect_refused(
    storage: &StorageEngine,
    proof: &NativeNotificationAuthority,
    cx: &AuthorityCx,
    tree: &RegionTree,
) {
    let mut entered = false;
    let result: Test = storage.with_notification_authority(proof, cx, tree, |_| {
        entered = true;
        Ok(())
    });
    assert!(result.is_err());
    assert!(
        !entered,
        "invalid migrated authority entered the effect closure"
    );
}

#[test]
fn migrated_native_notification_reopens_with_original_privacy_and_negative_history() -> Test {
    let fixture = MigratedFixture::new("native-alert")?;
    let event = record_native_event(&fixture)?;
    let (cx, tree) = notification_context()?;
    for rebuild in [false, true] {
        if rebuild {
            fs::remove_dir_all(fixture.root.join(PROJECTION_SUBDIR))?;
        }
        let storage =
            StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
        assert_eq!(
            storage
                .pack_store()
                .lookup(&fixture.mask_digest)?
                .ok_or("missing original policy")?
                .object_kind,
            PACK_KIND_RAW_PAYLOAD
        );
        let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
        assert_eq!(proof.event_digest(), event.revision_digest());
        assert_eq!(proof.sensor_ids().len(), 2);
        assert_eq!(proof.source_digests().len(), 2);
        assert!(
            storage
                .projection()
                .snapshot_latest()
                .get_footage_import(&fixture.deleted_import)
                .is_none(),
            "legacy deletion remains authoritative during notification verification"
        );
        let committed: Test<_> =
            storage.with_notification_authority(&proof, &cx, &tree, |current| {
                Ok(current.event_digest())
            });
        assert_eq!(committed?, event.revision_digest());
        assert!(
            storage
                .notification_authority(&fixture.legacy_event, &cx, &tree)
                .is_err(),
            "historical compatibility must not promote legacy events to native effect authority"
        );
        storage.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn migrated_notification_rechecks_receipt_custody_before_effect() -> Test {
    let fixture = MigratedFixture::new("native-alert-receipt")?;
    let event = record_native_event(&fixture)?;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let path = fixture.root.join(MIGRATION_RECEIPT_FILENAME);
    let original = fs::read(&path)?;
    fs::remove_file(&path)?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    fs::write(&path, b"{}")?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    fs::write(&path, &original)?;
    let sentinel = fixture.root.join(MIGRATE_INCOMPLETE_FILENAME);
    fs::write(&sentinel, b"interrupted migration")?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    fs::remove_file(sentinel)?;
    assert_eq!(
        storage.notification_authority(&event.event_id, &cx, &tree)?,
        proof,
        "restoring exact custody must not rewrite the event or its canonical authority"
    );
    Ok(())
}

#[test]
fn migrated_notification_refuses_corrupt_original_mask_before_effect() -> Test {
    let fixture = MigratedFixture::new("native-alert-mask")?;
    let event = record_native_event(&fixture)?;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let location = storage
        .pack_store()
        .lookup(&fixture.mask_digest)?
        .ok_or("missing original mask")?;
    let mut file = OpenOptions::new().write(true).open(
        storage
            .pack_store()
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(
        location.offset + PACK_RECORD_HEADER_LEN as u64,
    ))?;
    file.write_all(&[0xff])?;
    file.sync_all()?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    Ok(())
}

#[test]
fn migrated_notification_refuses_original_mask_kind_substitution_before_effect() -> Test {
    let fixture = MigratedFixture::new("native-alert-mask-kind")?;
    let event = record_native_event(&fixture)?;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let location = storage
        .pack_store()
        .lookup(&fixture.mask_digest)?
        .ok_or("missing original mask")?;
    assert_eq!(location.object_kind, PACK_KIND_RAW_PAYLOAD);
    let mut file = OpenOptions::new().read(true).write(true).open(
        storage
            .pack_store()
            .packs_dir()
            .join(location.pack_id.file_name()),
    )?;
    file.seek(SeekFrom::Start(location.offset))?;
    let mut original = vec![0; usize::try_from(location.record_len()?)?];
    file.read_exact(&mut original)?;
    let (header, payload) = verify_record_slice(
        location.pack_id,
        location.offset,
        &original,
        Some(fixture.mask_digest),
    )?;
    let mut changed = Vec::with_capacity(original.len());
    let _ = encode_record_into(
        header.flags,
        PACK_KIND_METADATA,
        fixture.mask_digest.bytes(),
        payload,
        &mut changed,
    );
    let (changed_header, unchanged_payload) = verify_record_slice(
        location.pack_id,
        location.offset,
        &changed,
        Some(fixture.mask_digest),
    )?;
    assert_eq!(changed_header.object_kind, PACK_KIND_METADATA);
    assert_eq!(unchanged_payload, payload);
    assert_eq!(changed.len(), original.len());
    file.seek(SeekFrom::Start(location.offset))?;
    file.write_all(&changed)?;
    file.sync_all()?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    Ok(())
}

fn commit_health_report(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    event: &EventHypothesis,
    label: &str,
    domain: &str,
    sensor: &str,
    relation: EvidenceEdgeRelation,
) -> Test {
    let mut tamper = event.clone();
    tamper.event_id = EventId::parse(label)?;
    tamper.revision = 1;
    tamper.supersedes = None;
    tamper.kind = EventKind::SensorTamper;
    tamper.state = EventState::Hypothesized;
    tamper.uncertainty_reason = Some("independent sensor health observation".to_owned());
    if relation == EvidenceEdgeRelation::SensorIntegrityRestoration {
        let after = event.interval.latest.0 + 1;
        tamper.interval = CaptureInterval::new(TimestampNs(after), TimestampNs(after + 1))?;
    }
    tamper.model_receipts.clear();
    tamper.evidence = vec![EventEvidence {
        digest: ContentDigest::sha256(label.as_bytes()),
        class: EvidenceClass::Derived,
        failure_domain: domain.to_owned(),
        supports: false,
        relation,
        capsule_digest: None,
        identity_digest: Some(ContentDigest::sha256(sensor.as_bytes())),
    }];
    tamper.decision_path = fss_reference::policy_decision_path(
        &tamper.event_id,
        &tamper.evidence,
        tamper.state,
        ReferencePolicyAction::Hold,
    );
    storage.commit_event_hypothesis(
        &tamper,
        vec![SensorId::parse(sensor)?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    Ok(())
}

#[test]
fn migrated_notification_keeps_cross_event_tamper_as_a_hard_veto() -> Test {
    let started = std::time::Instant::now();
    let fixture = MigratedFixture::new("native-alert-tamper")?;
    let event = record_native_event(&fixture)?;
    let explanation = fixture.explanation(&event)?;
    let topology = &explanation.explanation.topology;
    let cluster = topology
        .cluster_for_camera("sensor:a")
        .ok_or("missing camera")?;
    assert!(cluster.failure_domains.contains("power:a"));
    assert!(
        event
            .evidence
            .iter()
            .any(|edge| edge.counts_as_support() && edge.failure_domain == cluster.cluster_id)
    );
    assert!(
        event
            .evidence
            .iter()
            .all(|edge| edge.failure_domain != "power:a")
    );

    let mut storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let original = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let regions = DaemonRegionTree::initialize(&fixture.manifest, PRINCIPAL, TimestampNs(START))?;
    commit_health_report(
        &mut storage,
        &regions,
        &event,
        "event:unrelated-health",
        "power:c",
        "sensor:c",
        EvidenceEdgeRelation::SensorTamper,
    )?;
    assert_effect_refused(&storage, &original, &cx, &tree);
    let fresh = storage.notification_authority(&event.event_id, &cx, &tree)?;
    assert_ne!(original.head(), fresh.head());
    assert_eq!(original.event_digest(), fresh.event_digest());
    assert_ne!(original.proof_digest(), fresh.proof_digest());
    commit_health_report(
        &mut storage,
        &regions,
        &event,
        "event:migrated-native-alert-tamper",
        "power:a",
        "sensor:a",
        EvidenceEdgeRelation::SensorTamper,
    )?;
    assert_effect_refused(&storage, &fresh, &cx, &tree);
    let error = storage
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("migrated history hid a native sensor-tamper invalidator");
    assert!(error.to_string().contains("open canonical tamper report"));
    drop(storage);

    // The new manifest omits the original circuit. The retained decision still names it.
    let mut changed = fixture.manifest.clone();
    let camera = changed
        .cameras
        .iter_mut()
        .find(|camera| camera.sensor_id.as_str() == "sensor:a")
        .ok_or("missing camera")?;
    camera.failure_domains = BTreeSet::from(["power:replacement".to_owned()]);
    let mut cold = StorageEngine::open_for_native_notification(&changed, Some(&fixture.root))?;
    commit_health_report(
        &mut cold,
        &regions,
        &event,
        "event:other-restored",
        "power:a",
        "sensor:b",
        EvidenceEdgeRelation::SensorIntegrityRestoration,
    )?;
    let error = cold
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("a different sensor cannot retire the original report");
    assert!(error.to_string().contains("open canonical tamper report"));
    commit_health_report(
        &mut cold,
        &regions,
        &event,
        "event:source-restored",
        "power:a",
        "sensor:a",
        EvidenceEdgeRelation::SensorIntegrityRestoration,
    )?;
    let restored = cold.notification_authority(&event.event_id, &cx, &tree)?;
    assert_eq!(restored.event_digest(), event.revision_digest());
    assert_ne!(restored.head(), fresh.head());
    assert_effect_refused(&cold, &fresh, &cx, &tree);
    eprintln!(
        "rc-t105 case=declared elapsed_ms={} original={} unrelated={} matching=refused wrong_identity=refused restored={} closure_entries=0",
        started.elapsed().as_millis(),
        original.proof_digest(),
        fresh.proof_digest(),
        restored.proof_digest(),
    );
    Ok(())
}

#[test]
fn migrated_notification_replays_original_domains_after_a_continuing_revision() -> Test {
    let fixture = MigratedFixture::new("native-alert-continuation")?;
    let event = record_native_motion(&fixture, 2)?;
    assert_eq!(event.revision, 3);
    let retained = fixture.explanation(&event)?;
    assert_eq!(retained.producer_revision, event.revision_digest());
    assert_eq!(retained.current_revision, event.revision_digest());
    let mut storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let original = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let regions = DaemonRegionTree::initialize(&fixture.manifest, PRINCIPAL, TimestampNs(START))?;
    let mut continued = event.clone();
    continued.revision += 1;
    continued.supersedes = Some(event.revision_digest());
    let error = storage
        .commit_event_hypothesis(
            &continued,
            original.sensor_ids().to_vec(),
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )
        .expect_err("copying a producer marker cannot publish new live evidence");
    assert!(
        error
            .to_string()
            .contains("checked perception publication owner")
    );
    storage.shutdown_and_flush()?;

    let intrinsic = "sensor:sensor:b";
    assert!(
        retained
            .explanation
            .topology
            .effective_domains("sensor:b")
            .ok_or("missing second sensor")?
            .contains(intrinsic)
    );
    let mut cold =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    assert_eq!(
        cold.notification_authority(&event.event_id, &cx, &tree)?,
        original
    );
    commit_health_report(
        &mut cold,
        &regions,
        &event,
        "event:intrinsic",
        intrinsic,
        "sensor:b",
        EvidenceEdgeRelation::SensorTamper,
    )?;
    assert_effect_refused(&cold, &original, &cx, &tree);
    let error = cold
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("the original camera remains part of the continued incident");
    assert!(error.to_string().contains("open canonical tamper report"));
    Ok(())
}

#[test]
fn migrated_notification_requires_the_immutable_topology_even_at_the_same_head() -> Test {
    let fixture = MigratedFixture::new("native-alert-topology")?;
    let event = record_native_event(&fixture)?;
    let retained = fixture.explanation(&event)?;
    let digest = retained.explanation.proof.topology_digest;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let packs = storage.pack_store();
    let location = packs.lookup(&digest)?.ok_or("missing topology")?;
    assert_eq!(location.object_kind, PACK_KIND_METADATA);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(packs.packs_dir().join(location.pack_id.file_name()))?;
    let offset = location.offset + PACK_RECORD_HEADER_LEN as u64;
    file.seek(SeekFrom::Start(offset))?;
    let mut first = [0u8];
    file.read_exact(&mut first)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&[first[0] ^ 1])?;
    file.sync_all()?;
    assert!(
        storage
            .notification_authority(&event.event_id, &cx, &tree)
            .is_err()
    );
    assert_effect_refused(&storage, &proof, &cx, &tree);
    Ok(())
}

#[test]
fn migrated_notification_refuses_retired_topology_despite_retained_bytes() -> Test {
    use fss_pack::{RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig, plan_retention};

    let fixture = MigratedFixture::new("native-alert-retired-topology")?;
    let event = record_native_event(&fixture)?;
    let retained = fixture.explanation(&event)?;
    let digest = retained.explanation.proof.topology_digest;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let packs = storage.pack_store();
    let location = packs.lookup(&digest)?.ok_or("missing topology")?;
    // An independent object tombstone makes the historical preimage unavailable
    // without damaging the bytes or changing the incident's ledger revision.
    let retired = RetentionCandidate {
        import_id: "fixture:expired-topology".to_owned(),
        sensor_id: "sensor:a".to_owned(),
        capture_end_ns: TimestampNs(0),
        byte_size: location.len,
        object_digests: vec![digest],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let config = RetentionRingConfig::new(1, 67_108_864, 67_108_864, 75, 95)?;
    let RetentionPlanOutcome::Evict(batch) = plan_retention(&config, &[retired], TimestampNs(10))?
    else {
        return Err("expected logical retirement of the topology".into());
    };
    let tombstone = packs.commit_eviction_tombstones(&batch, None)?;
    assert!(tombstone.covers_digest(&digest));
    let error = storage
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("retained bytes cannot revive a retired topology");
    assert!(error.to_string().contains("permanently deleted evidence"));
    assert_effect_refused(&storage, &proof, &cx, &tree);
    Ok(())
}

#[test]
fn migrated_notification_refuses_cluster_support_without_its_explanation() -> Test {
    let fixture = MigratedFixture::new("native-alert-no-explanation")?;
    let event = record_native_event(&fixture)?;
    let mut storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    let proof = storage.notification_authority(&event.event_id, &cx, &tree)?;
    let regions = DaemonRegionTree::initialize(&fixture.manifest, PRINCIPAL, TimestampNs(START))?;
    let mut changed = event.clone();
    changed.revision += 1;
    changed.supersedes = Some(event.revision_digest());
    changed
        .evidence
        .retain(|e| e.failure_domain != LIVE_EXPLANATION_FAILURE_DOMAIN);
    assert_eq!(changed.evidence.len() + 1, event.evidence.len());
    changed.decision_path = fss_reference::policy_decision_path(
        &changed.event_id,
        &changed.evidence,
        changed.state,
        ReferencePolicyAction::PrepareAlert,
    );
    storage.commit_event_hypothesis(
        &changed,
        proof.sensor_ids().to_vec(),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_effect_refused(&storage, &proof, &cx, &tree);
    let error = storage
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("clustered support requires the exact retained explanation");
    assert!(error.to_string().contains("lacks its live explanation"));
    Ok(())
}
