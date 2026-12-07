#![forbid(unsafe_code)]
//! New native alerts retain their full privacy and invalidator proof after a real migration.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use fss_core::{
    EventEvidence, EvidenceClass, EvidenceEdgeRelation, RegionId, RegionKind, RegionTree,
    RuntimeGrant,
};
use fss_daemon::storage::NativeNotificationAuthority;
use fss_daemon::{DaemonError, DaemonRegionTree, StorageEngine};
use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, encode_record_into,
    verify_record_slice,
};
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
    let result: Result<(), DaemonError> =
        storage.with_notification_authority(proof, cx, tree, |_| {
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
        let mut storage =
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
        let committed: Result<_, DaemonError> =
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

#[test]
fn migrated_notification_keeps_cross_event_tamper_as_a_hard_veto() -> Test {
    let fixture = MigratedFixture::new("native-alert-tamper")?;
    let event = record_native_event(&fixture)?;
    let mut storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let (cx, tree) = notification_context()?;
    storage.notification_authority(&event.event_id, &cx, &tree)?;
    let regions = DaemonRegionTree::initialize(&fixture.manifest, PRINCIPAL, TimestampNs(START))?;
    let mut tamper = event.clone();
    tamper.event_id = EventId::parse("event:migrated-native-alert-tamper")?;
    tamper.revision = 1;
    tamper.supersedes = None;
    tamper.kind = EventKind::SensorTamper;
    tamper.state = EventState::Hypothesized;
    tamper.uncertainty_reason = Some("sensor identity reports tamper".to_owned());
    tamper.model_receipts.clear();
    tamper.evidence = vec![EventEvidence {
        digest: ContentDigest::sha256(b"migrated deployment native sensor tamper"),
        class: EvidenceClass::Derived,
        failure_domain: "power:a".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::SensorTamper,
        capsule_digest: None,
        identity_digest: Some(ContentDigest::sha256(b"sensor:a")),
    }];
    tamper.decision_path = fss_reference::policy_decision_path(
        &tamper.event_id,
        &tamper.evidence,
        tamper.state,
        ReferencePolicyAction::Hold,
    );
    storage.commit_event_hypothesis(
        &tamper,
        vec![SensorId::parse("sensor:a")?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let error = storage
        .notification_authority(&event.event_id, &cx, &tree)
        .expect_err("migrated history hid a native sensor-tamper invalidator");
    assert!(error.to_string().contains("open canonical tamper report"));
    Ok(())
}
