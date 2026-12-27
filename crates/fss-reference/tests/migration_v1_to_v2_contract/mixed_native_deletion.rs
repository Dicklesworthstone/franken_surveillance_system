#![forbid(unsafe_code)]
//! Exact migrated deletion bases compose with canonical native tombstones during queries.

use std::cell::Cell;

use fss_core::{BatchId, EvidenceDelta, LedgerAnchor, ObjectId, Plane};
use fss_pack::{PACK_KIND_METADATA, PackObjectInput};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, EventQueryFilter, FootageQueryFilter,
    ProjectionRecordPayload,
};
use fss_reference::agent_orient::projection_bridge::ProjectionBridge;
use fss_reference::agent_orient::{DeploymentReadError, OrientLimits};

use super::*;

fn append_native_deletion(root: &Path, target: EventId, fault: &str) -> TestResult<LedgerAnchor> {
    let packs = PackStore::open(root, PackConfig::default())?;
    let mut ledger = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let mut bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::Event(target),
    })
    .encode_bytes()?;
    if fault == "malformed" {
        bytes.push(0);
    }
    let digest = ContentDigest::sha256(&bytes);
    packs.append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes)])?;
    let object_id = ObjectId::parse("obj:migration-native-event-deletion")?;
    let batch = ledger.prepare_batch(
        BatchId::parse(if fault == "reserved-batch" {
            "batch:deletion:reserved-native-suffix"
        } else {
            "batch:migration-native-event-deletion"
        })?,
        vec![EvidenceDelta {
            delta_id: if fault == "reserved-delta" {
                format!("delta:deletion-tombstone:{object_id}")
            } else {
                "delta:migration-native-event-deletion".to_owned()
            },
            family: if fault == "unknown-family" {
                "deletion_unknown".to_owned()
            } else {
                "deletion_tombstone".to_owned()
            },
            object_id,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(30_000)),
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest],
    )?;
    ledger.append_batch(batch)?;
    Ok(ledger.head_anchor().clone())
}

#[test]
fn native_append_after_a_forced_rebuild_preserves_the_prior_view_and_invalidates_its_scrub()
-> TestResult {
    use fss_reference::agent_orient::projection_bridge::ScrubStatus;
    let ws = TempWorkspace::new("post-rebuild-native")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let root = ws.0.join("rebuilt-site");
    let receipt = migrate_v1_to_v2(&MigrationRequest::new(&fixture.v1_root, &root), &|| false)?;
    let limits = OrientLimits::default();
    let forced = ProjectionBridge::rebuild_from_canonical(&root, &limits)?;
    let first = forced.store().snapshot_latest();
    assert!(first.get_event(&fixture.event_id).is_some());
    assert_eq!(first.anchor().commit_sequence, receipt.batches_migrated);
    assert_eq!(
        forced.health_view().scrub_status,
        ScrubStatus::NeverScrubbed
    );
    let scrub = forced.scrub_and_record_receipt(TimestampNs(25_000))?;
    drop(forced);
    let head = append_native_deletion(&root, fixture.event_id.clone(), "valid")?;
    let caught = ProjectionBridge::open_or_catch_up(&root, &limits)?;
    let second = caught.store().snapshot_latest();
    assert_eq!(second.anchor().commit_sequence, head.commit_sequence);
    assert_eq!(second.anchor().authority_root, head.state_root);
    assert_eq!(caught.health_view().replayed_batches, 1);
    assert_eq!(caught.health_view().scrub_receipt, Some(scrub));
    assert_eq!(
        caught.health_view().scrub_status,
        ScrubStatus::VerifiedStale { behind_commits: 1 }
    );
    assert!(second.get_event(&fixture.event_id).is_none());
    assert!(first.get_event(&fixture.event_id).is_some());
    assert_ne!(second.state_digest(), first.state_digest());
    drop(caught);
    let rebuilt = ProjectionBridge::rebuild_from_canonical(&root, &limits)?;
    assert_eq!(
        rebuilt.store().snapshot_latest().state_digest(),
        second.state_digest()
    );
    assert_eq!(
        rebuilt.health_view().scrub_status,
        ScrubStatus::NeverScrubbed
    );
    assert!(rebuilt.health_view().scrub_receipt.is_none());
    Ok(())
}

#[test]
fn mixed_native_deletion_after_migration_preserves_queries_and_reference_closure() -> TestResult {
    let ws = TempWorkspace::new("mixed-native-deletion")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let survivor = EventId::parse("event:migration:unrelated-survivor")?;
    {
        let authority = make_authority()?;
        let cx = ReplayCx::from_context_authority(&authority, fixture.v1_root.clone())?;
        let mut source = ReferenceDeployment::open(&fixture.v1_root, SITE, &cx)?;
        source.publish_event(
            &ReferencePolicyDecision {
                event: make_event(&survivor, 1, None, EventState::Hypothesized)?,
                action: ReferencePolicyAction::Hold,
            },
            &cx,
        )?;
        drop(source);
        cx.drain_and_finalize();
    }
    let destination = ws.0.join("v2-mixed");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let head = append_native_deletion(&destination, fixture.event_id.clone(), "valid")?;
    assert_eq!(head.commit_sequence, receipt.batches_migrated + 1);
    // Basis reconstruction uses the retained v2 prefix, not a surviving source directory.
    fs::rename(&fixture.v1_root, ws.0.join("source-offline"))?;

    // A real native suffix changes both history and state roots. Reuse the position
    // of the sealed prefix only. Compare every field to the untrusted-batch oracle.
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    assert_ne!(inspected.history_root, receipt.dest_v2_history_root);
    let oracle = fss_reference::migration::VerifiedMigrationBasis::verify_batches(
        &inspected.genesis_anchor,
        &inspected.batches,
        &receipt,
        &|| false,
    )?;
    let limits = OrientLimits::default();
    use fss_reference::agent_orient::DeploymentHistory;
    for reader in [
        DeploymentHistory::read,
        DeploymentHistory::read_metadata_bounded,
    ] {
        let history = reader(&destination, &limits)?;
        assert_eq!(history.verified_migration_basis(), Some(&oracle));
    }

    let bridge = ProjectionBridge::open_or_catch_up(&destination, &OrientLimits::default())?;
    let (events, _) = bridge.query_events(&EventQueryFilter::default(), 32);
    assert_eq!(events.entries.len(), 1);
    assert_eq!(events.entries[0].event_id, survivor);
    let snapshot = bridge.store().snapshot_latest();
    assert_eq!(snapshot.anchor().commit_sequence, head.commit_sequence);
    assert_eq!(snapshot.anchor().authority_root, head.state_root);
    assert!(snapshot.get_event(&fixture.event_id).is_none());
    assert!(
        snapshot
            .get_hold("hold-incident-1")
            .is_some_and(|hold| hold.active)
    );
    let (footage, _) = bridge.query_footage(&FootageQueryFilter::default(), 32);
    assert!(
        footage
            .entries
            .iter()
            .any(|row| row.import_id == fixture.held_import)
    );
    assert!(
        !footage
            .entries
            .iter()
            .any(|row| row.import_id == fixture.deleted_import)
    );
    assert!(
        snapshot
            .get_footage_import(&fixture.deleted_import)
            .is_none()
    );
    assert_eq!(
        snapshot
            .get_privacy_mask(&fixture.mask_sensor)
            .ok_or("mask missing")?
            .policy_digest,
        fixture.mask_policy_digest,
    );
    drop(snapshot);
    drop(bridge);
    let reopened = ProjectionBridge::open_or_catch_up(&destination, &OrientLimits::default())?;
    assert_eq!(
        reopened
            .query_events(&EventQueryFilter::default(), 32)
            .0
            .entries
            .len(),
        1
    );
    assert!(
        reopened
            .store()
            .snapshot_latest()
            .get_footage_import(&fixture.deleted_import)
            .is_none()
    );
    let prior = reopened.store().snapshot_latest();
    drop(reopened);
    let rebuilt = ProjectionBridge::rebuild_from_canonical(&destination, &OrientLimits::default())?;
    let replay = rebuilt.store().snapshot_latest();
    assert_eq!(replay.state_digest(), prior.state_digest());
    assert!(replay.get_footage_import(&fixture.deleted_import).is_none());
    assert!(replay.get_footage_import(&fixture.held_import).is_some());
    assert_eq!(
        rebuilt.store().recovery_report().rebuild_reason,
        Some(fss_projection_store::ProjectionRebuildReason::Requested)
    );
    assert_eq!(
        rebuilt.health_view().scrub_status,
        fss_reference::agent_orient::projection_bridge::ScrubStatus::NeverScrubbed
    );
    Ok(())
}

#[test]
fn mixed_native_deletion_after_migration_rejects_malformed_and_reserved_rows() -> TestResult {
    let ws = TempWorkspace::new("mixed-native-deletion-refusal")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    for fault in [
        "malformed",
        "reserved-batch",
        "reserved-delta",
        "unknown-family",
    ] {
        let destination = ws.0.join(format!("v2-{fault}"));
        migrate_v1_to_v2(
            &MigrationRequest::new(&fixture.v1_root, &destination),
            &|| false,
        )?;
        append_native_deletion(&destination, fixture.event_id.clone(), fault)?;
        let error = ProjectionBridge::open_or_catch_up(&destination, &OrientLimits::default())
            .err()
            .ok_or_else(|| format!("invalid native suffix accepted: {fault}"))?;
        assert!(
            matches!(error, DeploymentReadError::Corrupt { .. }),
            "{fault}: {error}"
        );
    }
    Ok(())
}

#[test]
fn mixed_native_deletion_fallback_requires_receipt_bounds_and_cancellation() -> TestResult {
    let ws = TempWorkspace::new("mixed-native-deletion-proof")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-proof");
    let mut receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    append_native_deletion(&destination, fixture.event_id.clone(), "valid")?;
    let receipt_path = destination.join(MIGRATION_RECEIPT_FILENAME);
    let original_receipt = fs::read(&receipt_path)?;
    // A self-consistent receipt is insufficient unless its destination commitment matches
    // the exact retained prefix. Recompute its digest so this tests the independent check.
    receipt.dest_v2_history_root = ContentDigest::sha256(b"different migration history");
    receipt.receipt_digest = receipt.compute_digest()?;
    receipt.verify_self_digest()?;
    fs::write(&receipt_path, receipt.to_json())?;
    assert!(ProjectionBridge::open_or_catch_up(&destination, &OrientLimits::default()).is_err());
    fs::remove_file(&receipt_path)?;
    assert!(ProjectionBridge::open_or_catch_up(&destination, &OrientLimits::default()).is_err());
    fs::write(&receipt_path, original_receipt)?;

    let limits = OrientLimits::default();
    // Catch-up has extra validation and publication work. Sweep each path independently,
    // including every migrated deletion checkpoint and the last warm recovery poll.
    let projection =
        destination.join(fss_reference::agent_orient::projection_bridge::PROJECTION_SUBDIR);
    for warm in [false, true] {
        let snap = fs::read(projection.join("mvcc.snap"))?;
        let wal = fs::read(projection.join("mvcc.wal"))?;
        let mut completed = false;
        for stop in 1..=4096 {
            let calls = Cell::new(0_usize);
            match ProjectionBridge::open_or_catch_up_cancellable(&destination, &limits, &|| {
                calls.set(calls.get() + 1);
                calls.get() == stop
            }) {
                Ok(bridge) => {
                    assert_eq!(calls.get() + 1, stop, "missed stop {stop}, warm={warm}");
                    assert!(calls.get() > 2);
                    assert_eq!(
                        bridge.store().recovery_report().mode
                            == fss_projection_store::ProjectionRecoveryMode::LoadedCurrent,
                        warm
                    );
                    completed = true;
                    break;
                }
                Err(error) => {
                    assert!(
                        error
                            .to_string()
                            .contains("retained read authority cancelled"),
                        "stop {stop}, warm={warm}: {error}"
                    );
                    assert_eq!(fs::read(projection.join("mvcc.snap"))?, snap);
                    assert_eq!(fs::read(projection.join("mvcc.wal"))?, wal);
                }
            }
        }
        assert!(
            completed,
            "cancellation sweep did not terminate, warm={warm}"
        );
    }
    let bounded = OrientLimits {
        max_object_bytes: 1,
        ..limits
    };
    assert!(ProjectionBridge::open_or_catch_up(&destination, &bounded).is_err());
    Ok(())
}
