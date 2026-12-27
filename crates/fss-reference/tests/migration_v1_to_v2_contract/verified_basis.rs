#![forbid(unsafe_code)]
//! Retained migration compatibility is exact-prefix proof, not a receipt-checksum bypass.

use std::cell::Cell;
use std::sync::Arc;

use fss_core::{LedgerAnchor, ObjectId};
use fss_projection_store::is_projected_family;
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
use fss_reference::deletion::{
    DeletionError, DeletionPublicationLimits, ReferenceDeletionAuthority,
};
use fss_reference::doctor::DoctorVerdict;
use fss_reference::migration::{MigrationEquivalenceReceipt, VerifiedMigrationBasis};
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

use super::*;

fn history(root: &Path) -> TestResult<DeploymentHistory> {
    Ok(DeploymentHistory::read_decoupled_cancellable(
        root,
        &OrientLimits::default(),
        DoctorVerdict::AttentionRequired,
        false,
        &|| false,
    )?)
}

#[test]
fn immutable_migrated_history_reconstructs_deletions_without_source_directory() -> TestResult {
    let ws = TempWorkspace::new("immutable-migration")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-immutable");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    fs::rename(&fixture.v1_root, ws.0.join("source-offline"))?;
    let retained = history(&destination)?;
    let migration = retained
        .verified_migration_basis()
        .ok_or("missing migration witness")?;
    assert_eq!(migration.receipt_digest(), receipt.receipt_digest);
    assert_eq!(migration.migration_anchor(), &receipt.dest_v2_anchor);
    let snapshot = retained.snapshot_at(retained.head())?;
    assert!(snapshot.deletions.import(fixture.deleted_import).is_some());
    assert!(snapshot.deletions.import(fixture.held_import).is_none());
    assert!(
        snapshot
            .events
            .iter()
            .any(|event| event.event.event_id == fixture.event_id)
    );
    assert!(
        snapshot
            .deletions
            .entries()
            .iter()
            .all(|entry| entry.is_complete())
    );
    let deleted = snapshot
        .deletions
        .entries()
        .first()
        .ok_or("missing deletion")?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let header = inspected
        .batches
        .iter()
        .find(|batch| {
            batch
                .deltas
                .iter()
                .any(|delta| delta.family == "deletion_record")
        })
        .ok_or("missing deletion header")?;
    assert_ne!(
        header.basis_anchor.state_root,
        deleted.plan.basis_anchor.state_root
    );
    assert!(migration.matches_basis(&header.basis_anchor, &deleted.plan.basis_anchor));
    let mut fork = header.basis_anchor.clone();
    fork.state_root = ContentDigest::sha256(b"another v2 fork at the same sequence");
    assert!(!migration.matches_basis(&fork, &deleted.plan.basis_anchor));
    Ok(())
}

#[test]
fn migration_witness_never_admits_relabelled_or_later_projected_deltas() -> TestResult {
    let ws = TempWorkspace::new("migration-delta-scope")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-delta-scope");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let migration = VerifiedMigrationBasis::verify_batches(
        &inspected.genesis_anchor,
        &inspected.batches,
        &receipt,
        &|| false,
    )?;
    let delta = inspected
        .batches
        .iter()
        .flat_map(|batch| &batch.deltas)
        .find(|delta| is_projected_family(&delta.family))
        .ok_or("missing projected delta")?;
    assert!(migration.admits_delta(delta));
    assert!(migration.admits_metadata(delta.payload_digest));
    let mut relabelled = delta.clone();
    relabelled.family = "event_revision".to_owned();
    relabelled.object_id = ObjectId::parse("obj:migration:transplanted")?;
    assert!(!migration.admits_delta(&relabelled));
    let mut later = delta.clone();
    later.prior_generation = Some(later.new_generation);
    later.new_generation += 1;
    assert!(!migration.admits_delta(&later));
    let mut changed = delta.clone();
    changed.witness_digest = Some(ContentDigest::sha256(b"different producing witness"));
    assert!(!migration.admits_delta(&changed));
    assert!(!migration.admits_metadata(ContentDigest::sha256(b"unretained metadata")));
    // Equality is ordinary current-basis semantics, while a fabricated legacy root after the
    // migration boundary never inherits compatibility from a matching commit number alone.
    let mut future = receipt.dest_v2_anchor.clone();
    future.commit_sequence += 1;
    let mut fabricated_legacy = future.clone();
    fabricated_legacy.state_root = receipt.source_v1_anchor.state_root;
    assert!(migration.matches_basis(&future, &future));
    assert!(!migration.matches_basis(&future, &fabricated_legacy));
    Ok(())
}

#[test]
fn migration_witness_rejects_truncated_changed_and_self_consistent_forged_prefixes() -> TestResult {
    let ws = TempWorkspace::new("migration-prefix-proof")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-prefix-proof");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let verify = |batches: &[fss_core::EvidenceDeltaBatch],
                  receipt: &MigrationEquivalenceReceipt| {
        VerifiedMigrationBasis::verify_batches(&inspected.genesis_anchor, batches, receipt, &|| {
            false
        })
    };
    assert!(verify(&inspected.batches[..inspected.batches.len() - 1], &receipt).is_err());
    let mut changed = inspected.batches.clone();
    changed[0].deltas[0].payload_digest = ContentDigest::sha256(b"changed immutable metadata");
    changed[0].batch_digest = changed[0].computed_digest();
    assert!(verify(&changed, &receipt).is_err());
    let mut forged = receipt.clone();
    forged.dest_v2_history_root = ContentDigest::sha256(b"self-consistent forged receipt");
    forged.receipt_digest = forged.compute_digest()?;
    forged.verify_self_digest()?;
    assert!(verify(&inspected.batches, &forged).is_err());
    let receipt_path = destination.join(MIGRATION_RECEIPT_FILENAME);
    fs::write(&receipt_path, forged.to_json())?;
    assert!(history(&destination).is_err());
    assert!(DeploymentHistory::read(&destination, &OrientLimits::default()).is_err());
    forged = receipt.clone();
    forged.source_v1_anchor.state_root = ContentDigest::sha256(b"another source universe");
    forged.receipt_digest = forged.compute_digest()?;
    assert!(verify(&inspected.batches, &forged).is_err());
    fs::write(&receipt_path, forged.to_json())?;
    assert!(history(&destination).is_err());
    assert!(
        DeploymentHistory::read_cancellable(&destination, &OrientLimits::default(), &|| false)
            .is_err()
    );
    fs::write(&receipt_path, receipt.to_json())?;
    let oracle = verify(&inspected.batches, &receipt)?;
    assert_eq!(
        history(&destination)?.verified_migration_basis(),
        Some(&oracle)
    );

    // Reopening the same path after a cut must verify the actual records again.
    let segment = fss_ledger::epoch_file_path(
        &destination.join("ledger/epochs"),
        inspected
            .epochs_verified
            .checked_sub(1)
            .ok_or("missing epoch")?,
    );
    let bytes = fs::read(&segment)?;
    let last = bytes.len().checked_sub(1).ok_or("empty epoch")?;
    fs::write(&segment, &bytes[..last])?;
    assert!(history(&destination).is_err());
    assert!(DeploymentHistory::read(&destination, &OrientLimits::default()).is_err());
    let mut damaged = bytes.clone();
    damaged[last] ^= 1;
    fs::write(&segment, damaged)?;
    assert!(history(&destination).is_err());
    assert!(
        DeploymentHistory::read_cancellable(&destination, &OrientLimits::default(), &|| false)
            .is_err()
    );
    fs::write(&segment, bytes)?;
    assert_eq!(
        history(&destination)?.verified_migration_basis(),
        Some(&oracle)
    );
    let v1_genesis = LedgerAnchor::genesis(SITE);
    assert!(
        VerifiedMigrationBasis::verify_batches(&v1_genesis, &inspected.batches, &receipt, &|| {
            false
        },)
        .is_err()
    );
    Ok(())
}

#[test]
fn full_doctor_and_history_share_a_bounded_read_without_losing_the_receipt() -> TestResult {
    use fss_reference::agent_orient::{DeploymentReadError, OrientRequest, orient_deployment};
    let ws = TempWorkspace::new("shared-epoch")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let root = ws.0.join("v2-verified");
    let receipt = migrate_v1_to_v2(&MigrationRequest::new(&fixture.v1_root, &root), &|| false)?;
    let before = directory_sha256_inventory(&root)?;
    let limits = OrientLimits::default();
    let report = fss_reference::doctor::inspect_deployment(&root);
    // The independent path does a full doctor and a separate bounded replay.
    let separate = DeploymentHistory::read_decoupled_cancellable(
        &root,
        &limits,
        report.verdict,
        true,
        &|| false,
    )?;
    let expected = separate.snapshot_at(separate.head())?;
    let request = OrientRequest {
        view: fss_core::AgentView::Brief,
        principal: fss_core::PrincipalId::parse("principal:history-proof")?,
        budget_tokens: None,
    };
    let decide =
        |snap: &fss_reference::agent_orient::DeploymentSnapshot| -> TestResult<ContentDigest> {
            Ok(orient_deployment(snap, &request, &limits)?
                .capsule()
                .decision_fingerprint()?)
        };
    let fingerprint = decide(&expected)?;
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let tick = || {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    };
    for read in [
        DeploymentHistory::read(&root, &limits)?,
        DeploymentHistory::read_cancellable(&root, &limits, &tick)?,
    ] {
        assert_eq!(
            read.verified_migration_basis(),
            separate.verified_migration_basis()
        );
        let snap = read.snapshot_at(read.head())?;
        assert!(snap.doctor_inspected);
        assert_eq!(snap.doctor_verdict, report.verdict);
        assert_eq!(snap.anchor, receipt.dest_v2_anchor);
        assert_eq!(snap.ledger_root, expected.ledger_root);
        assert_eq!(snap.effect_journal_root, expected.effect_journal_root);
        assert_eq!(snap.standing_coverage, expected.standing_coverage);
        assert_eq!(
            (snap.files_read, snap.bytes_read),
            (expected.files_read, expected.bytes_read)
        );
        assert_eq!(decide(&snap)?, fingerprint);
    }
    let count = calls.load(std::sync::atomic::Ordering::Relaxed);
    assert!(count > 2);
    for at in [0, count / 2, count - 1] {
        calls.store(0, std::sync::atomic::Ordering::Relaxed);
        let stop = || calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == at;
        assert!(DeploymentHistory::read_cancellable(&root, &limits, &stop).is_err());
    }
    let epochs = root.join("ledger/epochs");
    let total = fs::read_dir(&epochs)?.try_fold(0_u64, |n, entry| {
        Ok::<_, std::io::Error>(n + entry?.metadata()?.len())
    })?;
    let exact = OrientLimits {
        max_journal_bytes: usize::try_from(total)?,
        ..limits
    };
    assert_eq!(
        DeploymentHistory::read(&root, &exact)?.head(),
        separate.head()
    );
    let short = OrientLimits {
        max_journal_bytes: exact.max_journal_bytes - 1,
        ..exact
    };
    assert!(matches!(DeploymentHistory::read(&root, &short),
        Err(DeploymentReadError::Unreadable { reason }) if reason == "v2 epoch ledger exceeds the journal limit"));
    assert_eq!(directory_sha256_inventory(&root)?, before);
    Ok(())
}

#[test]
fn migration_witness_checks_cancellation_through_the_final_proof_boundary() -> TestResult {
    let ws = TempWorkspace::new("migration-prefix-cancel")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-prefix-cancel");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let calls = Cell::new(0_usize);
    VerifiedMigrationBasis::verify_batches(
        &inspected.genesis_anchor,
        &inspected.batches,
        &receipt,
        &|| {
            calls.set(calls.get() + 1);
            false
        },
    )?;
    assert!(calls.get() > inspected.batches.len());
    for cancel_at in [1, calls.get() / 2, calls.get()] {
        let observed = Cell::new(0_usize);
        let error = VerifiedMigrationBasis::verify_batches(
            &inspected.genesis_anchor,
            &inspected.batches,
            &receipt,
            &|| {
                observed.set(observed.get() + 1);
                observed.get() >= cancel_at
            },
        )
        .err()
        .ok_or("cancelled prefix was accepted")?;
        assert!(matches!(
            error,
            MigrationError::Cancelled {
                stage: "migration_prefix"
            }
        ));
    }
    Ok(())
}

#[test]
fn immutable_current_objects_match_before_and_after_migration() -> TestResult {
    use fss_reference::ingest::privacy_mask::{current_mask_policies, mask_object_id};
    use fss_reference::retained_source::RetainedSource;

    let ws = TempWorkspace::new("immutable-object-map")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-revisions");
    let authority = make_authority()?;
    let sensor = &fixture.mask_sensor;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [640, 480], &[[40, 50, 60, 70]])?;
    let cx = ReplayCx::from_context_authority(&authority, fixture.v1_root.clone())?;
    {
        let mut deployment = ReferenceDeployment::open(&fixture.v1_root, SITE, &cx)?;
        let preview = preview_mask(&deployment, &policy)?;
        declare_mask(&mut deployment, &policy, preview.approval, &cx)?;
    }
    cx.drain_and_finalize();
    migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let limits = ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 16_384,
    };
    let event_id = ObjectId::parse(format!("object:event:{}", fixture.event_id.as_str()))?;
    let mask_id = mask_object_id(sensor)?;
    let mut expected = None;
    for (format, root) in [("v1", &fixture.v1_root), ("v2", &destination)] {
        let before = directory_sha256_inventory(root)?;
        let cx = ReplayCx::from_context_authority_read_only(&authority, root.clone())?;
        let owner = ImmutableRetainedSource::open(root, limits, &cx)?;
        let opening = owner.usage();
        let ledger = owner.ledger();
        let current = ledger.current();
        assert_eq!(
            &current.anchor,
            &ledger.batches().last().ok_or("empty fixture")?.new_anchor
        );
        let mut last = BTreeMap::new();
        for batch in ledger.batches().iter().rev() {
            for delta in &batch.deltas {
                last.entry(delta.object_id.clone())
                    .or_insert_with(|| fss_core::ObjectRevision::from(delta));
            }
        }
        assert_eq!(
            current.objects.len(),
            last.len(),
            "{format} live object count"
        );
        assert_eq!(current.objects, last);
        assert_eq!(
            current
                .objects
                .get(&event_id)
                .ok_or("event missing")?
                .generation,
            2
        );
        let mask = current.objects.get(&mask_id).ok_or("mask missing")?;
        assert_eq!((mask.generation, mask.payload_digest), (2, policy.digest()));
        assert!(
            !current
                .objects
                .contains_key(&ObjectId::parse("object:unknown")?)
        );
        assert_eq!(owner.usage(), opening);
        if let Some(original) = expected.as_ref() {
            assert_eq!(&current.objects, original);
        } else {
            expected = Some(current.objects.clone());
        }
        let binding = current_mask_policies(&owner, Some(sensor), &|| false)?
            .next()
            .ok_or("missing binding")??;
        assert_eq!(
            (binding.generation, binding.digest),
            (mask.generation, mask.payload_digest)
        );
        owner.revalidate()?;
        eprintln!(
            "RC-T168 {format} batches={} objects={} open={opening:?} total={:?}",
            ledger.batches().len(),
            last.len(),
            owner.usage()
        );
        drop(owner);
        cx.drain_and_finalize();
        assert_eq!(directory_sha256_inventory(root)?, before);
    }
    Ok(())
}

#[test]
fn immutable_migration_receipt_is_budgeted_and_revalidated_after_open() -> TestResult {
    let ws = TempWorkspace::new("immutable-migration-receipt")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-receipt");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority(&authority, destination.clone())?;
    let limits = ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 16_384,
    };
    let owner = ImmutableRetainedSource::open(&destination, limits, &cx)?;
    assert!(
        owner
            .snapshot()
            .deletions
            .import(fixture.deleted_import)
            .is_some()
    );
    owner.revalidate()?;
    let receipt_path = destination.join(MIGRATION_RECEIPT_FILENAME);
    let original = fs::read(&receipt_path)?;
    let mut changed = receipt.clone();
    // This field does not affect the reconstructed authority prefix. Recompute the checksum
    // so the final failure proves dependency identity, not simply malformed receipt bytes.
    changed.effects_verified = !changed.effects_verified;
    changed.receipt_digest = changed.compute_digest()?;
    fs::write(&receipt_path, changed.to_json())?;
    assert!(owner.revalidate().is_err());
    fs::write(&receipt_path, original)?;
    let bounded = ImmutableRetainedReadLimits {
        max_read_objects: 1,
        ..limits
    };
    assert!(ImmutableRetainedSource::open(&destination, bounded, &cx).is_err());
    drop(owner);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn immutable_migrated_snapshot_refuses_missing_or_corrupt_receipts() -> TestResult {
    let ws = TempWorkspace::new("immutable-migration-refusal")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-refusal");
    migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let path = destination.join(MIGRATION_RECEIPT_FILENAME);
    let original = fs::read(&path)?;
    fs::write(&path, b"{}")?;
    assert!(history(&destination).is_err());
    fs::remove_file(&path)?;
    let without_receipt = history(&destination)?;
    assert!(without_receipt.snapshot_at(without_receipt.head()).is_err());
    fs::write(path, original)?;
    let restored = history(&destination)?;
    assert!(restored.snapshot_at(restored.head()).is_ok());
    Ok(())
}

#[test]
fn migrated_deletion_authority_keeps_its_basis_through_prospective_replay() -> TestResult {
    let ws = TempWorkspace::new("migration-prospective-deletion")?;
    let fixture = build_rich_v1_deployment(&ws.0)?;
    let destination = ws.0.join("v2-prospective-deletion");
    let receipt = migrate_v1_to_v2(
        &MigrationRequest::new(&fixture.v1_root, &destination),
        &|| false,
    )?;
    let inspected = fss_ledger::inspect_epochs_readonly(&destination.join("ledger"), SITE)?;
    let migration = Arc::new(VerifiedMigrationBasis::verify_batches(
        &inspected.genesis_anchor,
        &inspected.batches,
        &receipt,
        &|| false,
    )?);
    let pack = PackStore::open(&destination, PackConfig::default())?;
    let read = |digest: ContentDigest, maximum: usize| -> TestResult<Vec<u8>> {
        let location = pack.lookup(&digest)?.ok_or("missing deletion metadata")?;
        if location.len > maximum as u64 {
            return Err(DeletionError::RecordMismatch.into());
        }
        Ok(pack.read_verified(&digest)?)
    };
    let completion_index = inspected
        .batches
        .iter()
        .position(|batch| {
            batch
                .deltas
                .iter()
                .any(|delta| delta.family == "deletion_completion")
        })
        .ok_or("missing deletion completion")?;
    let completion = &inspected.batches[completion_index];
    let retained = history(&destination)?;
    let snapshot = retained.snapshot_at(retained.head())?;
    let denied = snapshot
        .deletions
        .entries()
        .first()
        .and_then(|entry| entry.plan.deletable.first())
        .ok_or("missing deleted object")?
        .digest;
    let unrelated = ContentDigest::sha256(b"unrelated future publication");
    let mut authority = ReferenceDeletionAuthority::with_migration_basis(
        DeletionPublicationLimits::default(),
        migration,
    );
    for batch in &inspected.batches[..completion_index] {
        authority.observe_verified_batch(batch, read, || Ok::<_, Box<dyn Error>>(()))?;
    }
    assert!(authority.is_verified());
    assert!(!authority.is_available(denied));
    assert!(authority.is_available(unrelated));
    let prior_usage = authority.usage();
    {
        let prepared =
            authority.prepare_verified_batch(completion, read, || Ok::<_, Box<dyn Error>>(()))?;
        assert!(prepared.matches_batch(completion));
        assert!(prepared.is_reference_control());
        // No append took place: dropping the preparation must leave current authority intact.
    }
    assert_eq!(authority.usage(), prior_usage);
    assert!(authority.is_verified());
    assert!(!authority.is_available(denied));
    authority.observe_verified_batch(completion, read, || Ok::<_, Box<dyn Error>>(()))?;
    assert!(authority.is_verified());
    assert!(!authority.is_available(denied));
    assert!(authority.is_available(unrelated));
    let completion_payload = completion
        .deltas
        .iter()
        .find(|delta| delta.family == "deletion_completion")
        .ok_or("missing completion payload")?
        .payload_digest;
    assert!(authority.admits_migrated_metadata(completion_payload));
    assert!(!authority.admits_migrated_metadata(unrelated));

    let mut unverified = ReferenceDeletionAuthority::default();
    let replay = inspected.batches.iter().try_for_each(|batch| {
        unverified.observe_verified_batch(batch, read, || Ok::<_, Box<dyn Error>>(()))
    });
    assert!(replay.is_err());
    assert!(!unverified.is_verified());
    Ok(())
}
