#![forbid(unsafe_code)]
//! Repair debt and incomplete retirement cannot create deletion authority.

use fss_pack::{RetentionPlanOutcome, SensorRetentionPolicy, plan_retention};

use super::*;

#[test]
fn damaged_import_metadata_protects_its_source_and_fills_the_actual_camera_quota() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("metadata-custody")?;
    let candidate = ingest(&mut storage, &regions, 1)?;
    storage.retention_config =
        storage
            .retention_config
            .clone()
            .with_sensor_policy(SensorRetentionPolicy::new(
                "sensor:integrity",
                1_000_000_000,
                candidate.byte_size,
            )?)?;
    storage.pack_store.seal_active_pack()?;
    let metadata = storage.candidate_roots[&candidate.import_id].metadata_digest;
    let (path, original) = damage_object(&storage, metadata)?;
    let report = scrub(&mut storage, &regions, 2_000_000_000)?;
    assert!(!report.findings.is_empty());
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.digest == Some(metadata))
    );
    assert!(
        !storage.candidates[&candidate.import_id]
            .active_obligation_ids
            .is_empty()
    );
    assert!(
        storage
            .pack_store
            .object_tombstone(&candidate.object_digests[0])?
            .is_none()
    );
    let sensor = SensorId::parse("sensor:integrity")?;
    assert_eq!(
        storage.camera_retention_quota(&sensor),
        (candidate.byte_size, candidate.byte_size),
    );
    assert!(storage.is_camera_quota_pinned(&sensor));
    fs::write(path, original)?;
    Ok(())
}

#[test]
fn an_alias_object_cannot_release_the_diagnosis_objects_repair_custody() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("aliased-resolution")?;
    let candidate = ingest(&mut storage, &regions, 1)?;
    storage.pack_store.seal_active_pack()?;
    let (path, original) = damage_object(&storage, candidate.object_digests[0])?;
    let report = scrub(&mut storage, &regions, 10)?;
    fs::write(path, original)?;
    let finding = report.findings.first().ok_or("missing finding")?;
    let (_, obligation_id, operation_id) = finding_identity(&storage.site_id, finding)?;
    let payload = ProjectionRecordPayload::Obligation(ObligationPayload {
        obligation_id,
        operation_id: operation_id.clone(),
        terminal_predicate: repair_predicate(finding),
        state: ObligationState::Verified,
        proof_digest: Some(ContentDigest::sha256(b"alias proof")),
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&payload);
    storage.combiner.submit(CommitProposal {
        request_digest: digest,
        sensor_scope: "storage:alias-test".to_owned(),
        objects: vec![
            OwnedPackObject::with_digest(fss_pack::PACK_KIND_METADATA, 0, payload, digest),
            OwnedPackObject::with_digest(
                fss_pack::PACK_KIND_METADATA,
                0,
                b"alias proof".to_vec(),
                ContentDigest::sha256(b"alias proof"),
            ),
        ],
        deltas: vec![EvidenceDelta {
            delta_id: "delta:aliased-repair".to_owned(),
            family: FAMILY_OBLIGATION.to_owned(),
            object_id: fss_core::ObjectId::parse("obj:aliased-repair")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(100), TimestampNs(100))?,
            plane: Plane::Effect,
            payload_digest: digest,
            witness_digest: None,
            operation_id: Some(operation_id),
        }],
        batch_id_prefix: "aliased-repair".to_owned(),
    })?;
    assert!(storage.refresh_retention_pins().is_err());
    assert!(
        storage
            .pack_store
            .object_tombstone(&candidate.object_digests[0])?
            .is_none()
    );
    Ok(())
}

#[test]
fn repair_debt_defers_partial_canonical_retirement_across_restart_and_compaction_resume()
-> TestResult {
    for retired_catalog_root in [false, true] {
        let (directory, manifest, regions, mut storage) = fixture("partial-retirement")?;
        let candidate = ingest(&mut storage, &regions, 1)?;
        storage.pack_store.seal_active_pack()?;
        let batch = match plan_retention(
            &storage.retention_config,
            &storage.retention_plan_candidates_for_eviction()?,
            TimestampNs(2_000_000_000),
        )? {
            RetentionPlanOutcome::Evict(batch) => batch,
            _ => return Err("fixture did not select expired media".into()),
        };
        let tombstone = batch.tombstones.first().ok_or("missing tombstone")?.clone();
        storage.commit_retention_deletions(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        if retired_catalog_root {
            storage
                .pack_store
                .tombstone_root(&candidate.import_id, tombstone.reason_digest)?;
        }
        let (path, original) = damage_object(&storage, candidate.object_digests[0])?;
        let report = scrub(&mut storage, &regions, 2_000_000_001)?;
        assert!(!report.findings.is_empty());
        assert!(path.exists());
        assert!(
            storage
                .pack_store
                .object_tombstone(&candidate.object_digests[0])?
                .is_none()
        );
        assert_eq!(storage.retention_intents.len(), 1);
        fs::write(path, original)?;
        storage.shutdown_and_flush()?;
        fs::remove_dir_all(directory.path().join(PROJECTION_SUBDIR))?;
        let mut storage = StorageEngine::open(&manifest, Some(directory.path()))?;
        assert!(
            storage
                .pack_store
                .object_tombstone(&candidate.object_digests[0])?
                .is_none()
        );
        assert!(
            storage
                .pack_store
                .read_verified(&candidate.object_digests[0])
                .is_ok()
        );
        assert_eq!(storage.retention_intents.len(), 1);
        // Readable replacement bytes alone cannot settle the original repair predicate.
        scrub(&mut storage, &regions, 2_000_000_002)?;
        assert!(
            storage
                .pack_store
                .object_tombstone(&candidate.object_digests[0])?
                .is_none()
        );
        revise_obligations(&mut storage, &report, ObligationState::Verified, true, None)?;
        scrub(&mut storage, &regions, 2_000_000_003)?;
        assert_eq!(
            storage
                .pack_store
                .object_tombstone(&candidate.object_digests[0])?,
            Some(tombstone.reason_digest),
        );
        assert!(storage.retention_intents.is_empty());
    }
    Ok(())
}

#[test]
fn a_matching_predicate_without_a_valid_typed_diagnosis_cannot_recover_custody() -> TestResult {
    let (directory, manifest, regions, mut storage) = fixture("bad-custody-witness")?;
    let candidate = ingest(&mut storage, &regions, 1)?;
    storage.pack_store.seal_active_pack()?;
    let (path, original) = damage_object(&storage, candidate.object_digests[0])?;
    let report = scrub(&mut storage, &regions, 10)?;
    fs::write(path, original)?;
    // Object, operation and predicate still match. The ledger-linked witness alone is bad.
    revise_obligations(
        &mut storage,
        &report,
        ObligationState::Pending,
        false,
        Some(b"unattributed prose is not a typed diagnosis"),
    )?;
    storage.shutdown_and_flush()?;
    assert!(StorageEngine::open(&manifest, Some(directory.path())).is_err());
    Ok(())
}

#[test]
fn typed_diagnosis_from_another_site_cannot_bind_a_local_obligation() -> TestResult {
    let (directory, manifest, regions, mut storage) = fixture("foreign-custody-witness")?;
    let candidate = ingest(&mut storage, &regions, 1)?;
    storage.pack_store.seal_active_pack()?;
    let (path, original) = damage_object(&storage, candidate.object_digests[0])?;
    let report = scrub(&mut storage, &regions, 10)?;
    fs::write(path, original)?;
    let foreign = finding_witness(
        "site:foreign",
        &report,
        report.findings.first().ok_or("missing finding")?,
    )?;
    revise_obligations(
        &mut storage,
        &report,
        ObligationState::Pending,
        false,
        Some(&foreign),
    )?;
    storage.shutdown_and_flush()?;
    assert!(matches!(
        StorageEngine::open(&manifest, Some(directory.path())),
        Err(DaemonError::InvalidConfig { .. }),
    ));
    Ok(())
}
