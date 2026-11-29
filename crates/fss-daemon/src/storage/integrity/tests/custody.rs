#![forbid(unsafe_code)]
//! Repair custody uses real retained GOPs and canonical diagnosis commits.

use std::sync::Arc;

use fss_core::{CaptureInterval, EvidenceDelta, Plane, SensorId, Sha256Hasher, StreamId};
use fss_pack::{MediaCodec, PackScrubReport, RetentionCandidate, encode_sealed_footer};
use fss_projection_store::{
    CommitProposal, FAMILY_OBLIGATION, ObligationPayload, OwnedPackObject, ProjectionRecordPayload,
};
use fss_reference::ingest::model_pool::FramePixelInput;

use super::super::repair_predicate;
use super::*;
use crate::manifest::CameraAdapterKind;
use crate::sensor::CameraFrame;

mod recovery;

fn ingest(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    sequence: u64,
) -> TestResult<RetentionCandidate> {
    let luma = vec![0; 32 * 32];
    let mut encoded_payload = b"FSSA".to_vec();
    encoded_payload.extend_from_slice(&sequence.to_be_bytes());
    encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
    encoded_payload.extend_from_slice(&luma);
    let source_digest = ContentDigest::sha256(&encoded_payload);
    let frame = CameraFrame {
        sensor_id: SensorId::parse("sensor:integrity")?,
        stream_generation: 1,
        stream_id: StreamId::parse("stream:integrity:g1")?,
        sequence,
        media_pts_ns: i128::from(sequence),
        host_receive_ns: i128::from(sequence),
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::H264,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels: luma },
        source_digest,
        zone_id: "test".to_owned(),
        synthetic_detections: Vec::new(),
    };
    assert!(
        storage
            .ingest_frame(
                Arc::new(frame),
                CameraAdapterKind::Synthetic,
                1,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?
            .is_some()
    );
    storage
        .candidates
        .values()
        .find(|candidate| candidate.capture_end_ns == TimestampNs(i128::from(sequence)))
        .cloned()
        .ok_or_else(|| "ingest did not retain its GOP".into())
}

/// Damage one indexed payload but retain a consistent enclosing footer, distinguishing
/// object-attributed custody from an independent pack-wide failure.
fn damage_object(storage: &StorageEngine, digest: ContentDigest) -> TestResult<(PathBuf, Vec<u8>)> {
    let location = storage
        .pack_store
        .lookup(&digest)?
        .ok_or("missing object location")?;
    let footer = storage.pack_store.verify_pack(location.pack_id)?;
    let path = storage
        .pack_store
        .packs_dir()
        .join(location.pack_id.file_name());
    let original = fs::read(&path)?;
    let mut damaged = original[..usize::try_from(footer.footer_offset)?].to_vec();
    damaged[usize::try_from(location.offset)? + PACK_RECORD_HEADER_LEN + 1] ^= 1;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&damaged);
    let (tail, _) = encode_sealed_footer(&footer.entries, footer.footer_offset, hasher)?;
    damaged.extend(tail);
    fs::write(&path, damaged)?;
    Ok((path, original))
}

fn scrub(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    at: i128,
) -> TestResult<PackScrubReport> {
    storage
        .run_maintenance_tick(
            regions.storage_pack_cx(),
            regions.region_tree(),
            TimestampNs(at),
            true,
        )?
        .scrub_report
        .ok_or_else(|| "missing scrub report".into())
}

fn revise_obligations(
    storage: &mut StorageEngine,
    report: &PackScrubReport,
    state: ObligationState,
    prove: bool,
    replacement_witness: Option<&[u8]>,
) -> TestResult {
    let mut objects = Vec::new();
    let mut deltas = Vec::new();
    let mut generations = Vec::new();
    let proof = ContentDigest::sha256(b"explicit verified repair/disposition proof");
    if prove {
        objects.push(OwnedPackObject::with_digest(
            fss_pack::PACK_KIND_METADATA,
            0,
            b"explicit verified repair/disposition proof".to_vec(),
            proof,
        ));
    }
    for finding in &report.findings {
        let (object_id, obligation_id, operation_id) = finding_identity(&storage.site_id, finding)?;
        let (prior_generation, new_generation) = storage.next_object_generation(&object_id)?;
        let payload = ProjectionRecordPayload::Obligation(ObligationPayload {
            obligation_id,
            operation_id: operation_id.clone(),
            terminal_predicate: repair_predicate(finding),
            state,
            proof_digest: prove.then_some(proof),
        })
        .encode_bytes()?;
        let payload_digest = ContentDigest::sha256(&payload);
        let witness = match replacement_witness {
            Some(bytes) => bytes.to_vec(),
            None => finding_witness(&storage.site_id, report, finding)?,
        };
        let witness_digest = ContentDigest::sha256(&witness);
        objects.push(OwnedPackObject::with_digest(
            fss_pack::PACK_KIND_METADATA,
            0,
            payload,
            payload_digest,
        ));
        objects.push(OwnedPackObject::with_digest(
            fss_pack::PACK_KIND_METADATA,
            0,
            witness,
            witness_digest,
        ));
        deltas.push(EvidenceDelta {
            delta_id: format!(
                "delta:repair-custody-test:{}:{new_generation}",
                deltas.len()
            ),
            family: FAMILY_OBLIGATION.to_owned(),
            object_id: object_id.clone(),
            prior_generation,
            new_generation,
            validity: CaptureInterval::new(TimestampNs(100), TimestampNs(100))?,
            plane: Plane::Effect,
            payload_digest,
            witness_digest: Some(witness_digest),
            operation_id: Some(operation_id),
        });
        generations.push((object_id, new_generation));
    }
    let seq = storage.alloc_delta_seq();
    storage.combiner.submit(CommitProposal {
        request_digest: ContentDigest::sha256(format!("repair-test-{seq}").as_bytes()),
        sensor_scope: "storage:repair-test".to_owned(),
        objects,
        deltas,
        batch_id_prefix: format!("repair-test-{seq}"),
    })?;
    for (id, generation) in generations {
        storage.record_object_generation(id, generation)?;
    }
    Ok(())
}

#[test]
fn object_diagnosis_preserves_only_its_source_and_reports_actual_camera_pins() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("exact-source")?;
    let affected = ingest(&mut storage, &regions, 1)?;
    let same_pack = ingest(&mut storage, &regions, 2)?;
    storage.pack_store.seal_active_pack()?;
    let unrelated = ingest(&mut storage, &regions, 3)?;
    storage.pack_store.seal_active_pack()?;
    let location = storage
        .pack_store
        .lookup(&affected.object_digests[0])?
        .ok_or("missing source")?;
    assert_eq!(
        storage
            .pack_store
            .lookup(&same_pack.object_digests[0])?
            .ok_or("missing sibling")?
            .pack_id,
        location.pack_id,
    );
    assert_ne!(
        storage
            .pack_store
            .lookup(&unrelated.object_digests[0])?
            .ok_or("missing unrelated")?
            .pack_id,
        location.pack_id,
    );
    let (path, original) = damage_object(&storage, affected.object_digests[0])?;
    let report = scrub(&mut storage, &regions, 2_000_000_000)?;
    assert_eq!(report.verdict, ScrubVerdict::Failed);
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.digest == Some(affected.object_digests[0]))
    );
    let retained = storage
        .candidates
        .get(&affected.import_id)
        .ok_or("repair debt lost its source")?;
    assert!(!retained.active_obligation_ids.is_empty());
    assert!(
        storage
            .pack_store
            .object_tombstone(&affected.object_digests[0])?
            .is_none()
    );
    for healthy in [&same_pack, &unrelated] {
        assert!(!storage.candidates.contains_key(&healthy.import_id));
        assert!(
            storage
                .pack_store
                .object_tombstone(&healthy.object_digests[0])?
                .is_some()
        );
    }
    assert!(
        path.exists(),
        "diagnosed physical pack must not be rewritten or unlinked"
    );
    let sensor = SensorId::parse("sensor:integrity")?;
    assert_eq!(
        storage.camera_retention_quota(&sensor).0,
        affected.byte_size
    );
    let forecast =
        storage.camera_retention_forecasts(std::iter::once(&sensor), TimestampNs(2_000_000_000));
    let row = forecast.get(sensor.as_str()).ok_or("missing forecast")?;
    assert_eq!(row.retained_windows, 1);
    assert_eq!(row.retained_bytes, affected.byte_size);
    assert!(row.oldest.as_ref().ok_or("missing oldest")?.known_pin);
    fs::write(path, original)?;
    Ok(())
}

#[test]
fn anonymous_pack_diagnosis_pins_its_closures_without_quarantining_other_packs() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("anonymous-pack")?;
    let first = ingest(&mut storage, &regions, 1)?;
    let second = ingest(&mut storage, &regions, 2)?;
    storage.pack_store.seal_active_pack()?;
    let unrelated = ingest(&mut storage, &regions, 3)?;
    storage.pack_store.seal_active_pack()?;
    let location = storage
        .pack_store
        .lookup(&first.object_digests[0])?
        .ok_or("missing source")?;
    let path = storage
        .pack_store
        .packs_dir()
        .join(location.pack_id.file_name());
    let original = fs::read(&path)?;
    fs::remove_file(&path)?;
    let report = scrub(&mut storage, &regions, 2_000_000_000)?;
    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.pack_id == location.pack_id && finding.digest.is_none() })
    );
    for affected in [&first, &second] {
        assert!(
            !storage.candidates[&affected.import_id]
                .active_obligation_ids
                .is_empty()
        );
        assert!(
            storage
                .pack_store
                .object_tombstone(&affected.object_digests[0])?
                .is_none()
        );
    }
    assert!(
        storage
            .pack_store
            .object_tombstone(&unrelated.object_digests[0])?
            .is_some()
    );
    fs::write(path, original)?;
    Ok(())
}

#[test]
fn repair_pins_survive_projection_rebuild_and_clean_sweeps_until_verified_proof() -> TestResult {
    let (directory, manifest, regions, mut storage) = fixture("reopen-custody")?;
    let candidate = ingest(&mut storage, &regions, 1)?;
    storage.pack_store.seal_active_pack()?;
    let (path, original) = damage_object(&storage, candidate.object_digests[0])?;
    let report = scrub(&mut storage, &regions, 10)?;
    fs::write(path, original)?;
    storage.shutdown_and_flush()?;
    fs::remove_dir_all(directory.path().join(PROJECTION_SUBDIR))?;
    let mut storage = StorageEngine::open(&manifest, Some(directory.path()))?;
    let clean = scrub(&mut storage, &regions, 2_000_000_000)?;
    assert_eq!(clean.verdict, ScrubVerdict::Clean);
    assert!(
        !storage.candidates[&candidate.import_id]
            .active_obligation_ids
            .is_empty()
    );
    for (state, prove) in [
        (ObligationState::Failed, true),
        (ObligationState::Cancelled, true),
        (ObligationState::Indeterminate, false),
        (ObligationState::Verified, false),
    ] {
        revise_obligations(&mut storage, &report, state, prove, None)?;
        storage.refresh_retention_pins()?;
        assert!(
            !storage.candidates[&candidate.import_id]
                .active_obligation_ids
                .is_empty(),
            "{state:?} without proved repair/disposition must preserve custody",
        );
    }
    revise_obligations(&mut storage, &report, ObligationState::Verified, true, None)?;
    storage.shutdown_and_flush()?;
    let mut storage = StorageEngine::open(&manifest, Some(directory.path()))?;
    assert!(
        storage.candidates[&candidate.import_id]
            .active_obligation_ids
            .is_empty()
    );
    scrub(&mut storage, &regions, 2_000_000_001)?;
    assert!(
        storage
            .pack_store
            .object_tombstone(&candidate.object_digests[0])?
            .is_some()
    );
    Ok(())
}
