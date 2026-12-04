#![forbid(unsafe_code)]
//! Real AVC/HEVC source bytes must still decode after hold/retention/recovery.

use fss_core::{
    EventEvidence, EventId, EventKind, EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
    RuntimeGrant, StreamId,
};
use fss_packet::access_unit::{AccessUnitAssembler, AccessUnitLimits};
use fss_packet::h265_access_unit::{H265AccessUnitAssembler, H265AccessUnitLimits};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::{ReferencePolicyAction, policy_decision_path};

use super::super::tests::{TestDirectory, manifest, selected_batch};
use super::*;
use crate::regions::DaemonRegionTree;

type Test = Result<(), Box<dyn std::error::Error>>;
const AVC: &[u8] =
    include_bytes!("../../../../../fss-codec-h264/tests/fixtures/decode/m_b_pyramid_ref3.h264");
const HEVC: &[u8] =
    include_bytes!("../../../../../fss-codec-h265/tests/fixtures/decode/b_qcif_pyramid.h265");

fn annex_b(nals: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for nal in nals {
        bytes.extend_from_slice(&[0, 0, 0, 1]);
        bytes.extend_from_slice(nal);
    }
    bytes
}

fn units(codec: MediaCodec) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let nals: Vec<Vec<Vec<u8>>> = match codec {
        MediaCodec::H264 => {
            let mut assembler = AccessUnitAssembler::new(AccessUnitLimits::default())?;
            let mut units = Vec::new();
            for nal in fss_codec_h264::annex_b_nal_units(AVC) {
                if let Some(unit) = assembler.push(nal)? {
                    units.push(unit);
                }
            }
            units.extend(assembler.flush());
            units
                .into_iter()
                .filter(|unit| unit.nals.iter().any(|nal| matches!(nal[0] & 31, 1 | 5)))
                .map(|unit| unit.nals)
                .collect()
        }
        MediaCodec::H265 => {
            let mut assembler = H265AccessUnitAssembler::new(H265AccessUnitLimits::default())?;
            let mut units = Vec::new();
            for nal in fss_codec_h265::annex_b_nal_units(HEVC) {
                if let Some(unit) = assembler.push(nal)? {
                    units.push(unit);
                }
            }
            if let Some(unit) = assembler.flush() {
                units.push(unit);
            }
            units
                .into_iter()
                .filter(|unit| unit.nals.iter().any(|nal| (nal[0] >> 1) & 63 < 32))
                .map(|unit| unit.nals)
                .collect()
        }
        MediaCodec::Mjpeg => return Err("inter-frame fixture required".into()),
    };
    let units: Vec<_> = nals
        .into_iter()
        .take(5)
        .map(|nals| annex_b(&nals))
        .collect();
    assert_eq!(
        units.len(),
        5,
        "real reorder fixture must contain five pictures"
    );
    assert!(
        independent_access_unit(codec, &units[0]),
        "fixture starts with configured IDR"
    );
    assert!(
        units[1..]
            .iter()
            .all(|bytes| !independent_access_unit(codec, bytes))
    );
    Ok(units)
}

fn decoded(
    codec: MediaCodec,
    bytes: &[u8],
) -> Result<BTreeMap<u64, [u8; 32]>, Box<dyn std::error::Error>> {
    match codec {
        MediaCodec::H264 => {
            let mut decoder =
                fss_codec_h264::Decoder::new(fss_codec_h264::DecoderLimits::default())?;
            let mut pictures = decoder.decode_annex_b(bytes)?;
            pictures.extend(decoder.finish()?);
            Ok(pictures
                .into_iter()
                .map(|picture| (picture.decode_index(), picture.i420_sha256()))
                .collect())
        }
        MediaCodec::H265 => {
            let mut decoder =
                fss_codec_h265::Decoder::new(fss_codec_h265::DecoderLimits::default())?;
            let mut pictures = Vec::new();
            for nal in fss_codec_h265::annex_b_nal_units(bytes) {
                if let Some(picture) = decoder.decode_nal(nal)? {
                    pictures.push(picture);
                }
                while let Some(picture) = decoder.next_output() {
                    pictures.push(picture);
                }
            }
            pictures.extend(decoder.finish()?);
            Ok(pictures
                .into_iter()
                .map(|picture| (picture.decode_index(), picture.i420_sha256()))
                .collect())
        }
        MediaCodec::Mjpeg => Err("inter-frame fixture required".into()),
    }
}

fn frame(
    codec: MediaCodec,
    bytes: &[u8],
    sequence: u64,
    generation: u64,
) -> Result<CameraFrame, Box<dyn std::error::Error>> {
    Ok(CameraFrame {
        sensor_id: SensorId::parse("sensor:retention")?,
        stream_generation: generation,
        stream_id: StreamId::parse(format!("stream:decode:g{generation}"))?,
        sequence,
        media_pts_ns: i128::from(sequence),
        host_receive_ns: i128::from(sequence),
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec,
        is_keyframe: independent_access_unit(codec, bytes),
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload: bytes.to_vec(),
        // Storage consumes exact encoded bytes; pixels do not participate in this fixture.
        pixels: FramePixelInput::Luma {
            pixels: vec![0; 32 * 32],
        },
        source_digest: ContentDigest::sha256(bytes),
        zone_id: "driveway".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

fn ingest(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    frame: CameraFrame,
    chunk_frames: usize,
) -> Test {
    let adapter = if frame.codec == MediaCodec::H265 {
        CameraAdapterKind::RtspHevc
    } else {
        CameraAdapterKind::Rtsp
    };
    storage.ingest_frame(
        Arc::new(frame),
        adapter,
        chunk_frames,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    Ok(())
}

fn ingest_units(
    storage: &mut StorageEngine,
    regions: &DaemonRegionTree,
    codec: MediaCodec,
    units: &[Vec<u8>],
) -> Test {
    for (index, bytes) in units.iter().enumerate() {
        ingest(
            storage,
            regions,
            frame(codec, bytes, index as u64 + 1, 1)?,
            1,
        )?;
    }
    Ok(())
}

fn event(sequence: u64, source: &[u8]) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse("event:decode-tail")?;
    let evidence: Vec<_> = ["power:a", "power:b"]
        .into_iter()
        .map(|domain| EventEvidence {
            digest: ContentDigest::sha256(domain.as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: domain.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: Some(ContentDigest::sha256(source)),
            identity_digest: None,
        })
        .collect();
    let decision_path = policy_decision_path(
        &event_id,
        &evidence,
        EventState::Corroborated,
        ReferencePolicyAction::PrepareAlert,
    );
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state: EventState::Corroborated,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::point(TimestampNs(i128::from(sequence))),
        uncertainty_reason: None,
        zone_ids: vec!["driveway".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn archive(storage: &StorageEngine) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut roots = Vec::new();
    for (id, root) in &storage.candidate_roots {
        roots.push((root_order(id)?.1, root));
    }
    roots.sort_by_key(|(ordinal, _)| *ordinal);
    let mut bytes = Vec::new();
    for (_, root) in roots {
        assert!(
            storage
                .projection
                .snapshot_latest()
                .get_footage_import(&root.media_digest)
                .is_some()
        );
        let encoded = storage.pack_store.read_verified_with_budget(
            &root.media_digest,
            &PackReadBudget::new(MAX_EVENT_SOURCE_READ_BYTES),
        )?;
        let media = MediaChunkView::parse(&encoded)?;
        for index in 0..media.frame_count() {
            bytes.extend_from_slice(media.frame_bytes_verified(index)?);
        }
    }
    Ok(bytes)
}

fn release_event_holds(storage: &mut StorageEngine, regions: &DaemonRegionTree) -> Test {
    let holds: Vec<_> = storage
        .projection
        .snapshot_latest()
        .holds()
        .filter(|hold| hold.active && hold.scope == "daemon:event:event:decode-tail")
        .map(|hold| (hold.hold_id.clone(), hold.scope.clone(), hold.target_digest))
        .collect();
    assert!(!holds.is_empty());
    for (id, scope, target) in holds {
        let (object, delta) = storage.hold_delta(id, scope, target, false, TimestampNs(10_000))?;
        let object_id = delta.object_id.clone();
        let generation = delta.new_generation;
        storage.combiner.submit_with_authority(
            regions.storage_ledger_cx(),
            regions.region_tree(),
            CommitProposal {
                request_digest: delta.payload_digest,
                sensor_scope: "retention:decode-test-release".to_owned(),
                objects: vec![object],
                deltas: vec![delta],
                batch_id_prefix: "decode-test-release".to_owned(),
            },
        )?;
        storage.record_object_generation(object_id, generation)?;
    }
    storage.refresh_retention_pins()?;
    Ok(())
}

#[test]
fn event_tail_holds_predecessors_across_restart_and_replays_actual_avc_hevc_pixels() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
        let units = units(codec)?;
        let original = units.concat();
        let expected = decoded(codec, &original)?;
        assert_eq!(expected.len(), units.len());
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        ingest_units(&mut storage, &regions, codec, &units)?;
        let source_count = storage.candidate_roots.len();
        storage.commit_event_hypothesis(
            &event(units.len() as u64, &units[units.len() - 1])?,
            vec![SensorId::parse("sensor:retention")?],
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        assert_eq!(source_count, units.len());
        assert!(
            storage
                .candidates
                .values()
                .all(|candidate| candidate.active_event_ids == ["event:decode-tail"])
        );
        storage.shutdown_and_flush()?;
        let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
        assert_eq!(reopened.candidate_roots.len(), source_count);
        assert!(
            reopened
                .candidates
                .values()
                .all(RetentionCandidate::is_pinned)
        );
        assert_eq!(decoded(codec, &archive(&reopened)?)?, expected);
        assert!(
            selected_batch(&reopened).is_err(),
            "an expired event keeps its entire source chain"
        );
        release_event_holds(&mut reopened, &regions)?;
        let batch = selected_batch(&reopened)?;
        assert_eq!(
            batch.tombstones.len(),
            source_count,
            "released whole chains are reclaimable"
        );
        reopened.execute_eviction_and_compaction(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        assert!(reopened.candidate_roots.is_empty());
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn retained_tail_replans_and_stale_batch_refuses_before_query_retirement() -> Test {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let units = units(MediaCodec::H264)?;
    ingest_units(&mut storage, &regions, MediaCodec::H264, &units)?;
    let last = storage
        .candidate_roots
        .iter()
        .max_by_key(|(_, root)| root.capture_interval.latest)
        .map(|(id, _)| id.clone())
        .ok_or("tail missing")?;
    storage.set_candidate_hold(
        &last,
        "hold:tail",
        true,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let stale = selected_batch(&storage)?;
    assert_eq!(stale.tombstones.len(), units.len() - 1);
    let head = storage.projection.head_anchor();
    assert!(
        storage
            .execute_eviction_and_compaction(
                &stale,
                regions.storage_ledger_cx(),
                regions.region_tree()
            )
            .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);
    assert_eq!(
        decoded(MediaCodec::H264, &archive(&storage)?)?.len(),
        units.len()
    );
    let outcome = storage
        .replan_with_decode_dependencies(RetentionPlanOutcome::Evict(stale), TimestampNs(10_000))?;
    assert!(matches!(
        outcome,
        RetentionPlanOutcome::NoAction { .. }
            | RetentionPlanOutcome::QuotaPinned {
                partial_eviction: None,
                ..
            }
    ));
    assert!(
        storage
            .candidates
            .values()
            .all(RetentionCandidate::is_pinned)
    );
    storage.set_candidate_hold(
        &last,
        "hold:tail",
        false,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    storage.clear_decode_dependency_pins();
    storage.refresh_retention_pins()?;
    let batch = selected_batch(&storage)?;
    storage.execute_eviction_and_compaction(
        &batch,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(storage.candidate_roots.is_empty());
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn missing_generation_gap_discontinuity_and_false_keyframe_refuse_event_without_publishing() -> Test
{
    for fault in [
        "missing",
        "generation",
        "sequence",
        "discontinuity",
        "parameters",
    ] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let units = units(MediaCodec::H264)?;
        let first = if fault == "parameters" {
            annex_b(
                &fss_codec_h264::annex_b_nal_units(&units[0])
                    .filter(|nal| nal[0] & 31 == 5)
                    .map(|nal| nal.to_vec())
                    .collect::<Vec<_>>(),
            )
        } else {
            units[0].clone()
        };
        if fault != "missing" {
            ingest(
                &mut storage,
                &regions,
                frame(MediaCodec::H264, &first, 1, 1)?,
                1,
            )?;
        }
        let sequence = if fault == "sequence" { 3 } else { 2 };
        let mut tail = frame(
            MediaCodec::H264,
            &units[1],
            sequence,
            if fault == "generation" { 2 } else { 1 },
        )?;
        tail.is_keyframe = true; // An untrusted flag is never a decode reset.
        tail.discontinuity_before = fault == "discontinuity";
        ingest(&mut storage, &regions, tail, 1)?;
        let head = storage.projection.head_anchor();
        assert!(
            storage
                .commit_event_hypothesis(
                    &event(sequence, &units[1])?,
                    vec![SensorId::parse("sensor:retention")?],
                    regions.storage_ledger_cx(),
                    regions.region_tree()
                )
                .is_err(),
            "{fault}"
        );
        assert_eq!(storage.projection.head_anchor(), head, "{fault}");
        assert!(
            !storage
                .projection
                .snapshot_latest()
                .holds()
                .any(|hold| hold.active)
        );
        storage.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn live_buffer_protects_predecessor_and_native_keyframe_starts_a_new_chunk() -> Test {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let units = units(MediaCodec::H264)?;
    ingest(
        &mut storage,
        &regions,
        frame(MediaCodec::H264, &units[0], 1, 1)?,
        1,
    )?;
    ingest(
        &mut storage,
        &regions,
        frame(MediaCodec::H264, &units[1], 2, 1)?,
        16,
    )?;
    let batch = selected_batch(&storage)?;
    let removing = batch
        .tombstones
        .iter()
        .map(|tomb| tomb.import_id.clone())
        .collect();
    assert_eq!(storage.decode_eviction_blockers(&removing)?.len(), 1);
    ingest(
        &mut storage,
        &regions,
        frame(MediaCodec::H264, &units[0], 3, 1)?,
        16,
    )?;
    assert_eq!(
        storage.candidate_roots.len(),
        2,
        "new keyframe flushes the preceding P chunk"
    );
    let first = storage
        .gop_buffers
        .values()
        .next()
        .and_then(|buffer| buffer.first_frame())
        .ok_or("new IDR buffer")?;
    assert_eq!(first.sequence, 3);
    assert!(independent_access_unit(first.codec, &first.encoded_payload));
    let batch = selected_batch(&storage)?;
    let removing = batch
        .tombstones
        .iter()
        .map(|tomb| tomb.import_id.clone())
        .collect();
    assert!(
        storage.decode_eviction_blockers(&removing)?.is_empty(),
        "fresh IDR does not pin the ended group"
    );
    assert!(
        storage
            .flush_camera_gop(
                &SensorId::parse("sensor:retention")?,
                CameraAdapterKind::Rtsp,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?
            .is_some(),
        "shutdown must publish the new IDR still owned by the live buffer"
    );
    assert!(storage.gop_buffers.is_empty());
    assert_eq!(storage.candidate_roots.len(), 3);
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn interrupted_retirement_defers_for_later_dependents_and_complete_groups_resume() -> Test {
    for later_dependent in [true, false] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let units = units(MediaCodec::H264)?;
        ingest(
            &mut storage,
            &regions,
            frame(MediaCodec::H264, &units[0], 1, 1)?,
            1,
        )?;
        if !later_dependent {
            for (index, bytes) in units.iter().enumerate().skip(1) {
                ingest(
                    &mut storage,
                    &regions,
                    frame(MediaCodec::H264, bytes, index as u64 + 1, 1)?,
                    1,
                )?;
            }
        }
        let batch = selected_batch(&storage)?;
        let source = storage
            .candidate_roots
            .values()
            .next()
            .ok_or("source missing")?
            .media_digest;
        storage.commit_retention_deletions(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        if later_dependent {
            ingest(
                &mut storage,
                &regions,
                frame(MediaCodec::H264, &units[1], 2, 1)?,
                1,
            )?;
        }
        storage.shutdown_and_flush()?;
        let mut reopened = StorageEngine::open(&config, Some(&dir.0))?;
        if later_dependent {
            assert_eq!(reopened.retention_intents.len(), 1);
            assert!(reopened.pack_store.lookup(&source)?.is_some());
            assert!(reopened.pack_store.object_tombstone(&source)?.is_none());
            // Physical custody survives, but prior canonical retirement is not rewritten
            // into evidence availability. Such an event must still refuse.
            assert!(
                reopened
                    .commit_event_hypothesis(
                        &event(2, &units[1])?,
                        vec![SensorId::parse("sensor:retention")?],
                        regions.storage_ledger_cx(),
                        regions.region_tree()
                    )
                    .is_err()
            );
            let tail_batch = selected_batch(&reopened)?;
            reopened.execute_eviction_and_compaction(
                &tail_batch,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            reopened.resume_committed_retention_intents()?;
        }
        assert!(reopened.retention_intents.is_empty());
        assert!(reopened.candidate_roots.is_empty());
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn budget_and_non_idr_hevc_random_access_never_claim_an_independent_chain() -> Test {
    let hevc = units(MediaCodec::H265)?;
    let mut cra = Vec::new();
    for nal in fss_codec_h265::annex_b_nal_units(&hevc[0]) {
        let mut nal = nal.to_vec();
        if matches!((nal[0] >> 1) & 63, 19 | 20) {
            nal[0] = (nal[0] & 0x81) | (21 << 1);
        }
        cra.push(nal);
    }
    assert!(!independent_access_unit(MediaCodec::H265, &annex_b(&cra)));
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    ingest_units(&mut storage, &regions, MediaCodec::H265, &hevc)?;
    let head = storage.projection.head_anchor();
    let mut targets = storage
        .candidate_roots
        .values()
        .map(|root| root.media_digest)
        .collect();
    assert!(
        storage
            .expand_event_decode_sources(&mut targets, &PackReadBudget::new(1))
            .is_err()
    );
    assert_eq!(storage.projection.head_anchor(), head);
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn independent_synthetic_frames_keep_gapped_sequence_custody() -> Test {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let mut last_source = Vec::new();
    for sequence in [1_u64, 3] {
        let mut source = b"FSSA".to_vec();
        source.extend_from_slice(&sequence.to_be_bytes());
        source.extend_from_slice(&1_u64.to_be_bytes());
        source.extend_from_slice(&vec![0; 32 * 32]);
        let mut input = frame(MediaCodec::H264, &source, sequence, 1)?;
        input.is_keyframe = true;
        input.discontinuity_before = sequence != 1;
        storage.ingest_frame(
            Arc::new(input),
            CameraAdapterKind::Synthetic,
            2,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        last_source = source;
    }
    assert_eq!(
        storage.candidate_roots.len(),
        1,
        "synthetic count grouping is unchanged"
    );
    storage.commit_event_hypothesis(
        &event(3, &last_source)?,
        vec![SensorId::parse("sensor:retention")?],
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(
        storage
            .candidates
            .values()
            .all(RetentionCandidate::is_pinned)
    );
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn capacity_pressure_reclaims_a_whole_unheld_chain_without_stranding_other_groups() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let dir = TestDirectory::new()?;
        let config = manifest()?;
        let regions =
            DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let units = units(codec)?;
        ingest_units(&mut storage, &regions, codec, &units)?;
        // An independently configured next group survives the capacity eviction.
        for (index, bytes) in units.iter().take(2).enumerate() {
            ingest(
                &mut storage,
                &regions,
                frame(codec, bytes, units.len() as u64 + index as u64 + 1, 1)?,
                1,
            )?;
        }
        let first = storage
            .candidates
            .values()
            .min_by_key(|candidate| candidate.capture_end_ns)
            .ok_or("oldest source missing")?
            .clone();
        let media_bytes: u64 = storage
            .candidates
            .values()
            .map(|candidate| candidate.byte_size)
            .sum();
        storage.retention_config.sensor_policies.clear();
        storage.retention_config.retain_hot_ns = 1_000_000;
        storage.retention_config.max_sensor_bytes = media_bytes - first.byte_size / 2;
        storage.retention_config.max_total_deployment_bytes = 1 << 40;
        let now = TimestampNs(100);
        let initial = plan_retention(
            &storage.retention_config,
            &storage.retention_plan_candidates_for_eviction()?,
            now,
        )?;
        let RetentionPlanOutcome::Evict(raw) = &initial else {
            return Err("capacity selection missing".into());
        };
        assert_eq!(
            raw.tombstones.len(),
            1,
            "individual planner initially removes only an IDR prefix"
        );
        assert_eq!(raw.tombstones[0].import_id, first.import_id);
        assert_eq!(
            raw.tombstones[0].reason,
            EvictionReason::SensorQuotaExceeded
        );
        let corrected = storage.replan_with_decode_dependencies(initial, now)?;
        let RetentionPlanOutcome::Evict(batch) = corrected else {
            return Err("an unheld complete source group must remain reclaimable".into());
        };
        assert_eq!(batch.tombstones.len(), units.len());
        assert!(
            batch
                .tombstones
                .iter()
                .all(|tomb| tomb.reason == EvictionReason::SensorQuotaExceeded)
        );
        assert_eq!(
            batch.reclaimable_bytes,
            batch
                .tombstones
                .iter()
                .map(|tomb| tomb.byte_size)
                .sum::<u64>()
        );
        assert_eq!(
            batch.total_bytes_after,
            batch.total_bytes_before - batch.reclaimable_bytes
        );
        storage.execute_eviction_and_compaction(
            &batch,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        assert_eq!(storage.candidate_roots.len(), 2);
        assert_eq!(
            decoded(codec, &archive(&storage)?)?,
            decoded(codec, &units[..2].concat())?
        );
        storage.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn age_only_expiry_does_not_expand_into_younger_dependent_footage() -> Test {
    let dir = TestDirectory::new()?;
    let config = manifest()?;
    let regions =
        DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
    let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
    let units = units(MediaCodec::H264)?;
    ingest_units(&mut storage, &regions, MediaCodec::H264, &units)?;
    storage.retention_config.sensor_policies.clear();
    storage.retention_config.retain_hot_ns = 1_000;
    storage.retention_config.max_sensor_bytes = 1 << 40;
    storage.retention_config.max_total_deployment_bytes = 1 << 40;
    let now = TimestampNs(1_001);
    let initial = plan_retention(
        &storage.retention_config,
        &storage.retention_plan_candidates_for_eviction()?,
        now,
    )?;
    let RetentionPlanOutcome::Evict(raw) = &initial else {
        return Err("expired prefix selection missing".into());
    };
    assert_eq!(raw.tombstones.len(), 1);
    assert_eq!(raw.tombstones[0].reason, EvictionReason::ExpiredHotWindow);
    let head = storage.projection.head_anchor();
    let corrected = storage.replan_with_decode_dependencies(initial, now)?;
    assert!(matches!(corrected, RetentionPlanOutcome::NoAction { .. }));
    assert_eq!(storage.projection.head_anchor(), head);
    assert_eq!(storage.candidate_roots.len(), units.len());
    assert_eq!(
        decoded(MediaCodec::H264, &archive(&storage)?)?.len(),
        units.len()
    );
    storage.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn interleaved_sanitized_sensor_stream_codec_or_adapter_cannot_hide_a_dependency() -> Test {
    for different in ["sensor", "stream", "codec", "adapter"] {
        let dir = TestDirectory::new()?;
        let mut config = manifest()?;
        // Keep one ledger owner while exercising source identity independently from
        // the live camera drivers. New source names distinguish historical aliases.
        let regions =
            DaemonRegionTree::initialize(&config, "principal:decode-retention", TimestampNs(0))?;
        if different == "sensor" {
            let mut camera = config.cameras[0].clone();
            camera.sensor_id = SensorId::parse("sensor_retention")?;
            assert_ne!(camera.sensor_id, config.cameras[0].sensor_id);
            assert_eq!(
                sanitize_object_part(camera.sensor_id.as_str()),
                sanitize_object_part(config.cameras[0].sensor_id.as_str())
            );
            for grant in [
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ] {
                regions
                    .storage_ledger_cx()
                    .require_grant_for(grant, camera.sensor_id.as_str())?;
            }
            config.cameras.push(camera);
        }
        let mut storage = StorageEngine::open(&config, Some(&dir.0))?;
        let avc = units(MediaCodec::H264)?;
        ingest(
            &mut storage,
            &regions,
            frame(MediaCodec::H264, &avc[0], 1, 1)?,
            1,
        )?;
        let original = storage
            .candidate_roots
            .keys()
            .next()
            .ok_or("original source missing")?
            .clone();
        let original_digest = storage.candidate_roots[&original].media_digest;
        let mut other = if different == "codec" {
            frame(MediaCodec::H265, &units(MediaCodec::H265)?[0], 1, 1)?
        } else {
            frame(MediaCodec::H264, &avc[0], 1, 1)?
        };
        // The source chunk differs even when only its metadata sensor changes.
        // Otherwise direct object dedup protection would mask the codec bug.
        other.host_receive_ns = 2;
        other.media_pts_ns = 2;
        if different == "sensor" {
            other.sensor_id = SensorId::parse("sensor_retention")?;
        }
        if different == "stream" {
            other.stream_id = StreamId::parse("stream:other:g1")?;
        }
        if different == "adapter" {
            let mut synthetic = b"FSSA".to_vec();
            synthetic.extend_from_slice(&1_u64.to_be_bytes());
            synthetic.extend_from_slice(&1_u64.to_be_bytes());
            synthetic.extend_from_slice(&vec![0; 32 * 32]);
            other.source_digest = ContentDigest::sha256(&synthetic);
            other.encoded_payload = synthetic;
            other.is_keyframe = true;
            storage.ingest_frame(
                Arc::new(other),
                CameraAdapterKind::Synthetic,
                1,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
        } else {
            ingest(&mut storage, &regions, other, 1)?;
        }
        let foreign = storage
            .candidate_roots
            .keys()
            .find(|id| *id != &original)
            .ok_or("interleaved source missing")?
            .clone();
        assert_ne!(
            storage.candidate_roots[&foreign].media_digest,
            original_digest
        );
        if different == "sensor" {
            assert_ne!(root_order(&original)?.0, root_order(&foreign)?.0);
        } else {
            assert_eq!(
                root_order(&original)?.0,
                root_order(&foreign)?.0,
                "one source name cannot hide an incompatible stream, codec or adapter"
            );
        }
        ingest(
            &mut storage,
            &regions,
            frame(MediaCodec::H264, &avc[1], 2, 1)?,
            1,
        )?;
        let tail = storage
            .candidate_roots
            .keys()
            .find(|id| *id != &original && *id != &foreign)
            .ok_or("dependent source missing")?
            .clone();
        storage.set_candidate_hold(
            &foreign,
            "hold:interleaved",
            true,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        storage.set_candidate_hold(
            &tail,
            "hold:dependent",
            true,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let batch = selected_batch(&storage)?;
        assert_eq!(batch.tombstones.len(), 1);
        assert_eq!(batch.tombstones[0].import_id, original);
        drop(storage.pack_store.prepare_eviction(&batch)?);
        let head = storage.projection.head_anchor();
        assert!(
            storage
                .execute_eviction_and_compaction(
                    &batch,
                    regions.storage_ledger_cx(),
                    regions.region_tree()
                )
                .is_err(),
            "{different}"
        );
        assert_eq!(storage.projection.head_anchor(), head);
        assert!(storage.pack_store.lookup(&original_digest)?.is_some());
        assert_eq!(storage.candidate_roots.len(), 3);
        // Conservative mixed-identity refusal does not permanently pin ended groups.
        storage.set_candidate_hold(
            &foreign,
            "hold:interleaved",
            false,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        storage.set_candidate_hold(
            &tail,
            "hold:dependent",
            false,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let whole = selected_batch(&storage)?;
        assert_eq!(whole.tombstones.len(), 3);
        storage.execute_eviction_and_compaction(
            &whole,
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        assert!(storage.candidate_roots.is_empty());
        storage.shutdown_and_flush()?;
    }
    Ok(())
}
