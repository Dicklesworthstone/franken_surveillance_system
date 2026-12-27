#![forbid(unsafe_code)]
//! Native pack/ledger publication faults with real cross-epoch cognition output.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BatchId, CaptureInterval, EventHypothesis, EventState, EvidenceDelta, ObjectId, Plane,
    StreamId, TimestampNs,
};
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger, encode_batch};
use fss_pack::{
    MediaCodec, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, RetentionCandidate,
    RetentionPlanOutcome, RetentionRingConfig, plan_retention,
};
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, ProjectionRecordPayload, ProjectionStore,
};
use fss_reference::ingest::live_corroborate::verify_live_explanation;
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

use super::*;
use crate::sensor::SyntheticDetectionHint;
use crate::{
    CameraFrame, DaemonRegionTree, PerceptionConfig, PerceptionEngine, PerceptionTickOutcome,
    SiteManifest,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

mod forward_reference;
mod forward_retry;
mod full_reference;

struct Directory(PathBuf);

impl Directory {
    fn new(label: &str) -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-live-explanation-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    manifest: SiteManifest,
    regions: DaemonRegionTree,
    storage: StorageEngine,
    bindings: BTreeMap<SensorId, MaskBinding>,
    outcome: PerceptionTickOutcome,
    directory: Directory,
}

impl Fixture {
    fn new(label: &str) -> Test<Self> {
        let directory = Directory::new(label)?;
        let manifest = SiteManifest::parse_json(
            r#"{
            "schema":"fss.site_manifest.v1",
            "site_id":"live-explanation-custody",
            "ring_cap_bytes":67108864, "retain_hot_ns":86400000000000,
            "soft_watermark_pct":75, "hard_watermark_pct":95,
            "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
            "cameras":[
                {"sensor_id":"sensor:a","adapter":"synthetic","endpoint":"synthetic://a",
                 "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:a"]},
                {"sensor_id":"sensor:b","adapter":"synthetic","endpoint":"synthetic://b",
                 "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:b"]}
            ],
            "topology":{"shared_zones":[
                {"zone_id":"entry","cameras":["sensor:a","sensor:b"],"max_separation_ns":5000000000}
            ]}
        }"#,
        )?;
        let regions = DaemonRegionTree::initialize(
            &manifest,
            "principal:live-explanation-tests",
            TimestampNs(0),
        )?;
        let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
        let bindings = manifest
            .cameras
            .iter()
            .map(|camera| (camera.sensor_id.clone(), MaskBinding::NoPolicy))
            .collect::<BTreeMap<_, _>>();
        let mut engine = PerceptionEngine::new(
            &manifest,
            PerceptionConfig {
                worker_count: 1,
                ..PerceptionConfig::default()
            },
        )?;
        engine.synchronize_privacy(&bindings)?;
        for sequence in 1..=2 {
            engine
                .process_frames(&[
                    Arc::new(frame("sensor:a", sequence, false)?),
                    Arc::new(frame("sensor:b", sequence, false)?),
                ])?
                .ok_or("baseline epoch missing")?;
        }
        let earlier = Arc::new(frame("sensor:a", 3, true)?);
        let unmatched = engine
            .process_frames(&[Arc::clone(&earlier)])?
            .ok_or("unmatched epoch missing")?;
        assert!(unmatched.decisions.is_empty());
        assert!(engine.corroborator().window_len() > 0);
        let outcome = engine
            .process_frames(&[Arc::new(frame("sensor:b", 3, true)?)])?
            .ok_or("matched epoch missing")?;
        assert_eq!(outcome.decisions.len(), 1);
        let decision = &outcome.decisions[0];
        let event = decision.outcome.event().ok_or("event missing")?;
        assert_eq!(event.state, EventState::Indeterminate);
        assert!(
            event
                .evidence
                .iter()
                .any(|edge| { edge.capsule_digest == Some(earlier.source_digest) })
        );
        assert!(decision.retained_proof().is_some());
        Ok(Self {
            directory,
            manifest,
            regions,
            storage,
            bindings,
            outcome,
        })
    }

    fn stage(&self) -> Test<RetainedPerceptionEvidence> {
        Ok(self.storage.retain_perception_evidence(
            self.outcome.prepare_retained_evidence(&|| Ok(()))?,
            &self.bindings,
            self.regions.storage_pack_cx(),
            self.regions.region_tree(),
        )?)
    }
}

fn frame(sensor: &str, sequence: u64, motion: bool) -> Test<CameraFrame> {
    let encoded_payload = format!("synthetic:{sensor}:{sequence}:{motion}").into_bytes();
    let mut pixels = vec![80; 32 * 32];
    if motion {
        for y in 10..22 {
            for x in 10..22 {
                pixels[y * 32 + x] = 210;
            }
        }
    }
    Ok(CameraFrame {
        sensor_id: SensorId::parse(sensor)?,
        stream_generation: 1,
        stream_id: StreamId::parse(format!("stream:{sensor}:1"))?,
        sequence,
        media_pts_ns: i128::from(sequence) * 100_000_000,
        host_receive_ns: 50_000_000_000 + i128::from(sequence) * 100_000_000,
        rtt_jitter_ns: 2_000_000,
        node_clock_uncertainty_ns: 1_000_000,
        codec: MediaCodec::Mjpeg,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: [32, 32],
        source_digest: ContentDigest::sha256(&encoded_payload),
        encoded_payload,
        pixels: FramePixelInput::Luma { pixels },
        zone_id: "entry".to_owned(),
        synthetic_detections: if motion {
            vec![SyntheticDetectionHint {
                class_label: "person".to_owned(),
                score_ppm: 930_000,
                foot_px: None,
                zone_id: None,
                track_id: 101,
            }]
        } else {
            Vec::new()
        },
    })
}

fn events(outcome: &PerceptionTickOutcome) -> Test<Vec<(&EventHypothesis, Vec<SensorId>)>> {
    outcome
        .decisions
        .iter()
        .filter_map(|decision| {
            decision.outcome.event().map(|event| {
                let proof = decision.retained_proof().ok_or("event proof missing")?;
                let verified =
                    verify_live_explanation(event, proof.explanation_digest(), proof.objects())?;
                let sensors = verified
                    .observations
                    .iter()
                    .map(|observation| SensorId::parse(&observation.sensor_id))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((event, sensors))
            })
        })
        .collect()
}

fn erase_digest(storage: &StorageEngine, digest: ContentDigest) -> Test {
    let candidate = RetentionCandidate {
        import_id: format!("fixture:live-explanation:{}", digest),
        sensor_id: "sensor:a".to_owned(),
        capture_end_ns: TimestampNs(0),
        byte_size: storage
            .pack_store
            .lookup(&digest)?
            .map_or(1, |location| location.len),
        object_digests: vec![digest],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let config = RetentionRingConfig::new(1, 64 * 1024 * 1024, 64 * 1024 * 1024, 75, 95)?;
    let RetentionPlanOutcome::Evict(batch) =
        plan_retention(&config, &[candidate], TimestampNs(10))?
    else {
        return Err("fixture did not select the logical deletion".into());
    };
    let gate = Arc::clone(&storage.retention_gate);
    let _guard = gate.lock().map_err(|_| "retention gate poisoned")?;
    let proof = storage
        .pack_store
        .commit_eviction_tombstones(&batch, None)?;
    assert!(proof.covers_digest(&digest));
    Ok(())
}

fn deletion_authority_verified(storage: &StorageEngine) -> Test<bool> {
    Ok(storage
        .retention_gate
        .lock()
        .map_err(|_| "retention gate poisoned")?
        .is_verified())
}

/// Publish the real reference deletion header over native pack/ledger custody. Source
/// bytes deliberately survive: logical denial begins before physical reclamation.
fn append_reference_deletion(
    fixture: &Fixture,
    oracle: &mut MerkleEpochLedger,
    deleted: ContentDigest,
) -> Test<fss_reference::deletion::DeletionPlan> {
    use fss_reference::deletion::{DeletableObject, DeletionPlan, DeletionScope, Unattributed};
    let import = ContentDigest::sha256(b"reference-deletion-import");
    let plan = DeletionPlan {
        site_lineage: fixture.manifest.site_id.clone(),
        scope: DeletionScope::Import(import),
        imports: vec![import],
        basis_anchor: oracle.head_anchor().clone(),
        effect_journal_root: ContentDigest::sha256(b"empty-effects"),
        validity: CaptureInterval::point(TimestampNs(1)),
        scanned_objects: 1,
        scanned_bytes: 1,
        units: Vec::new(),
        deletable: vec![DeletableObject {
            digest: deleted,
            bytes: 1,
        }],
        retained: Vec::new(),
        tombstones: Vec::new(),
        retractions: Vec::new(),
        events: Vec::new(),
        blockers: Vec::new(),
        unknown_copies: Vec::new(),
        unattributed: Unattributed::default(),
    };
    let bytes = plan.canonical_bytes()?;
    let digest = plan.digest()?;
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &bytes,
            digest,
        )])?;
    let batch = oracle.prepare_batch(
        BatchId::parse(DeletionPlan::record_batch_id(digest))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:deletion:{}", digest.to_text()),
            family: fss_reference::reference_deployment::FAMILY_DELETION_RECORD.to_owned(),
            object_id: ObjectId::parse(plan.record_object_id_of(digest))?,
            prior_generation: None,
            new_generation: 1,
            validity: plan.validity,
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest],
    )?;
    fixture
        .storage
        .forward_writer()
        .forward_delta_batch(&encode_batch(&batch)?)?;
    oracle.append_batch(batch)?;
    assert!(deletion_authority_verified(&fixture.storage)?);
    assert!(
        !fixture
            .storage
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    Ok(plan)
}

#[test]
fn complete_cross_epoch_explanation_precedes_publication_and_survives_reopen() -> Test {
    let mut fixture = Fixture::new("reopen")?;
    let retained = fixture.stage()?;
    let event = fixture.outcome.decisions[0]
        .outcome
        .event()
        .ok_or("event")?
        .clone();
    let proof = fixture.outcome.decisions[0]
        .retained_proof()
        .ok_or("proof")?;
    let root = proof.explanation_digest();
    let expected = proof.objects().to_vec();
    assert!(
        fixture
            .storage
            .projection()
            .snapshot_latest()
            .get_event(&event.event_id)
            .is_none()
    );
    for (digest, bytes) in &expected {
        assert_eq!(fixture.storage.pack_store.read_verified(digest)?, *bytes);
    }
    let rows = events(&fixture.outcome)?;
    fixture.storage.commit_event_hypotheses_with_privacy(
        &rows,
        &fixture.bindings,
        &retained,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    let expected_read: u64 = retained
        .prepared
        .objects()
        .iter()
        .map(|(_, bytes)| (bytes.len() + PACK_RECORD_OVERHEAD_LEN) as u64)
        .sum();
    assert_eq!(retained.budget.used_bytes(), expected_read);
    drop(retained);
    fixture.storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&fixture.manifest, Some(&fixture.directory.0))?;
    let snapshot = reopened.projection().snapshot_latest();
    let projected = snapshot
        .get_event(&event.event_id)
        .ok_or("reopened event missing")?;
    let persisted = EventHypothesis::from_revision_bytes(
        &reopened.pack_store().read_verified(&projected.event_root)?,
    )?;
    assert_eq!(persisted, event);
    let objects = expected
        .iter()
        .map(|(digest, _)| {
            reopened
                .pack_store()
                .read_verified(digest)
                .map(|bytes| (*digest, bytes))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let explanation = verify_live_explanation(&persisted, root, &objects)?;
    assert_eq!(explanation.observations.len(), 2);
    assert!(!explanation.fusion_outcome.uncalibrated.is_empty());
    Ok(())
}

#[test]
fn missing_corrupt_and_wrong_kind_preimages_never_publish_an_event() -> Test {
    for fault in ["missing", "corrupt", "wrong-kind"] {
        let mut fixture = Fixture::new(fault)?;
        let head = fixture.storage.projection().head_anchor();
        let (digest, bytes) = fixture.outcome.decisions[0]
            .retained_proof()
            .ok_or("proof")?
            .objects()[0]
            .clone();
        if fault == "wrong-kind" {
            fixture
                .storage
                .pack_store
                .append_batch(&[PackObjectInput::with_digest(
                    PACK_KIND_RAW_PAYLOAD,
                    0,
                    &bytes,
                    digest,
                )])?;
            assert!(fixture.stage().is_err());
        } else {
            let retained = fixture.stage()?;
            fixture.storage.pack_store.seal_active_pack()?;
            let location = fixture
                .storage
                .pack_store
                .lookup(&digest)?
                .ok_or("location")?;
            let path = fixture
                .storage
                .pack_store
                .packs_dir()
                .join(location.pack_id.file_name());
            let original = fs::read(&path)?;
            if fault == "missing" {
                fs::remove_file(&path)?;
            } else {
                let mut damaged = original.clone();
                let offset = usize::try_from(location.offset)? + PACK_RECORD_HEADER_LEN + 1;
                *damaged.get_mut(offset).ok_or("proof outside pack")? ^= 1;
                fs::write(&path, damaged)?;
            }
            let rows = events(&fixture.outcome)?;
            assert!(
                fixture
                    .storage
                    .commit_event_hypotheses_with_privacy(
                        &rows,
                        &fixture.bindings,
                        &retained,
                        fixture.regions.storage_ledger_cx(),
                        fixture.regions.region_tree(),
                    )
                    .is_err(),
                "{fault}"
            );
            fs::write(path, original)?;
        }
        assert_eq!(fixture.storage.projection().head_anchor(), head, "{fault}");
        assert!(
            fixture
                .storage
                .projection()
                .snapshot_latest()
                .query_events(&Default::default(), 1)
                .entries
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn permanent_proof_source_and_model_deletions_win_between_stage_and_commit() -> Test {
    for target in ["proof", "observation", "source", "model", "cascade"] {
        let mut fixture = Fixture::new(target)?;
        let retained = fixture.stage()?;
        let observation = retained
            .prepared
            .observations()
            .first()
            .ok_or("observation")?;
        let digest = match target {
            "proof" => fixture.outcome.decisions[0]
                .retained_proof()
                .ok_or("proof")?
                .explanation_digest(),
            "observation" => observation.observation_digest(),
            "source" => observation.source_capsule_digest,
            "model" => observation.model_receipt_digest,
            _ => observation.cascade_receipt_digest,
        };
        erase_digest(&fixture.storage, digest)?;
        let head = fixture.storage.projection().head_anchor();
        let rows = events(&fixture.outcome)?;
        assert!(
            fixture
                .storage
                .commit_event_hypotheses_with_privacy(
                    &rows,
                    &fixture.bindings,
                    &retained,
                    fixture.regions.storage_ledger_cx(),
                    fixture.regions.region_tree(),
                )
                .is_err(),
            "{target}"
        );
        assert_eq!(fixture.storage.projection().head_anchor(), head);
    }
    Ok(())
}

#[test]
fn publication_rejects_cross_owner_event_substitution_and_changed_privacy() -> Test {
    let mut first = Fixture::new("owner-first")?;
    let mut second = Fixture::new("owner-second")?;
    let retained = first.stage()?;
    let rows = events(&second.outcome)?;
    let head = second.storage.projection().head_anchor();
    assert!(
        second
            .storage
            .commit_event_hypotheses_with_privacy(
                &rows,
                &second.bindings,
                &retained,
                second.regions.storage_ledger_cx(),
                second.regions.region_tree(),
            )
            .is_err()
    );
    assert_eq!(second.storage.projection().head_anchor(), head);

    let mut swapped = first.outcome.decisions[0]
        .outcome
        .event()
        .ok_or("event")?
        .clone();
    swapped.interval.latest.0 += 1;
    let sensors = vec![SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?];
    let head = first.storage.projection().head_anchor();
    assert!(
        first
            .storage
            .commit_event_hypotheses_with_privacy(
                &[(&swapped, sensors)],
                &first.bindings,
                &retained,
                first.regions.storage_ledger_cx(),
                first.regions.region_tree(),
            )
            .is_err()
    );
    assert_eq!(first.storage.projection().head_anchor(), head);

    let sensor = SensorId::parse("sensor:a")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    first
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::new(
            PACK_KIND_METADATA,
            0,
            &policy.to_bytes(),
        )])?;
    first
        .storage
        .declare_privacy_policy_for_test(&first.regions, &sensor, policy.digest())?;
    let changed = first.storage.projection().head_anchor();
    let rows = events(&first.outcome)?;
    assert!(matches!(
        first.storage.commit_event_hypotheses_with_privacy(
            &rows,
            &first.bindings,
            &retained,
            first.regions.storage_ledger_cx(),
            first.regions.region_tree(),
        ),
        Err(DaemonError::PrivacyMask(_))
    ));
    assert_eq!(first.storage.projection().head_anchor(), changed);
    Ok(())
}

#[test]
fn one_epoch_read_allowance_and_cancellation_fail_before_any_event_root() -> Test {
    let mut fixture = Fixture::new("read-budget")?;
    let retained = fixture.stage()?;
    retained
        .budget
        .reserve(MAX_PERCEPTION_EVIDENCE_BYTES as u64 - 1)?;
    let head = fixture.storage.projection().head_anchor();
    let rows = events(&fixture.outcome)?;
    assert!(matches!(
        fixture.storage.commit_event_hypotheses_with_privacy(
            &rows,
            &fixture.bindings,
            &retained,
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        ),
        Err(DaemonError::EventHistoryBudgetExhausted)
    ));
    assert_eq!(retained.budget.remaining_bytes(), 1);
    assert_eq!(fixture.storage.projection().head_anchor(), head);

    let mut fixture = Fixture::new("cancel")?;
    let retained = fixture.stage()?;
    fixture.regions.request_shutdown(TimestampNs(5))?;
    let head = fixture.storage.projection().head_anchor();
    let rows = events(&fixture.outcome)?;
    assert!(matches!(
        fixture.storage.commit_event_hypotheses_with_privacy(
            &rows,
            &fixture.bindings,
            &retained,
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        ),
        Err(DaemonError::Combiner(CombinerError::Cancelled))
    ));
    assert_eq!(retained.budget.used_bytes(), 0);
    assert_eq!(fixture.storage.projection().head_anchor(), head);
    Ok(())
}

#[test]
fn quota_and_complete_epoch_admission_refuse_before_new_proof_writes() -> Test {
    let mut fixture = Fixture::new("quota")?;
    let root = fixture.outcome.decisions[0]
        .retained_proof()
        .ok_or("proof")?
        .explanation_digest();
    let head = fixture.storage.projection().head_anchor();
    let event = fixture.outcome.decisions[0]
        .outcome
        .event()
        .ok_or("event")?
        .clone();
    assert!(
        fixture
            .storage
            .commit_event_hypothesis(
                &event,
                vec![SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?],
                fixture.regions.storage_ledger_cx(),
                fixture.regions.region_tree(),
            )
            .is_err(),
        "the generic event writer must not bypass live proof custody"
    );
    assert_eq!(fixture.storage.projection().head_anchor(), head);
    fixture.storage.quota_pinned.store(true, Ordering::Release);
    fixture.storage.pinned_bytes.store(123, Ordering::Release);
    assert!(matches!(
        fixture.storage.retain_perception_evidence(
            fixture.outcome.prepare_retained_evidence(&|| Ok(()))?,
            &fixture.bindings,
            fixture.regions.storage_pack_cx(),
            fixture.regions.region_tree(),
        ),
        Err(DaemonError::StorageQuotaPinned { .. })
    ));
    assert!(fixture.storage.pack_store.lookup(&root)?.is_none());
    assert_eq!(fixture.storage.projection().head_anchor(), head);

    let mut malformed = fixture.outcome.clone();
    malformed.decisions[0].sequence += 1;
    assert!(malformed.prepare_retained_evidence(&|| Ok(())).is_err());
    assert!(fixture.storage.pack_store.lookup(&root)?.is_none());
    let mut large = fixture.outcome.clone();
    let decision = large.decisions[0].clone();
    large.decisions.resize(8_193, decision);
    assert!(matches!(
        large.prepare_retained_evidence(&|| Ok(())),
        Err(DaemonError::EventHistoryBudgetExhausted)
    ));
    large.decisions.truncate(1);
    let per_proof = large.decisions[0]
        .retained_proof()
        .ok_or("proof")?
        .objects()
        .iter()
        .map(|(_, bytes)| bytes.len())
        .sum::<usize>();
    let required = MAX_PERCEPTION_EVIDENCE_BYTES / per_proof + 1;
    if required <= 8_192 {
        let duplicate = large.decisions[0].clone();
        large.decisions.resize(required, duplicate);
        assert!(
            matches!(
                large.prepare_retained_evidence(&|| Ok(())),
                Err(DaemonError::EventHistoryBudgetExhausted)
            ),
            "shared topology inputs must not refill the epoch's verification allowance"
        );
    }
    assert!(fixture.storage.pack_store.lookup(&root)?.is_none());

    // Exercise the earlier streaming gate with actual matched proof objects, before
    // final epoch collection has a chance to run or any proof metadata is retained.
    large.decisions.truncate(1);
    let duplicate = large.decisions[0].clone();
    let admitted = (MAX_PERCEPTION_EVIDENCE_BYTES / per_proof).min(8_192);
    let mut accumulator = crate::perception::DecisionAccumulator::default();
    for _ in 0..admitted {
        accumulator.append(vec![duplicate.clone()])?;
    }
    assert!(matches!(
        accumulator.append(vec![duplicate]),
        Err(DaemonError::EventHistoryBudgetExhausted)
    ));
    assert_eq!(
        accumulator.into_decisions().len(),
        admitted,
        "refusal cannot append a partial incoming frame or refill the proof allowance"
    );
    Ok(())
}

#[test]
fn malformed_forwarded_reference_deletion_preserves_live_authority_and_publication() -> Test {
    for family in [
        fss_reference::reference_deployment::FAMILY_DELETION_RECORD,
        fss_reference::reference_deployment::FAMILY_DELETION_COMPLETION,
    ] {
        let mut fixture = Fixture::new(family)?;
        let retained = fixture.stage()?;
        let event = fixture.outcome.decisions[0]
            .outcome
            .event()
            .ok_or("event")?
            .clone();
        let sensors = retained.event_sensors(&event)?;
        assert!(deletion_authority_verified(&fixture.storage)?);
        let bytes = b"an unverified proposed deletion is never committed authority";
        let digest = ContentDigest::sha256(bytes);
        fixture
            .storage
            .pack_store
            .append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, bytes)])?;
        let preparation = Directory::new("malformed-deletion-preparation")?;
        let oracle = MerkleEpochLedger::open(
            preparation.0.join("ledger"),
            &fixture.manifest.site_id,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let batch = oracle.prepare_batch(
            BatchId::parse(format!("batch:fixture:malformed-reference:{family}"))?,
            vec![EvidenceDelta {
                delta_id: format!("delta:malformed-reference:{family}"),
                family: family.to_owned(),
                object_id: ObjectId::parse("obj:fixture:reference-deletion-marker")?,
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::point(TimestampNs(1)),
                plane: Plane::Authority,
                payload_digest: digest,
                witness_digest: None,
                operation_id: None,
            }],
            [digest],
        )?;
        let before = fixture.storage.projection().head_anchor();
        let error = fixture
            .storage
            .forward_writer()
            .forward_delta_batch(&encode_batch(&batch)?)
            .err()
            .ok_or("malformed reference deletion was forwarded")?;
        assert!(matches!(
            error,
            DaemonError::Combiner(CombinerError::InvalidProposal(
                "reference deletion proposal did not pass canonical proof"
            ))
        ));
        assert_eq!(fixture.storage.projection().head_anchor(), before);
        assert!(deletion_authority_verified(&fixture.storage)?);
        assert_eq!(retained.budget.used_bytes(), 0);
        assert!(fixture.stage().is_ok());

        // Preflight refusal neither consumes a canonical generation nor poisons existing
        // live evidence. The real event may still publish and survive exact startup replay.
        let receipts = fixture.storage.commit_event_hypotheses_with_privacy(
            &[(&event, sensors)],
            &fixture.bindings,
            &retained,
            fixture.regions.storage_ledger_cx(),
            fixture.regions.region_tree(),
        )?;
        assert_eq!(receipts.len(), 1);
        drop(retained);
        let Fixture {
            storage,
            manifest,
            directory,
            ..
        } = fixture;
        storage.shutdown_and_flush()?;
        let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
        assert!(deletion_authority_verified(&reopened)?);
        assert!(
            reopened
                .projection()
                .snapshot_latest()
                .get_event(&event.event_id)
                .is_some()
        );
        reopened.shutdown_and_flush()?;
    }
    Ok(())
}

#[test]
fn unrelated_reference_deletion_allows_live_publication_before_completion_and_after_reopen() -> Test
{
    let mut fixture = Fixture::new("unrelated-reference")?;
    let preparation = Directory::new("unrelated-reference-ledger")?;
    let mut oracle = MerkleEpochLedger::open(
        preparation.0.join("ledger"),
        &fixture.manifest.site_id,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    // Native retention uses the same family name as reference plan transitions. Its
    // canonical FSPP payload must stay with the native owner, including after restart.
    let native_bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::FootageImport(ContentDigest::sha256(b"unrelated native import")),
    })
    .encode_bytes()?;
    let native_digest = ContentDigest::sha256(&native_bytes);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &native_bytes,
            native_digest,
        )])?;
    let native = oracle.prepare_batch(
        BatchId::parse("batch:fixture:native-retention")?,
        vec![EvidenceDelta {
            delta_id: "delta:fixture:native-retention".to_owned(),
            family: "deletion_tombstone".to_owned(),
            object_id: ObjectId::parse("obj:fixture:native-retention")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(1)),
            plane: Plane::Authority,
            payload_digest: native_digest,
            witness_digest: None,
            operation_id: None,
        }],
        [native_digest],
    )?;
    fixture
        .storage
        .forward_writer()
        .forward_delta_batch(&encode_batch(&native)?)?;
    oracle.append_batch(native)?;
    assert!(deletion_authority_verified(&fixture.storage)?);
    let deleted = ContentDigest::sha256(b"unrelated source already logically deleted");
    append_reference_deletion(&fixture, &mut oracle, deleted)?;
    assert!(
        fixture
            .storage
            .pack_store
            .object_tombstone(&deleted)?
            .is_none()
    );
    let retained = fixture.stage()?;
    let rows = events(&fixture.outcome)?;
    let receipt = fixture.storage.commit_event_hypotheses_with_privacy(
        &rows,
        &fixture.bindings,
        &retained,
        fixture.regions.storage_ledger_cx(),
        fixture.regions.region_tree(),
    )?;
    assert_eq!(receipt.len(), 1);
    drop(retained);
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert!(deletion_authority_verified(&reopened)?);
    assert!(
        !reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    reopened.retain_perception_evidence(
        outcome.prepare_retained_evidence(&|| Ok(()))?,
        &bindings,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn reference_deletion_denies_each_live_dependency_between_staging_and_publication() -> Test {
    for target in ["proof", "observation", "source", "model", "cascade"] {
        let mut fixture = Fixture::new(&format!("reference-{target}"))?;
        let retained = fixture.stage()?;
        let observation = retained
            .prepared
            .observations()
            .first()
            .ok_or("observation")?;
        let digest = match target {
            "proof" => fixture.outcome.decisions[0]
                .retained_proof()
                .ok_or("proof")?
                .explanation_digest(),
            "observation" => observation.observation_digest(),
            "source" => observation.source_capsule_digest,
            "model" => observation.model_receipt_digest,
            _ => observation.cascade_receipt_digest,
        };
        let preparation = Directory::new("reference-race-ledger")?;
        let mut oracle = MerkleEpochLedger::open(
            preparation.0.join("ledger"),
            &fixture.manifest.site_id,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        append_reference_deletion(&fixture, &mut oracle, digest)?;
        assert!(
            fixture
                .storage
                .pack_store
                .object_tombstone(&digest)?
                .is_none()
        );
        let head = fixture.storage.projection().head_anchor();
        let rows = events(&fixture.outcome)?;
        assert!(
            matches!(
                fixture.storage.commit_event_hypotheses_with_privacy(
                    &rows,
                    &fixture.bindings,
                    &retained,
                    fixture.regions.storage_ledger_cx(),
                    fixture.regions.region_tree(),
                ),
                Err(DaemonError::Combiner(CombinerError::InvalidProposal(
                    "live explanation cites committed reference deletion authority"
                )))
            ),
            "{target}"
        );
        assert_eq!(fixture.storage.projection().head_anchor(), head);
        assert!(
            fixture.stage().is_err(),
            "{target} must also fail at initial admission"
        );
    }
    Ok(())
}

#[test]
fn completed_reference_deletion_remains_precise_after_a_later_object_alias() -> Test {
    use fss_reference::deletion::{DeletionCompletion, DeletionPlan};
    let fixture = Fixture::new("completed-reference")?;
    let preparation = Directory::new("completed-reference-ledger")?;
    let mut oracle = MerkleEpochLedger::open(
        preparation.0.join("ledger"),
        &fixture.manifest.site_id,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let deleted = ContentDigest::sha256(b"completed unrelated source deletion");
    let plan = append_reference_deletion(&fixture, &mut oracle, deleted)?;
    let plan_digest = plan.digest()?;
    let completion = DeletionCompletion::of(&plan)?;
    let bytes = completion.canonical_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    fixture
        .storage
        .pack_store
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &bytes,
            digest,
        )])?;
    let mut delta = EvidenceDelta {
        delta_id: format!("delta:deletion-complete:{}", plan_digest.to_text()),
        family: fss_reference::reference_deployment::FAMILY_DELETION_COMPLETION.to_owned(),
        object_id: ObjectId::parse(plan.record_object_id_of(plan_digest))?,
        prior_generation: Some(1),
        new_generation: 2,
        validity: plan.validity,
        plane: Plane::Authority,
        payload_digest: digest,
        witness_digest: Some(plan_digest),
        operation_id: None,
    };
    let batch = oracle.prepare_batch(
        BatchId::parse(DeletionPlan::completion_batch_id(plan_digest))?,
        vec![delta.clone()],
        [plan_digest, digest],
    )?;
    fixture
        .storage
        .forward_writer()
        .forward_delta_batch(&encode_batch(&batch)?)?;
    oracle.append_batch(batch)?;
    delta.delta_id = "delta:reference-completion-alias".to_owned();
    delta.family = "fixture_ordinary_metadata".to_owned();
    delta.prior_generation = Some(2);
    delta.new_generation = 3;
    let alias = oracle.prepare_batch(
        BatchId::parse("batch:reference-completion-alias")?,
        vec![delta],
        [digest],
    )?;
    fixture
        .storage
        .forward_writer()
        .forward_delta_batch(&encode_batch(&alias)?)?;
    assert!(deletion_authority_verified(&fixture.storage)?);
    let Fixture {
        storage,
        manifest,
        regions,
        bindings,
        outcome,
        directory,
    } = fixture;
    storage.shutdown_and_flush()?;
    let mut reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert!(deletion_authority_verified(&reopened)?);
    assert!(
        !reopened
            .retention_gate
            .lock()
            .map_err(|_| "retention gate poisoned")?
            .is_available(deleted)
    );
    let retained = reopened.retain_perception_evidence(
        outcome.prepare_retained_evidence(&|| Ok(()))?,
        &bindings,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    reopened.commit_event_hypotheses_with_privacy(
        &events(&outcome)?,
        &bindings,
        &retained,
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    reopened.shutdown_and_flush()?;
    Ok(())
}
