#![forbid(unsafe_code)]
//! Actual daemon event publication and source holds, viewed through the immutable reader.

use fss_core::{
    CaptureInterval, DecisionPath, EventEvidence, EventHypothesis, EventId, EventKind, EventState,
    EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
};
use fss_projection_store::{EventRevisionPayload, FAMILY_EVENT_REVISION};

use super::*;

struct EventFixture {
    source: Fixture,
    event: EventHypothesis,
    other_import: ContentDigest,
    other_media_bytes: u64,
}

impl EventFixture {
    fn new() -> Test<Self> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fss-native-event-h3-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let manifest = SiteManifest::parse_json(
            r#"{
            "schema":"fss.site_manifest.v1","site_id":"site-native-h3",
            "ring_cap_bytes":10485760,"retain_hot_ns":1000000000,
            "soft_watermark_pct":75,"hard_watermark_pct":95,
            "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
            "cameras":[
              {"sensor_id":"sensor:a","adapter":"synthetic","endpoint":"synthetic://a",
               "secret_id":"secret:cam:a","priority_tier":"standard","zone_id":"driveway",
               "dimensions":[128,96],"failure_domains":["power:a"],"gop_frames":2},
              {"sensor_id":"sensor:b","adapter":"synthetic","endpoint":"synthetic://b",
               "secret_id":"secret:cam:b","priority_tier":"standard","zone_id":"driveway",
               "dimensions":[128,96],"failure_domains":["power:b"],"gop_frames":2}
            ]
        }"#,
        )?;
        let regions =
            DaemonRegionTree::initialize(&manifest, "principal:native-h3", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&manifest, Some(&root))?;
        let encoded = jpeg()?;
        let encoded_digest = ContentDigest::sha256(&encoded);
        let sensors = [SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?];
        for sensor in &sensors {
            for sequence in 1..=2 {
                let frame = CameraFrame {
                    sensor_id: sensor.clone(),
                    stream_generation: 1,
                    stream_id: StreamId::parse(format!("stream:{}:g1", sensor.as_str()))?,
                    sequence,
                    media_pts_ns: 99 + i128::from(sequence),
                    host_receive_ns: 99 + i128::from(sequence),
                    rtt_jitter_ns: 0,
                    node_clock_uncertainty_ns: 0,
                    codec: MediaCodec::Mjpeg,
                    is_keyframe: true,
                    discontinuity_before: false,
                    dimensions: [128, 96],
                    source_digest: encoded_digest,
                    encoded_payload: encoded.clone(),
                    pixels: FramePixelInput::Luma {
                        pixels: vec![0; 128 * 96],
                    },
                    zone_id: "driveway".to_owned(),
                    synthetic_detections: Vec::new(),
                };
                let _ = storage.ingest_frame(
                    Arc::new(frame),
                    CameraAdapterKind::Synthetic,
                    2,
                    regions.storage_ledger_cx(),
                    regions.region_tree(),
                )?;
            }
        }
        let event = EventHypothesis {
            schema: EventHypothesis::SCHEMA.to_owned(),
            event_id: EventId::parse("event:native-view")?,
            revision: 1,
            supersedes: None,
            state: EventState::Corroborated,
            kind: EventKind::PerimeterBreach,
            interval: CaptureInterval::new(TimestampNs(100), TimestampNs(101))?,
            uncertainty_reason: Some("bounded synthetic capture uncertainty".to_owned()),
            zone_ids: vec!["driveway".to_owned()],
            track_ids: vec!["track:a:1".to_owned(), "track:b:1".to_owned()],
            probability: ProbabilityInterval::with_calibration(
                0.73,
                0.97,
                ContentDigest::sha256(b"native-view calibration"),
            )?,
            evidence: sensors
                .iter()
                .map(|sensor| EventEvidence {
                    digest: ContentDigest::sha256(sensor.as_str().as_bytes()),
                    class: EvidenceClass::Derived,
                    failure_domain: sensor.as_str().to_owned(),
                    supports: true,
                    relation: EvidenceEdgeRelation::Supports,
                    capsule_digest: Some(encoded_digest),
                    identity_digest: Some(ContentDigest::sha256(sensor.as_str().as_bytes())),
                })
                .collect(),
            model_receipts: vec![ContentDigest::sha256(b"native-view model receipt")],
            decision_path: DecisionPath {
                policy_generation: ContentDigest::sha256(b"native-view policy"),
                fingerprint: ContentDigest::sha256(b"native-view decision"),
                abstained: false,
                abstention_reason: None,
            },
        };
        let _ = storage.commit_event_hypothesis(
            &event,
            sensors.to_vec(),
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        let mut imports = Vec::new();
        for root_id in storage.retention_candidates().keys() {
            let record = storage
                .pack_store()
                .get_root(root_id)?
                .ok_or("missing GOP")?
                .record;
            let metadata = storage
                .pack_store()
                .read_verified(&record.metadata_digest.ok_or("missing native metadata")?)?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else {
                return Err("wrong native source metadata".into());
            };
            imports.push((record, import));
        }
        assert_eq!(imports.len(), 2);
        imports.sort_by(|a, b| a.1.sensor_id.cmp(&b.1.sensor_id));
        let other_import = imports[1].1.import_id;
        let other_media_bytes = imports[1].1.total_bytes;
        let (record, import) = imports.remove(0);
        drop(storage);
        Ok(Self {
            source: Fixture {
                root,
                record,
                import,
                encoded_digest,
            },
            event,
            other_import,
            other_media_bytes,
        })
    }

    fn request(&self) -> Test<H3HydrationRequest> {
        let mut request = self.source.request(Vec::new())?;
        request.target = HydrationTarget::Event {
            event_id: self.event.event_id.clone(),
            revision_digest: self.event.revision_digest(),
        };
        Ok(request)
    }
}

#[test]
fn native_event_view_retains_exact_evidence_probability_and_uncertainty() -> Test {
    let fixture = EventFixture::new()?;
    assert_ne!(fixture.source.import.import_id, fixture.other_import);
    let request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&request.root, &cx, &|| false)?;
    let retained = owner
        .snapshot()
        .event(&fixture.event.event_id)
        .ok_or("missing event")?;
    assert_eq!(retained.event, fixture.event);
    assert_eq!(retained.revision_digest, fixture.event.revision_digest());
    assert_eq!(retained.event_root, fixture.event.revision_digest());
    assert_eq!(retained.revisions, vec![fixture.event]);
    owner.revalidate()?;
    Ok(())
}

#[test]
fn native_event_summary_cannot_replace_missing_or_disagreeing_source() -> Test {
    for missing in [false, true] {
        let fixture = EventFixture::new()?;
        let mut next = fixture.event.clone();
        next.revision = 2;
        next.supersedes = Some(fixture.event.revision_digest());
        let source_root = if missing {
            ContentDigest::sha256(b"missing event source")
        } else {
            next.revision_digest()
        };
        // A false interval or missing source cannot manufacture a readable event
        // from the remaining projection fields.
        let _ = fixture.source.append_on_plane(
            ObjectId::parse("obj:event:event_native-view")?,
            FAMILY_EVENT_REVISION,
            ProjectionRecordPayload::EventRevision(EventRevisionPayload {
                event_id: next.event_id.clone(),
                revision: 2,
                state: next.state,
                kind: next.kind,
                zones: next.zone_ids.clone(),
                sensor_ids: vec![SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?],
                interval: if missing {
                    next.interval
                } else {
                    CaptureInterval::new(TimestampNs(99), TimestampNs(101))?
                },
                event_root: source_root,
                supersedes: next.supersedes,
                corroborated: true,
                tamper_open: false,
            }),
            Some(next.revision_digest()),
            &[next.to_revision_bytes()?],
            Plane::Cognition,
        )?;
        let request = fixture.request()?;
        let cx = build_readonly_cx(
            &request.root,
            &request.principal,
            &request.capabilities.granted_capabilities,
        )?;
        assert!(open_readonly_source(&request.root, &cx, &|| false).is_err());
    }
    Ok(())
}

#[test]
fn native_event_h3_shows_both_cameras_and_applies_each_current_mask() -> Test {
    let fixture = EventFixture::new()?;
    let policy = fixture.source.mask([128, 96])?;
    let mut request = fixture.request()?;
    request.limits.max_h3_frames = 2;
    request.crop_box = Some(CropBox {
        x: 0,
        y: 0,
        width: 64,
        height: 96,
    });
    let before = files(&fixture.source.root)?;
    let answer = hydrate_h3(&request, &|| false)?;
    assert_eq!(answer.frames.len(), 2);
    let imports: BTreeSet<_> = answer
        .frames
        .iter()
        .map(|frame| frame.receipt.source_import_id)
        .collect();
    assert_eq!(
        imports,
        BTreeSet::from([fixture.source.import.import_id, fixture.other_import])
    );
    assert!(
        answer
            .proof_pointers
            .contains(&fixture.event.revision_digest().to_text())
    );
    for frame in &answer.frames {
        let receipt = &frame.receipt;
        let source = receipt
            .native_source
            .as_ref()
            .ok_or("missing native event source")?;
        assert_eq!(receipt.source_capsule_digest, None);
        assert_eq!(source.source_digest, fixture.source.encoded_digest);
        assert_eq!(source.frame_index, 0);
        assert_eq!(source.sequence, 1);
        assert_eq!(source.media_chunk_digest, receipt.source_import_id);
        assert_eq!(source.sensor_id.as_str(), receipt.sensor_id);
        if receipt.sensor_id == "sensor:a" {
            assert_eq!(receipt.privacy_mask_policy_digest, Some(policy));
            let output = decode_base64(&frame.jpeg_base64)?;
            let limits = DecodeLimits::default();
            let mut budget = DecodeBudget::new(limits.luma_work_bound());
            let decoded = decode_luma(
                &output,
                ContentDigest::sha256(&output).bytes(),
                ComponentInterpretation::YCbCr,
                limits,
                &mut budget,
            )?;
            assert!(
                decoded
                    .pixels()
                    .iter()
                    .all(|pixel| pixel.abs_diff(MASK_FILL_LUMA) <= 2)
            );
        } else {
            assert_eq!(receipt.sensor_id, "sensor:b");
            assert_eq!(receipt.privacy_mask_policy_digest, None);
        }
    }
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_event_indices_cannot_implicitly_choose_between_imports() -> Test {
    let fixture = EventFixture::new()?;
    let mut ambiguous = fixture.request()?;
    ambiguous.segment_indices = vec![1];
    assert!(hydrate_h3(&ambiguous, &|| false).is_err());
    let exact = hydrate_h3(&fixture.source.request(vec![1])?, &|| false)?;
    assert_eq!(exact.frames.len(), 1);
    assert_eq!(
        exact.frames[0].receipt.source_import_id,
        fixture.source.import.import_id
    );
    assert_eq!(exact.frames[0].receipt.segment_index, 1);
    Ok(())
}

#[test]
fn native_event_h3_rejects_stale_revision_and_requires_both_visual_grants() -> Test {
    let fixture = EventFixture::new()?;
    let mut stale = fixture.request()?;
    stale.target = HydrationTarget::Event {
        event_id: fixture.event.event_id.clone(),
        revision_digest: ContentDigest::sha256(b"not the current event revision"),
    };
    assert!(hydrate_h3(&stale, &|| false).is_err());
    for remove_launcher in [true, false] {
        let mut request = fixture.request()?;
        request.root = fixture.source.root.join("does-not-exist");
        if remove_launcher {
            request.capabilities.allow_visual_hydration = false;
        } else {
            request.capabilities.granted_capabilities.clear();
        }
        assert!(matches!(
            hydrate_h3(&request, &|| false),
            Err(HydrationError::CapabilityDenied(_))
        ));
    }
    Ok(())
}

#[test]
fn native_event_h3_cannot_hide_a_deleted_contributing_import_behind_the_frame_cap() -> Test {
    let fixture = EventFixture::new()?;
    let mut request = fixture.request()?;
    request.limits.max_h3_frames = 1;
    assert_eq!(hydrate_h3(&request, &|| false)?.frames.len(), 1);
    fixture.source.delete(
        DeletionTarget::FootageImport(fixture.other_import),
        "event-source",
    )?;
    let before = files(&fixture.source.root)?;
    assert!(hydrate_h3(&request, &|| false).is_err());
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_event_h3_refuses_tombstoned_frame_members_even_when_chunks_survive() -> Test {
    let fixture = EventFixture::new()?;
    let request = fixture.request()?;
    assert!(!hydrate_h3(&request, &|| false)?.frames.is_empty());
    let path = fixture
        .source
        .root
        .join("objects/roots/object-tombstones.fssr");
    let mut log = ObjectTombstoneLog::open(&path, DurabilityMode::Fsync)?;
    let reason = ContentDigest::sha256(b"delete event frame member");
    let _ = log.append_batch(&[(fixture.source.encoded_digest, reason)])?;
    drop(log);
    let before = files(&fixture.source.root)?;
    assert!(hydrate_h3(&request, &|| false).is_err());
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_event_discovery_prices_unselected_sources_and_final_rehashes() -> Test {
    let fixture = EventFixture::new()?;
    let request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&request.root, &cx, &|| false)?;
    let selected = fss_reference::retained_source::native::event_sources(
        &owner,
        &fixture.event.event_id,
        fixture.event.revision_digest(),
        1,
        &[],
    )?;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].frame_indices.len(), 1);
    let both_sources = fixture.source.import.total_bytes + fixture.other_media_bytes;
    assert_eq!(owner.native_media_read_bytes(), both_sources);
    owner.revalidate()?;
    assert_eq!(owner.native_media_read_bytes(), both_sources * 2);
    Ok(())
}

#[test]
fn native_event_source_mutation_after_decode_is_caught_by_final_owner_revalidation() -> Test {
    let fixture = EventFixture::new()?;
    let request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let armed = AtomicBool::new(false);
    let mutated = AtomicBool::new(false);
    let mutation_failed = AtomicBool::new(false);
    let cancelled = || {
        if armed.swap(false, Ordering::SeqCst) {
            mutation_failed.store(
                fixture
                    .source
                    .corrupt(fixture.event.revision_digest())
                    .is_err(),
                Ordering::SeqCst,
            );
            mutated.store(true, Ordering::SeqCst);
        }
        false
    };
    let owner = open_readonly_source(&request.root, &cx, &cancelled)?;
    let sources = fss_reference::retained_source::native::event_sources(
        &owner,
        &fixture.event.event_id,
        fixture.event.revision_digest(),
        1,
        &[],
    )?;
    let source = sources.first().ok_or("missing event source")?;
    let image = source
        .source
        .decode_frame(source.frame_indices[0], &cancelled)?;
    assert!(!image.rgb.is_empty());
    // Mutate only the complete event object at the next caller admission point.
    // The canonical ledger, FSPP wrapper, source GOP and current privacy remain intact.
    armed.store(true, Ordering::SeqCst);
    assert!(owner.revalidate().is_err());
    assert!(mutated.load(Ordering::SeqCst));
    assert!(!mutation_failed.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn native_event_source_tombstone_refuses_an_otherwise_intact_visual_request() -> Test {
    let fixture = EventFixture::new()?;
    let request = fixture.request()?;
    assert!(!hydrate_h3(&request, &|| false)?.frames.is_empty());
    let path = fixture
        .source
        .root
        .join("objects/roots/object-tombstones.fssr");
    let mut log = ObjectTombstoneLog::open(&path, DurabilityMode::Fsync)?;
    let _ = log.append_batch(&[(
        fixture.event.revision_digest(),
        ContentDigest::sha256(b"delete complete event source"),
    )])?;
    drop(log);
    let before = files(&fixture.source.root)?;
    assert!(hydrate_h3(&request, &|| false).is_err());
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}
