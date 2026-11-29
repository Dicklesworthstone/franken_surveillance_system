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
}

impl EventFixture {
    fn new() -> Test<Self> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fss-native-event-h3-{}-{serial}", std::process::id()
        ));
        fs::create_dir(&root)?;
        let manifest = SiteManifest::parse_json(r#"{
            "schema":"fss.site_manifest.v1","site_id":"site-native-h3",
            "ring_cap_bytes":10485760,"retain_hot_ns":1000000000,
            "soft_watermark_pct":75,"hard_watermark_pct":95,
            "pack_target_bytes":65536,"scrub_budget_bytes_per_tick":1048576,
            "cameras":[
              {"sensor_id":"sensor:a","adapter":"synthetic","endpoint":"synthetic://a",
               "secret_id":"secret:a","priority_tier":"standard","zone_id":"driveway",
               "dimensions":[128,96],"failure_domains":["power:a"],"gop_frames":2},
              {"sensor_id":"sensor:b","adapter":"synthetic","endpoint":"synthetic://b",
               "secret_id":"secret:b","priority_tier":"standard","zone_id":"driveway",
               "dimensions":[128,96],"failure_domains":["power:b"],"gop_frames":2}
            ]
        }"#)?;
        let regions = DaemonRegionTree::initialize(
            &manifest, "principal:native-h3", TimestampNs(0),
        )?;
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
                    pixels: FramePixelInput::Luma { pixels: vec![0; 128 * 96] },
                    zone_id: "driveway".to_owned(),
                    synthetic_detections: Vec::new(),
                };
                let _ = storage.ingest_frame(
                    Arc::new(frame), CameraAdapterKind::Synthetic, 2,
                    regions.storage_ledger_cx(), regions.region_tree(),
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
                0.73, 0.97, ContentDigest::sha256(b"native-view calibration"),
            )?,
            evidence: sensors.iter().map(|sensor| EventEvidence {
                digest: ContentDigest::sha256(sensor.as_str().as_bytes()),
                class: EvidenceClass::Derived,
                failure_domain: sensor.as_str().to_owned(),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: Some(encoded_digest),
                identity_digest: None,
            }).collect(),
            model_receipts: vec![ContentDigest::sha256(b"native-view model receipt")],
            decision_path: DecisionPath {
                policy_generation: ContentDigest::sha256(b"native-view policy"),
                fingerprint: ContentDigest::sha256(b"native-view decision"),
                abstained: false,
                abstention_reason: None,
            },
        };
        let _ = storage.commit_event_hypothesis(
            &event, sensors.to_vec(), regions.storage_ledger_cx(), regions.region_tree(),
        )?;
        let mut imports = Vec::new();
        for root_id in storage.retention_candidates().keys() {
            let record = storage.pack_store().get_root(root_id)?.ok_or("missing GOP")?.record;
            let metadata = storage.pack_store().read_verified(
                &record.metadata_digest.ok_or("missing native metadata")?,
            )?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else { return Err("wrong native source metadata".into()); };
            imports.push((record, import));
        }
        assert_eq!(imports.len(), 2);
        imports.sort_by(|a, b| a.1.sensor_id.cmp(&b.1.sensor_id));
        let other_import = imports[1].1.import_id;
        let (record, import) = imports.remove(0);
        drop(storage);
        Ok(Self {
            source: Fixture { root, record, import, encoded_digest },
            event,
            other_import,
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
        &request.root, &request.principal, &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&request.root, &cx, &|| false)?;
    let retained = owner.snapshot().event(&fixture.event.event_id).ok_or("missing event")?;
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
            ObjectId::parse("obj:event:event_native-view")?, FAMILY_EVENT_REVISION,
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
            &request.root, &request.principal, &request.capabilities.granted_capabilities,
        )?;
        assert!(open_readonly_source(&request.root, &cx, &|| false).is_err());
    }
    Ok(())
}
