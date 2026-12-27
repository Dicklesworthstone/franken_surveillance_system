#![forbid(unsafe_code)]
//! Native GOP storage and actual live fusion -> immutable, restart-safe H2 explanations.

use fss_core::event::EventSupersedeParams;
use fss_core::{EventHypothesis, EventState};
use fss_fusion::ScoreCalibration;
use fss_projection_store::{EventRevisionPayload, FAMILY_EVENT_REVISION};
use fss_reference::ingest::live_corroborate::{
    CameraTopologyEntry, ClockObservationSample, LiveCorroborationConfig, LiveCorroborationEngine,
    LiveDecisionArtifacts, LiveObservation, SharedZoneOverlap, SiteTopologyRegistry,
    verify_live_explanation,
};

use crate::query_cmd::hydration::h2::{H2HydrationRequest, hydrate_h2};
use crate::query_cmd::hydration::{
    CAP_AGENT_HYDRATE_H2, ExtendedHydrationRequest, NATIVE_H2_PAYLOAD_SCHEMA,
    NATIVE_H2_RECEIPT_DOMAIN, execute_extended,
};

use super::*;

mod deletions;
mod transport;

struct H2Fixture {
    source: Fixture,
    event: EventHypothesis,
    artifacts: LiveDecisionArtifacts,
    other_frame: ContentDigest,
}

impl H2Fixture {
    fn new(shared: bool, calibrated: bool) -> Test<Self> {
        Self::build(shared, calibrated, false)
    }

    fn build(shared: bool, calibrated: bool, omit_header: bool) -> Test<Self> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fss-native-event-h2-{}-{serial}",
            std::process::id(),
        ));
        fs::create_dir(&root)?;
        let manifest_text = r#"{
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
        }"#;
        let manifest_text = if shared {
            manifest_text
                .replace("power:a", "power:shared")
                .replace("power:b", "power:shared")
        } else {
            manifest_text.to_owned()
        };
        let manifest = SiteManifest::parse_json(&manifest_text)?;
        let regions =
            DaemonRegionTree::initialize(&manifest, "principal:native-h3", TimestampNs(0))?;
        let mut storage = StorageEngine::open(&manifest, Some(&root))?;
        let images = [jpeg()?, other_jpeg()?];
        let digests = images.each_ref().map(|image| ContentDigest::sha256(image));
        assert_ne!(
            digests[0], digests[1],
            "independent observations need distinct retained sources"
        );
        let sensors = [SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?];
        for (index, sensor) in sensors.iter().enumerate() {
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
                    source_digest: digests[index],
                    encoded_payload: images[index].clone(),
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
        let mut imports = Vec::new();
        for root_id in storage.retention_candidates().keys() {
            let record = storage
                .pack_store()
                .get_root(root_id)?
                .ok_or("missing native GOP")?
                .record;
            let metadata = storage
                .pack_store()
                .read_verified(&record.metadata_digest.ok_or("missing GOP metadata")?)?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else {
                return Err("wrong native import payload".into());
            };
            imports.push((record, import));
        }
        assert_eq!(imports.len(), 2);
        imports.sort_by(|a, b| a.1.sensor_id.cmp(&b.1.sensor_id));
        let (record, import) = imports.remove(0);
        drop(storage);
        let source = Fixture {
            root,
            record,
            import,
            encoded_digest: digests[0],
        };

        let mut topology = SiteTopologyRegistry::new(SITE);
        for (index, sensor) in sensors.iter().enumerate() {
            topology.register_camera(CameraTopologyEntry {
                sensor_id: sensor.as_str().to_owned(),
                failure_domains: BTreeSet::from([if shared {
                    "power:shared".to_owned()
                } else if index == 0 {
                    "power:a".to_owned()
                } else {
                    "power:b".to_owned()
                }]),
                homography: None,
                zones: BTreeSet::from(["driveway".to_owned()]),
            });
        }
        topology.add_shared_zone(SharedZoneOverlap {
            zone_id: "driveway".to_owned(),
            cameras: sensors
                .iter()
                .map(|sensor| sensor.as_str().to_owned())
                .collect(),
            max_separation_ns: 1_000,
        });
        let mut config = LiveCorroborationConfig::default_config()?;
        if calibrated {
            config.fusion.default_calibration = Some(ScoreCalibration::from_counts(
                "cal:native-h2-fixture",
                &[0, 500_000],
                &[(1, 999), (999, 1)],
            )?);
        }
        let mut engine = LiveCorroborationEngine::new(topology, config)?;
        let mut decisions = Vec::new();
        for (index, sensor) in sensors.iter().enumerate() {
            let bounded_capture = engine.observe_clock_sample(
                sensor.as_str(),
                ClockObservationSample {
                    media_pts_ns: 100 + index as i128,
                    host_receive_ns: 100 + index as i128,
                    rtt_jitter_ns: 0,
                    node_clock_uncertainty_ns: 0,
                },
            )?;
            decisions.extend(engine.ingest_observation(LiveObservation {
                sensor_id: sensor.as_str().to_owned(),
                stream_id: format!("stream:{}:g1", sensor.as_str()),
                zone_id: "driveway".to_owned(),
                track_id: index as u64 + 1,
                foot_px: Some([10.0 + index as f64, 20.0]),
                class_label: "person".to_owned(),
                score_ppm: 900_000,
                bounded_capture,
                source_capsule_digest: digests[index],
                model_receipt_digest: ContentDigest::sha256(
                    format!("fixture:model:{sensor}").as_bytes(),
                ),
                cascade_receipt_digest: ContentDigest::sha256(
                    format!("fixture:cascade:{sensor}").as_bytes(),
                ),
            })?);
        }
        assert_eq!(decisions.len(), 1);
        let decision = decisions.pop().ok_or("no live decision")?;
        let event = decision
            .outcome
            .event()
            .ok_or("matched pair emitted no event")?
            .clone();
        let artifacts = decision
            .retained_proof()
            .ok_or("live explanation closure missing")?
            .clone();
        let fixture = Self {
            source,
            event,
            artifacts,
            other_frame: digests[1],
        };
        let mut extra = fixture
            .artifacts
            .objects()
            .iter()
            .filter(|(digest, _)| !omit_header || *digest != fixture.artifacts.explanation_digest())
            .map(|(_, bytes)| bytes.clone())
            .collect::<Vec<_>>();
        extra.push(fixture.event.to_revision_bytes()?);
        fixture.publish(&fixture.event, &extra)?;
        Ok(fixture)
    }

    fn publish(&self, event: &EventHypothesis, extra: &[Vec<u8>]) -> Test {
        // The shared append helper commits this exact interval into the native delta.
        assert_eq!(event.interval, self.source.import.capture_interval);
        let object = ObjectId::parse(format!(
            "obj:event:{}",
            event.event_id.as_str().replace(':', "_"),
        ))?;
        let _ = self.source.append_on_plane(
            object,
            FAMILY_EVENT_REVISION,
            ProjectionRecordPayload::EventRevision(EventRevisionPayload {
                event_id: event.event_id.clone(),
                revision: event.revision,
                state: event.state,
                kind: event.kind,
                zones: event.zone_ids.clone(),
                sensor_ids: vec![SensorId::parse("sensor:a")?, SensorId::parse("sensor:b")?],
                interval: event.interval,
                event_root: event.revision_digest(),
                supersedes: event.supersedes,
                corroborated: event.state == EventState::Corroborated,
                tamper_open: false,
            }),
            Some(event.revision_digest()),
            extra,
            Plane::Cognition,
        )?;
        Ok(())
    }

    fn request(&self) -> Test<H2HydrationRequest> {
        Ok(H2HydrationRequest {
            root: self.source.root.clone(),
            principal: PrincipalId::parse("principal:native-h3")?,
            target: HydrationTarget::Event {
                event_id: self.event.event_id.clone(),
                revision_digest: self.event.revision_digest(),
            },
            expected_anchor: None,
            expected_descriptor: None,
            session_id: None,
            session_generation: None,
            capabilities: CapabilityGrantContext {
                granted_capabilities: BTreeSet::from([CAP_AGENT_HYDRATE_H2.to_owned()]),
                allow_visual_hydration: false,
            },
            budget_tokens: None,
        })
    }

    fn tombstone(&self, digest: ContentDigest) -> Test {
        let mut log = ObjectTombstoneLog::open(
            &self
                .source
                .root
                .join("objects/roots/object-tombstones.fssr"),
            DurabilityMode::Fsync,
        )?;
        let _ =
            log.append_batch(&[(digest, ContentDigest::sha256(b"native H2 deletion fixture"))])?;
        Ok(())
    }

    fn successor(&self) -> Test<EventHypothesis> {
        let event = self.event.supersede(
            EventSupersedeParams {
                state: EventState::Adjudicated,
                kind: self.event.kind,
                interval: self.event.interval,
                uncertainty_reason: self.event.uncertainty_reason.clone(),
                zone_ids: self.event.zone_ids.clone(),
                track_ids: self.event.track_ids.clone(),
                probability: self.event.probability,
                evidence: self.event.evidence.clone(),
                model_receipts: self.event.model_receipts.clone(),
                decision_path: self.event.decision_path.clone(),
            },
            std::slice::from_ref(&self.event),
        )?;
        self.publish(&event, &[event.to_revision_bytes()?])?;
        Ok(event)
    }
}

fn other_jpeg() -> Test<Vec<u8>> {
    let rgb = vec![35_u8; 128 * 96 * 3];
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    Ok(encode_jpeg(
        128,
        96,
        &rgb,
        ContentDigest::sha256(&rgb).bytes(),
        EncodeConfig {
            quality: 95,
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes())
}

#[test]
fn native_h2_reopens_full_calibrated_explanation_without_writes() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = fixture.request()?;
    let before = files(&fixture.source.root)?;
    let first = hydrate_h2(&request, &|| false)?;
    let reopened = hydrate_h2(&request, &|| false)?;
    assert_eq!(first, reopened);
    assert_eq!(first.to_json(), reopened.to_json());
    assert_eq!(first.payload_schema(), NATIVE_H2_PAYLOAD_SCHEMA);
    assert_eq!(first.receipt.domain(), NATIVE_H2_RECEIPT_DOMAIN);
    assert!(first.trajectories.is_empty());
    assert!(first.native_explanation.is_some());
    assert_eq!(first.independent_supporting_clusters, 2);
    assert!(first.corroboration_satisfied);
    let native = first
        .native_explanation
        .as_ref()
        .ok_or("native payload missing")?;
    assert_eq!(
        native.source.current_revision,
        fixture.event.revision_digest()
    );
    assert_eq!(
        native.source.producer_revision,
        fixture.event.revision_digest()
    );
    assert_eq!(
        native
            .source
            .explanation
            .fusion_outcome
            .counterfactuals
            .len(),
        2
    );
    let observed = native
        .source
        .explanation
        .observations
        .iter()
        .map(|o| o.source_capsule_digest)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        observed,
        BTreeSet::from([fixture.source.encoded_digest, fixture.other_frame])
    );
    let json = first.to_json();
    assert!(json.contains("\"verified_historical_counts\""));
    assert!(json.contains("\"counterfactuals\":["));
    assert!(json.contains("\"observationClockReplayCertified\":false"));
    assert!(json.contains("\"rawSourceCustodyVerified\":false"));
    assert!(!json.contains("\"importIdentity\":"));
    assert!(!json.contains("\"sourceCapsuleDigest\":"));
    assert!(
        first
            .proof_pointers
            .contains(&fixture.artifacts.explanation_digest().to_text())
    );
    assert!(first.budget.vector.tokens > 0);
    assert!(first.budget.vector.storage_operations >= fixture.artifacts.objects().len() as u64);
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_h2_preserves_shared_domain_and_uncalibrated_holds() -> Test {
    for (shared, calibrated) in [(true, true), (false, false)] {
        let fixture = H2Fixture::new(shared, calibrated)?;
        assert_eq!(fixture.event.state, EventState::Indeterminate);
        let before = files(&fixture.source.root)?;
        let answer = hydrate_h2(&fixture.request()?, &|| false)?;
        let native = answer
            .native_explanation
            .as_ref()
            .ok_or("native payload missing")?;
        assert_eq!(native.current_event_state, EventState::Indeterminate);
        assert!(!answer.corroboration_satisfied);
        assert_eq!(answer.receipt.calibrated, calibrated);
        assert_eq!(
            native.source.explanation.fusion_outcome.supporting_clusters,
            if shared { 1 } else { 0 }
        );
        if !calibrated {
            assert_eq!(
                native.source.explanation.fusion_outcome.uncalibrated.len(),
                2
            );
            assert!(
                native
                    .source
                    .explanation
                    .proof
                    .score_calibrations
                    .iter()
                    .all(Option::is_none)
            );
        }
        assert_eq!(files(&fixture.source.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h2_refuses_missing_corrupt_or_deleted_explanation_objects() -> Test {
    let missing = H2Fixture::build(false, true, true)?;
    assert!(hydrate_h2(&missing.request()?, &|| false).is_err());
    for tombstone in [false, true] {
        let fixture = H2Fixture::new(false, true)?;
        let proof = fixture.artifacts.explanation_digest();
        if tombstone {
            fixture.tombstone(proof)?;
        } else {
            fixture.source.corrupt(proof)?;
        }
        let before = files(&fixture.source.root)?;
        assert!(hydrate_h2(&fixture.request()?, &|| false).is_err());
        assert_eq!(files(&fixture.source.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h2_refuses_deleted_frame_identity_and_new_privacy_policy() -> Test {
    for target in ["source", "model", "cascade", "privacy"] {
        let fixture = H2Fixture::new(false, true)?;
        hydrate_h2(&fixture.request()?, &|| false)?;
        if target == "privacy" {
            fixture
                .source
                .mask_rectangles([128, 96], &[[0, 0, 64, 96]])?;
        } else {
            let proof = verify_live_explanation(
                &fixture.event,
                fixture.artifacts.explanation_digest(),
                fixture.artifacts.objects(),
            )?;
            let observation = proof.observations.first().ok_or("observation missing")?;
            let digest = match target {
                "source" => fixture.other_frame,
                "model" => observation.model_receipt_digest,
                _ => observation.cascade_receipt_digest,
            };
            fixture.tombstone(digest)?;
        }
        let before = files(&fixture.source.root)?;
        assert!(hydrate_h2(&fixture.request()?, &|| false).is_err());
        assert_eq!(files(&fixture.source.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h2_current_successor_preserves_exact_original_producer() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let successor = fixture.successor()?;
    let mut request = fixture.request()?;
    request.target = HydrationTarget::Event {
        event_id: successor.event_id.clone(),
        revision_digest: successor.revision_digest(),
    };
    let before = files(&fixture.source.root)?;
    let answer = hydrate_h2(&request, &|| false)?;
    let native = answer
        .native_explanation
        .as_ref()
        .ok_or("native payload missing")?;
    assert_eq!(native.current_event_state, EventState::Adjudicated);
    assert_eq!(native.source.current_revision, successor.revision_digest());
    assert_eq!(
        native.source.producer_revision,
        fixture.event.revision_digest()
    );
    assert_eq!(native.source.explanation.proof.event_revision, 1);
    assert_eq!(
        native.source.explanation.fusion_outcome.supporting_clusters,
        2
    );
    assert!(matches!(
        hydrate_h2(&fixture.request()?, &|| false),
        Err(HydrationError::AnchorMismatch(_))
    ));
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_h2_final_owner_recheck_catches_post_projection_proof_mutation() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let armed = AtomicBool::new(false);
    let changed = AtomicBool::new(false);
    let callback = || {
        if armed.swap(false, Ordering::SeqCst) {
            changed.store(
                fixture
                    .source
                    .corrupt(fixture.artifacts.explanation_digest())
                    .is_ok(),
                Ordering::SeqCst,
            );
        }
        false
    };
    let owner = open_readonly_source(&request.root, &cx, &callback)?;
    let native = fss_reference::retained_source::native::event_explanation(
        &owner,
        &fixture.event.event_id,
        fixture.event.revision_digest(),
    )?
    .ok_or("native source missing")?;
    assert_eq!(native.producer_revision, fixture.event.revision_digest());
    armed.store(true, Ordering::SeqCst);
    assert!(owner.revalidate().is_err());
    assert!(changed.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn native_h2_capability_precedes_missing_root_and_budget_refuses_complete_payload() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let mut denied = fixture.request()?;
    denied.root = fixture.source.root.join("must-not-be-opened");
    denied.capabilities.granted_capabilities.clear();
    assert!(matches!(
        hydrate_h2(&denied, &|| false),
        Err(HydrationError::CapabilityDenied(_))
    ));
    let mut bounded = fixture.request()?;
    bounded.budget_tokens = Some(1);
    let before = files(&fixture.source.root)?;
    let (json, exit) = execute_extended(
        &ExtendedHydrationRequest::H2(bounded),
        &crate::RequestControl::uncancelled(),
    );
    assert_eq!(exit, crate::error::ExitIdentity::AGENT_REFUSED);
    assert!(json.contains("\"payload\":null"));
    assert!(!json.contains("\"nativeExplanation\":"));
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}
