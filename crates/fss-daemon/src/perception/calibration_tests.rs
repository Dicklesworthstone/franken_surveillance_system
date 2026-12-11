#![forbid(unsafe_code)]
//! Real imported RGB execution, deployment admission, privacy drift and retained provenance.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::json_input::{self, Value};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};

use super::super::*;
use super::calibration_fixture::build_compact_rgb_detector_fmpk;
use super::{TestResult, frame, manifest};
use crate::calibration::DetectorCalibrationProfile;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    manifest: SiteManifest,
    config: PerceptionConfig,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let (bytes, digest) = build_compact_rgb_detector_fmpk()?;
        let directory = std::env::temp_dir().join(format!(
            "fss-daemon-calibration-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&directory)?;
        let package = directory.join("detector.fmpk");
        std::fs::write(&package, bytes)?;
        let mut manifest = manifest()?;
        manifest.detector_package_path = Some(package);
        manifest.detector_package_digest = Some(digest);
        let config = PerceptionConfig {
            sentinel_interval_frames: 1,
            ..PerceptionConfig::default()
        };
        Ok(Self {
            directory,
            manifest,
            config,
        })
    }

    fn uncalibrated(&self) -> TestResult<PerceptionEngine> {
        Ok(PerceptionEngine::new(&self.manifest, self.config.clone())?)
    }

    fn bindings(&self) -> BTreeMap<SensorId, MaskBinding> {
        self.manifest
            .cameras
            .iter()
            .map(|camera| (camera.sensor_id.clone(), MaskBinding::NoPolicy))
            .collect()
    }

    fn profile_json(
        &self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
        corpus: &[u8],
    ) -> TestResult<String> {
        let engine = self.uncalibrated()?;
        let resident = engine.pool.inspect(&engine.model_key)?;
        let contract = resident.rgb_detection_contract().ok_or("RGB contract")?;
        let masks = bindings
            .iter()
            .map(|(sensor, binding)| {
                format!(
                    r#"{{"sensor_id":"{}","binding_digest":"{}","generation":{}}}"#,
                    sensor.as_str(),
                    binding.digest(),
                    binding
                        .generation()
                        .map_or_else(|| "null".to_owned(), |generation| generation.to_string())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        Ok(format!(
            r#"{{
            "schema":"fss.daemon.detector_calibration.v1",
            "manifest_basis_digest":"{}","package_digest":"{}",
            "execution_profile_digest":"{}","detector_contract_digest":"{}","corpus_digest":"{}",
            "sentinel_interval_frames":{},"min_foreground_pixels_trigger":{},
            "masks":[{}],
            "classes":[{{"class_index":0,"label":"person","bins":[
                {{"lo_ppm":0,"positives":1,"negatives":50000}},
                {{"lo_ppm":500000,"positives":50000,"negatives":1}}
            ]}}]
        }}"#,
            self.manifest.calibration_basis_digest(),
            engine.model_key.package_digest,
            engine.model_key.execution_profile_digest,
            contract.digest(),
            ContentDigest::sha256(corpus),
            self.config.sentinel_interval_frames,
            self.config.min_foreground_pixels_trigger,
            masks
        ))
    }

    fn calibrated_manifest(
        &self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
    ) -> TestResult<SiteManifest> {
        let mut manifest = self.manifest.clone();
        manifest.detector_calibration = Some(DetectorCalibrationProfile::from_value(
            &json_input::parse(&self.profile_json(bindings, b"labelled-test-corpus")?)?,
        )?);
        manifest.validate()?;
        Ok(manifest)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn batch(sequence: u64) -> TestResult<Vec<Arc<CameraFrame>>> {
    ["sensor:a", "sensor:b"]
        .into_iter()
        .map(|sensor| {
            let mut source = frame(sensor, sequence)?;
            source.pixels = FramePixelInput::Rgb {
                pixels: vec![30; 32 * 32 * 3],
            };
            Ok(Arc::new(source))
        })
        .collect()
}

fn set(value: &mut Value, key: &str, replacement: Value) -> TestResult {
    let Value::Object(fields) = value else {
        return Err("profile object".into());
    };
    fields.insert(key.to_owned(), replacement);
    Ok(())
}

#[test]
fn measured_profile_calibrates_real_rgb_outputs_and_retains_reconstructible_provenance()
-> TestResult {
    let fixture = Fixture::new()?;
    let bindings = fixture.bindings();
    let manifest = fixture.calibrated_manifest(&bindings)?;
    let mut calibrated = PerceptionEngine::new(&manifest, fixture.config.clone())?;
    let mut uncalibrated = fixture.uncalibrated()?;
    assert!(!calibrated.detector_calibration_active());
    calibrated.synchronize_privacy(&bindings)?;
    uncalibrated.synchronize_privacy(&bindings)?;
    assert!(calibrated.detector_calibration_active());
    let mut saw_corroboration = false;
    for sequence in 1..=5 {
        let frames = batch(sequence)?;
        let actual = calibrated
            .process_frames(&frames)?
            .ok_or("calibrated epoch")?;
        let baseline = uncalibrated
            .process_frames(&frames)?
            .ok_or("uncalibrated epoch")?;
        assert_eq!(
            actual.batch_receipt.batch_digest, baseline.batch_receipt.batch_digest,
            "calibration cannot alter inference or source custody"
        );
        assert!(baseline.decisions.iter().all(|decision| !matches!(
            decision.outcome,
            CorroborationOutcome::Corroborated { .. }
        )));
        saw_corroboration |= actual
            .decisions
            .iter()
            .any(|decision| matches!(decision.outcome, CorroborationOutcome::Corroborated { .. }));
        assert!(actual.privacy_receipt_bytes()?.is_none());
        let objects = actual.retained_privacy_objects()?;
        assert_eq!(
            objects.len(),
            2,
            "no-policy calibrated epochs still retain profile and wrapper"
        );
        assert!(
            objects
                .iter()
                .any(|(digest, _)| *digest == actual.receipt_digest)
        );
        let profile = manifest.detector_calibration.as_ref().ok_or("profile")?;
        let bytes = &objects
            .iter()
            .find(|(digest, _)| *digest == profile.digest())
            .ok_or("profile object")?
            .1;
        assert_eq!(DetectorCalibrationProfile::from_bytes(bytes)?, *profile);
        for (digest, bytes) in objects {
            assert_eq!(digest, ContentDigest::sha256(&bytes));
        }
        let mut tampered = actual.clone();
        tampered.detector_calibration_active = false;
        assert!(tampered.retained_privacy_objects().is_err());
    }
    assert!(
        saw_corroboration,
        "independent real detector observations must reach calibrated fusion"
    );
    Ok(())
}

#[test]
fn wrong_recipe_vocabulary_sampling_or_manifest_cannot_replace_active_calibration() -> TestResult {
    let fixture = Fixture::new()?;
    let bindings = fixture.bindings();
    let manifest = fixture.calibrated_manifest(&bindings)?;
    let mut engine = PerceptionEngine::new(&manifest, fixture.config.clone())?;
    engine.synchronize_privacy(&bindings)?;
    engine.process_frames(&batch(1)?)?;
    engine.process_frames(&batch(2)?)?;
    let old_key = engine.model_key.clone();
    let old_window = engine.corroborator.window_len();
    let original = fixture.profile_json(&bindings, b"labelled-test-corpus")?;
    for key in [
        "execution_profile_digest",
        "detector_contract_digest",
        "package_digest",
        "manifest_basis_digest",
    ] {
        let mut value = json_input::parse(&original)?;
        set(
            &mut value,
            key,
            Value::Text(ContentDigest::sha256(b"wrong-recipe").to_text()),
        )?;
        let mut candidate = manifest.clone();
        candidate.detector_calibration = Some(DetectorCalibrationProfile::from_value(&value)?);
        assert!(
            PerceptionEngine::new(&candidate, fixture.config.clone()).is_err(),
            "{key}"
        );
        assert!(engine.reload_manifest(&candidate).is_err(), "{key}");
        assert_eq!(engine.model_key, old_key);
        assert_eq!(engine.corroborator.window_len(), old_window);
        assert!(engine.detector_calibration_active());
    }
    let wrong_class = original.replace(
        r#""class_index":0,"label":"person""#,
        r#""class_index":1,"label":"person""#,
    );
    let mut candidate = manifest.clone();
    candidate.detector_calibration = Some(DetectorCalibrationProfile::from_value(
        &json_input::parse(&wrong_class)?,
    )?);
    assert!(engine.reload_manifest(&candidate).is_err());
    let mut changed_sampling = fixture.config.clone();
    changed_sampling.sentinel_interval_frames += 1;
    assert!(PerceptionEngine::new(&manifest, changed_sampling).is_err());
    let mut mixed = fixture.config.clone();
    mixed.default_calibration = manifest
        .detector_calibration
        .as_ref()
        .ok_or("profile")?
        .tables()?
        .remove("person");
    assert!(PerceptionEngine::new(&manifest, mixed).is_err());
    Ok(())
}

#[test]
fn sampling_version_requires_matching_measured_profile_and_preserves_legacy_bytes() -> TestResult {
    let fixture = Fixture::new()?;
    let bindings = fixture.bindings();
    let legacy_manifest = fixture.calibrated_manifest(&bindings)?;
    let legacy = legacy_manifest
        .detector_calibration
        .as_ref()
        .ok_or("legacy profile")?;
    let original = fixture.profile_json(&bindings, b"labelled-test-corpus")?;
    let mut explicit_legacy = json_input::parse(&original)?;
    set(
        &mut explicit_legacy,
        "motion_sampling_policy",
        Value::Text("keyframe-v1".to_owned()),
    )?;
    assert_eq!(
        DetectorCalibrationProfile::from_value(&explicit_legacy)?.to_bytes(),
        legacy.to_bytes()
    );
    assert_eq!(
        DetectorCalibrationProfile::from_bytes(&legacy.to_bytes())?,
        *legacy
    );

    let mut config = fixture.config.clone();
    config.motion_sampling_policy = MotionSamplingPolicy::ContinuousV1;
    assert!(PerceptionEngine::new(&legacy_manifest, config.clone()).is_err());
    let mut value = json_input::parse(&original)?;
    set(
        &mut value,
        "motion_sampling_policy",
        Value::Text("continuous-v1".to_owned()),
    )?;
    let profile = DetectorCalibrationProfile::from_value(&value)?;
    assert_ne!(profile.digest(), legacy.digest());
    assert_eq!(
        DetectorCalibrationProfile::from_bytes(&profile.to_bytes())?,
        profile
    );
    let mut manifest = fixture.manifest.clone();
    manifest.detector_calibration = Some(profile);
    assert!(PerceptionEngine::new(&manifest, fixture.config.clone()).is_err());
    let mut engine = PerceptionEngine::new(&manifest, config.clone())?;
    engine.synchronize_privacy(&bindings)?;
    assert!(engine.detector_calibration_active());
    let outcome = engine.process_frames(&batch(1)?)?.ok_or("continuous epoch")?;
    assert!(outcome.detector_calibration_active);
    assert!(outcome.sampling_receipt.is_some());
    assert_eq!(outcome.retained_privacy_objects()?.len(), 3);
    for (digest, bytes) in outcome.retained_privacy_objects()? {
        assert_eq!(digest, ContentDigest::sha256(&bytes));
    }
    let mut override_config = config;
    override_config.default_calibration = legacy.tables()?.remove("person");
    assert!(PerceptionEngine::new(&fixture.manifest, override_config).is_err());
    for invalid in [Value::Null, Value::Text("continuous-v2".to_owned())] {
        set(&mut value, "motion_sampling_policy", invalid)?;
        assert!(DetectorCalibrationProfile::from_value(&value).is_err());
    }
    Ok(())
}

#[test]
fn privacy_generation_drift_removes_calibration_without_stopping_inference() -> TestResult {
    let fixture = Fixture::new()?;
    let mut bindings = fixture.bindings();
    let sensor = SensorId::parse("sensor:a")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 1, 1]])?;
    bindings.insert(
        sensor.clone(),
        MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy.digest(),
            policy: policy.clone(),
            generation: 1,
        })),
    );
    let manifest = fixture.calibrated_manifest(&bindings)?;
    let mut engine = PerceptionEngine::new(&manifest, fixture.config.clone())?;
    engine.synchronize_privacy(&bindings)?;
    for sequence in 1..=4 {
        engine.process_frames(&batch(sequence)?)?;
    }
    assert!(engine.detector_calibration_active());
    let mut changed = bindings.clone();
    changed.insert(
        sensor.clone(),
        MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy.digest(),
            policy,
            generation: 2,
        })),
    );
    assert_eq!(
        bindings.get(&sensor).ok_or("old mask")?.digest(),
        changed.get(&sensor).ok_or("new mask")?.digest()
    );
    engine.synchronize_privacy(&changed)?;
    assert!(!engine.detector_calibration_active());
    assert_eq!(engine.corroborator.window_len(), 0);
    for sequence in 5..=8 {
        let outcome = engine
            .process_frames(&batch(sequence)?)?
            .ok_or("continued inference")?;
        assert!(!outcome.detector_calibration_active);
        assert!(outcome.decisions.iter().all(|decision| !matches!(
            decision.outcome,
            CorroborationOutcome::Corroborated { .. }
        )));
        let retained = outcome.retained_privacy_objects()?;
        assert_eq!(
            retained.len(),
            6,
            "privacy frame/lineage/base plus calibration objects"
        );
        for (digest, bytes) in retained {
            assert_eq!(digest, ContentDigest::sha256(&bytes));
        }
    }
    engine.synchronize_privacy(&bindings)?;
    assert!(engine.detector_calibration_active());
    assert_eq!(engine.corroborator.window_len(), 0);
    engine.invalidate_privacy()?;
    assert!(!engine.detector_calibration_active());
    Ok(())
}

#[test]
fn corpus_identity_and_reload_change_generation_without_reimporting_model() -> TestResult {
    let fixture = Fixture::new()?;
    let bindings = fixture.bindings();
    let manifest = fixture.calibrated_manifest(&bindings)?;
    let mut engine = PerceptionEngine::new(&manifest, fixture.config.clone())?;
    engine.synchronize_privacy(&bindings)?;
    engine.process_frames(&batch(1)?)?;
    engine.process_frames(&batch(2)?)?;
    let old = manifest
        .detector_calibration
        .as_ref()
        .ok_or("old profile")?;
    let mut changed = manifest.clone();
    changed.detector_calibration = Some(DetectorCalibrationProfile::from_value(
        &json_input::parse(&fixture.profile_json(&bindings, b"different-labelled-corpus")?)?,
    )?);
    let new = changed.detector_calibration.as_ref().ok_or("new profile")?;
    assert_ne!(old.digest(), new.digest());
    assert_ne!(old.tables()?.get("person"), new.tables()?.get("person"));
    assert_eq!(
        crate::manifest_reload::restart_required_field(&manifest, &changed),
        None
    );
    assert!(crate::manifest_reload::perception_changed(
        &manifest, &changed
    ));
    engine.reload_manifest(&changed)?;
    assert_eq!(engine.pool_metrics().loads, 1);
    assert!(!engine.detector_calibration_active());
    assert_eq!(engine.corroborator.window_len(), 0);
    engine.synchronize_privacy(&bindings)?;
    assert!(engine.detector_calibration_active());
    assert!(
        !new.tables()?.contains_key("vehicle"),
        "unlisted classes have no fallback calibration"
    );
    Ok(())
}

#[test]
fn profile_admission_rejects_unknown_duplicate_or_malformed_measurements() -> TestResult {
    let fixture = Fixture::new()?;
    let valid = fixture.profile_json(&fixture.bindings(), b"corpus")?;
    let profile = DetectorCalibrationProfile::from_value(&json_input::parse(&valid)?)?;
    let bytes = profile.to_bytes();
    assert_eq!(DetectorCalibrationProfile::from_bytes(&bytes)?, profile);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(DetectorCalibrationProfile::from_bytes(&trailing).is_err());
    assert!(DetectorCalibrationProfile::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    for (key, value) in [
        ("unknown", Value::Bool(true)),
        ("sentinel_interval_frames", Value::Number("0".to_owned())),
        ("min_foreground_pixels_trigger", Value::Text("8".to_owned())),
        ("classes", Value::Array(Vec::new())),
        ("masks", Value::Array(Vec::new())),
        ("corpus_digest", Value::Text("sha256:bad".to_owned())),
    ] {
        let mut modified = json_input::parse(&valid)?;
        set(&mut modified, key, value)?;
        assert!(
            DetectorCalibrationProfile::from_value(&modified).is_err(),
            "{key}"
        );
    }
    for invalid in [
        valid.replace(r#""lo_ppm":0"#, r#""lo_ppm":1"#),
        valid.replace(r#""lo_ppm":500000"#, r#""lo_ppm":0"#),
        valid.replace(r#""positives":50000"#, r#""positives":1000001"#),
        valid.replace(r#""positives":50000"#, r#""positives":-1"#),
        valid.replace(r#""generation":null"#, r#""generation":0"#),
    ] {
        assert!(DetectorCalibrationProfile::from_value(&json_input::parse(&invalid)?).is_err());
    }
    let mut duplicate = json_input::parse(&valid)?;
    let Value::Object(root) = &mut duplicate else {
        return Err("root".into());
    };
    let Value::Array(masks) = root.get_mut("masks").ok_or("masks")? else {
        return Err("masks array".into());
    };
    masks.push(masks[0].clone());
    assert!(DetectorCalibrationProfile::from_value(&duplicate).is_err());
    Ok(())
}

#[test]
fn calibration_basis_reports_actual_recipe_without_claiming_privacy_authority() -> TestResult {
    let fixture = Fixture::new()?;
    let engine = fixture.uncalibrated()?;
    let value = json_input::parse(&engine.detector_calibration_basis_json()?)?;
    let root = value.object().ok_or("basis")?;
    assert_eq!(
        root.get("manifest_basis_digest").and_then(Value::text),
        Some(
            fixture
                .manifest
                .calibration_basis_digest()
                .to_text()
                .as_str()
        )
    );
    assert_eq!(
        root.get("classes")
            .and_then(Value::array)
            .ok_or("classes")?
            .len(),
        2
    );
    assert_eq!(
        root.get("cameras")
            .and_then(Value::array)
            .ok_or("cameras")?
            .len(),
        2
    );
    assert!(!root.contains_key("masks"));
    assert!(!engine.detector_calibration_active());
    Ok(())
}

#[test]
fn measured_profile_preserves_independence_and_unlisted_class_holds() -> TestResult {
    for shared in [false, true] {
        let mut fixture = Fixture::new()?;
        if shared {
            for camera in &mut fixture.manifest.cameras {
                camera.failure_domains.insert("power:shared".to_owned());
            }
        }
        let bindings = fixture.bindings();
        let mut manifest = fixture.calibrated_manifest(&bindings)?;
        if !shared {
            let vehicle_only = fixture.profile_json(&bindings, b"corpus")?.replace(
                r#""class_index":0,"label":"person""#,
                r#""class_index":1,"label":"vehicle""#,
            );
            manifest.detector_calibration = Some(DetectorCalibrationProfile::from_value(
                &json_input::parse(&vehicle_only)?,
            )?);
        }
        let mut engine = PerceptionEngine::new(&manifest, fixture.config.clone())?;
        engine.synchronize_privacy(&bindings)?;
        let mut decisions = 0;
        for sequence in 1..=5 {
            let outcome = engine.process_frames(&batch(sequence)?)?.ok_or("epoch")?;
            assert!(outcome.detector_calibration_active);
            decisions += outcome.decisions.len();
            assert!(outcome.decisions.iter().all(|decision| !matches!(
                decision.outcome,
                CorroborationOutcome::Corroborated { .. }
            )));
        }
        assert!(decisions > 0);
    }
    Ok(())
}

#[test]
fn ordinary_site_json_loads_the_profile_and_legacy_manifest_identity_is_unchanged() -> TestResult {
    let fixture = Fixture::new()?;
    assert_eq!(
        fixture.manifest.digest(),
        fixture.manifest.calibration_basis_digest()
    );
    let profile = fixture.profile_json(&fixture.bindings(), b"labelled-test-corpus")?;
    let parsed = SiteManifest::parse_json(&format!(
        r#"{{
        "schema":"fss.site_manifest.v1","site_id":"perception-source-test",
        "detector_package_path":"{}","detector_package_digest":"{}",
        "detector_calibration":{},
        "cameras":[
            {{"sensor_id":"sensor:a","adapter":"synthetic","endpoint":"synthetic://a",
              "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:a"]}},
            {{"sensor_id":"sensor:b","adapter":"synthetic","endpoint":"synthetic://b",
              "zone_id":"entry","dimensions":[32,32],"failure_domains":["power:b"]}}
        ],
        "topology":{{"shared_zones":[{{"zone_id":"entry","cameras":["sensor:a","sensor:b"],"max_separation_ns":5000000000}}]}}
    }}"#,
        crate::escape_json(
            &fixture
                .manifest
                .detector_package_path
                .as_ref()
                .ok_or("path")?
                .to_string_lossy()
        ),
        fixture.manifest.detector_package_digest.ok_or("package")?,
        profile
    ))?;
    assert_eq!(parsed, fixture.calibrated_manifest(&fixture.bindings())?);
    assert_ne!(parsed.digest(), parsed.calibration_basis_digest());
    assert!(PerceptionEngine::new(&parsed, fixture.config.clone())?.is_rgb_detector_active());
    Ok(())
}

#[test]
fn calibrated_rgb_supervisor_publishes_and_updates_durable_notification_candidates() -> TestResult {
    use fss_core::EventState;
    use fss_object::HostSpoolIo;
    use fss_projection_store::ProjectionStore;
    use fss_reference::ingest::osd_mask::ImageRect;
    use fss_reference::{ReferencePolicyAction, committed_reference_policy_action};

    use crate::notification_outbox::inspect_notification_outbox;
    use crate::{
        DaemonStartConfig, DaemonSupervisor, SensorDriver, SyntheticCameraControl,
        SyntheticCameraDriver, SyntheticFrameSpec,
    };

    let fixture = Fixture::new()?;
    let start_ns = 50_000_000_000_i128;
    for calibrated in [false, true] {
        let manifest = if calibrated {
            fixture.calibrated_manifest(&fixture.bindings())?
        } else {
            fixture.manifest.clone()
        };
        let root = fixture.directory.join(if calibrated {
            "calibrated-supervisor"
        } else {
            "uncalibrated-supervisor"
        });
        let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
        let mut controls = Vec::new();
        for camera in &manifest.cameras {
            let control = SyntheticCameraControl::new(camera.sensor_id.clone());
            drivers.insert(
                camera.sensor_id.clone(),
                Box::new(SyntheticCameraDriver::new(camera, Arc::clone(&control))),
            );
            controls.push(control);
        }
        let mut config = DaemonStartConfig::new(manifest);
        config.root_override = Some(root.clone());
        config.custom_drivers = drivers;
        config.perception_config = fixture.config.clone();
        config.started_at_ns = start_ns;
        config.enable_ipc = false;
        let mut supervisor = DaemonSupervisor::start(config)?;
        assert!(supervisor.perception().is_rgb_detector_active());
        let mut first_observations = BTreeMap::new();
        let mut saw_eligible = false;
        let mut saw_revision_update = false;

        for sequence in 1..=6 {
            // Execute the imported RGB graph over actual source pixels. No scripted class,
            // score, track hint or constructed EventHypothesis enters the supervisor.
            for (camera_index, control) in controls.iter().enumerate() {
                // Identical quiescent frames have identical retained source bytes, even
                // under different sensor IDs. Fusion must treat those as one common cause.
                // Distinct actual pixel fields establish the independent-source premise
                // while the imported graph still computes every detection itself.
                control.push_spec(SyntheticFrameSpec::OsdOnlyTick {
                    osd_rect: ImageRect::new(0, 0, 32, 32)?,
                    luma_value: 32 + u8::try_from(camera_index)?,
                    is_keyframe: true,
                });
                // End this bounded source poll after the one explicit keyframe.
                control.push_spec(SyntheticFrameSpec::Stall);
            }
            let tick = supervisor.step_tick(start_ns + i128::from(sequence) * 100_000_000)?;
            assert_eq!(tick.frames_received, 2);
            assert!(tick.perception_privacy_refusal.is_none());
            assert!(tick.perception_event_history_refusal.is_none());
            assert!(tick.notification_outbox.refusal.is_none());
            assert_eq!(tick.telemetry.notification_outbox, tick.notification_outbox);
            assert_eq!(
                supervisor.perception().detector_calibration_active(),
                calibrated
            );
            let retained = supervisor.notification_outbox(256)?;
            if !calibrated {
                assert_eq!(tick.corroborated_events, 0);
                assert_eq!(retained.total_entries, 0);
                continue;
            }

            // A tick may revise one incident more than once as each sensor's new frame
            // enters fusion. The outbox must retain the final committed revision per ID.
            let mut current_events = BTreeMap::new();
            for decision in &tick.decisions {
                if let Some(event) = decision.outcome.event() {
                    current_events.insert(event.event_id.clone(), event);
                }
            }
            let snapshot = supervisor.storage().projection().try_snapshot_latest()?;
            for event in current_events.values() {
                let eligible = event.state == EventState::Corroborated
                    && committed_reference_policy_action(event)
                        == ReferencePolicyAction::PrepareAlert;
                if eligible {
                    let retained_sources: std::collections::BTreeSet<_> = event
                        .evidence
                        .iter()
                        .filter(|edge| edge.supports)
                        .filter_map(|edge| edge.capsule_digest)
                        .collect();
                    assert_eq!(
                        retained_sources.len(),
                        2,
                        "independent-camera fixture must retain two distinct source digests"
                    );
                }
                let entry = retained
                    .entries
                    .iter()
                    .find(|entry| entry.latest.event_id == event.event_id);
                if !eligible && entry.is_none() {
                    continue;
                }
                let entry = entry.ok_or("live eligible event missing from durable outbox")?;
                let projected = snapshot
                    .get_event(&event.event_id)
                    .ok_or("published live event missing from projection")?;
                assert_eq!(entry.latest.event_revision, event.revision);
                assert_eq!(entry.latest.event_digest, event.revision_digest());
                assert_eq!(
                    entry.latest.decision_fingerprint,
                    event.decision_path.fingerprint
                );
                assert_eq!(entry.latest.state, event.state);
                assert_eq!(entry.latest.is_review_required(), eligible);
                assert_eq!(entry.latest.commit_sequence, projected.committed_sequence);
                assert_eq!(entry.latest.event_digest, projected.event_root);
                assert_eq!(
                    supervisor
                        .storage()
                        .pack_store()
                        .read_verified(&entry.latest.event_digest)?,
                    event.to_revision_bytes()?
                );
                let first = first_observations
                    .entry(event.event_id.clone())
                    .or_insert_with(|| entry.first.clone());
                assert_eq!(&entry.first, &*first);
                saw_eligible |= eligible;
                if entry.latest.event_revision > entry.first.event_revision {
                    assert!(entry.observed_revisions >= 2);
                    saw_revision_update = true;
                }
            }
        }
        if calibrated {
            assert!(
                saw_eligible,
                "measured-profile live fusion must stage review work"
            );
            assert!(
                saw_revision_update,
                "tracked live RGB observations must update the same retained incident"
            );
        }
        assert_eq!(supervisor.perception().pool_metrics().loads, 1);
        let before_shutdown = supervisor.notification_outbox(256)?;
        let shutdown = supervisor.shutdown_graceful()?;
        assert_eq!(shutdown.active_tasks, 0);
        assert_eq!(shutdown.leaked_obligations, 0);

        // Cold inspection proves the supervisor populated durable custody, not merely
        // a process-local view. It cannot prepare or send a notification.
        let recovered = inspect_notification_outbox(
            &root,
            &fixture.manifest.site_id,
            Arc::new(HostSpoolIo),
            256,
        )?;
        assert_eq!(recovered.head, before_shutdown.head);
        assert_eq!(recovered.total_entries, before_shutdown.total_entries);
        for old in &before_shutdown.entries {
            let current = recovered
                .entries
                .iter()
                .find(|entry| entry.candidate_id == old.candidate_id)
                .ok_or("live candidate missing after cold recovery")?;
            assert_eq!(current.first, old.first);
            assert_eq!(current.latest, old.latest);
            assert!(current.recovered);
        }
    }
    Ok(())
}
