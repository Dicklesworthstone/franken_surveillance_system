#![forbid(unsafe_code)]
//! Native pack/projection privacy authority exercised through the running supervisor.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{ContentDigest, SensorId};
use fss_pack::{PACK_KIND_METADATA, PackObjectInput, PackReadBudget};
use fss_projection_store::{CoverageStatus, ProjectionStore, SensorLivenessStatus};
use fss_reference::ingest::privacy_mask::{MASK_FILL_LUMA, PrivacyMaskPolicy};

use crate::storage::privacy::MAX_PRIVACY_READ_BYTES;
use crate::{
    DaemonStartConfig, DaemonSupervisor, PerceptionConfig, PerceptionEngine, SensorDriver,
    SiteManifest, SyntheticCameraControl, SyntheticCameraDriver,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const START_NS: i128 = 1_700_000_000_000_000_000;

#[path = "supervisor_event_history_tests.rs"]
mod event_history_tests;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let ordinal = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-supervisor-privacy-{}-{ordinal}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn start_supervisor(
    dir: &TempDir,
) -> TestResult<(DaemonSupervisor, Vec<Arc<SyntheticCameraControl>>)> {
    let camera = |name: &str| {
        format!(
            r#"{{
            "sensor_id":"sensor:{name}", "adapter":"synthetic",
            "endpoint":"synthetic://{name}", "zone_id":"entry", "zones":["entry"],
            "dimensions":[32,32], "failure_domains":["power:{name}"],
            "ring_max_frames":64, "ring_max_bytes":32768, "gop_frames":1
        }}"#
        )
    };
    let root = crate::telemetry::escape_json(&dir.0.to_string_lossy());
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
            "schema":"fss.site_manifest.v1", "site_id":"site-privacy-supervisor",
            "deployment_root":"{root}", "ring_cap_bytes":67108864,
            "soft_watermark_pct":75, "hard_watermark_pct":95,
            "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
            "retain_hot_ns":86400000000000,
            "cameras":[{},{}],
            "topology":{{"shared_zones":[{{
                "zone_id":"entry", "cameras":["sensor:a","sensor:b"],
                "max_separation_ns":5000000000
            }}]}}
        }}"#,
        camera("a"),
        camera("b"),
    ))?;
    let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    let mut controls = Vec::new();
    for entry in &manifest.cameras {
        let control = SyntheticCameraControl::new(entry.sensor_id.clone());
        drivers.insert(
            entry.sensor_id.clone(),
            Box::new(SyntheticCameraDriver::new(entry, Arc::clone(&control))),
        );
        controls.push(control);
    }
    let mut config = DaemonStartConfig::new(manifest);
    config.custom_drivers = drivers;
    config.started_at_ns = START_NS;
    config.enable_ipc = false;
    Ok((DaemonSupervisor::start(config)?, controls))
}

fn append_policy(supervisor: &DaemonSupervisor, policy: &PrivacyMaskPolicy) -> TestResult {
    supervisor
        .storage
        .pack_store()
        .append_batch(&[PackObjectInput::new(
            PACK_KIND_METADATA,
            0,
            &policy.to_bytes(),
        )])?;
    Ok(())
}

fn latest(supervisor: &DaemonSupervisor, sensor: &SensorId) -> TestResult<Arc<crate::CameraFrame>> {
    Ok(supervisor
        .sensors
        .get(sensor)
        .ok_or("camera missing")?
        .ring
        .latest()
        .ok_or("buffered source missing")?)
}

#[test]
fn normal_masked_epochs_retain_proofs_without_decisions_and_probes_use_the_same_authority()
-> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir)?;
    let sensor_a = SensorId::parse("sensor:a")?;
    let sensor_b = SensorId::parse("sensor:b")?;
    let policy = PrivacyMaskPolicy::new(sensor_a.clone(), [32, 32], &[[0, 0, 32, 32]])?;
    append_policy(&supervisor, &policy)?;
    assert_eq!(
        supervisor.storage.declare_privacy_policy_for_test(
            &supervisor.regions,
            &sensor_a,
            policy.digest(),
        )?,
        1
    );
    let tick = supervisor.step_tick(START_NS + 100_000_000)?;
    assert!(tick.frames_received >= 2);
    assert!(tick.frames_committed >= 2);
    assert!(tick.perception_privacy_refusal.is_none());
    assert!(tick.decisions.is_empty());
    assert!(!supervisor.storage.retention_candidates().is_empty());

    let source = latest(&supervisor, &sensor_a)?;
    let original_pixels = source.pixels.as_bytes().to_vec();
    let original_payload = source.encoded_payload.clone();
    assert_eq!(
        source.source_digest,
        ContentDigest::sha256(&original_payload)
    );
    let sensors: Vec<_> = supervisor
        .manifest
        .cameras
        .iter()
        .map(|camera| camera.sensor_id.clone())
        .collect();
    let bindings = supervisor.storage.resolve_privacy_bindings(
        &sensors,
        &PackReadBudget::new(MAX_PRIVACY_READ_BYTES),
        supervisor.regions.storage_pack_cx(),
        supervisor.regions.region_tree(),
    )?;

    // Reconstruct the same frame proof using the public perception API. The frame
    // proof is independent of the containing epoch and the other camera's frames.
    let mut reference = PerceptionEngine::new(&supervisor.manifest, PerceptionConfig::default())?;
    reference.synchronize_privacy(&bindings)?;
    let expected = reference
        .process_frames(&[Arc::clone(&source)])?
        .ok_or("reference epoch missing")?;
    let frame_proof = expected
        .privacy_receipts
        .first()
        .ok_or("frame proof missing")?;
    assert_eq!(
        supervisor
            .storage
            .pack_store()
            .read_verified(&frame_proof.receipt_digest)?,
        frame_proof.to_bytes()?,
        "a waiting observation needs durable privacy proof before any later camera can match it"
    );

    let before_clock = supervisor
        .perception
        .corroborator()
        .clock_receipt("sensor:a")?;
    let probe = supervisor
        .run_privacy_perception(&[Arc::clone(&source)], true)?
        .ok_or("valid masked probe refused")?;
    assert_eq!(probe.privacy_receipts.len(), 1);
    assert!(
        probe.decisions.is_empty(),
        "retained probes cannot become live observations"
    );
    assert_eq!(probe.visible_detection_count, 0);
    assert_eq!(
        probe.batch_receipt.frames[0].source_digest,
        source.source_digest
    );
    assert_eq!(
        probe.batch_receipt.frames[0].frame_sequence,
        source.sequence
    );
    assert!(
        probe.batch_receipt.frames[0]
            .stage_decision
            .ran_ml_inference()
    );
    let proof = &probe.privacy_receipts[0];
    assert_eq!(proof.policy_digest, policy.digest());
    assert_eq!(proof.policy_generation, 1);
    assert_eq!(
        proof.masked_pixels_digest,
        ContentDigest::sha256(&vec![MASK_FILL_LUMA; original_pixels.len()])
    );
    assert_eq!(source.pixels.as_bytes(), original_pixels);
    assert_eq!(source.encoded_payload, original_payload);
    assert_eq!(
        supervisor
            .perception
            .corroborator()
            .clock_receipt("sensor:a")?,
        before_clock
    );
    for (digest, bytes) in probe.retained_privacy_objects()? {
        assert_eq!(
            supervisor.storage.pack_store().read_verified(&digest)?,
            bytes
        );
    }
    assert_eq!(
        supervisor
            .storage
            .pack_store()
            .read_verified(&probe.receipt_digest)?,
        probe
            .privacy_receipt_bytes()?
            .ok_or("epoch proof missing")?
    );

    let unmasked_source = latest(&supervisor, &sensor_b)?;
    let unmasked = supervisor
        .run_privacy_perception(&[unmasked_source], true)?
        .ok_or("explicit no-policy probe refused")?;
    assert!(unmasked.privacy_receipts.is_empty());
    assert_eq!(unmasked.receipt_digest, unmasked.batch_receipt.batch_digest);
    assert_eq!(supervisor.perception.pool_metrics().loads, 1);
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    Ok(())
}

#[test]
fn repeated_privacy_refusal_preserves_capture_and_online_liveness_then_recovers_from_custody_repair()
-> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir)?;
    let sensor_a = SensorId::parse("sensor:a")?;
    let sensor_b = SensorId::parse("sensor:b")?;
    let policy = PrivacyMaskPolicy::new(sensor_a.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    // The native canonical declaration is present, but its policy bytes are missing.
    // NoPolicy is therefore never an admissible interpretation for this camera.
    supervisor.storage.declare_privacy_policy_for_test(
        &supervisor.regions,
        &sensor_a,
        policy.digest(),
    )?;
    let mut prior_last_seen = BTreeMap::new();
    for tick_index in 1..=2 {
        let report = supervisor.step_tick(START_NS + i128::from(tick_index) * 100_000_000)?;
        assert!(report.frames_received >= 2);
        assert!(report.frames_committed >= 2);
        assert_eq!(
            report.perception_privacy_refusal.as_deref(),
            Some("ERR-PRIVACY-MASK-001")
        );
        assert!(report.decisions.is_empty());
        assert!(!supervisor.is_shutdown_requested());
        assert_eq!(supervisor.perception.pool_metrics().frames_inferred, 0);
        assert_eq!(supervisor.perception.corroborator().window_len(), 0);
        let snapshot = supervisor.storage.projection().try_snapshot_latest()?;
        for sensor in [&sensor_a, &sensor_b] {
            let live = snapshot
                .get_sensor_liveness(sensor)
                .ok_or("source liveness missing")?;
            assert_eq!(live.state, SensorLivenessStatus::Online);
            if let Some(before) = prior_last_seen.insert(sensor.clone(), live.last_seen_ns) {
                assert!(
                    live.last_seen_ns > before,
                    "capture must continue across repeated refusal"
                );
            }
            let coverage = snapshot
                .get_coverage(sensor, "entry")
                .ok_or("coverage missing")?;
            assert_eq!(
                coverage.status,
                CoverageStatus::NotObservable,
                "the unmasked camera also lacks admitted analytics while the shared epoch is refused"
            );
            assert_eq!(coverage.health_conflicts, 0);
        }
        assert!(
            controls
                .iter()
                .all(|control| control.active_session_count() == 1)
        );
    }
    assert!(!supervisor.storage.retention_candidates().is_empty());
    let candidate_count = supervisor.storage.retention_candidates().len();
    let probe_source = latest(&supervisor, &sensor_b)?;
    assert!(
        supervisor
            .run_privacy_perception(&[probe_source], true)?
            .is_none(),
        "a targeted probe must still synchronize authority for all cameras in the live window"
    );
    assert_eq!(supervisor.perception.pool_metrics().frames_inferred, 0);

    append_policy(&supervisor, &policy)?;
    let recovered = supervisor.step_tick(START_NS + 300_000_000)?;
    assert!(recovered.perception_privacy_refusal.is_none());
    assert!(recovered.frames_committed >= 2);
    assert!(supervisor.storage.retention_candidates().len() > candidate_count);
    // Recovery can first see a non-keyframe; explicit inference must still be admitted.
    let recovered_source = latest(&supervisor, &sensor_a)?;
    let recovered_probe = supervisor
        .run_privacy_perception(&[recovered_source], true)?
        .ok_or("repaired policy still blocks inference")?;
    assert!(
        recovered_probe.batch_receipt.frames[0]
            .stage_decision
            .ran_ml_inference()
    );
    assert!(supervisor.perception.pool_metrics().frames_inferred > 0);
    assert!(!supervisor.is_shutdown_requested());
    let snapshot = supervisor.storage.projection().try_snapshot_latest()?;
    assert_eq!(
        snapshot
            .get_privacy_mask(&sensor_a)
            .ok_or("policy missing")?
            .generation,
        1,
        "repairing policy custody must not silently declare a new authority generation"
    );
    assert_eq!(
        snapshot
            .get_coverage(&sensor_a, "entry")
            .ok_or("masked coverage")?
            .status,
        CoverageStatus::NotObservable
    );
    assert_eq!(
        snapshot
            .get_coverage(&sensor_b, "entry")
            .ok_or("unmasked coverage")?
            .status,
        CoverageStatus::Covered
    );
    drop(snapshot);
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );
    Ok(())
}
