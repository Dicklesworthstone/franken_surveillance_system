#![forbid(unsafe_code)]
//! Two synthetic views share a clock. A repeated image excludes only its own view.

use super::{TestResult, agent, caplog, read_status, tree_digest};
use fss_core::PrincipalId;
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, SensorHealthPolicy, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver, SyntheticFrameSpec, query_camera_health,
};
use fss_reference::ingest::osd_mask::ImageRect;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;

// Cargo target paths can exceed the Unix socket limit even before adding
// /run/daemon.sock. Never reuse or clean up an existing fixture.
struct IpcRoot(PathBuf);

impl IpcRoot {
    fn create() -> TestResult<Self> {
        for n in 0..100 {
            let root = PathBuf::from(format!("/tmp/fss-health-{}-{n}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => return Ok(Self(root)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err("health fixture directory capacity".into())
    }
}

impl Drop for IpcRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cold_status_and_orientation_preserve_only_the_affected_camera_interval() -> TestResult {
    let fixture = IpcRoot::create()?;
    let root = fixture.0.as_path();
    let camera = |id: &str| {
        format!(
            r#"{{"sensor_id":"sensor:{id}","adapter":"synthetic","endpoint":"synthetic://{id}",
        "zone_id":"yard","dimensions":[32,32],"failure_domains":["clock:shared"],
        "reconnect_min_ms":200,"reconnect_max_ms":2000,"stall_timeout_ms":5000,
        "ring_max_frames":64,"ring_max_bytes":262144,"gop_frames":1}}"#
        )
    };
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{"schema":"fss.site_manifest.v1","site_id":"site-health",
            "deployment_root":"{}","ring_cap_bytes":67108864,"pack_target_bytes":65536,
            "scrub_budget_bytes_per_tick":1048576,"cameras":[{},{}]}}"#,
        root.display(),
        camera("east"),
        camera("west")
    ))?;
    let start = 1_700_000_000_000_000_000_i128;
    let mut config = DaemonStartConfig::new(manifest);
    config.started_at_ns = start;
    config.enable_ipc = true;
    config.sensor_health_policy = Some(SensorHealthPolicy::ConservativeV1);
    let mut controls = Vec::new();
    for entry in &config.manifest.cameras {
        let control = SyntheticCameraControl::new(entry.sensor_id.clone());
        let driver = SyntheticCameraDriver::new(entry, Arc::clone(&control));
        config
            .custom_drivers
            .insert(entry.sensor_id.clone(), Box::new(driver));
        controls.push(control);
    }
    let mut supervisor = DaemonSupervisor::start(config)?;
    for tick in 1..=3 {
        for control in &controls {
            for frame in 0..8 {
                let repeat = tick == 2 && control.sensor_id().as_str() == "sensor:east";
                control.push_spec(SyntheticFrameSpec::MotionBurst {
                    motion_rect: ImageRect {
                        x: 0,
                        y: 0,
                        width: 16,
                        height: 32,
                    },
                    luma_value: if repeat { 220 } else { 180 + frame },
                    extra_payload_bytes: 0,
                    is_keyframe: true,
                    detections: Vec::new(),
                });
            }
        }
        supervisor.step_tick(start + tick * 100_000_000)?;
        for control in &controls {
            let id = control.sensor_id().as_str();
            let (_, row) = query_camera_health(
                root,
                None,
                PrincipalId::parse("principal:local-operator")?,
                id,
            )?;
            let screen = row.screen.ok_or("missing live screen")?;
            if id == "sensor:east" && tick == 2 {
                assert_eq!(screen.state, "held");
                assert!(
                    screen
                        .findings
                        .iter()
                        .any(|s| s == "exact_frame_repetition")
                );
            } else {
                assert_eq!(screen.state, "clear");
            }
        }
    }
    let stopped = supervisor.shutdown_graceful()?;
    assert_eq!(stopped.leaked_obligations, 0);
    assert_eq!(stopped.active_tasks, 0);

    let (status, raw) = read_status(root)?;
    let rows = status.get("native_coverage")?.items()?;
    assert_eq!(rows.len(), 2);
    let east = rows
        .iter()
        .find(|s| s.get("sensor_id").and_then(|s| s.text()).ok() == Some("sensor:east"))
        .ok_or("east")?;
    let west = rows
        .iter()
        .find(|s| s.get("sensor_id").and_then(|s| s.text()).ok() == Some("sensor:west"))
        .ok_or("west")?;
    assert!(!west.has("last_health_exclusion"));
    assert_eq!(east.get("current_activity")?.text()?, "unknown");
    assert_eq!(east.get("health_conflicts")?.number()?, 0);
    let loss = east.get("last_health_exclusion")?;
    assert_eq!(loss.get("affected_revisions")?.number()?, 2);
    assert_eq!(loss.get("cause")?.text()?, "unknown");
    assert_eq!(
        loss.get("earliest_ns")?.text()?,
        (start + 195_000_000).to_string()
    );
    assert_eq!(
        loss.get("latest_ns")?.text()?,
        (start + 301_000_000).to_string()
    );
    assert!(loss.get("commit_sequence")?.number()? < east.get("commit_sequence")?.number()?);
    let evidence = loss.get("payload_digest")?.text()?;
    let before = tree_digest(root)?;
    for view in ["brief", "pulse"] {
        let orientation = agent(root, &["orient"], &["--view", view])?;
        let coverage = orientation.path(&["payload", "situationFrame", "coverage"])?;
        assert!(!coverage.get("absenceClaimsCertified")?.boolean()?);
        assert!(coverage.get("witnessIds")?.items()?.is_empty());
        let gaps = coverage.get("gaps")?.texts()?;
        assert!(
            gaps.iter()
                .any(|gap| gap.contains("sensor:east") && gap.contains(evidence))
        );
        assert!(
            !gaps
                .iter()
                .any(|gap| gap.contains("sensor:west") && gap.contains(evidence))
        );
    }
    assert_eq!(before, tree_digest(root)?);
    caplog(
        "native-health",
        &format!("sensors=2 exclusions=1 bytes={}", raw.len()),
    );
    Ok(())
}
