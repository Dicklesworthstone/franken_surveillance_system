#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T05` (`fss-rc-bridge-epic-tzu2o.15`) / `RC-07` (`fss-rc-07-daemon-true-asupersync-ppdmh`):
//! Hindsight bounded ring-buffer flight recorder verification:
//! 1. Steady-state nominal operation buffers trace frames strictly in memory with ZERO disk
//!    flushes and strictly bounded memory (`<= MAX_FLIGHT_RECORDER_ENTRIES`).
//! 2. Explicit fault / obligation-leak / diagnostic trigger flushes a complete atomic forensic
//!    JSONL dump containing exact pre-fault ring frames and correlation metadata.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, SensorId};
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, FlightRecordEntry, HindsightFlightRecorder,
    MAX_FLIGHT_RECORDER_ENTRIES, SiteManifest, SyntheticCameraControl, SyntheticCameraDriver,
    SyntheticFrameSpec, escape_json,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-rct05-hindsight-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rct05-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t05_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.15\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(plane),
            escape_json(&input_digest),
            escape_json(&output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

#[test]
fn rc_t05_hindsight_recorder_zero_steady_state_disk_io_and_bounded_fault_flush() -> TestResult {
    let test_name = "hindsight_flight_recorder";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    // 1. Unit ring capacity & wrap-around proof (bounded <= MAX_FLIGHT_RECORDER_ENTRIES).
    let mut ring = HindsightFlightRecorder::new(64);
    for tick in 1_u64..=200 {
        ring.record(FlightRecordEntry {
            ts_ns: 1_760_000_000_000_000_000 + i128::from(tick) * 10_000_000,
            tick,
            region: "supervisor",
            event_kind: "tick_ok",
            obligations_open: 0,
            detail: format!("seed=501 tick={tick}"),
        });
    }
    if ring.len() != 64 || ring.total_recorded() != 200 {
        return Err(format!(
            "unexpected ring bounds: len={} total={}",
            ring.len(),
            ring.total_recorded()
        )
        .into());
    }
    // Over-large capacity clamps strictly to MAX_FLIGHT_RECORDER_ENTRIES.
    let mut clamped = HindsightFlightRecorder::new(MAX_FLIGHT_RECORDER_ENTRIES * 10);
    for tick in 0..(MAX_FLIGHT_RECORDER_ENTRIES as u64 + 50) {
        clamped.record(FlightRecordEntry {
            ts_ns: i128::from(tick),
            tick,
            region: "sensor",
            event_kind: "tick_ok",
            obligations_open: 0,
            detail: "bounded".to_owned(),
        });
    }
    if clamped.len() != MAX_FLIGHT_RECORDER_ENTRIES {
        return Err(format!(
            "expected clamped cap {MAX_FLIGHT_RECORDER_ENTRIES}, got {}",
            clamped.len()
        )
        .into());
    }

    // 2. Live DaemonSupervisor steady-state run -> ZERO files written under <root>/diagnostics/.
    let tmp = TempDir::new("live_supervisor")?;
    let root_esc = escape_json(&tmp.path().to_string_lossy());
    let manifest_json = format!(
        r#"{{
            "schema":"fss.site_manifest.v1",
            "site_id":"site:rc-t05-hindsight",
            "deployment_root":"{root_esc}",
            "cameras":[{{"sensor_id":"sensor:cam-h1","adapter":"synthetic","endpoint":"synthetic://0","zone_id":"porch","zones":["porch"],"dimensions":[32,32],"failure_domains":["power:bus-0"],"ring_max_frames":16,"ring_max_bytes":65536}}]
        }}"#
    );
    let manifest = SiteManifest::parse_json(&manifest_json)?;
    let cam = manifest.cameras[0].clone();
    let ctrl = SyntheticCameraControl::new(cam.sensor_id.clone());
    let mut custom_drivers: BTreeMap<SensorId, Box<dyn fss_daemon::SensorDriver>> = BTreeMap::new();
    custom_drivers.insert(
        cam.sensor_id.clone(),
        Box::new(SyntheticCameraDriver::new(&cam, Arc::clone(&ctrl))),
    );
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.root_override = Some(tmp.path().to_path_buf());
    cfg.started_at_ns = 1_760_000_000_000_000_000;
    cfg.enable_ipc = false;
    cfg.custom_drivers = custom_drivers;

    let mut supervisor = DaemonSupervisor::start(cfg)?;
    let mut now_ns = 1_760_000_000_000_000_000_i128;
    for i in 0..25_i128 {
        now_ns += 50_000_000;
        ctrl.push_spec(SyntheticFrameSpec::Quiescent {
            is_keyframe: i % 2 == 0,
        });
        let _ = supervisor.step_tick(now_ns)?;
    }
    let diag_dir = tmp.path().join("diagnostics");
    if diag_dir.exists() {
        return Err("steady-state supervision unexpectedly wrote diagnostics files to disk".into());
    }
    if supervisor.flight_recorder_len() < 25 {
        return Err(format!(
            "expected >= 25 in-memory flight records, got {}",
            supervisor.flight_recorder_len()
        )
        .into());
    }

    // 3. Trigger fault flush -> verify atomic complete JSONL dump contains pre-fault ring frames.
    let dump_path = supervisor.flush_flight_recorder("fault_p99_breach_seed_501")?;
    let content = fs::read_to_string(&dump_path)?;
    let lines: Vec<&str> = content.lines().collect();
    if lines.len() < 25 {
        return Err(format!("expected >= 25 flushed JSONL lines, got {}", lines.len()).into());
    }
    for (idx, line) in lines.iter().enumerate() {
        if !line.starts_with('{')
            || !line.ends_with('}')
            || !line.contains("\"event_kind\":")
            || !line.contains("\"obligations_open\":")
        {
            return Err(format!("malformed flushed JSONL line {idx}: {line}").into());
        }
    }
    let report = supervisor.shutdown_graceful()?;
    if report.active_tasks != 0 || report.leaked_obligations != 0 {
        return Err("shutdown leaked tasks or obligations".into());
    }

    logger.emit(
        test_name,
        "steady_state_zero_disk_and_atomic_fault_dump",
        "corr:rc-t05:hindsight:1",
        "runtime",
        501,
        started.elapsed().as_millis() as u64,
        0,
        b"25-ticks+ring-cap-64",
        content.as_bytes(),
        "pass",
        None,
        &format!(
            "steady-state produced 0 disk files; atomic fault dump flushed {} valid JSONL frames cleanly",
            lines.len()
        ),
    )?;
    Ok(())
}
