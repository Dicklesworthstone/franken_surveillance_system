#![forbid(unsafe_code)]
//! Zero-Serde structured JSONL telemetry for `fss-daemon` (strictly non-secret).
//!
//! Semantic plane: `"support"`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Structured per-camera telemetry line emitted on every supervision tick.
#[derive(Clone, Debug, PartialEq)]
pub struct SensorTelemetryRecord {
    /// Stable camera sensor identifier.
    pub sensor_id: String,
    /// Current lifecycle state (`streaming`, `gap_backoff`, `stopped`, `connecting`, `draining`).
    pub state: String,
    /// Current stream generation ordinal (`1`-based, increments on reconnect).
    pub stream_generation: u64,
    /// Frames admitted in the last second of completed 100 ms receive-time buckets.
    pub fps_in: f64,
    /// Observed decode/perception frame rate in frames per second.
    pub fps_decode: f64,
    /// Measured ingest lag in milliseconds.
    pub ingest_lag_ms: u64,
    /// Current bounded per-camera ring queue depth in frames.
    pub queue_depth: usize,
    /// Cumulative frames shed due to bounded ring backpressure.
    pub dropped_frames: u64,
    /// Logical bytes protected by camera-local retention pins at the last assessment.
    pub retention_pinned_bytes: u64,
    /// Effective retention capacity for this camera, in bytes.
    pub retention_cap_bytes: u64,
    /// Cumulative reconnect attempts since daemon start.
    pub reconnects: u64,
    /// Total on-disk sealed + active pack bytes expressed in MiB.
    pub pack_mb: f64,
    /// Combined capacity and queue resource pressure label.
    pub pressure: String,
    /// Cumulative corroborated multi-camera events emitted by this daemon.
    pub corroborated_events: u64,
    /// Total currently active region-owned tasks across the daemon tree.
    pub active_tasks: usize,
}

impl SensorTelemetryRecord {
    /// Renders a deterministic single-line JSONL record containing zero secrets.
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        let mut out = String::with_capacity(288);
        let _ = write!(
            out,
            concat!(
                "{{\"schema\":\"fss.daemon_telemetry.v1\",",
                "\"sensor_id\":\"{}\",\"state\":\"{}\",\"stream_generation\":{},",
                "\"fps_in\":{:.2},\"fps_decode\":{:.2},\"ingest_lag_ms\":{},",
                "\"queue_depth\":{},\"dropped_frames\":{},\"reconnects\":{},",
                "\"retention_pinned_bytes\":{},\"retention_cap_bytes\":{},\"retention_quota_pinned\":{},",
                "\"pack_mb\":{:.3},\"pressure\":\"{}\",\"corroborated_events\":{},",
                "\"active_tasks\":{}}}"
            ),
            escape_json(&self.sensor_id),
            escape_json(&self.state),
            self.stream_generation,
            self.fps_in,
            self.fps_decode,
            self.ingest_lag_ms,
            self.queue_depth,
            self.dropped_frames,
            self.reconnects,
            self.retention_pinned_bytes,
            self.retention_cap_bytes,
            self.retention_pinned_bytes >= self.retention_cap_bytes,
            self.pack_mb,
            escape_json(&self.pressure),
            self.corroborated_events,
            self.active_tasks,
        );
        out
    }
}

/// Site-wide structured daemon telemetry summary emitted per tick or on status queries.
#[derive(Clone, Debug, PartialEq)]
pub struct DaemonTelemetrySnapshot {
    /// Inert notification review inventory and recovery refusal, separate from source health.
    pub notification_outbox: crate::NotificationOutboxStatus,
    /// Stable site identifier.
    pub site_id: String,
    /// Stable daemon instance identifier.
    pub daemon_instance_id: String,
    /// Monotonic supervision tick ordinal.
    pub tick: u64,
    /// Daemon process uptime in milliseconds.
    pub uptime_ms: u64,
    /// Current authoritative ledger head commit sequence.
    pub head_commit_sequence: u64,
    /// Total on-disk pack bytes expressed in MiB.
    pub pack_mb: f64,
    /// Tracked retention ring bytes used.
    pub ring_used_bytes: u64,
    /// Configured retention ring byte cap.
    pub ring_cap_bytes: u64,
    /// Overall pressure label (`nominal`, `elevated`, `constrained`, `critical`).
    pub pressure: String,
    /// True when critical capacity is 100% pinned by active holds/obligations/events.
    pub quota_pinned: bool,
    /// Cumulative corroborated events emitted.
    pub corroborated_events: u64,
    /// Cumulative shared-failure-domain events honestly withheld (`Indeterminate`/`Hold`).
    pub shared_domain_held_events: u64,
    /// Cumulative explicit coverage gaps emitted.
    pub coverage_gaps: u64,
    /// Active region-owned tasks across `ProcessRegion`.
    pub active_tasks: usize,
    /// Non-terminal leaked obligations across `ProcessRegion`.
    pub leaked_obligations: usize,
    /// Per-camera telemetry records in canonical `sensor_id` order.
    pub sensors: Vec<SensorTelemetryRecord>,
}

impl DaemonTelemetrySnapshot {
    /// Renders a deterministic single-line JSONL summary for this supervision tick.
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            concat!(
                "{{\"schema\":\"fss.daemon_tick_summary.v1\",",
                "\"site_id\":\"{}\",\"daemon_instance_id\":\"{}\",\"tick\":{},\"uptime_ms\":{},",
                "\"head_commit_sequence\":{},\"pack_mb\":{:.3},\"ring_used_bytes\":{},",
                "\"ring_cap_bytes\":{},\"pressure\":\"{}\",\"quota_pinned\":{},",
                "\"corroborated_events\":{},\"shared_domain_held_events\":{},",
                "\"coverage_gaps\":{},\"active_tasks\":{},\"leaked_obligations\":{},",
                "\"sensor_count\":{},\"notification_outbox\":{}}}"
            ),
            escape_json(&self.site_id),
            escape_json(&self.daemon_instance_id),
            self.tick,
            self.uptime_ms,
            self.head_commit_sequence,
            self.pack_mb,
            self.ring_used_bytes,
            self.ring_cap_bytes,
            escape_json(&self.pressure),
            self.quota_pinned,
            self.corroborated_events,
            self.shared_domain_held_events,
            self.coverage_gaps,
            self.active_tasks,
            self.leaked_obligations,
            self.sensors.len(),
            self.notification_outbox.to_json(),
        );
        out
    }
}

/// Renders the last completed camera assessment without upgrading a clear screen into coverage.
#[must_use]
pub fn render_camera_health(
    desc: &crate::control::DaemonRuntimeDescriptor,
    row: &fss_ipc::CameraHealthSnapshot,
    json: bool,
) -> String {
    let quote = |s: &str| format!("\"{}\"", escape_json(s));
    if !json {
        let state = row.screen.as_ref().map_or("disabled", |s| s.state.as_str());
        let mut report = format!(
            "camera={} assessed_at_ns={} generation={} transport={} visual_screen={}",
            escape_json(&row.camera_id),
            row.assessed_at_ns,
            row.stream_generation,
            row.transport_state,
            state
        );
        if let Some(s) = &row.screen {
            let _ = write!(
                report,
                " clear_frames={} findings=[{}]",
                s.consecutive_clear_frames,
                s.findings.join(",")
            );
            if let Some(reason) = &s.refusal {
                let _ = write!(report, " refusal={reason}");
            }
        }
        return report;
    }
    let screen = row.screen.as_ref().map_or_else(
        || r#"{"state":"disabled"}"#.to_owned(),
        |s| {
            let findings = s.findings.iter().map(|f| quote(f)).collect::<Vec<_>>().join(",");
            let refusal = s.refusal.as_deref().map(quote).unwrap_or_else(|| "null".to_owned());
            let digest = s.observation_digest.map(|d| quote(&d.to_text())).unwrap_or_else(|| "null".to_owned());
            format!(r#"{{"policy":{},"state":{},"consecutive_clear_frames":{},"findings":[{}],"refusal":{},"observation_digest":{}}}"#,
                quote(&s.policy), quote(&s.state), s.consecutive_clear_frames, findings, refusal, digest)
        }
    );
    format!(
        r#"{{"schema":"fss.daemon_camera_health.v1","site_id":{},"daemon_instance_id":{},"camera_id":{},"assessed_at_ns":"{}","head_commit_sequence":{},"stream_generation":{},"transport_state":{},"visual_screen":{},"coverage":"not_assessed_by_this_query"}}"#,
        quote(&desc.site_id),
        quote(&desc.daemon_instance_id),
        quote(&row.camera_id),
        row.assessed_at_ns,
        row.head_commit_sequence,
        row.stream_generation,
        quote(&row.transport_state),
        screen
    )
}

/// Render an operator status summary and one row per camera from the same live IPC snapshot.
#[must_use]
pub fn render_live_status_text(
    desc: &crate::control::DaemonRuntimeDescriptor,
    status: &fss_ipc::LiveDaemonStatus,
) -> String {
    let mut out = format!(
        "site={} pid={} uptime_ms={} head_seq={} cameras={}",
        escape_json(&desc.site_id),
        desc.pid,
        status.daemon_uptime_ms,
        status.head_commit_sequence,
        status.cameras.len(),
    );
    for camera in &status.cameras {
        let _ = write!(
            out,
            "\n  camera={} streaming={} fps={}.{:03} frames_ingested={} reconnects={} queue_depth={}",
            escape_json(&camera.camera_id),
            camera.running,
            camera.fps_milli / 1_000,
            camera.fps_milli % 1_000,
            camera.frames_ingested,
            camera.reconnect_count,
            camera.queue_depth,
        );
    }
    out
}

/// Renders deterministic non-secret `fss.daemon_status.v1` JSON from a live IPC query result.
#[must_use]
pub fn render_live_status_json(
    desc: &crate::control::DaemonRuntimeDescriptor,
    status: &fss_ipc::LiveDaemonStatus,
) -> String {
    let cameras: Vec<String> = status
        .cameras
        .iter()
        .map(|c| {
            format!(
                "{{\"camera_id\":\"{}\",\"running\":{},\"fps_milli\":{},\"reconnect_count\":{},\"queue_depth\":{},\"frames_ingested\":{}}}",
                escape_json(&c.camera_id),
                c.running,
                c.fps_milli,
                c.reconnect_count,
                c.queue_depth,
                c.frames_ingested
            )
        })
        .collect();
    let ring = status.ring.as_ref().map_or_else(
        || "null".to_owned(),
        |r| {
            format!(
                "{{\"used_bytes\":{},\"capacity_bytes\":{},\"watermark_percent\":{}}}",
                r.used_bytes, r.capacity_bytes, r.watermark_percent
            )
        },
    );
    format!(
        "{{\"schema\":\"fss.daemon_status.v1\",\"site_id\":\"{}\",\"daemon_instance_id\":\"{}\",\"pid\":{},\"uptime_ms\":{},\"head_commit_sequence\":{},\"history_root\":\"{}\",\"state_root\":\"{}\",\"cameras\":[{}],\"ring\":{}}}",
        escape_json(&desc.site_id),
        escape_json(&desc.daemon_instance_id),
        desc.pid,
        status.daemon_uptime_ms,
        status.head_commit_sequence,
        status.history_root.to_text(),
        status.state_root.to_text(),
        cameras.join(","),
        ring,
    )
}

/// Renders deterministic non-secret `fss.daemon_stop.v1` JSON from a graceful stop response.
#[must_use]
pub fn render_stop_accepted_json(
    desc: &crate::control::DaemonRuntimeDescriptor,
    op_id: &fss_core::OperationId,
    state: fss_ipc::ControlOperationState,
) -> String {
    format!(
        "{{\"schema\":\"fss.daemon_stop.v1\",\"site_id\":\"{}\",\"daemon_instance_id\":\"{}\",\"operation_id\":\"{}\",\"state\":\"{state:?}\"}}",
        escape_json(&desc.site_id),
        escape_json(&desc.daemon_instance_id),
        escape_json(op_id.as_str()),
    )
}

/// Escapes a UTF-8 string safely for deterministic JSON string literals.
#[must_use]
pub fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Bounded capacity of the in-memory hindsight flight recorder ring buffer (`RC-07`).
pub const MAX_FLIGHT_RECORDER_ENTRIES: usize = 1024;

/// Single bounded non-secret flight-recorder trace entry retained in memory until fault flush.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlightRecordEntry {
    /// Monotonic daemon timestamp in nanoseconds.
    pub ts_ns: i128,
    /// Supervision tick ordinal.
    pub tick: u64,
    /// Originating region/plane label (e.g., `"authority"`, `"sensor"`, `"cognition"`).
    pub region: &'static str,
    /// Stable event category (`"tick_ok"`, `"regime_shift"`, `"coverage_gap"`, `"fault"`, `"shutdown"`).
    pub event_kind: &'static str,
    /// Open obligation count observed at record time.
    pub obligations_open: u64,
    /// Bounded non-secret structured detail text.
    pub detail: String,
}

impl FlightRecordEntry {
    /// Renders this record as one deterministic JSONL line.
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        format!(
            "{{\"ts_ns\":{},\"tick\":{},\"region\":\"{}\",\"event_kind\":\"{}\",\"obligations_open\":{},\"detail\":\"{}\"}}",
            self.ts_ns,
            self.tick,
            escape_json(self.region),
            escape_json(self.event_kind),
            self.obligations_open,
            escape_json(&self.detail),
        )
    }
}

/// Bounded in-memory hindsight flight recorder (`RC-07`) with zero steady-state disk I/O that
/// flushes a complete forensic JSONL artifact ONLY on fault, obligation leak, or explicit trigger.
#[derive(Clone, Debug)]
pub struct HindsightFlightRecorder {
    capacity: usize,
    entries: VecDeque<FlightRecordEntry>,
    total_recorded: u64,
    flush_seq: u64,
}

impl HindsightFlightRecorder {
    /// Creates a bounded in-memory flight recorder capped at `capacity.clamp(16, MAX_FLIGHT_RECORDER_ENTRIES)`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(16, MAX_FLIGHT_RECORDER_ENTRIES);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap.min(256)),
            total_recorded: 0,
            flush_seq: 0,
        }
    }

    /// Records one event into the bounded in-memory ring (zero disk I/O).
    pub fn record(&mut self, entry: FlightRecordEntry) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    /// Number of retained entries currently in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total events recorded over daemon lifetime (including evicted oldest entries).
    #[must_use]
    pub const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    /// Flushes all retained in-memory flight records atomically to a forensic JSONL file inside
    /// `diag_dir` ONLY on fault, assertion failure, obligation leak, or explicit diagnostic dump.
    pub fn flush_to_jsonl(
        &mut self,
        diag_dir: &Path,
        reason: &str,
    ) -> Result<PathBuf, crate::error::DaemonError> {
        fs::create_dir_all(diag_dir).map_err(|err| crate::error::DaemonError::Io {
            operation: "create_flight_recorder_dir",
            detail: err.to_string(),
        })?;
        self.flush_seq = self.flush_seq.saturating_add(1);
        let safe_reason: String = reason
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(48)
            .collect();
        let filename = format!("flight_recorder_{safe_reason}_{}.jsonl", self.flush_seq);
        let target = diag_dir.join(filename);
        let tmp = diag_dir.join(format!(".flight_tmp_{}.jsonl", self.flush_seq));
        let mut buf = String::with_capacity(self.entries.len().saturating_mul(160));
        for entry in &self.entries {
            buf.push_str(&entry.to_jsonl_line());
            buf.push('\n');
        }
        let mut file = File::create(&tmp).map_err(|err| crate::error::DaemonError::Io {
            operation: "create_flight_recorder_tmp",
            detail: err.to_string(),
        })?;
        file.write_all(buf.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|err| crate::error::DaemonError::Io {
                operation: "write_flight_recorder_tmp",
                detail: err.to_string(),
            })?;
        drop(file);
        fs::rename(&tmp, &target).map_err(|err| crate::error::DaemonError::Io {
            operation: "rename_flight_recorder_jsonl",
            detail: err.to_string(),
        })?;
        Ok(target)
    }
}
