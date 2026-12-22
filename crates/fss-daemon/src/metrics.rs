#![forbid(unsafe_code)]
//! Read-only loopback Prometheus `/metrics` text-format (`0.0.4`) HTTP exporter for `fss-daemon`
//! (`RC-08`; `INV-008`, `INV-024`, zero secrets, bounded non-blocking I/O).
//!
//! Semantic plane: `"support"`.
//!
//! ## Security & Operational Guarantees
//! - **Loopback-only by default:** Refuses non-loopback bind addresses fail-closed unless
//!   `allow_non_loopback` is explicitly set to `true` by the owner.
//! - **Strictly read-only:** Only `GET` and `HEAD` on `/metrics` and `/healthz` are served.
//!   All mutating HTTP verbs (`POST`, `PUT`, `DELETE`, `PATCH`) fail closed with `405 Method Not Allowed`.
//! - **Zero secrets:** Exports numeric operational telemetry and sanitized canonical IDs only;
//!   never exposes credentials, URLs with tokens, or raw pixel/audio bytes.
//! - **Bounded I/O:** Each scrape pins one immutable snapshot. Neither formatting nor socket I/O
//!   holds the supervisor's publication lock. One runtime deadline covers the complete exchange.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, RwLock};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::sync::Notify;
use fss_core::RegionId;
use fss_runtime::asupersync_ops::{
    BoundaryError, CxNetBoundary, CxTimerBoundary, PollBudget, PollStep, ScopedRegionWorker,
    ScopedWorkerReceipt, WorkerCancelToken,
};

use crate::telemetry::DaemonTelemetrySnapshot;

/// Maximum bytes read from an inbound HTTP metrics request head (4 KiB).
pub const MAX_METRICS_HTTP_REQUEST_BYTES: usize = 4096;

/// Default read/write timeout per accepted loopback scrape socket.
pub const DEFAULT_METRICS_SOCKET_TIMEOUT: Duration = Duration::from_millis(500);

const METRICS_POLL: Duration = Duration::from_millis(5);

/// Per-camera supplementary optical-health and BOCPD telemetry for Prometheus `/metrics`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CameraOpticalMetrics {
    /// `true` when Stage 1 `screen_optical_quality` currently classifies the sensor as degraded
    /// (defocus, smear, blackout, or IR glare).
    pub optical_degraded: bool,
    /// Cumulative confirmed BOCPD regime shifts observed on this camera.
    pub bocpd_shifts_total: u64,
    /// Cumulative explicit coverage gap seconds observed on this camera.
    pub gap_seconds_total: u64,
}

/// Complete read-only operational snapshot rendered on `GET /metrics`.
#[derive(Clone, Debug)]
pub struct MetricsSnapshot {
    /// Core daemon & per-camera supervision telemetry snapshot.
    pub telemetry: DaemonTelemetrySnapshot,
    /// Optional per-camera optical health & BOCPD metrics keyed by canonical `sensor_id`.
    pub camera_optical: BTreeMap<String, CameraOpticalMetrics>,
    /// Daemon resident set size in bytes (read from `/proc/self/statm` when `None`).
    pub rss_bytes_override: Option<u64>,
}

impl MetricsSnapshot {
    /// Wraps a [`DaemonTelemetrySnapshot`] with default optical metrics and live RSS reading.
    #[must_use]
    pub fn from_telemetry(telemetry: DaemonTelemetrySnapshot) -> Self {
        Self {
            telemetry,
            camera_optical: BTreeMap::new(),
            rss_bytes_override: None,
        }
    }
}

/// Configuration for the loopback Prometheus `/metrics` HTTP server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrometheusMetricsConfig {
    /// Socket address to bind (must be loopback `127.0.0.1` or `::1` unless `allow_non_loopback` is true).
    pub bind_addr: SocketAddr,
    /// Fail-closed default `false`: prevents accidental exposure of metrics on LAN/WAN interfaces.
    pub allow_non_loopback: bool,
    /// One positive deadline for the entire scrape, including partial reads and writes.
    pub socket_timeout: Duration,
}

impl PrometheusMetricsConfig {
    /// Default loopback ephemeral configuration (`127.0.0.1:0`, strictly loopback-only).
    #[must_use]
    pub const fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allow_non_loopback: false,
            socket_timeout: DEFAULT_METRICS_SOCKET_TIMEOUT,
        }
    }
}

/// Typed errors for [`PrometheusMetricsServer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrometheusMetricsError {
    /// Refused to bind a non-loopback address without explicit opt-in.
    NonLoopbackBindRefused(SocketAddr),
    /// Socket bind or accept error.
    Io(String),
}

impl fmt::Display for PrometheusMetricsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prometheus metrics error: {self:?}")
    }
}

impl std::error::Error for PrometheusMetricsError {}

/// Reads the current process resident set size (RSS) in bytes from Linux `/proc/self/statm`.
#[must_use]
pub fn read_process_rss_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let mut parts = text.split_whitespace();
    let _size_pages = parts.next();
    let Some(resident_pages_str) = parts.next() else {
        return 0;
    };
    let Ok(resident_pages) = resident_pages_str.parse::<u64>() else {
        return 0;
    };
    resident_pages.saturating_mul(4096)
}

/// Escapes a Prometheus label value per the Prometheus 0.0.4 text exposition grammar.
#[must_use]
pub fn escape_prometheus_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Renders one [`MetricsSnapshot`] into valid Prometheus `text/plain; version=0.0.4` format
/// containing zero secrets.
#[must_use]
pub fn render_prometheus_text(snapshot: &MetricsSnapshot) -> String {
    let t = &snapshot.telemetry;
    let rss_bytes = snapshot
        .rss_bytes_override
        .unwrap_or_else(read_process_rss_bytes);
    let site_label = escape_prometheus_label(&t.site_id);
    let pack_bytes = (t.pack_mb.max(0.0) * 1_048_576.0).round() as u64;
    let uptime_secs = (t.uptime_ms as f64) / 1_000.0;

    let mut out = String::with_capacity(2048 + t.sensors.len() * 512);
    let _ = writeln!(
        out,
        "# HELP fss_daemon_uptime_seconds Daemon process uptime in seconds.\n\
# TYPE fss_daemon_uptime_seconds gauge\n\
fss_daemon_uptime_seconds{{site_id=\"{site_label}\"}} {uptime_secs:.3}\n\
# HELP fss_daemon_rss_bytes Daemon resident set size in bytes.\n\
# TYPE fss_daemon_rss_bytes gauge\n\
fss_daemon_rss_bytes{{site_id=\"{site_label}\"}} {rss_bytes}\n\
# HELP fss_daemon_head_commit_sequence Authoritative ledger head commit sequence.\n\
# TYPE fss_daemon_head_commit_sequence counter\n\
fss_daemon_head_commit_sequence{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_pack_bytes Total on-disk sealed and active pack bytes.\n\
# TYPE fss_daemon_pack_bytes gauge\n\
fss_daemon_pack_bytes{{site_id=\"{site_label}\"}} {pack_bytes}\n\
# HELP fss_daemon_ring_used_bytes Tracked retention ring bytes used.\n\
# TYPE fss_daemon_ring_used_bytes gauge\n\
fss_daemon_ring_used_bytes{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_ring_cap_bytes Configured retention ring byte capacity.\n\
# TYPE fss_daemon_ring_cap_bytes gauge\n\
fss_daemon_ring_cap_bytes{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_corroborated_events_total Cumulative corroborated multi-camera events.\n\
# TYPE fss_daemon_corroborated_events_total counter\n\
fss_daemon_corroborated_events_total{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_shared_domain_held_events_total Events withheld due to shared failure domain.\n\
# TYPE fss_daemon_shared_domain_held_events_total counter\n\
fss_daemon_shared_domain_held_events_total{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_coverage_gaps_total Cumulative explicit non-absence-certifying coverage gaps.\n\
# TYPE fss_daemon_coverage_gaps_total counter\n\
fss_daemon_coverage_gaps_total{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_active_tasks Active region-owned daemon tasks.\n\
# TYPE fss_daemon_active_tasks gauge\n\
fss_daemon_active_tasks{{site_id=\"{site_label}\"}} {}\n\
# HELP fss_daemon_leaked_obligations Non-terminal leaked obligations (must remain 0).\n\
# TYPE fss_daemon_leaked_obligations gauge\n\
fss_daemon_leaked_obligations{{site_id=\"{site_label}\"}} {}",
        t.head_commit_sequence,
        t.ring_used_bytes,
        t.ring_cap_bytes,
        t.corroborated_events,
        t.shared_domain_held_events,
        t.coverage_gaps,
        t.active_tasks,
        t.leaked_obligations,
    );

    if !t.sensors.is_empty() {
        let _ = writeln!(
            out,
            "# HELP fss_camera_fps_in Admitted camera ingress frame rate.\n\
# TYPE fss_camera_fps_in gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_fps_in{{sensor_id=\"{sid}\"}} {:.3}",
                s.fps_in
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_fps_decode Decoded perception frame rate.\n\
# TYPE fss_camera_fps_decode gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_fps_decode{{sensor_id=\"{sid}\"}} {:.3}",
                s.fps_decode
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_ingest_lag_ms Observed camera ingest lag in milliseconds.\n\
# TYPE fss_camera_ingest_lag_ms gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_ingest_lag_ms{{sensor_id=\"{sid}\"}} {}",
                s.ingest_lag_ms
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_queue_depth Current bounded ring buffer depth in frames.\n\
# TYPE fss_camera_queue_depth gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_queue_depth{{sensor_id=\"{sid}\"}} {}",
                s.queue_depth
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_dropped_frames_total Cumulative frames shed under backpressure.\n\
# TYPE fss_camera_dropped_frames_total counter"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_dropped_frames_total{{sensor_id=\"{sid}\"}} {}",
                s.dropped_frames
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_reconnects_total Cumulative reconnect attempts.\n\
# TYPE fss_camera_reconnects_total counter"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_reconnects_total{{sensor_id=\"{sid}\"}} {}",
                s.reconnects
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_stream_generation Monotone active stream generation.\n\
# TYPE fss_camera_stream_generation gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let _ = writeln!(
                out,
                "fss_camera_stream_generation{{sensor_id=\"{sid}\"}} {}",
                s.stream_generation
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_streaming Whether the camera is currently streaming (1) or not (0).\n\
# TYPE fss_camera_streaming gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let streaming = u8::from(s.state == "streaming");
            let _ = writeln!(
                out,
                "fss_camera_streaming{{sensor_id=\"{sid}\"}} {streaming}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_optical_degraded Stage 1 optical health screen degraded flag (1=degraded, 0=clear).\n\
# TYPE fss_camera_optical_degraded gauge"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let opt = snapshot
                .camera_optical
                .get(&s.sensor_id)
                .copied()
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "fss_camera_optical_degraded{{sensor_id=\"{sid}\"}} {}",
                u8::from(opt.optical_degraded)
            );
        }

        let _ = writeln!(
            out,
            "# HELP fss_camera_bocpd_shifts_total Cumulative confirmed BOCPD sensor regime shifts.\n\
# TYPE fss_camera_bocpd_shifts_total counter"
        );
        for s in &t.sensors {
            let sid = escape_prometheus_label(&s.sensor_id);
            let opt = snapshot
                .camera_optical
                .get(&s.sensor_id)
                .copied()
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "fss_camera_bocpd_shifts_total{{sensor_id=\"{sid}\"}} {}",
                opt.bocpd_shifts_total
            );
        }
    }

    out
}

/// Shared lock-free-friendly handle allowing [`crate::DaemonSupervisor`] to publish fresh
/// snapshots without blocking on active HTTP scrapers.
#[derive(Clone)]
pub struct MetricsStore {
    inner: Arc<RwLock<Option<Arc<MetricsSnapshot>>>>,
}

impl MetricsStore {
    /// Creates an empty [`MetricsStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(None)),
        }
    }

    /// Atomically publishes a fresh [`MetricsSnapshot`].
    pub fn update(&self, snapshot: MetricsSnapshot) {
        let snapshot = Arc::new(snapshot);
        if let Ok(mut guard) = self.inner.write() {
            *guard = Some(snapshot);
        }
    }

    /// Renders the latest snapshot (or a minimal empty exposition comment if none published yet).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let snapshot = self.inner.read().ok().and_then(|guard| guard.clone());
        if let Some(snap) = snapshot {
            return render_prometheus_text(&snap);
        }
        "# HELP fss_daemon_ready Waiting for first supervision tick.\n# TYPE fss_daemon_ready gauge\nfss_daemon_ready 0\n".to_owned()
    }
}

impl Default for MetricsStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded, read-only loopback HTTP server serving `GET /metrics` with clean RAII drain on drop.
pub struct PrometheusMetricsServer {
    local_addr: SocketAddr,
    store: MetricsStore,
    wake: Arc<Notify>,
    worker: Option<ScopedRegionWorker>,
}

impl PrometheusMetricsServer {
    /// Starts the loopback Prometheus `/metrics` server, failing closed if `bind_addr` is not
    /// loopback and `allow_non_loopback` is `false`.
    pub fn start(
        config: PrometheusMetricsConfig,
        store: MetricsStore,
    ) -> Result<Self, PrometheusMetricsError> {
        if !config.allow_non_loopback && !config.bind_addr.ip().is_loopback() {
            return Err(PrometheusMetricsError::NonLoopbackBindRefused(
                config.bind_addr,
            ));
        }
        if config.socket_timeout.is_zero()
            || config.socket_timeout.as_nanos() > u128::from(u64::MAX)
        {
            return Err(PrometheusMetricsError::Io(
                "metrics timeout must fit a positive runtime nanosecond interval".to_owned(),
            ));
        }
        let listener = TcpListener::bind(config.bind_addr)
            .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;
        let wake = Arc::new(Notify::new());
        let wake_bg = Arc::clone(&wake);
        let store_bg = store.clone();
        let timeout = config.socket_timeout;

        let region_id = RegionId::new("region:daemon:metrics")
            .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;
        let worker = ScopedRegionWorker::spawn(
            region_id,
            "fss-metrics-http",
            Duration::from_secs(2),
            move |cancel| {
                runtime.block_on(async move {
                    if let Some(cx) = Cx::current() {
                        serve_metrics(&cx, &cancel, &wake_bg, listener, &store_bg, timeout).await;
                    }
                })
            },
        )
        .map_err(|e| PrometheusMetricsError::Io(e.to_string()))?;

        Ok(Self {
            local_addr,
            store,
            wake,
            worker: Some(worker),
        })
    }

    /// Returns the bound local socket address (`127.0.0.1:<port>` or `[::1]:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a handle to the live [`MetricsStore`].
    #[must_use]
    pub const fn store(&self) -> &MetricsStore {
        &self.store
    }

    /// Cooperatively stops and drains the metrics HTTP listener.
    pub fn stop(mut self) {
        let _ = self.stop_inner();
    }

    fn stop_inner(&mut self) -> Option<ScopedWorkerReceipt> {
        let worker = self.worker.take()?;
        worker.request_cancel();
        // Wake the single owner even when it is parked on a partial request.
        self.wake.notify_one();
        Some(worker.join_and_finalize())
    }
}

impl Drop for PrometheusMetricsServer {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

async fn serve_metrics(
    cx: &Cx,
    cancel: &WorkerCancelToken,
    wake: &Notify,
    listener: TcpListener,
    store: &MetricsStore,
    timeout: Duration,
) {
    // The listener owns the sole in-flight stream. Dropping the losing future closes
    // both sockets before the region worker reports completion.
    let mut stopped = std::pin::pin!(wake.notified());
    let mut serving = std::pin::pin!(async {
        while !cancel.is_cancelled() && CxTimerBoundary::checkpoint(cx).is_ok() {
            let pause = match listener.accept() {
                Ok((stream, _)) => {
                    let _ = handle_metrics_connection(cx, cancel, stream, store, timeout).await;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => METRICS_POLL,
                Err(_) => Duration::from_millis(10),
            };
            if CxTimerBoundary::sleep(cx, pause).await.is_err() {
                break;
            }
        }
    });
    poll_fn(|task| {
        if cancel.is_cancelled() || stopped.as_mut().poll(task).is_ready() {
            Poll::Ready(())
        } else {
            serving.as_mut().poll(task)
        }
    })
    .await;
}

async fn handle_metrics_connection(
    cx: &Cx,
    cancel: &WorkerCancelToken,
    mut stream: TcpStream,
    store: &MetricsStore,
    timeout: Duration,
) -> Result<(), BoundaryError> {
    stream
        .set_nonblocking(true)
        .map_err(|e| BoundaryError::Io(e.kind()))?;
    let deadline_ns = CxTimerBoundary::now_ns(cx).saturating_add(timeout.as_nanos() as u64);
    let polls = timeout.as_nanos().div_ceil(METRICS_POLL.as_nanos()) + 1;
    let budget = PollBudget::new(u32::try_from(polls).unwrap_or(u32::MAX))?;
    let mut req_buf = [0_u8; MAX_METRICS_HTTP_REQUEST_BYTES];
    let mut total = 0_usize;
    let mut response = None;
    let mut written = 0;
    let checkpoint = |cx: &Cx| {
        if cancel.is_cancelled() {
            return Err(BoundaryError::Cancelled);
        }
        CxTimerBoundary::checkpoint(cx)?;
        let observed_ns = CxTimerBoundary::now_ns(cx);
        if observed_ns >= deadline_ns {
            return Err(BoundaryError::DeadlineExceeded {
                deadline_ns,
                observed_ns,
            });
        }
        Ok(())
    };
    CxNetBoundary::poll_until_ready(cx, budget, timeout, METRICS_POLL, |cx| {
        checkpoint(cx)?;
        if response.is_none() {
            let scan_from = total.saturating_sub(3);
            match stream.read(&mut req_buf[total..]) {
                Ok(0) => return Ok(PollStep::Closed),
                Ok(n) => total += n,
                Err(e) => return scrape_io_error(e),
            }
            let Some(end) = req_buf[scan_from..total]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            else {
                if total == req_buf.len() {
                    return Err(BoundaryError::Io(io::ErrorKind::InvalidData));
                }
                return Ok(PollStep::Pending);
            };
            let head = std::str::from_utf8(&req_buf[..scan_from + end + 4])
                .map_err(|_| BoundaryError::Io(io::ErrorKind::InvalidData))?;
            response = Some(metrics_response(head, store));
        }
        // Rendering and every short write spend the same original deadline.
        checkpoint(cx)?;
        if let Some(bytes) = &response {
            match stream.write(&bytes[written..]) {
                Ok(0) => return Ok(PollStep::Closed),
                Ok(n) => written += n,
                Err(e) => return scrape_io_error(e),
            }
            if written == bytes.len() {
                return Ok(PollStep::Ready(()));
            }
        }
        Ok(PollStep::Pending)
    })
    .await
}

fn scrape_io_error(error: io::Error) -> Result<PollStep<()>, BoundaryError> {
    match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(PollStep::Pending),
        kind => Err(BoundaryError::Io(kind)),
    }
}

fn metrics_response(head: &str, store: &MetricsStore) -> Vec<u8> {
    let request_line = head.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);

    let (status_line, content_type, body, send_body) = match (method, path) {
        ("GET", "/metrics") => (
            "HTTP/1.1 200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            store.render_prometheus(),
            true,
        ),
        ("HEAD", "/metrics") => (
            "HTTP/1.1 200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            store.render_prometheus(),
            false,
        ),
        ("GET", "/healthz") => (
            "HTTP/1.1 200 OK",
            "text/plain; charset=utf-8",
            "ok\n".to_owned(),
            true,
        ),
        ("HEAD", "/healthz") => (
            "HTTP/1.1 200 OK",
            "text/plain; charset=utf-8",
            "ok\n".to_owned(),
            false,
        ),
        ("GET" | "HEAD", _) => (
            "HTTP/1.1 404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
            method == "GET",
        ),
        _ => (
            "HTTP/1.1 405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "read-only metrics endpoint refuses mutating methods\n".to_owned(),
            true,
        ),
    };

    let response_head = format!(
        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut bytes = response_head.into_bytes();
    if send_body {
        bytes.extend_from_slice(body.as_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::types::Budget;
    use std::error::Error;
    use std::sync::mpsc::sync_channel;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn rc_94_partial_scrape_cannot_extend_its_virtual_deadline() -> TestResult {
        for jump_ns in [10_000_000_u64, 500_000_000] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let mut client =
                TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
            let (socket, _) = listener.accept()?;
            client.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")?;
            let mut config = LabConfig::new(94);
            config.max_steps = Some(128);
            config.auto_advance_time = false;
            let mut lab = LabRuntime::new(config);
            let root = lab.state.create_root_region(Budget::INFINITE);
            let (tx, rx) = sync_channel(1);
            let (task, _handle) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    if let Some(cx) = Cx::current() {
                        let start = CxTimerBoundary::now_ns(&cx);
                        let outcome = handle_metrics_connection(
                            &cx,
                            &WorkerCancelToken::new(),
                            socket,
                            &MetricsStore::new(),
                            Duration::from_millis(10),
                        )
                        .await;
                        let _ = tx.send((start, outcome));
                    }
                })
                .map_err(|error| format!("create metrics task: {error:?}"))?;
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            assert!(!lab.is_quiescent());
            // Even when the final delimiter is ready at the next poll, expiry wins.
            client.write_all(b"\r\n")?;
            lab.advance_time(jump_ns);
            lab.run_until_quiescent();
            assert!(lab.is_quiescent());
            assert!(lab.check_invariants().is_empty());
            let (start, outcome) = rx.try_recv()?;
            assert_eq!(
                outcome,
                Err(BoundaryError::DeadlineExceeded {
                    deadline_ns: start + 10_000_000,
                    observed_ns: start + jump_ns,
                })
            );
        }
        Ok(())
    }

    #[test]
    fn rc_94_stop_drains_an_idle_or_partial_scrape_before_the_socket_deadline() -> TestResult {
        for partial in [false, true] {
            let mut config = PrometheusMetricsConfig::loopback(0);
            config.socket_timeout = Duration::from_secs(30);
            let mut server = PrometheusMetricsServer::start(config, MetricsStore::new())?;
            let _client = if partial {
                let mut client =
                    TcpStream::connect_timeout(&server.local_addr(), Duration::from_secs(2))?;
                client.set_read_timeout(Some(Duration::from_millis(50)))?;
                client.write_all(b"GET /metrics HTTP/1.1\r\n")?;
                assert!(matches!(
                    client.read(&mut [0; 1]),
                    Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
                ));
                Some(client)
            } else {
                None
            };
            let receipt = server.stop_inner().ok_or("metrics worker missing")?;
            assert_eq!(receipt.active_workers, 0);
            assert_eq!(receipt.panicked_workers, 0);
            assert_eq!(receipt.total_spawned, 1);
            assert_eq!(receipt.completed_workers, 1);
            assert!(receipt.drained_within_timeout && receipt.runtime_quiescent);
            assert!(server.stop_inner().is_none());
        }
        Ok(())
    }
}
