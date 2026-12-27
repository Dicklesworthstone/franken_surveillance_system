#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Interactive Elm/MVU virtual-terminal live operator cockpit (`IMP-FTUI-COCKPIT-001`) and
//! loopback auth-gated privacy-masked MJPEG preview stream fed exclusively from
//! `Arc<MaskedFrameView>` (`RC-11` / `RC-21` / `INV-017`).
//!
//! Semantic plane: `"support"` (strictly read-only operator projection; grants zero effect
//! authority and can never touch unmasked pixels).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_reference::ingest::privacy_mask::enforce::MaskedFrameView;

/// Multipart boundary used by the loopback privacy-masked MJPEG stream.
pub const MJPEG_BOUNDARY: &str = "fss-masked-frame";

/// Deterministic fixed-size terminal cell buffer for diff-rendered TUI and headless testing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VirtualTerminal {
    /// Width in columns.
    pub cols: usize,
    /// Height in rows.
    pub rows: usize,
    /// Row-major grid of ASCII/Unicode scalar characters.
    cells: Vec<char>,
}

impl VirtualTerminal {
    /// Creates a space-filled virtual terminal grid.
    #[must_use]
    pub fn new(cols: usize, rows: usize) -> Self {
        let c = cols.max(20);
        let r = rows.max(8);
        Self {
            cols: c,
            rows: r,
            cells: vec![' '; c.saturating_mul(r)],
        }
    }

    /// Writes a clipped line at zero-based row `row`, starting at column `col`.
    pub fn write_line(&mut self, row: usize, col: usize, text: &str) {
        if row >= self.rows || col >= self.cols {
            return;
        }
        for (x, ch) in (col..self.cols).zip(text.chars()) {
            let safe = if ch.is_control() { ' ' } else { ch };
            self.cells[row * self.cols + x] = safe;
        }
    }

    /// Returns the plain text representation (one trimmed line per row).
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(self.rows * (self.cols + 1));
        for row in 0..self.rows {
            let start = row * self.cols;
            let line: String = self.cells[start..start + self.cols].iter().collect();
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }

    /// Emits minimal ANSI cursor-positioned diff sequences from `previous` to `self`.
    #[must_use]
    pub fn diff_ansi(&self, previous: Option<&Self>) -> String {
        let mut ansi = String::new();
        let full_redraw = previous.is_none_or(|p| p.cols != self.cols || p.rows != self.rows);
        if full_redraw {
            ansi.push_str("\x1b[2J\x1b[H");
        }
        for row in 0..self.rows {
            let start = row * self.cols;
            let cur_row = &self.cells[start..start + self.cols];
            let changed = match previous {
                Some(prev) if !full_redraw => &prev.cells[start..start + self.cols] != cur_row,
                _ => true,
            };
            if changed {
                let _ = write!(ansi, "\x1b[{};1H", row + 1);
                for &ch in cur_row {
                    ansi.push(ch);
                }
            }
        }
        ansi
    }
}

/// Live IPC connection state of the operator cockpit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CockpitConnState {
    /// Connected to `fss-daemon` over local UDS IPC.
    LiveDaemon {
        /// Stable daemon instance ID.
        daemon_instance_id: String,
        /// Daemon OS process ID.
        pid: u32,
        /// Daemon uptime in milliseconds.
        uptime_ms: u64,
    },
    /// Daemon IPC dropped mid-session; cockpit remains responsive & non-blocking while retrying.
    Reconnecting {
        /// Non-blocking reconnect attempt counter.
        attempts: u32,
        /// Redacted last disconnect reason.
        last_error: String,
    },
    /// Daemon offline; serving read-only MVCC fallback snapshot.
    OfflineFallback {
        /// Why fallback mode was entered.
        reason: String,
    },
}

/// One camera row rendered inside the interactive cockpit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CockpitCameraRow {
    /// Canonical sensor identifier.
    pub camera_id: String,
    /// Adapter state (`streaming`, `reconnecting`, `offline`, etc.).
    pub state: String,
    /// Input FPS in milli-fps.
    pub fps_in_milli: u32,
    /// Optical health status (`healthy`, `glare`, `blur`, `occluded`, `unknown`).
    pub optical_health: String,
    /// BOCPD online regime indicator (`nominal`, `regime_shift`, `uncalibrated`).
    pub bocpd_regime: String,
    /// Active coverage gaps count.
    pub active_gaps: u32,
    /// Whether live DBSP cut analysis flags this camera as a single point of blind-spot failure.
    pub blind_spot_cut: bool,
}

/// Immutable snapshot update fed into the Elm/MVU cockpit state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CockpitSnapshot {
    /// Site lineage label.
    pub site: String,
    /// Authority commit sequence.
    pub commit_sequence: u64,
    /// Epistemic state summary.
    pub epistemic_state: String,
    /// Camera mesh rows.
    pub cameras: Vec<CockpitCameraRow>,
    /// Active alert summaries.
    pub alerts: Vec<String>,
    /// Active DBSP blind-spot cut descriptions.
    pub blind_spot_cuts: Vec<String>,
    /// Count of open obligations.
    pub obligations_open: u64,
    /// Consumed session/context tokens.
    pub tokens_used: u64,
    /// Configured token budget ceiling.
    pub tokens_budget: u64,
    /// Storage ring occupancy percentage (`0..=100`).
    pub storage_pct: u8,
}

/// Interactive input event processed by [`CockpitState::handle_input`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CockpitInput {
    /// Select previous camera (`Up` / `k`).
    KeyUp,
    /// Select next camera (`Down` / `j`).
    KeyDown,
    /// Cycle active focused pane `1 -> 2 -> ... -> 6 -> 1`.
    Tab,
    /// Jump directly to pane `1..=6`.
    SelectPane(u8),
    /// Request immediate non-blocking refresh.
    Refresh,
    /// Exit interactive session (`q` / `Ctrl-C`).
    Quit,
    /// Daemon IPC dropped mid-session; transition cleanly to non-blocking `Reconnecting`.
    IpcDisconnected(String),
    /// Daemon IPC recovered.
    IpcReconnected {
        /// Reconnected daemon instance ID.
        daemon_instance_id: String,
        /// Reconnected daemon PID.
        pid: u32,
        /// Reconnected daemon uptime in ms.
        uptime_ms: u64,
    },
    /// New live frame snapshot arrived over IPC or MVCC fallback.
    FrameUpdate(CockpitSnapshot),
}

/// Pure Elm/MVU state machine powering `fss-dashboard --tui` (`IMP-FTUI-COCKPIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CockpitState {
    /// Currently focused pane (`1..=6`).
    pub active_pane: u8,
    /// Currently selected camera row index.
    pub selected_camera: usize,
    /// Live connection status (`LiveDaemon`, `Reconnecting`, `OfflineFallback`).
    pub conn: CockpitConnState,
    /// Latest received cockpit snapshot.
    pub snapshot: CockpitSnapshot,
    /// Whether operator requested exit.
    pub quit_requested: bool,
    /// Count of refreshes processed.
    pub refresh_count: u64,
}

impl CockpitState {
    /// Initializes an interactive cockpit state from an initial snapshot and connection state.
    #[must_use]
    pub const fn new(snapshot: CockpitSnapshot, conn: CockpitConnState) -> Self {
        Self {
            active_pane: 1,
            selected_camera: 0,
            conn,
            snapshot,
            quit_requested: false,
            refresh_count: 0,
        }
    }

    /// Returns the currently selected camera row, if any.
    #[must_use]
    pub fn current_camera(&self) -> Option<&CockpitCameraRow> {
        self.snapshot.cameras.get(self.selected_camera)
    }

    /// Pure total state transition: never panics, never blocks on network/IPC disconnect.
    pub fn handle_input(&mut self, input: CockpitInput) {
        match input {
            CockpitInput::KeyUp => {
                if !self.snapshot.cameras.is_empty() {
                    self.selected_camera = self.selected_camera.saturating_sub(1);
                }
            }
            CockpitInput::KeyDown => {
                if !self.snapshot.cameras.is_empty() {
                    let max_idx = self.snapshot.cameras.len() - 1;
                    self.selected_camera = (self.selected_camera + 1).min(max_idx);
                }
            }
            CockpitInput::Tab => {
                self.active_pane = if self.active_pane >= 6 {
                    1
                } else {
                    self.active_pane + 1
                };
            }
            CockpitInput::SelectPane(p) => {
                if (1..=6).contains(&p) {
                    self.active_pane = p;
                }
            }
            CockpitInput::Refresh => {
                self.refresh_count = self.refresh_count.saturating_add(1);
                if let CockpitConnState::Reconnecting { attempts, .. } = &mut self.conn {
                    *attempts = attempts.saturating_add(1);
                }
            }
            CockpitInput::Quit => {
                self.quit_requested = true;
            }
            CockpitInput::IpcDisconnected(err) => {
                let next_attempts = match &self.conn {
                    CockpitConnState::Reconnecting { attempts, .. } => attempts.saturating_add(1),
                    _ => 1,
                };
                self.conn = CockpitConnState::Reconnecting {
                    attempts: next_attempts,
                    last_error: err,
                };
            }
            CockpitInput::IpcReconnected {
                daemon_instance_id,
                pid,
                uptime_ms,
            } => {
                self.conn = CockpitConnState::LiveDaemon {
                    daemon_instance_id,
                    pid,
                    uptime_ms,
                };
            }
            CockpitInput::FrameUpdate(snap) => {
                let cam_count = snap.cameras.len();
                self.snapshot = snap;
                if cam_count == 0 {
                    self.selected_camera = 0;
                } else if self.selected_camera >= cam_count {
                    self.selected_camera = cam_count - 1;
                }
                self.refresh_count = self.refresh_count.saturating_add(1);
            }
        }
    }

    /// Renders the complete interactive cockpit into a deterministic [`VirtualTerminal`].
    #[must_use]
    pub fn render(&self, cols: usize, rows: usize) -> VirtualTerminal {
        let mut vt = VirtualTerminal::new(cols, rows);
        let status_badge = match &self.conn {
            CockpitConnState::LiveDaemon {
                daemon_instance_id,
                pid,
                ..
            } => format!("LIVE IPC ({daemon_instance_id} pid={pid})"),
            CockpitConnState::Reconnecting {
                attempts,
                last_error,
            } => format!("RECONNECTING (attempt={attempts}; {last_error})"),
            CockpitConnState::OfflineFallback { reason } => {
                format!("OFFLINE MVCC FALLBACK ({reason})")
            }
        };
        vt.write_line(
            0,
            0,
            &format!(
                "FSS COCKPIT [{}] | {} | seq={} | pane={}/6 [Tab/1-6/j/k/r/q]",
                self.snapshot.site, status_badge, self.snapshot.commit_sequence, self.active_pane
            ),
        );
        vt.write_line(
            1,
            0,
            &format!(
                "Epistemic={} | Obligations={} | Tokens={}/{} | Storage={}% | Refreshes={}",
                self.snapshot.epistemic_state,
                self.snapshot.obligations_open,
                self.snapshot.tokens_used,
                self.snapshot.tokens_budget,
                self.snapshot.storage_pct,
                self.refresh_count,
            ),
        );

        let mut row = 3;
        vt.write_line(
            row,
            0,
            if self.active_pane == 1 {
                "[*1] CAMERAS (OPTICAL HEALTH & BOCPD REGIME)"
            } else {
                "[ 1] CAMERAS (OPTICAL HEALTH & BOCPD REGIME)"
            },
        );
        row += 1;
        if self.snapshot.cameras.is_empty() {
            vt.write_line(row, 2, "(no cameras registered)");
            row += 1;
        } else {
            for (idx, cam) in self.snapshot.cameras.iter().enumerate() {
                if row + 4 >= rows {
                    break;
                }
                let marker = if idx == self.selected_camera {
                    ">"
                } else {
                    " "
                };
                let cut = if cam.blind_spot_cut {
                    " [DBSP-CUT]"
                } else {
                    ""
                };
                let fps = format!("{:.1}", f64::from(cam.fps_in_milli) / 1000.0);
                vt.write_line(
                    row,
                    0,
                    &format!(
                        "{marker} {} | {} | {fps}fps | opt={} | bocpd={} | gaps={}{cut}",
                        cam.camera_id,
                        cam.state,
                        cam.optical_health,
                        cam.bocpd_regime,
                        cam.active_gaps
                    ),
                );
                row += 1;
            }
        }

        if row + 2 < rows {
            row += 1;
            vt.write_line(
                row,
                0,
                if self.active_pane == 3 {
                    "[*3] ALERTS & SITUATION FRONTIER"
                } else {
                    "[ 3] ALERTS & SITUATION FRONTIER"
                },
            );
            row += 1;
            if self.snapshot.alerts.is_empty() {
                vt.write_line(row, 2, "(no active alerts)");
                row += 1;
            } else {
                for alert in self.snapshot.alerts.iter().take(3) {
                    if row + 2 >= rows {
                        break;
                    }
                    vt.write_line(row, 2, &format!("! {alert}"));
                    row += 1;
                }
            }
        }

        if row + 2 < rows {
            row += 1;
            vt.write_line(
                row,
                0,
                if self.active_pane == 5 {
                    "[*5] DBSP BLIND-SPOT CUTS & BUDGET METERS"
                } else {
                    "[ 5] DBSP BLIND-SPOT CUTS & BUDGET METERS"
                },
            );
            row += 1;
            if self.snapshot.blind_spot_cuts.is_empty() {
                vt.write_line(row, 2, "(no critical single-point blind-spot cuts)");
            } else {
                for cut in self.snapshot.blind_spot_cuts.iter().take(2) {
                    if row >= rows {
                        break;
                    }
                    vt.write_line(row, 2, &format!("- {cut}"));
                    row += 1;
                }
            }
        }
        vt
    }
}

/// Encodes one privacy-masked JPEG multipart chunk EXCLUSIVELY from `Arc<MaskedFrameView>`
/// (`RC-21` / `INV-017`: unmasked pixels are unrepresentable at compile time!).
pub fn encode_masked_mjpeg_part(
    view: &Arc<MaskedFrameView>,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let [w, h] = view.dimensions();
    let rgb = view.masked_rgb();
    let rgb_digest = view.masked_rgb_digest().bytes();
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    let jpeg = encode_jpeg(
        w,
        h,
        rgb,
        rgb_digest,
        EncodeConfig {
            quality: quality.clamp(30, 95),
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )
    .map_err(|e| format!("masked MJPEG JPEG encode failed: {e}"))?
    .into_bytes();

    let binding = view.mask_binding_digest().to_text();
    let mut part = Vec::with_capacity(jpeg.len() + 192);
    let header = format!(
        "--{MJPEG_BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nX-FSS-Privacy-Mask-Binding: {binding}\r\nX-FSS-Mask-Epoch: {}\r\n\r\n",
        jpeg.len(),
        view.mask_epoch(),
    );
    part.extend_from_slice(header.as_bytes());
    part.extend_from_slice(&jpeg);
    part.extend_from_slice(b"\r\n");
    Ok(part)
}

/// Validates a loopback auth-gated HTTP GET request for `/api/live/mjpeg/<camera_id>`.
/// Refuses missing/wrong `Host`, missing `X-FSS-Read: 1`, or cross-site `Sec-Fetch-Site`.
pub fn validate_mjpeg_http_request<'a>(head: &'a str, expected_host: &str) -> Result<&'a str, u16> {
    if head.len() > 8192 || !head.ends_with("\r\n\r\n") {
        return Err(400);
    }
    let mut lines = head[..head.len() - 4].split("\r\n");
    let first: Vec<&str> = lines.next().ok_or(400_u16)?.split(' ').collect();
    if first.len() != 3 || first[2] != "HTTP/1.1" {
        return Err(400);
    }
    if first[0] != "GET" {
        return Err(405);
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        let (name, val) = line.split_once(':').ok_or(400_u16)?;
        if headers
            .insert(name.trim().to_ascii_lowercase(), val.trim())
            .is_some()
        {
            return Err(400);
        }
    }
    if headers.get("host") != Some(&expected_host) {
        return Err(403);
    }
    if headers.get("x-fss-read") != Some(&"1") {
        return Err(403);
    }
    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| *v != "same-origin")
    {
        return Err(403);
    }
    let path = first[1];
    if !path.starts_with("/api/live/mjpeg/") || path.contains("..") {
        return Err(404);
    }
    Ok(path)
}

/// Handles one loopback HTTP connection serving bounded privacy-masked MJPEG frames strictly from
/// `Arc<MaskedFrameView>` after enforcing `Host`, `X-FSS-Read: 1`, and `Sec-Fetch-Site: same-origin`.
pub fn handle_masked_mjpeg_connection(
    stream: &mut TcpStream,
    expected_host: &str,
    frames: &[Arc<MaskedFrameView>],
) -> io::Result<u16> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut req_buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                req_buf.extend_from_slice(&chunk[..n]);
                if req_buf.len() > 8192 || req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let head = std::str::from_utf8(&req_buf).unwrap_or("");
    match validate_mjpeg_http_request(head, expected_host) {
        Err(code) => {
            let resp = format!(
                "HTTP/1.1 {code} Refused\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nRefused"
            );
            stream.write_all(resp.as_bytes())?;
            stream.flush()?;
            let _ = stream.shutdown(std::net::Shutdown::Write);
            Ok(code)
        }
        Ok(_path) => {
            let mut body = Vec::new();
            for frame in frames {
                let part = encode_masked_mjpeg_part(frame, 85).map_err(io::Error::other)?;
                body.extend_from_slice(&part);
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary={MJPEG_BOUNDARY}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes())?;
            stream.write_all(&body)?;
            stream.flush()?;
            let _ = stream.shutdown(std::net::Shutdown::Write);
            Ok(200)
        }
    }
}

/// Binds a strictly loopback (`127.0.0.1`) ephemeral listener for masked MJPEG preview serving.
pub fn bind_loopback_mjpeg_listener() -> io::Result<(TcpListener, String)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let host = listener.local_addr()?.to_string();
    Ok((listener, host))
}
