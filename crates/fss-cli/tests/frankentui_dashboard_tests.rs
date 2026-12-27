#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Interactive `frankentui`-style Elm/MVU virtual-terminal cockpit, mid-session daemon IPC
//! disconnect recovery, and loopback auth-gated privacy-masked MJPEG preview stream tests
//! (`RC-11` / `RC-T13` / `IMP-FTUI-COCKPIT-001` / `INV-017`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::dashboard_cockpit::{
    CockpitCameraRow, CockpitConnState, CockpitInput, CockpitSnapshot, CockpitState,
    MJPEG_BOUNDARY, bind_loopback_mjpeg_listener, handle_masked_mjpeg_connection,
};
use fss_cli::escape_json_str;
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb_v1};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::{ContentDigest, SensorId};
use fss_reference::ingest::privacy_mask::enforce::{ColorimetrySpec, SealedRawFrame};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BEAD_ID: &str = "RC-T13";
const CANARY_RGB: [u8; 3] = [255, 0, 255];

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("rc_t13_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":13,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        escape_json_str(BEAD_ID),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.plane),
        rec.latency_ms,
        escape_json_str(rec.input_digest),
        escape_json_str(rec.output_digest),
        escape_json_str(rec.outcome),
        escape_json_str(rec.error_code),
        escape_json_str(rec.detail),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn sample_snapshot(seq: u64) -> CockpitSnapshot {
    CockpitSnapshot {
        site: "site:rc-t13-cockpit".to_owned(),
        commit_sequence: seq,
        epistemic_state: "corroborated".to_owned(),
        cameras: vec![
            CockpitCameraRow {
                camera_id: "sensor:porch-cam".to_owned(),
                state: "streaming".to_owned(),
                fps_in_milli: 15_000,
                optical_health: "healthy".to_owned(),
                bocpd_regime: "nominal".to_owned(),
                active_gaps: 0,
                blind_spot_cut: false,
            },
            CockpitCameraRow {
                camera_id: "sensor:driveway-cam".to_owned(),
                state: "streaming".to_owned(),
                fps_in_milli: 20_000,
                optical_health: "glare".to_owned(),
                bocpd_regime: "regime_shift".to_owned(),
                active_gaps: 1,
                blind_spot_cut: true,
            },
        ],
        alerts: vec!["event:entry:1 corroborated (2 disjoint failure domains)".to_owned()],
        blind_spot_cuts: vec!["cut:sensor:driveway-cam isolates zone:north_gate".to_owned()],
        obligations_open: 0,
        tokens_used: 420,
        tokens_budget: 4_096,
        storage_pct: 18,
    }
}

#[test]
fn rc_t13_frankentui_virtual_terminal_navigation_and_ipc_disconnect_reconnecting() -> TestResult {
    let t0 = Instant::now();
    let mut state = CockpitState::new(
        sample_snapshot(10),
        CockpitConnState::LiveDaemon {
            daemon_instance_id: "daemon:site:rc-t13:77".to_owned(),
            pid: 77,
            uptime_ms: 4_500,
        },
    );

    // 1. Render initial frame into deterministic virtual terminal buffer.
    let vt0 = state.render(120, 24);
    let plain0 = vt0.to_plain_text();
    assert!(plain0.contains("LIVE IPC (daemon:site:rc-t13:77 pid=77)"));
    assert!(plain0.contains("> sensor:porch-cam"));
    assert!(plain0.contains("bocpd=regime_shift"));
    assert!(plain0.contains("[DBSP-CUT]"));
    assert!(plain0.contains("Tokens=420/4096"));
    let full_ansi = vt0.diff_ansi(None);
    assert!(full_ansi.starts_with("\x1b[2J\x1b[H"));

    // 2. Drive keyboard navigation: Down selects camera 1, Tab focuses pane 2, SelectPane(5).
    state.handle_input(CockpitInput::KeyDown);
    assert_eq!(
        state.current_camera().map(|c| c.camera_id.as_str()),
        Some("sensor:driveway-cam")
    );
    state.handle_input(CockpitInput::Tab);
    assert_eq!(state.active_pane, 2);
    state.handle_input(CockpitInput::SelectPane(5));
    assert_eq!(state.active_pane, 5);
    let vt1 = state.render(120, 24);
    let plain1 = vt1.to_plain_text();
    assert!(plain1.contains("> sensor:driveway-cam"));
    assert!(plain1.contains("[*5] DBSP BLIND-SPOT CUTS"));
    let delta_ansi = vt1.diff_ansi(Some(&vt0));
    assert!(!delta_ansi.is_empty());
    assert!(
        delta_ansi.len() < full_ansi.len(),
        "diff ANSI must emit only changed rows"
    );

    // 3. Adversarial mid-session daemon IPC disconnect -> non-blocking Reconnecting state!
    state.handle_input(CockpitInput::IpcDisconnected("uds_eof".to_owned()));
    assert!(matches!(
        state.conn,
        CockpitConnState::Reconnecting { attempts: 1, .. }
    ));
    assert!(!state.quit_requested);
    // Navigation and refresh MUST stay responsive while reconnecting (zero freeze/panic).
    state.handle_input(CockpitInput::Refresh);
    assert!(matches!(
        state.conn,
        CockpitConnState::Reconnecting { attempts: 2, .. }
    ));
    state.handle_input(CockpitInput::KeyUp);
    assert_eq!(
        state.current_camera().map(|c| c.camera_id.as_str()),
        Some("sensor:porch-cam")
    );
    let vt_recon = state.render(120, 24);
    let plain_recon = vt_recon.to_plain_text();
    assert!(plain_recon.contains("RECONNECTING (attempt=2; uds_eof)"));

    // 4. Reconnect + live frame update + Quit.
    state.handle_input(CockpitInput::IpcReconnected {
        daemon_instance_id: "daemon:site:rc-t13:88".to_owned(),
        pid: 88,
        uptime_ms: 120,
    });
    state.handle_input(CockpitInput::FrameUpdate(sample_snapshot(11)));
    let vt_live = state.render(120, 24);
    let plain_live = vt_live.to_plain_text();
    assert!(plain_live.contains("LIVE IPC (daemon:site:rc-t13:88 pid=88)"));
    assert!(plain_live.contains("seq=11"));
    state.handle_input(CockpitInput::Quit);
    assert!(state.quit_requested);

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t13_frankentui_virtual_terminal_navigation_and_ipc_disconnect_reconnecting",
        step_id: "tui_nav_disconnect_reconnect",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(plain0.as_bytes()).to_text(),
        output_digest: &ContentDigest::sha256(plain_live.as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified Elm/MVU virtual terminal key nav, diff ANSI, BOCPD/DBSP panes, non-blocking IPC disconnect reconnecting state, and live recovery",
    })?;
    Ok(())
}

fn make_canary_frame(width: u32, height: u32, mask_rect: [u32; 4]) -> Vec<u8> {
    let [mx, my, mw, mh] = mask_rect;
    let w = width as usize;
    let h = height as usize;
    let mut rgb = vec![0_u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let inside = x >= mx as usize
                && x < (mx + mw) as usize
                && y >= my as usize
                && y < (my + mh) as usize;
            let idx = (y * w + x) * 3;
            if inside {
                rgb[idx..idx + 3].copy_from_slice(&CANARY_RGB);
            } else {
                rgb[idx..idx + 3].copy_from_slice(&[90, 110, 80]);
            }
        }
    }
    rgb
}

#[test]
fn rc_t13_loopback_masked_mjpeg_stream_enforces_auth_and_zeroes_canary_pixels() -> TestResult {
    let t0 = Instant::now();
    let dims = [160_u32, 120_u32];
    let mask_rect = [0_u32, 0_u32, 80_u32, 60_u32];
    let sensor = SensorId::parse("sensor:rc-t13-mjpeg")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), dims, &[mask_rect])?;
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation: 1,
    }));

    let raw_rgb = make_canary_frame(dims[0], dims[1], mask_rect);
    let source_digest = ContentDigest::sha256(&raw_rgb);
    let sealed = SealedRawFrame::from_rgb(
        sensor,
        source_digest,
        1,
        ColorimetrySpec::Bt709Full,
        dims,
        1,
        1_760_000_000_000_000_000,
        raw_rgb,
    )?;
    let masked_view = sealed.seal_through_privacy_mask(&binding, 1)?;

    let (listener, host) = bind_loopback_mjpeg_listener()?;
    let host_srv = host.clone();
    let frame_srv = masked_view.clone();
    let server_thread = thread::spawn(move || -> Result<(u16, u16), String> {
        let c1 = {
            let (mut s1, _) = listener.accept().map_err(|e| e.to_string())?;
            handle_masked_mjpeg_connection(&mut s1, &host_srv, std::slice::from_ref(&frame_srv))
                .map_err(|e| e.to_string())?
        };
        let c2 = {
            let (mut s2, _) = listener.accept().map_err(|e| e.to_string())?;
            handle_masked_mjpeg_connection(&mut s2, &host_srv, std::slice::from_ref(&frame_srv))
                .map_err(|e| e.to_string())?
        };
        Ok((c1, c2))
    });

    // 1. Adversarial unauthenticated request (no X-FSS-Read: 1) -> 403 Forbidden!
    let mut unauth = TcpStream::connect(&host)?;
    unauth.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(
        unauth,
        "GET /api/live/mjpeg/porch-cam HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
    )?;
    let mut unauth_resp = Vec::new();
    unauth.read_to_end(&mut unauth_resp)?;
    let unauth_text = String::from_utf8_lossy(&unauth_resp);
    assert!(
        unauth_text.starts_with("HTTP/1.1 403"),
        "missing X-FSS-Read must return 403: {unauth_text}"
    );

    // 2. Authorized loopback same-origin request -> 200 multipart/x-mixed-replace JPEG!
    let mut auth = TcpStream::connect(&host)?;
    auth.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(
        auth,
        "GET /api/live/mjpeg/porch-cam HTTP/1.1\r\nHost: {host}\r\nX-FSS-Read: 1\r\nSec-Fetch-Site: same-origin\r\n\r\n"
    )?;
    let mut resp_bytes = Vec::new();
    auth.read_to_end(&mut resp_bytes)?;
    let (c1, c2) = server_thread
        .join()
        .map_err(|_| "server thread panicked")?
        .map_err(|e| format!("server error: {e}"))?;
    assert_eq!((c1, c2), (403, 200));

    let resp_head_end = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header terminator")?;
    let resp_head = std::str::from_utf8(&resp_bytes[..resp_head_end])?;
    assert!(resp_head.contains(&format!(
        "multipart/x-mixed-replace; boundary={MJPEG_BOUNDARY}"
    )));
    let body = &resp_bytes[resp_head_end + 4..];

    // Extract JPEG payload from multipart part and decode via pure-Rust RGB JPEG decoder.
    let part_head_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing multipart part header end")?;
    let jpeg_start = part_head_end + 4;
    let jpeg_bytes = &body[jpeg_start..body.len().saturating_sub(2)];
    let jpeg_digest = ContentDigest::sha256(jpeg_bytes);
    let limits = RgbDecodeLimits::default();
    let mut budget = DecodeBudget::new(limits.rgb_work_bound());
    let decoded = decode_rgb_v1(
        jpeg_bytes,
        jpeg_digest.bytes(),
        ComponentInterpretation::YCbCr,
        limits,
        &mut budget,
    )?;
    assert_eq!(decoded.dimensions(), dims);

    let canary_leaks = decoded
        .pixels()
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|px| px[0] > 200 && px[1] < 40 && px[2] > 200)
        .count();
    assert_eq!(
        canary_leaks, 0,
        "INV-017 violated: {canary_leaks} bright magenta canary pixels leaked through MJPEG stream"
    );

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t13_loopback_masked_mjpeg_stream_enforces_auth_and_zeroes_canary_pixels",
        step_id: "masked_mjpeg_stream_zero_leak",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &source_digest.to_text(),
        output_digest: &jpeg_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified 403 refusal without X-FSS-Read, 200 loopback multipart/x-mixed-replace from Arc<MaskedFrameView>, and 0 leaked canary pixels",
    })?;
    Ok(())
}
