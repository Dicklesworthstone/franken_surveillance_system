#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T05` (`fss-rc-bridge-epic-tzu2o.15`) / `RC-07` (`fss-rc-07-daemon-true-asupersync-ppdmh`):
//! Live `fss_runtime::bocpd_regime` change-point detection verification across all 4 sensor fault
//! regimes:
//! 1. Sudden optical blackout (luma 160 -> 8) detected in `< 5 s` virtual time.
//! 2. Sudden 10x frame cadence drop (`100 ms -> 1,100 ms`) detected in `< 5 s` virtual time.
//! 3. Sudden `±15 s` clock skew jump detected cleanly without non-monotonic errors.
//! 4. Clean `SensorReconnect` and `ClockGap` operational boundaries reset without false alarms,
//!    and raw unmasked pixels are never inspected when `masked_luma == None` (`INV-017`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, SensorId, StreamId};
use fss_daemon::{CameraFrame, SensorRegimeKind, SensorRegimeMonitor, escape_json};
use fss_pack::MediaCodec;
use fss_reference::ingest::model_pool::FramePixelInput;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BASE_NS: i128 = 1_760_000_000_000_000_000;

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

fn synthetic_frame(sid: &SensorId, seq: u64, ts_ns: i128, luma_val: u8) -> TestResult<CameraFrame> {
    let pixels = vec![luma_val; 32 * 32];
    let source_digest = ContentDigest::sha256(&seq.to_le_bytes());
    Ok(CameraFrame {
        sensor_id: sid.clone(),
        stream_generation: 1,
        stream_id: StreamId::parse("stream:bocpd:cam1")?,
        sequence: seq,
        media_pts_ns: ts_ns,
        host_receive_ns: ts_ns,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: MediaCodec::Mjpeg,
        is_keyframe: seq % 2 == 0,
        discontinuity_before: false,
        dimensions: [32, 32],
        encoded_payload: Vec::new(),
        pixels: FramePixelInput::Luma { pixels },
        source_digest,
        zone_id: "entry".to_owned(),
        synthetic_detections: Vec::new(),
    })
}

#[test]
fn rc_t05_bocpd_detects_blackout_cadence_drop_and_clock_skew_under_5s_and_resets_cleanly()
-> TestResult {
    let test_name = "bocpd_live_fault_regimes";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let sid = SensorId::parse("sensor:bocpd:driveway")?;

    // 1. Sudden optical blackout (luma 160 -> 8) detected in < 5 s virtual time.
    {
        let mut mon = SensorRegimeMonitor::new(&sid)?;
        let mut ts = BASE_NS;
        let mut prev = None;
        for seq in 1_u64..=14 {
            ts += 100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 160)?;
            let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
            if !evs.is_empty() {
                return Err(format!("baseline emitted false blackout shift at seq={seq}").into());
            }
            prev = Some(ts);
        }
        let fault_start = ts;
        let mut detected_luma = false;
        for seq in 15_u64..=24 {
            ts += 100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 8)?;
            let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
            prev = Some(ts);
            if let Some(ev) = evs.iter().find(|e| e.kind == SensorRegimeKind::Luminance) {
                if ev.hypothesis.is_event_evidence {
                    return Err(
                        "luminance BOCPD hypothesis must keep is_event_evidence == false".into(),
                    );
                }
                detected_luma = true;
                break;
            }
        }
        let dt_ns = ts - fault_start;
        if !detected_luma || dt_ns > 5_000_000_000 {
            return Err(format!(
                "optical blackout not detected within 5s: detected={detected_luma} dt_ms={}",
                dt_ns / 1_000_000
            )
            .into());
        }
    }

    // 2. Sudden 10x cadence drop (100ms -> 1,100ms) detected in < 5 s virtual time.
    {
        let mut mon = SensorRegimeMonitor::new(&sid)?;
        let mut ts = BASE_NS;
        let mut prev = None;
        for seq in 1_u64..=14 {
            ts += 100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 120)?;
            let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
            if !evs.is_empty() {
                return Err("baseline emitted false cadence shift".into());
            }
            prev = Some(ts);
        }
        let fault_start = ts;
        let mut detected_cad = false;
        for seq in 15_u64..=19 {
            ts += 1_100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 120)?;
            let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, true);
            prev = Some(ts);
            if let Some(ev) = evs.iter().find(|e| e.kind == SensorRegimeKind::Cadence) {
                if ev.hypothesis.is_event_evidence {
                    return Err(
                        "cadence BOCPD hypothesis must keep is_event_evidence == false".into(),
                    );
                }
                detected_cad = true;
                break;
            }
        }
        let dt_ns = ts - fault_start;
        if !detected_cad || dt_ns > 5_000_000_000 {
            return Err(format!(
                "10x cadence drop not detected within 5s: detected={detected_cad} dt_ms={}",
                dt_ns / 1_000_000
            )
            .into());
        }
    }

    // 3. ±15s clock skew (+15s forward & -15s backward) + privacy-refused `masked_luma=None` + reconnect reset.
    {
        let mut mon = SensorRegimeMonitor::new(&sid)?;
        let mut ts = BASE_NS;
        let mut prev = None;
        for seq in 1_u64..=14 {
            ts += 100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 120)?;
            let _ = mon.observe_frame(&frame, None, prev, true); // None => never reads raw pixels!
            prev = Some(ts);
        }
        // Verify luminance monitor was NEVER fed when masked_luma == None (INV-017).
        if mon.last_luminance_hypothesis().is_some() {
            return Err("luminance monitor unexpectedly ran when masked_luma was None".into());
        }
        // Inject +15s skew then -15s skew (sustained skew burst triggers cadence BOCPD without error).
        let mut skew_detected = false;
        for (idx, delta_ns) in [
            15_000_000_000_i128,
            -15_000_000_000_i128,
            15_000_000_000_i128,
        ]
        .iter()
        .enumerate()
        {
            ts += *delta_ns;
            let frame = synthetic_frame(&sid, 20 + idx as u64, ts, 120)?;
            let evs = mon.observe_frame(&frame, None, prev, true);
            prev = Some(ts);
            if evs.iter().any(|e| e.kind == SensorRegimeKind::Cadence) {
                skew_detected = true;
            }
        }
        if !skew_detected {
            return Err("±15s clock skew burst was not detected by cadence BOCPD".into());
        }
        // Operational reconnect + ClockGap reset cleanly with zero false alarms.
        let before = mon.shifts_detected();
        mon.observe_reconnect(ts + 1_000_000_000, ContentDigest::sha256(b"reconnect"));
        ts += 1_000_000_000;
        prev = None;
        for seq in 30_u64..=37 {
            ts += 100_000_000;
            let frame = synthetic_frame(&sid, seq, ts, 120)?;
            let evs = mon.observe_frame(&frame, Some(frame.pixels.as_bytes()), prev, seq != 33);
            if !evs.is_empty() {
                return Err(format!("false alarm after reconnect/ClockGap at seq={seq}").into());
            }
            prev = Some(ts);
        }
        if mon.shifts_detected() != before {
            return Err("shift counter incremented during post-reconnect warmup".into());
        }
    }

    logger.emit(
        test_name,
        "blackout_cadence_clock_skew_and_privacy_mask_boundary",
        "corr:rc-t05:bocpd:1",
        "cognition",
        502,
        started.elapsed().as_millis() as u64,
        0,
        b"blackout+10x-cadence+15s-skew+reconnect",
        b"all-4-regimes-verified",
        "pass",
        None,
        "BOCPD detected optical blackout, 10x cadence drop, and ±15s clock skew in <5s, respected masked_luma=None (INV-017), and reset cleanly on reconnect/ClockGap",
    )?;
    Ok(())
}
