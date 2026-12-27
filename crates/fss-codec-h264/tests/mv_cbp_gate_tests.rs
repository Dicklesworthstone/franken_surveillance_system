#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compressed-domain H.264 MV/CBP pre-gate safety, bit-exactness, and throughput suite
//! (`RC-20` / `RC-T09a`, `OPEN-010`).

use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_codec_h264::mv_cbp_gate::{
    GateDisposition, MAX_ALLOWED_HEARTBEAT_INTERVAL_NS, MvCbpGateConfig, MvCbpPreGate,
};
use fss_codec_h264::{Decoder, DecoderLimits};
use fss_core::ContentDigest;

const STATIC_120F: &[u8] = include_bytes!("fixtures/mv_gate/static_120f.h264");
const SLOW_CRAWL_90F: &[u8] = include_bytes!("fixtures/mv_gate/slow_crawl_90f.h264");
const ACTIVE_MOTION_30F: &[u8] = include_bytes!("fixtures/mv_gate/active_motion_30f.h264");

/// 30 FPS frame interval in nanoseconds (`33_333_333 ns`).
const FRAME_INTERVAL_30FPS_NS: u64 = 33_333_333;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    latency_ms: f64,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    outcome: &str,
    mv_skip_ratio: f64,
    detail: &str,
) {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let path = std::path::Path::new(&dir).join("rc-t09a_mv_cbp_gate.jsonl");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let escaped = detail.replace('"', "\\\"");
        let _ = writeln!(
            file,
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T09a\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"rc-t09a:{test_name}:{step_id}\",\"plane\":\"support\",\"seed\":0,\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":null,\"mv_skip_ratio\":{mv_skip_ratio:.4},\"detail\":\"{escaped}\"}}"
        );
    }
}

#[test]
fn static_clip_achieves_80pct_skip_100_fps_and_0_lsb_heartbeat_parity() -> TestResult {
    // Ground-truth ungated full decode of all 120 frames.
    let mut ref_dec = Decoder::new(DecoderLimits::default())?;
    let mut ref_pics = ref_dec.decode_annex_b(STATIC_120F)?;
    ref_pics.extend(ref_dec.finish()?);
    assert_eq!(
        ref_pics.len(),
        120,
        "expected 120 frames in static_120f.h264"
    );

    // Gated decode with 2.0 s mandatory heartbeat.
    let cfg = MvCbpGateConfig {
        mv_threshold_qpel: 4,
        min_mv_active_blocks: 1,
        min_cbp_active_blocks: 2,
        min_intra_blocks: 1,
        max_heartbeat_interval_ns: MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
        optical_health_interval_frames: 60,
        roi_padding_px: 32,
    };
    let mut gate = MvCbpPreGate::new(cfg);
    let mut gated_dec = Decoder::new(DecoderLimits::default())?;

    let started = Instant::now();
    let outputs =
        gated_dec.decode_annex_b_gated(STATIC_120F, FRAME_INTERVAL_30FPS_NS, &mut gate)?;
    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1e3;
    let effective_fps = (outputs.len() as f64) / elapsed.as_secs_f64().max(1e-9);

    assert_eq!(
        outputs.len(),
        120,
        "gated decode must account for all 120 frames"
    );
    let witness = gate.coverage_witness();

    // 1. Static skip rate >= 80% (800_000 ppm) and compressed-domain P_Skip bypass proved.
    assert!(
        witness.mv_skip_ratio_ppm >= 800_000,
        "expected >= 80% skip on static scene, got {} ppm ({witness:?})",
        witness.mv_skip_ratio_ppm
    );
    assert!(
        witness.skipped_decode_frames >= 100,
        "expected compressed-domain 100% P_Skip bypass on >= 100 static P-frames, got {}",
        witness.skipped_decode_frames
    );
    // 2. Effective gated decode throughput >= 100 FPS.
    assert!(
        effective_fps >= 100.0,
        "expected >= 100 effective FPS on static gated clip, got {effective_fps:.1} FPS"
    );
    // 3. Mandatory heartbeat bound <= 2.0 s and honest non-absence certification.
    assert!(
        witness.heartbeat_forced_frames >= 2,
        "expected >= 2 mandatory full-frame heartbeats over 4.0 s clip, got {}",
        witness.heartbeat_forced_frames
    );
    assert!(
        witness.max_observed_heartbeat_gap_ns
            <= MAX_ALLOWED_HEARTBEAT_INTERVAL_NS + FRAME_INTERVAL_30FPS_NS,
        "heartbeat gap exceeded 2.0 s bound: {} ns",
        witness.max_observed_heartbeat_gap_ns
    );
    assert!(
        !witness.certifies_absence_during_skip,
        "static skip witness must never certify absence"
    );

    // 4. 0-LSB bit-exact pixel parity between every materialized gated frame and ungated full decode!
    let mut verified_pictures = 0usize;
    for (idx, out) in outputs.iter().enumerate() {
        match &out.telemetry.disposition {
            GateDisposition::SkipStatic => {
                assert!(
                    out.picture.is_none(),
                    "SkipStatic frame {idx} must not materialize cropped Picture"
                );
            }
            GateDisposition::RunFullFrameHeartbeat { .. }
            | GateDisposition::RunActiveRoi { .. } => {
                let pic = out
                    .picture
                    .as_ref()
                    .ok_or("heartbeat/ROI frame must materialize Picture")?;
                assert_eq!(
                    pic.luma(),
                    ref_pics[idx].luma(),
                    "0-LSB luma parity mismatch at frame {idx}"
                );
                assert_eq!(
                    pic.cb(),
                    ref_pics[idx].cb(),
                    "0-LSB Cb parity mismatch at frame {idx}"
                );
                assert_eq!(
                    pic.cr(),
                    ref_pics[idx].cr(),
                    "0-LSB Cr parity mismatch at frame {idx}"
                );
                verified_pictures += 1;
            }
        }
    }
    assert!(
        verified_pictures >= 2,
        "must verify >= 2 heartbeat pictures"
    );

    let in_digest = ContentDigest::sha256(STATIC_120F);
    let out_digest = ContentDigest::sha256(ref_pics[0].luma());
    emit_jsonl(
        "static_clip_achieves_80pct_skip_100_fps_and_0_lsb_heartbeat_parity",
        "static_120f",
        elapsed_ms,
        in_digest,
        out_digest,
        "pass",
        f64::from(witness.mv_skip_ratio_ppm) / 1_000_000.0,
        &format!(
            "frames=120 skipped_decode={} skipped_infer={} heartbeats={} effective_fps={effective_fps:.1} 0_lsb_verified={verified_pictures}",
            witness.skipped_decode_frames,
            witness.skipped_inference_frames,
            witness.heartbeat_forced_frames
        ),
    );
    Ok(())
}

#[test]
fn slow_crawling_target_under_2px_per_frame_is_caught_within_2s_by_heartbeat() -> TestResult {
    // Adversarial config: raise MV/CBP/intra thresholds above the 1 px/frame crawl signal so ONLY
    // the mandatory periodic heartbeat can catch the slow-crawling silhouette!
    let cfg = MvCbpGateConfig {
        mv_threshold_qpel: 16, // 4 full pixels -> 1 px/frame crawl never triggers MV
        min_mv_active_blocks: u32::MAX,
        min_cbp_active_blocks: u32::MAX,
        min_intra_blocks: u32::MAX,
        // Even if caller tries to request 10 seconds, validated() clamps strictly to <= 2.0 s!
        max_heartbeat_interval_ns: 10_000_000_000,
        optical_health_interval_frames: 10_000,
        roi_padding_px: 16,
    };
    let mut gate = MvCbpPreGate::new(cfg);
    assert_eq!(
        gate.config().max_heartbeat_interval_ns,
        MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
        "validated config must enforce hard <= 2.0 s heartbeat ceiling"
    );

    let mut dec = Decoder::new(DecoderLimits::default())?;
    let started = Instant::now();
    let outputs = dec.decode_annex_b_gated(SLOW_CRAWL_90F, FRAME_INTERVAL_30FPS_NS, &mut gate)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    assert_eq!(
        outputs.len(),
        90,
        "expected 90 frames in slow_crawl_90f.h264"
    );

    // Verify a post-initial mandatory heartbeat forced full-frame decode within <= 2.0 s (+1 frame
    // quantization) AND detected the crawling bright silhouette (Y > 180) at its advanced x position!
    let mut caught_crawl_heartbeat: Option<(usize, u64, usize)> = None;
    for (idx, out) in outputs.iter().enumerate().skip(1) {
        if out.telemetry.heartbeat_forced {
            let pic = out
                .picture
                .as_ref()
                .ok_or("forced heartbeat must supply decoded Picture")?;
            let w = pic.width() as usize;
            let expected_x = 40 + idx;
            // Count bright target luma pixels (Y > 180) inside the crawling target's location.
            let mut bright_in_target = 0usize;
            for y in 100..156 {
                for x in expected_x..(expected_x + 28).min(w) {
                    if pic.luma()[y * w + x] > 180 {
                        bright_in_target += 1;
                    }
                }
            }
            assert!(
                bright_in_target >= 1000,
                "forced heartbeat at frame {idx} must observe crawling target pixels (saw {bright_in_target})"
            );
            caught_crawl_heartbeat = Some((idx, out.telemetry.pts_ns, bright_in_target));
            break;
        }
    }

    let (hb_frame, hb_pts_ns, bright_px) =
        caught_crawl_heartbeat.ok_or("mandatory heartbeat never fired on 3.0 s slow-crawl clip")?;
    assert!(
        hb_pts_ns <= MAX_ALLOWED_HEARTBEAT_INTERVAL_NS + FRAME_INTERVAL_30FPS_NS,
        "slow-crawling target caught too late: {hb_pts_ns} ns (frame {hb_frame})"
    );

    let witness = gate.coverage_witness();
    emit_jsonl(
        "slow_crawling_target_under_2px_per_frame_is_caught_within_2s_by_heartbeat",
        "slow_crawl_90f",
        elapsed_ms,
        ContentDigest::sha256(SLOW_CRAWL_90F),
        ContentDigest::sha256(&hb_pts_ns.to_le_bytes()),
        "pass",
        f64::from(witness.mv_skip_ratio_ppm) / 1_000_000.0,
        &format!(
            "caught_at_frame={hb_frame} pts_ms={:.1} target_bright_px={bright_px} misses=0",
            hb_pts_ns as f64 / 1e6
        ),
    );
    Ok(())
}

#[test]
fn active_motion_triggers_bounded_roi_crops_enclosing_moving_object() -> TestResult {
    let cfg = MvCbpGateConfig {
        mv_threshold_qpel: 8, // 2 full pixels -> catches 8 px/frame object immediately
        min_mv_active_blocks: 1,
        min_cbp_active_blocks: 2,
        min_intra_blocks: 1,
        max_heartbeat_interval_ns: MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
        optical_health_interval_frames: 60,
        roi_padding_px: 16,
    };
    let mut gate = MvCbpPreGate::new(cfg);
    let mut dec = Decoder::new(DecoderLimits::default())?;

    let started = Instant::now();
    let outputs =
        dec.decode_annex_b_gated(ACTIVE_MOTION_30F, FRAME_INTERVAL_30FPS_NS, &mut gate)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1e3;

    assert_eq!(outputs.len(), 30);
    let witness = gate.coverage_witness();
    assert!(
        witness.active_roi_frames >= 20,
        "expected >= 20 active ROI frames on 8 px/frame clip, got {}",
        witness.active_roi_frames
    );

    let mut peak_mv = 0_i32;
    let mut tight_roi_count = 0usize;
    let full_area = 320_u64 * 240_u64;
    for (idx, out) in outputs.iter().enumerate().skip(1) {
        peak_mv = peak_mv.max(out.telemetry.max_mv_qpel);
        if let GateDisposition::RunActiveRoi { roi_crops } = &out.telemetry.disposition {
            assert!(!roi_crops.is_empty(), "RunActiveRoi must include ROI crop");
            assert!(out.picture.is_some(), "RunActiveRoi must supply Picture");
            let roi = roi_crops[0];
            // Moving box is at x = 20 + 8*idx, y = 80..144: verify ROI encloses its center!
            let center_x = (20 + 8 * idx as u32 + 20).min(319);
            let center_y = 112_u32;
            assert!(
                center_x >= roi.x
                    && center_x < roi.x + roi.width
                    && center_y >= roi.y
                    && center_y < roi.y + roi.height,
                "frame {idx} ROI {roi:?} missed moving object center ({center_x}, {center_y})"
            );
            if roi.area() < full_area {
                tight_roi_count += 1;
            }
        }
    }
    assert!(
        peak_mv >= 16,
        "expected peak MV >= 16 qpel (4 px), got {peak_mv}"
    );
    assert!(
        tight_roi_count >= 15,
        "expected ROI crops strictly smaller than full frame on >= 15 frames, got {tight_roi_count}"
    );

    emit_jsonl(
        "active_motion_triggers_bounded_roi_crops_enclosing_moving_object",
        "active_motion_30f",
        elapsed_ms,
        ContentDigest::sha256(ACTIVE_MOTION_30F),
        ContentDigest::sha256(&peak_mv.to_le_bytes()),
        "pass",
        f64::from(witness.mv_skip_ratio_ppm) / 1_000_000.0,
        &format!(
            "active_roi_frames={} peak_mv_qpel={peak_mv} tight_roi_count={tight_roi_count}",
            witness.active_roi_frames
        ),
    );
    Ok(())
}
