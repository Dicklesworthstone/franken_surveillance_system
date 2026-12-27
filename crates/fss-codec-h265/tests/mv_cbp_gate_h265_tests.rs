#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compressed-domain H.265/HEVC MV/CBF pre-gate safety & throughput verification (`RC-20` / `RC-T09a`).

use std::error::Error;

use fss_codec_h265::mv_cbp_gate::{
    GateDisposition, MAX_ALLOWED_HEARTBEAT_INTERVAL_NS, MvCbpGateConfig, MvCbpPreGate,
};
use fss_codec_h265::{Decoder, DecoderLimits};

const STATIC_60F_H265: &[u8] = include_bytes!("fixtures/mv_gate/static_60f.h265");
const FRAME_INTERVAL_30FPS_NS: u64 = 33_333_333;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[test]
fn h265_static_clip_achieves_80pct_skip_and_mandatory_heartbeat() -> TestResult {
    let mut ref_dec = Decoder::new(DecoderLimits::default())?;
    let mut ref_pics = ref_dec.decode_annex_b(STATIC_60F_H265)?;
    ref_pics.extend(ref_dec.finish()?);
    assert_eq!(ref_pics.len(), 60, "expected 60 frames in static_60f.h265");

    let cfg = MvCbpGateConfig {
        mv_threshold_qpel: 4,
        min_mv_active_blocks: 1,
        min_cbp_active_blocks: 2,
        min_intra_blocks: 1,
        max_heartbeat_interval_ns: 1_000_000_000, // 1.0 s heartbeat over 2.0 s clip
        optical_health_interval_frames: 60,
        roi_padding_px: 16,
    };
    let mut gate = MvCbpPreGate::new(cfg);
    let mut dec = Decoder::new(DecoderLimits::default())?;
    let outputs = dec.decode_annex_b_gated(STATIC_60F_H265, FRAME_INTERVAL_30FPS_NS, &mut gate)?;

    assert_eq!(outputs.len(), 60);
    let witness = gate.coverage_witness();
    assert!(
        witness.mv_skip_ratio_ppm >= 800_000,
        "expected >= 80% skip on static HEVC clip, got {} ppm ({witness:?})",
        witness.mv_skip_ratio_ppm
    );
    assert!(
        witness.heartbeat_forced_frames >= 2,
        "expected >= 2 mandatory full-frame heartbeats, got {}",
        witness.heartbeat_forced_frames
    );
    assert!(
        witness.max_observed_heartbeat_gap_ns <= MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
        "heartbeat gap exceeded 2.0 s safety bound"
    );
    assert!(!witness.certifies_absence_during_skip);

    // 0-LSB parity on every materialized heartbeat picture.
    let mut verified = 0usize;
    for (idx, out) in outputs.iter().enumerate() {
        match &out.telemetry.disposition {
            GateDisposition::SkipStatic => assert!(out.picture.is_none()),
            GateDisposition::RunFullFrameHeartbeat { .. }
            | GateDisposition::RunActiveRoi { .. } => {
                let pic = out
                    .picture
                    .as_ref()
                    .ok_or("heartbeat frame must provide Picture")?;
                assert_eq!(
                    pic.luma(),
                    ref_pics[idx].luma(),
                    "H.265 0-LSB luma mismatch at frame {idx}"
                );
                assert_eq!(
                    pic.cb(),
                    ref_pics[idx].cb(),
                    "H.265 0-LSB Cb mismatch at frame {idx}"
                );
                assert_eq!(
                    pic.cr(),
                    ref_pics[idx].cr(),
                    "H.265 0-LSB Cr mismatch at frame {idx}"
                );
                verified += 1;
            }
        }
    }
    assert!(verified >= 2);
    Ok(())
}
