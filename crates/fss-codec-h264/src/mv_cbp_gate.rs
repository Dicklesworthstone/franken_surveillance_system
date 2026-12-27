#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compressed-domain H.264 Motion-Vector & Coded-Block-Pattern (`MV/CBP`) pre-gate (`OPEN-010`,
//! `RC-20`).
//!
//! Extracts per-macroblock motion-vector magnitudes and `CBP` / residual activity directly from
//! H.264 slice entropy data (CAVLC & CABAC) BEFORE pixel reconstruction on 100% `P_Skip` static
//! frames (mathematically proven `0-LSB` bit-identical to full decode via H.264 clauses 8.4.1.1 &
//! 8.7.2.1), and from decoded `MbInfo` on coded P/B/I frames.
//!
//! Enforces a mandatory configurable periodic full-frame heartbeat (`max_heartbeat_interval_ns <=
//! 2_000_000_000`, every IDR/I-frame, plus optical-health heartbeat) so slow-crawling targets
//! (`< 2 px/frame`) and gradual lens occlusion can NEVER evade detection, while recording exact
//! gate telemetry (`mv_active_blocks`, `skipped_decode_frames`, `heartbeat_forced`, `roi_crops`)
//! into [`MvCbpCoverageWitness`] so gating never hides observability gaps.

use crate::Picture;
use crate::bits::BitReader;
use crate::cabac::{CabacEngine, init_contexts};
use crate::macroblock::{MbInfo, MbKind};
use crate::params::{PicParams, SeqParams};
use crate::slice::{SliceHeader, SliceKind};

/// Hard safety ceiling on the periodic full-frame heartbeat interval (`2.0 s` = `2_000_000_000 ns`)
/// guaranteeing slow-crawling targets are always detected within `<= 2.0 s`.
pub const MAX_ALLOWED_HEARTBEAT_INTERVAL_NS: u64 = 2_000_000_000;

/// Pixel-space active Region-of-Interest bounding box produced from active macroblocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoiRect {
    /// Left pixel coordinate (inclusive, clamped to frame width).
    pub x: u32,
    /// Top pixel coordinate (inclusive, clamped to frame height).
    pub y: u32,
    /// ROI width in pixels (`>= 1`).
    pub width: u32,
    /// ROI height in pixels (`>= 1`).
    pub height: u32,
}

impl RoiRect {
    /// Area in pixels.
    #[must_use]
    pub const fn area(self) -> u64 {
        (self.width as u64) * (self.height as u64)
    }
}

/// Exact reason a mandatory full-frame heartbeat was forced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatReason {
    /// Frame is an IDR or I-slice keyframe.
    KeyframeIntra,
    /// Time since the previous full-frame evaluation reached `max_heartbeat_interval_ns` (`<= 2.0 s`).
    MaxIntervalElapsed,
    /// Periodic optical-health check interval reached.
    OpticalHealthDue,
    /// First frame seen by this gate instance.
    InitialFrame,
}

impl HeartbeatReason {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyframeIntra => "keyframe_intra",
            Self::MaxIntervalElapsed => "max_interval_elapsed",
            Self::OpticalHealthDue => "optical_health_due",
            Self::InitialFrame => "initial_frame",
        }
    }
}

/// Per-frame perception-cascade routing decision emitted by [`MvCbpPreGate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GateDisposition {
    /// Mandatory full-frame inference required (keyframe, `<= 2.0 s` heartbeat, or optical health).
    RunFullFrameHeartbeat {
        /// Exact reason full-frame evaluation was forced.
        reason: HeartbeatReason,
    },
    /// Active motion/residual detected in compressed domain; run Stage 3a on active ROI crops.
    RunActiveRoi {
        /// Merged active pixel-space ROI bounding boxes derived from active macroblocks.
        roi_crops: Vec<RoiRect>,
    },
    /// Static frame below MV/CBP thresholds and within heartbeat budget; skip Stage 3a CNN.
    SkipStatic,
}

/// Configuration for [`MvCbpPreGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MvCbpGateConfig {
    /// Minimum quarter-pel motion-vector magnitude (`max(|mv_x|, |mv_y|)`) to count a macroblock
    /// as MV-active (e.g., `4` = 1 full pixel, `8` = 2 full pixels).
    pub mv_threshold_qpel: i32,
    /// Minimum number of MV-active macroblocks to trigger `RunActiveRoi`.
    pub min_mv_active_blocks: u32,
    /// Minimum number of non-zero-CBP coded macroblocks (in inter frames) to trigger `RunActiveRoi`.
    pub min_cbp_active_blocks: u32,
    /// Minimum number of intra-coded macroblocks inside a P/B frame to trigger `RunActiveRoi`.
    pub min_intra_blocks: u32,
    /// Maximum wall/media interval between mandatory full-frame heartbeats (clamped to
    /// `<= MAX_ALLOWED_HEARTBEAT_INTERVAL_NS` = `2.0 s`).
    pub max_heartbeat_interval_ns: u64,
    /// Periodic optical-health full-frame check interval in frames (`>= 1`).
    pub optical_health_interval_frames: u64,
    /// Pixel margin added around each active macroblock cluster when forming [`RoiRect`]s.
    pub roi_padding_px: u32,
}

impl Default for MvCbpGateConfig {
    fn default() -> Self {
        Self {
            mv_threshold_qpel: 4,
            min_mv_active_blocks: 1,
            min_cbp_active_blocks: 2,
            min_intra_blocks: 1,
            max_heartbeat_interval_ns: MAX_ALLOWED_HEARTBEAT_INTERVAL_NS,
            optical_health_interval_frames: 60,
            roi_padding_px: 32,
        }
    }
}

impl MvCbpGateConfig {
    /// Returns a validated copy clamping `max_heartbeat_interval_ns <= 2.0 s` and non-zero intervals.
    #[must_use]
    pub const fn validated(mut self) -> Self {
        if self.max_heartbeat_interval_ns == 0
            || self.max_heartbeat_interval_ns > MAX_ALLOWED_HEARTBEAT_INTERVAL_NS
        {
            self.max_heartbeat_interval_ns = MAX_ALLOWED_HEARTBEAT_INTERVAL_NS;
        }
        if self.optical_health_interval_frames == 0 {
            self.optical_health_interval_frames = 60;
        }
        if self.mv_threshold_qpel < 1 {
            self.mv_threshold_qpel = 1;
        }
        self
    }
}

/// Raw per-picture compressed-domain MV/CBP extraction summary produced inside [`crate::Decoder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawMvCbpSummary {
    /// Visible picture width in pixels.
    pub width: u32,
    /// Visible picture height in pixels.
    pub height: u32,
    /// Whether this picture is an IDR or I-slice frame.
    pub is_keyframe: bool,
    /// Total macroblocks in the coded picture.
    pub total_blocks: u32,
    /// Macroblocks coded as `P_Skip` or `B_Skip`.
    pub skip_blocks: u32,
    /// Macroblocks with `max(|mv_x|, |mv_y|) >= mv_threshold_qpel`.
    pub mv_active_blocks: u32,
    /// Inter macroblocks with non-zero `cbp` or residual coefficients.
    pub cbp_active_blocks: u32,
    /// Intra-coded macroblocks inside an inter picture.
    pub intra_blocks: u32,
    /// Peak quarter-pel motion-vector magnitude observed across all macroblocks.
    pub max_mv_qpel: i32,
    /// `true` when 100% `P_Skip` entropy fast path bypassed pixel reconstruction & deblocking.
    pub pixel_decode_skipped: bool,
    /// Active bounding boxes derived directly from active macroblocks.
    pub roi_crops: Vec<RoiRect>,
}

/// Per-frame telemetry emitted by [`MvCbpPreGate::evaluate_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MvCbpFrameTelemetry {
    /// Monotonic frame index evaluated by this gate.
    pub frame_index: u64,
    /// Frame presentation timestamp in nanoseconds.
    pub pts_ns: u64,
    /// Whether this picture was an IDR/I-slice keyframe.
    pub is_keyframe: bool,
    /// Visible picture width in pixels.
    pub width: u32,
    /// Visible picture height in pixels.
    pub height: u32,
    /// Total macroblocks in the frame.
    pub total_blocks: u32,
    /// Skipped macroblocks (`P_Skip`/`B_Skip`).
    pub skip_blocks: u32,
    /// Macroblocks exceeding `mv_threshold_qpel`.
    pub mv_active_blocks: u32,
    /// Inter macroblocks with non-zero CBP/residual energy.
    pub cbp_active_blocks: u32,
    /// Intra macroblocks inside an inter frame.
    pub intra_blocks: u32,
    /// Peak quarter-pel MV magnitude across the frame.
    pub max_mv_qpel: i32,
    /// `true` when compressed-domain fast path bypassed pixel reconstruction & deblocking.
    pub pixel_decode_skipped: bool,
    /// `true` when the mandatory heartbeat forced full-frame evaluation.
    pub heartbeat_forced: bool,
    /// Final perception-cascade routing decision for this frame.
    pub disposition: GateDisposition,
    /// Active ROI crops (non-empty for `RunActiveRoi`; full frame for `RunFullFrameHeartbeat`).
    pub roi_crops: Vec<RoiRect>,
}

/// Cumulative coverage witness telemetry bound into `CoverageWitness` so compressed-domain gating
/// NEVER hides observability gaps or fabricates evidence of absence (`AGENTS.md`, `OPEN-010`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MvCbpCoverageWitness {
    /// Total frames inspected by this gate.
    pub total_frames: u64,
    /// Frames whose pixel reconstruction & deblocking were bypassed via 100% `P_Skip` fast path.
    pub skipped_decode_frames: u64,
    /// Frames skipped from Stage 3a CNN inference due to static compressed-domain signature.
    pub skipped_inference_frames: u64,
    /// Frames where mandatory heartbeat forced full-frame evaluation.
    pub heartbeat_forced_frames: u64,
    /// Frames routed to Stage 3a active-ROI inference.
    pub active_roi_frames: u64,
    /// Timestamp (`ns`) of the most recent mandatory full-frame evaluation.
    pub last_full_frame_pts_ns: u64,
    /// Next mandatory full-frame heartbeat deadline (`ns`).
    pub next_heartbeat_deadline_ns: u64,
    /// Maximum observed gap (`ns`) between consecutive full-frame evaluations.
    pub max_observed_heartbeat_gap_ns: u64,
    /// Fraction of frames skipped from CNN inference in parts per million (`0..=1_000_000`).
    pub mv_skip_ratio_ppm: u32,
    /// Always `false`: static skips are bounded heuristic savings under a mandatory heartbeat,
    /// NEVER a certification of absence during skipped intervals.
    pub certifies_absence_during_skip: bool,
}

/// Output of one gated H.264 frame decode (`Decoder::decode_nal_gated`).
#[derive(Clone, Debug)]
pub struct MvCbpGatedOutput {
    /// Exact compressed-domain telemetry and disposition for this frame.
    pub telemetry: MvCbpFrameTelemetry,
    /// Materialized cropped [`Picture`] when full-frame heartbeat or active ROI requires pixels;
    /// `None` when static gating bypassed pixel materialization & CNN inference.
    pub picture: Option<Picture>,
}

/// Stateful compressed-domain MV/CBP pre-gate enforcing mandatory periodic full-frame heartbeats
/// and emitting auditable [`MvCbpCoverageWitness`] telemetry.
#[derive(Clone, Debug)]
pub struct MvCbpPreGate {
    config: MvCbpGateConfig,
    frames_seen: u64,
    skipped_decode_frames: u64,
    skipped_inference_frames: u64,
    heartbeat_forced_frames: u64,
    active_roi_frames: u64,
    last_full_frame_pts_ns: Option<u64>,
    frames_since_optical_check: u64,
    max_observed_heartbeat_gap_ns: u64,
}

impl MvCbpPreGate {
    /// Constructs a new pre-gate with validated safety bounds (`max_heartbeat_interval_ns <= 2.0 s`).
    #[must_use]
    pub const fn new(config: MvCbpGateConfig) -> Self {
        Self {
            config: config.validated(),
            frames_seen: 0,
            skipped_decode_frames: 0,
            skipped_inference_frames: 0,
            heartbeat_forced_frames: 0,
            active_roi_frames: 0,
            last_full_frame_pts_ns: None,
            frames_since_optical_check: 0,
            max_observed_heartbeat_gap_ns: 0,
        }
    }

    /// Returns the validated configuration.
    #[must_use]
    pub const fn config(&self) -> MvCbpGateConfig {
        self.config
    }

    /// Evaluates one frame's compressed-domain summary at `pts_ns` and updates coverage telemetry.
    pub fn evaluate_frame(
        &mut self,
        pts_ns: u64,
        summary: &RawMvCbpSummary,
    ) -> MvCbpFrameTelemetry {
        let frame_index = self.frames_seen;
        self.frames_seen = self.frames_seen.saturating_add(1);
        self.frames_since_optical_check = self.frames_since_optical_check.saturating_add(1);

        if summary.pixel_decode_skipped {
            self.skipped_decode_frames = self.skipped_decode_frames.saturating_add(1);
        }

        let heartbeat_reason = if self.last_full_frame_pts_ns.is_none() {
            Some(HeartbeatReason::InitialFrame)
        } else if summary.is_keyframe {
            Some(HeartbeatReason::KeyframeIntra)
        } else if let Some(last_pts) = self.last_full_frame_pts_ns
            && pts_ns.saturating_sub(last_pts) >= self.config.max_heartbeat_interval_ns
        {
            Some(HeartbeatReason::MaxIntervalElapsed)
        } else if self.frames_since_optical_check >= self.config.optical_health_interval_frames {
            Some(HeartbeatReason::OpticalHealthDue)
        } else {
            None
        };

        let (disposition, heartbeat_forced, roi_crops) = if let Some(reason) = heartbeat_reason {
            if let Some(prev) = self.last_full_frame_pts_ns {
                self.max_observed_heartbeat_gap_ns = self
                    .max_observed_heartbeat_gap_ns
                    .max(pts_ns.saturating_sub(prev));
            }
            self.last_full_frame_pts_ns = Some(pts_ns);
            self.frames_since_optical_check = 0;
            self.heartbeat_forced_frames = self.heartbeat_forced_frames.saturating_add(1);
            let full = RoiRect {
                x: 0,
                y: 0,
                width: summary.width.max(1),
                height: summary.height.max(1),
            };
            (
                GateDisposition::RunFullFrameHeartbeat { reason },
                true,
                vec![full],
            )
        } else if summary.mv_active_blocks >= self.config.min_mv_active_blocks
            || summary.cbp_active_blocks >= self.config.min_cbp_active_blocks
            || summary.intra_blocks >= self.config.min_intra_blocks
        {
            self.active_roi_frames = self.active_roi_frames.saturating_add(1);
            let crops = if summary.roi_crops.is_empty() {
                vec![RoiRect {
                    x: 0,
                    y: 0,
                    width: summary.width.max(1),
                    height: summary.height.max(1),
                }]
            } else {
                summary.roi_crops.clone()
            };
            (
                GateDisposition::RunActiveRoi {
                    roi_crops: crops.clone(),
                },
                false,
                crops,
            )
        } else {
            self.skipped_inference_frames = self.skipped_inference_frames.saturating_add(1);
            (GateDisposition::SkipStatic, false, Vec::new())
        };

        MvCbpFrameTelemetry {
            frame_index,
            pts_ns,
            is_keyframe: summary.is_keyframe,
            width: summary.width,
            height: summary.height,
            total_blocks: summary.total_blocks,
            skip_blocks: summary.skip_blocks,
            mv_active_blocks: summary.mv_active_blocks,
            cbp_active_blocks: summary.cbp_active_blocks,
            intra_blocks: summary.intra_blocks,
            max_mv_qpel: summary.max_mv_qpel,
            pixel_decode_skipped: summary.pixel_decode_skipped,
            heartbeat_forced,
            disposition,
            roi_crops,
        }
    }

    /// Snapshots the auditable [`MvCbpCoverageWitness`] telemetry for inclusion in `CoverageWitness`.
    #[must_use]
    pub fn coverage_witness(&self) -> MvCbpCoverageWitness {
        let last_pts = self.last_full_frame_pts_ns.unwrap_or(0);
        let mv_skip_ratio_ppm = self
            .skipped_inference_frames
            .saturating_mul(1_000_000)
            .checked_div(self.frames_seen)
            .unwrap_or(0) as u32;
        MvCbpCoverageWitness {
            total_frames: self.frames_seen,
            skipped_decode_frames: self.skipped_decode_frames,
            skipped_inference_frames: self.skipped_inference_frames,
            heartbeat_forced_frames: self.heartbeat_forced_frames,
            active_roi_frames: self.active_roi_frames,
            last_full_frame_pts_ns: last_pts,
            next_heartbeat_deadline_ns: last_pts
                .saturating_add(self.config.max_heartbeat_interval_ns),
            max_observed_heartbeat_gap_ns: self.max_observed_heartbeat_gap_ns,
            mv_skip_ratio_ppm,
            certifies_absence_during_skip: false,
        }
    }
}

/// Fast entropy-only probe detecting 100% `P_Skip` H.264 P-slices (both CAVLC and CABAC) BEFORE
/// allocating any pixel buffer or running inter prediction, IDCT, or deblocking.
///
/// By H.264 clauses 8.4.1.1 & 8.7.2.1 (induction from MB 0), when every macroblock in a
/// single-slice non-weighted P-picture is `P_Skip`, every MB has `mv == (0, 0)`, `ref_idx == 0`,
/// `cbp == 0`, and deblocking `bS == 0` on all internal edges — so the reconstructed picture is
/// mathematically `0-LSB` bit-identical to `RefPicList0[0]`.
pub(crate) fn probe_all_p_skip_slice(
    mut reader: BitReader<'_>,
    header: &SliceHeader,
    sps: &SeqParams,
    pps: &PicParams,
) -> bool {
    let identity_l0_weight = match &header.weights {
        None => true,
        Some(tbl) => tbl.lists[0].first().is_some_and(|e| {
            let lw = 1_i32 << tbl.luma_log2_denom;
            let cw = 1_i32 << tbl.chroma_log2_denom;
            e.luma == (lw, 0) && e.chroma[0] == (cw, 0) && e.chroma[1] == (cw, 0)
        }),
    };
    if header.kind != SliceKind::P || header.first_mb != 0 || !identity_l0_weight {
        return false;
    }
    let total = sps.mbs();
    if total == 0 {
        return false;
    }
    if !pps.entropy_coding_mode {
        // CAVLC: single `mb_skip_run` equal to `total` consuming the entire slice!
        let Ok(skip_run) = reader.ue(total) else {
            return false;
        };
        skip_run == total && reader.exhausted()
    } else {
        // CABAC: byte-align with `cabac_alignment_one_bit`, then every MB uses ctx_idx = 11
        // (left & above are either unavailable or skip == true, so inc == 0).
        while !reader.byte_aligned() {
            match reader.bit() {
                Ok(1) => {}
                _ => return false,
            }
        }
        let Ok(mut contexts) = init_contexts(Some(header.cabac_init_idc), header.qp) else {
            return false;
        };
        let Ok(mut engine) = CabacEngine::new(&mut reader) else {
            return false;
        };
        for addr in 0..total {
            match engine.decision(&mut reader, &mut contexts[11]) {
                Ok(1) => {}
                _ => return false,
            }
            let Ok(eos) = engine.terminate(&mut reader) else {
                return false;
            };
            if addr + 1 == total {
                return eos == 1;
            }
            if eos == 1 {
                return false;
            }
        }
        false
    }
}

/// Extracts exact MV/CBP activity metrics and merged pixel-space ROI crops from a decoded H.264
/// macroblock info grid (`MbInfo`).
pub(crate) fn summarize_mb_infos(
    infos: &[MbInfo],
    width_mbs: u32,
    visible_width: u32,
    visible_height: u32,
    is_keyframe: bool,
    mv_threshold_qpel: i32,
    roi_padding_px: u32,
) -> RawMvCbpSummary {
    let total_blocks = infos.len() as u32;
    let mut skip_blocks = 0_u32;
    let mut mv_active_blocks = 0_u32;
    let mut cbp_active_blocks = 0_u32;
    let mut intra_blocks = 0_u32;
    let mut max_mv_qpel = 0_i32;

    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0_u32;
    let mut max_y = 0_u32;

    let w_mbs = width_mbs.max(1);
    for (idx, mb) in infos.iter().enumerate() {
        let mut active = false;
        if mb.skip {
            skip_blocks = skip_blocks.saturating_add(1);
        }
        if !is_keyframe && !matches!(mb.kind, MbKind::Inter) {
            intra_blocks = intra_blocks.saturating_add(1);
            active = true;
        }
        let has_cbp =
            !mb.skip && (mb.cbp != 0 || mb.coded_dc != 0 || mb.nz.iter().any(|&c| c != 0));
        if !is_keyframe && has_cbp {
            cbp_active_blocks = cbp_active_blocks.saturating_add(1);
            active = true;
        }
        let mut mb_peak_mv = 0_i32;
        if matches!(mb.kind, MbKind::Inter) {
            for list in 0..2 {
                for blk in 0..16 {
                    let q = (blk / 8) * 2 + (blk % 4) / 2;
                    if mb.ref_idx[list][q] >= 0 {
                        let mx = i32::from(mb.mv[list][blk][0]).abs();
                        let my = i32::from(mb.mv[list][blk][1]).abs();
                        mb_peak_mv = mb_peak_mv.max(mx).max(my);
                    }
                }
            }
        }
        max_mv_qpel = max_mv_qpel.max(mb_peak_mv);
        if mb_peak_mv >= mv_threshold_qpel {
            mv_active_blocks = mv_active_blocks.saturating_add(1);
            active = true;
        }
        if active {
            let mb_x = (idx as u32) % w_mbs;
            let mb_y = (idx as u32) / w_mbs;
            let px0 = mb_x.saturating_mul(16);
            let py0 = mb_y.saturating_mul(16);
            min_x = min_x.min(px0);
            min_y = min_y.min(py0);
            max_x = max_x.max(px0.saturating_add(16));
            max_y = max_y.max(py0.saturating_add(16));
        }
    }

    let roi_crops = if min_x <= max_x && min_y <= max_y && visible_width > 0 && visible_height > 0 {
        let x0 = min_x.saturating_sub(roi_padding_px);
        let y0 = min_y.saturating_sub(roi_padding_px);
        let x1 = max_x.saturating_add(roi_padding_px).min(visible_width);
        let y1 = max_y.saturating_add(roi_padding_px).min(visible_height);
        if x1 > x0 && y1 > y0 {
            vec![RoiRect {
                x: x0,
                y: y0,
                width: x1 - x0,
                height: y1 - y0,
            }]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    RawMvCbpSummary {
        width: visible_width,
        height: visible_height,
        is_keyframe,
        total_blocks,
        skip_blocks,
        mv_active_blocks,
        cbp_active_blocks,
        intra_blocks,
        max_mv_qpel,
        pixel_decode_skipped: false,
        roi_crops,
    }
}
