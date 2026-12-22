#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compressed-domain H.265/HEVC Motion-Vector & Coded-Block-Flag (`MV/CBF`) pre-gate (`OPEN-010`,
//! `RC-20`).
//!
//! Extracts per-16x16 CTU-tile motion-vector magnitudes, `cu_skip_flag`, intra mode, and
//! residual `nonzero` (`CBF`) activity directly from H.265 `PicState::info` before pixel
//! materialization & Stage 3a CNN inference, enforcing a mandatory configurable periodic
//! full-frame heartbeat (`max_heartbeat_interval_ns <= 2_000_000_000`, every IRAP/I-frame, plus
//! optical-health heartbeat) and recording explicit [`MvCbpCoverageWitness`] telemetry.

use crate::Picture;
use crate::ctu::PicState;

/// Hard safety ceiling on the periodic full-frame heartbeat interval (`2.0 s` = `2_000_000_000 ns`).
pub const MAX_ALLOWED_HEARTBEAT_INTERVAL_NS: u64 = 2_000_000_000;

/// Pixel-space active Region-of-Interest bounding box produced from active CTU tiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoiRect {
    /// Left pixel coordinate (inclusive).
    pub x: u32,
    /// Top pixel coordinate (inclusive).
    pub y: u32,
    /// ROI width in pixels (`>= 1`).
    pub width: u32,
    /// ROI height in pixels (`>= 1`).
    pub height: u32,
}

/// Exact reason a mandatory full-frame heartbeat was forced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatReason {
    /// Frame is an IRAP or I-slice keyframe.
    KeyframeIntra,
    /// Time since previous full-frame evaluation reached `max_heartbeat_interval_ns` (`<= 2.0 s`).
    MaxIntervalElapsed,
    /// Periodic optical-health check interval reached.
    OpticalHealthDue,
    /// First frame seen by this gate.
    InitialFrame,
}

/// Per-frame routing decision emitted by [`MvCbpPreGate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GateDisposition {
    /// Mandatory full-frame inference required.
    RunFullFrameHeartbeat {
        /// Exact reason full-frame evaluation was forced.
        reason: HeartbeatReason,
    },
    /// Active motion/residual detected in compressed domain; run Stage 3a on active ROI crops.
    RunActiveRoi {
        /// Merged active pixel-space ROI bounding boxes derived from active CTUs.
        roi_crops: Vec<RoiRect>,
    },
    /// Static frame below MV/CBF thresholds and within heartbeat budget; skip Stage 3a CNN.
    SkipStatic,
}

/// Configuration for [`MvCbpPreGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MvCbpGateConfig {
    /// Minimum quarter-pel motion-vector magnitude to count a 16x16 block as MV-active.
    pub mv_threshold_qpel: i32,
    /// Minimum MV-active 16x16 tiles to trigger `RunActiveRoi`.
    pub min_mv_active_blocks: u32,
    /// Minimum residual-coded (non-zero CBF) 16x16 tiles to trigger `RunActiveRoi`.
    pub min_cbp_active_blocks: u32,
    /// Minimum intra-coded 16x16 tiles inside an inter picture to trigger `RunActiveRoi`.
    pub min_intra_blocks: u32,
    /// Maximum interval between mandatory full-frame heartbeats (clamped to `<= 2.0 s`).
    pub max_heartbeat_interval_ns: u64,
    /// Periodic optical-health full-frame check interval in frames (`>= 1`).
    pub optical_health_interval_frames: u64,
    /// Pixel margin added around active CTU clusters when forming [`RoiRect`]s.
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
    /// Returns a validated copy enforcing `max_heartbeat_interval_ns <= 2.0 s`.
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

/// Raw per-picture compressed-domain MV/CBF extraction summary produced inside H.265 [`crate::Decoder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawMvCbpSummary {
    /// Visible picture width in pixels.
    pub width: u32,
    /// Visible picture height in pixels.
    pub height: u32,
    /// Whether this picture is an IRAP or I-slice frame.
    pub is_keyframe: bool,
    /// Total 16x16 tiles in the coded picture.
    pub total_blocks: u32,
    /// Tiles where every 4x4 block was coded with `cu_skip_flag == 1`.
    pub skip_blocks: u32,
    /// Tiles exceeding `mv_threshold_qpel`.
    pub mv_active_blocks: u32,
    /// Inter tiles with non-zero transform residual (`nonzero == true`).
    pub cbp_active_blocks: u32,
    /// Intra-coded tiles inside an inter picture.
    pub intra_blocks: u32,
    /// Peak quarter-pel MV magnitude across the frame.
    pub max_mv_qpel: i32,
    /// `true` when static frame bypassed pixel materialization and/or in-loop filtering.
    pub pixel_decode_skipped: bool,
    /// Active bounding boxes derived directly from active CTUs.
    pub roi_crops: Vec<RoiRect>,
}

/// Per-frame telemetry emitted by [`MvCbpPreGate::evaluate_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MvCbpFrameTelemetry {
    /// Monotonic frame index evaluated by this gate.
    pub frame_index: u64,
    /// Frame presentation timestamp in nanoseconds.
    pub pts_ns: u64,
    /// Whether this picture was an IRAP/I-slice keyframe.
    pub is_keyframe: bool,
    /// Visible picture width in pixels.
    pub width: u32,
    /// Visible picture height in pixels.
    pub height: u32,
    /// Total 16x16 tiles.
    pub total_blocks: u32,
    /// Fully skipped 16x16 tiles.
    pub skip_blocks: u32,
    /// MV-active tiles.
    pub mv_active_blocks: u32,
    /// CBF/residual-active inter tiles.
    pub cbp_active_blocks: u32,
    /// Intra-coded tiles in an inter frame.
    pub intra_blocks: u32,
    /// Peak quarter-pel MV magnitude.
    pub max_mv_qpel: i32,
    /// Whether pixel materialization / loop filter was bypassed.
    pub pixel_decode_skipped: bool,
    /// Whether mandatory heartbeat forced full-frame evaluation.
    pub heartbeat_forced: bool,
    /// Routing disposition.
    pub disposition: GateDisposition,
    /// Active ROI crops.
    pub roi_crops: Vec<RoiRect>,
}

/// Cumulative coverage witness telemetry bound into `CoverageWitness`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MvCbpCoverageWitness {
    /// Total frames inspected.
    pub total_frames: u64,
    /// Frames where decode filtering/materialization was bypassed.
    pub skipped_decode_frames: u64,
    /// Frames skipped from Stage 3a CNN inference.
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
    /// Skip ratio in parts per million (`0..=1_000_000`).
    pub mv_skip_ratio_ppm: u32,
    /// Always `false`: skipped frames never certify absence.
    pub certifies_absence_during_skip: bool,
}

/// Output of one gated H.265 frame decode.
#[derive(Clone, Debug)]
pub struct MvCbpGatedOutput {
    /// Exact compressed-domain telemetry and disposition.
    pub telemetry: MvCbpFrameTelemetry,
    /// Materialized cropped [`Picture`] when required; `None` on static skip.
    pub picture: Option<Picture>,
}

/// Stateful compressed-domain H.265 MV/CBF pre-gate with mandatory `<= 2.0 s` full-frame heartbeat.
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
    /// Constructs a validated H.265 MV/CBF pre-gate.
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

    /// Validated configuration.
    #[must_use]
    pub const fn config(&self) -> MvCbpGateConfig {
        self.config
    }

    /// Evaluates one frame summary at `pts_ns` and updates coverage telemetry.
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

    /// Snapshots auditable coverage witness telemetry.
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

/// Aggregates H.265 per-4x4 `PicState::info` onto 16x16 tiles, computing exact MV/CBF/skip/intra
/// counts and pixel-space ROI crops.
pub(crate) fn summarize_pic_state(
    state: &PicState,
    visible_width: u32,
    visible_height: u32,
    is_keyframe: bool,
    mv_threshold_qpel: i32,
    roi_padding_px: u32,
) -> RawMvCbpSummary {
    let tiles_w = state.w4.div_ceil(4);
    let tiles_h = state.h4.div_ceil(4);
    let total_blocks = (tiles_w * tiles_h) as u32;
    let mut skip_blocks = 0_u32;
    let mut mv_active_blocks = 0_u32;
    let mut cbp_active_blocks = 0_u32;
    let mut intra_blocks = 0_u32;
    let mut max_mv_qpel = 0_i32;

    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0_u32;
    let mut max_y = 0_u32;

    for ty in 0..tiles_h {
        for tx in 0..tiles_w {
            let mut all_skip = true;
            let mut has_intra = false;
            let mut has_cbf = false;
            let mut tile_mv = 0_i32;
            let y4_end = ((ty + 1) * 4).min(state.h4);
            let x4_end = ((tx + 1) * 4).min(state.w4);
            for y4 in (ty * 4)..y4_end {
                let row = y4 * state.w4;
                for x4 in (tx * 4)..x4_end {
                    let b = &state.info[row + x4];
                    if !b.skip {
                        all_skip = false;
                    }
                    if b.intra {
                        has_intra = true;
                    }
                    if b.nonzero {
                        has_cbf = true;
                    }
                    for list in 0..2 {
                        if b.mv.uses(list) {
                            let mx = i32::from(b.mv.mv[list][0]).abs();
                            let my = i32::from(b.mv.mv[list][1]).abs();
                            tile_mv = tile_mv.max(mx).max(my);
                        }
                    }
                }
            }
            max_mv_qpel = max_mv_qpel.max(tile_mv);
            let mut active = false;
            if all_skip {
                skip_blocks = skip_blocks.saturating_add(1);
            }
            if !is_keyframe && has_intra {
                intra_blocks = intra_blocks.saturating_add(1);
                active = true;
            }
            if !is_keyframe && has_cbf {
                cbp_active_blocks = cbp_active_blocks.saturating_add(1);
                active = true;
            }
            if tile_mv >= mv_threshold_qpel {
                mv_active_blocks = mv_active_blocks.saturating_add(1);
                active = true;
            }
            if active {
                let px0 = (tx as u32).saturating_mul(16);
                let py0 = (ty as u32).saturating_mul(16);
                min_x = min_x.min(px0);
                min_y = min_y.min(py0);
                max_x = max_x.max(px0.saturating_add(16));
                max_y = max_y.max(py0.saturating_add(16));
            }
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

    let all_zero_skip = !is_keyframe
        && total_blocks > 0
        && skip_blocks == total_blocks
        && mv_active_blocks == 0
        && cbp_active_blocks == 0
        && intra_blocks == 0;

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
        pixel_decode_skipped: all_zero_skip,
        roi_crops,
    }
}
