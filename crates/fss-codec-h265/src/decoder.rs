//! Streaming decoder: parameter-set store, picture assembly from slice
//! segments, picture order count (clause 8.3.1), reference picture set
//! marking (clause 8.3.2) and the decoded picture buffer's output order.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::ctu::{PicState, SegmentContinuation, SliceDecoder, SliceInputs};
use crate::deblock::{FilterParams, deblock};
use crate::inter::{ColMv, ColPic, RefList};
use crate::mv_cbp_gate::{
    GateDisposition, MvCbpGatedOutput, MvCbpPreGate, RawMvCbpSummary, summarize_pic_state,
};
use crate::nal::{NalHeader, rbsp_from_ebsp, stop_bit_position, tile_entry_boundaries, unit_type};
use crate::params::{
    MAX_DPB, Pps, Sps, parse_pps, parse_pps_v1, parse_sps, parse_sps_main10, parse_vps_id,
};
use crate::picture::{Frame, Picture, PictureMeta};
use crate::residual::Scans;
use crate::sao::apply as apply_sao;
use crate::slice::{SliceHeader, SliceType, parse_slice_header_with_previous};
use crate::tables::transform_matrix;
use crate::{DecodeError, UnsupportedFeature};

/// Owner-narrowable decode budgets. Every limit is checked before the
/// allocation or work it bounds; exceeding one is [`DecodeError::Limit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderLimits {
    /// Maximum coded luma width (before cropping), at most 16,384.
    pub max_width: u32,
    /// Maximum coded luma height (before cropping), at most 16,384.
    pub max_height: u32,
    /// Maximum luma samples per picture, at most 2^28.
    pub max_luma_samples: u64,
    /// Maximum pictures this decoder will ever decode (lifetime work bound).
    pub max_pictures: u64,
    /// Maximum bytes of one NAL unit including its header, at most 16 MiB.
    pub max_nal_bytes: usize,
    /// Maximum slice segments in one picture, at most 65,535.
    pub max_slices_per_picture: u32,
    /// Maximum `sps_max_dec_pic_buffering_minus1 + 1` an SPS may declare,
    /// at most 16.
    pub max_dpb_pictures: u32,
}

impl Default for DecoderLimits {
    fn default() -> Self {
        Self {
            max_width: 4_096,
            max_height: 2_304,
            max_luma_samples: 4_096 * 2_304,
            max_pictures: u64::MAX,
            max_nal_bytes: 8 * 1_024 * 1_024,
            max_slices_per_picture: 1_024,
            max_dpb_pictures: 16,
        }
    }
}

impl DecoderLimits {
    fn validate(&self) -> Result<(), DecodeError> {
        if !(8..=16_384).contains(&self.max_width)
            || !(8..=16_384).contains(&self.max_height)
            || !(64..=(1 << 28)).contains(&self.max_luma_samples)
            || self.max_pictures == 0
            || !(3..=16 * 1_024 * 1_024).contains(&self.max_nal_bytes)
            || !(1..=65_535).contains(&self.max_slices_per_picture)
            || !(1..=16).contains(&self.max_dpb_pictures)
        {
            return Err(DecodeError::Limit);
        }
        Ok(())
    }
}

/// Reference marking of a stored picture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Marking {
    Unused,
    Short,
    Long,
}

/// One picture in the decoded picture buffer.
struct DpbPicture {
    frame: Arc<Frame>,
    /// Per-4x4 motion for temporal motion vector prediction.
    motion: Arc<Vec<ColMv>>,
    poc: i32,
    marking: Marking,
    /// "Needed for output".
    waiting: bool,
    crop: [u32; 4],
    meta: PictureMeta,
    raw_summary: Option<RawMvCbpSummary>,
}

/// Deferred output slot used while compressed-domain H.265 MV/CBF gating is active.
struct GatedPicSlot {
    frame: Arc<Frame>,
    crop: [u32; 4],
    meta: PictureMeta,
    summary: Option<RawMvCbpSummary>,
}

/// A picture whose slice segments are still arriving.
struct Pending {
    sps: Arc<Sps>,
    pps: Arc<Pps>,
    state: PicState,
    poc: i32,
    /// Whether completing this picture updates `Decoder::prev_tid0_poc`.
    updates_prev_tid0_poc: bool,
    /// `NoRaslOutputFlag` derived for this picture (committed on completion for IRAPs).
    no_rasl_output: bool,
    nal: NalHeader,
    output: bool,
    slices: u32,
    /// `PocStCurrBefore` and `PocStCurrAfter` of the picture's RPS.
    st_curr: [Vec<i32>; 2],
    /// Full order counts of `RefPicSetLtCurr` (clause 8.3.2).
    lt_curr: Vec<i32>,
    /// The most recent independent header in this picture; omitted
    /// dependent-segment fields inherit from this logical slice.
    independent_header: SliceHeader,
    /// Validated entropy/QP state of the preceding segment, if the PPS
    /// permits dependent segments. Never shared across pictures.
    continuation: Option<SegmentContinuation>,
}

/// A skipped RASL picture has no decoded surface or CABAC continuation,
/// but its dependent headers still need a bounded, picture-local parent.
struct SkippedPicture {
    sps: Arc<Sps>,
    pps: Arc<Pps>,
    nal: NalHeader,
    independent_header: SliceHeader,
    last_segment_address: u32,
    segments: u32,
}

/// Streaming H.265 decoder (Main profile, 8-bit 4:2:0).
///
/// Feed NAL units (without start codes) with [`Decoder::decode_nal`], or
/// Annex-B bytes with [`Decoder::decode_annex_b`]. Pictures are returned in
/// output (display) order: the decoded picture buffer holds pictures until
/// the stream's reorder depth (`sps_max_num_reorder_pics`) or buffer size
/// (`sps_max_dec_pic_buffering_minus1 + 1`) releases them, and a new coded
/// video sequence drains or discards waiting pictures according to the IRAP header. Call [`Decoder::finish`] at
/// the end of the stream to flush the remaining pictures.
///
/// A rejected NAL discards any partial picture and requires a new IRAP.
/// A CRA that restores random access starts a new coded video sequence:
/// its leading RASL pictures cannot depend on references before the gap.
/// Rejected parameter sets leave previously stored sets untouched.
pub struct Decoder {
    limits: DecoderLimits,
    admit_tiles: bool,
    admit_main10: bool,
    /// Sticky within this decoder lifetime: even an unused tiled PPS is an
    /// input the v1 decoder would refuse, so later receipts must name v2.
    used_tile_generation: bool,
    /// Sticky within this decoder lifetime: even an unused Main10 SPS is an
    /// input the v1/v2 decoders would refuse, so later receipts must name v3-main10.
    used_main10_generation: bool,
    vps: [bool; 16],
    sps: Vec<Option<Arc<Sps>>>,
    pps: Vec<Option<Arc<Pps>>>,
    dpb: Vec<DpbPicture>,
    output: VecDeque<Picture>,
    pending: Option<Pending>,
    /// Slices of a skipped (RASL) picture are ignored until the next
    /// picture starts.
    skipping: Option<SkippedPicture>,
    need_irap: bool,
    /// NoRaslOutputFlag of the most recent IRAP picture.
    irap_no_rasl_output: bool,
    /// Active SPS for the current coded video sequence (H.265 7.4.3.2.1).
    active_sps: Option<Arc<Sps>>,
    /// `PicOrderCntVal` of prevTid0Pic.
    prev_tid0_poc: i32,
    pictures: u64,
    scans: Scans,
    matrix: Box<[[i32; 32]; 32]>,
    mv_gate_mode: bool,
    mv_gate_threshold_qpel: i32,
    mv_gate_roi_padding_px: u32,
    gated_queue: VecDeque<GatedPicSlot>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("limits", &self.limits)
            .field("pictures", &self.pictures)
            .field("buffered", &self.dpb.len())
            .field("queued_output", &self.output.len())
            .field("pending", &self.pending.is_some())
            .field("need_irap", &self.need_irap)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// Creates a decoder with validated limits (8-bit 4:2:0 Main + tiles).
    ///
    /// # Errors
    /// [`DecodeError::Limit`] when a limit is zero or above its ceiling.
    pub fn new(limits: DecoderLimits) -> Result<Self, DecodeError> {
        Self::with_profile(limits, true, false)
    }

    /// Creates a Main10-capable decoder admitting both 8-bit Main and 10-bit Main10 (4:2:0)
    /// profiles with tile support (`RC-23`).
    ///
    /// # Errors
    /// [`DecodeError::Limit`] when a limit is zero or above its ceiling.
    pub fn new_main10(limits: DecoderLimits) -> Result<Self, DecodeError> {
        Self::with_profile(limits, true, true)
    }

    /// Preserves the historical untiled admission profile, including immediate
    /// [`UnsupportedFeature::Tiles`] refusal at the PPS flag. Retained recipes
    /// whose semantics predate tiles must select this constructor explicitly.
    ///
    /// # Errors
    /// [`DecodeError::Limit`] when a limit is zero or above its ceiling.
    pub fn new_v1(limits: DecoderLimits) -> Result<Self, DecodeError> {
        Self::with_profile(limits, false, false)
    }

    fn with_profile(
        limits: DecoderLimits,
        admit_tiles: bool,
        admit_main10: bool,
    ) -> Result<Self, DecodeError> {
        limits.validate()?;
        Ok(Self {
            limits,
            admit_tiles,
            admit_main10,
            used_tile_generation: false,
            used_main10_generation: false,
            vps: [false; 16],
            sps: (0..16).map(|_| None).collect(),
            pps: (0..64).map(|_| None).collect(),
            dpb: Vec::new(),
            output: VecDeque::new(),
            pending: None,
            skipping: None,
            need_irap: true,
            irap_no_rasl_output: true,
            active_sps: None,
            prev_tid0_poc: 0,
            pictures: 0,
            scans: Scans::new(),
            matrix: Box::new(transform_matrix()),
            mv_gate_mode: false,
            mv_gate_threshold_qpel: 4,
            mv_gate_roi_padding_px: 32,
            gated_queue: VecDeque::new(),
        })
    }

    /// Pictures decoded so far (in decode order; some may still be held for
    /// output reordering).
    #[must_use]
    pub const fn pictures_decoded(&self) -> u64 {
        self.pictures
    }

    /// Whether a started picture is still missing coding tree blocks at this NAL boundary.
    /// This observation neither flushes the decoded picture buffer nor consumes output.
    /// Intentionally skipped RASL pictures have no pending decoded surface, so `false` alone
    /// does not certify an access unit's picture count or identify a skipped picture.
    #[must_use]
    pub const fn has_incomplete_picture(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether this decoder lifetime has admitted any tiled PPS (sticky for generation lineage).
    #[must_use]
    pub const fn used_tile_generation(&self) -> bool {
        self.used_tile_generation
    }

    /// Whether this decoder lifetime has admitted any 10-bit Main10 SPS (sticky for generation lineage).
    #[must_use]
    pub const fn used_main10_generation(&self) -> bool {
        self.used_main10_generation
    }

    /// Decodes one NAL unit (two-byte header included, no start code) and
    /// returns the next picture in output order, if one is ready. When a
    /// NAL makes several pictures ready at once, the others are returned by
    /// [`Self::next_output`] or later calls.
    ///
    /// SEI, access unit delimiters, filler data and reserved NAL unit types
    /// are accepted and ignored.
    ///
    /// # Errors
    /// Any [`DecodeError`]; see the type-level error discipline.
    pub fn decode_nal(&mut self, nal: &[u8]) -> Result<Option<Picture>, DecodeError> {
        let result = self.decode_nal_inner(nal);
        if result.is_err() {
            // A rejected header can hide a reference picture even between
            // complete pictures. Do not use pre-gap references to resume.
            self.pending = None;
            self.skipping = None;
            self.need_irap = true;
            self.active_sps = None;
        }
        result
    }

    fn decode_nal_inner(&mut self, nal: &[u8]) -> Result<Option<Picture>, DecodeError> {
        if nal.len() > self.limits.max_nal_bytes {
            return Err(DecodeError::Limit);
        }
        let (header, payload) = NalHeader::split(nal)?;
        if header.layer_id > 0 {
            return Err(DecodeError::Unsupported(UnsupportedFeature::MultiLayer));
        }
        match header.unit_type {
            unit_type::VPS => self.store_vps(payload)?,
            unit_type::SPS => self.store_sps(payload)?,
            unit_type::PPS => self.store_pps(payload)?,
            unit_type::EOS | unit_type::EOB => {
                self.finish_pending()?;
                self.need_irap = true;
                self.active_sps = None;
            }
            0..=9 | 16..=21 => self.decode_slice(header, payload)?,
            _ => {}
        }
        Ok(self.output.pop_front())
    }

    /// The next picture already released for output, if any.
    pub fn next_output(&mut self) -> Option<Picture> {
        self.output.pop_front()
    }

    /// Decodes every NAL unit of an Annex-B byte stream and returns the
    /// pictures released for output, in output order. Pictures still held
    /// for reordering are returned by [`Self::finish`]. Stops at the first
    /// error; pictures released earlier in the same call are then not
    /// returned (feed NAL units individually with [`Self::decode_nal`] to
    /// keep them).
    ///
    /// # Errors
    /// The first [`DecodeError`] encountered.
    pub fn decode_annex_b(&mut self, bytes: &[u8]) -> Result<Vec<Picture>, DecodeError> {
        let mut pictures = Vec::new();
        for nal in annex_b_nal_units(bytes) {
            if let Some(picture) = self.decode_nal(nal)? {
                pictures.push(picture);
            }
            pictures.extend(self.output.drain(..));
        }
        Ok(pictures)
    }

    /// Decodes an Annex-B HEVC byte stream under compressed-domain [`MvCbpPreGate`] control,
    /// extracting per-CTU MV/CBF metrics before pixel materialization and enforcing mandatory
    /// `<= 2.0 s` periodic full-frame heartbeats (`OPEN-010`, `RC-20`).
    pub fn decode_annex_b_gated(
        &mut self,
        bytes: &[u8],
        frame_interval_ns: u64,
        gate: &mut MvCbpPreGate,
    ) -> Result<Vec<MvCbpGatedOutput>, DecodeError> {
        let mut outputs = Vec::new();
        let mut next_pts_ns = 0_u64;
        for nal in annex_b_nal_units(bytes) {
            let cfg = gate.config();
            self.mv_gate_mode = true;
            self.mv_gate_threshold_qpel = cfg.mv_threshold_qpel;
            self.mv_gate_roi_padding_px = cfg.roi_padding_px;
            let res = self.decode_nal_inner(nal);
            self.mv_gate_mode = false;
            if let Err(err) = res {
                self.pending = None;
                self.skipping = None;
                self.need_irap = true;
                self.gated_queue.clear();
                return Err(err);
            }
            while let Some(slot) = self.gated_queue.pop_front() {
                outputs.push(materialize_h265_gated_slot(slot, next_pts_ns, gate)?);
                next_pts_ns = next_pts_ns.saturating_add(frame_interval_ns);
            }
        }
        let cfg = gate.config();
        self.mv_gate_mode = true;
        self.mv_gate_threshold_qpel = cfg.mv_threshold_qpel;
        self.mv_gate_roi_padding_px = cfg.roi_padding_px;
        let incomplete = self.finish_pending().is_err();
        let flush_res = self.flush_output(false);
        self.mv_gate_mode = false;
        flush_res?;
        if incomplete {
            self.need_irap = true;
            self.active_sps = None;
            return Err(DecodeError::IncompletePicture);
        }
        while let Some(slot) = self.gated_queue.pop_front() {
            outputs.push(materialize_h265_gated_slot(slot, next_pts_ns, gate)?);
            next_pts_ns = next_pts_ns.saturating_add(frame_interval_ns);
        }
        Ok(outputs)
    }

    /// Ends the stream: releases every picture still held in the decoded
    /// picture buffer, in output order (together with any already-released
    /// pictures not yet taken).
    ///
    /// # Errors
    /// [`DecodeError::IncompletePicture`] when a picture was missing slice
    /// segments (it is discarded); the flushed pictures then stay available
    /// through [`Self::next_output`].
    pub fn finish(&mut self) -> Result<Vec<Picture>, DecodeError> {
        let incomplete = self.finish_pending().is_err();
        self.flush_output(false)?;
        if incomplete {
            self.need_irap = true;
            self.active_sps = None;
            return Err(DecodeError::IncompletePicture);
        }
        Ok(self.output.drain(..).collect())
    }

    fn store_vps(&mut self, payload: &[u8]) -> Result<(), DecodeError> {
        let rbsp = rbsp_from_ebsp(payload, self.limits.max_nal_bytes)?;
        let id = parse_vps_id(&rbsp)?;
        self.vps[usize::from(id)] = true;
        Ok(())
    }

    fn store_sps(&mut self, payload: &[u8]) -> Result<(), DecodeError> {
        let rbsp = rbsp_from_ebsp(payload, self.limits.max_nal_bytes)?;
        let sps = if self.admit_main10 {
            parse_sps_main10(&rbsp)?
        } else {
            parse_sps(&rbsp)?
        };
        if sps.width > self.limits.max_width
            || sps.height > self.limits.max_height
            || sps.luma_samples() > self.limits.max_luma_samples
            || sps.max_dec_pic_buffering > self.limits.max_dpb_pictures
        {
            return Err(DecodeError::Limit);
        }
        if !self.vps[usize::from(sps.vps_id)] {
            return Err(DecodeError::MissingParameterSet);
        }
        self.used_main10_generation |= sps.bit_depth_luma == 10;
        let id = usize::from(sps.id);
        self.sps[id] = Some(Arc::new(sps));
        Ok(())
    }

    fn store_pps(&mut self, payload: &[u8]) -> Result<(), DecodeError> {
        let rbsp = rbsp_from_ebsp(payload, self.limits.max_nal_bytes)?;
        let pps = if self.admit_tiles {
            parse_pps(&rbsp)?
        } else {
            parse_pps_v1(&rbsp)?
        };
        let id = usize::from(pps.id);
        self.used_tile_generation |= pps.tiles_enabled;
        self.pps[id] = Some(Arc::new(pps));
        Ok(())
    }

    fn lookup(&self, pps_id: u8) -> Option<(&Pps, &Sps)> {
        let pps = self.pps.get(usize::from(pps_id))?.as_deref()?;
        let sps = self.sps.get(usize::from(pps.sps_id))?.as_deref()?;
        Some((pps, sps))
    }

    /// Parameter-set redefinition must not mix newly parsed syntax with
    /// the frozen coding state of a segment's parent picture.
    fn validate_segment_context(
        &self,
        nal: NalHeader,
        expected_nal: NalHeader,
        pps: &Pps,
        sps: &Sps,
    ) -> Result<(), DecodeError> {
        let (active_pps, active_sps) = self
            .lookup(pps.id)
            .ok_or(DecodeError::MissingParameterSet)?;
        // An identical repeated parameter set is harmless. Compare every
        // decode-relevant field rather than Arc allocation identity.
        if nal != expected_nal || active_pps != pps || active_sps != sps {
            return Err(DecodeError::Malformed);
        }
        Ok(())
    }

    fn decode_slice(&mut self, nal: NalHeader, payload: &[u8]) -> Result<(), DecodeError> {
        let rbsp = rbsp_from_ebsp(payload, self.limits.max_nal_bytes)?;
        let stop = stop_bit_position(&rbsp)?;
        let previous = self
            .pending
            .as_ref()
            .map(|picture| &picture.independent_header)
            .or_else(|| {
                self.skipping
                    .as_ref()
                    .map(|picture| &picture.independent_header)
            });
        let header =
            parse_slice_header_with_previous(&rbsp, stop, nal, |id| self.lookup(id), previous)?;
        if !header.first_slice_in_pic {
            let context = self
                .pending
                .as_ref()
                .map(|picture| {
                    (
                        picture.nal,
                        &picture.pps,
                        &picture.sps,
                        &picture.independent_header,
                    )
                })
                .or_else(|| {
                    self.skipping.as_ref().map(|picture| {
                        (
                            picture.nal,
                            &picture.pps,
                            &picture.sps,
                            &picture.independent_header,
                        )
                    })
                });
            if let Some((expected_nal, pps, sps, independent)) = context {
                if !header.same_picture_as(independent) {
                    return Err(DecodeError::Malformed);
                }
                // Check every continuation, even if a changed PPS made
                // the same bytes parse as an independent segment.
                self.validate_segment_context(nal, expected_nal, pps, sps)?;
            }
        }
        if header.first_slice_in_pic {
            self.finish_pending()?;
            if !self.start_picture(nal, &header)? {
                let pps = self.pps[usize::from(header.pps_id)]
                    .as_ref()
                    .ok_or(DecodeError::MissingParameterSet)?;
                let sps = self.sps[usize::from(pps.sps_id)]
                    .as_ref()
                    .ok_or(DecodeError::MissingParameterSet)?;
                self.skipping = Some(SkippedPicture {
                    sps: Arc::clone(sps),
                    pps: Arc::clone(pps),
                    nal,
                    last_segment_address: header.segment_address,
                    independent_header: header,
                    segments: 1,
                });
                return Ok(());
            }
        } else if let Some(skipped) = self.skipping.as_ref() {
            if header.dependent
                && crate::tiles::scan_address(&skipped.pps, &skipped.sps, header.segment_address)?
                    <= crate::tiles::scan_address(
                        &skipped.pps,
                        &skipped.sps,
                        skipped.last_segment_address,
                    )?
            {
                return Err(DecodeError::Malformed);
            }
            let skipped = self
                .skipping
                .as_mut()
                .ok_or(DecodeError::IncompletePicture)?;
            skipped.segments = skipped.segments.checked_add(1).ok_or(DecodeError::Limit)?;
            if skipped.segments > self.limits.max_slices_per_picture {
                return Err(DecodeError::Limit);
            }
            skipped.last_segment_address = header.segment_address;
            if !header.dependent {
                skipped.independent_header = header;
            }
            return Ok(());
        }
        let mut pending = self.pending.take().ok_or(DecodeError::IncompletePicture)?;
        if header.pps_id != pending.pps.id || nal.unit_type != pending.nal.unit_type {
            return Err(DecodeError::Malformed);
        }
        pending.slices = pending.slices.checked_add(1).ok_or(DecodeError::Limit)?;
        if pending.slices > self.limits.max_slices_per_picture {
            return Err(DecodeError::Limit);
        }
        let (sps, pps) = (Arc::clone(&pending.sps), Arc::clone(&pending.pps));
        let refs = self.reference_lists(&header, &pending)?;
        let col = self.collocated(&header, &refs)?;
        let inputs = SliceInputs {
            sps: &sps,
            pps: &pps,
            header: &header,
            scans: &self.scans,
            matrix: &self.matrix,
            poc: pending.poc,
            refs: &refs,
            col: col.as_ref(),
        };
        let continuation = if header.dependent {
            pending.continuation.take()
        } else {
            None
        };
        let entries = tile_entry_boundaries(
            payload,
            header.data_bit_offset / 8,
            &header.tile_entry_offsets,
        )?;
        pending.continuation = SliceDecoder::new(
            &inputs,
            &mut pending.state,
            &rbsp,
            stop + 1,
            entries,
            continuation,
        )?
        .decode()?;
        if !header.dependent {
            pending.independent_header = header;
        }
        if pending.state.complete() {
            self.finish_picture(pending)
        } else {
            self.pending = Some(pending);
            Ok(())
        }
    }

    /// Starts a new picture from its first slice segment header. Returns
    /// `false` when the picture is skipped (RASL pictures of an IRAP
    /// picture that starts a coded video sequence).
    fn start_picture(&mut self, nal: NalHeader, header: &SliceHeader) -> Result<bool, DecodeError> {
        let pps = self
            .pps
            .get(usize::from(header.pps_id))
            .and_then(Clone::clone)
            .ok_or(DecodeError::MissingParameterSet)?;
        let sps = self
            .sps
            .get(usize::from(pps.sps_id))
            .and_then(Clone::clone)
            .ok_or(DecodeError::MissingParameterSet)?;
        pps.validate(&sps)?;
        if self.pictures >= self.limits.max_pictures {
            return Err(DecodeError::Limit);
        }
        let no_rasl_output = if nal.is_irap() {
            nal.is_idr() || nal.is_bla() || self.need_irap
        } else if self.need_irap {
            return Err(DecodeError::MissingReference);
        } else if nal.is_rasl() && self.irap_no_rasl_output {
            return Ok(false);
        } else {
            self.irap_no_rasl_output
        };
        let starts_cvs = nal.is_irap() && no_rasl_output;
        if !starts_cvs
            && let Some(active) = &self.active_sps
            && active.as_ref() != sps.as_ref()
        {
            // H.265 7.4.3.2.1: the active SPS may only change at the start of a new CVS.
            return Err(DecodeError::Malformed);
        }
        let (poc, updates_prev_tid0_poc) =
            self.picture_order_count(nal, header, &sps, no_rasl_output)?;
        let mut st_curr = [Vec::new(), Vec::new()];
        if let Some(rps) = &header.st_rps {
            for (delta, used) in rps.delta_s0.iter().zip(&rps.used_s0) {
                if *used {
                    st_curr[0].push(poc.checked_add(*delta).ok_or(DecodeError::Malformed)?);
                }
            }
            for (delta, used) in rps.delta_s1.iter().zip(&rps.used_s1) {
                if *used {
                    st_curr[1].push(poc.checked_add(*delta).ok_or(DecodeError::Malformed)?);
                }
            }
        }
        let state = PicState::new(&sps, &pps)?;
        // A new coded video sequence releases (or, with
        // no_output_of_prior_pics_flag, discards) every earlier picture.
        if starts_cvs {
            self.flush_output(header.no_output_of_prior_pics)?;
        }
        let lt_curr = self.mark_references(header, poc, &sps, starts_cvs)?;
        if starts_cvs || self.active_sps.is_none() {
            self.active_sps = Some(Arc::clone(&sps));
        }
        self.pending = Some(Pending {
            sps,
            pps,
            state,
            poc,
            updates_prev_tid0_poc,
            no_rasl_output,
            nal,
            output: header.pic_output,
            slices: 0,
            st_curr,
            lt_curr,
            independent_header: header.clone(),
            continuation: None,
        });
        Ok(true)
    }

    /// The short-term (or long-term) reference picture with order count `poc`.
    fn reference(
        &self,
        poc: i32,
        long_term: bool,
    ) -> Result<(Arc<Frame>, Arc<Vec<ColMv>>), DecodeError> {
        let marking = if long_term {
            Marking::Long
        } else {
            Marking::Short
        };
        self.dpb
            .iter()
            .find(|p| p.marking == marking && p.poc == poc)
            .map(|p| (Arc::clone(&p.frame), Arc::clone(&p.motion)))
            .ok_or(DecodeError::MissingReference)
    }

    /// Reference picture list construction (clause 8.3.4), including
    /// `ref_pic_lists_modification()`.
    fn reference_lists(
        &self,
        header: &SliceHeader,
        pending: &Pending,
    ) -> Result<[RefList; 2], DecodeError> {
        let mut lists = [RefList::default(), RefList::default()];
        if header.slice_type == SliceType::I {
            return Ok(lists);
        }
        let [before, after] = &pending.st_curr;
        let long = &pending.lt_curr;
        let total = before.len() + after.len() + long.len();
        if total == 0 {
            return Err(DecodeError::MissingReference);
        }
        for (list, out) in lists.iter_mut().enumerate() {
            let count = header.num_ref_idx[list] as usize;
            if count == 0 {
                continue;
            }
            // RefPicListTemp (clause 8.3.4): the short-term sets in list order, then the
            // long-term set, repeated until NumRpsCurrTempList entries.
            let short = |poc: &i32| (*poc, false);
            let order: Vec<(i32, bool)> = if list == 0 {
                before.iter().chain(after).map(short).collect()
            } else {
                after.iter().chain(before).map(short).collect()
            };
            let order: Vec<(i32, bool)> = order
                .into_iter()
                .chain(long.iter().map(|poc| (*poc, true)))
                .collect();
            let temp_len = count.max(total);
            let temp: Vec<(i32, bool)> = order.iter().copied().cycle().take(temp_len).collect();
            for i in 0..count {
                let idx = match &header.list_entry[list] {
                    Some(entries) => *entries.get(i).ok_or(DecodeError::Malformed)? as usize,
                    None => i,
                };
                let (poc, long_term) = *temp.get(idx).ok_or(DecodeError::Malformed)?;
                let (frame, _) = self.reference(poc, long_term)?;
                out.pocs.push(poc);
                out.long_term.push(long_term);
                out.frames.push(frame);
            }
        }
        Ok(lists)
    }

    /// The collocated picture of a slice with temporal MV prediction.
    fn collocated(
        &self,
        header: &SliceHeader,
        refs: &[RefList; 2],
    ) -> Result<Option<ColPic>, DecodeError> {
        if !header.temporal_mvp || header.slice_type == SliceType::I {
            return Ok(None);
        }
        let list = if header.slice_type == SliceType::B && !header.collocated_from_l0 {
            1
        } else {
            0
        };
        let index = header.collocated_ref_idx as usize;
        let poc = *refs[list].pocs.get(index).ok_or(DecodeError::Malformed)?;
        let long_term = *refs[list]
            .long_term
            .get(index)
            .ok_or(DecodeError::Malformed)?;
        let (_, motion) = self.reference(poc, long_term)?;
        Ok(Some(ColPic { poc, motion }))
    }

    /// Clause 8.3.1 (pure: caller commits `prev_tid0_poc` on picture completion).
    fn picture_order_count(
        &self,
        nal: NalHeader,
        header: &SliceHeader,
        sps: &Sps,
        no_rasl_output: bool,
    ) -> Result<(i32, bool), DecodeError> {
        let max_lsb = 1i64 << sps.log2_max_poc_lsb;
        let lsb = i64::from(header.poc_lsb);
        let msb = if nal.is_irap() && no_rasl_output {
            0i64
        } else {
            let prev = i64::from(self.prev_tid0_poc);
            let prev_lsb = prev.rem_euclid(max_lsb);
            let prev_msb = prev - prev_lsb;
            if lsb < prev_lsb && prev_lsb - lsb >= max_lsb / 2 {
                prev_msb
                    .checked_add(max_lsb)
                    .ok_or(DecodeError::Malformed)?
            } else if lsb > prev_lsb && lsb - prev_lsb > max_lsb / 2 {
                prev_msb
                    .checked_sub(max_lsb)
                    .ok_or(DecodeError::Malformed)?
            } else {
                prev_msb
            }
        };
        let poc = msb
            .checked_add(lsb)
            .and_then(|v| i32::try_from(v).ok())
            .ok_or(DecodeError::Malformed)?;
        let radl_or_rasl = (6..=9).contains(&nal.unit_type);
        let updates_prev_tid0_poc =
            nal.temporal_id == 0 && !radl_or_rasl && !nal.is_sub_layer_non_reference();
        Ok((poc, updates_prev_tid0_poc))
    }

    /// Reference picture set marking (clause 8.3.2). The long-term sets are
    /// derived first from any reference picture (matching the order count
    /// LSBs, or the full order count when its MSB cycle is signalled) and
    /// marked long-term; then pictures named by the short-term sets stay
    /// short-term; every other reference becomes unused. Returns the full
    /// order counts of `RefPicSetLtCurr` in signalled order.
    fn mark_references(
        &mut self,
        header: &SliceHeader,
        poc: i32,
        sps: &Sps,
        starts_cvs: bool,
    ) -> Result<Vec<i32>, DecodeError> {
        if starts_cvs {
            for picture in &mut self.dpb {
                picture.marking = Marking::Unused;
            }
        }
        let max_lsb = 1i64 << sps.log2_max_poc_lsb;
        let mut long_term: Vec<usize> = Vec::new();
        let mut lt_curr = Vec::new();
        for entry in &header.long_term {
            let target = match entry.msb_cycle {
                Some(cycle) => {
                    let full = i64::from(poc)
                        - i64::from(cycle) * max_lsb
                        - i64::from(poc).rem_euclid(max_lsb)
                        + i64::from(entry.poc_lsb);
                    Some(i32::try_from(full).map_err(|_| DecodeError::Malformed)?)
                }
                None => None,
            };
            let mut found = None;
            for (index, picture) in self.dpb.iter().enumerate() {
                if picture.marking == Marking::Unused {
                    continue;
                }
                let matches = match target {
                    Some(full) => picture.poc == full,
                    None => i64::from(picture.poc).rem_euclid(max_lsb) == i64::from(entry.poc_lsb),
                };
                if matches {
                    if found.is_some() {
                        return Err(DecodeError::Malformed);
                    }
                    found = Some(index);
                }
            }
            match found {
                Some(index) => {
                    long_term.push(index);
                    if entry.used {
                        lt_curr.push(self.dpb[index].poc);
                    }
                }
                // A missing picture of RefPicSetLtCurr is a missing reference; a missing
                // RefPicSetLtFoll picture is not needed by this picture.
                None if entry.used => return Err(DecodeError::MissingReference),
                None => {}
            }
        }
        for &index in &long_term {
            self.dpb[index].marking = Marking::Long;
        }
        let mut keep: Vec<i32> = Vec::new();
        if let Some(rps) = &header.st_rps {
            for delta in rps.delta_s0.iter().chain(&rps.delta_s1) {
                keep.push(poc.checked_add(*delta).ok_or(DecodeError::Malformed)?);
            }
        }
        for (index, picture) in self.dpb.iter_mut().enumerate() {
            let stays = match picture.marking {
                Marking::Short => keep.contains(&picture.poc),
                Marking::Long => long_term.contains(&index),
                Marking::Unused => false,
            };
            if !stays {
                picture.marking = Marking::Unused;
            }
        }
        self.dpb
            .retain(|picture| picture.waiting || picture.marking != Marking::Unused);
        let capacity = (sps.max_dec_pic_buffering as usize)
            .min(self.limits.max_dpb_pictures as usize)
            .min(MAX_DPB);
        while self.dpb.len() >= capacity && self.dpb.iter().any(|p| p.waiting) {
            self.bump()?;
        }
        if self.dpb.len() >= capacity {
            return Err(DecodeError::Limit);
        }
        Ok(lt_curr)
    }

    /// Completes the pending picture if its slices are all present.
    fn finish_pending(&mut self) -> Result<(), DecodeError> {
        self.skipping = None;
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        if !pending.state.complete() {
            self.need_irap = true;
            self.active_sps = None;
            return Err(DecodeError::IncompletePicture);
        }
        self.finish_picture(pending)
    }

    fn finish_picture(&mut self, mut pending: Pending) -> Result<(), DecodeError> {
        if pending.nal.is_irap() {
            self.irap_no_rasl_output = pending.no_rasl_output;
            self.need_irap = false;
        }
        if pending.updates_prev_tid0_poc {
            self.prev_tid0_poc = pending.poc;
        }
        // In-loop filters (clause 8.7): deblocking, then SAO on the
        // deblocked picture; the filtered picture is both the output and
        // the reference.
        let state = &mut pending.state;
        if state.slice_filters.iter().any(|f| !f.deblocking_disabled) {
            let params = FilterParams {
                cb_qp_offset: pending.pps.cb_qp_offset,
                cr_qp_offset: pending.pps.cr_qp_offset,
            };
            let slices = state.slice_filters.clone();
            deblock(state, &slices, params);
        }
        if pending.sps.sao_enabled {
            let sao = std::mem::take(&mut state.sao);
            let slices = state.slice_filters.clone();
            let ctb_width = pending.sps.ctb_width() as usize;
            apply_sao(state, &sao, pending.sps.ctb_log2, ctb_width, &slices);
        }
        let meta = PictureMeta {
            poc: pending.poc,
            nal_type: pending.nal.unit_type,
            decode_index: self.pictures,
            uses_tiles: self.used_tile_generation,
            video_signal: pending.sps.video_signal,
        };
        self.pictures += 1;
        let raw_summary = if self.mv_gate_mode {
            let vis_w = pending
                .sps
                .width
                .saturating_sub(pending.sps.crop[0].saturating_add(pending.sps.crop[1]));
            let vis_h = pending
                .sps
                .height
                .saturating_sub(pending.sps.crop[2].saturating_add(pending.sps.crop[3]));
            let is_key = pending.nal.is_irap()
                || matches!(pending.independent_header.slice_type, SliceType::I);
            Some(summarize_pic_state(
                &pending.state,
                vis_w,
                vis_h,
                is_key,
                self.mv_gate_threshold_qpel,
                self.mv_gate_roi_padding_px,
            ))
        } else {
            None
        };
        let motion = Arc::new(pending.state.col_motion());
        self.dpb.push(DpbPicture {
            motion,
            frame: Arc::new(pending.state.frame),
            poc: pending.poc,
            marking: Marking::Short,
            waiting: pending.output,
            crop: pending.sps.crop,
            meta,
            raw_summary,
        });
        // Output ("bumping") as the oracle's decoder does it: while more
        // pictures wait than the reorder depth allows, or the buffer holds
        // more pictures than sps_max_dec_pic_buffering, release the one with
        // the smallest picture order count.
        let reorder = pending.sps.max_num_reorder as usize;
        let capacity = (pending.sps.max_dec_pic_buffering as usize)
            .min(self.limits.max_dpb_pictures as usize)
            .min(MAX_DPB);
        loop {
            let waiting = self.dpb.iter().filter(|p| p.waiting).count();
            if waiting == 0 || (waiting <= reorder && self.dpb.len() <= capacity) {
                break;
            }
            self.bump()?;
        }
        Ok(())
    }

    /// Outputs the waiting picture with the smallest picture order count.
    fn bump(&mut self) -> Result<(), DecodeError> {
        let Some(index) = self
            .dpb
            .iter()
            .enumerate()
            .filter(|(_, p)| p.waiting)
            .min_by_key(|(_, p)| p.poc)
            .map(|(i, _)| i)
        else {
            return Ok(());
        };
        let picture = &mut self.dpb[index];
        picture.waiting = false;
        if self.mv_gate_mode {
            self.gated_queue.push_back(GatedPicSlot {
                frame: Arc::clone(&picture.frame),
                crop: picture.crop,
                meta: picture.meta,
                summary: picture.raw_summary.clone(),
            });
        } else {
            let out = Picture::from_frame(&picture.frame, picture.crop, picture.meta)?;
            self.output.push_back(out);
        }
        if picture.marking == Marking::Unused {
            self.dpb.remove(index);
        }
        Ok(())
    }

    /// Releases (or discards) every waiting picture.
    fn flush_output(&mut self, discard: bool) -> Result<(), DecodeError> {
        if discard {
            for picture in &mut self.dpb {
                picture.waiting = false;
            }
        }
        while self.dpb.iter().any(|p| p.waiting) {
            self.bump()?;
        }
        self.dpb
            .retain(|picture| picture.marking != Marking::Unused);
        Ok(())
    }
}

fn materialize_h265_gated_slot(
    slot: GatedPicSlot,
    pts_ns: u64,
    gate: &mut MvCbpPreGate,
) -> Result<MvCbpGatedOutput, DecodeError> {
    let vis_w = (slot.frame.width as u32)
        .saturating_sub(slot.crop[0].saturating_add(slot.crop[1]));
    let vis_h = (slot.frame.height as u32)
        .saturating_sub(slot.crop[2].saturating_add(slot.crop[3]));
    let summary = slot.summary.unwrap_or(RawMvCbpSummary {
        width: vis_w,
        height: vis_h,
        is_keyframe: false,
        total_blocks: 0,
        skip_blocks: 0,
        mv_active_blocks: 0,
        cbp_active_blocks: 0,
        intra_blocks: 0,
        max_mv_qpel: 0,
        pixel_decode_skipped: false,
        roi_crops: Vec::new(),
    });
    let telemetry = gate.evaluate_frame(pts_ns, &summary);
    let picture = match &telemetry.disposition {
        GateDisposition::SkipStatic => None,
        GateDisposition::RunFullFrameHeartbeat { .. } | GateDisposition::RunActiveRoi { .. } => {
            Some(Picture::from_frame(&slot.frame, slot.crop, slot.meta)?)
        }
    };
    Ok(MvCbpGatedOutput { telemetry, picture })
}

/// Splits an Annex-B byte stream on `00 00 01` start codes, dropping the
/// leading/trailing zero bytes around each NAL unit.
#[must_use]
pub fn annex_b_nal_units(bytes: &[u8]) -> AnnexBUnits<'_> {
    AnnexBUnits {
        bytes,
        position: find_start(bytes, 0),
    }
}

fn find_start(bytes: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 3 <= bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1 {
            return Some(i + 3);
        }
        i += 1;
    }
    None
}

/// Iterator over the NAL units of an Annex-B byte stream.
#[derive(Debug)]
pub struct AnnexBUnits<'a> {
    bytes: &'a [u8],
    position: Option<usize>,
}

impl<'a> Iterator for AnnexBUnits<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let start = self.position?;
            let next = find_start(self.bytes, start);
            let mut end = next.map_or(self.bytes.len(), |n| n - 3);
            self.position = next;
            while end > start && self.bytes[end - 1] == 0 {
                end -= 1;
            }
            if end > start {
                return Some(&self.bytes[start..end]);
            }
        }
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    const OPENGOP_STREAM: &[u8] = include_bytes!("../tests/fixtures/decode/b_qcif_opengop.h265");

    #[test]
    fn pre_irap_rasl_and_post_eos_non_irap_fail_closed_with_missing_reference()
    -> Result<(), DecodeError> {
        let nals: Vec<&[u8]> = annex_b_nal_units(OPENGOP_STREAM).collect();
        let mut decoder = Decoder::new(DecoderLimits::default())?;
        // Feed parameter sets only (VPS, SPS, PPS).
        for nal in &nals {
            let (hdr, _) = NalHeader::split(nal)?;
            if matches!(
                hdr.unit_type,
                unit_type::VPS | unit_type::SPS | unit_type::PPS
            ) {
                assert!(decoder.decode_nal(nal)?.is_none());
            }
        }
        // Find a RASL NAL, a TRAIL NAL, and the opening IDR NAL from the same open-GOP stream.
        let rasl = nals
            .iter()
            .copied()
            .find(|n| NalHeader::split(n).is_ok_and(|(h, _)| h.is_rasl()))
            .ok_or(DecodeError::Malformed)?;
        let trail = nals
            .iter()
            .copied()
            .find(|n| NalHeader::split(n).is_ok_and(|(h, _)| h.unit_type <= 1))
            .ok_or(DecodeError::Malformed)?;
        let idr = nals
            .iter()
            .copied()
            .find(|n| NalHeader::split(n).is_ok_and(|(h, _)| h.is_idr()))
            .ok_or(DecodeError::Malformed)?;

        // Before any IRAP picture, a RASL must NOT be silently skipped.
        assert_eq!(
            decoder.decode_nal(rasl).err(),
            Some(DecodeError::MissingReference)
        );

        // Decode the stream's IDR, emit EOS, then verify both TRAIL and RASL before the next IRAP fail.
        let _ = decoder.decode_nal(idr)?;
        assert!(
            decoder
                .decode_nal(&[unit_type::EOS << 1, 1, 0x80])?
                .is_none()
        );
        assert_eq!(
            decoder.decode_nal(trail).err(),
            Some(DecodeError::MissingReference)
        );
        assert_eq!(
            decoder.decode_nal(rasl).err(),
            Some(DecodeError::MissingReference)
        );
        Ok(())
    }

    #[test]
    fn post_error_cra_starts_new_cvs_and_skips_unreferenceable_rasl() -> Result<(), DecodeError> {
        let nals: Vec<&[u8]> = annex_b_nal_units(OPENGOP_STREAM).collect();
        let mut decoder = Decoder::new(DecoderLimits::default())?;
        let cra_pos = nals
            .iter()
            .position(|n| NalHeader::split(n).is_ok_and(|(h, _)| h.unit_type == unit_type::CRA_NUT))
            .ok_or(DecodeError::Malformed)?;

        // Decode the first IDR cleanly (so need_irap becomes false), then inject an error.
        for nal in &nals[..cra_pos] {
            let (hdr, _) = NalHeader::split(nal)?;
            if matches!(
                hdr.unit_type,
                unit_type::VPS
                    | unit_type::SPS
                    | unit_type::PPS
                    | unit_type::IDR_W_RADL
                    | unit_type::IDR_N_LP
            ) {
                let _ = decoder.decode_nal(nal)?;
            }
        }
        // Corrupt VCL NAL forces need_irap = true without an intervening EOS.
        let _ = decoder.decode_nal(&[unit_type::TRAIL_N << 1, 1, 0x00]);
        assert!(decoder.need_irap);

        // Now feed from the mid-stream CRA onward: it must start a new CVS (no_rasl_output = true)
        // and skip its unreferenceable RASL pictures cleanly rather than failing with MissingReference.
        let mut out = Vec::new();
        for nal in &nals[cra_pos..] {
            if let Some(pic) = decoder.decode_nal(nal)? {
                out.push(pic);
            }
            out.extend(std::iter::from_fn(|| decoder.next_output()));
        }
        out.extend(decoder.finish()?);
        assert!(!out.is_empty());
        assert!(decoder.irap_no_rasl_output);
        Ok(())
    }
}
