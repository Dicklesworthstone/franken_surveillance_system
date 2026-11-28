#![forbid(unsafe_code)]
//! Bounded, generation-leased pure-Rust JPEG/MJPEG reference decode vertical slice (`FSS-117`).
//!
//! Composes `fss-codec-mjpeg`'s baseline/progressive luma, RGB, and incremental stream framing
//! engines with the shared `fss_core::media_kernel` contract layer:
//! - Hard ceiling validation against [`fss_core::media_kernel::MJPEG_CONTRACT`];
//! - Explicit authorization gating before construction, frame decode, stream decode, and finish;
//! - Pre- and post-frame generation-lease fencing (`DecodeGenerationLease`);
//! - Cooperative cancellation between and during bounded frames with terminal `DecodeDrainReceipt`;
//! - Deterministic checked unit, work-unit, and output-picture budgets (`DecodeWorkBudget`);
//! - Explicit immutable generation policy (`Auto`, `PinnedBaselineV1`, `PinnedProgressiveV1`);
//! - Exact source-span and non-laboratory SHA-256 digest binding (`DecodeSourceSpan`);
//! - Fail-closed quarantine and indeterminate state fencing;
//! - INV-010 derived-artifact lineage receipts (`may_claim_source_evidence() == false`).
//!
//! No ambient I/O, no wall clocks, no threads, and no foreign codec runtimes.

use fss_core::media_kernel::{
    DecodeDrainReceipt, DecodeEngineError, DecodeEngineState, DecodeGenerationLease,
    DecodeSourceSpan, DecodeWorkBudget, DecodedFrameLineage, MJPEG_CONTRACT, MediaKernelContract,
    MediaKernelId,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

use crate::color::{
    DecodedRgb, MAX_RGB_BYTES, RgbDecodeLimits, decode_rgb, decode_rgb_for_identity,
    progressive_rgb_decoder_identity, rgb_decoder_identity,
};
use crate::stream::{FramingError, FramingLimits, JpegStream, StreamBasis};
use crate::{
    ComponentInterpretation, DecodeBudget, DecodeError, DecodeLimits, DecodedLuma, decode_luma,
    decode_luma_for_identity, decoder_identity, progressive_decoder_identity,
};

/// Immutable baseline JPEG-to-luma generation identity (`FSS-117`).
pub const MJPEG_BASELINE_LUMA_GENERATION: &str = "fss-codec-mjpeg:baseline-luma:v1";

/// Immutable progressive JPEG-to-luma generation identity (`FSS-117`).
pub const MJPEG_PROGRESSIVE_LUMA_GENERATION: &str = "fss-codec-mjpeg:progressive-luma:v1";

/// Immutable baseline JPEG-to-RGB generation identity (`FSS-117`).
pub const MJPEG_BASELINE_RGB_GENERATION: &str = "fss-codec-mjpeg:baseline-rgb:v1";

/// Immutable progressive JPEG-to-RGB generation identity (`FSS-117`).
pub const MJPEG_PROGRESSIVE_RGB_GENERATION: &str = "fss-codec-mjpeg:progressive-rgb:v1";

/// Fixed pixel layout spelling emitted for reconstructed full-range luma frames.
pub const MJPEG_LUMA_PIXEL_FORMAT: &str = "y8-fullrange";

/// Fixed pixel layout spelling emitted for reconstructed packed HWC RGB24 frames.
pub const MJPEG_RGB_PIXEL_FORMAT: &str = "rgb24-hwc";

/// Explicit immutable decoder-generation dispatch policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MjpegGenerationPolicy {
    /// Selects baseline or progressive v1 generation from the frame header and pins the exact
    /// generation string in each [`DecodedFrameLineage`] receipt.
    Auto,
    /// Strictly replays v1 baseline Huffman decoding; progressive SOF2 frames fail closed.
    PinnedBaselineV1,
    /// Strictly replays v1 progressive Huffman decoding.
    PinnedProgressiveV1,
}

impl MjpegGenerationPolicy {
    /// Stable schema spelling for drain receipts and structured logs.
    #[must_use]
    pub const fn drain_generation_label(self) -> &'static str {
        match self {
            Self::Auto => "fss-codec-mjpeg:reference-vertical-slice:v1",
            Self::PinnedBaselineV1 => MJPEG_BASELINE_LUMA_GENERATION,
            Self::PinnedProgressiveV1 => MJPEG_PROGRESSIVE_LUMA_GENERATION,
        }
    }
}

/// One reconstructed full-range Y frame paired with its verified INV-010 derived lineage receipt.
#[derive(Debug)]
pub struct LeasedMjpegLumaFrame {
    frame: DecodedLuma,
    lineage: DecodedFrameLineage,
}

impl LeasedMjpegLumaFrame {
    /// Reconstructed full-range luma image.
    #[must_use]
    pub const fn frame(&self) -> &DecodedLuma {
        &self.frame
    }

    /// Consumes the wrapper and returns the decoded luma image and lineage receipt.
    #[must_use]
    pub fn into_parts(self) -> (DecodedLuma, DecodedFrameLineage) {
        (self.frame, self.lineage)
    }

    /// Canonical derived-frame lineage receipt.
    #[must_use]
    pub const fn lineage(&self) -> &DecodedFrameLineage {
        &self.lineage
    }

    /// INV-010: a decoded frame is ALWAYS derived and NEVER inherits source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        self.lineage.may_claim_source_evidence()
    }
}

/// One reconstructed packed RGB24 frame paired with its verified INV-010 derived lineage receipt.
#[derive(Debug)]
pub struct LeasedMjpegRgbFrame {
    frame: DecodedRgb,
    lineage: DecodedFrameLineage,
}

impl LeasedMjpegRgbFrame {
    /// Reconstructed packed HWC RGB24 image.
    #[must_use]
    pub const fn frame(&self) -> &DecodedRgb {
        &self.frame
    }

    /// Consumes the wrapper and returns the decoded RGB image and lineage receipt.
    #[must_use]
    pub fn into_parts(self) -> (DecodedRgb, DecodedFrameLineage) {
        (self.frame, self.lineage)
    }

    /// Canonical derived-frame lineage receipt.
    #[must_use]
    pub const fn lineage(&self) -> &DecodedFrameLineage {
        &self.lineage
    }

    /// INV-010: a decoded frame is ALWAYS derived and NEVER inherits source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        self.lineage.may_claim_source_evidence()
    }
}

/// Bounded concatenated-MJPEG luma stream outcome preserving valid frames emitted prior to any
/// interruption, stale-generation rotation, cancellation, budget refusal, or malformed frame.
#[derive(Debug)]
pub struct BoundedMjpegStreamLumaOutcome {
    /// Complete verified luma frames emitted before completion or interruption.
    pub frames: Vec<LeasedMjpegLumaFrame>,
    /// `None` when the entire concatenated stream framed and decoded cleanly through EOF;
    /// `Some(err)` when stopped cleanly by interruption or typed refusal.
    pub stopped_by: Option<DecodeEngineError>,
    /// Number of complete frames admitted and decoded in this call.
    pub units_processed: u64,
    /// Exact contiguous input prefix accepted by the stream framer.
    pub bytes_consumed: u64,
    /// Incomplete buffered trailing bytes discarded on abort/truncation, never concealed.
    pub discarded_fragment_bytes: usize,
}

/// Bounded concatenated-MJPEG RGB stream outcome preserving valid frames emitted prior to any
/// interruption or typed refusal.
#[derive(Debug)]
pub struct BoundedMjpegStreamRgbOutcome {
    /// Complete verified RGB24 frames emitted before completion or interruption.
    pub frames: Vec<LeasedMjpegRgbFrame>,
    /// `None` on clean stream completion; `Some(err)` on interruption or typed refusal.
    pub stopped_by: Option<DecodeEngineError>,
    /// Number of complete frames admitted and decoded in this call.
    pub units_processed: u64,
    /// Exact contiguous input prefix accepted by the stream framer.
    pub bytes_consumed: u64,
    /// Incomplete buffered trailing bytes discarded on abort/truncation, never concealed.
    pub discarded_fragment_bytes: usize,
}

/// Bounded pure-Rust JPEG/MJPEG reference decode engine with explicit generation leases,
/// deterministic work budgets, cooperative cancellation, quarantine, and INV-010 lineage receipts.
#[derive(Debug)]
pub struct BoundedMjpegEngine {
    limits: RgbDecodeLimits,
    contract: MediaKernelContract,
    lease: DecodeGenerationLease,
    budget: DecodeWorkBudget,
    policy: MjpegGenerationPolicy,
    state: DecodeEngineState,
    incomplete_discarded: bool,
}

impl BoundedMjpegEngine {
    /// Constructs a bounded JPEG/MJPEG reference decode engine after verifying explicit authority,
    /// contract ceilings against [`MJPEG_CONTRACT`], frame/RGB bounds, and lease invariants.
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Unauthorized`] when `authorized == false`, or
    /// [`DecodeEngineError::InvalidContract`] / [`DecodeEngineError::LaboratoryDigestRefused`]
    /// when limits or lease violate [`MJPEG_CONTRACT`].
    pub fn new(
        authorized: bool,
        limits: RgbDecodeLimits,
        lease: DecodeGenerationLease,
        policy: MjpegGenerationPolicy,
    ) -> Result<Self, DecodeEngineError> {
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        if lease.kernel != MediaKernelId::Mjpeg {
            return Err(DecodeEngineError::InvalidContract);
        }
        validate_rgb_limits(&limits)?;
        MJPEG_CONTRACT.admits_limits(
            limits.frame.maximum_dimension,
            limits.frame.maximum_dimension,
            limits.frame.maximum_bytes as u64,
            lease.max_output_pictures,
        )?;
        lease.validate(&MJPEG_CONTRACT)?;
        let budget = DecodeWorkBudget::from_lease(&lease);
        Ok(Self {
            limits,
            contract: MJPEG_CONTRACT,
            lease,
            budget,
            policy,
            state: DecodeEngineState::Active,
            incomplete_discarded: false,
        })
    }

    /// Current engine lifecycle state.
    #[must_use]
    pub const fn state(&self) -> DecodeEngineState {
        self.state
    }

    /// Active generation lease bound to this engine.
    #[must_use]
    pub const fn lease(&self) -> &DecodeGenerationLease {
        &self.lease
    }

    /// Current deterministic unit, work-unit, and output-picture accounting snapshot.
    #[must_use]
    pub const fn budget(&self) -> &DecodeWorkBudget {
        &self.budget
    }

    /// Validated `MediaKernelContract` bound to this engine.
    #[must_use]
    pub const fn contract(&self) -> &MediaKernelContract {
        &self.contract
    }

    /// Active immutable decoder-generation dispatch policy.
    #[must_use]
    pub const fn policy(&self) -> MjpegGenerationPolicy {
        self.policy
    }

    /// Active frame and RGB byte limits enforced by this engine.
    #[must_use]
    pub const fn limits(&self) -> RgbDecodeLimits {
        self.limits
    }

    /// Transitions the engine permanently into [`DecodeEngineState::Quarantined`].
    pub fn quarantine(&mut self) {
        self.state = DecodeEngineState::Quarantined;
    }

    /// Marks the engine [`DecodeEngineState::Indeterminate`], fencing further decode until
    /// explicitly reconciled by the caller.
    pub fn mark_indeterminate(&mut self) {
        if self.state == DecodeEngineState::Active {
            self.state = DecodeEngineState::Indeterminate;
        }
    }

    /// Decodes one complete JPEG frame into tightly packed full-range Y pixels with explicit
    /// authority verification, source-span validation, pre/post generation fencing, cooperative
    /// cancellation, deterministic work-unit accounting, and INV-010 lineage receipt.
    ///
    /// # Errors
    /// Returns a typed [`DecodeEngineError`] without exposing partial pixels.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_luma_frame(
        &mut self,
        authorized: bool,
        bytes: &[u8],
        expected_frame_sha256: [u8; 32],
        interpretation: ComponentInterpretation,
        source_span: DecodeSourceSpan,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<LeasedMjpegLumaFrame, DecodeEngineError> {
        self.preflight_frame(
            authorized,
            bytes,
            expected_frame_sha256,
            source_span,
            &mut current_generation,
            &mut is_cancelled,
        )?;

        let remaining_work = self.budget.remaining_work_units();
        let mut inner_budget = DecodeBudget::new(remaining_work);
        let decoded = match match self.policy {
            MjpegGenerationPolicy::Auto => decode_luma(
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits.frame,
                &mut inner_budget,
            ),
            MjpegGenerationPolicy::PinnedBaselineV1 => decode_luma_for_identity(
                decoder_identity(),
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits.frame,
                &mut inner_budget,
            ),
            MjpegGenerationPolicy::PinnedProgressiveV1 => decode_luma_for_identity(
                progressive_decoder_identity(),
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits.frame,
                &mut inner_budget,
            ),
        } {
            Ok(decoded) => decoded,
            Err(err) => {
                let used = inner_budget.used();
                if used > 0 {
                    let _ = self.budget.charge_work(used, || false);
                }
                return Err(map_mjpeg_error(err, used, remaining_work));
            }
        };

        if let Err(err) = self.postflight_fence(&mut current_generation, &mut is_cancelled) {
            let used = inner_budget.used();
            if used > 0 {
                let _ = self.budget.charge_work(used, || false);
            }
            return Err(err);
        }

        let work_charged = inner_budget.used().max(1);
        self.budget.charge_unit(work_charged, || false)?;
        let output_index = self.budget.reserve_output_picture()?;
        let receipt = decoded.receipt();
        let decoder_generation = if receipt.decoder == progressive_decoder_identity() {
            MJPEG_PROGRESSIVE_LUMA_GENERATION
        } else {
            MJPEG_BASELINE_LUMA_GENERATION
        };
        let [width, height] = decoded.dimensions();
        let lineage = DecodedFrameLineage {
            kernel: MediaKernelId::Mjpeg,
            decoder_generation,
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            output_index,
            decode_index: source_span.unit_ordinal,
            width,
            height,
            pixel_format: MJPEG_LUMA_PIXEL_FORMAT,
            pixel_sha256: ContentDigest::new(DigestAlgorithm::Sha256, receipt.luma_sha256),
            source_span,
            work_units_charged: work_charged,
        };
        Ok(LeasedMjpegLumaFrame {
            frame: decoded,
            lineage,
        })
    }

    /// Decodes one complete JPEG frame into tightly packed HWC RGB24 pixels with full `FSS-117`
    /// leasing, authority, budget, cancellation, and INV-010 lineage enforcement.
    ///
    /// # Errors
    /// Returns a typed [`DecodeEngineError`] without exposing partial pixels.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_rgb_frame(
        &mut self,
        authorized: bool,
        bytes: &[u8],
        expected_frame_sha256: [u8; 32],
        interpretation: ComponentInterpretation,
        source_span: DecodeSourceSpan,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<LeasedMjpegRgbFrame, DecodeEngineError> {
        self.preflight_frame(
            authorized,
            bytes,
            expected_frame_sha256,
            source_span,
            &mut current_generation,
            &mut is_cancelled,
        )?;

        let remaining_work = self.budget.remaining_work_units();
        let mut inner_budget = DecodeBudget::new(remaining_work);
        let decoded = match match self.policy {
            MjpegGenerationPolicy::Auto => decode_rgb(
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits,
                &mut inner_budget,
            ),
            MjpegGenerationPolicy::PinnedBaselineV1 => decode_rgb_for_identity(
                rgb_decoder_identity(),
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits,
                &mut inner_budget,
            ),
            MjpegGenerationPolicy::PinnedProgressiveV1 => decode_rgb_for_identity(
                progressive_rgb_decoder_identity(),
                bytes,
                expected_frame_sha256,
                interpretation,
                self.limits,
                &mut inner_budget,
            ),
        } {
            Ok(decoded) => decoded,
            Err(err) => {
                let used = inner_budget.used();
                if used > 0 {
                    let _ = self.budget.charge_work(used, || false);
                }
                return Err(map_mjpeg_error(err, used, remaining_work));
            }
        };

        if let Err(err) = self.postflight_fence(&mut current_generation, &mut is_cancelled) {
            let used = inner_budget.used();
            if used > 0 {
                let _ = self.budget.charge_work(used, || false);
            }
            return Err(err);
        }

        let work_charged = inner_budget.used().max(1);
        self.budget.charge_unit(work_charged, || false)?;
        let output_index = self.budget.reserve_output_picture()?;
        let receipt = decoded.receipt();
        let decoder_generation = if receipt.decoder == progressive_rgb_decoder_identity() {
            MJPEG_PROGRESSIVE_RGB_GENERATION
        } else {
            MJPEG_BASELINE_RGB_GENERATION
        };
        let [width, height] = decoded.dimensions();
        let lineage = DecodedFrameLineage {
            kernel: MediaKernelId::Mjpeg,
            decoder_generation,
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            output_index,
            decode_index: source_span.unit_ordinal,
            width,
            height,
            pixel_format: MJPEG_RGB_PIXEL_FORMAT,
            pixel_sha256: ContentDigest::new(DigestAlgorithm::Sha256, receipt.rgb_sha256),
            source_span,
            work_units_charged: work_charged,
        };
        Ok(LeasedMjpegRgbFrame {
            frame: decoded,
            lineage,
        })
    }

    /// Frames and decodes a contiguous concatenated MJPEG stream into full-range luma frames,
    /// checking authority, generation leases, cancellation, and budgets between every frame and
    /// preserving all verified frames emitted prior to any interruption or malformed frame.
    #[must_use]
    pub fn decode_mjpeg_stream_luma_bounded(
        &mut self,
        authorized: bool,
        stream_bytes: &[u8],
        source_digest: ContentDigest,
        interpretation: ComponentInterpretation,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> BoundedMjpegStreamLumaOutcome {
        let mut frames = Vec::new();
        let mut units_processed = 0u64;
        if let Err(err) = self.preflight_stream(
            authorized,
            source_digest,
            &mut current_generation,
            &mut is_cancelled,
        ) {
            return BoundedMjpegStreamLumaOutcome {
                frames,
                stopped_by: Some(err),
                units_processed,
                bytes_consumed: 0,
                discarded_fragment_bytes: 0,
            };
        }

        let mut framer = match self.open_framer(source_digest) {
            Ok(f) => f,
            Err(err) => {
                return BoundedMjpegStreamLumaOutcome {
                    frames,
                    stopped_by: Some(err),
                    units_processed,
                    bytes_consumed: 0,
                    discarded_fragment_bytes: 0,
                };
            }
        };

        let mut cursor = 0usize;
        while cursor < stream_bytes.len() {
            if is_cancelled() {
                self.state = DecodeEngineState::Cancelled;
                let frag = framer.abort();
                self.incomplete_discarded |= !frag.bytes().is_empty();
                return BoundedMjpegStreamLumaOutcome {
                    frames,
                    stopped_by: Some(DecodeEngineError::Cancelled),
                    units_processed,
                    bytes_consumed: cursor as u64,
                    discarded_fragment_bytes: frag.bytes().len(),
                };
            }
            let remaining_work = self.budget.remaining_work_units();
            let mut frame_budget = DecodeBudget::new(remaining_work);
            match framer.push(cursor as u64, &stream_bytes[cursor..], &mut frame_budget) {
                Ok(step) => {
                    let framing_work = frame_budget.used();
                    if framing_work > 0
                        && let Err(err) = self.budget.charge_work(framing_work, || false)
                    {
                        let frag = framer.abort();
                        self.incomplete_discarded |= !frag.bytes().is_empty();
                        return BoundedMjpegStreamLumaOutcome {
                            frames,
                            stopped_by: Some(err),
                            units_processed,
                            bytes_consumed: cursor as u64,
                            discarded_fragment_bytes: frag.bytes().len(),
                        };
                    }
                    cursor = cursor.saturating_add(step.consumed);
                    if let Some(framed) = step.frame {
                        let [byte_start, byte_end] = framed.byte_range();
                        let span = DecodeSourceSpan {
                            source_digest,
                            byte_start,
                            byte_end,
                            unit_ordinal: framed.ordinal().saturating_sub(1),
                        };
                        match self.decode_luma_frame(
                            authorized,
                            framed.bytes(),
                            framed.encoded_sha256(),
                            interpretation,
                            span,
                            &mut current_generation,
                            &mut is_cancelled,
                        ) {
                            Ok(leased) => {
                                units_processed = units_processed.saturating_add(1);
                                frames.push(leased);
                            }
                            Err(err) => {
                                let frag = framer.abort();
                                self.incomplete_discarded |= !frag.bytes().is_empty();
                                return BoundedMjpegStreamLumaOutcome {
                                    frames,
                                    stopped_by: Some(err),
                                    units_processed,
                                    bytes_consumed: cursor as u64,
                                    discarded_fragment_bytes: frag.bytes().len(),
                                };
                            }
                        }
                    } else if step.consumed == 0 {
                        let frag = framer.abort();
                        self.incomplete_discarded |= !frag.bytes().is_empty();
                        return BoundedMjpegStreamLumaOutcome {
                            frames,
                            stopped_by: Some(DecodeEngineError::MalformedInput),
                            units_processed,
                            bytes_consumed: cursor as u64,
                            discarded_fragment_bytes: frag.bytes().len(),
                        };
                    }
                }
                Err(failure) => {
                    let framing_work = frame_budget.used();
                    if framing_work > 0 {
                        let _ = self.budget.charge_work(framing_work, || false);
                    }
                    cursor = cursor.saturating_add(failure.consumed);
                    let frag = framer.abort();
                    self.incomplete_discarded |= !frag.bytes().is_empty();
                    let mapped = map_framing_error(failure.error, framing_work, remaining_work);
                    if mapped == DecodeEngineError::Cancelled {
                        self.state = DecodeEngineState::Cancelled;
                    }
                    return BoundedMjpegStreamLumaOutcome {
                        frames,
                        stopped_by: Some(mapped),
                        units_processed,
                        bytes_consumed: cursor as u64,
                        discarded_fragment_bytes: frag.bytes().len(),
                    };
                }
            }
        }

        let remaining_end_work = self.budget.remaining_work_units();
        let mut end_budget = DecodeBudget::new(remaining_end_work);
        let finish_res = framer.finish(&mut end_budget);
        let end_work = end_budget.used();
        if end_work > 0 {
            let _ = self.budget.charge_work(end_work, || false);
        }
        if let Err(failure) = finish_res {
            let frag = framer.abort();
            self.incomplete_discarded |= !frag.bytes().is_empty();
            return BoundedMjpegStreamLumaOutcome {
                frames,
                stopped_by: Some(map_framing_error(
                    failure.error,
                    end_work,
                    remaining_end_work,
                )),
                units_processed,
                bytes_consumed: cursor as u64,
                discarded_fragment_bytes: frag.bytes().len(),
            };
        }

        BoundedMjpegStreamLumaOutcome {
            frames,
            stopped_by: None,
            units_processed,
            bytes_consumed: cursor as u64,
            discarded_fragment_bytes: 0,
        }
    }

    /// Frames and decodes a contiguous concatenated MJPEG stream into packed HWC RGB24 frames,
    /// preserving all verified frames emitted prior to any interruption or malformed frame.
    #[must_use]
    pub fn decode_mjpeg_stream_rgb_bounded(
        &mut self,
        authorized: bool,
        stream_bytes: &[u8],
        source_digest: ContentDigest,
        interpretation: ComponentInterpretation,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> BoundedMjpegStreamRgbOutcome {
        let mut frames = Vec::new();
        let mut units_processed = 0u64;
        if let Err(err) = self.preflight_stream(
            authorized,
            source_digest,
            &mut current_generation,
            &mut is_cancelled,
        ) {
            return BoundedMjpegStreamRgbOutcome {
                frames,
                stopped_by: Some(err),
                units_processed,
                bytes_consumed: 0,
                discarded_fragment_bytes: 0,
            };
        }

        let mut framer = match self.open_framer(source_digest) {
            Ok(f) => f,
            Err(err) => {
                return BoundedMjpegStreamRgbOutcome {
                    frames,
                    stopped_by: Some(err),
                    units_processed,
                    bytes_consumed: 0,
                    discarded_fragment_bytes: 0,
                };
            }
        };

        let mut cursor = 0usize;
        while cursor < stream_bytes.len() {
            if is_cancelled() {
                self.state = DecodeEngineState::Cancelled;
                let frag = framer.abort();
                self.incomplete_discarded |= !frag.bytes().is_empty();
                return BoundedMjpegStreamRgbOutcome {
                    frames,
                    stopped_by: Some(DecodeEngineError::Cancelled),
                    units_processed,
                    bytes_consumed: cursor as u64,
                    discarded_fragment_bytes: frag.bytes().len(),
                };
            }
            let remaining_work = self.budget.remaining_work_units();
            let mut frame_budget = DecodeBudget::new(remaining_work);
            match framer.push(cursor as u64, &stream_bytes[cursor..], &mut frame_budget) {
                Ok(step) => {
                    let framing_work = frame_budget.used();
                    if framing_work > 0
                        && let Err(err) = self.budget.charge_work(framing_work, || false)
                    {
                        let frag = framer.abort();
                        self.incomplete_discarded |= !frag.bytes().is_empty();
                        return BoundedMjpegStreamRgbOutcome {
                            frames,
                            stopped_by: Some(err),
                            units_processed,
                            bytes_consumed: cursor as u64,
                            discarded_fragment_bytes: frag.bytes().len(),
                        };
                    }
                    cursor = cursor.saturating_add(step.consumed);
                    if let Some(framed) = step.frame {
                        let [byte_start, byte_end] = framed.byte_range();
                        let span = DecodeSourceSpan {
                            source_digest,
                            byte_start,
                            byte_end,
                            unit_ordinal: framed.ordinal().saturating_sub(1),
                        };
                        match self.decode_rgb_frame(
                            authorized,
                            framed.bytes(),
                            framed.encoded_sha256(),
                            interpretation,
                            span,
                            &mut current_generation,
                            &mut is_cancelled,
                        ) {
                            Ok(leased) => {
                                units_processed = units_processed.saturating_add(1);
                                frames.push(leased);
                            }
                            Err(err) => {
                                let frag = framer.abort();
                                self.incomplete_discarded |= !frag.bytes().is_empty();
                                return BoundedMjpegStreamRgbOutcome {
                                    frames,
                                    stopped_by: Some(err),
                                    units_processed,
                                    bytes_consumed: cursor as u64,
                                    discarded_fragment_bytes: frag.bytes().len(),
                                };
                            }
                        }
                    } else if step.consumed == 0 {
                        let frag = framer.abort();
                        self.incomplete_discarded |= !frag.bytes().is_empty();
                        return BoundedMjpegStreamRgbOutcome {
                            frames,
                            stopped_by: Some(DecodeEngineError::MalformedInput),
                            units_processed,
                            bytes_consumed: cursor as u64,
                            discarded_fragment_bytes: frag.bytes().len(),
                        };
                    }
                }
                Err(failure) => {
                    let framing_work = frame_budget.used();
                    if framing_work > 0 {
                        let _ = self.budget.charge_work(framing_work, || false);
                    }
                    cursor = cursor.saturating_add(failure.consumed);
                    let frag = framer.abort();
                    self.incomplete_discarded |= !frag.bytes().is_empty();
                    let mapped = map_framing_error(failure.error, framing_work, remaining_work);
                    if mapped == DecodeEngineError::Cancelled {
                        self.state = DecodeEngineState::Cancelled;
                    }
                    return BoundedMjpegStreamRgbOutcome {
                        frames,
                        stopped_by: Some(mapped),
                        units_processed,
                        bytes_consumed: cursor as u64,
                        discarded_fragment_bytes: frag.bytes().len(),
                    };
                }
            }
        }

        let remaining_end_work = self.budget.remaining_work_units();
        let mut end_budget = DecodeBudget::new(remaining_end_work);
        let finish_res = framer.finish(&mut end_budget);
        let end_work = end_budget.used();
        if end_work > 0 {
            let _ = self.budget.charge_work(end_work, || false);
        }
        if let Err(failure) = finish_res {
            let frag = framer.abort();
            self.incomplete_discarded |= !frag.bytes().is_empty();
            return BoundedMjpegStreamRgbOutcome {
                frames,
                stopped_by: Some(map_framing_error(
                    failure.error,
                    end_work,
                    remaining_end_work,
                )),
                units_processed,
                bytes_consumed: cursor as u64,
                discarded_fragment_bytes: frag.bytes().len(),
            };
        }

        BoundedMjpegStreamRgbOutcome {
            frames,
            stopped_by: None,
            units_processed,
            bytes_consumed: cursor as u64,
            discarded_fragment_bytes: 0,
        }
    }

    /// Terminates an active session cleanly into [`DecodeEngineState::Drained`] and emits a
    /// canonical [`DecodeDrainReceipt`].
    ///
    /// # Errors
    /// Returns [`DecodeEngineError`] on unauthorized caller, stale generation, cancellation, or
    /// non-active lifecycle state.
    pub fn finish(
        &mut self,
        authorized: bool,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<DecodeDrainReceipt, DecodeEngineError> {
        self.ensure_active()?;
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }
        self.state = DecodeEngineState::Drained;
        Ok(DecodeDrainReceipt {
            kernel: MediaKernelId::Mjpeg,
            decoder_generation: self.policy.drain_generation_label(),
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            terminal_state: DecodeEngineState::Drained,
            frames_emitted: self.budget.emitted_pictures(),
            units_consumed: self.budget.used_units(),
            work_units_consumed: self.budget.used_work_units(),
            incomplete_picture_discarded: self.incomplete_discarded,
        })
    }

    /// Finalizes a cooperatively cancelled session into [`DecodeEngineState::Drained`] and returns
    /// a verifiable [`DecodeDrainReceipt`] preserving `terminal_state = Cancelled`.
    ///
    /// # Errors
    /// Refuses with [`DecodeEngineError::Quarantined`], [`DecodeEngineError::AlreadyDrained`],
    /// or [`DecodeEngineError::Indeterminate`] if not in `Active` or `Cancelled` state.
    pub fn drain_cancelled(&mut self) -> Result<DecodeDrainReceipt, DecodeEngineError> {
        match self.state {
            DecodeEngineState::Active | DecodeEngineState::Cancelled => {}
            DecodeEngineState::Drained => return Err(DecodeEngineError::AlreadyDrained),
            DecodeEngineState::Quarantined => return Err(DecodeEngineError::Quarantined),
            DecodeEngineState::Indeterminate => return Err(DecodeEngineError::Indeterminate),
        }
        self.state = DecodeEngineState::Drained;
        Ok(DecodeDrainReceipt {
            kernel: MediaKernelId::Mjpeg,
            decoder_generation: self.policy.drain_generation_label(),
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            terminal_state: DecodeEngineState::Cancelled,
            frames_emitted: self.budget.emitted_pictures(),
            units_consumed: self.budget.used_units(),
            work_units_consumed: self.budget.used_work_units(),
            incomplete_picture_discarded: self.incomplete_discarded,
        })
    }

    fn ensure_active(&self) -> Result<(), DecodeEngineError> {
        match self.state {
            DecodeEngineState::Active => Ok(()),
            DecodeEngineState::Cancelled => Err(DecodeEngineError::Cancelled),
            DecodeEngineState::Drained => Err(DecodeEngineError::AlreadyDrained),
            DecodeEngineState::Quarantined => Err(DecodeEngineError::Quarantined),
            DecodeEngineState::Indeterminate => Err(DecodeEngineError::Indeterminate),
        }
    }

    fn preflight_stream(
        &mut self,
        authorized: bool,
        source_digest: ContentDigest,
        current_generation: &mut impl FnMut() -> Generation,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<(), DecodeEngineError> {
        self.ensure_active()?;
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        if source_digest.is_laboratory() {
            return Err(DecodeEngineError::LaboratoryDigestRefused);
        }
        if source_digest.algorithm() != DigestAlgorithm::Sha256
            || source_digest.bytes() == [0u8; 32]
        {
            return Err(DecodeEngineError::InvalidSourceSpan);
        }
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }
        Ok(())
    }

    fn open_framer(&self, source_digest: ContentDigest) -> Result<JpegStream, DecodeEngineError> {
        JpegStream::new(
            StreamBasis {
                source: source_digest.bytes(),
                generation: self.lease.leased_generation.get(),
            },
            FramingLimits {
                maximum_frame_bytes: self.limits.frame.maximum_bytes,
                maximum_markers: self.limits.frame.maximum_markers,
            },
        )
        .map_err(|_| DecodeEngineError::InvalidContract)
    }

    fn preflight_frame(
        &mut self,
        authorized: bool,
        bytes: &[u8],
        expected_frame_sha256: [u8; 32],
        source_span: DecodeSourceSpan,
        current_generation: &mut impl FnMut() -> Generation,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<(), DecodeEngineError> {
        self.ensure_active()?;
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        source_span.validate()?;
        let span_len = source_span
            .byte_end
            .checked_sub(source_span.byte_start)
            .ok_or(DecodeEngineError::InvalidSourceSpan)?;
        let frame_len = u64::try_from(bytes.len()).map_err(|_| DecodeEngineError::LimitExceeded)?;
        if span_len != frame_len || expected_frame_sha256 == [0u8; 32] {
            return Err(DecodeEngineError::InvalidSourceSpan);
        }
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }
        if self.budget.remaining_units() == 0 {
            return Err(DecodeEngineError::BudgetExhausted {
                requested: 1,
                remaining: 0,
            });
        }
        if self.budget.remaining_pictures() == 0 {
            return Err(DecodeEngineError::BudgetExhausted {
                requested: 1,
                remaining: 0,
            });
        }
        if self.budget.remaining_work_units() == 0 {
            return Err(DecodeEngineError::BudgetExhausted {
                requested: 1,
                remaining: 0,
            });
        }
        Ok(())
    }

    fn postflight_fence(
        &mut self,
        current_generation: &mut impl FnMut() -> Generation,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<(), DecodeEngineError> {
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }
        Ok(())
    }
}

fn validate_rgb_limits(limits: &RgbDecodeLimits) -> Result<(), DecodeEngineError> {
    let f: DecodeLimits = limits.frame;
    if f.maximum_bytes == 0
        || f.maximum_bytes > 16 * 1024 * 1024
        || f.maximum_dimension == 0
        || f.maximum_dimension > 4096
        || f.maximum_pixels == 0
        || f.maximum_pixels > 4_194_304
        || f.maximum_markers == 0
        || f.maximum_markers > 4096
        || limits.maximum_output_bytes == 0
        || limits.maximum_output_bytes > MAX_RGB_BYTES
    {
        return Err(DecodeEngineError::InvalidContract);
    }
    Ok(())
}

const fn map_mjpeg_error(
    err: DecodeError,
    used_before_fail: u64,
    remaining_work: u64,
) -> DecodeEngineError {
    match err {
        DecodeError::Malformed => DecodeEngineError::MalformedInput,
        DecodeError::Unsupported => DecodeEngineError::UnsupportedFeature,
        DecodeError::Truncated => DecodeEngineError::IncompletePicture,
        DecodeError::SourceMismatch => DecodeEngineError::InvalidSourceSpan,
        DecodeError::Limit => DecodeEngineError::LimitExceeded,
        DecodeError::BudgetExhausted => DecodeEngineError::BudgetExhausted {
            requested: used_before_fail.saturating_add(1),
            remaining: remaining_work,
        },
        DecodeError::Cancelled => DecodeEngineError::Cancelled,
    }
}

const fn map_framing_error(
    err: FramingError,
    used_before_fail: u64,
    remaining_work: u64,
) -> DecodeEngineError {
    match err {
        FramingError::InvalidInput | FramingError::OffsetMismatch => {
            DecodeEngineError::InvalidSourceSpan
        }
        FramingError::Malformed | FramingError::Poisoned => DecodeEngineError::MalformedInput,
        FramingError::UnsupportedMarker => DecodeEngineError::UnsupportedFeature,
        FramingError::Truncated => DecodeEngineError::IncompletePicture,
        FramingError::Limit => DecodeEngineError::LimitExceeded,
        FramingError::Closed => DecodeEngineError::AlreadyDrained,
        FramingError::Work(inner) => map_mjpeg_error(inner, used_before_fail, remaining_work),
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn failed_frame_decodes_charge_spent_work_units_against_lease_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut bad_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        bad_jpeg.extend_from_slice(&[0x41; 512]);
        let digest = ContentDigest::sha256(&bad_jpeg);
        let lease =
            DecodeGenerationLease::for_contract(&MJPEG_CONTRACT, 7, Generation(1), 16, 10_000, 16)?;
        let span = DecodeSourceSpan {
            source_digest: digest,
            byte_start: 0,
            byte_end: bad_jpeg.len() as u64,
            unit_ordinal: 0,
        };

        let mut luma_engine = BoundedMjpegEngine::new(
            true,
            RgbDecodeLimits::default(),
            lease,
            MjpegGenerationPolicy::Auto,
        )?;
        let err = luma_engine.decode_luma_frame(
            true,
            &bad_jpeg,
            digest.bytes(),
            ComponentInterpretation::YCbCr,
            span,
            || Generation(1),
            || false,
        );
        assert!(err.is_err());
        assert!(
            luma_engine.budget().used_work_units() >= bad_jpeg.len() as u64,
            "failed luma decode must charge work spent before failure"
        );

        let mut rgb_engine = BoundedMjpegEngine::new(
            true,
            RgbDecodeLimits::default(),
            lease,
            MjpegGenerationPolicy::Auto,
        )?;
        let err = rgb_engine.decode_rgb_frame(
            true,
            &bad_jpeg,
            digest.bytes(),
            ComponentInterpretation::YCbCr,
            span,
            || Generation(1),
            || false,
        );
        assert!(err.is_err());
        assert!(
            rgb_engine.budget().used_work_units() >= bad_jpeg.len() as u64,
            "failed rgb decode must charge work spent before failure"
        );
        Ok(())
    }

    #[test]
    fn decode_luma_and_rgb_enforce_maximum_bytes_before_progressive_probe() {
        let oversized = vec![0xFF; 4096];
        let digest = ContentDigest::sha256(&oversized).bytes();
        let limits = DecodeLimits {
            maximum_bytes: 64,
            ..DecodeLimits::default()
        };
        let mut budget = DecodeBudget::new(100_000);
        assert_eq!(
            decode_luma(
                &oversized,
                digest,
                ComponentInterpretation::YCbCr,
                limits,
                &mut budget,
            )
            .err(),
            Some(DecodeError::Limit)
        );
        assert_eq!(budget.used(), 0);

        let rgb_limits = RgbDecodeLimits {
            frame: limits,
            ..RgbDecodeLimits::default()
        };
        let mut rgb_budget = DecodeBudget::new(100_000);
        assert_eq!(
            decode_rgb(
                &oversized,
                digest,
                ComponentInterpretation::YCbCr,
                rgb_limits,
                &mut rgb_budget,
            )
            .err(),
            Some(DecodeError::Limit)
        );
        assert_eq!(rgb_budget.used(), 0);
    }
}
