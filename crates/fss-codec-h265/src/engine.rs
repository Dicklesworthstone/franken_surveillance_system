#![forbid(unsafe_code)]
//! Bounded, generation-leased pure-Rust H.265/HEVC scalar reference decode engine (`FSS-054`).
//!
//! Composes [`crate::Decoder`] with the shared `fss_core::media_kernel` contract layer:
//! - Hard ceiling validation against [`fss_core::media_kernel::H265_CONTRACT`];
//! - Explicit v1 (untiled) vs v2 (tiled) decoder generation pinning without mixing generations;
//! - Explicit authorization gate before any decode work;
//! - Pre- and post-NAL generation-lease fencing (`DecodeGenerationLease`);
//! - Cooperative cancellation between bounded NAL units;
//! - Deterministic checked work-unit & output-picture budgets (`DecodeWorkBudget`);
//! - Explicit source-span & non-laboratory SHA-256 digest binding (`DecodeSourceSpan`);
//! - Fail-closed quarantine and indeterminate state distinction;
//! - INV-010 derived-artifact lineage receipts (`may_claim_source_evidence() == false`).
//!
//! No ambient I/O, no wall clocks, no threads, and no foreign codec runtimes.

use fss_core::media_kernel::{
    DecodeDrainReceipt, DecodeEngineError, DecodeEngineState, DecodeGenerationLease,
    DecodeSourceSpan, DecodeWorkBudget, DecodedFrameLineage, H265_CONTRACT, MediaKernelContract,
    MediaKernelId,
};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

use crate::decoder::{Decoder, DecoderLimits, annex_b_nal_units};
use crate::{DecodeError, Picture};

/// Immutable scalar-reference decoder generation identity for untiled H.265 (`Decoder::new_v1`).
pub const H265_SCALAR_DECODER_GENERATION_V1: &str = "fss-codec-h265:scalar-ref:v1-untiled";

/// Immutable scalar-reference decoder generation identity for tiled H.265 (`Decoder::new`).
pub const H265_SCALAR_DECODER_GENERATION_V2: &str = "fss-codec-h265:scalar-ref:v2-tiled";

/// Immutable scalar-reference decoder generation identity for Main10 10-bit H.265
/// (`Decoder::new_main10`, `RC-23`).
pub const H265_SCALAR_DECODER_GENERATION_V3_MAIN10: &str = "fss-codec-h265:scalar-ref:v3-main10";

/// Fixed 8-bit pixel layout spelling emitted by [`BoundedH265Engine`].
pub const H265_PIXEL_FORMAT: &str = "i420-8bit";

/// Fixed 10-bit little-endian pixel layout spelling emitted by [`BoundedH265Engine`] on Main10.
pub const H265_PIXEL_FORMAT_10BIT: &str = "i420-10le";

/// Conservative deterministic per-NAL work charge ceiling: NAL bytes plus configured luma-sample
/// capacity divided by 64 (8x8 coding block quanta), checked against overflow.
#[must_use]
pub fn h265_unit_work_charge(nal_bytes: usize, limits: &DecoderLimits) -> Option<u64> {
    let nal = u64::try_from(nal_bytes).ok()?;
    let block_charge = limits.max_luma_samples.div_ceil(64);
    nal.checked_add(block_charge)?.checked_add(1)
}

/// One decoded 8-bit 4:2:0 H.265 picture paired with its verified INV-010 derived lineage receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeasedH265Picture {
    picture: Picture,
    lineage: DecodedFrameLineage,
}

impl LeasedH265Picture {
    /// Reconstructed display-order picture.
    #[must_use]
    pub const fn picture(&self) -> &Picture {
        &self.picture
    }

    /// Consumes the wrapper and returns the reconstructed picture and lineage receipt.
    #[must_use]
    pub fn into_parts(self) -> (Picture, DecodedFrameLineage) {
        (self.picture, self.lineage)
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

/// Bounded Annex-B batch outcome preserving valid partial frames alongside explicit interruption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedH265AnnexBOutcome {
    /// Complete display-order frames verified and emitted before completion or interruption.
    pub pictures: Vec<LeasedH265Picture>,
    /// `None` when every NAL unit in the slice was processed cleanly; `Some(err)` when stopped
    /// cleanly by cancellation, stale generation, budget exhaustion, or typed decode refusal.
    pub stopped_by: Option<DecodeEngineError>,
    /// Number of NAL units fully admitted and processed in this call.
    pub units_processed: u64,
}

/// Bounded pure-Rust H.265/HEVC scalar decode engine with explicit generation leases, work
/// budgets, cooperative cancellation, quarantine, and INV-010 lineage receipts.
#[derive(Debug)]
pub struct BoundedH265Engine {
    decoder: Decoder,
    limits: DecoderLimits,
    contract: MediaKernelContract,
    lease: DecodeGenerationLease,
    budget: DecodeWorkBudget,
    state: DecodeEngineState,
    admit_tiles: bool,
    admit_main10: bool,
    observed_tiles: bool,
    observed_main10: bool,
    last_source_span: Option<DecodeSourceSpan>,
}

impl BoundedH265Engine {
    /// Constructs a bounded H.265 scalar decode engine admitting Main-profile tiles (`v2` when
    /// tiles are used; `v1` while the stream remains strictly untiled).
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Unauthorized`], [`DecodeEngineError::InvalidContract`], or
    /// [`DecodeEngineError::LimitExceeded`].
    pub fn new(
        authorized: bool,
        limits: DecoderLimits,
        lease: DecodeGenerationLease,
    ) -> Result<Self, DecodeEngineError> {
        Self::construct(authorized, limits, lease, true, false)
    }

    /// Constructs a bounded H.265 scalar decode engine admitting Main (8-bit) and Main10 (10-bit)
    /// 4:2:0 streams with tiles (`v3-main10` when a 10-bit Main10 picture is decoded; `v2`/`v1`
    /// while the stream remains 8-bit Main).
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Unauthorized`], [`DecodeEngineError::InvalidContract`], or
    /// [`DecodeEngineError::LimitExceeded`].
    pub fn new_main10(
        authorized: bool,
        limits: DecoderLimits,
        lease: DecodeGenerationLease,
    ) -> Result<Self, DecodeEngineError> {
        Self::construct(authorized, limits, lease, true, true)
    }

    /// Constructs a bounded H.265 scalar decode engine pinned strictly to the historical `v1`
    /// untiled admission profile (refuses tiled PPS with [`DecodeEngineError::UnsupportedFeature`]).
    ///
    /// # Errors
    /// Returns [`DecodeEngineError::Unauthorized`], [`DecodeEngineError::InvalidContract`], or
    /// [`DecodeEngineError::LimitExceeded`].
    pub fn new_v1(
        authorized: bool,
        limits: DecoderLimits,
        lease: DecodeGenerationLease,
    ) -> Result<Self, DecodeEngineError> {
        Self::construct(authorized, limits, lease, false, false)
    }

    fn construct(
        authorized: bool,
        limits: DecoderLimits,
        lease: DecodeGenerationLease,
        admit_tiles: bool,
        admit_main10: bool,
    ) -> Result<Self, DecodeEngineError> {
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        if lease.kernel != MediaKernelId::H265 {
            return Err(DecodeEngineError::InvalidContract);
        }
        H265_CONTRACT.admits_limits(
            limits.max_width,
            limits.max_height,
            limits.max_nal_bytes as u64,
            limits.max_pictures,
        )?;
        lease.validate(&H265_CONTRACT)?;
        let narrowed = DecoderLimits {
            max_pictures: limits.max_pictures.min(lease.max_output_pictures),
            ..limits
        };
        let decoder = if admit_main10 {
            Decoder::new_main10(narrowed)
        } else if admit_tiles {
            Decoder::new(narrowed)
        } else {
            Decoder::new_v1(narrowed)
        }
        .map_err(map_h265_error)?;
        let budget = DecodeWorkBudget::from_lease(&lease);
        Ok(Self {
            decoder,
            limits: narrowed,
            contract: H265_CONTRACT,
            lease,
            budget,
            state: DecodeEngineState::Active,
            admit_tiles,
            admit_main10,
            observed_tiles: false,
            observed_main10: false,
            last_source_span: None,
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

    /// Current deterministic work and output accounting snapshot.
    #[must_use]
    pub const fn budget(&self) -> &DecodeWorkBudget {
        &self.budget
    }

    /// Validated `MediaKernelContract` bound to this engine.
    #[must_use]
    pub const fn contract(&self) -> &MediaKernelContract {
        &self.contract
    }

    /// Active immutable decoder generation identity pinned to this session's observed profile.
    #[must_use]
    pub const fn active_decoder_generation(&self) -> &'static str {
        if self.admit_main10 && (self.observed_main10 || self.decoder.used_main10_generation()) {
            H265_SCALAR_DECODER_GENERATION_V3_MAIN10
        } else if self.admit_tiles && (self.observed_tiles || self.decoder.used_tile_generation()) {
            H265_SCALAR_DECODER_GENERATION_V2
        } else {
            H265_SCALAR_DECODER_GENERATION_V1
        }
    }

    /// Transitions the engine permanently into [`DecodeEngineState::Quarantined`], discarding
    /// queued outputs so damaged state can never emit further frames.
    pub fn quarantine(&mut self) {
        self.state = DecodeEngineState::Quarantined;
        while self.decoder.next_output().is_some() {}
    }

    /// Marks the engine [`DecodeEngineState::Indeterminate`], fencing further decode until
    /// reconciled.
    pub fn mark_indeterminate(&mut self) {
        if self.state == DecodeEngineState::Active {
            self.state = DecodeEngineState::Indeterminate;
        }
    }

    /// Decodes one bounded H.265 NAL unit (no start code) with explicit authority check,
    /// source-span validation, pre- and post-unit generation fencing, cooperative cancellation,
    /// and deterministic work-unit charging.
    ///
    /// # Errors
    /// Returns a typed [`DecodeEngineError`] carrying its outcome class and recovery guidance.
    pub fn decode_nal(
        &mut self,
        authorized: bool,
        nal: &[u8],
        source_span: DecodeSourceSpan,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<Vec<LeasedH265Picture>, DecodeEngineError> {
        self.ensure_active()?;
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        source_span.validate()?;
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }
        let work_charge = h265_unit_work_charge(nal.len(), &self.limits)
            .ok_or(DecodeEngineError::LimitExceeded)?;
        if let Err(err) = self.budget.charge_unit(work_charge, &mut is_cancelled) {
            if err == DecodeEngineError::Cancelled {
                self.state = DecodeEngineState::Cancelled;
            }
            return Err(err);
        }

        let first = self.decoder.decode_nal(nal).map_err(map_h265_error)?;
        if let Err(stale) = self.lease.revalidate(current_generation()) {
            while self.decoder.next_output().is_some() {}
            return Err(stale);
        }
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            while self.decoder.next_output().is_some() {}
            return Err(DecodeEngineError::Cancelled);
        }

        self.last_source_span = Some(source_span);
        let mut out = Vec::new();
        if let Some(picture) = first {
            out.push(self.wrap_picture(picture, source_span, work_charge)?);
        }
        while let Some(picture) = self.decoder.next_output() {
            out.push(self.wrap_picture(picture, source_span, 0)?);
        }
        Ok(out)
    }

    /// Streams an Annex-B byte slice through [`Self::decode_nal`], checking cancellation,
    /// generation leases, and work budgets between every NAL unit and preserving all valid
    /// frames emitted before any interruption or typed refusal.
    #[must_use]
    pub fn decode_annex_b_bounded(
        &mut self,
        authorized: bool,
        annex_b: &[u8],
        source_digest: ContentDigest,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> BoundedH265AnnexBOutcome {
        let mut pictures = Vec::new();
        let mut units_processed = 0u64;
        let mut nals = annex_b_nal_units(annex_b).peekable();
        if nals.peek().is_none() {
            if let Err(err) = self.preflight_stream(
                authorized,
                source_digest,
                &mut current_generation,
                &mut is_cancelled,
            ) {
                return BoundedH265AnnexBOutcome {
                    pictures,
                    stopped_by: Some(err),
                    units_processed,
                };
            }
            return BoundedH265AnnexBOutcome {
                pictures,
                stopped_by: None,
                units_processed,
            };
        }
        let base_ptr = annex_b.as_ptr() as usize;
        for (ordinal, nal) in nals.enumerate() {
            let start = (nal.as_ptr() as usize).saturating_sub(base_ptr);
            let end = start.saturating_add(nal.len());
            let span = DecodeSourceSpan {
                source_digest,
                byte_start: start as u64,
                byte_end: end as u64,
                unit_ordinal: ordinal as u64,
            };
            match self.decode_nal(
                authorized,
                nal,
                span,
                &mut current_generation,
                &mut is_cancelled,
            ) {
                Ok(mut batch) => {
                    units_processed = units_processed.saturating_add(1);
                    pictures.append(&mut batch);
                }
                Err(err) => {
                    return BoundedH265AnnexBOutcome {
                        pictures,
                        stopped_by: Some(err),
                        units_processed,
                    };
                }
            }
        }
        BoundedH265AnnexBOutcome {
            pictures,
            stopped_by: None,
            units_processed,
        }
    }

    /// Ends the stream, flushing all reordered pictures held in the DPB in display order and
    /// emitting a canonical terminal [`DecodeDrainReceipt`].
    ///
    /// # Errors
    /// Returns [`DecodeEngineError`] on unauthorized caller, stale generation, cancellation,
    /// budget overflow, or incomplete trailing picture.
    pub fn finish(
        &mut self,
        authorized: bool,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<(Vec<LeasedH265Picture>, DecodeDrainReceipt), DecodeEngineError> {
        self.ensure_active()?;
        if !authorized {
            return Err(DecodeEngineError::Unauthorized);
        }
        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }

        let (flushed, incomplete) = match self.decoder.finish() {
            Ok(pics) => (pics, false),
            Err(DecodeError::IncompletePicture) => {
                while self.decoder.next_output().is_some() {}
                return Err(DecodeEngineError::IncompletePicture);
            }
            Err(other) => return Err(map_h265_error(other)),
        };

        self.lease.revalidate(current_generation())?;
        if is_cancelled() {
            self.state = DecodeEngineState::Cancelled;
            return Err(DecodeEngineError::Cancelled);
        }

        let mut out = Vec::with_capacity(flushed.len());
        if !flushed.is_empty() {
            let span = self
                .last_source_span
                .ok_or(DecodeEngineError::InvalidSourceSpan)?;
            for picture in flushed {
                out.push(self.wrap_picture(picture, span, 0)?);
            }
        }
        self.state = DecodeEngineState::Drained;
        let receipt = DecodeDrainReceipt {
            kernel: MediaKernelId::H265,
            decoder_generation: self.active_decoder_generation(),
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            terminal_state: DecodeEngineState::Drained,
            frames_emitted: self.budget.emitted_pictures(),
            units_consumed: self.budget.used_units(),
            work_units_consumed: self.budget.used_work_units(),
            incomplete_picture_discarded: incomplete,
        };
        Ok((out, receipt))
    }

    /// Finalizes a cooperatively cancelled session into [`DecodeEngineState::Drained`], discarding
    /// any incomplete pending slices and returning a verifiable [`DecodeDrainReceipt`].
    ///
    /// # Errors
    /// Refuses with [`DecodeEngineError::Quarantined`], [`DecodeEngineError::AlreadyDrained`],
    /// or [`DecodeEngineError::Indeterminate`] when not in `Active` or `Cancelled` state.
    pub fn drain_cancelled(&mut self) -> Result<DecodeDrainReceipt, DecodeEngineError> {
        match self.state {
            DecodeEngineState::Active | DecodeEngineState::Cancelled => {}
            DecodeEngineState::Drained => return Err(DecodeEngineError::AlreadyDrained),
            DecodeEngineState::Quarantined => return Err(DecodeEngineError::Quarantined),
            DecodeEngineState::Indeterminate => return Err(DecodeEngineError::Indeterminate),
        }
        let incomplete = self.decoder.has_incomplete_picture();
        while self.decoder.next_output().is_some() {}
        self.state = DecodeEngineState::Drained;
        Ok(DecodeDrainReceipt {
            kernel: MediaKernelId::H265,
            decoder_generation: self.active_decoder_generation(),
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            terminal_state: DecodeEngineState::Cancelled,
            frames_emitted: self.budget.emitted_pictures(),
            units_consumed: self.budget.used_units(),
            work_units_consumed: self.budget.used_work_units(),
            incomplete_picture_discarded: incomplete,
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

    fn wrap_picture(
        &mut self,
        picture: Picture,
        source_span: DecodeSourceSpan,
        work_units_charged: u64,
    ) -> Result<LeasedH265Picture, DecodeEngineError> {
        if picture.uses_tiles() {
            self.observed_tiles = true;
        }
        let is_main10 = picture.bit_depth() == 10;
        if is_main10 {
            self.observed_main10 = true;
        }
        let output_index = self.budget.reserve_output_picture()?;
        let (pixel_format, pixel_sha256) = if is_main10 {
            let bytes = picture
                .to_i420_10le()
                .ok_or(DecodeEngineError::MalformedInput)?;
            (H265_PIXEL_FORMAT_10BIT, ContentDigest::sha256(&bytes))
        } else {
            (
                H265_PIXEL_FORMAT,
                ContentDigest::new(DigestAlgorithm::Sha256, picture.i420_sha256()),
            )
        };
        let decoder_generation = if is_main10 {
            H265_SCALAR_DECODER_GENERATION_V3_MAIN10
        } else if picture.uses_tiles() {
            H265_SCALAR_DECODER_GENERATION_V2
        } else {
            H265_SCALAR_DECODER_GENERATION_V1
        };
        let lineage = DecodedFrameLineage {
            kernel: MediaKernelId::H265,
            decoder_generation,
            contract_digest: self.contract.digest(),
            stream_id: self.lease.stream_id,
            leased_generation: self.lease.leased_generation,
            output_index,
            decode_index: picture.decode_index(),
            width: picture.width(),
            height: picture.height(),
            pixel_format,
            pixel_sha256,
            source_span,
            work_units_charged,
        };
        Ok(LeasedH265Picture { picture, lineage })
    }
}

const fn map_h265_error(err: DecodeError) -> DecodeEngineError {
    match err {
        DecodeError::Limit => DecodeEngineError::LimitExceeded,
        DecodeError::Malformed | DecodeError::UnexpectedNal => DecodeEngineError::MalformedInput,
        DecodeError::Unsupported(_) => DecodeEngineError::UnsupportedFeature,
        DecodeError::MissingParameterSet => DecodeEngineError::MissingParameterSet,
        DecodeError::MissingReference => DecodeEngineError::MissingReference,
        DecodeError::IncompletePicture => DecodeEngineError::IncompletePicture,
    }
}
