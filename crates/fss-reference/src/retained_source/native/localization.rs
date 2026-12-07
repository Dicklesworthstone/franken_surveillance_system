#![forbid(unsafe_code)]
//! Read-only camera-pose proposals from exact native daemon source evidence. Decoded
//! luma stays inside this owner, privacy excludes whole descriptor footprints, and every
//! source/predictor is revalidated before a complete result can escape. This is neither
//! calibration adoption nor a certificate of the physical accuracy of the supplied map.

mod receipt;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, LedgerAnchor, SensorId, StreamId,
};
use fss_geometry::{GeometryError, WorkBudget};
use fss_pack::{MediaChunkView, MediaCodec};
use fss_twin::localization::native::{GrayImage, ImageLocalization, localize_gray_frame};
use fss_twin::localization::{ImageIdentity, LocalizationOutcome};
use fss_twin::rectification::{
    RawFrameIdentity, RawGrayFrame, RectificationPlan, RectificationReceipt, localize_raw_frame,
};

pub use super::decode::luma::NativeLumaDecodeLimits;
use super::{NativePredictionChunk, NativeRetainedImport, RetainedSource};
use crate::ingest::privacy_mask::MASK_FILL_LUMA;
use crate::ingest::recorded_decode::RecordedDecodeError;
use crate::ingest::twin_localization::{
    RecordedImageMode, RecordedLocalizationError, RecordedLocalizationPlan, allowed_mask,
    validate_options,
};

/// Canonical native source, image interpretation, privacy and candidate receipt.
pub const RECEIPT_DOMAIN: &str = "fss.native_twin_localization_receipt.v1";
/// One original exposure, independent of decoder, masking, image grid or rectification.
pub const EXPOSURE_DOMAIN: &str = "fss.native_twin_localization_exposure.v1";
/// Exact selected native luma decode and its complete predictor/source lineage.
pub const LUMA_RECEIPT_DOMAIN: &str = "fss.native_luma_decode_receipt.v1";
/// Hard complete-result ceiling, including all extraction decisions and pose candidates.
pub const MAX_RECEIPT_BYTES: usize = 256 * 1024;

type Result<T> = std::result::Result<T, RecordedLocalizationError>;

/// Readable source provenance in a sealed native localization result. There is no
/// fabricated SensorCapsule: the identities are the canonical native GOP and frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeLumaProvenance {
    /// Exact live GOP publication selected by the caller.
    pub root_id: String,
    /// Canonical catalog descriptor digest.
    pub root_record_digest: ContentDigest,
    /// Current canonical publication generation.
    pub root_generation: u64,
    /// Complete original FSMC chunk digest and native import identity.
    pub media_chunk_digest: ContentDigest,
    /// Exact FSPP import descriptor digest.
    pub import_metadata_digest: ContentDigest,
    /// Commit sequence of this native import declaration.
    pub import_commit_sequence: u64,
    /// Canonically bound sensor, never inferred from a sanitized root name.
    pub sensor_id: SensorId,
    /// Original logical stream.
    pub stream_id: StreamId,
    /// Native adapter stream generation.
    pub stream_generation: u64,
    /// Zero-based requested frame index in this exact chunk.
    pub frame_index: usize,
    /// Original source frame sequence.
    pub sequence: u64,
    /// Original host-monotonic receive time; not a UTC or capture-time assertion.
    pub host_receive_ns: i128,
    /// Digest of the exact selected encoded frame bytes.
    pub source_digest: ContentDigest,
    /// Byte length of that original encoded frame.
    pub source_bytes: u64,
    /// Native codec, retaining its source interpretation.
    pub codec: MediaCodec,
    /// Original source frame flags.
    pub flags: u16,
    /// First predictor when the complete range stays in this chunk.
    pub prediction_start: Option<usize>,
    /// Existing exact oldest-to-selected predictor closure, including event holds if any.
    pub prediction_chain: Option<Vec<NativePredictionChunk>>,
    /// Actual luma decoder identity, separate from current privacy and geometry transforms.
    pub decoder_identity: ContentDigest,
    /// Original native decoded dimensions before rectification.
    pub dimensions: [u32; 2],
    /// Hash of the complete privacy-screened original luma plane.
    pub masked_luma_sha256: ContentDigest,
    /// Exact current mask binding, including the explicit no-policy marker.
    pub mask_binding: ContentDigest,
    /// Current policy digest, absent exactly when no policy is declared.
    pub mask_policy: Option<ContentDigest>,
    /// Original-exposure identity, unchanged by image interpretation or privacy changes.
    pub exposure: ContentDigest,
    /// Hash of the complete native luma receipt included in the localization receipt.
    pub decode_receipt: ContentDigest,
}

impl NativeLumaProvenance {
    fn encode_lineage(&self, e: &mut CanonicalEncoder) {
        e.text(&self.root_id);
        e.digest(self.root_record_digest);
        e.u64(self.root_generation);
        e.digest(self.media_chunk_digest);
        e.digest(self.import_metadata_digest);
        e.u64(self.import_commit_sequence);
        self.sensor_id.encode_canonical(e);
        self.stream_id.encode_canonical(e);
        e.u64(self.stream_generation);
        e.u64(self.frame_index as u64);
        e.u64(self.sequence);
        e.i128(self.host_receive_ns);
        e.digest(self.source_digest);
        e.u64(self.source_bytes);
        e.u8(self.codec.to_tag());
        e.u32(u32::from(self.flags));
        e.bool(self.prediction_start.is_some());
        if let Some(first) = self.prediction_start {
            e.u64(first as u64);
        }
        e.bool(self.prediction_chain.is_some());
        if let Some(chain) = &self.prediction_chain {
            e.u64(chain.len() as u64);
            for source in chain {
                source.encode_canonical(e);
            }
        }
        e.digest(self.decoder_identity);
        for dimension in self.dimensions {
            e.u32(dimension);
        }
        e.digest(self.masked_luma_sha256);
        e.digest(self.mask_binding);
        e.bool(self.mask_policy.is_some());
        if let Some(policy) = self.mask_policy {
            e.digest(policy);
        }
        e.digest(self.exposure);
    }
}

/// Complete immutable source-bound proposal. Construction and final custody validation
/// belong to this owner; no mutable result accessor or decoded image is exposed.
pub struct NativeLocalization {
    source: NativeLumaProvenance,
    source_anchor: LedgerAnchor,
    result: ImageLocalization,
    rectification: Option<RectificationReceipt>,
    geometry_work: u64,
    decode_work: u64,
    encoded: Vec<u8>,
    digest: ContentDigest,
}

impl NativeLocalization {
    /// Exact source, predictor, decoder and current privacy lineage.
    pub fn source(&self) -> &NativeLumaProvenance {
        &self.source
    }
    /// Single immutable authority cut used by every source and policy read.
    pub fn source_anchor(&self) -> &LedgerAnchor {
        &self.source_anchor
    }
    /// Actual native extraction, matching and pose-search outcome, including abstention.
    pub fn result(&self) -> &ImageLocalization {
        &self.result
    }
    /// Complete raw-to-pinhole lineage when explicitly requested.
    pub fn rectification(&self) -> Option<&RectificationReceipt> {
        self.rectification.as_ref()
    }
    /// Geometry, mask/hash and receipt allowance consumed by this composition.
    pub fn geometry_work(&self) -> u64 {
        self.geometry_work
    }
    /// Actual JPEG codec work or video prefix bytes plus reconstructed samples.
    pub fn decode_work(&self) -> u64 {
        self.decode_work
    }
    /// Canonical complete result bytes. The receipt is a proposal, not a publication.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
    /// Precomputed receipt digest, requiring no callbacks after final custody validation.
    pub fn digest(&self) -> ContentDigest {
        self.digest
    }
}

/// Localize one exact native daemon exposure against an owner-pinned twin and atlas.
///
/// The source and all predictor chunks must already belong to the immutable reader;
/// this method adds no writer or publication handle. Every geometry/decode callback
/// and receipt serialization finishes before the owner's final authority/source fence.
/// Callers that do further work before releasing a derivative must revalidate their
/// immutable source owner again. No success implies calibration adoption or activation.
#[allow(clippy::result_large_err)]
pub fn localize_native_frame(
    source: &NativeRetainedImport<'_, '_>,
    frame_index: usize,
    plan: RecordedLocalizationPlan<'_>,
    decode_limits: NativeLumaDecodeLimits,
    geometry: &mut WorkBudget<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<NativeLocalization> {
    check(source, cancelled)?;
    decode_limits.validate()?;
    validate_options(plan.options)?;
    if plan.atlas.twin_digest() != plan.twin.digest() || frame_index >= source.frame_count() {
        return Err(RecordedLocalizationError::SourceMismatch);
    }
    let work_start = geometry.used();
    geometry.charge(MAX_RECEIPT_BYTES as u64)?;
    // Freeze/admit lens interpretation before decoding or allocating feature grids.
    let rectifier = match plan.image {
        RecordedImageMode::Pinhole(camera) => {
            if camera.image_domain == [0; 32] {
                return Err(RecordedLocalizationError::InvalidRequest);
            }
            None
        }
        RecordedImageMode::Raw(spec) => Some(RectificationPlan::compile(spec, geometry)?),
    };
    let expected_dimensions = match plan.image {
        RecordedImageMode::Pinhole(camera) => camera.intrinsics.dimensions(),
        RecordedImageMode::Raw(spec) => spec.source.dimensions(),
    };
    if expected_dimensions
        .iter()
        .any(|axis| *axis > decode_limits.max_dimension)
        || u64::from(expected_dimensions[0]) * u64::from(expected_dimensions[1])
            > decode_limits.max_pixels
    {
        return Err(RecordedDecodeError::Limit.into());
    }
    let source_anchor = source.owner.current_anchor().clone();
    let mut decoded = source.decode_luma(frame_index, decode_limits, cancelled)?;
    if decoded.plane.dimensions != expected_dimensions {
        return Err(RecordedLocalizationError::SourceMismatch);
    }
    let allowed = allowed_mask(&source.mask, decoded.plane.dimensions, geometry)?;
    if decoded.plane.pixels.len() != allowed.len() {
        return Err(RecordedLocalizationError::SourceMismatch);
    }
    // The same admitted grid controls both masking and whole descriptor support. Mask
    // edges cannot manufacture visible feature support inside a prohibited footprint.
    geometry.charge(decoded.plane.pixels.len() as u64)?;
    for (pixel, permitted) in decoded.plane.pixels.iter_mut().zip(&allowed) {
        if *permitted == 0 {
            *pixel = MASK_FILL_LUMA;
        }
    }
    geometry.charge(decoded.plane.pixels.len() as u64)?;
    let luma = ContentDigest::sha256(&decoded.plane.pixels);
    let media =
        MediaChunkView::parse(&source.source).map_err(|_| RecordedDecodeError::CustodyMismatch)?;
    let entry = media
        .frame_entry(frame_index)
        .map_err(|_| RecordedDecodeError::CustodyMismatch)?;
    let exposure = receipt::exposure(
        &source.import.sensor_id,
        &source.import.stream_id,
        source.stream_generation,
        entry.sequence,
        entry.timestamp_ns.0,
        entry.digest,
    )?;
    let mut provenance = NativeLumaProvenance {
        root_id: source.root.root_id.clone(),
        root_record_digest: source.root.record_digest(),
        root_generation: source.root.generation,
        media_chunk_digest: source.import.import_id,
        import_metadata_digest: source.metadata_digest,
        import_commit_sequence: source.commit_sequence,
        sensor_id: source.import.sensor_id.clone(),
        stream_id: source.import.stream_id.clone(),
        stream_generation: source.stream_generation,
        frame_index,
        sequence: entry.sequence,
        host_receive_ns: entry.timestamp_ns.0,
        source_digest: entry.digest,
        source_bytes: entry.payload_len as u64,
        codec: media.codec(),
        flags: entry.flags,
        prediction_start: decoded.prediction_start,
        prediction_chain: decoded.prediction_chain,
        decoder_identity: decoded.plane.decoder_identity,
        dimensions: decoded.plane.dimensions,
        masked_luma_sha256: luma,
        mask_binding: source.mask.digest(),
        mask_policy: source.mask.policy_digest(),
        exposure,
        decode_receipt: ContentDigest::sha256(&[]),
    };
    let luma_receipt = receipt::luma(
        &provenance,
        decoded.plane.interpretation,
        decode_limits,
        decoded.plane.work,
    )?;
    provenance.decode_receipt = ContentDigest::sha256(&luma_receipt);
    let (result, rectification) = match (plan.image, rectifier.as_ref()) {
        (RecordedImageMode::Pinhole(camera), None) => {
            let image = GrayImage::new(
                ImageIdentity {
                    exposure: exposure.bytes(),
                    pixels: luma.bytes(),
                    image_domain: camera.image_domain,
                    dimensions: decoded.plane.dimensions,
                },
                &decoded.plane.pixels,
                &allowed,
                geometry,
            )?;
            (
                localize_gray_frame(
                    plan.atlas,
                    plan.twin,
                    &image,
                    camera,
                    plan.options,
                    geometry,
                )?,
                None,
            )
        }
        (RecordedImageMode::Raw(spec), Some(rectifier)) => {
            geometry.charge(allowed.len() as u64)?;
            let raw = RawGrayFrame::new(
                RawFrameIdentity {
                    exposure: exposure.bytes(),
                    storage: luma.bytes(),
                    allowed_mask: ContentDigest::sha256(&allowed).bytes(),
                    image_domain: spec.source_domain,
                    calibration: spec.calibration,
                    dimensions: decoded.plane.dimensions,
                    row_stride: decoded.plane.dimensions[0],
                    range: spec.range,
                },
                &decoded.plane.pixels,
                &allowed,
                geometry,
            )?;
            let result = localize_raw_frame(
                plan.atlas,
                plan.twin,
                rectifier,
                &raw,
                plan.options,
                geometry,
            )?;
            (result.result, Some(result.rectification))
        }
        _ => return Err(RecordedLocalizationError::InvalidRequest),
    };
    if let LocalizationOutcome::GeometricFailure(
        e @ (GeometryError::Cancelled | GeometryError::BudgetExhausted),
    ) = result.localization.outcome
    {
        return Err(e.into());
    }
    let geometry_work = geometry.used() - work_start;
    let encoded = receipt::localization(
        &provenance,
        &source_anchor,
        &luma_receipt,
        plan,
        &result,
        rectification.as_ref(),
        geometry_work,
        decoded.plane.work,
    )?;
    let digest = ContentDigest::sha256(&encoded);
    // No caller-controlled callback or geometry charge may occur after this final fence.
    // Rechecking only the selected chunk is insufficient: the immutable owner rehashes
    // every predecessor and verifies current catalog, deletion and privacy authority.
    geometry.charge(0)?;
    check(source, cancelled)?;
    source.revalidate_mask()?;
    source
        .owner
        .revalidate()
        .map_err(RecordedDecodeError::from)?;
    Ok(NativeLocalization {
        source: provenance,
        source_anchor,
        result,
        rectification,
        geometry_work,
        decode_work: decoded.plane.work,
        encoded,
        digest,
    })
}

#[allow(clippy::result_large_err)]
fn check(
    source: &NativeRetainedImport<'_, '_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<()> {
    if cancelled() {
        return Err(RecordedLocalizationError::Cancelled);
    }
    source.owner.admit().map_err(RecordedDecodeError::from)?;
    Ok(())
}
