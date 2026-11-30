#![forbid(unsafe_code)]
//! Bounded, privacy-screened decode from exact members of one retained recording.

mod video;

use fss_codec_mjpeg::color::{RgbDecodeLimits, RgbDecodeReceipt, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeError};
use fss_core::ContentDigest;
use fss_pack::{MediaChunkView, MediaCodec};

use super::{NativeFrameProvenance, NativeRetainedImport, RecordedDecodeError, corrupt};
use crate::ingest::privacy_mask::MaskBinding;
use crate::ingest::recorded_decode::video_rgb::{i420_to_rgb, video_rgb_receipt};

/// Complete privacy-screened native RGB image. Raw decoded pixels never escape this owner.
pub struct NativeMaskedFrame {
    /// Pixels already projected through the current sensor privacy policy.
    pub rgb: Vec<u8>,
    /// Original decoded dimensions.
    pub dimensions: [u32; 2],
    /// Original source and exact decode/privacy identities.
    pub provenance: NativeFrameProvenance,
    /// Metered JPEG work, or admitted video source bytes plus output pixel count.
    pub decode_work_units: u64,
}

impl NativeRetainedImport<'_, '_> {
    /// Decode one exact source frame, applying privacy before any
    /// caller receives pixels. The enclosing owner must pass final `revalidate` before the
    /// caller may release a derivative. Video prediction is confined to verified members of this immutable chunk.
    pub fn decode_frame(
        &self, index: usize,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<NativeMaskedFrame, RecordedDecodeError> {
        let check = || -> Result<(), RecordedDecodeError> {
            if cancelled() { return Err(RecordedDecodeError::Cancelled); }
            self.owner.admit()?;
            Ok(())
        };
        check()?;
        let media = MediaChunkView::parse(&self.source).map_err(|_| corrupt("native chunk is invalid"))?;
        let entry = media.frame_entry(index).map_err(|_| corrupt("native frame index is unavailable"))?;
        let (rgb, receipt, work, prediction_start) = match media.codec() {
            MediaCodec::Mjpeg => {
                self.owner.check_native_digest_available(entry.digest, true)?;
                if entry.payload_len > 16 * 1024 * 1024 { return Err(RecordedDecodeError::Limit); }
                let encoded = media.frame_bytes_verified(index)
                    .map_err(|_| RecordedDecodeError::CustodyMismatch)?;
                let (rgb, receipt, work) = jpeg(encoded, entry.digest, cancelled)?;
                (rgb, receipt, work, None)
            }
            codec => {
                let range = video::VideoRange::open(&media, index, &check, |digest| {
                    self.owner.check_native_digest_available(digest, true)?;
                    Ok(())
                })?;
                let (rgb, receipt, work) = range.decode(codec, entry.digest, &self.mask, &check)?;
                (rgb, receipt, work, (range.first != index).then_some(range.first))
            }
        };
        check()?;
        let (rgb, receipt) = self.mask.mask_rgb_decode(&rgb, receipt)?.unwrap_or((rgb, receipt));
        check()?;
        let provenance = NativeFrameProvenance {
            root_id: self.root.root_id.clone(), root_record_digest: self.root.record_digest(),
            root_generation: self.root.generation, media_chunk_digest: self.import.import_id,
            import_metadata_digest: self.metadata_digest, import_commit_sequence: self.commit_sequence,
            sensor_id: self.import.sensor_id.clone(), stream_id: self.import.stream_id.clone(),
            stream_generation: self.stream_generation, frame_index: index,
            sequence: entry.sequence, host_receive_ns: entry.timestamp_ns.0,
            source_digest: entry.digest, source_bytes: entry.payload_len as u64,
            codec: media.codec(), flags: entry.flags, prediction_start,
            decoder_identity: ContentDigest::new(fss_core::DigestAlgorithm::Sha256, receipt.decoder),
            masked_rgb_sha256: ContentDigest::sha256(&rgb),
        };
        Ok(NativeMaskedFrame { rgb, dimensions: receipt.dimensions, provenance, decode_work_units: work })
    }
}

fn jpeg(
    encoded: &[u8], digest: ContentDigest, cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(Vec<u8>, RgbDecodeReceipt, u64), RecordedDecodeError> {
    let limits = RgbDecodeLimits::default();
    let mut budget = DecodeBudget::with_cancellation_probe(limits.rgb_work_bound().saturating_mul(2), cancelled);
    let image = match decode_rgb(encoded, digest.bytes(), ComponentInterpretation::YCbCr, limits, &mut budget) {
        Ok(image) => image,
        Err(DecodeError::Unsupported) => decode_rgb(encoded, digest.bytes(), ComponentInterpretation::Grayscale, limits, &mut budget)
            .map_err(|error| if matches!(error, DecodeError::Cancelled) {
                RecordedDecodeError::Cancelled
            } else {
                RecordedDecodeError::Codec(error)
            })?,
        Err(DecodeError::Cancelled) => return Err(RecordedDecodeError::Cancelled),
        Err(error) => return Err(error.into()),
    };
    Ok((image.pixels().to_vec(), image.receipt(), budget.used()))
}

/// Match the established recorded-video owner: mask every luma sample and every chroma
/// cell touching a masked pixel before RGB conversion. An RGB-only fill could disclose
/// the sensitive colour through an adjacent pixel sharing the same 4:2:0 chroma cell.
/// The outer RGB wrapper applies the declared final fill and binds the policy exactly once.
fn masked_video_rgb(
    source: ContentDigest, decoder: ContentDigest, luma: &[u8], cb: &[u8], cr: &[u8],
    dimensions: [u32; 2], mask: &MaskBinding,
) -> Result<(Vec<u8>, RgbDecodeReceipt), RecordedDecodeError> {
    let mut luma = luma.to_vec();
    let mut cb = cb.to_vec();
    let mut cr = cr.to_vec();
    mask.apply_luma(&mut luma, dimensions)?;
    mask.apply_chroma420(&mut cb, &mut cr, dimensions)?;
    let rgb = i420_to_rgb(&luma, &cb, &cr, dimensions)?;
    let mut i420 = fss_core::Sha256Hasher::new();
    for plane in [&luma, &cb, &cr] {
        i420.update(plane);
    }
    let i420 = ContentDigest::new(fss_core::DigestAlgorithm::Sha256,
        i420.finalize().map_err(|_| RecordedDecodeError::InvalidReceipt)?);
    let receipt = video_rgb_receipt(source.bytes(), decoder, i420, dimensions, &rgb);
    Ok((rgb, receipt))
}
