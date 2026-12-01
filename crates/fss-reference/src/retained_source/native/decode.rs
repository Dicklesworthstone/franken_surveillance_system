#![forbid(unsafe_code)]
//! Bounded, privacy-screened decode from exact native source chunks and their predictors.

mod video;

use std::collections::BTreeSet;

use fss_codec_mjpeg::color::{RgbDecodeLimits, RgbDecodeReceipt, decode_rgb};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeError};
use fss_core::ContentDigest;
use fss_pack::{MediaChunkView, MediaCodec};

use super::{
    NativeFrameProvenance, NativePredictionChunk, NativeRetainedImport, RecordedDecodeError,
    corrupt,
};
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

const MAX_PREDICTION_PREDECESSORS: usize = 16;
const MAX_PREDICTION_SOURCE_BYTES: usize = 16 * 1024 * 1024;

struct VideoDecode {
    rgb: Vec<u8>,
    receipt: RgbDecodeReceipt,
    work: u64,
    prediction_start: Option<usize>,
    prediction_chain: Option<Vec<NativePredictionChunk>>,
}

impl<'owner, 'authority> NativeRetainedImport<'owner, 'authority> {
    /// Decode one exact source frame, applying privacy before any
    /// caller receives pixels. The enclosing owner must pass final `revalidate` before the
    /// caller may release a derivative. Video prediction can read a bounded predecessor
    /// chain under that same immutable authority, source identity and current privacy policy.
    /// The selected frame's coordinates and custody always remain local to this import.
    pub fn decode_frame(
        &self,
        index: usize,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<NativeMaskedFrame, RecordedDecodeError> {
        let check = || -> Result<(), RecordedDecodeError> {
            if cancelled() {
                return Err(RecordedDecodeError::Cancelled);
            }
            self.owner.admit()?;
            Ok(())
        };
        check()?;
        let media =
            MediaChunkView::parse(&self.source).map_err(|_| corrupt("native chunk is invalid"))?;
        let entry = media
            .frame_entry(index)
            .map_err(|_| corrupt("native frame index is unavailable"))?;
        let decoded = match media.codec() {
            MediaCodec::Mjpeg => {
                self.owner
                    .check_native_digest_available(entry.digest, true)?;
                if entry.payload_len > 16 * 1024 * 1024 {
                    return Err(RecordedDecodeError::Limit);
                }
                let encoded = media
                    .frame_bytes_verified(index)
                    .map_err(|_| RecordedDecodeError::CustodyMismatch)?;
                let (rgb, receipt, work) = jpeg(encoded, entry.digest, cancelled)?;
                VideoDecode {
                    rgb,
                    receipt,
                    work,
                    prediction_start: None,
                    prediction_chain: None,
                }
            }
            _ => self.decode_video(index, &media, &check)?,
        };
        check()?;
        let (rgb, receipt) = self
            .mask
            .mask_rgb_decode(&decoded.rgb, decoded.receipt)?
            .unwrap_or((decoded.rgb, decoded.receipt));
        check()?;
        let provenance = NativeFrameProvenance {
            root_id: self.root.root_id.clone(),
            root_record_digest: self.root.record_digest(),
            root_generation: self.root.generation,
            media_chunk_digest: self.import.import_id,
            import_metadata_digest: self.metadata_digest,
            import_commit_sequence: self.commit_sequence,
            sensor_id: self.import.sensor_id.clone(),
            stream_id: self.import.stream_id.clone(),
            stream_generation: self.stream_generation,
            frame_index: index,
            sequence: entry.sequence,
            host_receive_ns: entry.timestamp_ns.0,
            source_digest: entry.digest,
            source_bytes: entry.payload_len as u64,
            codec: media.codec(),
            flags: entry.flags,
            prediction_start: decoded.prediction_start,
            prediction_chain: decoded.prediction_chain,
            decoder_identity: ContentDigest::new(
                fss_core::DigestAlgorithm::Sha256,
                receipt.decoder,
            ),
            masked_rgb_sha256: ContentDigest::sha256(&rgb),
        };
        Ok(NativeMaskedFrame {
            rgb,
            dimensions: receipt.dimensions,
            provenance,
            decode_work_units: decoded.work,
        })
    }

    fn decode_video(
        &self,
        index: usize,
        media: &MediaChunkView<'_>,
        check: &dyn Fn() -> Result<(), RecordedDecodeError>,
    ) -> Result<VideoDecode, RecordedDecodeError> {
        let codec = media.codec();
        let selected = media
            .frame_entry(index)
            .map_err(|_| RecordedDecodeError::CustodyMismatch)?;
        let mut scan = video::PrefixScan::default();
        let available = |digest| {
            self.owner.check_native_digest_available(digest, true)?;
            Ok(())
        };
        // Preserve the exact same-chunk result and receipt identity; no predecessor
        // discovery is needed when this immutable source already contains its reset.
        if scan.include(media, index, check)?.is_some() {
            let range = video::VideoRange::open(media, index, check, available)?;
            let (rgb, receipt, work) = range.decode(codec, selected.digest, &self.mask, check)?;
            return Ok(VideoDecode {
                rgb,
                receipt,
                work,
                prediction_start: (range.first != index).then_some(range.first),
                prediction_chain: None,
            });
        }

        // Owners are retained until decode completes so borrowed source samples
        // cannot outlive their exact immutable chunks. Extra whole-object bytes are
        // bounded separately from the aggregate 64-frame / 16-MiB coded prefix.
        let mut predecessors: Vec<NativeRetainedImport<'owner, 'authority>> = Vec::new();
        let mut source_bytes = 0usize;
        let mut identities = BTreeSet::from([self.import.import_id]);
        loop {
            check()?;
            scan.admit_predecessor()?;
            if predecessors.len() >= MAX_PREDICTION_PREDECESSORS {
                return Err(RecordedDecodeError::Limit);
            }
            let remaining = MAX_PREDICTION_SOURCE_BYTES
                .checked_sub(source_bytes)
                .filter(|remaining| *remaining > 0)
                .ok_or(RecordedDecodeError::Limit)?;
            let successor = predecessors.last().unwrap_or(self);
            let previous = successor
                .prediction_predecessor(remaining)?
                .ok_or_else(|| video::missing_key(codec, 0))?;
            check()?;
            source_bytes = source_bytes
                .checked_add(previous.source.len())
                .filter(|total| *total <= MAX_PREDICTION_SOURCE_BYTES)
                .ok_or(RecordedDecodeError::Limit)?;
            if !identities.insert(previous.import.import_id) {
                return Err(RecordedDecodeError::CustodyMismatch);
            }
            verify_prediction_source(&previous, successor, &self.mask, codec)?;
            let previous_media = MediaChunkView::parse(&previous.source)
                .map_err(|_| corrupt("native predecessor chunk is invalid"))?;
            let end = previous_media
                .frame_count()
                .checked_sub(1)
                .ok_or(RecordedDecodeError::CustodyMismatch)?;
            let complete = scan.include(&previous_media, end, check)?.is_some();
            predecessors.push(previous);
            if complete {
                break;
            }
        }

        let sources: Vec<_> = predecessors
            .iter()
            .rev()
            .chain(std::iter::once(self))
            .collect();
        let chunks: Vec<_> = sources
            .iter()
            .map(|source| {
                MediaChunkView::parse(&source.source).map_err(|_| {
                    RecordedDecodeError::from(corrupt("native prediction chunk is invalid"))
                })
            })
            .collect::<Result<_, _>>()?;
        let range = video::VideoRange::open_chain(&chunks, index, check, available)?;
        if range.spans().len() != sources.len() || sources.len() < 2 {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let mut chain = Vec::with_capacity(sources.len());
        for span in range.spans() {
            check()?;
            let source = sources
                .get(span.chunk_index)
                .ok_or(RecordedDecodeError::InvalidReceipt)?;
            chain.push(source.prediction_chunk(span.first_frame_index, span.frame_count)?);
        }
        let (rgb, receipt, work) = range.decode(codec, selected.digest, &self.mask, check)?;
        check()?;
        Ok(VideoDecode {
            rgb,
            receipt,
            work,
            prediction_start: None,
            prediction_chain: Some(chain),
        })
    }
}

/// Same sensor labels or matching encoded bytes do not establish a shared decoder
/// state. Every join uses exact native identities and the same current mask/owner.
/// PrefixScan independently checks sequence, monotonic receive time and gaps.
fn verify_prediction_source<'owner, 'authority>(
    previous: &NativeRetainedImport<'owner, 'authority>,
    next: &NativeRetainedImport<'owner, 'authority>,
    mask: &MaskBinding,
    codec: MediaCodec,
) -> Result<(), RecordedDecodeError> {
    if !std::ptr::eq(previous.owner, next.owner)
        || previous.import.sensor_id != next.import.sensor_id
        || previous.import.stream_id != next.import.stream_id
        || previous.stream_generation != next.stream_generation
        || previous.import.adapter_id != next.import.adapter_id
        || previous.import.adapter_kind != next.import.adapter_kind
        || previous.import.adapter_generation != next.import.adapter_generation
    {
        return Err(corrupt("native prediction chain changed its exact source identity").into());
    }
    if previous.mask != *mask || next.mask != *mask {
        return Err(crate::ingest::privacy_mask::PrivacyMaskError::InvalidRecord.into());
    }
    let media = MediaChunkView::parse(&previous.source)
        .map_err(|_| corrupt("native predecessor chunk is invalid"))?;
    if media.codec() != codec
        || media.stream_id() != next.import.stream_id.as_str()
        || media.clock_basis() != fss_core::ClockBasis::HostMonotonic
    {
        return Err(RecordedDecodeError::CustodyMismatch);
    }
    Ok(())
}

fn jpeg(
    encoded: &[u8],
    digest: ContentDigest,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(Vec<u8>, RgbDecodeReceipt, u64), RecordedDecodeError> {
    let limits = RgbDecodeLimits::default();
    let mut budget =
        DecodeBudget::with_cancellation_probe(limits.rgb_work_bound().saturating_mul(2), cancelled);
    let image = match decode_rgb(
        encoded,
        digest.bytes(),
        ComponentInterpretation::YCbCr,
        limits,
        &mut budget,
    ) {
        Ok(image) => image,
        Err(DecodeError::Unsupported) => decode_rgb(
            encoded,
            digest.bytes(),
            ComponentInterpretation::Grayscale,
            limits,
            &mut budget,
        )
        .map_err(|error| {
            if matches!(error, DecodeError::Cancelled) {
                RecordedDecodeError::Cancelled
            } else {
                RecordedDecodeError::Codec(error)
            }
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
    source: ContentDigest,
    decoder: ContentDigest,
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
    dimensions: [u32; 2],
    mask: &MaskBinding,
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
    let i420 = ContentDigest::new(
        fss_core::DigestAlgorithm::Sha256,
        i420.finalize()
            .map_err(|_| RecordedDecodeError::InvalidReceipt)?,
    );
    let receipt = video_rgb_receipt(source.bytes(), decoder, i420, dimensions, &rgb);
    Ok((rgb, receipt))
}
