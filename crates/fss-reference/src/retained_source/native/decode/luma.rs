#![forbid(unsafe_code)]
//! Original decoder luma for the sealed native localization owner. No RGB conversion
//! or caller-supplied pixels participate, and no unmasked plane is publicly exposed.

use fss_codec_mjpeg::{
    ComponentInterpretation, DecodeBudget, DecodeError, DecodeLimits, decode_luma,
};
use fss_core::ContentDigest;
use fss_pack::{MediaChunkView, MediaCodec};

use super::{NativePredictionChunk, NativeRetainedImport, RecordedDecodeError as Error, corrupt};

/// Per-request native decode ceilings. Video bounds include every predictor picture;
/// JPEG work is metered by the codec. All axes also retain the native hard ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeLumaDecodeLimits {
    /// Maximum coded width or height, from 1 through 4,096.
    pub max_dimension: u32,
    /// Maximum coded luma samples per picture, from 1 through 4,194,304.
    pub max_pixels: u64,
    /// JPEG codec work, or video encoded-prefix bytes plus reconstructed luma samples.
    pub max_work_units: u64,
}

impl Default for NativeLumaDecodeLimits {
    fn default() -> Self {
        Self {
            max_dimension: 4096,
            max_pixels: 4_194_304,
            max_work_units: 100_000_000,
        }
    }
}

impl NativeLumaDecodeLimits {
    pub(in crate::retained_source::native) fn validate(self) -> Result<(), Error> {
        if !(1..=4096).contains(&self.max_dimension)
            || !(1..=4_194_304).contains(&self.max_pixels)
            || self.max_work_units == 0
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
}

pub(in crate::retained_source::native) struct LumaPlane {
    pub pixels: Vec<u8>,
    pub dimensions: [u32; 2],
    pub decoder_identity: ContentDigest,
    pub interpretation: &'static str,
    pub work: u64,
}

pub(in crate::retained_source::native) struct NativeLumaFrame {
    pub plane: LumaPlane,
    pub prediction_start: Option<usize>,
    pub prediction_chain: Option<Vec<NativePredictionChunk>>,
}

impl NativeRetainedImport<'_, '_> {
    /// Kept inside the native owner so an unmasked image cannot escape to a caller.
    pub(in crate::retained_source::native) fn decode_luma(
        &self,
        index: usize,
        limits: NativeLumaDecodeLimits,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<NativeLumaFrame, Error> {
        limits.validate()?;
        let check = || -> Result<(), Error> {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            self.owner.admit()?;
            Ok(())
        };
        check()?;
        let media = MediaChunkView::parse(&self.source)
            .map_err(|_| corrupt("native luma source chunk is invalid"))?;
        let entry = media
            .frame_entry(index)
            .map_err(|_| Error::CustodyMismatch)?;
        let decoded = match media.codec() {
            MediaCodec::Mjpeg => {
                self.owner
                    .check_native_digest_available(entry.digest, true)?;
                if entry.payload_len > 16 * 1024 * 1024 {
                    return Err(Error::Limit);
                }
                let bytes = media
                    .frame_bytes_verified(index)
                    .map_err(|_| Error::CustodyMismatch)?;
                NativeLumaFrame {
                    plane: jpeg(bytes, entry.digest, limits, cancelled)?,
                    prediction_start: None,
                    prediction_chain: None,
                }
            }
            codec => {
                // Reuse the RGB owner's exact bounded predictor resolution, including
                // event holds and every predecessor's final immutable rehash registration.
                let decoded = self.decode_video(index, &media, &check, |range| {
                    range.decode_luma(codec, limits, &check)
                })?;
                NativeLumaFrame {
                    plane: decoded.pixels,
                    prediction_start: decoded.prediction_start,
                    prediction_chain: decoded.prediction_chain,
                }
            }
        };
        check()?;
        Ok(decoded)
    }
}

fn jpeg(
    bytes: &[u8],
    digest: ContentDigest,
    limits: NativeLumaDecodeLimits,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<LumaPlane, Error> {
    let limits_codec = DecodeLimits {
        maximum_dimension: limits.max_dimension,
        maximum_pixels: limits.max_pixels as usize,
        ..DecodeLimits::default()
    };
    // A failed YCbCr interpretation and a grayscale retry share this one allowance.
    let mut budget = DecodeBudget::with_cancellation_probe(limits.max_work_units, cancelled);
    let image = match decode_luma(
        bytes,
        digest.bytes(),
        ComponentInterpretation::YCbCr,
        limits_codec,
        &mut budget,
    ) {
        Ok(image) => image,
        Err(DecodeError::Unsupported) => decode_luma(
            bytes,
            digest.bytes(),
            ComponentInterpretation::Grayscale,
            limits_codec,
            &mut budget,
        )
        .map_err(codec_error)?,
        Err(error) => return Err(codec_error(error)),
    };
    let receipt = image.receipt();
    let interpretation = match receipt.interpretation {
        ComponentInterpretation::YCbCr => "jpeg_ycbcr_y",
        ComponentInterpretation::Grayscale => "jpeg_grayscale",
    };
    Ok(LumaPlane {
        pixels: image.pixels().to_vec(),
        dimensions: image.dimensions(),
        decoder_identity: ContentDigest::new(fss_core::DigestAlgorithm::Sha256, receipt.decoder),
        interpretation,
        work: budget.used(),
    })
}

fn codec_error(error: DecodeError) -> Error {
    if matches!(error, DecodeError::Cancelled) {
        Error::Cancelled
    } else {
        Error::Codec(error)
    }
}
