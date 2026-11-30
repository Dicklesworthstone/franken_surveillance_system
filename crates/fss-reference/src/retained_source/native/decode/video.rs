#![forbid(unsafe_code)]
//! Reconstruct a selected access unit within one verified, continuous native chunk.

use fss_codec_mjpeg::color::RgbDecodeReceipt;
use fss_core::ContentDigest;
use fss_pack::{
    MEDIA_FRAME_FLAG_DISCONTINUITY, MEDIA_FRAME_FLAG_KEYFRAME, MediaChunkView, MediaCodec,
};

use super::{MaskBinding, RecordedDecodeError as Error, masked_video_rgb};
use crate::ingest::recorded_decode::{
    h264::h264_decoder_identity,
    h265::{h265_decoder_identity, h265_tiles_decoder_identity},
    video_access_unit::{self as unit, UnitError},
};

const MAX_FRAMES: usize = 64;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_NALS_PER_FRAME: usize = 4096;
// Bound coded pixels before allocating/decoding, including frames discarded during prediction.
const MAX_RANGE_PIXELS: u64 = 128 * 1024 * 1024;
const MAX_PICTURE_PIXELS: u64 = 4_194_304;

pub(super) struct VideoRange<'a> {
    pub(super) first: usize,
    samples: Vec<&'a [u8]>,
    bytes: usize,
}

impl<'a> VideoRange<'a> {
    pub(super) fn open(
        media: &MediaChunkView<'a>,
        target: usize,
        check: &dyn Fn() -> Result<(), Error>,
        available: impl Fn(ContentDigest) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let entry_at = |index| media.frame_entry(index).map_err(|_| Error::CustodyMismatch);
        let mut first = target;
        loop {
            check()?;
            let entry = entry_at(first)?;
            if entry.flags & MEDIA_FRAME_FLAG_KEYFRAME != 0 {
                break;
            }
            if entry.flags & MEDIA_FRAME_FLAG_DISCONTINUITY != 0 {
                return Err(gap(media.codec(), first));
            }
            if first == 0 {
                return Err(missing_key(media.codec(), first));
            }
            if target - first + 1 == MAX_FRAMES {
                return Err(Error::Limit);
            }
            first -= 1;
        }
        let mut samples = Vec::with_capacity(target - first + 1);
        let mut bytes = 0usize;
        let mut last: Option<u64> = None;
        for index in first..=target {
            check()?;
            let entry = entry_at(index)?;
            if last.is_some_and(|sequence| sequence.checked_add(1) != Some(entry.sequence)) {
                return Err(gap(media.codec(), index));
            }
            last = Some(entry.sequence);
            bytes = bytes
                .checked_add(entry.payload_len as usize)
                .filter(|size| *size <= MAX_BYTES)
                .ok_or(Error::Limit)?;
            available(entry.digest)?;
            samples.push(
                media
                    .frame_bytes_verified(index)
                    .map_err(|_| Error::CustodyMismatch)?,
            );
        }
        Ok(Self {
            first,
            samples,
            bytes,
        })
    }

    pub(super) fn decode(
        &self,
        codec: MediaCodec,
        source: ContentDigest,
        mask: &MaskBinding,
        check: &dyn Fn() -> Result<(), Error>,
    ) -> Result<(Vec<u8>, RgbDecodeReceipt, u64), Error> {
        let count = self.samples.len() as u64;
        let max_pixels = MAX_PICTURE_PIXELS.min(MAX_RANGE_PIXELS / count);
        let (rgb, receipt, pixels) = match codec {
            MediaCodec::H264 => {
                let decoder = fss_codec_h264::Decoder::new(fss_codec_h264::DecoderLimits {
                    max_pictures: count,
                    max_macroblocks: (max_pixels / 256) as u32,
                    ..Default::default()
                })?;
                let (p, pixels) = self.reconstruct(
                    decoder,
                    codec,
                    check,
                    unit::h264,
                    fss_codec_h264::Decoder::finish,
                    |p| (p.decode_index(), p.is_idr(), p.width(), p.height()),
                )?;
                let (rgb, receipt) = masked_video_rgb(
                    source,
                    h264_decoder_identity(),
                    p.luma(),
                    p.cb(),
                    p.cr(),
                    [p.width(), p.height()],
                    mask,
                )?;
                (rgb, receipt, pixels)
            }
            MediaCodec::H265 => {
                let decoder = fss_codec_h265::Decoder::new(fss_codec_h265::DecoderLimits {
                    max_pictures: count,
                    max_luma_samples: max_pixels,
                    ..Default::default()
                })?;
                let (p, pixels) = self.reconstruct(
                    decoder,
                    codec,
                    check,
                    |d, nals, checkpoint| {
                        let decoded = unit::h265(d, nals, checkpoint)?;
                        if decoded.skipped_rasl {
                            return Err(UnitError::Boundary);
                        }
                        Ok(decoded.output)
                    },
                    fss_codec_h265::Decoder::finish,
                    |p| (p.decode_index(), p.is_irap(), p.width(), p.height()),
                )?;
                let decoder_id = if p.uses_tiles() {
                    h265_tiles_decoder_identity()
                } else {
                    h265_decoder_identity()
                };
                let (rgb, receipt) = masked_video_rgb(
                    source,
                    decoder_id,
                    p.luma(),
                    p.cb(),
                    p.cr(),
                    [p.width(), p.height()],
                    mask,
                )?;
                (rgb, receipt, pixels)
            }
            MediaCodec::Mjpeg => return Err(Error::UnsupportedMedia),
        };
        Ok((rgb, receipt, self.bytes as u64 + pixels))
    }

    fn reconstruct<D, P, E>(
        &self,
        mut decoder: D,
        codec: MediaCodec,
        check: &dyn Fn() -> Result<(), Error>,
        mut feed: impl FnMut(
            &mut D,
            &[&[u8]],
            &mut dyn FnMut() -> Result<(), ()>,
        ) -> Result<Vec<P>, UnitError<E>>,
        finish: impl FnOnce(&mut D) -> Result<Vec<P>, E>,
        metadata: impl Fn(&P) -> (u64, bool, u32, u32),
    ) -> Result<(P, u64), Error>
    where
        Error: From<E>,
    {
        let count = self.samples.len();
        let mut seen = vec![false; count];
        let mut selected = None;
        let mut pixels = 0;
        // Display order can differ from source order. Keep the requested decode index only.
        let mut observe = |pictures: Vec<P>| -> Result<(), Error> {
            for p in pictures {
                check()?;
                let (offset, key, width, height) = metadata(&p);
                let offset = usize::try_from(offset).map_err(|_| Error::InvalidReceipt)?;
                let delivered = seen.get_mut(offset).ok_or(Error::InvalidReceipt)?;
                if *delivered || key != (offset == 0) {
                    return Err(Error::InvalidReceipt);
                }
                *delivered = true;
                pixels += u64::from(width) * u64::from(height);
                if offset + 1 == count {
                    selected = Some(p);
                }
            }
            Ok(())
        };
        for (offset, bytes) in self.samples.iter().enumerate() {
            check()?;
            let index = self.first + offset;
            let nals = sample_nals(bytes, codec, index, offset == 0, check)?;
            let mut refusal = None;
            let output = feed(&mut decoder, &nals, &mut || {
                check().map_err(|error| {
                    refusal = Some(error);
                })
            })
            .map_err(|error| match error {
                UnitError::Codec(e) => Error::from(e),
                UnitError::Boundary => boundary(codec, index),
                UnitError::Cancelled => refusal.unwrap_or(Error::Cancelled),
            })?;
            observe(output)?;
        }
        check()?;
        observe(finish(&mut decoder)?)?;
        if seen.contains(&false) {
            return Err(boundary(codec, self.first + count - 1));
        }
        Ok((selected.ok_or(Error::InvalidReceipt)?, pixels))
    }
}

fn sample_nals<'a>(
    bytes: &'a [u8],
    codec: MediaCodec,
    index: usize,
    first: bool,
    check: &dyn Fn() -> Result<(), Error>,
) -> Result<Vec<&'a [u8]>, Error> {
    let mut nals = Vec::new();
    let mut config = 0u8;
    let mut has_slice = false;
    // Both codecs use identical Annex-B start code framing.
    for nal in fss_codec_h264::annex_b_nal_units(bytes) {
        check()?;
        if nals.len() == MAX_NALS_PER_FRAME {
            return Err(Error::Limit);
        }
        let header = *nal.first().ok_or_else(|| boundary(codec, index))?;
        let (param, slice_key) = match codec {
            MediaCodec::H264 => match header & 31 {
                7 => (1, None),
                8 => (2, None),
                5 => (0, Some(true)),
                1..=4 => (0, Some(false)),
                _ => (0, None),
            },
            MediaCodec::H265 => match (header >> 1) & 63 {
                32 => (4, None),
                33 => (1, None),
                34 => (2, None),
                16..=21 => (0, Some(true)),
                0..=31 => (0, Some(false)),
                _ => (0, None),
            },
            MediaCodec::Mjpeg => return Err(Error::UnsupportedMedia),
        };
        config |= param;
        if let Some(key) = slice_key {
            if first && (!key || config != if codec == MediaCodec::H264 { 3 } else { 7 }) {
                return Err(missing_key(codec, index));
            }
            if !first && key {
                return Err(boundary(codec, index));
            }
            has_slice = true;
        }
        nals.push(nal);
    }
    if !has_slice {
        return Err(boundary(codec, index));
    }
    Ok(nals)
}

fn gap(codec: MediaCodec, segment: usize) -> Error {
    match codec {
        MediaCodec::H264 => Error::H264SourceGap { segment },
        MediaCodec::H265 => Error::H265SourceGap { segment },
        MediaCodec::Mjpeg => Error::UnsupportedMedia,
    }
}
fn missing_key(codec: MediaCodec, segment: usize) -> Error {
    match codec {
        MediaCodec::H264 => Error::H264RangeNotIdr { segment },
        MediaCodec::H265 => Error::H265RangeNotIrap { segment },
        MediaCodec::Mjpeg => Error::UnsupportedMedia,
    }
}
fn boundary(codec: MediaCodec, segment: usize) -> Error {
    match codec {
        MediaCodec::H264 => Error::H264AccessUnit { segment },
        MediaCodec::H265 => Error::H265AccessUnit { segment },
        MediaCodec::Mjpeg => Error::UnsupportedMedia,
    }
}

#[cfg(test)]
mod tests;
