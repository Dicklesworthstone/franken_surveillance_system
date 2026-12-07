#![forbid(unsafe_code)]
//! Reconstruct one exact access unit from a bounded, verified native prediction prefix.

use fss_codec_mjpeg::color::RgbDecodeReceipt;
use fss_core::{ClockBasis, ContentDigest};
use fss_pack::{
    MEDIA_FRAME_FLAG_DISCONTINUITY, MEDIA_FRAME_FLAG_KEYFRAME, MediaChunkView, MediaCodec,
    MediaFrameEntry,
};

use super::luma::{LumaPlane, NativeLumaDecodeLimits};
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

/// One selected portion of an input chunk, in decode order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChunkSpan {
    pub(super) chunk_index: usize,
    pub(super) first_frame_index: usize,
    pub(super) frame_count: usize,
}

/// One cumulative backward scan, shared across every source chunk. Flags choose a
/// possible reset; the native codec still has to validate complete configured pictures.
#[derive(Default)]
pub(super) struct PrefixScan {
    frames: usize,
    bytes: usize,
    next: Option<MediaFrameEntry>,
    complete: bool,
}

impl PrefixScan {
    pub(super) fn include(
        &mut self,
        media: &MediaChunkView<'_>,
        end: usize,
        check: &dyn Fn() -> Result<(), Error>,
    ) -> Result<Option<usize>, Error> {
        if self.complete {
            return Err(Error::InvalidReceipt);
        }
        let mut index = end;
        loop {
            check()?;
            let entry = media
                .frame_entry(index)
                .map_err(|_| Error::CustodyMismatch)?;
            if self.next.is_some_and(|next| {
                entry.sequence.checked_add(1) != Some(next.sequence)
                    || entry.timestamp_ns > next.timestamp_ns
            }) {
                return Err(gap(media.codec(), index));
            }
            self.frames = self
                .frames
                .checked_add(1)
                .filter(|count| *count <= MAX_FRAMES)
                .ok_or(Error::Limit)?;
            self.bytes = self
                .bytes
                .checked_add(entry.payload_len as usize)
                .filter(|bytes| *bytes <= MAX_BYTES)
                .ok_or(Error::Limit)?;
            self.next = Some(entry);
            if entry.flags & MEDIA_FRAME_FLAG_KEYFRAME != 0 {
                self.complete = true;
                return Ok(Some(index));
            }
            if entry.flags & MEDIA_FRAME_FLAG_DISCONTINUITY != 0 {
                return Err(gap(media.codec(), index));
            }
            if index == 0 {
                return Ok(None);
            }
            index -= 1;
        }
    }

    /// Refuse before opening another immutable object if no further sample fits.
    pub(super) fn admit_predecessor(&self) -> Result<(), Error> {
        if self.complete || self.frames >= MAX_FRAMES || self.bytes >= MAX_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
}

struct VideoSample<'a> {
    bytes: &'a [u8],
    frame_index: usize,
}

pub(super) struct VideoRange<'a> {
    pub(super) first: usize,
    samples: Vec<VideoSample<'a>>,
    bytes: usize,
    spans: Vec<ChunkSpan>,
}

impl<'a> VideoRange<'a> {
    pub(super) fn open(
        media: &MediaChunkView<'a>,
        target: usize,
        check: &dyn Fn() -> Result<(), Error>,
        available: impl Fn(ContentDigest) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::open_chain(std::slice::from_ref(media), target, check, available)
    }

    /// Chunks are ordered oldest-to-target. Only the final chunk uses the target
    /// index; each necessary predecessor contributes through its final frame.
    /// Every input's source authority and privacy identity is checked by the native
    /// owner before this pure byte-prefix operation may run.
    pub(super) fn open_chain(
        media: &[MediaChunkView<'a>],
        target: usize,
        check: &dyn Fn() -> Result<(), Error>,
        available: impl Fn(ContentDigest) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let selected = media.last().ok_or(Error::InvalidReceipt)?;
        let codec = selected.codec();
        if !matches!(codec, MediaCodec::H264 | MediaCodec::H265)
            || selected.clock_basis() != ClockBasis::HostMonotonic
        {
            return Err(Error::UnsupportedMedia);
        }
        let mut scan = PrefixScan::default();
        let mut start = None;
        for chunk_index in (0..media.len()).rev() {
            check()?;
            let chunk = &media[chunk_index];
            if chunk.codec() != codec
                || chunk.stream_id() != selected.stream_id()
                || chunk.clock_basis() != selected.clock_basis()
            {
                return Err(Error::CustodyMismatch);
            }
            let end = if chunk_index + 1 == media.len() {
                target
            } else {
                chunk
                    .frame_count()
                    .checked_sub(1)
                    .ok_or(Error::CustodyMismatch)?
            };
            if let Some(first) = scan.include(chunk, end, check)? {
                start = Some((chunk_index, first));
                break;
            }
        }
        let (first_chunk, first) = start.ok_or_else(|| missing_key(codec, 0))?;
        let mut samples = Vec::with_capacity(scan.frames);
        let mut spans = Vec::with_capacity(media.len() - first_chunk);
        for (chunk_index, chunk) in media.iter().enumerate().skip(first_chunk) {
            let first_frame_index = if chunk_index == first_chunk { first } else { 0 };
            let end = if chunk_index + 1 == media.len() {
                target
            } else {
                chunk
                    .frame_count()
                    .checked_sub(1)
                    .ok_or(Error::CustodyMismatch)?
            };
            for index in first_frame_index..=end {
                check()?;
                let entry = chunk
                    .frame_entry(index)
                    .map_err(|_| Error::CustodyMismatch)?;
                available(entry.digest)?;
                samples.push(VideoSample {
                    bytes: chunk
                        .frame_bytes_verified(index)
                        .map_err(|_| Error::CustodyMismatch)?,
                    frame_index: index,
                });
            }
            spans.push(ChunkSpan {
                chunk_index,
                first_frame_index,
                frame_count: end - first_frame_index + 1,
            });
        }
        if samples.len() != scan.frames {
            return Err(Error::InvalidReceipt);
        }
        Ok(Self {
            first,
            samples,
            bytes: scan.bytes,
            spans,
        })
    }

    pub(super) fn spans(&self) -> &[ChunkSpan] {
        &self.spans
    }

    pub(super) fn decode(
        &self,
        codec: MediaCodec,
        source: ContentDigest,
        mask: &MaskBinding,
        check: &dyn Fn() -> Result<(), Error>,
    ) -> Result<(Vec<u8>, RgbDecodeReceipt, u64), Error> {
        let count = self.samples.len() as u64;
        if count == 0 {
            return Err(Error::InvalidReceipt);
        }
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

    /// Reconstruct original Y samples for the sealed geometry owner. Parameter-set
    /// admission bounds every coded picture before DPB allocation, including predictors
    /// that will not be returned. The existing RGB path and its receipts are unchanged.
    pub(super) fn decode_luma(
        &self,
        codec: MediaCodec,
        limits: NativeLumaDecodeLimits,
        check: &dyn Fn() -> Result<(), Error>,
    ) -> Result<LumaPlane, Error> {
        limits.validate()?;
        check()?;
        let count = self.samples.len() as u64;
        if count == 0 {
            return Err(Error::InvalidReceipt);
        }
        let pixel_allowance = limits
            .max_work_units
            .checked_sub(self.bytes as u64)
            .ok_or(Error::Limit)?;
        let max_pixels = limits
            .max_pixels
            .min(MAX_PICTURE_PIXELS)
            .min(MAX_RANGE_PIXELS / count)
            .min(pixel_allowance / count);
        let (luma, dimensions, decoder_identity, interpretation, pixels) = match codec {
            MediaCodec::H264 => {
                if max_pixels < 256 || limits.max_dimension < 16 {
                    return Err(Error::Limit);
                }
                let decoder = fss_codec_h264::Decoder::new(fss_codec_h264::DecoderLimits {
                    max_width: limits.max_dimension,
                    max_height: limits.max_dimension,
                    max_macroblocks: (max_pixels / 256) as u32,
                    max_pictures: count,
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
                (
                    p.luma().to_vec(),
                    [p.width(), p.height()],
                    h264_decoder_identity(),
                    "h264_y",
                    pixels,
                )
            }
            MediaCodec::H265 => {
                if max_pixels < 64 || limits.max_dimension < 8 {
                    return Err(Error::Limit);
                }
                let decoder = fss_codec_h265::Decoder::new(fss_codec_h265::DecoderLimits {
                    max_width: limits.max_dimension,
                    max_height: limits.max_dimension,
                    max_luma_samples: max_pixels,
                    max_pictures: count,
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
                let identity = if p.uses_tiles() {
                    h265_tiles_decoder_identity()
                } else {
                    h265_decoder_identity()
                };
                (
                    p.luma().to_vec(),
                    [p.width(), p.height()],
                    identity,
                    "h265_y",
                    pixels,
                )
            }
            MediaCodec::Mjpeg => return Err(Error::UnsupportedMedia),
        };
        let work = (self.bytes as u64)
            .checked_add(pixels)
            .filter(|work| *work <= limits.max_work_units)
            .ok_or(Error::Limit)?;
        check()?;
        Ok(LumaPlane {
            pixels: luma,
            dimensions,
            decoder_identity,
            interpretation,
            work,
        })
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
        let mut pixels = 0_u64;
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
                pixels = pixels
                    .checked_add(u64::from(width) * u64::from(height))
                    .filter(|total| *total <= MAX_RANGE_PIXELS)
                    .ok_or(Error::Limit)?;
                if offset + 1 == count {
                    selected = Some(p);
                }
            }
            Ok(())
        };
        for (offset, sample) in self.samples.iter().enumerate() {
            check()?;
            let index = sample.frame_index;
            let nals = sample_nals(sample.bytes, codec, index, offset == 0, check)?;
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
            let last = self.samples.last().ok_or(Error::InvalidReceipt)?;
            return Err(boundary(codec, last.frame_index));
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

pub(super) fn gap(codec: MediaCodec, segment: usize) -> Error {
    match codec {
        MediaCodec::H264 => Error::H264SourceGap { segment },
        MediaCodec::H265 => Error::H265SourceGap { segment },
        MediaCodec::Mjpeg => Error::UnsupportedMedia,
    }
}
pub(super) fn missing_key(codec: MediaCodec, segment: usize) -> Error {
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
