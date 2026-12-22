//! Decoded picture types: the internal coded-size frame buffer and the
//! public cropped [`Picture`].

use crate::DecodeError;
use crate::params::VideoSignal;

/// Coded-size 8-bit or 10-bit 4:2:0 sample planes (`pic_width_in_luma_samples` by
/// `pic_height_in_luma_samples`, uncropped).
#[derive(Clone, Debug)]
pub(crate) struct Frame {
    pub width: usize,
    pub height: usize,
    pub bit_depth: u8,
    pub planes: [Vec<u16>; 3],
}

impl Frame {
    /// Allocates an 8-bit coded frame after the caller has enforced its budgets; the
    /// allocation itself is fallible rather than aborting.
    #[cfg(test)]
    pub fn new(width: usize, height: usize) -> Result<Self, DecodeError> {
        Self::new_with_bit_depth(width, height, 8)
    }

    /// Allocates an 8-bit or 10-bit coded frame after the caller has enforced its budgets.
    pub fn new_with_bit_depth(
        width: usize,
        height: usize,
        bit_depth: u8,
    ) -> Result<Self, DecodeError> {
        if bit_depth != 8 && bit_depth != 10 {
            return Err(DecodeError::Malformed);
        }
        let luma = width.checked_mul(height).ok_or(DecodeError::Limit)?;
        let chroma = (width / 2) * (height / 2);
        Ok(Self {
            width,
            height,
            bit_depth,
            planes: [zeroed(luma)?, zeroed(chroma)?, zeroed(chroma)?],
        })
    }

    /// Maximum sample value (`255` for 8-bit, `1023` for 10-bit).
    pub const fn max_sample(&self) -> i32 {
        (1i32 << self.bit_depth) - 1
    }

    /// Width of plane `c` (0 = luma).
    pub const fn plane_width(&self, c: usize) -> usize {
        if c == 0 { self.width } else { self.width / 2 }
    }

    /// Height of plane `c` (0 = luma).
    pub const fn plane_height(&self, c: usize) -> usize {
        if c == 0 { self.height } else { self.height / 2 }
    }
}

fn zeroed(len: usize) -> Result<Vec<u16>, DecodeError> {
    let mut plane = Vec::new();
    plane
        .try_reserve_exact(len)
        .map_err(|_| DecodeError::Limit)?;
    plane.resize(len, 0);
    Ok(plane)
}

/// Picture metadata carried alongside the planes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PictureMeta {
    pub poc: i32,
    pub nal_type: u8,
    pub decode_index: u64,
    pub uses_tiles: bool,
    pub video_signal: Option<VideoSignal>,
}

/// One decoded picture: tightly packed 4:2:0 planes after the SPS
/// conformance window, delivered in output (display) order. For 8-bit Main
/// streams `y`/`cb`/`cr` carry exact 8-bit samples; for 10-bit Main10 streams
/// `planes_10bit` carries exact 10-bit (`0..=1023`) samples and `y`/`cb`/`cr`
/// carry a deterministic rounded 8-bit view `((s + 2) >> 2).min(255)` for
/// downstream 8-bit ML consumers.
#[derive(Clone, Eq, PartialEq)]
pub struct Picture {
    width: u32,
    height: u32,
    bit_depth: u8,
    y: Vec<u8>,
    cb: Vec<u8>,
    cr: Vec<u8>,
    planes_10bit: Option<[Vec<u16>; 3]>,
    poc: i32,
    nal_type: u8,
    decode_index: u64,
    uses_tiles: bool,
    video_signal: Option<VideoSignal>,
}

impl std::fmt::Debug for Picture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Picture")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bit_depth", &self.bit_depth)
            .field("poc", &self.poc)
            .field("nal_type", &self.nal_type)
            .field("decode_index", &self.decode_index)
            .finish_non_exhaustive()
    }
}

impl Picture {
    /// Crops a coded frame to the conformance window
    /// `[left, right, top, bottom]` (luma samples).
    pub(crate) fn from_frame(
        frame: &Frame,
        crop: [u32; 4],
        meta: PictureMeta,
    ) -> Result<Self, DecodeError> {
        let [left, right, top, bottom] = crop.map(|v| v as usize);
        let width = frame
            .width
            .checked_sub(left + right)
            .ok_or(DecodeError::Malformed)?;
        let height = frame
            .height
            .checked_sub(top + bottom)
            .ok_or(DecodeError::Malformed)?;
        let y16 = crop_plane(&frame.planes[0], frame.width, left, top, width, height)?;
        let (cw, ch) = (width.div_ceil(2), height.div_ceil(2));
        let stride = frame.plane_width(1);
        let cb16 = crop_plane(&frame.planes[1], stride, left / 2, top / 2, cw, ch)?;
        let cr16 = crop_plane(&frame.planes[2], stride, left / 2, top / 2, cw, ch)?;

        let (y, cb, cr, planes_10bit) = if frame.bit_depth == 10 {
            let down = |plane: &[u16]| -> Result<Vec<u8>, DecodeError> {
                let mut out = Vec::new();
                out.try_reserve_exact(plane.len())
                    .map_err(|_| DecodeError::Limit)?;
                for &s in plane {
                    out.push(((s.saturating_add(2)) >> 2).min(255) as u8);
                }
                Ok(out)
            };
            let y8 = down(&y16)?;
            let cb8 = down(&cb16)?;
            let cr8 = down(&cr16)?;
            (y8, cb8, cr8, Some([y16, cb16, cr16]))
        } else {
            let cast = |plane: &[u16]| -> Result<Vec<u8>, DecodeError> {
                let mut out = Vec::new();
                out.try_reserve_exact(plane.len())
                    .map_err(|_| DecodeError::Limit)?;
                for &s in plane {
                    out.push(s.min(255) as u8);
                }
                Ok(out)
            };
            (cast(&y16)?, cast(&cb16)?, cast(&cr16)?, None)
        };

        Ok(Self {
            width: u32::try_from(width).map_err(|_| DecodeError::Limit)?,
            height: u32::try_from(height).map_err(|_| DecodeError::Limit)?,
            bit_depth: frame.bit_depth,
            y,
            cb,
            cr,
            planes_10bit,
            poc: meta.poc,
            nal_type: meta.nal_type,
            decode_index: meta.decode_index,
            uses_tiles: meta.uses_tiles,
            video_signal: meta.video_signal,
        })
    }

    /// Video-signal colourimetry fields from the SPS VUI bound to this picture.
    /// Untrusted source claims; `None` means the fields were not present in VUI.
    #[must_use]
    pub const fn video_signal(&self) -> Option<VideoSignal> {
        self.video_signal
    }

    /// Returns a clone of this picture with explicit VUI colourimetry metadata attached
    /// (preserving decoded sample planes intact for provenance/HDR contract verification).
    #[must_use]
    pub fn with_video_signal(&self, video_signal: Option<VideoSignal>) -> Self {
        let mut cloned = self.clone();
        cloned.video_signal = video_signal;
        cloned
    }

    /// Native decoded bit depth (`8` for Main, `10` for Main10).
    #[must_use]
    pub const fn bit_depth(&self) -> u8 {
        self.bit_depth
    }

    /// Native 10-bit luma plane (`0..=1023`) when `bit_depth() == 10`.
    #[must_use]
    pub fn luma_10bit(&self) -> Option<&[u16]> {
        self.planes_10bit.as_ref().map(|p| p[0].as_slice())
    }

    /// Native 10-bit Cb plane (`0..=1023`) when `bit_depth() == 10`.
    #[must_use]
    pub fn cb_10bit(&self) -> Option<&[u16]> {
        self.planes_10bit.as_ref().map(|p| p[1].as_slice())
    }

    /// Native 10-bit Cr plane (`0..=1023`) when `bit_depth() == 10`.
    #[must_use]
    pub fn cr_10bit(&self) -> Option<&[u16]> {
        self.planes_10bit.as_ref().map(|p| p[2].as_slice())
    }

    /// Packed planar `yuv420p10le` little-endian bytes (`Y`, `Cb`, `Cr`) when `bit_depth() == 10`.
    #[must_use]
    pub fn to_i420_10le(&self) -> Option<Vec<u8>> {
        let [y, cb, cr] = self.planes_10bit.as_ref()?;
        let mut out = Vec::with_capacity((y.len() + cb.len() + cr.len()) * 2);
        for plane in [y, cb, cr] {
            for &s in plane {
                out.extend_from_slice(&s.to_le_bytes());
            }
        }
        Some(out)
    }

    /// Visible luma width.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Visible luma height.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Whether this decoder accepted a tiled PPS before completing this picture.
    /// This stays true for subsequent untiled pictures in the same decoder
    /// lifetime: their full input history also requires the new admission profile.
    #[must_use]
    pub const fn uses_tiles(&self) -> bool {
        self.uses_tiles
    }

    /// Chroma plane width (`ceil(width / 2)`).
    #[must_use]
    pub const fn chroma_width(&self) -> u32 {
        self.width.div_ceil(2)
    }

    /// Chroma plane height (`ceil(height / 2)`).
    #[must_use]
    pub const fn chroma_height(&self) -> u32 {
        self.height.div_ceil(2)
    }

    /// Luma samples, row stride = `width`.
    #[must_use]
    pub fn luma(&self) -> &[u8] {
        &self.y
    }

    /// Cb samples, row stride = `chroma_width`.
    #[must_use]
    pub fn cb(&self) -> &[u8] {
        &self.cb
    }

    /// Cr samples, row stride = `chroma_width`.
    #[must_use]
    pub fn cr(&self) -> &[u8] {
        &self.cr
    }

    /// `PicOrderCntVal`.
    #[must_use]
    pub const fn poc(&self) -> i32 {
        self.poc
    }

    /// `nal_unit_type` of the picture's slices.
    #[must_use]
    pub const fn nal_unit_type(&self) -> u8 {
        self.nal_type
    }

    /// Whether the picture is an IDR picture.
    #[must_use]
    pub const fn is_idr(&self) -> bool {
        self.nal_type == 19 || self.nal_type == 20
    }

    /// Whether the picture is an intra random access point (BLA/IDR/CRA).
    #[must_use]
    pub const fn is_irap(&self) -> bool {
        self.nal_type >= 16 && self.nal_type <= 23
    }

    /// Zero-based index of this picture in decode order since the decoder
    /// was created.
    #[must_use]
    pub const fn decode_index(&self) -> u64 {
        self.decode_index
    }

    /// Packed planar I420 bytes: Y, then Cb, then Cr (FFmpeg `yuv420p`
    /// rawvideo layout).
    #[must_use]
    pub fn to_i420(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.y.len() + self.cb.len() + self.cr.len());
        out.extend_from_slice(&self.y);
        out.extend_from_slice(&self.cb);
        out.extend_from_slice(&self.cr);
        out
    }

    /// SHA-256 over [`Self::to_i420`].
    #[must_use]
    pub fn i420_sha256(&self) -> [u8; 32] {
        fss_core::ContentDigest::sha256(&self.to_i420()).bytes()
    }
}

fn crop_plane(
    plane: &[u16],
    stride: usize,
    left: usize,
    top: usize,
    width: usize,
    height: usize,
) -> Result<Vec<u16>, DecodeError> {
    let mut out = Vec::new();
    out.try_reserve_exact(width * height)
        .map_err(|_| DecodeError::Limit)?;
    for row in 0..height {
        let start = (top + row) * stride + left;
        let line = plane
            .get(start..start + width)
            .ok_or(DecodeError::Malformed)?;
        out.extend_from_slice(line);
    }
    Ok(out)
}
