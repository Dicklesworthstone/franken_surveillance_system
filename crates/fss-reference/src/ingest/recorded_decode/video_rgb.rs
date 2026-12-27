#![forbid(unsafe_code)]
//! Retained H.264/H.265 4:2:0 pictures (luma plus Cb/Cr) to tightly packed RGB.
//!
//! The admitted H.264 and H.265 profiles are 8-bit 4:2:0. Live paths query SPS VUI colour
//! description via [`VideoColorMatrix::from_vui`] (supporting BT.601 and BT.709 in both limited
//! and full range), while the default offline decode transform remains declared ITU-R BT.601
//! limited ("video") range when VUI colourimetry is absent or unspecified.
//! Arithmetic follows the MJPEG colour path (`fss_codec_mjpeg::color`) exactly: fixed Q16
//! coefficients, half-up rounding, saturation to 0..=255, and nearest-cell chroma replication
//! (pixel `(x, y)` uses chroma sample `(x / 2, y / 2)`). Only the matrix differs: JPEG/JFIF is
//! full range, video is limited range. Content coded with another matrix or full range would
//! be converted with a declared-wrong matrix; the transform identity makes that choice
//! auditable. This is a coded-pixel transform, not colour management.

use fss_codec_mjpeg::ComponentInterpretation;
use fss_codec_mjpeg::color::RgbDecodeReceipt;
use fss_core::{CanonicalEncoder, ContentDigest};

use super::RecordedDecodeError;

/// Versioned label of the declared video colour transform.
pub const VIDEO_RGB_TRANSFORM: &str =
    "fss.video_rgb_transform.v1:bt601-limited-range:q16-half-up:nearest-chroma:rgb-hwc";
/// Canonical domain of the per-frame decoder identity recorded in an RGB decode receipt.
pub const VIDEO_RGB_RECEIPT_DOMAIN: &str = "fss.video_rgb_receipt.v1";
/// Colour label used in reports for frames converted by this transform.
pub const VIDEO_RGB_COLOR: &str = "ycbcr420_bt601_limited_rgb";

/// Declared 8-bit YCbCr-to-RGB colour matrix and sample range.
///
/// Exact Q16 coefficients (`round(c * 65536)`), half-up rounding, saturation to `0..=255`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VideoColorMatrix {
    /// ITU-R BT.601 limited/video range (`Y in 16..=235`, `Cb/Cr in 16..=240`).
    #[default]
    Bt601Limited,
    /// ITU-R BT.601 full/PC range (`0..=255`, JFIF).
    Bt601Full,
    /// ITU-R BT.709 limited/video range (`Y in 16..=235`, `Cb/Cr in 16..=240`, standard for HD/4K).
    Bt709Limited,
    /// ITU-R BT.709 full/PC range (`0..=255`).
    Bt709Full,
}

impl VideoColorMatrix {
    /// Returns the explicit versioned transform identity string for audit receipts.
    #[must_use]
    pub const fn transform_label(self) -> &'static str {
        match self {
            Self::Bt601Limited => VIDEO_RGB_TRANSFORM,
            Self::Bt601Full => {
                "fss.video_rgb_transform.v1:bt601-full-range:q16-half-up:nearest-chroma:rgb-hwc"
            }
            Self::Bt709Limited => {
                "fss.video_rgb_transform.v1:bt709-limited-range:q16-half-up:nearest-chroma:rgb-hwc"
            }
            Self::Bt709Full => {
                "fss.video_rgb_transform.v1:bt709-full-range:q16-half-up:nearest-chroma:rgb-hwc"
            }
        }
    }

    /// Alias of [`Self::transform_label`] returning the versioned transform identity string.
    #[must_use]
    pub const fn transform_identity(&self) -> &'static str {
        self.transform_label()
    }

    /// Selects the standard matrix from SPS VUI colourimetry (`video_full_range_flag`,
    /// `matrix_coefficients` per ITU-T H.264/H.265 Table E-5) with dimension-based fallback
    /// when VUI is absent or unspecified (`2`):
    /// - `matrix == Some(1)` -> ITU-R BT.709 (full or limited per `full_range`)
    /// - `matrix == Some(5 | 6)` -> ITU-R BT.601 (full or limited per `full_range`)
    /// - otherwise -> BT.709 for HD/4K (`>= 1280x720`), BT.601 for SD (full/limited per `full_range`)
    #[must_use]
    pub const fn from_vui(
        full_range: Option<bool>,
        matrix_coefficients: Option<u8>,
        dimensions: [u32; 2],
    ) -> Self {
        let is_full = matches!(full_range, Some(true));
        match matrix_coefficients {
            Some(1) => {
                if is_full {
                    Self::Bt709Full
                } else {
                    Self::Bt709Limited
                }
            }
            Some(5 | 6) => {
                if is_full {
                    Self::Bt601Full
                } else {
                    Self::Bt601Limited
                }
            }
            _ => match (Self::for_dimensions_limited(dimensions), is_full) {
                (Self::Bt709Limited | Self::Bt709Full, true) => Self::Bt709Full,
                (Self::Bt709Limited | Self::Bt709Full, false) => Self::Bt709Limited,
                (Self::Bt601Limited | Self::Bt601Full, true) => Self::Bt601Full,
                (Self::Bt601Limited | Self::Bt601Full, false) => Self::Bt601Limited,
            },
        }
    }

    /// Maps this matrix directly onto [`crate::ingest::privacy_mask::ColorimetrySpec`] for
    /// zero-copy `Arc<MaskedFrameView>` sealing (`RC-21`).
    #[must_use]
    pub const fn to_colorimetry_spec(self) -> crate::ingest::privacy_mask::ColorimetrySpec {
        use crate::ingest::privacy_mask::ColorimetrySpec;
        match self {
            Self::Bt601Limited => ColorimetrySpec::Bt601Limited,
            Self::Bt601Full => ColorimetrySpec::Bt601Full,
            Self::Bt709Limited => ColorimetrySpec::Bt709Limited,
            Self::Bt709Full => ColorimetrySpec::Bt709Full,
        }
    }

    /// Selects the standard matrix by declared frame dimensions in an orientation-invariant way
    /// (`max(w, h) >= 1280 || min(w, h) >= 720` → BT.709 limited, otherwise BT.601 limited) when
    /// SPS VUI omits explicit colour coefficients.
    #[must_use]
    pub const fn for_dimensions_limited(dimensions: [u32; 2]) -> Self {
        let [w, h] = dimensions;
        let (long_edge, short_edge) = if w >= h { (w, h) } else { (h, w) };
        if long_edge >= 1280 || short_edge >= 720 {
            Self::Bt709Limited
        } else {
            Self::Bt601Limited
        }
    }

    /// Parses canonical lowercase matrix names (`bt601_limited`, `bt601_full`, `bt709_limited`,
    /// `bt709_full`).
    #[must_use]
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "bt601_limited" | "bt601-limited" => Some(Self::Bt601Limited),
            "bt601_full" | "bt601-full" => Some(Self::Bt601Full),
            "bt709_limited" | "bt709-limited" => Some(Self::Bt709Limited),
            "bt709_full" | "bt709-full" => Some(Self::Bt709Full),
            _ => None,
        }
    }

    /// Returns `(y_offset, y_scale, cr_to_r, cb_to_g, cr_to_g, cb_to_b)` in Q16.
    const fn q16_coefficients(self) -> (i32, i32, i32, i32, i32, i32) {
        match self {
            // BT.601: Kr = 0.299, Kb = 0.114.
            // Full-range Cb->G uses 22_554 (JFIF round(0.34414 * 65536)) to match
            // `fss_codec_mjpeg::color` and `unifi_direct::video_still` bit-for-bit.
            Self::Bt601Limited => (16, Y_SCALE, CR_TO_R, CB_TO_G, CR_TO_G, CB_TO_B),
            Self::Bt601Full => (0, 65_536, 91_881, 22_554, 46_802, 116_130),
            // BT.709: Kr = 0.2126, Kb = 0.0722
            Self::Bt709Limited => (16, 76_309, 117_489, 13_975, 34_925, 138_438),
            Self::Bt709Full => (0, 65_536, 103_206, 12_276, 30_679, 121_609),
        }
    }
}

// Q16 BT.601 limited-range coefficients: round(c * 65536) of 255/219, 1.402*255/224,
// 0.344136*255/224, 0.714136*255/224 and 1.772*255/224.
const Y_SCALE: i32 = 76_309;
const CR_TO_R: i32 = 104_597;
const CB_TO_G: i32 = 25_675;
const CR_TO_G: i32 = 53_279;
const CB_TO_B: i32 = 132_201;

/// Identity of [`VIDEO_RGB_TRANSFORM`]; a semantics label, not a hash of compiled code.
#[must_use]
pub fn video_rgb_transform_identity() -> ContentDigest {
    ContentDigest::sha256(VIDEO_RGB_TRANSFORM.as_bytes())
}

/// One sample triple to RGB using the declared [`VideoColorMatrix`] (Q16, half-up, saturating).
#[must_use]
pub fn ycbcr_to_rgb(y: u8, cb: u8, cr: u8, matrix: VideoColorMatrix) -> [u8; 3] {
    let (y_off, y_scale, cr_to_r, cb_to_g, cr_to_g, cb_to_b) = matrix.q16_coefficients();
    let y = (i32::from(y) - y_off) * y_scale;
    let cb = i32::from(cb) - 128;
    let cr = i32::from(cr) - 128;
    let channel = |value: i32| ((value + 32_768).div_euclid(65_536)).clamp(0, 255) as u8;
    [
        channel(y + cr_to_r * cr),
        channel(y - cb_to_g * cb - cr_to_g * cr),
        channel(y + cb_to_b * cb),
    ]
}

/// One BT.601 limited-range sample triple to RGB (Q16, half-up, saturating).
#[must_use]
pub fn ycbcr_limited_to_rgb(y: u8, cb: u8, cr: u8) -> [u8; 3] {
    ycbcr_to_rgb(y, cb, cr, VideoColorMatrix::Bt601Limited)
}

/// Converts tight 4:2:0 planes (chroma `ceil(w/2) x ceil(h/2)`) to packed RGB using BT.601 limited range.
pub fn i420_to_rgb(
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
    dimensions: [u32; 2],
) -> Result<Vec<u8>, RecordedDecodeError> {
    i420_to_rgb_with_matrix(luma, cb, cr, dimensions, VideoColorMatrix::Bt601Limited)
}

/// Converts tight 4:2:0 planes (chroma `ceil(w/2) x ceil(h/2)`) to packed RGB under an explicit
/// [`VideoColorMatrix`] (BT.601/BT.709, limited or full range).
pub fn i420_to_rgb_with_matrix(
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
    dimensions: [u32; 2],
    matrix: VideoColorMatrix,
) -> Result<Vec<u8>, RecordedDecodeError> {
    let [width, height] = dimensions.map(|v| v as usize);
    let chroma_width = width.div_ceil(2);
    let count = width
        .checked_mul(height)
        .filter(|n| *n > 0 && *n <= 4_194_304)
        .ok_or(RecordedDecodeError::Limit)?;
    let chroma = chroma_width * height.div_ceil(2);
    if luma.len() != count || cb.len() != chroma || cr.len() != chroma {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    let mut rgb = Vec::new();
    rgb.try_reserve_exact(count * 3)
        .map_err(|_| RecordedDecodeError::Limit)?;
    for y in 0..height {
        let row = &luma[y * width..(y + 1) * width];
        let chroma_row = (y / 2) * chroma_width;
        for (x, sample) in row.iter().enumerate() {
            let c = chroma_row + x / 2;
            rgb.extend_from_slice(&ycbcr_to_rgb(*sample, cb[c], cr[c], matrix));
        }
    }
    Ok(rgb)
}

/// Complete RGB decode receipt for a retained video picture converted by [`VideoColorMatrix::Bt601Limited`].
///
/// `encoded_sha256` is the retained segment's source digest, `codec_receipt` the retained
/// frame receipt digest and `i420` its packed-plane digest; all three are bound into the
/// recorded decoder identity together with [`VIDEO_RGB_TRANSFORM`].
#[must_use]
pub fn video_rgb_receipt(
    encoded_sha256: [u8; 32],
    codec_receipt: ContentDigest,
    i420: ContentDigest,
    dimensions: [u32; 2],
    rgb: &[u8],
) -> RgbDecodeReceipt {
    video_rgb_receipt_with_matrix(
        encoded_sha256,
        codec_receipt,
        i420,
        dimensions,
        rgb,
        VideoColorMatrix::Bt601Limited,
    )
}

/// Complete RGB decode receipt for a retained video picture converted under an explicit
/// [`VideoColorMatrix`].
///
/// Binds `matrix.transform_identity()`, `codec_receipt`, and `i420` into the recorded decoder
/// identity. For [`VideoColorMatrix::Bt601Limited`], output is bit-identical to [`video_rgb_receipt`].
#[must_use]
pub fn video_rgb_receipt_with_matrix(
    encoded_sha256: [u8; 32],
    codec_receipt: ContentDigest,
    i420: ContentDigest,
    dimensions: [u32; 2],
    rgb: &[u8],
    matrix: VideoColorMatrix,
) -> RgbDecodeReceipt {
    let mut e = CanonicalEncoder::new();
    e.text(VIDEO_RGB_RECEIPT_DOMAIN);
    e.digest(ContentDigest::sha256(
        matrix.transform_identity().as_bytes(),
    ));
    e.digest(codec_receipt);
    e.digest(i420);
    RgbDecodeReceipt {
        encoded_sha256,
        rgb_sha256: ContentDigest::sha256(rgb).bytes(),
        decoder: ContentDigest::sha256(&e.finish()).bytes(),
        interpretation: ComponentInterpretation::YCbCr,
        dimensions,
        mcus: 0,
        entropy_blocks: 0,
        restarts: 0,
        metadata_segments: 0,
        metadata_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_computed_pixels_match_the_declared_q16_bt601_limited_matrix() {
        // Nominal white and black.
        assert_eq!(ycbcr_limited_to_rgb(235, 128, 128), [255, 255, 255]);
        assert_eq!(ycbcr_limited_to_rgb(16, 128, 128), [0, 0, 0]);
        // (81, 90, 240): Y' = 65 * 76309 = 4_960_085, cb = -38, cr = 112.
        // R = 4_960_085 + 104_597 * 112 = 16_674_949 -> (x + 32768) / 65536 = 254.93 -> 254.
        // G = 4_960_085 + 25_675 * 38 - 53_279 * 112 = -31_513 -> 0.
        // B = 4_960_085 - 132_201 * 38 = -63_553 -> saturates to 0.
        assert_eq!(ycbcr_limited_to_rgb(81, 90, 240), [254, 0, 0]);
        // (126, 100, 150): Y' = 110 * 76309 = 8_393_990, cb = -28, cr = 22.
        // R = 8_393_990 + 2_301_134 = 10_695_124 -> 163.69 -> 163.
        // G = 8_393_990 + 718_900 - 1_172_138 = 7_940_752 -> 121.67 -> 121.
        // B = 8_393_990 - 3_701_628 = 4_692_362 -> 72.10 -> 72.
        assert_eq!(ycbcr_limited_to_rgb(126, 100, 150), [163, 121, 72]);
    }

    #[test]
    fn chroma_is_replicated_nearest_cell_including_odd_edges() -> Result<(), RecordedDecodeError> {
        // 3x3 luma, 2x2 chroma: column 2 and row 2 use the last chroma cell.
        let luma = [16_u8, 235, 16, 235, 16, 235, 16, 235, 126];
        let cb = [128_u8, 128, 128, 100];
        let cr = [128_u8, 128, 128, 150];
        let rgb = i420_to_rgb(&luma, &cb, &cr, [3, 3])?;
        assert_eq!(rgb.len(), 27);
        assert_eq!(&rgb[0..3], &[0, 0, 0]);
        assert_eq!(&rgb[3..6], &[255, 255, 255]);
        assert_eq!(&rgb[24..27], &[163, 121, 72]);
        assert!(matches!(
            i420_to_rgb(&luma, &cb[..3], &cr, [3, 3]),
            Err(RecordedDecodeError::InvalidReceipt)
        ));
        assert!(matches!(
            i420_to_rgb(&[], &[], &[], [0, 0]),
            Err(RecordedDecodeError::Limit)
        ));
        Ok(())
    }

    #[test]
    fn bt709_and_full_range_matrices_reconstruct_primaries_accurately()
    -> Result<(), RecordedDecodeError> {
        // BT.709 limited-range white/black/RGB primaries.
        assert_eq!(
            ycbcr_to_rgb(235, 128, 128, VideoColorMatrix::Bt709Limited),
            [255, 255, 255]
        );
        assert_eq!(
            ycbcr_to_rgb(16, 128, 128, VideoColorMatrix::Bt709Limited),
            [0, 0, 0]
        );
        assert_eq!(
            ycbcr_to_rgb(63, 102, 240, VideoColorMatrix::Bt709Limited),
            [255, 1, 0]
        );
        assert_eq!(
            ycbcr_to_rgb(173, 42, 26, VideoColorMatrix::Bt709Limited),
            [0, 255, 1]
        );
        assert_eq!(
            ycbcr_to_rgb(32, 240, 118, VideoColorMatrix::Bt709Limited),
            [1, 0, 255]
        );
        // BT.709 differs visibly from BT.601 on HD green (173, 42, 26).
        assert_ne!(
            ycbcr_to_rgb(173, 42, 26, VideoColorMatrix::Bt709Limited),
            ycbcr_to_rgb(173, 42, 26, VideoColorMatrix::Bt601Limited)
        );
        // Full-range endpoints span 0..=255 without studio clipping at 16/235.
        assert_eq!(
            ycbcr_to_rgb(0, 128, 128, VideoColorMatrix::Bt601Full),
            [0, 0, 0]
        );
        assert_eq!(
            ycbcr_to_rgb(255, 128, 128, VideoColorMatrix::Bt601Full),
            [255, 255, 255]
        );
        assert_eq!(
            ycbcr_to_rgb(16, 128, 128, VideoColorMatrix::Bt601Full),
            [16, 16, 16]
        );
        assert_eq!(
            ycbcr_to_rgb(182, 30, 12, VideoColorMatrix::Bt709Full),
            [0, 255, 0]
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([640, 480]),
            VideoColorMatrix::Bt601Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([480, 720]),
            VideoColorMatrix::Bt601Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([720, 480]),
            VideoColorMatrix::Bt601Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([576, 720]),
            VideoColorMatrix::Bt601Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([720, 1280]),
            VideoColorMatrix::Bt709Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([1280, 720]),
            VideoColorMatrix::Bt709Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([1920, 1080]),
            VideoColorMatrix::Bt709Limited
        );
        assert_eq!(
            VideoColorMatrix::for_dimensions_limited([1080, 1920]),
            VideoColorMatrix::Bt709Limited
        );
        let rgb = i420_to_rgb_with_matrix(
            &[173, 173, 173, 173],
            &[42],
            &[26],
            [2, 2],
            VideoColorMatrix::Bt709Limited,
        )?;
        assert_eq!(&rgb[0..3], &[0, 255, 1]);

        let src = ContentDigest::sha256(b"src").bytes();
        let codec = ContentDigest::sha256(b"codec");
        let i420 = ContentDigest::sha256(b"i420");
        let default_receipt = video_rgb_receipt(src, codec, i420, [2, 2], &rgb);
        let bt601_receipt = video_rgb_receipt_with_matrix(
            src,
            codec,
            i420,
            [2, 2],
            &rgb,
            VideoColorMatrix::Bt601Limited,
        );
        let bt709_receipt = video_rgb_receipt_with_matrix(
            src,
            codec,
            i420,
            [2, 2],
            &rgb,
            VideoColorMatrix::Bt709Limited,
        );
        assert_eq!(default_receipt, bt601_receipt);
        assert_ne!(bt601_receipt.decoder, bt709_receipt.decoder);
        assert_eq!(
            VideoColorMatrix::Bt601Limited.transform_identity(),
            VIDEO_RGB_TRANSFORM
        );
        Ok(())
    }
}
