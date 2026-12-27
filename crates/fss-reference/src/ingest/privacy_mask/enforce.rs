#![forbid(unsafe_code)]
//! Applies a [`MaskBinding`] to decoded planes before any consumer sees them.
//!
//! Every masked luma sample becomes [`MASK_FILL_LUMA`]. A 4:2:0 chroma sample covers a 2x2 luma
//! block; it becomes [`MASK_FILL_CHROMA`] when *any* luma sample of its block is masked (the
//! conservative direction: colour never leaks from a masked pixel into a neighbour). Every masked
//! RGB pixel becomes [`MASK_FILL_RGB`], also after a video YCbCr-to-RGB conversion, so every RGB
//! consumer sees one fill regardless of the colour transform. A binding without a policy changes
//! nothing and is reported as such by the caller. A frame whose dimensions differ from the
//! policy's declared stream resolution is refused, never passed through unmasked.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use fss_codec_mjpeg::color::RgbDecodeReceipt;
use fss_core::{ContentDigest, DigestAlgorithm, SensorId};

use super::{
    MASK_FILL_CHROMA, MASK_FILL_CHROMA_10BIT, MASK_FILL_LUMA, MASK_FILL_LUMA_10BIT, MASK_FILL_RGB,
    MaskBinding, PrivacyMaskError, PrivacyMaskPolicy, lineage_digest,
};

/// How much of a zone a policy masks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneMasking {
    /// No masked pixel lies inside the zone.
    Unmasked,
    /// Some but not all pixels of the zone are masked.
    Partial,
    /// Every pixel of the zone is masked.
    Full,
}

impl ZoneMasking {
    /// Whether any pixel of the zone is masked.
    #[must_use]
    pub const fn any(self) -> bool {
        !matches!(self, Self::Unmasked)
    }
}

impl PrivacyMaskPolicy {
    /// Whether pixel `(x, y)` lies in a masked rectangle.
    #[must_use]
    pub fn masks(&self, x: u32, y: u32) -> bool {
        self.regions().iter().any(|r| {
            x >= r.x()
                && y >= r.y()
                && u64::from(x) < u64::from(r.x()) + u64::from(r.width())
                && u64::from(y) < u64::from(r.y()) + u64::from(r.height())
        })
    }

    /// Masked share of the image-space rectangle `[x, y, width, height]` (clipped to the
    /// declared resolution; an empty or fully outside rectangle is unmasked).
    #[must_use]
    pub fn zone_masking(&self, zone: [u32; 4]) -> ZoneMasking {
        let [width, height] = self.resolution();
        let [x, y, w, h] = zone;
        let right = (u64::from(x) + u64::from(w)).min(u64::from(width));
        let bottom = (u64::from(y) + u64::from(h)).min(u64::from(height));
        let (left, top) = (u64::from(x), u64::from(y));
        if left >= right || top >= bottom {
            return ZoneMasking::Unmasked;
        }
        // Coordinate compression: the clipped rectangle edges split the zone into at most
        // 65 x 65 cells, each wholly inside or wholly outside every rectangle.
        let clip = |value: u64, low: u64, high: u64| value.clamp(low, high);
        let mut xs = vec![left, right];
        let mut ys = vec![top, bottom];
        for r in self.regions() {
            xs.push(clip(u64::from(r.x()), left, right));
            xs.push(clip(u64::from(r.x()) + u64::from(r.width()), left, right));
            ys.push(clip(u64::from(r.y()), top, bottom));
            ys.push(clip(u64::from(r.y()) + u64::from(r.height()), top, bottom));
        }
        xs.sort_unstable();
        xs.dedup();
        ys.sort_unstable();
        ys.dedup();
        let total = (right - left) * (bottom - top);
        let mut masked = 0_u64;
        for rows in ys.windows(2) {
            for columns in xs.windows(2) {
                // Every coordinate is bounded by the declared resolution (<= 4096).
                if self.masks(columns[0] as u32, rows[0] as u32) {
                    masked += (columns[1] - columns[0]) * (rows[1] - rows[0]);
                }
            }
        }
        match masked {
            0 => ZoneMasking::Unmasked,
            m if m == total => ZoneMasking::Full,
            _ => ZoneMasking::Partial,
        }
    }
}

impl MaskBinding {
    fn active(&self, dimensions: [u32; 2]) -> Result<Option<&PrivacyMaskPolicy>, PrivacyMaskError> {
        let Some(policy) = self.policy() else {
            return Ok(None);
        };
        if policy.resolution() != dimensions {
            return Err(PrivacyMaskError::ResolutionMismatch {
                declared: policy.resolution(),
                decoded: dimensions,
            });
        }
        Ok(Some(policy))
    }

    fn pixel_count(dimensions: [u32; 2]) -> Result<usize, PrivacyMaskError> {
        let [w, h] = dimensions.map(|v| v as usize);
        w.checked_mul(h)
            .filter(|n| *n > 0 && *n <= 4_194_304)
            .ok_or(PrivacyMaskError::InvalidRecord)
    }

    /// Writes [`MASK_FILL_LUMA`] into every masked sample of a tight row-major luma plane.
    pub fn apply_luma(
        &self,
        luma: &mut [u8],
        dimensions: [u32; 2],
    ) -> Result<(), PrivacyMaskError> {
        let count = Self::pixel_count(dimensions)?;
        if luma.len() != count {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let Some(policy) = self.active(dimensions)? else {
            return Ok(());
        };
        let width = dimensions[0] as usize;
        for region in policy.regions() {
            let (x, y) = (region.x() as usize, region.y() as usize);
            let (w, h) = (region.width() as usize, region.height() as usize);
            for row in y..y + h {
                luma[row * width + x..row * width + x + w].fill(MASK_FILL_LUMA);
            }
        }
        Ok(())
    }

    /// Writes [`MASK_FILL_CHROMA`] into every tight 4:2:0 chroma sample (`ceil(w/2) x ceil(h/2)`)
    /// whose 2x2 luma block contains a masked sample.
    pub fn apply_chroma420(
        &self,
        cb: &mut [u8],
        cr: &mut [u8],
        dimensions: [u32; 2],
    ) -> Result<(), PrivacyMaskError> {
        Self::pixel_count(dimensions)?;
        let chroma_width = dimensions[0].div_ceil(2) as usize;
        let chroma = chroma_width * dimensions[1].div_ceil(2) as usize;
        if cb.len() != chroma || cr.len() != chroma {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let Some(policy) = self.active(dimensions)? else {
            return Ok(());
        };
        for region in policy.regions() {
            let first_column = (region.x() / 2) as usize;
            let last_column = ((region.x() + region.width() - 1) / 2) as usize;
            let first_row = (region.y() / 2) as usize;
            let last_row = ((region.y() + region.height() - 1) / 2) as usize;
            for row in first_row..=last_row {
                let start = row * chroma_width;
                cb[start + first_column..=start + last_column].fill(MASK_FILL_CHROMA);
                cr[start + first_column..=start + last_column].fill(MASK_FILL_CHROMA);
            }
        }
        Ok(())
    }

    /// Writes [`MASK_FILL_LUMA_10BIT`] into every masked sample of a tight row-major 10-bit luma
    /// plane (`RC-23` H.265 Main10).
    pub fn apply_luma_10bit(
        &self,
        luma: &mut [u16],
        dimensions: [u32; 2],
    ) -> Result<(), PrivacyMaskError> {
        let count = Self::pixel_count(dimensions)?;
        if luma.len() != count {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let Some(policy) = self.active(dimensions)? else {
            return Ok(());
        };
        let width = dimensions[0] as usize;
        for region in policy.regions() {
            let (x, y) = (region.x() as usize, region.y() as usize);
            let (w, h) = (region.width() as usize, region.height() as usize);
            for row in y..y + h {
                luma[row * width + x..row * width + x + w].fill(MASK_FILL_LUMA_10BIT);
            }
        }
        Ok(())
    }

    /// Writes [`MASK_FILL_CHROMA_10BIT`] into every tight 4:2:0 10-bit chroma sample whose 2x2
    /// luma block contains a masked sample (`RC-23` H.265 Main10).
    pub fn apply_chroma420_10bit(
        &self,
        cb: &mut [u16],
        cr: &mut [u16],
        dimensions: [u32; 2],
    ) -> Result<(), PrivacyMaskError> {
        Self::pixel_count(dimensions)?;
        let chroma_width = dimensions[0].div_ceil(2) as usize;
        let chroma = chroma_width * dimensions[1].div_ceil(2) as usize;
        if cb.len() != chroma || cr.len() != chroma {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let Some(policy) = self.active(dimensions)? else {
            return Ok(());
        };
        for region in policy.regions() {
            let first_column = (region.x() / 2) as usize;
            let last_column = ((region.x() + region.width() - 1) / 2) as usize;
            let first_row = (region.y() / 2) as usize;
            let last_row = ((region.y() + region.height() - 1) / 2) as usize;
            for row in first_row..=last_row {
                let start = row * chroma_width;
                cb[start + first_column..=start + last_column].fill(MASK_FILL_CHROMA_10BIT);
                cr[start + first_column..=start + last_column].fill(MASK_FILL_CHROMA_10BIT);
            }
        }
        Ok(())
    }

    /// Writes [`MASK_FILL_RGB`] into every masked pixel of tightly packed RGB.
    pub fn apply_rgb(&self, rgb: &mut [u8], dimensions: [u32; 2]) -> Result<(), PrivacyMaskError> {
        let count = Self::pixel_count(dimensions)?;
        if rgb.len() != count * 3 {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let Some(policy) = self.active(dimensions)? else {
            return Ok(());
        };
        let width = dimensions[0] as usize;
        for region in policy.regions() {
            let (x, y) = (region.x() as usize, region.y() as usize);
            let (w, h) = (region.width() as usize, region.height() as usize);
            for row in y..y + h {
                let span = &mut rgb[(row * width + x) * 3..(row * width + x + w) * 3];
                for pixel in span.as_chunks_mut::<3>().0 {
                    *pixel = MASK_FILL_RGB;
                }
            }
        }
        Ok(())
    }

    /// Per-pixel permission bytes for RGB privacy projection: 1 visible, 0 masked.
    pub fn allowed(&self, dimensions: [u32; 2]) -> Result<Vec<u8>, PrivacyMaskError> {
        let count = Self::pixel_count(dimensions)?;
        let mut allowed = vec![1_u8; count];
        if let Some(policy) = self.active(dimensions)? {
            let width = dimensions[0] as usize;
            for region in policy.regions() {
                let (x, y) = (region.x() as usize, region.y() as usize);
                let (w, h) = (region.width() as usize, region.height() as usize);
                for row in y..y + h {
                    allowed[row * width + x..row * width + x + w].fill(0);
                }
            }
        }
        Ok(allowed)
    }

    /// Masks a native RGB decode and returns the masked pixels with a receipt whose pixel digest
    /// matches them and whose decoder identity folds the binding. `None` without a policy: the
    /// caller keeps the unmodified decode, which then carries the explicit no-policy marker.
    pub fn mask_rgb_decode(
        &self,
        pixels: &[u8],
        receipt: RgbDecodeReceipt,
    ) -> Result<Option<(Vec<u8>, RgbDecodeReceipt)>, PrivacyMaskError> {
        if self.policy().is_none() {
            return Ok(None);
        }
        let mut rgb = pixels.to_vec();
        self.apply_rgb(&mut rgb, receipt.dimensions)?;
        let decoder = lineage_digest(
            "rgb_decoder",
            ContentDigest::new(DigestAlgorithm::Sha256, receipt.decoder),
            self.digest(),
        );
        let receipt = RgbDecodeReceipt {
            rgb_sha256: ContentDigest::sha256(&rgb).bytes(),
            decoder: decoder.bytes(),
            ..receipt
        };
        Ok(Some((rgb, receipt)))
    }
}

/// Colorimetry specification pinned to a decoded video frame (`RC-21`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ColorimetrySpec {
    /// ITU-R BT.601 limited range (`Y: 16..=235`, `Cb/Cr: 16..=240`).
    Bt601Limited,
    /// ITU-R BT.601 full range (`Y/Cb/Cr: 0..=255`, typical JPEG/MJPEG).
    Bt601Full,
    /// ITU-R BT.709 limited range (`Y: 16..=235`, `Cb/Cr: 16..=240`, HD H.264/H.265).
    Bt709Limited,
    /// ITU-R BT.709 full range (`Y/Cb/Cr: 0..=255`).
    Bt709Full,
}

impl ColorimetrySpec {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bt601Limited => "bt601_limited",
            Self::Bt601Full => "bt601_full",
            Self::Bt709Limited => "bt709_limited",
            Self::Bt709Full => "bt709_full",
        }
    }

    /// Deterministic integer fixed-point (Q10) YCbCr -> RGB conversion (zero float drift).
    #[must_use]
    pub const fn ycbcr_to_rgb(self, y: u8, cb: u8, cr: u8) -> [u8; 3] {
        let cb_off = (cb as i32) - 128;
        let cr_off = (cr as i32) - 128;
        let (r, g, b) = match self {
            Self::Bt601Full => {
                let yv = y as i32;
                (
                    yv + ((1_436 * cr_off + 512) >> 10),
                    yv - ((352 * cb_off + 731 * cr_off + 512) >> 10),
                    yv + ((1_815 * cb_off + 512) >> 10),
                )
            }
            Self::Bt601Limited => {
                let c = (y as i32) - 16;
                let yv = if c > 0 { (c * 1_192 + 512) >> 10 } else { 0 };
                (
                    yv + ((1_634 * cr_off + 512) >> 10),
                    yv - ((401 * cb_off + 832 * cr_off + 512) >> 10),
                    yv + ((2_066 * cb_off + 512) >> 10),
                )
            }
            Self::Bt709Full => {
                let yv = y as i32;
                (
                    yv + ((1_613 * cr_off + 512) >> 10),
                    yv - ((192 * cb_off + 479 * cr_off + 512) >> 10),
                    yv + ((1_900 * cb_off + 512) >> 10),
                )
            }
            Self::Bt709Limited => {
                let c = (y as i32) - 16;
                let yv = if c > 0 { (c * 1_192 + 512) >> 10 } else { 0 };
                (
                    yv + ((1_836 * cr_off + 512) >> 10),
                    yv - ((218 * cb_off + 546 * cr_off + 512) >> 10),
                    yv + ((2_163 * cb_off + 512) >> 10),
                )
            }
        };
        [clamp_u8(r), clamp_u8(g), clamp_u8(b)]
    }
}

#[inline]
const fn clamp_u8(v: i32) -> u8 {
    if v < 0 {
        0
    } else if v > 255 {
        255
    } else {
        v as u8
    }
}

/// Immutable provenance and privacy-binding metadata pinned to every [`MaskedFrameView`] (`RC-21`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaskedFrameMetadata {
    /// Camera / sensor identity.
    pub sensor_id: SensorId,
    /// SHA-256 custody digest of the raw un-reencoded bitstream chunk / source capsule.
    pub source_custody_digest: ContentDigest,
    /// Pinned camera calibration generation.
    pub calibration_generation: u64,
    /// Exact colorimetry metadata (`BT.601`/`BT.709`, limited/full).
    pub colorimetry: ColorimetrySpec,
    /// Frame dimensions `[width, height]` in decoded pixels.
    pub dimensions: [u32; 2],
    /// Canonical `MaskBinding::digest()` that sealed this frame view.
    pub mask_binding_digest: ContentDigest,
    /// Monotonically increasing `mask_epoch` active when this frame was sealed.
    pub mask_epoch: u64,
    /// Canonical masked `[x, y, width, height]` rectangles applied before view construction.
    pub masked_regions: Vec<[u32; 4]>,
    /// Monotonic frame sequence within the stream generation.
    pub frame_sequence: u64,
    /// Capture timestamp in nanoseconds.
    pub capture_ns: i128,
}

/// Per-camera atomic `mask_epoch` fence (`RC-21`).
///
/// Instance-owned (zero global mutable state). Updating a camera's privacy mask calls
/// [`Self::bump`], atomically invalidating all in-flight [`MaskedFrameView`] handles from
/// prior epochs before any observer egress or live preview consumer can read them.
#[derive(Debug)]
pub struct MaskEpochGuard {
    epoch: AtomicU64,
    state: RwLock<(u64, ContentDigest)>,
}

impl MaskEpochGuard {
    /// Initializes a per-sensor epoch fence at `initial_epoch` and `initial_binding_digest`.
    #[must_use]
    pub fn new(initial_epoch: u64, initial_binding_digest: ContentDigest) -> Self {
        Self {
            epoch: AtomicU64::new(initial_epoch),
            state: RwLock::new((initial_epoch, initial_binding_digest)),
        }
    }

    /// Current monotonic `mask_epoch` (lock-free Acquire load).
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Current active `(mask_epoch, mask_binding_digest)` snapshot, failing closed on poison.
    pub fn current_state(&self) -> Result<(u64, ContentDigest), PrivacyMaskError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PrivacyMaskError::MaskPolicyUnavailable)?;
        Ok(*guard)
    }

    /// Atomically bumps `mask_epoch` and binds `new_binding_digest`, fencing out prior epochs.
    pub fn bump(&self, new_binding_digest: ContentDigest) -> Result<u64, PrivacyMaskError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| PrivacyMaskError::MaskPolicyUnavailable)?;
        let next = guard.0.saturating_add(1).max(1);
        *guard = (next, new_binding_digest);
        self.epoch.store(next, Ordering::Release);
        Ok(next)
    }

    /// Verifies that `view` matches BOTH the current `mask_epoch` and active `mask_binding_digest`.
    pub fn verify(&self, view: &MaskedFrameView) -> Result<(), PrivacyMaskError> {
        let fast_epoch = self.epoch.load(Ordering::Acquire);
        if view.mask_epoch() != fast_epoch {
            return Err(PrivacyMaskError::StaleMaskEpoch {
                expected: fast_epoch,
                observed: view.mask_epoch(),
            });
        }
        let (expected_epoch, expected_digest) = self.current_state()?;
        view.validate_epoch(expected_epoch, expected_digest)
    }
}

/// Private sealing module enforcing compile-time non-bypassability (`INV-017`, `FORMAL-009`).
///
/// Outside `sealed_spine`:
/// - `SealedRawFrame` exposes **ZERO** pixel getters — raw unmasked bytes cannot be inspected by
///   any downstream crate or consumer.
/// - `MaskedFrameView` has **ZERO** public constructors — the ONLY way to obtain an
///   `Arc<MaskedFrameView>` is by consuming a `SealedRawFrame` through
///   [`SealedRawFrame::seal_through_privacy_mask`], which validates the `MaskBinding` and fills
///   100% of masked pixels before allocating or returning the view.
mod sealed_spine {
    use super::*;

    enum SealedRawPixels {
        Luma(Vec<u8>),
        Yuv420 {
            luma: Vec<u8>,
            cb: Vec<u8>,
            cr: Vec<u8>,
        },
        Yuv420Main10 {
            luma: Vec<u8>,
            cb: Vec<u8>,
            cr: Vec<u8>,
            luma_10bit: Vec<u16>,
            cb_10bit: Vec<u16>,
            cr_10bit: Vec<u16>,
        },
        Rgb(Vec<u8>),
        /// Pixels have been moved into the privacy-mask sealing transition.
        Consumed,
    }

    impl Drop for SealedRawFrame {
        fn drop(&mut self) {
            // Defense-in-depth (`INV-017`): wipe any unsealed raw pixel buffers if a
            // `SealedRawFrame` is dropped on error/refusal before masking.
            match &mut self.pixels {
                SealedRawPixels::Luma(buf) | SealedRawPixels::Rgb(buf) => buf.fill(0),
                SealedRawPixels::Yuv420 { luma, cb, cr } => {
                    luma.fill(0);
                    cb.fill(0);
                    cr.fill(0);
                }
                SealedRawPixels::Yuv420Main10 {
                    luma,
                    cb,
                    cr,
                    luma_10bit,
                    cb_10bit,
                    cr_10bit,
                } => {
                    luma.fill(0);
                    cb.fill(0);
                    cr.fill(0);
                    luma_10bit.fill(0);
                    cb_10bit.fill(0);
                    cr_10bit.fill(0);
                }
                SealedRawPixels::Consumed => {}
            }
        }
    }

    /// Opaque raw decoded frame whose unmasked pixel buffers are structurally inaccessible to
    /// downstream consumers (`INV-017` / `FORMAL-009`).
    ///
    /// The ONLY consuming transition is [`Self::seal_through_privacy_mask`] (or
    /// [`Self::seal_through_active_policy`]), which enforces privacy masking before producing a
    /// shared [`Arc<MaskedFrameView>`].
    pub struct SealedRawFrame {
        sensor_id: SensorId,
        source_custody_digest: ContentDigest,
        calibration_generation: u64,
        colorimetry: ColorimetrySpec,
        dimensions: [u32; 2],
        frame_sequence: u64,
        capture_ns: i128,
        pixels: SealedRawPixels,
    }

    impl std::fmt::Debug for SealedRawFrame {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SealedRawFrame")
                .field("sensor_id", &self.sensor_id)
                .field("dimensions", &self.dimensions)
                .field("frame_sequence", &self.frame_sequence)
                .field("pixels", &"<sealed-unmasked-redacted>")
                .finish()
        }
    }

    impl SealedRawFrame {
        /// Wraps a decoded tight row-major 8-bit luma plane for mandatory privacy-mask sealing.
        #[allow(clippy::too_many_arguments)]
        pub fn from_luma(
            sensor_id: SensorId,
            source_custody_digest: ContentDigest,
            calibration_generation: u64,
            colorimetry: ColorimetrySpec,
            dimensions: [u32; 2],
            frame_sequence: u64,
            capture_ns: i128,
            luma: Vec<u8>,
        ) -> Result<Self, PrivacyMaskError> {
            let count = MaskBinding::pixel_count(dimensions)?;
            if luma.len() != count {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            Ok(Self {
                sensor_id,
                source_custody_digest,
                calibration_generation,
                colorimetry,
                dimensions,
                frame_sequence,
                capture_ns,
                pixels: SealedRawPixels::Luma(luma),
            })
        }

        /// Wraps decoded 4:2:0 Y/Cb/Cr planes for mandatory privacy-mask sealing.
        #[allow(clippy::too_many_arguments)]
        pub fn from_yuv420(
            sensor_id: SensorId,
            source_custody_digest: ContentDigest,
            calibration_generation: u64,
            colorimetry: ColorimetrySpec,
            dimensions: [u32; 2],
            frame_sequence: u64,
            capture_ns: i128,
            luma: Vec<u8>,
            cb: Vec<u8>,
            cr: Vec<u8>,
        ) -> Result<Self, PrivacyMaskError> {
            let count = MaskBinding::pixel_count(dimensions)?;
            let chroma_count =
                (dimensions[0].div_ceil(2) as usize) * (dimensions[1].div_ceil(2) as usize);
            if luma.len() != count || cb.len() != chroma_count || cr.len() != chroma_count {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            Ok(Self {
                sensor_id,
                source_custody_digest,
                calibration_generation,
                colorimetry,
                dimensions,
                frame_sequence,
                capture_ns,
                pixels: SealedRawPixels::Yuv420 { luma, cb, cr },
            })
        }

        /// Wraps a decoded H.265 Main (8-bit) or Main10 (10-bit) [`fss_codec_h265::Picture`] for
        /// mandatory privacy-mask sealing (`RC-21` + `RC-23`).
        ///
        /// For 10-bit Main10 pictures, BOTH the deterministic rounded 8-bit ML view AND the native
        /// 10-bit 4:2:0 planes are masked atomically before returning `Arc<MaskedFrameView>`.
        #[allow(clippy::too_many_arguments)]
        pub fn from_h265_picture(
            sensor_id: SensorId,
            source_custody_digest: ContentDigest,
            calibration_generation: u64,
            colorimetry: ColorimetrySpec,
            frame_sequence: u64,
            capture_ns: i128,
            picture: &fss_codec_h265::Picture,
        ) -> Result<Self, PrivacyMaskError> {
            let dimensions = [picture.width(), picture.height()];
            let count = MaskBinding::pixel_count(dimensions)?;
            let chroma_count =
                (dimensions[0].div_ceil(2) as usize) * (dimensions[1].div_ceil(2) as usize);
            let luma = picture.luma().to_vec();
            let cb = picture.cb().to_vec();
            let cr = picture.cr().to_vec();
            if luma.len() != count || cb.len() != chroma_count || cr.len() != chroma_count {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            let pixels = if let (Some(y10), Some(cb10), Some(cr10)) =
                (picture.luma_10bit(), picture.cb_10bit(), picture.cr_10bit())
            {
                if y10.len() != count || cb10.len() != chroma_count || cr10.len() != chroma_count {
                    return Err(PrivacyMaskError::InvalidRecord);
                }
                SealedRawPixels::Yuv420Main10 {
                    luma,
                    cb,
                    cr,
                    luma_10bit: y10.to_vec(),
                    cb_10bit: cb10.to_vec(),
                    cr_10bit: cr10.to_vec(),
                }
            } else {
                SealedRawPixels::Yuv420 { luma, cb, cr }
            };
            Ok(Self {
                sensor_id,
                source_custody_digest,
                calibration_generation,
                colorimetry,
                dimensions,
                frame_sequence,
                capture_ns,
                pixels,
            })
        }

        /// Wraps a decoded tightly packed 24-bit RGB buffer for mandatory privacy-mask sealing.
        #[allow(clippy::too_many_arguments)]
        pub fn from_rgb(
            sensor_id: SensorId,
            source_custody_digest: ContentDigest,
            calibration_generation: u64,
            colorimetry: ColorimetrySpec,
            dimensions: [u32; 2],
            frame_sequence: u64,
            capture_ns: i128,
            rgb: Vec<u8>,
        ) -> Result<Self, PrivacyMaskError> {
            let count = MaskBinding::pixel_count(dimensions)?;
            if rgb.len() != count.saturating_mul(3) {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            Ok(Self {
                sensor_id,
                source_custody_digest,
                calibration_generation,
                colorimetry,
                dimensions,
                frame_sequence,
                capture_ns,
                pixels: SealedRawPixels::Rgb(rgb),
            })
        }

        /// Consumes the raw frame through the authoritative [`MaskBinding`], failing closed on
        /// any policy/sensor/digest/resolution mismatch and structurally zeroing/filling 100% of
        /// masked pixels BEFORE returning `Arc<MaskedFrameView>`.
        pub fn seal_through_privacy_mask(
            self,
            binding: &MaskBinding,
            mask_epoch: u64,
        ) -> Result<Arc<MaskedFrameView>, PrivacyMaskError> {
            self.seal(binding, mask_epoch, None)
        }

        /// Bind the camera presentation time to its stream generation. This clock may restart
        /// on reconnect and is independent of the sealed host capture time and calibration.
        pub fn seal_for_stream(
            self,
            binding: &MaskBinding,
            mask_epoch: u64,
            stream_generation: u64,
            media_pts_ns: i128,
        ) -> Result<Arc<MaskedFrameView>, PrivacyMaskError> {
            if stream_generation == 0 || self.frame_sequence == 0 {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            self.seal(binding, mask_epoch, Some((stream_generation, media_pts_ns)))
        }

        fn seal(
            mut self,
            binding: &MaskBinding,
            mask_epoch: u64,
            stream_position: Option<(u64, i128)>,
        ) -> Result<Arc<MaskedFrameView>, PrivacyMaskError> {
            let masked_regions: Vec<[u32; 4]> = match binding {
                MaskBinding::NoPolicy => Vec::new(),
                MaskBinding::Policy(retained) => {
                    if retained.generation == 0
                        || retained.policy.sensor_id() != &self.sensor_id
                        || retained.policy.digest() != retained.digest
                    {
                        return Err(PrivacyMaskError::MaskPolicyUnavailable);
                    }
                    if retained.policy.resolution() != self.dimensions {
                        return Err(PrivacyMaskError::ResolutionMismatch {
                            declared: retained.policy.resolution(),
                            decoded: self.dimensions,
                        });
                    }
                    retained
                        .policy
                        .regions()
                        .iter()
                        .map(|r| [r.x(), r.y(), r.width(), r.height()])
                        .collect()
                }
            };

            let raw_pixels = std::mem::replace(&mut self.pixels, SealedRawPixels::Consumed);
            let (luma, chroma_420, planes_10bit, pre_masked_rgb) = match raw_pixels {
                SealedRawPixels::Luma(mut luma) => {
                    binding.apply_luma(&mut luma, self.dimensions)?;
                    (luma, None, None, None)
                }
                SealedRawPixels::Yuv420 {
                    mut luma,
                    mut cb,
                    mut cr,
                } => {
                    binding.apply_luma(&mut luma, self.dimensions)?;
                    binding.apply_chroma420(&mut cb, &mut cr, self.dimensions)?;
                    (luma, Some((cb, cr)), None, None)
                }
                SealedRawPixels::Yuv420Main10 {
                    mut luma,
                    mut cb,
                    mut cr,
                    mut luma_10bit,
                    mut cb_10bit,
                    mut cr_10bit,
                } => {
                    binding.apply_luma(&mut luma, self.dimensions)?;
                    binding.apply_chroma420(&mut cb, &mut cr, self.dimensions)?;
                    binding.apply_luma_10bit(&mut luma_10bit, self.dimensions)?;
                    binding.apply_chroma420_10bit(&mut cb_10bit, &mut cr_10bit, self.dimensions)?;
                    (
                        luma,
                        Some((cb, cr)),
                        Some((luma_10bit, cb_10bit, cr_10bit)),
                        None,
                    )
                }
                SealedRawPixels::Rgb(mut rgb) => {
                    binding.apply_rgb(&mut rgb, self.dimensions)?;
                    let mut luma = Vec::with_capacity(rgb.len() / 3);
                    for px in rgb.as_chunks::<3>().0 {
                        // Exact integer RGB->luma matching FramePixelInput::extract_luma_into (0-LSB delta).
                        let y = (299_u32 * u32::from(px[0])
                            + 587_u32 * u32::from(px[1])
                            + 114_u32 * u32::from(px[2])
                            + 500)
                            / 1000;
                        luma.push(y.min(255) as u8);
                    }
                    binding.apply_luma(&mut luma, self.dimensions)?;
                    (luma, None, None, Some(rgb))
                }
                SealedRawPixels::Consumed => return Err(PrivacyMaskError::InvalidRecord),
            };

            let rgb_cache = OnceLock::new();
            if let Some(rgb) = pre_masked_rgb {
                let _ = rgb_cache.set(rgb);
            }

            let metadata = MaskedFrameMetadata {
                sensor_id: self.sensor_id.clone(),
                source_custody_digest: self.source_custody_digest,
                calibration_generation: self.calibration_generation,
                colorimetry: self.colorimetry,
                dimensions: self.dimensions,
                mask_binding_digest: binding.digest(),
                mask_epoch,
                masked_regions,
                frame_sequence: self.frame_sequence,
                capture_ns: self.capture_ns,
            };

            Ok(Arc::new(MaskedFrameView {
                metadata,
                stream_position,
                luma,
                chroma_420,
                planes_10bit,
                rgb_cache,
            }))
        }

        /// Seals through a fallible policy-resolution result; ANY load/corruption error fails
        /// closed with [`PrivacyMaskError::MaskPolicyUnavailable`] (`ERR-PRIVACY-MASK-UNAVAILABLE`)
        /// and drops raw pixels with zero frames emitted.
        pub fn seal_through_active_policy(
            self,
            active_policy: Result<&MaskBinding, PrivacyMaskError>,
            mask_epoch: u64,
        ) -> Result<Arc<MaskedFrameView>, PrivacyMaskError> {
            let binding = match active_policy {
                Ok(binding) => binding,
                Err(_) => return Err(PrivacyMaskError::MaskPolicyUnavailable),
            };
            self.seal_through_privacy_mask(binding, mask_epoch)
        }
    }

    /// Zero-copy, immutable, privacy-masked frame view shared across ALL downstream consumers via
    /// `Arc<MaskedFrameView>` (`RC-21`, `INV-017`, `FORMAL-009`).
    ///
    /// Only [`SealedRawFrame`] can construct a view, after applying the privacy mask.
    pub struct MaskedFrameView {
        metadata: MaskedFrameMetadata,
        stream_position: Option<(u64, i128)>,
        luma: Vec<u8>,
        chroma_420: Option<(Vec<u8>, Vec<u8>)>,
        /// Native 10-bit 4:2:0 planes when sealed from an H.265 Main10 picture (already masked).
        planes_10bit: Option<(Vec<u16>, Vec<u16>, Vec<u16>)>,
        /// Instance-local lazy masked RGB cache (zero global mutable state).
        rgb_cache: OnceLock<Vec<u8>>,
    }

    impl std::fmt::Debug for MaskedFrameView {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MaskedFrameView")
                .field("metadata", &self.metadata)
                .field("luma_len", &self.luma.len())
                .field("has_chroma_420", &self.chroma_420.is_some())
                .field("rgb_materialized", &self.rgb_cache.get().is_some())
                .finish()
        }
    }

    impl MaskedFrameView {
        /// Stream generation and camera presentation time in nanoseconds. A general-purpose
        /// masked view has no stream position and cannot be submitted as a live observer frame.
        #[must_use]
        pub const fn stream_position(&self) -> Option<(u64, i128)> {
            self.stream_position
        }

        /// Pinned custody, colorimetry, and privacy-mask metadata.
        #[must_use]
        pub const fn metadata(&self) -> &MaskedFrameMetadata {
            &self.metadata
        }

        /// Frame dimensions `[width, height]`.
        #[must_use]
        pub const fn dimensions(&self) -> [u32; 2] {
            self.metadata.dimensions
        }

        /// Monotonic `mask_epoch` active when this view was sealed.
        #[must_use]
        pub const fn mask_epoch(&self) -> u64 {
            self.metadata.mask_epoch
        }

        /// Canonical `MaskBinding::digest()` active when this view was sealed.
        #[must_use]
        pub const fn mask_binding_digest(&self) -> ContentDigest {
            self.metadata.mask_binding_digest
        }

        /// Zero-copy borrowed slice of the ALREADY-MASKED luma plane.
        #[must_use]
        pub fn masked_luma(&self) -> &[u8] {
            &self.luma
        }

        /// Zero-copy borrowed slices of the ALREADY-MASKED 4:2:0 `(Cb, Cr)` planes, if present.
        #[must_use]
        pub fn masked_chroma_420(&self) -> Option<(&[u8], &[u8])> {
            self.chroma_420
                .as_ref()
                .map(|(cb, cr)| (cb.as_slice(), cr.as_slice()))
        }

        /// Zero-copy borrowed slices of the ALREADY-MASKED 10-bit 4:2:0 `(Y, Cb, Cr)` planes
        /// when sealed from an H.265 Main10 picture (`RC-23`).
        #[must_use]
        pub fn masked_planes_10bit(&self) -> Option<(&[u16], &[u16], &[u16])> {
            self.planes_10bit
                .as_ref()
                .map(|(y, cb, cr)| (y.as_slice(), cb.as_slice(), cr.as_slice()))
        }

        /// Returns whether the instance-local lazy masked RGB cache has been materialized.
        #[must_use]
        pub fn rgb_materialized(&self) -> bool {
            self.rgb_cache.get().is_some()
        }

        /// Zero-copy borrowed slice of tightly packed ALREADY-MASKED RGB pixels.
        ///
        /// Populates the instance-local `OnceLock` at most once across any number of concurrent
        /// `Arc<MaskedFrameView>` consumers, respecting pinned [`ColorimetrySpec`] and re-asserting
        /// [`MASK_FILL_RGB`] on all masked rectangles.
        #[must_use]
        pub fn masked_rgb(&self) -> &[u8] {
            self.rgb_cache
                .get_or_init(|| {
                    let [width, height] = self.metadata.dimensions;
                    let w = width as usize;
                    let h = height as usize;
                    let mut rgb = if let Some((cb, cr)) = &self.chroma_420 {
                        let simd_color = match self.metadata.colorimetry {
                            ColorimetrySpec::Bt601Limited => {
                                fss_codec_h265::simd_kernels::YcbcrColorimetry::Bt601Limited
                            }
                            ColorimetrySpec::Bt601Full => {
                                fss_codec_h265::simd_kernels::YcbcrColorimetry::Bt601Full
                            }
                            ColorimetrySpec::Bt709Limited => {
                                fss_codec_h265::simd_kernels::YcbcrColorimetry::Bt709Limited
                            }
                            ColorimetrySpec::Bt709Full => {
                                fss_codec_h265::simd_kernels::YcbcrColorimetry::Bt709Full
                            }
                        };
                        fss_codec_h265::simd_kernels::ycbcr420_to_rgb_simd(
                            simd_color, w, h, &self.luma, cb, cr,
                        )
                    } else {
                        let mut gray_rgb =
                            Vec::with_capacity(w.saturating_mul(h).saturating_mul(3));
                        for &yv in &self.luma {
                            gray_rgb.push(yv);
                            gray_rgb.push(yv);
                            gray_rgb.push(yv);
                        }
                        gray_rgb
                    };
                    // Re-enforce exact MASK_FILL_RGB on every masked rectangle so even limited-range
                    // YCbCr->RGB scaling never drifts a masked pixel off [16, 16, 16].
                    for &[rx, ry, rw, rh] in &self.metadata.masked_regions {
                        let (rx, ry, rw, rh) = (rx as usize, ry as usize, rw as usize, rh as usize);
                        let rx_clamped = rx.min(w);
                        for row in ry..ry.saturating_add(rh).min(h) {
                            let start = row * w + rx_clamped;
                            let end = (row * w + rx_clamped.saturating_add(rw)).min((row + 1) * w);
                            for px in rgb[start * 3..end * 3].as_chunks_mut::<3>().0 {
                                *px = MASK_FILL_RGB;
                            }
                        }
                    }
                    rgb
                })
                .as_slice()
        }

        /// SHA-256 digest of the ALREADY-MASKED luma plane.
        #[must_use]
        pub fn masked_luma_digest(&self) -> ContentDigest {
            ContentDigest::sha256(&self.luma)
        }

        /// SHA-256 digest of the ALREADY-MASKED RGB plane.
        #[must_use]
        pub fn masked_rgb_digest(&self) -> ContentDigest {
            ContentDigest::sha256(self.masked_rgb())
        }

        /// Exact currently resident heap pixel bytes owned by this view instance.
        #[must_use]
        pub fn resident_pixel_bytes(&self) -> usize {
            let chroma = self
                .chroma_420
                .as_ref()
                .map_or(0, |(cb, cr)| cb.len().saturating_add(cr.len()));
            let rgb = self.rgb_cache.get().map_or(0, Vec::len);
            self.luma.len().saturating_add(chroma).saturating_add(rgb)
        }

        /// Validates that this view's `mask_epoch` and `mask_binding_digest` match expected live
        /// authority; fails closed on stale epoch or binding mismatch.
        pub fn validate_epoch(
            &self,
            expected_epoch: u64,
            expected_binding_digest: ContentDigest,
        ) -> Result<(), PrivacyMaskError> {
            if self.metadata.mask_epoch != expected_epoch {
                return Err(PrivacyMaskError::StaleMaskEpoch {
                    expected: expected_epoch,
                    observed: self.metadata.mask_epoch,
                });
            }
            if self.metadata.mask_binding_digest != expected_binding_digest {
                return Err(PrivacyMaskError::UnmaskedAccessRefused);
            }
            Ok(())
        }

        /// Validates against a live per-sensor atomic [`MaskEpochGuard`].
        pub fn validate_against_guard(
            &self,
            guard: &MaskEpochGuard,
        ) -> Result<(), PrivacyMaskError> {
            guard.verify(self)
        }

        /// Extracts a tightly packed RGB crop over `[x, y, width, height]` strictly from the
        /// ALREADY-MASKED RGB buffer.
        pub fn roi_crop_rgb(&self, rect: [u32; 4]) -> Result<Vec<u8>, PrivacyMaskError> {
            let [fw, fh] = self.metadata.dimensions;
            let [x, y, w, h] = rect;
            if w == 0
                || h == 0
                || u64::from(x).saturating_add(u64::from(w)) > u64::from(fw)
                || u64::from(y).saturating_add(u64::from(h)) > u64::from(fh)
            {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            let rgb = self.masked_rgb();
            let stride = (fw as usize).saturating_mul(3);
            let row_bytes = (w as usize).saturating_mul(3);
            let mut out = Vec::with_capacity((h as usize).saturating_mul(row_bytes));
            for row in (y as usize)..((y + h) as usize) {
                let start = row * stride + (x as usize) * 3;
                out.extend_from_slice(&rgb[start..start + row_bytes]);
            }
            Ok(out)
        }

        /// Builds a redacted aspect-preserving RGB thumbnail strictly from `self.masked_rgb()`,
        /// conservatively filling any thumbnail pixel whose source footprint overlaps a masked
        /// rectangle with [`MASK_FILL_RGB`].
        pub fn redacted_thumbnail_rgb(
            &self,
            max_width: u32,
            max_height: u32,
        ) -> Result<([u32; 2], Vec<u8>), PrivacyMaskError> {
            if max_width == 0 || max_height == 0 {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            let [sw, sh] = self.metadata.dimensions;
            let (tw, th) = if sw <= max_width && sh <= max_height {
                (sw, sh)
            } else if u64::from(sw) * u64::from(max_height) >= u64::from(sh) * u64::from(max_width)
            {
                let tw = max_width.max(1);
                let th = ((u64::from(sh) * u64::from(tw)) / u64::from(sw))
                    .max(1)
                    .min(u64::from(max_height)) as u32;
                (tw, th)
            } else {
                let th = max_height.max(1);
                let tw = ((u64::from(sw) * u64::from(th)) / u64::from(sh))
                    .max(1)
                    .min(u64::from(max_width)) as u32;
                (tw, th)
            };
            let rgb = self.masked_rgb();
            let sw_u = sw as usize;
            let mut out = Vec::with_capacity((tw as usize) * (th as usize) * 3);
            for ty in 0..th {
                let sy0 = ((u64::from(ty) * u64::from(sh)) / u64::from(th)) as u32;
                let sy1 = (((u64::from(ty + 1) * u64::from(sh)) / u64::from(th))
                    .max(u64::from(sy0 + 1)))
                .min(u64::from(sh)) as u32;
                for tx in 0..tw {
                    let sx0 = ((u64::from(tx) * u64::from(sw)) / u64::from(tw)) as u32;
                    let sx1 = (((u64::from(tx + 1) * u64::from(sw)) / u64::from(tw))
                        .max(u64::from(sx0 + 1)))
                    .min(u64::from(sw)) as u32;
                    let touches_mask =
                        self.metadata
                            .masked_regions
                            .iter()
                            .any(|&[mx, my, mw, mh]| {
                                sx0 < mx.saturating_add(mw)
                                    && mx < sx1
                                    && sy0 < my.saturating_add(mh)
                                    && my < sy1
                            });
                    if touches_mask {
                        out.extend_from_slice(&MASK_FILL_RGB);
                    } else {
                        let idx = ((sy0 as usize) * sw_u + (sx0 as usize)) * 3;
                        out.extend_from_slice(&rgb[idx..idx + 3]);
                    }
                }
            }
            Ok(([tw, th], out))
        }
    }
}

pub use sealed_spine::{MaskedFrameView, SealedRawFrame};

/// Explicit outcome returned by [`MaskedFrameRing::push`] so saturation ALWAYS emits
/// deterministic drop/lag accounting into `CoverageWitness` (zero OOM, zero silent continuity lie).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaskedFramePushOutcome {
    /// Whether the incoming `Arc<MaskedFrameView>` was admitted to the ring.
    pub admitted: bool,
    /// Number of frames dropped/evicted to enforce capacity bounds.
    pub dropped_frames: u64,
    /// Resident pixel bytes dropped/evicted to enforce capacity bounds.
    pub dropped_bytes: u64,
    /// True iff saturation caused at least one drop, requiring an explicit `CoverageWitness` gap.
    pub coverage_gap_required: bool,
}

/// Bounded zero-copy ring buffer of [`Arc<MaskedFrameView>`] handles (`RC-21`).
///
/// Consumers obtain cheap `Arc::clone` handles without cloning pixel buffers.
#[derive(Debug)]
pub struct MaskedFrameRing {
    max_frames: usize,
    max_bytes: usize,
    frames: VecDeque<(Arc<MaskedFrameView>, usize)>,
    current_bytes: usize,
    total_dropped_frames: u64,
    total_dropped_bytes: u64,
}

impl MaskedFrameRing {
    /// Constructs a bounded zero-copy ring buffer.
    pub fn new(max_frames: usize, max_bytes: usize) -> Result<Self, PrivacyMaskError> {
        if max_frames == 0 || max_bytes == 0 {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        Ok(Self {
            max_frames,
            max_bytes,
            frames: VecDeque::with_capacity(max_frames.min(256)),
            current_bytes: 0,
            total_dropped_frames: 0,
            total_dropped_bytes: 0,
        })
    }

    /// Admits one `Arc<MaskedFrameView>`, evicting oldest entries or refusing oversized views with
    /// explicit drop/lag accounting (zero unbounded growth).
    pub fn push(&mut self, view: Arc<MaskedFrameView>) -> MaskedFramePushOutcome {
        let frame_bytes = view.resident_pixel_bytes().max(1);
        if frame_bytes > self.max_bytes {
            self.total_dropped_frames = self.total_dropped_frames.saturating_add(1);
            self.total_dropped_bytes = self.total_dropped_bytes.saturating_add(frame_bytes as u64);
            return MaskedFramePushOutcome {
                admitted: false,
                dropped_frames: 1,
                dropped_bytes: frame_bytes as u64,
                coverage_gap_required: true,
            };
        }
        let mut dropped_frames = 0_u64;
        let mut dropped_bytes = 0_u64;
        while self.frames.len() >= self.max_frames
            || self.current_bytes.saturating_add(frame_bytes) > self.max_bytes
        {
            let Some((_, old_bytes)) = self.frames.pop_front() else {
                break;
            };
            self.current_bytes = self.current_bytes.saturating_sub(old_bytes);
            dropped_frames = dropped_frames.saturating_add(1);
            dropped_bytes = dropped_bytes.saturating_add(old_bytes as u64);
        }
        self.frames.push_back((view, frame_bytes));
        self.current_bytes = self.current_bytes.saturating_add(frame_bytes);
        self.total_dropped_frames = self.total_dropped_frames.saturating_add(dropped_frames);
        self.total_dropped_bytes = self.total_dropped_bytes.saturating_add(dropped_bytes);
        MaskedFramePushOutcome {
            admitted: true,
            dropped_frames,
            dropped_bytes,
            coverage_gap_required: dropped_frames > 0,
        }
    }

    /// Zero-copy `Arc::clone` of the newest frame view in the ring.
    #[must_use]
    pub fn latest(&self) -> Option<Arc<MaskedFrameView>> {
        self.frames.back().map(|(view, _)| Arc::clone(view))
    }

    /// Zero-copy `Arc::clone` handles of all buffered frames in oldest-to-newest order.
    #[must_use]
    pub fn snapshot_handles(&self) -> Vec<Arc<MaskedFrameView>> {
        self.frames
            .iter()
            .map(|(view, _)| Arc::clone(view))
            .collect()
    }

    /// Number of frames currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the ring is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Total resident bytes accounted in the ring.
    #[must_use]
    pub const fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    /// Cumulative frames dropped due to ring saturation.
    #[must_use]
    pub const fn total_dropped_frames(&self) -> u64 {
        self.total_dropped_frames
    }

    /// Cumulative bytes dropped due to ring saturation.
    #[must_use]
    pub const fn total_dropped_bytes(&self) -> u64 {
        self.total_dropped_bytes
    }
}
