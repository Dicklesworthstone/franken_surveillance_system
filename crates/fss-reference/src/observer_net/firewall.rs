#![forbid(unsafe_code)]
//! ON-LAN pre-egress media firewall, unforgeable private-field [`RedactedEgressFrame`],
//! 2x2 timestamped contact-sheet composer, and side-channel-safe post-response spatial clamp
//! (`SSO-04`, `INV-017`, `INV-038`, `PRIVACY.md` §4.1).
//!
//! Semantic plane: `"authority"` (privacy enforcement and deterministic redaction receipts only;
//! zero effect authority, zero Serde).
//!
//! # Key Privacy Guarantees
//! 1. **Private-field [`RedactedEgressFrame`]:** constructible **only** inside this module via
//!    [`EgressMediaGate::prepare`] or [`build_contact_sheet_2x2`]; JPEG bytes live in
//!    `Zeroizing<Vec<u8>>` and are never dumped by `fmt::Debug`.
//! 2. **No masked-camera deadlock (`PRIVACY.md` §4.1):** [`EgressCoverageGate::PrivacyMasked`]
//!    admits the *unmasked complement* while `unmasked_area_ppm >= min_observable_area_ppm`;
//!    `Gap`, `OpticalHold`, `PrivacyRefusal`, and `CustodyBlocked` block fail-closed with
//!    `KnowledgeState::NotObservable` (`KSTATE-006`).
//! 3. **Exact solid fill + bilinear tap & 16x16 MCU re-fill:** fills `MASK_FILL_RGB = [16, 16, 16]`
//!    before downscaling, applies exact Q16 integer bilinear resize + symmetric letterbox padding,
//!    then re-projects every mask rectangle, expands outward by [`BILINEAR_TAP_EXPAND_PX`] (`+2`),
//!    snaps outward to [`JPEG_MCU_ALIGN_PX`] (`16x16`) MCU block boundaries, and re-fills
//!    `[16, 16, 16]` so neither bilinear interpolation nor DCT / 4:2:0 chroma subsampling can leak
//!    masked pixels across borders.
//! 4. **Zero metadata markers:** encodes via pure-Rust `fss-codec-jpeg-encode` and verifies every
//!    JPEG marker segment contains **zero** `APP0..APP15` (`0xFFE0..=0xFFEF`) and **zero** `COM`
//!    (`0xFFFE`) segments.
//! 5. **Side-channel-safe post-response spatial clamp (`INV-038`):** inverts [`LetterboxTransform`]
//!    first, drops boxes overlapping interior masks strictly (`any_intersection > 0`), zeros
//!    masked heatmap cells, renormalizes remaining unmasked mass to exact `65_535` u16 sum via
//!    deterministic largest-remainder apportionment so `1_000_000 - total_mass_ppm` cannot leak
//!    masked-region attention, and recomputes exact `peak_x_ppm`, `peak_y_ppm`, `peak_mass_ppm`,
//!    and `total_mass_ppm` via `fss_core::semantic_observer::cell_u16_to_ppm`.

use core::fmt;

use fss_codec_jpeg_encode::{
    EncodeBudget, EncodeConfig, EncodeError, EncodeLimits, MAX_OUTPUT_BYTES, MAX_PIXELS,
    PixelFormat, encode_jpeg,
};
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb_v1};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits};
use fss_core::semantic_observer::{
    BoundingBox2dPpm, LetterboxTransform, OBSERVER_PPM_SCALE, ObserverAnswerValue,
    QuantizedHeatmap2d, SpatialClampAudit, cell_u16_to_ppm,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, SensorId,
};
use zeroize::Zeroizing;

use crate::ingest::privacy_mask::{
    MASK_FILL_RGB, MAX_MASK_DIMENSION, MAX_MASK_REGIONS, MaskBinding, MaskEpochGuard,
    MaskedFrameView, PrivacyMaskError,
};

use super::{
    ERR_OBSERVER_MASK_REQUIRED_001, OBSERVER_PRE_EGRESS_REDACTION_DOMAIN, ObserverTransportError,
};

// Internal computation hash tags (intentionally non-`fss.*.vN` so only the canonical
// `OBSERVER_PRE_EGRESS_REDACTION_DOMAIN` is registered in `registries/DIGEST_DOMAINS.md`).
const FIREWALL_POLICY_DIGEST_TAG: &str = "fss-internal-observer-egress-policy-v1";
const RECT_LIST_EXTRA_MASK_TAG: &str = "fss-internal-observer-extra-masks-v1";
const RECT_LIST_OSD_IGNORE_TAG: &str = "fss-internal-observer-osd-ignore-v1";
const CONTACT_SHEET_SOURCE_TAG: &str = "fss-internal-observer-contact-sheet-source-v1";

/// Default maximum egress pixel edge (`512 px`).
pub const DEFAULT_MAX_EGRESS_EDGE_PX: u32 = 512;

/// Minimum configurable [`EgressFirewallPolicy::max_egress_edge_px`] (`64 px`).
pub const MIN_EGRESS_EDGE_PX: u32 = 64;

/// Hard upper ceiling on any egress image edge (`1024 px`).
pub const HARD_MAX_EGRESS_EDGE_PX: u32 = 1024;

/// Default minimum observable unmasked source area ratio (`50_000 ppm` = `5.0%`).
pub const DEFAULT_MIN_OBSERVABLE_AREA_PPM: u32 = 50_000;

/// Default maximum encoded JPEG byte budget for streaming frames (`48 KiB`).
pub const DEFAULT_STREAMING_MAX_FRAME_BYTES: usize = 48 * 1024;

/// Default maximum encoded JPEG byte budget for single-shot / contact-sheet frames (`192 KiB`).
pub const DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES: usize = 192 * 1024;

/// Minimum admissible `max_frame_bytes` policy setting (`256 B`).
pub const MIN_EGRESS_FRAME_BYTES: usize = 256;

/// Default baseline JPEG quantizer quality (`72`).
pub const DEFAULT_JPEG_QUALITY: u8 = 72;

/// Inclusive minimum permitted egress JPEG quality (`65`).
pub const MIN_JPEG_QUALITY: u8 = 65;

/// Inclusive maximum permitted egress JPEG quality (`78`).
pub const MAX_JPEG_QUALITY: u8 = 78;

/// Post-downscale outward mask expansion in pixels to eliminate bilinear filter tap bleed (`+2 px`).
pub const BILINEAR_TAP_EXPAND_PX: u32 = 2;

/// Outward JPEG MCU alignment block size in pixels (`16x16`, safe for both 4:4:4 and 4:2:0).
pub const JPEG_MCU_ALIGN_PX: u32 = 16;

/// Inclusive maximum number of rectangles in [`EgressFirewallPolicy::egress_extra_mask_rects`].
pub const MAX_EXTRA_MASK_RECTS: usize = 32;

/// Inclusive maximum number of rectangles in [`EgressFirewallPolicy::osd_ignore_rects`].
pub const MAX_OSD_IGNORE_RECTS: usize = 32;

/// Inclusive maximum spatial uncertainty margin inflation in PPM (`50_000` = `5.0%`).
pub const MAX_SPATIAL_CLAMP_MARGIN_PPM: u32 = 50_000;

/// Inclusive maximum ASCII byte length of each delta-time tile label on a 2x2 contact sheet.
pub const MAX_CONTACT_SHEET_LABEL_BYTES: usize = 8;

/// Target total `u16` mass after renormalizing non-zero unmasked heatmap cells (`65_535`).
const HEATMAP_RENORM_TARGET_U16_SUM: u128 = 65_535;

/// Neutral monochrome glyph color drawn strictly inside contact-sheet top header strips.
const HEADER_LABEL_RGB: [u8; 3] = [220, 220, 220];

/// Axis-aligned non-empty pixel rectangle (`width > 0 && height > 0`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PixelRect {
    /// Inclusive left pixel coordinate (`0`-based).
    pub x: u32,
    /// Inclusive top pixel coordinate (`0`-based).
    pub y: u32,
    /// Strictly positive width in pixels (`> 0`).
    pub width: u32,
    /// Strictly positive height in pixels (`> 0`).
    pub height: u32,
}

impl PixelRect {
    /// Constructs a [`PixelRect`] from `(x, y, width, height)`.
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Validates non-zero extents and overflow-free `(x + width, y + height)`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if width/height is zero or overflows `u32`.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        if self.width == 0 || self.height == 0 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "PixelRect width and height must be > 0".to_owned(),
            });
        }
        if self.x.checked_add(self.width).is_none() || self.y.checked_add(self.height).is_none() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "PixelRect right/bottom coordinate overflow".to_owned(),
            });
        }
        Ok(())
    }

    /// Validates that this rectangle is non-empty and lies completely within `frame_w x frame_h`.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] if out of bounds or empty.
    pub fn validate_within(
        &self,
        frame_w: u32,
        frame_h: u32,
    ) -> Result<(), ObserverTransportError> {
        self.validate()?;
        if u64::from(self.x) + u64::from(self.width) > u64::from(frame_w)
            || u64::from(self.y) + u64::from(self.height) > u64::from(frame_h)
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "PixelRect extends outside source frame dimensions".to_owned(),
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for PixelRect {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.x);
        encoder.u32(self.y);
        encoder.u32(self.width);
        encoder.u32(self.height);
    }
}

impl CanonicalDecode for PixelRect {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let rect = Self {
            x: decoder.u32()?,
            y: decoder.u32()?,
            width: decoder.u32()?,
            height: decoder.u32()?,
        };
        rect.validate()
            .map_err(|_| ContractError::InvalidSpatialExtent)?;
        Ok(rect)
    }
}

/// Source coverage and optical/custody admission state evaluated before ON-LAN egress redaction.
///
/// Permits [`Self::Covered`] and [`Self::PrivacyMasked`] so partially masked cameras are not
/// deadlocked (`PRIVACY.md` §4.1), while never treating masked areas as evidence of absence.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EgressCoverageGate {
    /// Source stream has intact coverage with no active hold or gap.
    Covered,
    /// Source carries a privacy mask; the unmasked complement remains eligible for egress when
    /// `unmasked_area_ppm >= min_observable_area_ppm`.
    PrivacyMasked,
    /// Packet/continuity coverage gap; egress blocked (`KSTATE-006`).
    Gap,
    /// Optical health hold (blur, glare, occlusion, tamper); egress blocked (`KSTATE-006`).
    OpticalHold,
    /// Global or sensor-level perception privacy refusal / pause; egress blocked (`KSTATE-006`).
    PrivacyRefusal,
    /// Source custody unavailable, damaged, or deleted; egress blocked (`KSTATE-006`).
    CustodyBlocked,
}

impl EgressCoverageGate {
    /// Returns `true` iff this gate admits redaction and egress of the unmasked frame pixels.
    #[must_use]
    pub const fn permits_egress(self) -> bool {
        matches!(self, Self::Covered | Self::PrivacyMasked)
    }

    /// Returns the static machine-readable refusal reason when egress is blocked.
    #[must_use]
    pub const fn refusal_reason(self) -> Option<&'static str> {
        match self {
            Self::Covered | Self::PrivacyMasked => None,
            Self::Gap => Some("coverage_gap"),
            Self::OpticalHold => Some("optical_hold"),
            Self::PrivacyRefusal => Some("privacy_refusal"),
            Self::CustodyBlocked => Some("custody_blocked"),
        }
    }
}

/// Deterministic ON-LAN pre-egress redaction, sizing, encoding, and spatial-clamp policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressFirewallPolicy {
    /// Require an explicit retained [`MaskBinding::Policy`] (refuse `NoPolicy` with
    /// `ERR-OBSERVER-MASK-REQUIRED-001`). Defaults to `true`.
    pub require_mask_policy: bool,
    /// Inclusive maximum egress pixel edge (`64..=1024`, default `512`).
    pub max_egress_edge_px: u32,
    /// Inclusive minimum egress pixel edge (`1..=max_egress_edge_px`, default `1`; e.g., `280`
    /// for `jev-*` models). Shorter axes are symmetrically padded with `MASK_FILL_RGB`.
    pub min_image_edge_px: u32,
    /// Minimum required unmasked source pixel ratio in PPM (`1..=1_000_000`, default `50_000` = 5%).
    pub min_observable_area_ppm: u32,
    /// If `true`, convert to BT.601 integer luminance and encode `PixelFormat::Grayscale`
    /// (zero chroma channels on the wire). Defaults to `false`.
    pub grayscale_only: bool,
    /// Baseline JPEG quantizer scale (`65..=78`, default `72`).
    pub jpeg_quality: u8,
    /// Hard upper bound on encoded JPEG bytes (`256..=MAX_OUTPUT_BYTES`, default `48 KiB`).
    pub max_frame_bytes: usize,
    /// Optional additional egress-only privacy rectangles (`<= 32`, manifest-declared).
    pub egress_extra_mask_rects: Vec<PixelRect>,
    /// Optional sensor OSD / timestamp ignore rectangles (`<= 32`).
    pub osd_ignore_rects: Vec<PixelRect>,
    /// Conservative outward mask inflation applied during post-response spatial clamping
    /// (`0..=50_000` ppm, default `0`).
    pub spatial_clamp_margin_ppm: u32,
    /// Allow clean single-side partial clipping of bounding boxes against `extra_masks`
    /// (interior `MaskBinding` masks **always** strictly drop on `any_intersection > 0`).
    pub allow_partial_clip_extra_masks: bool,
}

impl Default for EgressFirewallPolicy {
    fn default() -> Self {
        Self {
            require_mask_policy: true,
            max_egress_edge_px: DEFAULT_MAX_EGRESS_EDGE_PX,
            min_image_edge_px: 1,
            min_observable_area_ppm: DEFAULT_MIN_OBSERVABLE_AREA_PPM,
            grayscale_only: false,
            jpeg_quality: DEFAULT_JPEG_QUALITY,
            max_frame_bytes: DEFAULT_STREAMING_MAX_FRAME_BYTES,
            egress_extra_mask_rects: Vec::new(),
            osd_ignore_rects: Vec::new(),
            spatial_clamp_margin_ppm: 0,
            allow_partial_clip_extra_masks: false,
        }
    }
}

impl EgressFirewallPolicy {
    /// Validates every numeric bound and rectangle invariant fail-closed.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] on any out-of-range field.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        if !(MIN_EGRESS_EDGE_PX..=HARD_MAX_EGRESS_EDGE_PX).contains(&self.max_egress_edge_px) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "max_egress_edge_px must be within 64..=1024".to_owned(),
            });
        }
        if self.min_image_edge_px == 0 || self.min_image_edge_px > self.max_egress_edge_px {
            return Err(ObserverTransportError::InvalidInput {
                detail: "min_image_edge_px must be within 1..=max_egress_edge_px".to_owned(),
            });
        }
        if !(1..=OBSERVER_PPM_SCALE).contains(&self.min_observable_area_ppm) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "min_observable_area_ppm must be within 1..=1_000_000".to_owned(),
            });
        }
        if !(MIN_JPEG_QUALITY..=MAX_JPEG_QUALITY).contains(&self.jpeg_quality) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "jpeg_quality must be within 65..=78".to_owned(),
            });
        }
        if !(MIN_EGRESS_FRAME_BYTES..=MAX_OUTPUT_BYTES).contains(&self.max_frame_bytes) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "max_frame_bytes outside permitted bounds".to_owned(),
            });
        }
        if self.egress_extra_mask_rects.len() > MAX_EXTRA_MASK_RECTS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "egress_extra_mask_rects exceeds maximum of 32 rectangles".to_owned(),
            });
        }
        if self.osd_ignore_rects.len() > MAX_OSD_IGNORE_RECTS {
            return Err(ObserverTransportError::InvalidInput {
                detail: "osd_ignore_rects exceeds maximum of 32 rectangles".to_owned(),
            });
        }
        for rect in &self.egress_extra_mask_rects {
            rect.validate()?;
        }
        for rect in &self.osd_ignore_rects {
            rect.validate()?;
        }
        if self.spatial_clamp_margin_ppm > MAX_SPATIAL_CLAMP_MARGIN_PPM {
            return Err(ObserverTransportError::InvalidInput {
                detail: "spatial_clamp_margin_ppm must be <= 50_000".to_owned(),
            });
        }
        Ok(())
    }

    /// Canonical order-independent SHA-256 digest of `egress_extra_mask_rects`.
    #[must_use]
    pub fn egress_extra_mask_digest(&self) -> ContentDigest {
        canonical_rect_list_digest(RECT_LIST_EXTRA_MASK_TAG, &self.egress_extra_mask_rects)
    }

    /// Canonical order-independent SHA-256 digest of `osd_ignore_rects`.
    #[must_use]
    pub fn osd_ignore_digest(&self) -> ContentDigest {
        canonical_rect_list_digest(RECT_LIST_OSD_IGNORE_TAG, &self.osd_ignore_rects)
    }

    /// Deterministic canonical SHA-256 commitment digest across all policy settings.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FIREWALL_POLICY_DIGEST_TAG);
        enc.bool(self.require_mask_policy);
        enc.u32(self.max_egress_edge_px);
        enc.u32(self.min_image_edge_px);
        enc.u32(self.min_observable_area_ppm);
        enc.bool(self.grayscale_only);
        enc.u8(self.jpeg_quality);
        enc.u64(self.max_frame_bytes as u64);
        enc.digest(self.egress_extra_mask_digest());
        enc.digest(self.osd_ignore_digest());
        enc.u32(self.spatial_clamp_margin_ppm);
        enc.bool(self.allow_partial_clip_extra_masks);
        ContentDigest::sha256(&enc.finish())
    }
}

fn canonical_rect_list_digest(tag: &str, rects: &[PixelRect]) -> ContentDigest {
    let mut sorted = rects.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut enc = CanonicalEncoder::new();
    enc.text(tag);
    enc.u32(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
    for rect in &sorted {
        rect.encode_canonical(&mut enc);
    }
    ContentDigest::sha256(&enc.finish())
}

/// Sealed canonical receipt recording the exact ON-LAN privacy redaction, downscale/letterbox
/// transform, and output JPEG digest committed under [`OBSERVER_PRE_EGRESS_REDACTION_DOMAIN`]
/// (`fss.observer.pre_egress_redaction.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreEgressRedactionReceipt {
    /// Stable sensor identity bound to the source frame.
    pub sensor_id: SensorId,
    /// Canonical SHA-256 digest of the source frame (or combined 4-frame sheet inputs).
    pub source_frame_digest: ContentDigest,
    /// Canonical active [`MaskBinding::digest`] applied before egress.
    pub mask_binding_digest: ContentDigest,
    /// Canonical digest of manifest `egress_extra_mask_rects`.
    pub egress_extra_mask_digest: ContentDigest,
    /// Canonical digest of sensor `osd_ignore_rects`.
    pub osd_ignore_digest: ContentDigest,
    /// Original unscaled source width in pixels (`1..=4096`).
    pub original_width: u32,
    /// Original unscaled source height in pixels (`1..=4096`).
    pub original_height: u32,
    /// Final egress JPEG width in pixels (`1..=1024`).
    pub egress_width: u32,
    /// Final egress JPEG height in pixels (`1..=1024`).
    pub egress_height: u32,
    /// Exact integer-PPM letterbox descriptor mapping source space to egress space.
    pub letterbox_transform: LetterboxTransform,
    /// Exact conservative source masked-pixel union ratio in PPM (`0..=1_000_000`).
    pub masked_area_ppm: u32,
    /// `true` iff encoded as single-channel `PixelFormat::Grayscale` (no chroma on wire).
    pub grayscale_only: bool,
    /// Baseline JPEG quality scale used (`65..=78`).
    pub quality: u8,
    /// SHA-256 digest of the encoded redacted JPEG payload bytes.
    pub egress_payload_digest: ContentDigest,
    /// Canonical commitment digest of the [`EgressFirewallPolicy`] used.
    pub policy_digest: ContentDigest,
    /// Empty for single-frame receipts; exactly 4 per-tile [`LetterboxTransform`]s mapping each
    /// tile's original source coordinates into a 2x2 contact sheet.
    pub tile_transforms: Vec<LetterboxTransform>,
}

impl PreEgressRedactionReceipt {
    /// Validates every digest, dimension, letterbox, quality, and tile-transform invariant.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::InvalidInput`] fail-closed on any violation.
    pub fn validate(&self) -> Result<(), ObserverTransportError> {
        check_prod_sha256(self.source_frame_digest, "source_frame_digest")?;
        check_prod_sha256(self.mask_binding_digest, "mask_binding_digest")?;
        check_prod_sha256(self.egress_extra_mask_digest, "egress_extra_mask_digest")?;
        check_prod_sha256(self.osd_ignore_digest, "osd_ignore_digest")?;
        check_prod_sha256(self.egress_payload_digest, "egress_payload_digest")?;
        check_prod_sha256(self.policy_digest, "policy_digest")?;

        if !(1..=MAX_MASK_DIMENSION).contains(&self.original_width)
            || !(1..=MAX_MASK_DIMENSION).contains(&self.original_height)
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt original dimensions must be within 1..=4096".to_owned(),
            });
        }
        if !(1..=HARD_MAX_EGRESS_EDGE_PX).contains(&self.egress_width)
            || !(1..=HARD_MAX_EGRESS_EDGE_PX).contains(&self.egress_height)
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt egress dimensions must be within 1..=1024".to_owned(),
            });
        }
        self.letterbox_transform.validate()?;
        if self.letterbox_transform.src_w != self.original_width
            || self.letterbox_transform.src_h != self.original_height
            || self.letterbox_transform.dst_w != self.egress_width
            || self.letterbox_transform.dst_h != self.egress_height
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt letterbox_transform dimensions mismatch receipt dimensions"
                    .to_owned(),
            });
        }
        if self.masked_area_ppm > OBSERVER_PPM_SCALE {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt masked_area_ppm exceeds 1_000_000".to_owned(),
            });
        }
        if !(MIN_JPEG_QUALITY..=MAX_JPEG_QUALITY).contains(&self.quality) {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt quality must be within 65..=78".to_owned(),
            });
        }
        if !self.tile_transforms.is_empty() && self.tile_transforms.len() != 4 {
            return Err(ObserverTransportError::InvalidInput {
                detail: "receipt tile_transforms must be empty or contain exactly 4 entries"
                    .to_owned(),
            });
        }
        for tf in &self.tile_transforms {
            tf.validate()?;
            if tf.dst_w != self.egress_width || tf.dst_h != self.egress_height {
                return Err(ObserverTransportError::InvalidInput {
                    detail:
                        "contact sheet tile_transform dst dimensions mismatch egress dimensions"
                            .to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Computes the canonical SHA-256 digest under [`OBSERVER_PRE_EGRESS_REDACTION_DOMAIN`]
    /// (`fss.observer.pre_egress_redaction.v1`).
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        self.canonical_digest(OBSERVER_PRE_EGRESS_REDACTION_DOMAIN)
    }
}

impl CanonicalEncode for PreEgressRedactionReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.sensor_id.encode_canonical(encoder);
        encoder.digest(self.source_frame_digest);
        encoder.digest(self.mask_binding_digest);
        encoder.digest(self.egress_extra_mask_digest);
        encoder.digest(self.osd_ignore_digest);
        encoder.u32(self.original_width);
        encoder.u32(self.original_height);
        encoder.u32(self.egress_width);
        encoder.u32(self.egress_height);
        self.letterbox_transform.encode_canonical(encoder);
        encoder.u32(self.masked_area_ppm);
        encoder.bool(self.grayscale_only);
        encoder.u8(self.quality);
        encoder.digest(self.egress_payload_digest);
        encoder.digest(self.policy_digest);
        encoder.u32(u32::try_from(self.tile_transforms.len()).unwrap_or(u32::MAX));
        for tf in &self.tile_transforms {
            tf.encode_canonical(encoder);
        }
    }
}

impl CanonicalDecode for PreEgressRedactionReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let sensor_id = SensorId::decode_canonical(decoder)?;
        let source_frame_digest = decoder.digest()?;
        let mask_binding_digest = decoder.digest()?;
        let egress_extra_mask_digest = decoder.digest()?;
        let osd_ignore_digest = decoder.digest()?;
        let original_width = decoder.u32()?;
        let original_height = decoder.u32()?;
        let egress_width = decoder.u32()?;
        let egress_height = decoder.u32()?;
        let letterbox_transform = LetterboxTransform::decode_canonical(decoder)?;
        let masked_area_ppm = decoder.u32()?;
        let grayscale_only = decoder.bool()?;
        let quality = decoder.u8()?;
        let egress_payload_digest = decoder.digest()?;
        let policy_digest = decoder.digest()?;
        let tile_count =
            usize::try_from(decoder.u32()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if tile_count != 0 && tile_count != 4 {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut tile_transforms = Vec::with_capacity(tile_count);
        for _ in 0..tile_count {
            tile_transforms.push(LetterboxTransform::decode_canonical(decoder)?);
        }
        let receipt = Self {
            sensor_id,
            source_frame_digest,
            mask_binding_digest,
            egress_extra_mask_digest,
            osd_ignore_digest,
            original_width,
            original_height,
            egress_width,
            egress_height,
            letterbox_transform,
            masked_area_ppm,
            grayscale_only,
            quality,
            egress_payload_digest,
            policy_digest,
            tile_transforms,
        };
        receipt
            .validate()
            .map_err(|_| ContractError::InvalidDigest)?;
        Ok(receipt)
    }
}

/// Unforgeable handle carrying one ON-LAN privacy-redacted, metadata-stripped baseline JPEG.
///
/// **All fields are strictly private to [`self`].** A `RedactedEgressFrame` can only be created
/// by [`EgressMediaGate::prepare`] or [`build_contact_sheet_2x2`]. Its payload is held in
/// `Zeroizing<Vec<u8>>` so compressed frame bytes are scrubbed on drop and never printed by `Debug`.
pub struct RedactedEgressFrame {
    encoded_bytes: Zeroizing<Vec<u8>>,
    width: u32,
    height: u32,
    mask_epoch: u64,
    receipt: PreEgressRedactionReceipt,
}

impl Clone for RedactedEgressFrame {
    fn clone(&self) -> Self {
        Self {
            encoded_bytes: Zeroizing::new(self.encoded_bytes.as_slice().to_vec()),
            width: self.width,
            height: self.height,
            mask_epoch: self.mask_epoch,
            receipt: self.receipt.clone(),
        }
    }
}

impl PartialEq for RedactedEgressFrame {
    fn eq(&self, other: &Self) -> bool {
        self.width == other.width
            && self.height == other.height
            && self.mask_epoch == other.mask_epoch
            && self.receipt == other.receipt
            && self.encoded_bytes.as_slice() == other.encoded_bytes.as_slice()
    }
}

impl Eq for RedactedEgressFrame {}

impl fmt::Debug for RedactedEgressFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedEgressFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("encoded_byte_len", &self.encoded_bytes.len())
            .field("mask_epoch", &self.mask_epoch)
            .field("receipt_digest", &self.receipt.receipt_digest())
            .finish()
    }
}

impl RedactedEgressFrame {
    /// Borrows the verified, already-redacted baseline JPEG bytes for internal `observer_net`
    /// transport drivers.
    #[must_use]
    pub(crate) fn encoded_jpeg_bytes(&self) -> &[u8] {
        self.encoded_bytes.as_slice()
    }

    /// Borrows the already-redacted, metadata-stripped baseline JPEG bytes strictly for explicit
    /// owner inspection workflows (such as `fss watch test --save-redacted`).
    ///
    /// Because all fields and constructors of [`RedactedEgressFrame`] are private, callers can
    /// never fabricate a `RedactedEgressFrame` from raw unmasked pixels.
    #[must_use]
    pub fn as_redacted_jpeg_for_preview(&self) -> &[u8] {
        self.encoded_bytes.as_slice()
    }

    /// Length in bytes of the encoded redacted JPEG payload.
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.encoded_bytes.len()
    }

    /// Encoded JPEG width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Encoded JPEG height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Monotonic camera `mask_epoch` bound when this frame was redacted.
    #[must_use]
    pub const fn mask_epoch(&self) -> u64 {
        self.mask_epoch
    }

    /// Sealed canonical [`PreEgressRedactionReceipt`] for this frame.
    #[must_use]
    pub const fn receipt(&self) -> &PreEgressRedactionReceipt {
        &self.receipt
    }
}

/// Stateless ON-LAN pre-egress media redaction gate producing [`RedactedEgressFrame`]s.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EgressMediaGate;

impl EgressMediaGate {
    /// Executes the deterministic ON-LAN pre-egress redaction pipeline strictly from a sealed
    /// zero-copy [`MaskedFrameView`] validated against the live per-sensor atomic
    /// [`MaskEpochGuard`] (`RC-21`, `INV-017`).
    ///
    /// Fails closed with [`ObserverTransportError::MaskEpochStale`] when `view.mask_epoch()` was
    /// superseded by a live privacy-mask update.
    pub fn prepare_from_masked_view(
        view: &MaskedFrameView,
        guard: &MaskEpochGuard,
        coverage: EgressCoverageGate,
        mask_binding: &MaskBinding,
        policy: &EgressFirewallPolicy,
    ) -> Result<RedactedEgressFrame, ObserverTransportError> {
        view.validate_against_guard(guard)
            .map_err(|err| match err {
                PrivacyMaskError::StaleMaskEpoch { expected, observed } => {
                    ObserverTransportError::MaskEpochStale { expected, observed }
                }
                other => ObserverTransportError::EgressDenied {
                    zone_error_id: None,
                    detail: format!("{}: {other}", other.stable_id()),
                },
            })?;
        if view.mask_binding_digest() != mask_binding.digest() {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "ERR-PRIVACY-MASK-001: MaskedFrameView binding digest disagrees with active MaskBinding"
                    .to_owned(),
            });
        }
        let meta = view.metadata();
        Self::prepare(
            meta.sensor_id.clone(),
            view.masked_rgb(),
            meta.dimensions[0],
            meta.dimensions[1],
            meta.source_custody_digest,
            coverage,
            mask_binding,
            view.mask_epoch(),
            policy,
        )
    }

    /// Executes the deterministic ON-LAN pre-egress redaction pipeline over tightly packed RGB
    /// source pixels and returns an unforgeable [`RedactedEgressFrame`].
    ///
    /// # Pipeline Steps
    /// 1. Coverage & optical gate (`Covered` and `PrivacyMasked` allowed; others fail closed with
    ///    `NotObservable` / `KSTATE-006`).
    /// 2. Mandatory `MaskBinding` presence check (`ERR-OBSERVER-MASK-REQUIRED-001` when
    ///    `policy.require_mask_policy && NoPolicy`), sensor/digest integrity, and resolution check.
    /// 3. Copy `src_rgb` into `Zeroizing<Vec<u8>>`, apply `MaskBinding::apply_rgb` +
    ///    `egress_extra_mask_rects` + `osd_ignore_rects` with `MASK_FILL_RGB = [16, 16, 16]`,
    ///    compute exact non-double-counted union `masked_area_ppm`, and fail closed with
    ///    `PrivacyRedacted` (`KSTATE-007`) if `1_000_000 - masked_area_ppm <
    ///    policy.min_observable_area_ppm`.
    /// 4. Aspect-preserving Q16 integer bilinear downscale to `<= policy.max_egress_edge_px`
    ///    (never upscaling) + centered `[16, 16, 16]` letterbox padding to
    ///    `>= policy.min_image_edge_px`, recording exact [`LetterboxTransform`].
    /// 5. Re-project every mask rectangle (`MaskBinding ∪ extra ∪ osd`) into egress pixels,
    ///    expand outward by `+2 px`, snap outward to `16x16` MCU boundaries, and re-fill
    ///    `[16, 16, 16]` (plus re-fill letterbox bars).
    /// 6. Optional BT.601 integer luminance conversion (`PixelFormat::Grayscale`).
    /// 7. Encode baseline JPEG via `fss-codec-jpeg-encode`, assert zero `APPn`/`COM` markers via
    ///    [`assert_no_metadata_markers`], and enforce `encoded.len() <= policy.max_frame_bytes`.
    /// 8. Seal [`PreEgressRedactionReceipt`] under `fss.observer.pre_egress_redaction.v1`.
    ///
    /// # Errors
    /// Returns typed, secret-free [`ObserverTransportError`] on any refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        sensor_id: SensorId,
        src_rgb: &[u8],
        src_width: u32,
        src_height: u32,
        source_frame_digest: ContentDigest,
        coverage: EgressCoverageGate,
        mask_binding: &MaskBinding,
        mask_epoch: u64,
        policy: &EgressFirewallPolicy,
    ) -> Result<RedactedEgressFrame, ObserverTransportError> {
        if let Some(reason) = coverage.refusal_reason() {
            return Err(ObserverTransportError::NotObservable { reason });
        }
        policy.validate()?;
        if !(1..=MAX_MASK_DIMENSION).contains(&src_width)
            || !(1..=MAX_MASK_DIMENSION).contains(&src_height)
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "source frame dimensions must be within 1..=4096".to_owned(),
            });
        }
        let pixel_count = (src_width as usize)
            .checked_mul(src_height as usize)
            .filter(|&n| n > 0 && n <= MAX_PIXELS)
            .ok_or_else(|| ObserverTransportError::InvalidInput {
                detail: "source frame pixel count exceeds 4_194_304 ceiling".to_owned(),
            })?;
        let expected_bytes =
            pixel_count
                .checked_mul(3)
                .ok_or_else(|| ObserverTransportError::InvalidInput {
                    detail: "source RGB byte length overflow".to_owned(),
                })?;
        if src_rgb.len() != expected_bytes {
            return Err(ObserverTransportError::InvalidInput {
                detail: "src_rgb byte length must equal src_width * src_height * 3".to_owned(),
            });
        }
        check_prod_sha256(source_frame_digest, "source_frame_digest")?;

        for rect in &policy.egress_extra_mask_rects {
            rect.validate_within(src_width, src_height)?;
        }
        for rect in &policy.osd_ignore_rects {
            rect.validate_within(src_width, src_height)?;
        }

        // Step 2: Mandatory mask policy check & binding integrity.
        match mask_binding {
            MaskBinding::NoPolicy => {
                if policy.require_mask_policy {
                    return Err(ObserverTransportError::MaskRequired {
                        detail: format!(
                            "{ERR_OBSERVER_MASK_REQUIRED_001}: retained privacy mask policy required before observer egress"
                        ),
                    });
                }
            }
            MaskBinding::Policy(retained) => {
                check_prod_sha256(retained.digest, "mask_binding.policy_digest")?;
                if retained.policy.sensor_id() != &sensor_id {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "MaskBinding sensor_id mismatches frame sensor_id".to_owned(),
                    });
                }
                if retained.digest != retained.policy.digest() {
                    return Err(ObserverTransportError::EgressDenied {
                        zone_error_id: None,
                        detail: "RetainedMaskPolicy digest does not match canonical policy bytes"
                            .to_owned(),
                    });
                }
            }
        }

        // Step 3: Scrub-on-drop copy + solid MASK_FILL_RGB fill + exact union area check.
        let mut masked_rgb = Zeroizing::new(src_rgb.to_vec());
        mask_binding
            .apply_rgb(&mut masked_rgb, [src_width, src_height])
            .map_err(map_privacy_mask_error)?;

        let mut all_rects = Vec::with_capacity(
            mask_binding.policy().map_or(0, |p| p.regions().len())
                + policy.egress_extra_mask_rects.len()
                + policy.osd_ignore_rects.len(),
        );
        if let Some(mask_policy) = mask_binding.policy() {
            for region in mask_policy.regions() {
                all_rects.push(PixelRect::new(
                    region.x(),
                    region.y(),
                    region.width(),
                    region.height(),
                ));
            }
        }
        for &rect in &policy.egress_extra_mask_rects {
            fill_rgb_rect(&mut masked_rgb, src_width, rect, MASK_FILL_RGB);
            all_rects.push(rect);
        }
        for &rect in &policy.osd_ignore_rects {
            fill_rgb_rect(&mut masked_rgb, src_width, rect, MASK_FILL_RGB);
            all_rects.push(rect);
        }

        let masked_pixels = exact_rect_union_area(&all_rects, src_width, src_height);
        let total_pixels = u128::from(src_width) * u128::from(src_height);
        // Round UP (conservative toward privacy) when computing masked ratio.
        let masked_area_ppm =
            u32::try_from((masked_pixels * u128::from(OBSERVER_PPM_SCALE)).div_ceil(total_pixels))
                .unwrap_or(OBSERVER_PPM_SCALE)
                .min(OBSERVER_PPM_SCALE);
        let unmasked_area_ppm = OBSERVER_PPM_SCALE - masked_area_ppm;
        if unmasked_area_ppm < policy.min_observable_area_ppm {
            return Err(ObserverTransportError::PrivacyRedacted {
                masked_area_ppm,
                min_observable_area_ppm: policy.min_observable_area_ppm,
            });
        }

        // Step 4: Deterministic aspect-preserving downscale (never upscale) + letterbox padding.
        let (scaled_w, scaled_h) = fit_within_no_upscale(
            src_width,
            src_height,
            policy.max_egress_edge_px,
            policy.max_egress_edge_px,
        );
        let scaled_rgb = if scaled_w == src_width && scaled_h == src_height {
            masked_rgb
        } else {
            let resized =
                resize_bilinear_rgb(&masked_rgb, src_width, src_height, scaled_w, scaled_h);
            drop(masked_rgb);
            resized
        };

        let dst_w = scaled_w.max(policy.min_image_edge_px);
        let dst_h = scaled_h.max(policy.min_image_edge_px);
        let pad_x = (dst_w - scaled_w) / 2;
        let pad_y = (dst_h - scaled_h) / 2;

        let mut egress_rgb = if dst_w == scaled_w && dst_h == scaled_h {
            scaled_rgb
        } else {
            let mut canvas = Zeroizing::new(vec![
                MASK_FILL_RGB[0];
                (dst_w as usize) * (dst_h as usize) * 3
            ]);
            blit_rgb(
                &scaled_rgb,
                scaled_w,
                scaled_h,
                &mut canvas,
                dst_w,
                pad_x,
                pad_y,
            );
            drop(scaled_rgb);
            canvas
        };

        let letterbox_transform = compute_letterbox_transform(
            src_width, src_height, dst_w, dst_h, pad_x, pad_y, scaled_w, scaled_h,
        )?;

        // Step 5: Post-downscale bilinear tap (+2 px) & 16x16 MCU outward alignment re-fill.
        for &rect in &all_rects {
            let mcu_rect = project_and_align_mask_to_mcu(
                rect, src_width, src_height, scaled_w, scaled_h, pad_x, pad_y, dst_w, dst_h,
            );
            if let Some(aligned) = mcu_rect {
                fill_rgb_rect(&mut egress_rgb, dst_w, aligned, MASK_FILL_RGB);
            }
        }
        refill_letterbox_bars(
            &mut egress_rgb,
            dst_w,
            dst_h,
            pad_x,
            pad_y,
            scaled_w,
            scaled_h,
        );

        // Step 6 & 7: Optional grayscale conversion, baseline JPEG encode, marker & byte checks.
        let encoded = encode_clean_jpeg(&egress_rgb, dst_w, dst_h, policy)?;
        drop(egress_rgb);

        // Step 8: Seal PreEgressRedactionReceipt.
        let egress_payload_digest = ContentDigest::sha256(&encoded);
        let receipt = PreEgressRedactionReceipt {
            sensor_id,
            source_frame_digest,
            mask_binding_digest: mask_binding.digest(),
            egress_extra_mask_digest: policy.egress_extra_mask_digest(),
            osd_ignore_digest: policy.osd_ignore_digest(),
            original_width: src_width,
            original_height: src_height,
            egress_width: dst_w,
            egress_height: dst_h,
            letterbox_transform,
            masked_area_ppm,
            grayscale_only: policy.grayscale_only,
            quality: policy.jpeg_quality,
            egress_payload_digest,
            policy_digest: policy.policy_digest(),
            tile_transforms: Vec::new(),
        };
        receipt.validate()?;

        Ok(RedactedEgressFrame {
            encoded_bytes: encoded,
            width: dst_w,
            height: dst_h,
            mask_epoch,
            receipt,
        })
    }
}

/// Composes four already-redacted [`RedactedEgressFrame`]s into one 2x2 timestamped contact-sheet
/// [`RedactedEgressFrame`] without ever touching raw unmasked source pixels.
///
/// # Invariants
/// - All four inputs **must** be single-frame redacted egress frames (nested contact sheets with
///   non-empty `tile_transforms` are rejected fail-closed).
/// - All four inputs **must** share identical `sensor_id`, `mask_binding_digest`,
///   `egress_extra_mask_digest`, `osd_ignore_digest`, and `mask_epoch`, and match `policy`'s
///   `require_mask_policy`, `egress_extra_mask_digest()`, `osd_ignore_digest()`, and
///   `min_observable_area_ppm` (both per-tile and combined).
/// - Each `delta_labels[i]` must be printable ASCII `<= 8` bytes and is rendered in neutral
///   monochrome strictly inside a dedicated DCT/MCU-aligned top `[16, 16, 16]` header strip per
///   tile (`(label_y + 4) / 8 < tile_y / 8`) so labels never overwrite scene pixels or ring into
///   top-row masked blocks.
/// - Records exact 4 per-tile [`LetterboxTransform`] entries in `receipt.tile_transforms`
///   (composing each tile's own inner letterbox transform into full-sheet normalized PPM space).
///
/// # Errors
/// Returns [`ObserverTransportError`] on nested contact sheets, missing required mask policy,
/// mismatched mask/extra/osd bindings or epochs, insufficient observable area, invalid labels,
/// decode failure, metadata marker violation, or encoded byte-budget overrun.
pub fn build_contact_sheet_2x2(
    frames: &[&RedactedEgressFrame; 4],
    delta_labels: [&str; 4],
    policy: &EgressFirewallPolicy,
) -> Result<RedactedEgressFrame, ObserverTransportError> {
    policy.validate()?;

    for label in delta_labels {
        if label.len() > MAX_CONTACT_SHEET_LABEL_BYTES
            || !label.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            return Err(ObserverTransportError::InvalidInput {
                detail: "contact sheet delta label must be printable ASCII <= 8 bytes".to_owned(),
            });
        }
    }

    let anchor = frames[0];
    anchor.receipt.validate()?;
    let expected_sensor = &anchor.receipt.sensor_id;
    let expected_binding = anchor.receipt.mask_binding_digest;
    let expected_extra = anchor.receipt.egress_extra_mask_digest;
    let expected_osd = anchor.receipt.osd_ignore_digest;
    let expected_epoch = anchor.mask_epoch;

    for frame in frames {
        frame.receipt.validate()?;
        if !frame.receipt.tile_transforms.is_empty() {
            return Err(ObserverTransportError::InvalidInput {
                detail: "nested contact sheets are forbidden; inputs must be single-frame redacted egress frames"
                    .to_owned(),
            });
        }
        if &frame.receipt.sensor_id != expected_sensor {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "contact sheet frames must belong to the same sensor_id".to_owned(),
            });
        }
        if frame.mask_epoch != expected_epoch {
            return Err(ObserverTransportError::MaskEpochStale {
                expected: expected_epoch,
                observed: frame.mask_epoch,
            });
        }
        if frame.receipt.mask_binding_digest != expected_binding
            || frame.receipt.egress_extra_mask_digest != expected_extra
            || frame.receipt.osd_ignore_digest != expected_osd
        {
            return Err(ObserverTransportError::EgressDenied {
                zone_error_id: None,
                detail: "contact sheet frames must share identical mask/extra/osd binding digests"
                    .to_owned(),
            });
        }
        let tile_unmasked_ppm = OBSERVER_PPM_SCALE.saturating_sub(frame.receipt.masked_area_ppm);
        if tile_unmasked_ppm < policy.min_observable_area_ppm {
            return Err(ObserverTransportError::PrivacyRedacted {
                masked_area_ppm: frame.receipt.masked_area_ppm,
                min_observable_area_ppm: policy.min_observable_area_ppm,
            });
        }
        if ContentDigest::sha256(frame.encoded_jpeg_bytes()) != frame.receipt.egress_payload_digest
        {
            return Err(ObserverTransportError::ProtocolError {
                detail: "input RedactedEgressFrame payload digest mismatch".to_owned(),
            });
        }
    }

    if policy.require_mask_policy && expected_binding == MaskBinding::NoPolicy.digest() {
        return Err(ObserverTransportError::MaskRequired {
            detail: format!(
                "{ERR_OBSERVER_MASK_REQUIRED_001}: retained privacy mask policy required for contact sheet egress"
            ),
        });
    }
    if expected_extra != policy.egress_extra_mask_digest() {
        return Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: "contact sheet egress_extra_mask_digest mismatches active firewall policy"
                .to_owned(),
        });
    }
    if expected_osd != policy.osd_ignore_digest() {
        return Err(ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: "contact sheet osd_ignore_digest mismatches active firewall policy".to_owned(),
        });
    }

    let masked_sum: u64 = frames
        .iter()
        .map(|f| u64::from(f.receipt.masked_area_ppm))
        .sum();
    let masked_area_ppm = (masked_sum.div_ceil(4) as u32).min(OBSERVER_PPM_SCALE);
    if OBSERVER_PPM_SCALE.saturating_sub(masked_area_ppm) < policy.min_observable_area_ppm {
        return Err(ObserverTransportError::PrivacyRedacted {
            masked_area_ppm,
            min_observable_area_ppm: policy.min_observable_area_ppm,
        });
    }

    // Decode all 4 already-redacted JPEGs via native pure-Rust fss-codec-mjpeg.
    let mut decoded_tiles: Vec<(u32, u32, Zeroizing<Vec<u8>>)> = Vec::with_capacity(4);
    let mut max_in_w = 1_u32;
    let mut max_in_h = 1_u32;
    for frame in frames {
        let bytes = frame.encoded_jpeg_bytes();
        let max_px = (frame.width as usize).saturating_mul(frame.height as usize);
        let limits = RgbDecodeLimits {
            frame: DecodeLimits {
                maximum_bytes: bytes.len().max(1),
                maximum_dimension: HARD_MAX_EGRESS_EDGE_PX,
                maximum_pixels: max_px.max(1),
                maximum_markers: 64,
            },
            maximum_output_bytes: max_px.saturating_mul(3).max(3),
        };
        let mut budget = DecodeBudget::new(limits.baseline_rgb_work_bound());
        let interp = if frame.receipt.grayscale_only {
            ComponentInterpretation::Grayscale
        } else {
            ComponentInterpretation::YCbCr
        };
        let decoded = decode_rgb_v1(
            bytes,
            frame.receipt.egress_payload_digest.bytes(),
            interp,
            limits,
            &mut budget,
        )
        .map_err(|_| ObserverTransportError::ProtocolError {
            detail: "failed to decode already-redacted input JPEG for contact sheet".to_owned(),
        })?;
        let [dw, dh] = decoded.dimensions();
        if dw != frame.width || dh != frame.height {
            return Err(ObserverTransportError::ProtocolError {
                detail: "decoded redacted JPEG dimensions mismatch receipt".to_owned(),
            });
        }
        max_in_w = max_in_w.max(dw);
        max_in_h = max_in_h.max(dh);
        decoded_tiles.push((dw, dh, Zeroizing::new(decoded.pixels().to_vec())));
    }

    let sheet_cap = policy.max_egress_edge_px.min(HARD_MAX_EGRESS_EDGE_PX);
    // Align header strips, vertical slot stride, outer top padding, and tile_y to 16 px (full
    // MCU boundary) when room permits (sheet_cap >= 128), else 8 px (JPEG DCT block boundary), so
    // bright [220, 220, 220] 3x5 header glyph rows NEVER share an 8x8 DCT block with row 0 of any
    // tile or the bottom row of the tile row above (`(label_y + 4) / 8 < tile_y / 8`).
    let block_align_y = if sheet_cap >= 128 { 16_u32 } else { 8_u32 };
    let header_h = block_align_y;
    let half_cap = (sheet_cap / 2).max(1);
    let max_slot_h = (half_cap / block_align_y).saturating_mul(block_align_y);
    let avail_content_h = max_slot_h.saturating_sub(header_h).max(1);
    let (slot_w, raw_content_h) =
        fit_within_no_upscale(max_in_w, max_in_h, half_cap, avail_content_h);
    let slot_content_h = raw_content_h
        .div_ceil(block_align_y)
        .saturating_mul(block_align_y)
        .min(avail_content_h);
    let slot_h = slot_content_h.saturating_add(header_h);

    let raw_sheet_w = slot_w.saturating_mul(2);
    let raw_sheet_h = slot_h.saturating_mul(2);
    let sheet_w = raw_sheet_w.max(policy.min_image_edge_px).min(sheet_cap);
    let sheet_h = raw_sheet_h.max(policy.min_image_edge_px).min(sheet_cap);
    let outer_pad_x = (sheet_w.saturating_sub(raw_sheet_w)) / 2;
    let outer_pad_y = ((sheet_h.saturating_sub(raw_sheet_h)) / 2 / block_align_y) * block_align_y;

    let mut sheet_rgb = Zeroizing::new(vec![
        MASK_FILL_RGB[0];
        (sheet_w as usize) * (sheet_h as usize) * 3
    ]);
    let mut tile_transforms = Vec::with_capacity(4);

    for (idx, ((dw, dh, tile_pixels), (&frame, label))) in decoded_tiles
        .into_iter()
        .zip(frames.iter().zip(delta_labels.iter()))
        .enumerate()
    {
        let col = (idx as u32) % 2;
        let row = (idx as u32) / 2;
        let origin_x = outer_pad_x + col * slot_w;
        let origin_y = outer_pad_y + row * slot_h;

        // Draw delta-time label strictly inside the dedicated top-edge [16,16,16] strip.
        let label_y = origin_y + header_h.saturating_sub(5) / 2;
        let label_max_y = origin_y + header_h.saturating_sub(1);
        draw_ascii_3x5_label(
            &mut sheet_rgb,
            sheet_w,
            origin_x + 2,
            label_y,
            origin_x + slot_w,
            label_max_y,
            label,
            HEADER_LABEL_RGB,
        );

        let (placed_w, placed_h) = fit_within_no_upscale(dw, dh, slot_w, slot_content_h);
        let tile_x = origin_x + (slot_w - placed_w) / 2;
        let content_pad_y = ((slot_content_h - placed_h) / 2 / block_align_y) * block_align_y;
        let tile_y = origin_y + header_h + content_pad_y;

        if placed_w == dw && placed_h == dh {
            blit_rgb(
                &tile_pixels,
                dw,
                dh,
                &mut sheet_rgb,
                sheet_w,
                tile_x,
                tile_y,
            );
        } else {
            let scaled = resize_bilinear_rgb(&tile_pixels, dw, dh, placed_w, placed_h);
            blit_rgb(
                &scaled,
                placed_w,
                placed_h,
                &mut sheet_rgb,
                sheet_w,
                tile_x,
                tile_y,
            );
        }
        drop(tile_pixels);

        let tile_tf = compose_tile_letterbox(
            &frame.receipt.letterbox_transform,
            tile_x,
            tile_y,
            placed_w,
            placed_h,
            sheet_w,
            sheet_h,
        )?;
        tile_transforms.push(tile_tf);
    }

    let encoded = encode_clean_jpeg(&sheet_rgb, sheet_w, sheet_h, policy)?;
    drop(sheet_rgb);

    // Canonical combined source digest tying all 4 source frames, receipts, and delta labels.
    let mut src_enc = CanonicalEncoder::new();
    src_enc.text(CONTACT_SHEET_SOURCE_TAG);
    for (frame, label) in frames.iter().zip(delta_labels.iter()) {
        src_enc.digest(frame.receipt.source_frame_digest);
        src_enc.digest(frame.receipt.receipt_digest());
        src_enc.text(label);
    }
    let combined_source_digest = ContentDigest::sha256(&src_enc.finish());

    let sheet_letterbox = compute_letterbox_transform(
        raw_sheet_w,
        raw_sheet_h,
        sheet_w,
        sheet_h,
        outer_pad_x,
        outer_pad_y,
        raw_sheet_w,
        raw_sheet_h,
    )?;

    let egress_payload_digest = ContentDigest::sha256(&encoded);
    let receipt = PreEgressRedactionReceipt {
        sensor_id: expected_sensor.clone(),
        source_frame_digest: combined_source_digest,
        mask_binding_digest: expected_binding,
        egress_extra_mask_digest: expected_extra,
        osd_ignore_digest: expected_osd,
        original_width: raw_sheet_w,
        original_height: raw_sheet_h,
        egress_width: sheet_w,
        egress_height: sheet_h,
        letterbox_transform: sheet_letterbox,
        masked_area_ppm,
        grayscale_only: policy.grayscale_only,
        quality: policy.jpeg_quality,
        egress_payload_digest,
        policy_digest: policy.policy_digest(),
        tile_transforms,
    };
    receipt.validate()?;

    Ok(RedactedEgressFrame {
        encoded_bytes: encoded,
        width: sheet_w,
        height: sheet_h,
        mask_epoch: expected_epoch,
        receipt,
    })
}

/// Applies un-letterboxed, side-channel-safe post-response spatial privacy clamping (`INV-017`,
/// `INV-038`) to an [`ObserverAnswerValue`].
///
/// - **`Boxes2d`:** inverts `letterbox` first (dropping boxes wholly inside letterbox bars),
///   inflates `interior_masks` and `extra_masks` outward by `margin_ppm` (plus a conservative
///   `+1` ppm rounding expansion on inverted bounds whenever `letterbox` is non-identity),
///   **strictly drops** any box overlapping (`> 0` area) an interior mask, and drops (or cleanly
///   clips in a canonically sorted, order-independent fixed-point loop on single-side overlap
///   when `allow_partial_clip_extra == true`) boxes overlapping `extra_masks`.
/// - **`Heatmap2d`:** maps every cell through `letterbox.invert_box_ppm` (unless already
///   `letterbox_inverted == true`), zeros cells strictly in letterbox bars or intersecting
///   inflated `interior_masks ∪ extra_masks` (with `+1` ppm conservative expansion on non-identity
///   letterboxes), **renormalizes** remaining non-zero unmasked cell weights to exact `65_535`
///   total `u16` mass via deterministic largest-remainder apportionment (hiding masked-region
///   attention mass from `1_000_000 - total_mass_ppm`!), preserves `letterbox_inverted` as
///   `hm.letterbox_inverted || is_identity_letterbox` since `cells_u16` is mutated in place, and
///   recomputes **exact** `peak_x_ppm`, `peak_y_ppm` (`(0, 0)` when all cells are zero) in the
///   same coordinate frame indicated by `letterbox_inverted`, `peak_mass_ppm`, and
///   `total_mass_ppm` from the final `cells_u16` via [`cell_u16_to_ppm`].
/// - **Non-spatial answers (`Noul`, `Choice`, `Score`, `Number`, `Abstained`):** returned cloned
///   with a zeroed [`SpatialClampAudit`].
///
/// # Privacy Warning (`INV-038`)
/// The returned [`SpatialClampAudit`] MUST stay strictly in admin-only audit records and MUST be
/// omitted from unprivileged `SituationFrame`, MCP, alert, and external views.
///
/// # Errors
/// Returns [`ObserverTransportError::InvalidInput`] on invalid answer, mismatched letterbox,
/// laboratory digest, excessive margin, or out-of-frame mask rectangles.
#[allow(clippy::too_many_arguments)]
pub fn clamp_observer_spatial_outputs(
    answer: &ObserverAnswerValue,
    letterbox: &LetterboxTransform,
    src_width: u32,
    src_height: u32,
    interior_masks: &[PixelRect],
    extra_masks: &[PixelRect],
    margin_ppm: u32,
    allow_partial_clip_extra: bool,
    mask_binding_digest: ContentDigest,
) -> Result<(ObserverAnswerValue, SpatialClampAudit), ObserverTransportError> {
    answer.validate()?;
    letterbox.validate()?;
    if !(1..=MAX_MASK_DIMENSION).contains(&src_width)
        || !(1..=MAX_MASK_DIMENSION).contains(&src_height)
    {
        return Err(ObserverTransportError::InvalidInput {
            detail: "src_width and src_height must be within 1..=4096".to_owned(),
        });
    }
    if letterbox.src_w != src_width || letterbox.src_h != src_height {
        return Err(ObserverTransportError::InvalidInput {
            detail: "letterbox source dimensions mismatch (src_width, src_height)".to_owned(),
        });
    }
    if margin_ppm > MAX_SPATIAL_CLAMP_MARGIN_PPM {
        return Err(ObserverTransportError::InvalidInput {
            detail: "spatial clamp margin_ppm must be <= 50_000".to_owned(),
        });
    }
    check_prod_sha256(mask_binding_digest, "mask_binding_digest")?;
    if interior_masks.len() > MAX_MASK_REGIONS {
        return Err(ObserverTransportError::InvalidInput {
            detail: "interior_masks exceeds maximum of 32 rectangles".to_owned(),
        });
    }
    if extra_masks.len() > MAX_EXTRA_MASK_RECTS + MAX_OSD_IGNORE_RECTS {
        return Err(ObserverTransportError::InvalidInput {
            detail: "extra_masks exceeds maximum of 64 rectangles".to_owned(),
        });
    }
    for rect in interior_masks {
        rect.validate_within(src_width, src_height)?;
    }
    for rect in extra_masks {
        rect.validate_within(src_width, src_height)?;
    }

    let is_identity_letterbox = letterbox.content_x_ppm == 0
        && letterbox.content_y_ppm == 0
        && letterbox.content_w_ppm == OBSERVER_PPM_SCALE
        && letterbox.content_h_ppm == OBSERVER_PPM_SCALE;

    let mut interior_ppm: Vec<(u32, u32, u32, u32)> = interior_masks
        .iter()
        .map(|&r| pixel_rect_to_inflated_ppm(r, src_width, src_height, margin_ppm))
        .collect();
    interior_ppm.sort_unstable();
    interior_ppm.dedup();
    let mut extra_ppm: Vec<(u32, u32, u32, u32)> = extra_masks
        .iter()
        .map(|&r| pixel_rect_to_inflated_ppm(r, src_width, src_height, margin_ppm))
        .collect();
    extra_ppm.sort_unstable();
    extra_ppm.dedup();

    match answer {
        ObserverAnswerValue::Boxes2d { boxes } => {
            let mut kept = Vec::with_capacity(boxes.len());
            let mut audit = SpatialClampAudit::default();

            'outer: for bx in boxes {
                let Some(mut src_box) = letterbox.invert_box_ppm(bx)? else {
                    continue;
                };
                let mut cur = (
                    src_box.left_ppm,
                    src_box.top_ppm,
                    src_box.right_ppm,
                    src_box.bottom_ppm,
                );
                let mut probe = if is_identity_letterbox {
                    cur
                } else {
                    expand_ppm_by_1(cur)
                };
                if interior_ppm.iter().any(|&m| rects_overlap_ppm(probe, m)) {
                    audit.dropped_by_privacy_mask_count =
                        audit.dropped_by_privacy_mask_count.saturating_add(1);
                    continue;
                }
                if !allow_partial_clip_extra {
                    if extra_ppm.iter().any(|&m| rects_overlap_ppm(probe, m)) {
                        audit.dropped_by_privacy_mask_count =
                            audit.dropped_by_privacy_mask_count.saturating_add(1);
                        continue;
                    }
                } else {
                    // Canonically sorted fixed-point single-side clipping (`<= extra_ppm.len()`
                    // passes) ensures strict order independence matching `policy_digest()`.
                    for _ in 0..extra_ppm.len() {
                        let mut progressed = false;
                        for &m in &extra_ppm {
                            if !rects_overlap_ppm(probe, m) {
                                continue;
                            }
                            if let Some(clipped_probe) = clip_single_side_ppm(probe, m)
                                && !rects_overlap_ppm(clipped_probe, m)
                            {
                                probe = clipped_probe;
                                cur = (
                                    cur.0.max(clipped_probe.0),
                                    cur.1.max(clipped_probe.1),
                                    cur.2.min(clipped_probe.2),
                                    cur.3.min(clipped_probe.3),
                                );
                                progressed = true;
                                if cur.0 >= cur.2 || cur.1 >= cur.3 {
                                    audit.dropped_by_privacy_mask_count =
                                        audit.dropped_by_privacy_mask_count.saturating_add(1);
                                    continue 'outer;
                                }
                            }
                        }
                        if !progressed {
                            break;
                        }
                    }
                }
                if cur.0 >= cur.2
                    || cur.1 >= cur.3
                    || probe.0 >= probe.2
                    || probe.1 >= probe.3
                    || interior_ppm.iter().any(|&m| rects_overlap_ppm(probe, m))
                    || extra_ppm.iter().any(|&m| rects_overlap_ppm(probe, m))
                {
                    audit.dropped_by_privacy_mask_count =
                        audit.dropped_by_privacy_mask_count.saturating_add(1);
                    continue;
                }
                src_box.left_ppm = cur.0;
                src_box.top_ppm = cur.1;
                src_box.right_ppm = cur.2;
                src_box.bottom_ppm = cur.3;
                src_box.validate()?;
                kept.push(src_box);
            }
            audit.validate()?;
            Ok((ObserverAnswerValue::Boxes2d { boxes: kept }, audit))
        }
        ObserverAnswerValue::Heatmap2d(hm) => {
            let gw = usize::from(hm.width);
            let gh = usize::from(hm.height);
            let mut cells = hm.cells_u16.clone();
            let mut audit = SpatialClampAudit::default();
            let out_letterbox_inverted = hm.letterbox_inverted || is_identity_letterbox;
            let mut unmasked: Vec<(usize, (u32, u32, u32, u32))> = Vec::with_capacity(cells.len());

            for cy in 0..gh {
                let ey0 = ((cy as u128 * u128::from(OBSERVER_PPM_SCALE)) / (gh as u128)) as u32;
                let ey1 = (((cy + 1) as u128 * u128::from(OBSERVER_PPM_SCALE)).div_ceil(gh as u128))
                    .min(u128::from(OBSERVER_PPM_SCALE)) as u32;
                for cx in 0..gw {
                    let idx = cy * gw + cx;
                    let ex0 = ((cx as u128 * u128::from(OBSERVER_PPM_SCALE)) / (gw as u128)) as u32;
                    let ex1 = (((cx + 1) as u128 * u128::from(OBSERVER_PPM_SCALE))
                        .div_ceil(gw as u128))
                    .min(u128::from(OBSERVER_PPM_SCALE)) as u32;

                    let cell_box = BoundingBox2dPpm {
                        left_ppm: ex0,
                        top_ppm: ey0,
                        right_ppm: ex1,
                        bottom_ppm: ey1,
                        confidence_ppm: None,
                        label: None,
                    };
                    let src_opt = if hm.letterbox_inverted {
                        Some(cell_box)
                    } else {
                        letterbox.invert_box_ppm(&cell_box)?
                    };
                    let Some(src_cell) = src_opt else {
                        // Cell falls wholly inside a letterbox padding bar: zero without leaking
                        // into privacy-mask audit counter.
                        cells[idx] = 0;
                        continue;
                    };
                    let sc = (
                        src_cell.left_ppm,
                        src_cell.top_ppm,
                        src_cell.right_ppm,
                        src_cell.bottom_ppm,
                    );
                    let sc_probe = if is_identity_letterbox {
                        sc
                    } else {
                        expand_ppm_by_1(sc)
                    };
                    if interior_ppm.iter().any(|&m| rects_overlap_ppm(sc_probe, m))
                        || extra_ppm.iter().any(|&m| rects_overlap_ppm(sc_probe, m))
                    {
                        cells[idx] = 0;
                        audit.masked_cells_zeroed_count =
                            audit.masked_cells_zeroed_count.saturating_add(1);
                    } else {
                        // Keep `(peak_x_ppm, peak_y_ppm)` in the same coordinate frame as the
                        // returned `cells_u16` and `letterbox_inverted` flag; mask probing above
                        // always runs in source-sensor space on `sc_probe`.
                        let peak_bounds = if out_letterbox_inverted {
                            sc
                        } else {
                            (ex0, ey0, ex1, ey1)
                        };
                        unmasked.push((idx, peak_bounds));
                    }
                }
            }

            // Deterministic largest-remainder renormalization over unmasked cells so total u16
            // mass equals exact 65_535 whenever any unmasked cell is non-zero (INV-038).
            let sum_unmasked: u128 = unmasked.iter().map(|&(i, _)| u128::from(cells[i])).sum();
            if sum_unmasked > 0 {
                let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(unmasked.len());
                let mut assigned: u128 = 0;
                for &(idx, _) in &unmasked {
                    let w = u128::from(cells[idx]);
                    if w == 0 {
                        cells[idx] = 0;
                        continue;
                    }
                    let num = w * HEATMAP_RENORM_TARGET_U16_SUM;
                    let base = num
                        .checked_div(sum_unmasked)
                        .unwrap_or(0)
                        .min(u128::from(u16::MAX)) as u16;
                    let rem = num.checked_rem(sum_unmasked).unwrap_or(0);
                    cells[idx] = base;
                    assigned += u128::from(base);
                    if base < u16::MAX {
                        remainders.push((idx, rem));
                    }
                }
                let leftover = HEATMAP_RENORM_TARGET_U16_SUM.saturating_sub(assigned) as usize;
                if leftover > 0 {
                    remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    for &(idx, _) in remainders.iter().take(leftover) {
                        cells[idx] = cells[idx].saturating_add(1);
                    }
                }
            }

            // Recompute exact peak_mass_ppm, total_mass_ppm, peak_x_ppm, and peak_y_ppm from the
            // final cells_u16 via `cell_u16_to_ppm` so QuantizedHeatmap2d::validate() matches exact.
            let mut total_mass_ppm: u64 = 0;
            let mut peak_mass_ppm: u32 = 0;
            let mut peak_idx: Option<usize> = None;
            for (idx, &val) in cells.iter().enumerate() {
                let mass = cell_u16_to_ppm(val);
                total_mass_ppm = total_mass_ppm.saturating_add(u64::from(mass));
                if peak_idx.is_none() || mass > peak_mass_ppm {
                    peak_mass_ppm = mass;
                    peak_idx = Some(idx);
                }
            }
            let (peak_x_ppm, peak_y_ppm) = if peak_mass_ppm == 0 {
                (0, 0)
            } else if let Some(pi) = peak_idx
                && let Some(&(_, pb)) = unmasked.iter().find(|&&(i, _)| i == pi)
            {
                (pb.0 + (pb.2 - pb.0) / 2, pb.1 + (pb.3 - pb.1) / 2)
            } else {
                (0, 0)
            };

            let clamped = QuantizedHeatmap2d {
                width: hm.width,
                height: hm.height,
                cells_u16: cells,
                mask_applied: true,
                renormalized_over_unmasked: true,
                mask_binding_digest,
                // `cells_u16` stays in its existing grid layout when mutated in place; only mark
                // `letterbox_inverted` true if the input already was or `letterbox` is identity.
                letterbox_inverted: out_letterbox_inverted,
                peak_x_ppm,
                peak_y_ppm,
                peak_mass_ppm,
                total_mass_ppm,
            };
            clamped.validate()?;
            audit.validate()?;
            Ok((ObserverAnswerValue::Heatmap2d(clamped), audit))
        }
        ObserverAnswerValue::Noul { .. }
        | ObserverAnswerValue::Choice { .. }
        | ObserverAnswerValue::Score { .. }
        | ObserverAnswerValue::Number { .. }
        | ObserverAnswerValue::Abstained { .. } => {
            Ok((answer.clone(), SpatialClampAudit::default()))
        }
    }
}

/// Scans a complete baseline/sequential JPEG byte slice and verifies it starts with `SOI`
/// (`0xFFD8`), ends with `EOI` (`0xFFD9`) with zero trailing bytes, contains **zero** `APPn`
/// (`0xFFE0..=0xFFEF`, including JFIF/EXIF/XMP/ICC/IPTC), `COM` (`0xFFFE`), reserved `JPG`
/// (`0xFFC8`), opaque `JPGn` (`0xFFF0..=0xFFFD`), or reserved `RES` (`0xFF02..=0xFFBF`) markers,
/// and uses strict single-`0xFF` byte-stuffing (`0xFF 0x00`, rejecting `0xFF 0xFF 0x00`) inside
/// `SOS` entropy scans.
///
/// # Errors
/// Returns [`ObserverTransportError::ProtocolError`] if the JPEG is truncated, malformed, carries
/// trailing bytes, uses invalid multi-`0xFF` stuffing, or contains any forbidden marker segment.
pub fn assert_no_metadata_markers(jpeg: &[u8]) -> Result<(), ObserverTransportError> {
    if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return Err(ObserverTransportError::ProtocolError {
            detail: "encoded JPEG missing valid SOI header".to_owned(),
        });
    }
    let mut pos = 2_usize;
    while pos < jpeg.len() {
        if jpeg[pos] != 0xFF {
            return Err(ObserverTransportError::ProtocolError {
                detail: "malformed JPEG marker alignment".to_owned(),
            });
        }
        while pos < jpeg.len() && jpeg[pos] == 0xFF {
            pos += 1;
        }
        if pos >= jpeg.len() {
            return Err(ObserverTransportError::ProtocolError {
                detail: "truncated JPEG marker byte".to_owned(),
            });
        }
        let marker = jpeg[pos];
        pos += 1;

        if marker == 0xD9 {
            if pos != jpeg.len() {
                return Err(ObserverTransportError::ProtocolError {
                    detail: "unexpected trailing bytes after JPEG EOI".to_owned(),
                });
            }
            return Ok(());
        }
        if (0xE0..=0xEF).contains(&marker) || marker == 0xFE {
            return Err(ObserverTransportError::ProtocolError {
                detail: "encoded JPEG contains forbidden APPn or COM metadata marker".to_owned(),
            });
        }
        if marker == 0xC8 || (0xF0..=0xFD).contains(&marker) || (0x02..=0xBF).contains(&marker) {
            return Err(ObserverTransportError::ProtocolError {
                detail: "encoded JPEG contains forbidden opaque JPGn or reserved RES marker"
                    .to_owned(),
            });
        }
        if marker == 0x00 || marker == 0xD8 {
            return Err(ObserverTransportError::ProtocolError {
                detail: "unexpected stuffed or duplicate SOI marker in JPEG framing".to_owned(),
            });
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }

        if pos + 2 > jpeg.len() {
            return Err(ObserverTransportError::ProtocolError {
                detail: "truncated JPEG segment length".to_owned(),
            });
        }
        let seg_len = usize::from(u16::from_be_bytes([jpeg[pos], jpeg[pos + 1]]));
        if seg_len < 2 || pos + seg_len > jpeg.len() {
            return Err(ObserverTransportError::ProtocolError {
                detail: "invalid or truncated JPEG segment payload".to_owned(),
            });
        }
        pos += seg_len;

        if marker == 0xDA {
            // Advance through entropy-coded scan until the next non-stuffed, non-restart marker.
            loop {
                if pos >= jpeg.len() {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "JPEG scan terminated without EOI marker".to_owned(),
                    });
                }
                if jpeg[pos] != 0xFF {
                    pos += 1;
                    continue;
                }
                let ff_start = pos;
                while pos < jpeg.len() && jpeg[pos] == 0xFF {
                    pos += 1;
                }
                if pos >= jpeg.len() {
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "truncated marker inside JPEG entropy scan".to_owned(),
                    });
                }
                let next = jpeg[pos];
                if next == 0x00 {
                    if pos - ff_start == 1 {
                        pos += 1;
                        continue;
                    }
                    return Err(ObserverTransportError::ProtocolError {
                        detail: "invalid multi-0xFF byte stuffing (0xFF 0xFF 0x00) inside JPEG entropy scan"
                            .to_owned(),
                    });
                }
                if (0xD0..=0xD7).contains(&next) {
                    pos += 1;
                    continue;
                }
                pos = ff_start;
                break;
            }
        }
    }
    Err(ObserverTransportError::ProtocolError {
        detail: "encoded JPEG missing EOI marker".to_owned(),
    })
}

fn check_prod_sha256(
    digest: ContentDigest,
    field: &'static str,
) -> Result<(), ObserverTransportError> {
    if digest.is_laboratory() {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!("laboratory digest forbidden in {field}"),
        });
    }
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0_u8; 32] {
        return Err(ObserverTransportError::InvalidInput {
            detail: format!("{field} must be a non-zero SHA-256 digest"),
        });
    }
    Ok(())
}

fn map_privacy_mask_error(err: PrivacyMaskError) -> ObserverTransportError {
    match err {
        PrivacyMaskError::ResolutionMismatch { declared, decoded } => {
            ObserverTransportError::InvalidInput {
                detail: format!(
                    "ERR-PRIVACY-MASK-RESOLUTION-001: mask declared for {}x{} but frame is {}x{}",
                    declared[0], declared[1], decoded[0], decoded[1]
                ),
            }
        }
        PrivacyMaskError::Cancelled => ObserverTransportError::Cancelled {
            detail: "privacy mask enforcement cancelled".to_owned(),
        },
        other => ObserverTransportError::EgressDenied {
            zone_error_id: None,
            detail: format!(
                "{}: privacy mask enforcement refused frame",
                other.stable_id()
            ),
        },
    }
}

fn encode_clean_jpeg(
    egress_rgb: &[u8],
    width: u32,
    height: u32,
    policy: &EgressFirewallPolicy,
) -> Result<Zeroizing<Vec<u8>>, ObserverTransportError> {
    let gray_buf: Option<Zeroizing<Vec<u8>>> = if policy.grayscale_only {
        let mut luma = Zeroizing::new(Vec::with_capacity((width as usize) * (height as usize)));
        for px in egress_rgb.as_chunks::<3>().0 {
            // Classic BT.601 integer luminance: [16, 16, 16] maps to exact 16.
            let y =
                (u32::from(px[0]) * 77 + u32::from(px[1]) * 150 + u32::from(px[2]) * 29 + 128) >> 8;
            luma.push(y.min(255) as u8);
        }
        Some(luma)
    } else {
        None
    };

    let (format, encode_pixels): (PixelFormat, &[u8]) = match &gray_buf {
        Some(luma) => (PixelFormat::Grayscale, luma.as_slice()),
        None => (PixelFormat::Rgb, egress_rgb),
    };

    let limits = EncodeLimits {
        maximum_dimension: HARD_MAX_EGRESS_EDGE_PX,
        maximum_pixels: (width as usize).saturating_mul(height as usize),
        maximum_output_bytes: policy.max_frame_bytes,
    };
    let mut budget = EncodeBudget::new(limits.work_bound(format));
    let pixel_sha256 = ContentDigest::sha256(encode_pixels).bytes();
    let encoded_jpeg = encode_jpeg(
        width,
        height,
        encode_pixels,
        pixel_sha256,
        EncodeConfig {
            quality: policy.jpeg_quality,
            format,
        },
        &limits,
        &mut budget,
    )
    .map_err(|err| match err {
        EncodeError::Limit => ObserverTransportError::InvalidInput {
            detail: "encoded redacted JPEG exceeded max_frame_bytes or pixel ceiling".to_owned(),
        },
        EncodeError::Cancelled => ObserverTransportError::Cancelled {
            detail: "JPEG encoding cancelled".to_owned(),
        },
        other => ObserverTransportError::ProtocolError {
            detail: format!("JPEG encoder failed: {other}"),
        },
    })?;
    drop(gray_buf);

    let encoded = Zeroizing::new(encoded_jpeg.into_bytes());
    assert_no_metadata_markers(&encoded)?;
    if encoded.len() > policy.max_frame_bytes {
        return Err(ObserverTransportError::InvalidInput {
            detail: "encoded redacted JPEG exceeded policy.max_frame_bytes".to_owned(),
        });
    }
    Ok(encoded)
}

fn fill_rgb_rect(rgb: &mut [u8], stride_w: u32, rect: PixelRect, color: [u8; 3]) {
    let w = stride_w as usize;
    let x0 = rect.x as usize;
    let y0 = rect.y as usize;
    let rw = rect.width as usize;
    let rh = rect.height as usize;
    for row in y0..y0 + rh {
        let start = (row * w + x0) * 3;
        let end = start + rw * 3;
        for px in rgb[start..end].as_chunks_mut::<3>().0 {
            px[0] = color[0];
            px[1] = color[1];
            px[2] = color[2];
        }
    }
}

fn blit_rgb(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst: &mut [u8],
    dst_w: u32,
    dst_x: u32,
    dst_y: u32,
) {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dx = dst_x as usize;
    let dy = dst_y as usize;
    let row_bytes = sw * 3;
    for row in 0..sh {
        let s_start = row * row_bytes;
        let d_start = ((dy + row) * dw + dx) * 3;
        dst[d_start..d_start + row_bytes].copy_from_slice(&src[s_start..s_start + row_bytes]);
    }
}

fn refill_letterbox_bars(
    rgb: &mut [u8],
    dst_w: u32,
    dst_h: u32,
    pad_x: u32,
    pad_y: u32,
    content_w: u32,
    content_h: u32,
) {
    if pad_y > 0 {
        fill_rgb_rect(
            rgb,
            dst_w,
            PixelRect::new(0, 0, dst_w, pad_y),
            MASK_FILL_RGB,
        );
    }
    let bottom_y = pad_y + content_h;
    if bottom_y < dst_h {
        fill_rgb_rect(
            rgb,
            dst_w,
            PixelRect::new(0, bottom_y, dst_w, dst_h - bottom_y),
            MASK_FILL_RGB,
        );
    }
    if pad_x > 0 && content_h > 0 {
        fill_rgb_rect(
            rgb,
            dst_w,
            PixelRect::new(0, pad_y, pad_x, content_h),
            MASK_FILL_RGB,
        );
    }
    let right_x = pad_x + content_w;
    if right_x < dst_w && content_h > 0 {
        fill_rgb_rect(
            rgb,
            dst_w,
            PixelRect::new(right_x, pad_y, dst_w - right_x, content_h),
            MASK_FILL_RGB,
        );
    }
}

/// Computes exact union pixel area of `rects` clipped to `[0, frame_w) x [0, frame_h)` via
/// horizontal sweep-line interval merging (never double-counts overlapping rectangles and uses
/// O(R) memory rather than an image-sized mask buffer).
fn exact_rect_union_area(rects: &[PixelRect], frame_w: u32, frame_h: u32) -> u128 {
    if rects.is_empty() || frame_w == 0 || frame_h == 0 {
        return 0;
    }
    let fw = u64::from(frame_w);
    let fh = u64::from(frame_h);
    let mut clipped: Vec<(u64, u64, u64, u64)> = Vec::with_capacity(rects.len());
    let mut ys: Vec<u64> = Vec::with_capacity(rects.len() * 2);
    for r in rects {
        let x0 = u64::from(r.x).min(fw);
        let x1 = (u64::from(r.x) + u64::from(r.width)).min(fw);
        let y0 = u64::from(r.y).min(fh);
        let y1 = (u64::from(r.y) + u64::from(r.height)).min(fh);
        if x0 < x1 && y0 < y1 {
            clipped.push((x0, y0, x1, y1));
            ys.push(y0);
            ys.push(y1);
        }
    }
    if clipped.is_empty() {
        return 0;
    }
    ys.sort_unstable();
    ys.dedup();

    let mut active_x: Vec<(u64, u64)> = Vec::with_capacity(clipped.len());
    let mut total: u128 = 0;
    for strip in ys.windows(2) {
        let sy0 = strip[0];
        let sy1 = strip[1];
        if sy0 >= sy1 {
            continue;
        }
        active_x.clear();
        for &(x0, y0, x1, y1) in &clipped {
            if y0 <= sy0 && sy1 <= y1 {
                active_x.push((x0, x1));
            }
        }
        if active_x.is_empty() {
            continue;
        }
        active_x.sort_unstable();
        let mut merged_w: u64 = 0;
        let mut cur_l = active_x[0].0;
        let mut cur_r = active_x[0].1;
        for &(l, r) in &active_x[1..] {
            if l <= cur_r {
                cur_r = cur_r.max(r);
            } else {
                merged_w += cur_r - cur_l;
                cur_l = l;
                cur_r = r;
            }
        }
        merged_w += cur_r - cur_l;
        total += u128::from(merged_w) * u128::from(sy1 - sy0);
    }
    total
}

fn rounded_scale_dim(dim: u32, target: u32, major: u32) -> u32 {
    let num = u64::from(dim) * u64::from(target) + u64::from(major) / 2;
    (num / u64::from(major)).clamp(1, u64::from(target)) as u32
}

fn fit_within_no_upscale(src_w: u32, src_h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    if src_w <= max_w && src_h <= max_h {
        return (src_w, src_h);
    }
    if u64::from(src_w) * u64::from(max_h) >= u64::from(src_h) * u64::from(max_w) {
        let w = max_w.max(1);
        let h = rounded_scale_dim(src_h, w, src_w).min(max_h.max(1));
        (w, h)
    } else {
        let h = max_h.max(1);
        let w = rounded_scale_dim(src_w, h, src_h).min(max_w.max(1));
        (w, h)
    }
}

/// Deterministic center-mapped Q16 fixed-point bilinear RGB resize matching
/// `crate::image_kernels::resize_bilinear_luma` (float-free, writes into `Zeroizing<Vec<u8>>`).
fn resize_bilinear_rgb(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Zeroizing<Vec<u8>> {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(dw * dh * 3));
    for dy in 0..dh {
        let sy_raw = (((2 * dy as u64 + 1) * (sh as u64)) << 16) / (2 * dh as u64);
        let sy = sy_raw.saturating_sub(1 << 15);
        let y0 = ((sy >> 16) as usize).min(sh - 1);
        let y1 = (y0 + 1).min(sh - 1);
        let fy = sy & 0xFFFF;
        let inv_fy = 0x1_0000 - fy;
        for dx in 0..dw {
            let sx_raw = (((2 * dx as u64 + 1) * (sw as u64)) << 16) / (2 * dw as u64);
            let sx = sx_raw.saturating_sub(1 << 15);
            let x0 = ((sx >> 16) as usize).min(sw - 1);
            let x1 = (x0 + 1).min(sw - 1);
            let fx = sx & 0xFFFF;
            let inv_fx = 0x1_0000 - fx;

            let i00 = (y0 * sw + x0) * 3;
            let i01 = (y0 * sw + x1) * 3;
            let i10 = (y1 * sw + x0) * 3;
            let i11 = (y1 * sw + x1) * 3;
            for ch in 0..3 {
                let top = u64::from(src[i00 + ch]) * inv_fx + u64::from(src[i01 + ch]) * fx;
                let bot = u64::from(src[i10 + ch]) * inv_fx + u64::from(src[i11 + ch]) * fx;
                let value = (top * inv_fy + bot * fy + (1_u64 << 31)) >> 32;
                out.push(value.min(255) as u8);
            }
        }
    }
    out
}

/// Projects a source-space mask rectangle into egress pixels (conservative floor/ceil), expands
/// outward by [`BILINEAR_TAP_EXPAND_PX`] (`+2 px`), and snaps outward to [`JPEG_MCU_ALIGN_PX`]
/// (`16x16`) MCU block boundaries clamped to `(dst_w, dst_h)`.
#[allow(clippy::too_many_arguments)]
fn project_and_align_mask_to_mcu(
    rect: PixelRect,
    src_w: u32,
    src_h: u32,
    scaled_w: u32,
    scaled_h: u32,
    pad_x: u32,
    pad_y: u32,
    dst_w: u32,
    dst_h: u32,
) -> Option<PixelRect> {
    let sx0 = ((u64::from(rect.x) * u64::from(scaled_w)) / u64::from(src_w)) as u32;
    let sx1 =
        ((u64::from(rect.x + rect.width) * u64::from(scaled_w)).div_ceil(u64::from(src_w))) as u32;
    let sy0 = ((u64::from(rect.y) * u64::from(scaled_h)) / u64::from(src_h)) as u32;
    let sy1 =
        ((u64::from(rect.y + rect.height) * u64::from(scaled_h)).div_ceil(u64::from(src_h))) as u32;

    let ex0 = pad_x.saturating_add(sx0);
    let ex1 = pad_x.saturating_add(sx1).min(dst_w);
    let ey0 = pad_y.saturating_add(sy0);
    let ey1 = pad_y.saturating_add(sy1).min(dst_h);

    let tx0 = ex0.saturating_sub(BILINEAR_TAP_EXPAND_PX);
    let ty0 = ey0.saturating_sub(BILINEAR_TAP_EXPAND_PX);
    let tx1 = ex1.saturating_add(BILINEAR_TAP_EXPAND_PX).min(dst_w);
    let ty1 = ey1.saturating_add(BILINEAR_TAP_EXPAND_PX).min(dst_h);

    let mx0 = (tx0 / JPEG_MCU_ALIGN_PX) * JPEG_MCU_ALIGN_PX;
    let my0 = (ty0 / JPEG_MCU_ALIGN_PX) * JPEG_MCU_ALIGN_PX;
    let mx1 = tx1
        .div_ceil(JPEG_MCU_ALIGN_PX)
        .saturating_mul(JPEG_MCU_ALIGN_PX)
        .min(dst_w);
    let my1 = ty1
        .div_ceil(JPEG_MCU_ALIGN_PX)
        .saturating_mul(JPEG_MCU_ALIGN_PX)
        .min(dst_h);

    if mx0 < mx1 && my0 < my1 {
        Some(PixelRect::new(mx0, my0, mx1 - mx0, my1 - my0))
    } else {
        None
    }
}

fn div_round_ties_even_ppm(num: u128, den: u128) -> u32 {
    let q = num / den;
    let r = num % den;
    let twice_r = r.saturating_mul(2);
    let rounded = if twice_r > den || (twice_r == den && (q & 1) == 1) {
        q.saturating_add(1)
    } else {
        q
    };
    u32::try_from(rounded)
        .unwrap_or(OBSERVER_PPM_SCALE)
        .min(OBSERVER_PPM_SCALE)
}

#[allow(clippy::too_many_arguments)]
fn compute_letterbox_transform(
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    content_x_px: u32,
    content_y_px: u32,
    content_w_px: u32,
    content_h_px: u32,
) -> Result<LetterboxTransform, ObserverTransportError> {
    let scale = u128::from(OBSERVER_PPM_SCALE);
    let x0 = div_round_ties_even_ppm(u128::from(content_x_px) * scale, u128::from(dst_w));
    let x1 = div_round_ties_even_ppm(
        u128::from(content_x_px + content_w_px) * scale,
        u128::from(dst_w),
    );
    let y0 = div_round_ties_even_ppm(u128::from(content_y_px) * scale, u128::from(dst_h));
    let y1 = div_round_ties_even_ppm(
        u128::from(content_y_px + content_h_px) * scale,
        u128::from(dst_h),
    );
    let tf = LetterboxTransform {
        src_w,
        src_h,
        dst_w,
        dst_h,
        content_x_ppm: x0,
        content_y_ppm: y0,
        content_w_ppm: x1.saturating_sub(x0),
        content_h_ppm: y1.saturating_sub(y0),
    };
    tf.validate()?;
    Ok(tf)
}

fn compose_tile_letterbox(
    inner: &LetterboxTransform,
    tile_x: u32,
    tile_y: u32,
    placed_w: u32,
    placed_h: u32,
    sheet_w: u32,
    sheet_h: u32,
) -> Result<LetterboxTransform, ObserverTransportError> {
    let scale = u128::from(OBSERVER_PPM_SCALE);
    let inner_x1 = u128::from(inner.content_x_ppm) + u128::from(inner.content_w_ppm);
    let inner_y1 = u128::from(inner.content_y_ppm) + u128::from(inner.content_h_ppm);

    let sx0 = div_round_ties_even_ppm(
        u128::from(tile_x) * scale + u128::from(placed_w) * u128::from(inner.content_x_ppm),
        u128::from(sheet_w),
    );
    let sx1 = div_round_ties_even_ppm(
        u128::from(tile_x) * scale + u128::from(placed_w) * inner_x1,
        u128::from(sheet_w),
    );
    let sy0 = div_round_ties_even_ppm(
        u128::from(tile_y) * scale + u128::from(placed_h) * u128::from(inner.content_y_ppm),
        u128::from(sheet_h),
    );
    let sy1 = div_round_ties_even_ppm(
        u128::from(tile_y) * scale + u128::from(placed_h) * inner_y1,
        u128::from(sheet_h),
    );
    let tf = LetterboxTransform {
        src_w: inner.src_w,
        src_h: inner.src_h,
        dst_w: sheet_w,
        dst_h: sheet_h,
        content_x_ppm: sx0,
        content_y_ppm: sy0,
        content_w_ppm: sx1.saturating_sub(sx0),
        content_h_ppm: sy1.saturating_sub(sy0),
    };
    tf.validate()?;
    Ok(tf)
}

fn pixel_rect_to_inflated_ppm(
    rect: PixelRect,
    src_w: u32,
    src_h: u32,
    margin_ppm: u32,
) -> (u32, u32, u32, u32) {
    let scale = u128::from(OBSERVER_PPM_SCALE);
    let w = u128::from(src_w);
    let h = u128::from(src_h);
    let left = ((u128::from(rect.x) * scale) / w) as u32;
    let top = ((u128::from(rect.y) * scale) / h) as u32;
    let right = ((u128::from(rect.x + rect.width) * scale).div_ceil(w)) as u32;
    let bottom = ((u128::from(rect.y + rect.height) * scale).div_ceil(h)) as u32;
    (
        left.saturating_sub(margin_ppm),
        top.saturating_sub(margin_ppm),
        right.saturating_add(margin_ppm).min(OBSERVER_PPM_SCALE),
        bottom.saturating_add(margin_ppm).min(OBSERVER_PPM_SCALE),
    )
}

const fn expand_ppm_by_1(rect: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    let r2 = rect.2.saturating_add(1);
    let r3 = rect.3.saturating_add(1);
    (
        rect.0.saturating_sub(1),
        rect.1.saturating_sub(1),
        if r2 > OBSERVER_PPM_SCALE {
            OBSERVER_PPM_SCALE
        } else {
            r2
        },
        if r3 > OBSERVER_PPM_SCALE {
            OBSERVER_PPM_SCALE
        } else {
            r3
        },
    )
}

const fn rects_overlap_ppm(a: (u32, u32, u32, u32), b: (u32, u32, u32, u32)) -> bool {
    a.0 < b.2 && b.0 < a.2 && a.1 < b.3 && b.1 < a.3
}

/// Cleanly clips `bx` against `mask` ONLY when `mask` cuts strictly one full side of `bx`.
/// Returns `None` (fail-closed drop) if `mask` completely covers `bx`, punches an interior hole,
/// splits `bx` into two disjoint pieces, or clips a corner into a non-rectangular L-shape.
const fn clip_single_side_ppm(
    bx: (u32, u32, u32, u32),
    mask: (u32, u32, u32, u32),
) -> Option<(u32, u32, u32, u32)> {
    let (l, t, r, b) = bx;
    let (ml, mt, mr, mb) = mask;
    if ml <= l && mt <= t && mr >= r && mb >= b {
        return None;
    }
    let covers_vertical = mt <= t && mb >= b;
    let covers_horizontal = ml <= l && mr >= r;
    if covers_vertical {
        if ml <= l && mr < r {
            return Some((mr, t, r, b));
        }
        if mr >= r && ml > l {
            return Some((l, t, ml, b));
        }
        return None;
    }
    if covers_horizontal {
        if mt <= t && mb < b {
            return Some((l, mb, r, b));
        }
        if mb >= b && mt > t {
            return Some((l, t, r, mt));
        }
        return None;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn draw_ascii_3x5_label(
    rgb: &mut [u8],
    stride_w: u32,
    start_x: u32,
    start_y: u32,
    max_x: u32,
    max_y: u32,
    label: &str,
    color: [u8; 3],
) {
    let mut cursor_x = start_x;
    for byte in label.bytes() {
        if cursor_x + 3 > max_x {
            break;
        }
        let glyph = glyph_3x5(byte);
        for (gy, &bits) in glyph.iter().enumerate() {
            let py = start_y + gy as u32;
            if py >= max_y {
                continue;
            }
            for gx in 0..3_u32 {
                if (bits & (1_u8 << (2 - gx))) != 0 {
                    let px = cursor_x + gx;
                    if px < max_x {
                        let off = ((py as usize) * (stride_w as usize) + (px as usize)) * 3;
                        rgb[off] = color[0];
                        rgb[off + 1] = color[1];
                        rgb[off + 2] = color[2];
                    }
                }
            }
        }
        cursor_x = cursor_x.saturating_add(4);
    }
}

const fn glyph_3x5(byte: u8) -> [u8; 5] {
    match byte.to_ascii_uppercase() {
        b' ' => [0b000, 0b000, 0b000, 0b000, 0b000],
        b'-' => [0b000, 0b000, 0b111, 0b000, 0b000],
        b'+' => [0b000, 0b010, 0b111, 0b010, 0b000],
        b'.' => [0b000, 0b000, 0b000, 0b000, 0b010],
        b':' => [0b000, 0b010, 0b000, 0b010, 0b000],
        b'/' => [0b001, 0b001, 0b010, 0b100, 0b100],
        b'_' => [0b000, 0b000, 0b000, 0b000, 0b111],
        b'0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        b'1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        b'2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        b'3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        b'4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        b'5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        b'6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        b'7' => [0b111, 0b001, 0b001, 0b010, 0b010],
        b'8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        b'9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        b'A' => [0b010, 0b101, 0b111, 0b101, 0b101],
        b'B' => [0b110, 0b101, 0b110, 0b101, 0b110],
        b'C' => [0b111, 0b100, 0b100, 0b100, 0b111],
        b'D' => [0b110, 0b101, 0b101, 0b101, 0b110],
        b'E' => [0b111, 0b100, 0b110, 0b100, 0b111],
        b'F' => [0b111, 0b100, 0b110, 0b100, 0b100],
        b'G' => [0b111, 0b100, 0b101, 0b101, 0b111],
        b'H' => [0b101, 0b101, 0b111, 0b101, 0b101],
        b'I' => [0b111, 0b010, 0b010, 0b010, 0b111],
        b'J' => [0b001, 0b001, 0b001, 0b101, 0b111],
        b'K' => [0b101, 0b101, 0b110, 0b101, 0b101],
        b'L' => [0b100, 0b100, 0b100, 0b100, 0b111],
        b'M' => [0b101, 0b111, 0b111, 0b101, 0b101],
        b'N' => [0b111, 0b101, 0b101, 0b101, 0b101],
        b'O' => [0b111, 0b101, 0b101, 0b101, 0b111],
        b'P' => [0b111, 0b101, 0b111, 0b100, 0b100],
        b'Q' => [0b111, 0b101, 0b101, 0b111, 0b001],
        b'R' => [0b110, 0b101, 0b110, 0b101, 0b101],
        b'S' => [0b111, 0b100, 0b111, 0b001, 0b111],
        b'T' => [0b111, 0b010, 0b010, 0b010, 0b010],
        b'U' => [0b101, 0b101, 0b101, 0b101, 0b111],
        b'V' => [0b101, 0b101, 0b101, 0b101, 0b010],
        b'W' => [0b101, 0b101, 0b111, 0b111, 0b101],
        b'X' => [0b101, 0b101, 0b010, 0b101, 0b101],
        b'Y' => [0b101, 0b101, 0b010, 0b010, 0b010],
        b'Z' => [0b111, 0b001, 0b010, 0b100, 0b111],
        _ => [0b111, 0b101, 0b101, 0b101, 0b111],
    }
}

#[cfg(test)]
mod tests {
    use fss_core::KnowledgeState;

    use crate::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn make_binding(
        sensor: &SensorId,
        w: u32,
        h: u32,
        rects: &[[u32; 4]],
    ) -> Result<MaskBinding, Box<dyn std::error::Error>> {
        let policy = PrivacyMaskPolicy::new(sensor.clone(), [w, h], rects)?;
        let digest = policy.digest();
        Ok(MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            policy,
            digest,
            generation: 1,
        })))
    }

    fn decode_frame_rgb(
        frame: &RedactedEgressFrame,
    ) -> Result<(Vec<u8>, usize, usize), Box<dyn std::error::Error>> {
        let bytes = frame.as_redacted_jpeg_for_preview();
        let max_px = (frame.width() as usize) * (frame.height() as usize);
        let limits = RgbDecodeLimits {
            frame: DecodeLimits {
                maximum_bytes: bytes.len(),
                maximum_dimension: HARD_MAX_EGRESS_EDGE_PX,
                maximum_pixels: max_px,
                maximum_markers: 64,
            },
            maximum_output_bytes: max_px * 3,
        };
        let mut budget = DecodeBudget::new(limits.baseline_rgb_work_bound());
        let interp = if frame.receipt().grayscale_only {
            ComponentInterpretation::Grayscale
        } else {
            ComponentInterpretation::YCbCr
        };
        let decoded = decode_rgb_v1(
            bytes,
            frame.receipt().egress_payload_digest.bytes(),
            interp,
            limits,
            &mut budget,
        )?;
        assert_eq!(decoded.dimensions(), [frame.width(), frame.height()]);
        let r = decoded.receipt();
        Ok((
            decoded.pixels().to_vec(),
            r.metadata_segments,
            r.metadata_bytes,
        ))
    }

    fn make_exact_heatmap(
        width: u16,
        height: u16,
        cells_u16: Vec<u16>,
        mask_binding_digest: ContentDigest,
    ) -> Result<QuantizedHeatmap2d, Box<dyn std::error::Error>> {
        let gw = usize::from(width);
        let gh = usize::from(height);
        let mut total_mass_ppm = 0_u64;
        let mut peak_mass_ppm = 0_u32;
        let mut peak_idx = 0_usize;
        for (idx, &c) in cells_u16.iter().enumerate() {
            let m = cell_u16_to_ppm(c);
            total_mass_ppm += u64::from(m);
            if m > peak_mass_ppm {
                peak_mass_ppm = m;
                peak_idx = idx;
            }
        }
        let (peak_x_ppm, peak_y_ppm) = if peak_mass_ppm == 0 {
            (0, 0)
        } else {
            let cx = peak_idx % gw;
            let cy = peak_idx / gw;
            (
                (((2 * cx + 1) as u64 * u64::from(OBSERVER_PPM_SCALE)) / (2 * gw as u64)) as u32,
                (((2 * cy + 1) as u64 * u64::from(OBSERVER_PPM_SCALE)) / (2 * gh as u64)) as u32,
            )
        };
        let hm = QuantizedHeatmap2d {
            width,
            height,
            cells_u16,
            mask_applied: false,
            renormalized_over_unmasked: false,
            mask_binding_digest,
            letterbox_inverted: false,
            peak_x_ppm,
            peak_y_ppm,
            peak_mass_ppm,
            total_mass_ppm,
        };
        hm.validate()?;
        Ok(hm)
    }

    #[test]
    fn magenta_checkerboard_canary_round_trip_proves_zero_chroma_bleed_and_zero_metadata()
    -> TestResult {
        let sensor = SensorId::parse("sensor:porch")?;
        // Use 640x360 so preparation exercises Q16 bilinear downscale -> 512x288!
        let (sw, sh) = (640_u32, 360_u32);
        // Non-MCU-aligned mask rectangle [61, 45, 93, 77].
        let mask_rect = [61_u32, 45, 93, 77];
        let mut rgb = vec![0_u8; (sw as usize) * (sh as usize) * 3];
        for y in 0..sh {
            for x in 0..sw {
                let off = ((y * sw + x) * 3) as usize;
                let inside = x >= mask_rect[0]
                    && x < mask_rect[0] + mask_rect[2]
                    && y >= mask_rect[1]
                    && y < mask_rect[1] + mask_rect[3];
                if inside {
                    // Adversarial (255, 0, 255) magenta checkerboard inside the privacy mask!
                    if (x + y).is_multiple_of(2) {
                        rgb[off..off + 3].copy_from_slice(&[255, 0, 255]);
                    } else {
                        rgb[off..off + 3].copy_from_slice(&[0, 255, 0]);
                    }
                } else {
                    // Calm teal scene outside (zero magenta anywhere in unmasked source).
                    rgb[off..off + 3].copy_from_slice(&[40, 150, 185]);
                }
            }
        }
        let binding = make_binding(&sensor, sw, sh, &[mask_rect])?;
        let src_digest = ContentDigest::sha256(&rgb);
        let policy = EgressFirewallPolicy::default();

        let frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            7,
            &policy,
        )?;
        assert_eq!(frame.width(), 512);
        assert_eq!(frame.height(), 288);
        assert_eq!(frame.mask_epoch(), 7);
        assert!(frame.encoded_byte_len() <= DEFAULT_STREAMING_MAX_FRAME_BYTES);
        assert_no_metadata_markers(frame.as_redacted_jpeg_for_preview())?;

        // Debug must never dump raw JPEG bytes.
        let dbg = format!("{frame:?}");
        assert!(dbg.contains("RedactedEgressFrame"));
        assert!(dbg.contains("receipt_digest"));
        assert!(dbg.len() < 512);

        // Canonical encode/decode round-trip on receipt.
        let rec_bytes = frame.receipt().canonical_bytes();
        let rec_decoded = PreEgressRedactionReceipt::from_canonical_bytes(&rec_bytes)?;
        assert_eq!(&rec_decoded, frame.receipt());
        assert_eq!(
            rec_decoded.receipt_digest(),
            frame.receipt().receipt_digest()
        );

        let (decoded, meta_segs, meta_bytes) = decode_frame_rgb(&frame)?;
        assert_eq!(meta_segs, 0);
        assert_eq!(meta_bytes, 0);

        let aligned = project_and_align_mask_to_mcu(
            PixelRect::new(mask_rect[0], mask_rect[1], mask_rect[2], mask_rect[3]),
            sw,
            sh,
            512,
            288,
            0,
            0,
            512,
            288,
        )
        .ok_or("expected aligned MCU mask rect")?;
        assert!(aligned.x.is_multiple_of(JPEG_MCU_ALIGN_PX));
        assert!(aligned.y.is_multiple_of(JPEG_MCU_ALIGN_PX));
        assert!((aligned.x + aligned.width).is_multiple_of(JPEG_MCU_ALIGN_PX));
        assert!((aligned.y + aligned.height).is_multiple_of(JPEG_MCU_ALIGN_PX));

        for y in aligned.y..aligned.y + aligned.height {
            for x in aligned.x..aligned.x + aligned.width {
                let off = ((y * 512 + x) * 3) as usize;
                let (r, g, b) = (decoded[off], decoded[off + 1], decoded[off + 2]);
                // Exact neutral chroma (Cb == Cr == 128 -> R == G == B) and tight luma around 16!
                assert_eq!(r, g, "chroma bleed at ({x},{y}): rgb=({r},{g},{b})");
                assert_eq!(g, b, "chroma bleed at ({x},{y}): rgb=({r},{g},{b})");
                assert!(
                    r.abs_diff(16) <= 3,
                    "luma drift at ({x},{y}): got {r}, expected ~16"
                );
            }
        }
        // Zero magenta leakage anywhere in the entire decoded image!
        for px in decoded.as_chunks::<3>().0 {
            assert!(
                !(px[0] > 180 && px[1] < 60 && px[2] > 180),
                "unexpected magenta pixel leaked: {px:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn adjacent_exterior_magenta_border_cannot_bleed_into_mcu_aligned_mask() -> TestResult {
        let sensor = SensorId::parse("sensor:hall")?;
        let (sw, sh) = (256_u32, 256_u32);
        let mask_rect = [50_u32, 50, 40, 40];
        // Bright magenta immediately outside the mask boundary!
        let mut rgb = vec![0_u8; (sw as usize) * (sh as usize) * 3];
        for px in rgb.as_chunks_mut::<3>().0 {
            px.copy_from_slice(&[255, 0, 255]);
        }
        let binding = make_binding(&sensor, sw, sh, &[mask_rect])?;
        let policy = EgressFirewallPolicy {
            max_egress_edge_px: 192, // triggers non-integer downscale 256 -> 192!
            ..EgressFirewallPolicy::default()
        };
        let frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            ContentDigest::sha256(&rgb),
            EgressCoverageGate::Covered,
            &binding,
            1,
            &policy,
        )?;
        let (decoded, meta_segs, _) = decode_frame_rgb(&frame)?;
        assert_eq!(meta_segs, 0);
        let aligned = project_and_align_mask_to_mcu(
            PixelRect::new(50, 50, 40, 40),
            sw,
            sh,
            192,
            192,
            0,
            0,
            192,
            192,
        )
        .ok_or("expected aligned rect")?;
        for y in aligned.y..aligned.y + aligned.height {
            for x in aligned.x..aligned.x + aligned.width {
                let off = ((y * 192 + x) * 3) as usize;
                let (r, g, b) = (decoded[off], decoded[off + 1], decoded[off + 2]);
                assert_eq!(r, g);
                assert_eq!(g, b);
                assert!(r.abs_diff(16) <= 3);
            }
        }
        Ok(())
    }

    #[test]
    fn coverage_gate_no_policy_and_full_mask_refusals_fail_closed() -> TestResult {
        let sensor = SensorId::parse("sensor:yard")?;
        let (sw, sh) = (128_u32, 128_u32);
        let rgb = vec![100_u8; (sw as usize) * (sh as usize) * 3];
        let digest = ContentDigest::sha256(&rgb);
        let binding = make_binding(&sensor, sw, sh, &[[0, 0, 16, 16]])?;
        let policy = EgressFirewallPolicy::default();

        // Covered and PrivacyMasked are both permitted.
        let _ = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            digest,
            EgressCoverageGate::Covered,
            &binding,
            1,
            &policy,
        )?;
        let _ = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &policy,
        )?;

        // Gap / OpticalHold / PrivacyRefusal / CustodyBlocked MUST be refused with NotObservable.
        for blocked in [
            EgressCoverageGate::Gap,
            EgressCoverageGate::OpticalHold,
            EgressCoverageGate::PrivacyRefusal,
            EgressCoverageGate::CustodyBlocked,
        ] {
            let err = EgressMediaGate::prepare(
                sensor.clone(),
                &rgb,
                sw,
                sh,
                digest,
                blocked,
                &binding,
                1,
                &policy,
            )
            .err()
            .ok_or("expected NotObservable error")?;
            assert!(matches!(err, ObserverTransportError::NotObservable { .. }));
            assert_eq!(err.knowledge_state(), Some(KnowledgeState::NotObservable));
        }

        // require_mask_policy == true + MaskBinding::NoPolicy -> ERR-OBSERVER-MASK-REQUIRED-001!
        let no_pol_err = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            digest,
            EgressCoverageGate::Covered,
            &MaskBinding::NoPolicy,
            1,
            &policy,
        )
        .err()
        .ok_or("expected MaskRequired error")?;
        assert!(matches!(
            no_pol_err,
            ObserverTransportError::MaskRequired { .. }
        ));
        assert_eq!(no_pol_err.error_code(), ERR_OBSERVER_MASK_REQUIRED_001);

        // 100% masked frame -> PrivacyRedacted (KSTATE-007)!
        let full_mask = make_binding(&sensor, sw, sh, &[[0, 0, sw, sh]])?;
        let red_err = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            digest,
            EgressCoverageGate::PrivacyMasked,
            &full_mask,
            1,
            &policy,
        )
        .err()
        .ok_or("expected PrivacyRedacted error")?;
        assert!(matches!(
            red_err,
            ObserverTransportError::PrivacyRedacted {
                masked_area_ppm: 1_000_000,
                ..
            }
        ));
        assert_eq!(red_err.knowledge_state(), Some(KnowledgeState::Redacted));
        assert_eq!(KnowledgeState::Redacted.id(), "KSTATE-007");

        // Overlapping masks must NOT double-count union area!
        // Two overlapping 64x128 rects covering [0..64] and [32..96] -> union is 96x128 = 75%!
        let overlap_binding = make_binding(&sensor, sw, sh, &[[0, 0, 64, 128], [32, 0, 64, 128]])?;
        let overlap_frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            digest,
            EgressCoverageGate::PrivacyMasked,
            &overlap_binding,
            1,
            &policy,
        )?;
        assert_eq!(overlap_frame.receipt().masked_area_ppm, 750_000);
        Ok(())
    }

    #[test]
    fn corridor_512x219_pads_to_512x280_and_unletterboxes_before_dropping_masked_box() -> TestResult
    {
        let sensor = SensorId::parse("sensor:corridor")?;
        let (sw, sh) = (512_u32, 219_u32);
        // Interior privacy mask covering top-left window [0, 0, 128, 60] in source pixels.
        let mask_rect = [0_u32, 0, 128, 60];
        let rgb = vec![120_u8; (sw as usize) * (sh as usize) * 3];
        let binding = make_binding(&sensor, sw, sh, &[mask_rect])?;
        let policy = EgressFirewallPolicy {
            max_egress_edge_px: 512,
            min_image_edge_px: 280, // e.g., TypeSafe `jev-*` minimum edge!
            ..EgressFirewallPolicy::default()
        };
        let frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            ContentDigest::sha256(&rgb),
            EgressCoverageGate::PrivacyMasked,
            &binding,
            2,
            &policy,
        )?;
        assert_eq!(frame.width(), 512);
        assert_eq!(frame.height(), 280);
        let tf = frame.receipt().letterbox_transform;
        assert_eq!(tf.src_w, 512);
        assert_eq!(tf.src_h, 219);
        assert_eq!(tf.dst_w, 512);
        assert_eq!(tf.dst_h, 280);
        assert_eq!(tf.content_x_ppm, 0);
        assert_eq!(tf.content_w_ppm, 1_000_000);
        // pad_y = (280 - 219) / 2 = 30; active y = 30..249.
        assert_eq!(tf.content_y_ppm, 107_143);
        assert_eq!(tf.content_h_ppm, 782_143);

        // Place 3 boxes in egress [0..=1_000_000] space:
        // (1) Wholly inside top letterbox bar (y: 0..90_000 < 107_143) -> dropped without mask audit.
        // (2) Inside masked window after un-letterboxing (source x=20..80, y=10..40).
        // (3) Clean unmasked box in bottom-right (source x=300..450, y=120..200).
        let (m_l, m_t) = tf.forward_point_ppm(40_000, 50_000)?;
        let (m_r, m_b) = tf.forward_point_ppm(150_000, 180_000)?;
        let (u_l, u_t) = tf.forward_point_ppm(600_000, 600_000)?;
        let (u_r, u_b) = tf.forward_point_ppm(900_000, 900_000)?;

        let answer = ObserverAnswerValue::Boxes2d {
            boxes: vec![
                BoundingBox2dPpm {
                    left_ppm: 100_000,
                    top_ppm: 10_000,
                    right_ppm: 200_000,
                    bottom_ppm: 90_000,
                    confidence_ppm: None,
                    label: None,
                },
                BoundingBox2dPpm {
                    left_ppm: m_l,
                    top_ppm: m_t,
                    right_ppm: m_r,
                    bottom_ppm: m_b,
                    confidence_ppm: Some(800_000),
                    label: Some("window".to_owned()),
                },
                BoundingBox2dPpm {
                    left_ppm: u_l,
                    top_ppm: u_t,
                    right_ppm: u_r,
                    bottom_ppm: u_b,
                    confidence_ppm: Some(900_000),
                    label: Some("door".to_owned()),
                },
            ],
        };
        let (clamped, audit) = clamp_observer_spatial_outputs(
            &answer,
            &tf,
            sw,
            sh,
            &[PixelRect::new(0, 0, 128, 60)],
            &[],
            0,
            false,
            binding.digest(),
        )?;
        assert_eq!(audit.dropped_by_privacy_mask_count, 1);
        let ObserverAnswerValue::Boxes2d { boxes } = clamped else {
            return Err("expected Boxes2d variant".into());
        };
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].label.as_deref(), Some("door"));
        assert!(boxes[0].top_ppm.abs_diff(600_000) <= 5);
        assert!(boxes[0].bottom_ppm.abs_diff(900_000) <= 5);
        Ok(())
    }

    #[test]
    fn extra_mask_partial_clip_works_while_interior_mask_always_drops() -> TestResult {
        let tf = LetterboxTransform {
            src_w: 1000,
            src_h: 1000,
            dst_w: 500,
            dst_h: 500,
            content_x_ppm: 0,
            content_y_ppm: 0,
            content_w_ppm: 1_000_000,
            content_h_ppm: 1_000_000,
        };
        let digest = ContentDigest::sha256(b"mask-binding");
        let answer = ObserverAnswerValue::Boxes2d {
            boxes: vec![BoundingBox2dPpm {
                left_ppm: 200_000,
                top_ppm: 50_000,
                right_ppm: 400_000,
                bottom_ppm: 300_000,
                confidence_ppm: None,
                label: None,
            }],
        };
        // OSD bar covering top 0..100 across full width -> clean top clip when enabled.
        let osd = [PixelRect::new(0, 0, 1000, 100)];
        let (clipped, audit_clip) =
            clamp_observer_spatial_outputs(&answer, &tf, 1000, 1000, &[], &osd, 0, true, digest)?;
        assert_eq!(audit_clip.dropped_by_privacy_mask_count, 0);
        let ObserverAnswerValue::Boxes2d { boxes } = clipped else {
            return Err("expected Boxes2d".into());
        };
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].top_ppm, 100_000);
        assert_eq!(boxes[0].bottom_ppm, 300_000);

        // Same rect as an INTERIOR mask MUST strictly drop even when allow_partial_clip_extra=true!
        let (dropped, audit_drop) =
            clamp_observer_spatial_outputs(&answer, &tf, 1000, 1000, &osd, &[], 0, true, digest)?;
        assert_eq!(audit_drop.dropped_by_privacy_mask_count, 1);
        let ObserverAnswerValue::Boxes2d { boxes: remaining } = dropped else {
            return Err("expected Boxes2d".into());
        };
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn heatmap_renormalization_eliminates_masked_mass_side_channel_and_computes_exact_ppm()
    -> TestResult {
        let tf = LetterboxTransform {
            src_w: 400,
            src_h: 400,
            dst_w: 400,
            dst_h: 400,
            content_x_ppm: 0,
            content_y_ppm: 0,
            content_w_ppm: 1_000_000,
            content_h_ppm: 1_000_000,
        };
        let digest = ContentDigest::sha256(b"hm-binding");
        // 4x4 grid; mask covers top-left cell (0, 0) = [0, 0, 100, 100].
        let interior = [PixelRect::new(0, 0, 100, 100)];

        // Scenario A: huge secret attention inside masked cell (0,0) = 60_000;
        // unmasked cells (3,3) = 300, (2,3) = 100 (ratio 3:1).
        let mut cells_a = vec![0_u16; 16];
        cells_a[0] = 60_000;
        cells_a[14] = 100;
        cells_a[15] = 300;
        let hm_a = make_exact_heatmap(4, 4, cells_a, digest)?;

        // Scenario B: ZERO attention inside masked cell (0,0) = 0;
        // same 3:1 ratio in unmasked cells (3,3) = 30_000, (2,3) = 10_000.
        let mut cells_b = vec![0_u16; 16];
        cells_b[14] = 10_000;
        cells_b[15] = 30_000;
        let hm_b = make_exact_heatmap(4, 4, cells_b, digest)?;

        let (out_a, audit_a) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(hm_a),
            &tf,
            400,
            400,
            &interior,
            &[],
            0,
            false,
            digest,
        )?;
        let (out_b, audit_b) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(hm_b),
            &tf,
            400,
            400,
            &interior,
            &[],
            0,
            false,
            digest,
        )?;

        // Outputs MUST be bit-for-bit identical (zero side-channel residual)!
        assert_eq!(out_a, out_b);
        assert_eq!(audit_a.masked_cells_zeroed_count, 1);
        assert_eq!(audit_b.masked_cells_zeroed_count, 1);

        let ObserverAnswerValue::Heatmap2d(hm) = out_a else {
            return Err("expected Heatmap2d".into());
        };
        assert!(hm.mask_applied);
        assert!(hm.renormalized_over_unmasked);
        assert!(hm.letterbox_inverted);
        assert_eq!(hm.cells_u16[0], 0);
        let u16_sum: u32 = hm.cells_u16.iter().map(|&c| u32::from(c)).sum();
        assert_eq!(u16_sum, 65_535);
        // Exact PPM checks matching tightened QuantizedHeatmap2d::validate()!
        let exact_peak = hm
            .cells_u16
            .iter()
            .map(|&c| cell_u16_to_ppm(c))
            .max()
            .unwrap_or(0);
        let exact_total: u64 = hm
            .cells_u16
            .iter()
            .map(|&c| u64::from(cell_u16_to_ppm(c)))
            .sum();
        assert_eq!(hm.peak_mass_ppm, exact_peak);
        assert_eq!(hm.total_mass_ppm, exact_total);
        assert_eq!(hm.peak_x_ppm, 875_000);
        assert_eq!(hm.peak_y_ppm, 875_000);
        hm.validate()?;

        // Single non-zero unmasked cell scales to exact 65_535 without u16 overflow.
        let mut cells_single = vec![0_u16; 16];
        cells_single[0] = 65_000;
        cells_single[5] = 7;
        let hm_single = make_exact_heatmap(4, 4, cells_single, digest)?;
        let (out_single, _) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(hm_single),
            &tf,
            400,
            400,
            &interior,
            &[],
            0,
            false,
            digest,
        )?;
        let ObserverAnswerValue::Heatmap2d(s) = out_single else {
            return Err("expected Heatmap2d".into());
        };
        assert_eq!(s.cells_u16[5], 65_535);
        assert_eq!(s.peak_mass_ppm, 1_000_000);
        assert_eq!(s.total_mass_ppm, 1_000_000);

        // All unmasked cells zero -> stays all-zero with peak_mass_ppm = 0, total_mass_ppm = 0.
        let mut cells_only_masked = vec![0_u16; 16];
        cells_only_masked[0] = 50_000;
        let hm_zero = make_exact_heatmap(4, 4, cells_only_masked, digest)?;
        let (out_zero, _) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(hm_zero),
            &tf,
            400,
            400,
            &interior,
            &[],
            0,
            false,
            digest,
        )?;
        let ObserverAnswerValue::Heatmap2d(z) = out_zero else {
            return Err("expected Heatmap2d".into());
        };
        assert_eq!(z.peak_mass_ppm, 0);
        assert_eq!(z.total_mass_ppm, 0);
        assert_eq!(z.peak_x_ppm, 0);
        assert_eq!(z.peak_y_ppm, 0);
        Ok(())
    }

    #[test]
    fn contact_sheet_2x2_preserves_masks_labels_transforms_and_rejects_mismatched_binding()
    -> TestResult {
        let sensor = SensorId::parse("sensor:driveway")?;
        let (sw, sh) = (256_u32, 160_u32);
        let mask_a = make_binding(&sensor, sw, sh, &[[0, 0, 64, 64]])?;
        let mask_b = make_binding(&sensor, sw, sh, &[[0, 0, 80, 64]])?;
        let policy = EgressFirewallPolicy {
            max_egress_edge_px: 512,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };

        let mut prepared = Vec::with_capacity(4);
        for i in 0..4_u8 {
            let mut rgb = vec![0_u8; (sw as usize) * (sh as usize) * 3];
            for y in 0..sh {
                for x in 0..sw {
                    let off = ((y * sw + x) * 3) as usize;
                    if x < 64 && y < 64 {
                        rgb[off..off + 3].copy_from_slice(&[255, 0, 255]);
                    } else {
                        rgb[off..off + 3].copy_from_slice(&[50 + i * 20, 140, 170]);
                    }
                }
            }
            let f = EgressMediaGate::prepare(
                sensor.clone(),
                &rgb,
                sw,
                sh,
                ContentDigest::sha256(&rgb),
                EgressCoverageGate::PrivacyMasked,
                &mask_a,
                3,
                &policy,
            )?;
            prepared.push(f);
        }

        let refs = [&prepared[0], &prepared[1], &prepared[2], &prepared[3]];
        let sheet = build_contact_sheet_2x2(&refs, ["t-3s", "t-2s", "t-1s", "t0"], &policy)?;
        assert_eq!(sheet.receipt().tile_transforms.len(), 4);
        assert_eq!(sheet.receipt().mask_binding_digest, mask_a.digest());
        assert_eq!(sheet.mask_epoch(), 3);
        assert_no_metadata_markers(sheet.as_redacted_jpeg_for_preview())?;
        assert!(sheet.encoded_byte_len() <= DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES);

        // Canonical receipt round-trip preserves all 4 tile transforms.
        let bytes = sheet.receipt().canonical_bytes();
        let decoded_rec = PreEgressRedactionReceipt::from_canonical_bytes(&bytes)?;
        assert_eq!(&decoded_rec, sheet.receipt());

        // Decode contact sheet and confirm zero metadata, masked tiles preserved, & zero magenta!
        let (decoded, meta_segs, meta_bytes) = decode_frame_rgb(&sheet)?;
        assert_eq!(meta_segs, 0);
        assert_eq!(meta_bytes, 0);
        assert_eq!(sheet.width(), 512);
        assert_eq!(sheet.height(), 352);
        for (tile_x, tile_y) in [(0_u32, 16_u32), (256, 16), (0, 192), (256, 192)] {
            for y in tile_y..tile_y + 64 {
                for x in tile_x..tile_x + 64 {
                    let off = ((y * 512 + x) * 3) as usize;
                    let (r, g, b) = (decoded[off], decoded[off + 1], decoded[off + 2]);
                    assert_eq!(r, g, "tile mask chroma bleed at ({x},{y})");
                    assert_eq!(g, b, "tile mask chroma bleed at ({x},{y})");
                    assert!(
                        r.abs_diff(16) <= 3,
                        "tile mask luma drift at ({x},{y}): {r}"
                    );
                }
            }
        }
        for px in decoded.as_chunks::<3>().0 {
            assert!(!(px[0] > 180 && px[1] < 60 && px[2] > 180));
        }

        // Mismatched mask_binding_digest MUST be refused fail-closed!
        let alt_rgb = vec![110_u8; (sw as usize) * (sh as usize) * 3];
        let mismatched = EgressMediaGate::prepare(
            sensor,
            &alt_rgb,
            sw,
            sh,
            ContentDigest::sha256(&alt_rgb),
            EgressCoverageGate::PrivacyMasked,
            &mask_b,
            3,
            &policy,
        )?;
        let bad_refs = [&prepared[0], &prepared[1], &prepared[2], &mismatched];
        assert!(matches!(
            build_contact_sheet_2x2(&bad_refs, ["t-3s", "t-2s", "t-1s", "t0"], &policy),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // Mismatched mask_epoch MUST fail with MaskEpochStale!
        let stale = EgressMediaGate::prepare(
            SensorId::parse("sensor:driveway")?,
            &alt_rgb,
            sw,
            sh,
            ContentDigest::sha256(&alt_rgb),
            EgressCoverageGate::PrivacyMasked,
            &mask_a,
            4,
            &policy,
        )?;
        let stale_refs = [&prepared[0], &prepared[1], &prepared[2], &stale];
        assert!(matches!(
            build_contact_sheet_2x2(&stale_refs, ["t-3s", "t-2s", "t-1s", "t0"], &policy),
            Err(ObserverTransportError::MaskEpochStale {
                expected: 3,
                observed: 4,
            })
        ));
        Ok(())
    }

    #[test]
    fn grayscale_mode_encodes_single_channel_and_marker_scanner_rejects_exif_and_com() -> TestResult
    {
        let sensor = SensorId::parse("sensor:garage")?;
        let (sw, sh) = (128_u32, 128_u32);
        let rgb = vec![120_u8; (sw as usize) * (sh as usize) * 3];
        let binding = make_binding(&sensor, sw, sh, &[[0, 0, 32, 32]])?;
        let policy = EgressFirewallPolicy {
            grayscale_only: true,
            ..EgressFirewallPolicy::default()
        };
        let frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            ContentDigest::sha256(&rgb),
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &policy,
        )?;
        assert!(frame.receipt().grayscale_only);
        let (decoded, meta_segs, _) = decode_frame_rgb(&frame)?;
        assert_eq!(meta_segs, 0);
        // Every pixel inside top-left 32x32 masked area is neutral ~16.
        for y in 0..32_u32 {
            for x in 0..32_u32 {
                let off = ((y * sw + x) * 3) as usize;
                assert_eq!(decoded[off], decoded[off + 1]);
                assert_eq!(decoded[off + 1], decoded[off + 2]);
                assert!(decoded[off].abs_diff(16) <= 3);
            }
        }

        // Planted negative: splice APP1 (EXIF) right after SOI -> scanner MUST reject!
        let orig = frame.as_redacted_jpeg_for_preview();
        let mut with_exif = Vec::with_capacity(orig.len() + 8);
        with_exif.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x06, b'E', b'x', b'i', b'f']);
        with_exif.extend_from_slice(&orig[2..]);
        assert!(matches!(
            assert_no_metadata_markers(&with_exif),
            Err(ObserverTransportError::ProtocolError { .. })
        ));

        // Planted negative: splice COM (0xFFFE) right before EOI -> scanner MUST reject!
        let mut with_com = Vec::with_capacity(orig.len() + 6);
        with_com.extend_from_slice(&orig[..orig.len() - 2]);
        with_com.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x04, b'h', b'i', 0xFF, 0xD9]);
        assert!(matches!(
            assert_no_metadata_markers(&with_com),
            Err(ObserverTransportError::ProtocolError { .. })
        ));

        // Planted negatives ([LOW-5], [L7]): reserved JPG (0xC8), opaque JPGn (0xF0..=0xFD), and reserved RES (0x02..=0xBF).
        for forbidden_marker in [0xC8_u8, 0xF0, 0xFD, 0x02, 0xBF] {
            let mut spliced = Vec::with_capacity(orig.len() + 6);
            spliced.extend_from_slice(&[
                0xFF,
                0xD8,
                0xFF,
                forbidden_marker,
                0x00,
                0x04,
                b'x',
                b'y',
            ]);
            spliced.extend_from_slice(&orig[2..]);
            assert!(
                matches!(
                    assert_no_metadata_markers(&spliced),
                    Err(ObserverTransportError::ProtocolError { .. })
                ),
                "expected rejection of forbidden JPEG marker 0xFF{forbidden_marker:02X}"
            );
        }

        // Inside SOS entropy scan: single 0xFF 0x00 stuffing is valid, but 0xFF 0xFF 0x00 MUST fail!
        let mut with_single_stuff = Vec::with_capacity(orig.len() + 2);
        with_single_stuff.extend_from_slice(&orig[..orig.len() - 2]);
        with_single_stuff.extend_from_slice(&[0xFF, 0x00, 0xFF, 0xD9]);
        assert_no_metadata_markers(&with_single_stuff)?;

        let mut with_double_ff_zero = Vec::with_capacity(orig.len() + 3);
        with_double_ff_zero.extend_from_slice(&orig[..orig.len() - 2]);
        with_double_ff_zero.extend_from_slice(&[0xFF, 0xFF, 0x00, 0xFF, 0xD9]);
        assert!(matches!(
            assert_no_metadata_markers(&with_double_ff_zero),
            Err(ObserverTransportError::ProtocolError { .. })
        ));
        Ok(())
    }

    #[test]
    fn non_identity_letterboxed_heatmap_preserves_flag_and_reclamps_row_1_correctly() -> TestResult
    {
        let tf = LetterboxTransform {
            src_w: 1000,
            src_h: 1000,
            dst_w: 1000,
            dst_h: 1000,
            content_x_ppm: 0,
            content_y_ppm: 250_000,
            content_w_ppm: OBSERVER_PPM_SCALE,
            content_h_ppm: 500_000,
        };
        let digest = ContentDigest::sha256(b"hm-letterbox");

        // 4x4 padded egress heatmap: row cy=0 is top bar, cy=1 maps to source y=0..500_000,
        // cy=2 maps to source y=500_000..1_000_000, cy=3 is bottom bar.
        let mut cells = vec![0_u16; 16];
        cells[0] = 10_000; // top letterbox bar -> zeroed without incrementing mask audit
        cells[4] = 40_000; // row cy=1, col cx=0 -> source y=0..500_000
        let hm = make_exact_heatmap(4, 4, cells, digest)?;
        assert!(!hm.letterbox_inverted);

        let (first_out, first_audit) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(hm),
            &tf,
            1000,
            1000,
            &[],
            &[],
            0,
            false,
            digest,
        )?;
        assert_eq!(first_audit.masked_cells_zeroed_count, 0);
        let ObserverAnswerValue::Heatmap2d(first_hm) = &first_out else {
            return Err("expected Heatmap2d".into());
        };
        assert!(!first_hm.letterbox_inverted);
        assert_eq!(first_hm.cells_u16[0], 0);
        assert_eq!(first_hm.cells_u16[4], 65_535);
        assert_eq!(first_hm.peak_x_ppm, 125_000);
        assert_eq!(first_hm.peak_y_ppm, 375_000);
        assert_eq!(
            tf.invert_point_ppm(first_hm.peak_x_ppm, first_hm.peak_y_ppm),
            Some((125_000, 250_000))
        );
        first_hm.validate()?;

        // Re-running with a mask covering source y=0..240_000 MUST still invert row cy=1
        // (egress y=250_000..500_000 -> source y=0..500_000) and zero it out!
        let new_mask = [PixelRect::new(0, 0, 1000, 240)];
        let (second_out, second_audit) = clamp_observer_spatial_outputs(
            &first_out,
            &tf,
            1000,
            1000,
            &new_mask,
            &[],
            0,
            false,
            digest,
        )?;
        assert_eq!(second_audit.masked_cells_zeroed_count, 4);
        let ObserverAnswerValue::Heatmap2d(second_hm) = second_out else {
            return Err("expected Heatmap2d".into());
        };
        assert!(!second_hm.letterbox_inverted);
        assert!(second_hm.cells_u16.iter().all(|&c| c == 0));
        assert_eq!(second_hm.peak_mass_ppm, 0);
        assert_eq!(second_hm.total_mass_ppm, 0);
        assert_eq!(second_hm.peak_x_ppm, 0);
        assert_eq!(second_hm.peak_y_ppm, 0);
        second_hm.validate()?;

        // 8x8 vertical letterbox (cy=2 spans egress y=250_000..375_000 -> midpoint 312_500,
        // inverting once to source y=125_000 with no double inversion).
        let mut cells_8x8 = vec![0_u16; 64];
        cells_8x8[2 * 8 + 1] = 50_000;
        let in_8x8 = make_exact_heatmap(8, 8, cells_8x8, digest)?;
        assert!(!in_8x8.letterbox_inverted);
        let (out_8x8, audit_8x8) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Heatmap2d(in_8x8),
            &tf,
            1000,
            1000,
            &[],
            &[],
            0,
            false,
            digest,
        )?;
        assert_eq!(audit_8x8.masked_cells_zeroed_count, 0);
        let ObserverAnswerValue::Heatmap2d(hm_8x8) = out_8x8 else {
            return Err("expected Heatmap2d".into());
        };
        assert!(!hm_8x8.letterbox_inverted);
        assert_eq!(hm_8x8.peak_y_ppm, 312_500);
        assert!(matches!(
            tf.invert_point_ppm(hm_8x8.peak_x_ppm, hm_8x8.peak_y_ppm),
            Some((_, 125_000))
        ));
        hm_8x8.validate()?;
        Ok(())
    }

    #[test]
    fn contact_sheet_2x2_enforces_strict_policy_and_rejects_nesting() -> TestResult {
        let sensor = SensorId::parse("sensor:policy-sheet")?;
        let (sw, sh) = (128_u32, 128_u32);
        let rgb = vec![110_u8; (sw as usize) * (sh as usize) * 3];
        let src_digest = ContentDigest::sha256(&rgb);

        // 1. NoPolicy frames prepared under permissive policy MUST fail under require_mask_policy=true.
        let permissive = EgressFirewallPolicy {
            require_mask_policy: false,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };
        let strict = EgressFirewallPolicy {
            require_mask_policy: true,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };
        let no_policy_frame = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::Covered,
            &MaskBinding::NoPolicy,
            1,
            &permissive,
        )?;
        let no_pol_refs = [
            &no_policy_frame,
            &no_policy_frame,
            &no_policy_frame,
            &no_policy_frame,
        ];
        assert!(matches!(
            build_contact_sheet_2x2(&no_pol_refs, ["t-3", "t-2", "t-1", "t0"], &strict),
            Err(ObserverTransportError::MaskRequired { .. })
        ));

        // 2. Extra-mask and OSD-ignore digest mismatches against active sheet policy MUST fail.
        let binding = make_binding(&sensor, sw, sh, &[[0, 0, 16, 16]])?;
        let masked_frame = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &strict,
        )?;
        let masked_refs = [&masked_frame, &masked_frame, &masked_frame, &masked_frame];

        let extra_policy = EgressFirewallPolicy {
            egress_extra_mask_rects: vec![PixelRect::new(16, 0, 16, 16)],
            ..strict.clone()
        };
        assert!(matches!(
            build_contact_sheet_2x2(&masked_refs, ["t-3", "t-2", "t-1", "t0"], &extra_policy),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        let osd_policy = EgressFirewallPolicy {
            osd_ignore_rects: vec![PixelRect::new(0, 112, 32, 16)],
            ..strict.clone()
        };
        assert!(matches!(
            build_contact_sheet_2x2(&masked_refs, ["t-3", "t-2", "t-1", "t0"], &osd_policy),
            Err(ObserverTransportError::EgressDenied { .. })
        ));

        // 3. Low observable area relative to sheet policy MUST fail with PrivacyRedacted.
        let heavy_binding = make_binding(&sensor, sw, sh, &[[0, 0, 128, 112]])?; // 87.5% masked
        let heavy_frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            sw,
            sh,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &heavy_binding,
            1,
            &strict, // default min_observable_area_ppm = 50_000 (5%) allows 12.5% unmasked
        )?;
        let stricter_area = EgressFirewallPolicy {
            min_observable_area_ppm: 250_000, // requires >= 25% unmasked
            ..strict.clone()
        };
        let heavy_refs = [&heavy_frame, &heavy_frame, &heavy_frame, &heavy_frame];
        assert!(matches!(
            build_contact_sheet_2x2(&heavy_refs, ["t-3", "t-2", "t-1", "t0"], &stricter_area),
            Err(ObserverTransportError::PrivacyRedacted { .. })
        ));

        // 4. Nested contact sheet (non-empty tile_transforms) MUST be refused.
        let sheet = build_contact_sheet_2x2(&masked_refs, ["t-3", "t-2", "t-1", "t0"], &strict)?;
        let nested_refs = [&sheet, &sheet, &sheet, &sheet];
        assert!(matches!(
            build_contact_sheet_2x2(&nested_refs, ["a", "b", "c", "d"], &strict),
            Err(ObserverTransportError::InvalidInput { .. })
        ));
        Ok(())
    }

    #[test]
    fn contact_sheet_256x151_isolates_label_headers_from_top_row_masked_dct_blocks() -> TestResult {
        let sensor = SensorId::parse("sensor:dct-sep")?;
        let (sw, sh) = (256_u32, 151_u32);
        let mask_rect = [0_u32, 0, 64, 32];
        let mut rgb = vec![0_u8; (sw as usize) * (sh as usize) * 3];
        for y in 0..sh {
            for x in 0..sw {
                let off = ((y * sw + x) * 3) as usize;
                if x < 64 && y < 32 {
                    rgb[off..off + 3].copy_from_slice(&[255, 0, 255]);
                } else {
                    rgb[off..off + 3].copy_from_slice(&[60, 130, 165]);
                }
            }
        }
        let binding = make_binding(&sensor, sw, sh, &[mask_rect])?;
        let policy = EgressFirewallPolicy {
            max_egress_edge_px: 512,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };
        let frame = EgressMediaGate::prepare(
            sensor.clone(),
            &rgb,
            sw,
            sh,
            ContentDigest::sha256(&rgb),
            EgressCoverageGate::PrivacyMasked,
            &binding,
            1,
            &policy,
        )?;
        let refs = [&frame, &frame, &frame, &frame];
        // Dense wide ASCII labels directly above x=0..64 maximize potential DCT energy.
        let sheet = build_contact_sheet_2x2(
            &refs,
            ["WWWWWWWW", "WWWWWWWW", "WWWWWWWW", "WWWWWWWW"],
            &policy,
        )?;
        assert_eq!(sheet.width(), 512);
        assert_eq!(sheet.height(), 352);
        let (decoded, meta_segs, _) = decode_frame_rgb(&sheet)?;
        assert_eq!(meta_segs, 0);

        // Verify all 4 tiles start at 16-px MCU-aligned y (16 and 192) with zero DCT ringing
        // from the bright [220, 220, 220] header glyphs into top-row masked pixels!
        let expected_origins = [(0_u32, 16_u32), (256, 16), (0, 192), (256, 192)];
        for (idx, &(tile_x, tile_y)) in expected_origins.iter().enumerate() {
            assert!(tile_y.is_multiple_of(8));
            let tf = &sheet.receipt().tile_transforms[idx];
            let expected_y_ppm =
                div_round_ties_even_ppm(u128::from(tile_y) * u128::from(OBSERVER_PPM_SCALE), 352);
            assert_eq!(tf.content_y_ppm, expected_y_ppm);
            for y in tile_y..tile_y + 32 {
                for x in tile_x..tile_x + 64 {
                    let off = ((y * 512 + x) * 3) as usize;
                    let (r, g, b) = (decoded[off], decoded[off + 1], decoded[off + 2]);
                    assert_eq!(r, g, "chroma bleed at tile {idx} ({x},{y})");
                    assert_eq!(g, b, "chroma bleed at tile {idx} ({x},{y})");
                    assert!(
                        r.abs_diff(16) <= 3,
                        "label DCT ringing into masked tile {idx} at ({x},{y}): got {r}"
                    );
                }
            }
        }

        // Also check min_image_edge_px = 320 when vertical outer padding is active (e.g., 128x105).
        let (pw, ph) = (128_u32, 105_u32);
        let small_rgb = vec![90_u8; (pw as usize) * (ph as usize) * 3];
        let small_binding = make_binding(&sensor, pw, ph, &[[0, 0, 48, 32]])?;
        let small_prep_policy = EgressFirewallPolicy {
            max_egress_edge_px: 512,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };
        let small_frame = EgressMediaGate::prepare(
            sensor,
            &small_rgb,
            pw,
            ph,
            ContentDigest::sha256(&small_rgb),
            EgressCoverageGate::PrivacyMasked,
            &small_binding,
            1,
            &small_prep_policy,
        )?;
        let padded_sheet_policy = EgressFirewallPolicy {
            max_egress_edge_px: 512,
            min_image_edge_px: 320,
            max_frame_bytes: DEFAULT_SINGLE_SHOT_MAX_FRAME_BYTES,
            ..EgressFirewallPolicy::default()
        };
        let small_refs = [&small_frame, &small_frame, &small_frame, &small_frame];
        let padded_sheet = build_contact_sheet_2x2(
            &small_refs,
            ["WWWWWWWW", "WWWWWWWW", "WWWWWWWW", "WWWWWWWW"],
            &padded_sheet_policy,
        )?;
        assert_eq!(padded_sheet.width(), 320);
        assert_eq!(padded_sheet.height(), 320);
        let (pad_decoded, _, _) = decode_frame_rgb(&padded_sheet)?;
        // outer_pad_x = 32, outer_pad_y = 32, header_h = 16, slot_h = 128 -> tile_y = 48 and 176.
        for (tile_x, tile_y) in [(32_u32, 48_u32), (160, 48), (32, 176), (160, 176)] {
            for x in tile_x..tile_x + 48 {
                let off = ((tile_y * 320 + x) * 3) as usize;
                let (r, g, b) = (pad_decoded[off], pad_decoded[off + 1], pad_decoded[off + 2]);
                assert_eq!(r, g);
                assert_eq!(g, b);
                assert!(
                    r.abs_diff(16) <= 3,
                    "padded contact sheet label ringing at ({x},{tile_y}): got {r}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn extra_mask_clipping_is_order_independent_and_non_identity_letterbox_guards_rounding()
    -> TestResult {
        let id_tf = LetterboxTransform {
            src_w: 1000,
            src_h: 1000,
            dst_w: 1000,
            dst_h: 1000,
            content_x_ppm: 0,
            content_y_ppm: 0,
            content_w_ppm: OBSERVER_PPM_SCALE,
            content_h_ppm: OBSERVER_PPM_SCALE,
        };
        let digest = ContentDigest::sha256(b"order-and-rounding");
        let answer = ObserverAnswerValue::Boxes2d {
            boxes: vec![BoundingBox2dPpm {
                left_ppm: 100_000,
                top_ppm: 100_000,
                right_ppm: 500_000,
                bottom_ppm: 500_000,
                confidence_ppm: None,
                label: None,
            }],
        };

        // Mask B sorts BEFORE Mask A lexicographically and initially overlaps only a corner of the
        // box; Mask A clips the bottom cleanly (y -> 400_000), exposing Mask B as a clean left-side
        // clip (x -> 250_000) on the second fixed-point pass regardless of input order.
        let mask_b = PixelRect::new(0, 0, 250, 400);
        let mask_a = PixelRect::new(0, 400, 600, 200);
        let (out_ab, audit_ab) = clamp_observer_spatial_outputs(
            &answer,
            &id_tf,
            1000,
            1000,
            &[],
            &[mask_a, mask_b],
            0,
            true,
            digest,
        )?;
        let (out_ba, audit_ba) = clamp_observer_spatial_outputs(
            &answer,
            &id_tf,
            1000,
            1000,
            &[],
            &[mask_b, mask_a],
            0,
            true,
            digest,
        )?;
        assert_eq!(out_ab, out_ba);
        assert_eq!(audit_ab, audit_ba);
        assert_eq!(audit_ab.dropped_by_privacy_mask_count, 0);
        let ObserverAnswerValue::Boxes2d { boxes } = out_ab else {
            return Err("expected Boxes2d".into());
        };
        assert_eq!(boxes.len(), 1);
        assert_eq!(
            (
                boxes[0].left_ppm,
                boxes[0].top_ppm,
                boxes[0].right_ppm,
                boxes[0].bottom_ppm
            ),
            (250_000, 100_000, 500_000, 400_000)
        );

        // [LOW-4]: ties-to-even rounding pulls true source top 70_000 / 700_001 * 1_000_000 =
        // 99_999.857... up to exact 100_000 (just touching mask bottom 100_000); +1 ppm outward
        // expansion on non-identity letterbox catches the overlap and drops the box fail-closed!
        let non_id_tf = LetterboxTransform {
            src_w: 1000,
            src_h: 1000,
            dst_w: 1000,
            dst_h: 1000,
            content_x_ppm: 0,
            content_y_ppm: 100_000,
            content_w_ppm: OBSERVER_PPM_SCALE,
            content_h_ppm: 700_001,
        };
        let rounding_box = BoundingBox2dPpm {
            left_ppm: 200_000,
            top_ppm: 170_000,
            right_ppm: 400_000,
            bottom_ppm: 500_000,
            confidence_ppm: None,
            label: None,
        };
        let inverted = non_id_tf
            .invert_box_ppm(&rounding_box)?
            .ok_or("expected inverted box")?;
        assert_eq!(inverted.top_ppm, 100_000);

        let top_mask = [PixelRect::new(0, 0, 1000, 100)];
        let (rounded_out, rounded_audit) = clamp_observer_spatial_outputs(
            &ObserverAnswerValue::Boxes2d {
                boxes: vec![rounding_box],
            },
            &non_id_tf,
            1000,
            1000,
            &top_mask,
            &[],
            0,
            false,
            digest,
        )?;
        assert_eq!(rounded_audit.dropped_by_privacy_mask_count, 1);
        let ObserverAnswerValue::Boxes2d { boxes: kept } = rounded_out else {
            return Err("expected Boxes2d".into());
        };
        assert!(kept.is_empty());
        Ok(())
    }
}
