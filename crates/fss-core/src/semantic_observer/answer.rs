#![forbid(unsafe_code)]
//! Exact integer-PPM semantic observer answer contracts, spatial heatmaps, letterbox inversion,
//! and admin-only spatial clamp audit counters (`SSO-02`, `INV-038`).
//!
//! Semantic plane: `"cognition"`.

use std::collections::BTreeMap;

use crate::text_sanitize::{
    TextSanitizeMode, is_strict_numeric_ascii, sanitize_text, screen_multi_field,
};
use crate::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, validate_id,
};

use super::{
    MAX_BOXES_PER_ANSWER, MAX_CHOICE_OPTIONS, MAX_HEATMAP_CELLS, MAX_HEATMAP_DIM,
    MAX_NUMBER_RAW_TEXT_BYTES, MAX_OBSERVER_LINEAGE_FIELD_BYTES, MAX_SCORE_LEVELS,
    MAX_TEXT_FIELD_BYTES, MIN_CHOICE_OPTIONS, MIN_HEATMAP_DIM, MIN_SCORE_LEVELS,
    OBSERVER_PPM_SCALE, ObserverContractError, decode_opt_i64, decode_opt_string, decode_opt_u32,
    decode_u16, encode_opt_i64, encode_opt_string, encode_opt_u32, encode_u16,
};

/// Converts an external probability float in `[0.0, 1.0]` to exact integer parts-per-million
/// (`0..=1_000_000`) using deterministic IEEE-754 round-to-nearest-ties-to-even.
///
/// - Rejects `NaN`, `+inf`, `-inf`, `< 0.0`, and `> 1.0` fail-closed.
/// - Canonicalizes IEEE `-0.0` to `0`.
///
/// # Errors
/// Returns [`ContractError::InvalidProbabilityInterval`] when `p` is non-finite or outside
/// `[0.0, 1.0]`.
pub fn float_prob_to_ppm(p: f64) -> Result<u32, ContractError> {
    if !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return Err(ContractError::InvalidProbabilityInterval);
    }
    if p == 0.0 {
        return Ok(0);
    }
    let scale = f64::from(OBSERVER_PPM_SCALE);
    let rounded = (p * scale).round_ties_even();
    if !rounded.is_finite() || !(0.0..=scale).contains(&rounded) {
        return Err(ContractError::InvalidProbabilityInterval);
    }
    Ok((rounded as u32).min(OBSERVER_PPM_SCALE))
}

/// Scales a quantized 16-bit heatmap cell (`0..=65_535`) to integer parts-per-million
/// (`0..=1_000_000`) via `((u64::from(v) * 1_000_000) / 65_535) as u32`.
#[must_use]
pub const fn cell_u16_to_ppm(v: u16) -> u32 {
    (((v as u64) * (OBSERVER_PPM_SCALE as u64)) / 65_535) as u32
}

/// Exact integer division with round-to-nearest-ties-to-even clamped to `OBSERVER_PPM_SCALE`.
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

/// Axis-aligned 2D bounding box in normalized integer parts-per-million (`0..=1_000_000`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundingBox2dPpm {
    /// Left edge (`left_ppm < right_ppm <= 1_000_000`).
    pub left_ppm: u32,
    /// Top edge (`top_ppm < bottom_ppm <= 1_000_000`).
    pub top_ppm: u32,
    /// Right edge (`left_ppm < right_ppm <= 1_000_000`).
    pub right_ppm: u32,
    /// Bottom edge (`top_ppm < bottom_ppm <= 1_000_000`).
    pub bottom_ppm: u32,
    /// Optional provider-reported advisory box confidence (`0..=1_000_000`; never pass to fusion!).
    pub confidence_ppm: Option<u32>,
    /// Optional short sanitized label (`<= 128` bytes).
    pub label: Option<String>,
}

impl BoundingBox2dPpm {
    /// Validates strict box ordering, PPM bounds, optional confidence, and optional label text.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on degenerate, out-of-range, or unsafe fields.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        if self.left_ppm >= self.right_ppm
            || self.right_ppm > OBSERVER_PPM_SCALE
            || self.top_ppm >= self.bottom_ppm
            || self.bottom_ppm > OBSERVER_PPM_SCALE
        {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "BoundingBox2dPpm requires left < right <= 1_000_000 and top < bottom <= 1_000_000",
            });
        }
        if let Some(conf) = self.confidence_ppm
            && conf > OBSERVER_PPM_SCALE
        {
            return Err(ObserverContractError::InvalidProbabilityPpm {
                field: "box.confidence_ppm",
            });
        }
        if let Some(lbl) = &self.label {
            sanitize_text(
                lbl,
                TextSanitizeMode::QuestionText,
                MAX_OBSERVER_LINEAGE_FIELD_BYTES,
            )
            .map_err(|source| ObserverContractError::Sanitize {
                field: "box.label",
                source,
            })?;
        }
        Ok(())
    }
}

impl CanonicalEncode for BoundingBox2dPpm {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.left_ppm);
        encoder.u32(self.top_ppm);
        encoder.u32(self.right_ppm);
        encoder.u32(self.bottom_ppm);
        encode_opt_u32(encoder, self.confidence_ppm);
        encode_opt_string(encoder, self.label.as_deref());
    }
}

impl CanonicalDecode for BoundingBox2dPpm {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let bx = Self {
            left_ppm: decoder.u32()?,
            top_ppm: decoder.u32()?,
            right_ppm: decoder.u32()?,
            bottom_ppm: decoder.u32()?,
            confidence_ppm: decode_opt_u32(decoder)?,
            label: decode_opt_string(decoder)?,
        };
        bx.validate().map_err(ContractError::from)?;
        Ok(bx)
    }
}

/// Exact integer-PPM descriptor of the resize-and-pad letterbox applied to an egress frame.
///
/// Response spatial coordinates **must** be inverted through this transform back into source-sensor
/// `[0..=1_000_000]` space before applying post-response spatial privacy clamps (`INV-017`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LetterboxTransform {
    /// Source frame width in pixels (`> 0`).
    pub src_w: u32,
    /// Source frame height in pixels (`> 0`).
    pub src_h: u32,
    /// Destination egress frame width in pixels (`> 0`).
    pub dst_w: u32,
    /// Destination egress frame height in pixels (`> 0`).
    pub dst_h: u32,
    /// Active content left offset inside destination frame in PPM (`0..=1_000_000`).
    pub content_x_ppm: u32,
    /// Active content top offset inside destination frame in PPM (`0..=1_000_000`).
    pub content_y_ppm: u32,
    /// Active content width inside destination frame in PPM (`> 0`, `x + w <= 1_000_000`).
    pub content_w_ppm: u32,
    /// Active content height inside destination frame in PPM (`> 0`, `y + h <= 1_000_000`).
    pub content_h_ppm: u32,
}

impl LetterboxTransform {
    /// Validates strictly positive dimensions and in-bounds active content extents.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::InvalidGeometry`] if any dimension is zero or overflows
    /// `1_000_000` PPM.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if self.src_w == 0 || self.src_h == 0 || self.dst_w == 0 || self.dst_h == 0 {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "LetterboxTransform pixel dimensions must all be > 0",
            });
        }
        if self.content_w_ppm == 0 || self.content_h_ppm == 0 {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "LetterboxTransform content_w_ppm and content_h_ppm must be > 0",
            });
        }
        let Some(x_end) = self.content_x_ppm.checked_add(self.content_w_ppm) else {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "LetterboxTransform content_x_ppm + content_w_ppm overflow",
            });
        };
        let Some(y_end) = self.content_y_ppm.checked_add(self.content_h_ppm) else {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "LetterboxTransform content_y_ppm + content_h_ppm overflow",
            });
        };
        if x_end > OBSERVER_PPM_SCALE || y_end > OBSERVER_PPM_SCALE {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "LetterboxTransform active content region exceeds 1_000_000 PPM",
            });
        }
        Ok(())
    }

    /// Maps a source-sensor PPM point `(src_x_ppm, src_y_ppm)` into destination egress PPM space.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::InvalidGeometry`] if the transform or point is out of bounds.
    pub fn forward_point_ppm(
        &self,
        src_x_ppm: u32,
        src_y_ppm: u32,
    ) -> Result<(u32, u32), ObserverContractError> {
        self.validate()?;
        if src_x_ppm > OBSERVER_PPM_SCALE || src_y_ppm > OBSERVER_PPM_SCALE {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "source point coordinates must be <= 1_000_000 PPM",
            });
        }
        let scale = u128::from(OBSERVER_PPM_SCALE);
        let dx = div_round_ties_even_ppm(
            u128::from(src_x_ppm) * u128::from(self.content_w_ppm),
            scale,
        );
        let dy = div_round_ties_even_ppm(
            u128::from(src_y_ppm) * u128::from(self.content_h_ppm),
            scale,
        );
        Ok((
            self.content_x_ppm
                .saturating_add(dx)
                .min(OBSERVER_PPM_SCALE),
            self.content_y_ppm
                .saturating_add(dy)
                .min(OBSERVER_PPM_SCALE),
        ))
    }

    /// Inverts an egress-space PPM point `(x_ppm, y_ppm)` into source-sensor `[0..=1_000_000]`
    /// PPM space, returning `None` if `self` is invalid, the point exceeds `1_000_000`, or the
    /// point lies strictly inside a letterbox padding bar.
    #[must_use]
    pub fn invert_point_ppm(&self, x_ppm: u32, y_ppm: u32) -> Option<(u32, u32)> {
        if self.validate().is_err() || x_ppm > OBSERVER_PPM_SCALE || y_ppm > OBSERVER_PPM_SCALE {
            return None;
        }
        let x_end = self.content_x_ppm.checked_add(self.content_w_ppm)?;
        let y_end = self.content_y_ppm.checked_add(self.content_h_ppm)?;
        if !(self.content_x_ppm..=x_end).contains(&x_ppm)
            || !(self.content_y_ppm..=y_end).contains(&y_ppm)
        {
            return None;
        }
        let scale = u128::from(OBSERVER_PPM_SCALE);
        let src_x = div_round_ties_even_ppm(
            u128::from(x_ppm - self.content_x_ppm) * scale,
            u128::from(self.content_w_ppm),
        );
        let src_y = div_round_ties_even_ppm(
            u128::from(y_ppm - self.content_y_ppm) * scale,
            u128::from(self.content_h_ppm),
        );
        Some((src_x, src_y))
    }

    /// Clamps an egress-space PPM point onto the active content rectangle before inverting into
    /// source-sensor `[0..=1_000_000]` PPM space.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::InvalidGeometry`] if `self` is invalid or either coordinate
    /// exceeds `1_000_000`.
    pub fn invert_point_ppm_clamped(
        &self,
        x_ppm: u32,
        y_ppm: u32,
    ) -> Result<(u32, u32), ObserverContractError> {
        self.validate()?;
        if x_ppm > OBSERVER_PPM_SCALE || y_ppm > OBSERVER_PPM_SCALE {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "egress point coordinates must be <= 1_000_000 PPM",
            });
        }
        let x_end = self.content_x_ppm + self.content_w_ppm;
        let y_end = self.content_y_ppm + self.content_h_ppm;
        let cx = x_ppm.clamp(self.content_x_ppm, x_end);
        let cy = y_ppm.clamp(self.content_y_ppm, y_end);
        let scale = u128::from(OBSERVER_PPM_SCALE);
        let src_x = div_round_ties_even_ppm(
            u128::from(cx - self.content_x_ppm) * scale,
            u128::from(self.content_w_ppm),
        );
        let src_y = div_round_ties_even_ppm(
            u128::from(cy - self.content_y_ppm) * scale,
            u128::from(self.content_h_ppm),
        );
        Ok((src_x, src_y))
    }

    /// Clips an egress-space bounding box to the active content rectangle and inverts it into
    /// source-sensor `[0..=1_000_000]` PPM space.
    ///
    /// Returns `Ok(None)` when the box falls wholly inside a letterbox padding bar (or collapses
    /// to zero width/height after clipping/rounding).
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] if `self` or `bx` fails validation.
    pub fn invert_box_ppm(
        &self,
        bx: &BoundingBox2dPpm,
    ) -> Result<Option<BoundingBox2dPpm>, ObserverContractError> {
        self.validate()?;
        bx.validate()?;
        let x_end = self.content_x_ppm + self.content_w_ppm;
        let y_end = self.content_y_ppm + self.content_h_ppm;

        let clipped_left = bx.left_ppm.max(self.content_x_ppm);
        let clipped_right = bx.right_ppm.min(x_end);
        let clipped_top = bx.top_ppm.max(self.content_y_ppm);
        let clipped_bottom = bx.bottom_ppm.min(y_end);

        if clipped_left >= clipped_right || clipped_top >= clipped_bottom {
            return Ok(None);
        }

        let scale = u128::from(OBSERVER_PPM_SCALE);
        let w = u128::from(self.content_w_ppm);
        let h = u128::from(self.content_h_ppm);

        let src_left =
            div_round_ties_even_ppm(u128::from(clipped_left - self.content_x_ppm) * scale, w);
        let src_right =
            div_round_ties_even_ppm(u128::from(clipped_right - self.content_x_ppm) * scale, w);
        let src_top =
            div_round_ties_even_ppm(u128::from(clipped_top - self.content_y_ppm) * scale, h);
        let src_bottom =
            div_round_ties_even_ppm(u128::from(clipped_bottom - self.content_y_ppm) * scale, h);

        if src_left >= src_right || src_top >= src_bottom {
            return Ok(None);
        }

        Ok(Some(BoundingBox2dPpm {
            left_ppm: src_left,
            top_ppm: src_top,
            right_ppm: src_right,
            bottom_ppm: src_bottom,
            confidence_ppm: bx.confidence_ppm,
            label: bx.label.clone(),
        }))
    }
}

impl CanonicalEncode for LetterboxTransform {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.src_w);
        encoder.u32(self.src_h);
        encoder.u32(self.dst_w);
        encoder.u32(self.dst_h);
        encoder.u32(self.content_x_ppm);
        encoder.u32(self.content_y_ppm);
        encoder.u32(self.content_w_ppm);
        encoder.u32(self.content_h_ppm);
    }
}

impl CanonicalDecode for LetterboxTransform {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let tf = Self {
            src_w: decoder.u32()?,
            src_h: decoder.u32()?,
            dst_w: decoder.u32()?,
            dst_h: decoder.u32()?,
            content_x_ppm: decoder.u32()?,
            content_y_ppm: decoder.u32()?,
            content_w_ppm: decoder.u32()?,
            content_h_ppm: decoder.u32()?,
        };
        tf.validate().map_err(ContractError::from)?;
        Ok(tf)
    }
}

/// Quantized 2D spatial attention heatmap (`4..=64` on each axis, `<= 4096` cells).
///
/// Exact masked-cell and dropped-box counts are intentionally **excluded** from this struct and
/// placed solely in admin-only [`SpatialClampAudit`] (`INV-038`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantizedHeatmap2d {
    /// Grid width in cells (`4..=64`).
    pub width: u16,
    /// Grid height in cells (`4..=64`).
    pub height: u16,
    /// Row-major quantized cell weights (`0..=65_535`), scaled to PPM via [`cell_u16_to_ppm`].
    pub cells_u16: Vec<u16>,
    /// Whether post-response spatial privacy clamping was applied.
    pub mask_applied: bool,
    /// Whether remaining unmasked cell weights were renormalized to hide masked-region mass (`INV-038`).
    pub renormalized_over_unmasked: bool,
    /// Digest of the active spatial privacy mask binding applied to this heatmap.
    pub mask_binding_digest: ContentDigest,
    /// Whether egress letterbox coordinates were inverted back to source-sensor space.
    pub letterbox_inverted: bool,
    /// Horizontal peak coordinate in normalized `[0, 1_000_000]` PPM matching the coordinate frame
    /// selected by `self.letterbox_inverted` (source-sensor frame when `true`, padded egress grid
    /// frame when `false`; `(0, 0)` with `peak_y_ppm` when `peak_mass_ppm == 0`).
    pub peak_x_ppm: u32,
    /// Vertical peak coordinate in normalized `[0, 1_000_000]` PPM matching the coordinate frame
    /// selected by `self.letterbox_inverted` (source-sensor frame when `true`, padded egress grid
    /// frame when `false`; `(0, 0)` with `peak_x_ppm` when `peak_mass_ppm == 0`).
    pub peak_y_ppm: u32,
    /// Peak cell mass in PPM (`0..=1_000_000`).
    pub peak_mass_ppm: u32,
    /// Sum of cell mass in PPM across the grid (`>= peak_mass_ppm`).
    pub total_mass_ppm: u64,
}

impl QuantizedHeatmap2d {
    /// Validates grid dimensions, row-major cell count, mask/renormalization consistency, and PPM bounds.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any structural or numeric violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        if !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&self.width)
            || !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&self.height)
        {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "QuantizedHeatmap2d width and height must each be in 4..=64",
            });
        }
        let expected_cells = usize::from(self.width).saturating_mul(usize::from(self.height));
        if expected_cells > MAX_HEATMAP_CELLS || self.cells_u16.len() != expected_cells {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "QuantizedHeatmap2d cells_u16 length must equal width * height (<= 4096)",
            });
        }
        if self.renormalized_over_unmasked && !self.mask_applied {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "renormalized_over_unmasked requires mask_applied == true",
            });
        }
        if self.peak_x_ppm > OBSERVER_PPM_SCALE
            || self.peak_y_ppm > OBSERVER_PPM_SCALE
            || self.peak_mass_ppm > OBSERVER_PPM_SCALE
        {
            return Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.peak",
            });
        }
        let max_total = (expected_cells as u64).saturating_mul(u64::from(OBSERVER_PPM_SCALE));
        if u64::from(self.peak_mass_ppm) > self.total_mass_ppm || self.total_mass_ppm > max_total {
            return Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.total_mass_ppm",
            });
        }
        let mut expected_peak = 0_u32;
        let mut expected_total = 0_u64;
        for &cell in &self.cells_u16 {
            let ppm = cell_u16_to_ppm(cell);
            expected_peak = expected_peak.max(ppm);
            expected_total = expected_total.saturating_add(u64::from(ppm));
        }
        if self.peak_mass_ppm != expected_peak {
            return Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.peak_mass_ppm",
            });
        }
        if self.total_mass_ppm != expected_total {
            return Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.total_mass_ppm",
            });
        }
        if expected_peak == 0 && (self.peak_x_ppm != 0 || self.peak_y_ppm != 0) {
            return Err(ObserverContractError::InvalidGeometry {
                detail: "all-zero QuantizedHeatmap2d requires peak_x_ppm == 0 and peak_y_ppm == 0",
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for QuantizedHeatmap2d {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encode_u16(encoder, self.width);
        encode_u16(encoder, self.height);
        let mut raw = Vec::with_capacity(self.cells_u16.len().saturating_mul(2));
        for &cell in &self.cells_u16 {
            raw.extend_from_slice(&cell.to_be_bytes());
        }
        encoder.bytes(&raw);
        encoder.bool(self.mask_applied);
        encoder.bool(self.renormalized_over_unmasked);
        encoder.digest(self.mask_binding_digest);
        encoder.bool(self.letterbox_inverted);
        encoder.u32(self.peak_x_ppm);
        encoder.u32(self.peak_y_ppm);
        encoder.u32(self.peak_mass_ppm);
        encoder.u64(self.total_mass_ppm);
    }
}

impl CanonicalDecode for QuantizedHeatmap2d {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let width = decode_u16(decoder)?;
        let height = decode_u16(decoder)?;
        if !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&width)
            || !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&height)
        {
            return Err(ContractError::InvalidSpatialExtent);
        }
        let expected_cells = usize::from(width).saturating_mul(usize::from(height));
        let raw = decoder.bytes()?;
        if expected_cells > MAX_HEATMAP_CELLS || raw.len() != expected_cells.saturating_mul(2) {
            return Err(ContractError::InvalidSpatialExtent);
        }
        let mut cells_u16 = Vec::with_capacity(expected_cells);
        for &chunk in raw.as_chunks::<2>().0 {
            cells_u16.push(u16::from_be_bytes(chunk));
        }
        let heatmap = Self {
            width,
            height,
            cells_u16,
            mask_applied: decoder.bool()?,
            renormalized_over_unmasked: decoder.bool()?,
            mask_binding_digest: decoder.digest()?,
            letterbox_inverted: decoder.bool()?,
            peak_x_ppm: decoder.u32()?,
            peak_y_ppm: decoder.u32()?,
            peak_mass_ppm: decoder.u32()?,
            total_mass_ppm: decoder.u64()?,
        };
        heatmap.validate().map_err(ContractError::from)?;
        Ok(heatmap)
    }
}

/// Admin-only audit counters produced by post-response spatial privacy clamping.
///
/// # Privacy Warning (`INV-038`)
/// **MUST be omitted from all unprivileged `SituationFrame`, MCP, alert, and external views.**
/// Reporting how many heatmap cells or boxes overlapped a privacy mask leaks whether motion or
/// attention occurred inside a redacted area. Stores scalar counts only — never a cell bitset.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct SpatialClampAudit {
    /// Count of heatmap cells zeroed because they intersected a privacy mask (`0..=4096`).
    pub masked_cells_zeroed_count: u16,
    /// Count of candidate boxes dropped because they intersected a privacy mask.
    pub dropped_by_privacy_mask_count: u16,
}

impl SpatialClampAudit {
    /// Validates `masked_cells_zeroed_count <= 4096`.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`] if `masked_cells_zeroed_count > 4096`.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if (self.masked_cells_zeroed_count as usize) > MAX_HEATMAP_CELLS {
            return Err(ObserverContractError::BoundViolation {
                detail: "SpatialClampAudit masked_cells_zeroed_count must be <= 4096",
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for SpatialClampAudit {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encode_u16(encoder, self.masked_cells_zeroed_count);
        encode_u16(encoder, self.dropped_by_privacy_mask_count);
    }
}

impl CanonicalDecode for SpatialClampAudit {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let audit = Self {
            masked_cells_zeroed_count: decode_u16(decoder)?,
            dropped_by_privacy_mask_count: decode_u16(decoder)?,
        };
        audit.validate().map_err(ContractError::from)?;
        Ok(audit)
    }
}

/// Closed, integer-PPM answer payload for one bound semantic observer question.
///
/// # Incompatible `confidence_ppm` Definitions — NEVER Pass `confidence_ppm` to Fusion!
/// `confidence_ppm` has **mathematically incompatible definitions** across answer variants and
/// provider backends:
/// - [`Self::Noul`] has **no** `confidence_ppm` field (only `yes_ppm` and `no_ppm`).
/// - [`Self::Choice`] `confidence_ppm` may reflect normalized top-class margin
///   `(p_max - 1/n) / (1 - 1/n)` or a provider-specific certainty score.
/// - [`Self::Score`] `confidence_ppm` may reflect ordered-bin sharpness or entropy.
/// - [`Self::Number`] `confidence_ppm` reflects token-logprob or verbalized certainty over a text scalar.
///
/// Epistemic fusion (`fss-fusion`) **MUST NEVER** consume `confidence_ppm`; use only the calibrated
/// variant distribution projected via [`super::HypothesisTargetProjection`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserverAnswerValue {
    /// Binary yes/no answer in PPM (`0..=1_000_000`; carries no `confidence_ppm`).
    Noul {
        /// Probability assigned to `yes` (`0..=1_000_000`).
        yes_ppm: u32,
        /// Probability assigned to `no` (`0..=1_000_000`).
        no_ppm: u32,
    },
    /// Categorical distribution over `2..=255` rubric keys.
    Choice {
        /// Selected option key (must exist in `probabilities_ppm`).
        selected: String,
        /// Per-option probability map in PPM (`2..=255` keys, each `<= 1_000_000`).
        probabilities_ppm: BTreeMap<String, u32>,
        /// Optional advisory confidence (`0..=1_000_000`; **incompatible across variants — never fuse!**).
        confidence_ppm: Option<u32>,
    },
    /// Discrete ordered score distribution over `2..=10` rubric levels.
    Score {
        /// Zero-based selected level index (`< probabilities_ppm.len()`).
        selected_level: u8,
        /// Per-level probabilities in PPM (`2..=10` entries, each `<= 1_000_000`).
        probabilities_ppm: Vec<u32>,
        /// Optional advisory confidence (`0..=1_000_000`; **incompatible across variants — never fuse!**).
        confidence_ppm: Option<u32>,
    },
    /// Scalar measurement with response-side numeric taint tracking.
    Number {
        /// Parsed value in fixed-point milli-units (`None` if unparseable or abstained).
        value_milli: Option<i64>,
        /// Raw provider text (`<= 64` bytes). Must set `tainted = true` unless matching strict
        /// ASCII `[+-]?[0-9]+(\.[0-9]+)?`.
        raw_text: String,
        /// Mandatory taint bit: MUST be `true` whenever `!is_strict_numeric_ascii(&raw_text)`.
        /// Tainted strings MUST be redacted from downstream prompts, TUI cards, and MCP output.
        tainted: bool,
        /// Optional advisory confidence (`0..=1_000_000`; **incompatible across variants — never fuse!**).
        confidence_ppm: Option<u32>,
    },
    /// Zero to `16` axis-aligned 2D bounding boxes in normalized PPM.
    Boxes2d {
        /// Localized boxes (`<= 16`).
        boxes: Vec<BoundingBox2dPpm>,
    },
    /// Quantized 2D spatial attention heatmap (`4..=64` per axis).
    Heatmap2d(QuantizedHeatmap2d),
    /// Explicit non-collapsed abstention with a portable machine-readable reason code.
    Abstained {
        /// Portable identifier describing why the observer abstained (never coerced to absence!).
        reason_code: String,
    },
}

impl ObserverAnswerValue {
    /// Constructs a [`Self::Number`] answer and automatically marks `tainted = true` whenever
    /// `raw_text` does not strictly match `[+-]?[0-9]+(\.[0-9]+)?`.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] if `raw_text.len() > 64` or `confidence_ppm > 1_000_000`.
    pub fn number(
        value_milli: Option<i64>,
        raw_text: impl Into<String>,
        confidence_ppm: Option<u32>,
    ) -> Result<Self, ObserverContractError> {
        let raw_text = raw_text.into();
        let tainted = !is_strict_numeric_ascii(&raw_text);
        let value = Self::Number {
            value_milli,
            raw_text,
            tainted,
            confidence_ppm,
        };
        value.validate()?;
        Ok(value)
    }

    /// Returns the untainted `Number.raw_text` slice iff this is [`Self::Number`], `!tainted`,
    /// and `is_strict_numeric_ascii(&raw_text)`.
    #[must_use]
    pub fn display_safe_raw_text(&self) -> Option<&str> {
        match self {
            Self::Number {
                raw_text,
                tainted: false,
                ..
            } if is_strict_numeric_ascii(raw_text) => Some(raw_text.as_str()),
            _ => None,
        }
    }

    /// Validates all PPM ceilings, collection bounds, selection membership, and numeric taint.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on any violation.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        match self {
            Self::Noul { yes_ppm, no_ppm } => {
                if *yes_ppm > OBSERVER_PPM_SCALE || *no_ppm > OBSERVER_PPM_SCALE {
                    return Err(ObserverContractError::InvalidProbabilityPpm {
                        field: "answer.noul",
                    });
                }
                Ok(())
            }
            Self::Choice {
                selected,
                probabilities_ppm,
                confidence_ppm,
            } => {
                if !(MIN_CHOICE_OPTIONS..=MAX_CHOICE_OPTIONS).contains(&probabilities_ppm.len()) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "ObserverAnswerValue::Choice must contain 2..=255 entries",
                    });
                }
                if !probabilities_ppm.contains_key(selected) {
                    return Err(ObserverContractError::InvalidIdentifier {
                        field: "answer.choice.selected",
                    });
                }
                for (key, &prob) in probabilities_ppm {
                    sanitize_text(key, TextSanitizeMode::QuestionText, MAX_TEXT_FIELD_BYTES)
                        .map_err(|source| ObserverContractError::Sanitize {
                            field: "answer.choice.key",
                            source,
                        })?;
                    if prob > OBSERVER_PPM_SCALE {
                        return Err(ObserverContractError::InvalidProbabilityPpm {
                            field: "answer.choice.probabilities_ppm",
                        });
                    }
                }
                if let Some(conf) = *confidence_ppm
                    && conf > OBSERVER_PPM_SCALE
                {
                    return Err(ObserverContractError::InvalidProbabilityPpm {
                        field: "answer.choice.confidence_ppm",
                    });
                }
                Ok(())
            }
            Self::Score {
                selected_level,
                probabilities_ppm,
                confidence_ppm,
            } => {
                if !(MIN_SCORE_LEVELS..=MAX_SCORE_LEVELS).contains(&probabilities_ppm.len()) {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "ObserverAnswerValue::Score must contain 2..=10 entries",
                    });
                }
                if usize::from(*selected_level) >= probabilities_ppm.len() {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "ObserverAnswerValue::Score selected_level out of range",
                    });
                }
                if probabilities_ppm.iter().any(|&p| p > OBSERVER_PPM_SCALE) {
                    return Err(ObserverContractError::InvalidProbabilityPpm {
                        field: "answer.score.probabilities_ppm",
                    });
                }
                if let Some(conf) = *confidence_ppm
                    && conf > OBSERVER_PPM_SCALE
                {
                    return Err(ObserverContractError::InvalidProbabilityPpm {
                        field: "answer.score.confidence_ppm",
                    });
                }
                Ok(())
            }
            Self::Number {
                raw_text,
                tainted,
                confidence_ppm,
                ..
            } => {
                if raw_text.len() > MAX_NUMBER_RAW_TEXT_BYTES {
                    return Err(ObserverContractError::InvalidNumberAnswer {
                        detail: "Number.raw_text exceeds 64-byte bound",
                    });
                }
                if !is_strict_numeric_ascii(raw_text) && !*tainted {
                    return Err(ObserverContractError::InvalidNumberAnswer {
                        detail: "non-numeric Number.raw_text must set tainted == true",
                    });
                }
                if let Some(conf) = *confidence_ppm
                    && conf > OBSERVER_PPM_SCALE
                {
                    return Err(ObserverContractError::InvalidProbabilityPpm {
                        field: "answer.number.confidence_ppm",
                    });
                }
                Ok(())
            }
            Self::Boxes2d { boxes } => {
                if boxes.len() > MAX_BOXES_PER_ANSWER {
                    return Err(ObserverContractError::BoundViolation {
                        detail: "ObserverAnswerValue::Boxes2d exceeds maximum of 16 boxes",
                    });
                }
                let mut labels: Vec<(&'static str, &str)> = Vec::new();
                for bx in boxes {
                    bx.validate()?;
                    if let Some(lbl) = &bx.label {
                        labels.push(("box.label", lbl.as_str()));
                    }
                }
                if labels.len() >= 2 {
                    screen_multi_field(
                        &labels,
                        TextSanitizeMode::QuestionText,
                        MAX_OBSERVER_LINEAGE_FIELD_BYTES,
                    )
                    .map_err(|(field, source)| ObserverContractError::Sanitize { field, source })?;
                }
                Ok(())
            }
            Self::Heatmap2d(heatmap) => heatmap.validate(),
            Self::Abstained { reason_code } => {
                validate_id(reason_code).map_err(|_| ObserverContractError::InvalidIdentifier {
                    field: "answer.abstained.reason_code",
                })
            }
        }
    }
}

impl CanonicalEncode for ObserverAnswerValue {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Noul { yes_ppm, no_ppm } => {
                encoder.tag(1);
                encoder.u32(*yes_ppm);
                encoder.u32(*no_ppm);
            }
            Self::Choice {
                selected,
                probabilities_ppm,
                confidence_ppm,
            } => {
                encoder.tag(2);
                encoder.text(selected);
                encoder.u32(u32::try_from(probabilities_ppm.len()).unwrap_or(u32::MAX));
                for (key, &prob) in probabilities_ppm {
                    encoder.text(key);
                    encoder.u32(prob);
                }
                encode_opt_u32(encoder, *confidence_ppm);
            }
            Self::Score {
                selected_level,
                probabilities_ppm,
                confidence_ppm,
            } => {
                encoder.tag(3);
                encoder.u8(*selected_level);
                encoder.u32(u32::try_from(probabilities_ppm.len()).unwrap_or(u32::MAX));
                for &prob in probabilities_ppm {
                    encoder.u32(prob);
                }
                encode_opt_u32(encoder, *confidence_ppm);
            }
            Self::Number {
                value_milli,
                raw_text,
                tainted,
                confidence_ppm,
            } => {
                encoder.tag(4);
                encode_opt_i64(encoder, *value_milli);
                encoder.text(raw_text);
                encoder.bool(*tainted);
                encode_opt_u32(encoder, *confidence_ppm);
            }
            Self::Boxes2d { boxes } => {
                encoder.tag(5);
                encoder.u32(u32::try_from(boxes.len()).unwrap_or(u32::MAX));
                for bx in boxes {
                    bx.encode_canonical(encoder);
                }
            }
            Self::Heatmap2d(heatmap) => {
                encoder.tag(6);
                heatmap.encode_canonical(encoder);
            }
            Self::Abstained { reason_code } => {
                encoder.tag(7);
                encoder.text(reason_code);
            }
        }
    }
}

impl CanonicalDecode for ObserverAnswerValue {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let value = match decoder.tag()? {
            1 => Self::Noul {
                yes_ppm: decoder.u32()?,
                no_ppm: decoder.u32()?,
            },
            2 => {
                let selected = decoder.text()?.to_owned();
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if !(MIN_CHOICE_OPTIONS..=MAX_CHOICE_OPTIONS).contains(&count) {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut probabilities_ppm = BTreeMap::new();
                let mut prev_key: Option<String> = None;
                for _ in 0..count {
                    let key = decoder.text()?.to_owned();
                    if let Some(prev) = &prev_key
                        && key <= *prev
                    {
                        return Err(ContractError::NonCanonicalOrdering);
                    }
                    let prob = decoder.u32()?;
                    prev_key = Some(key.clone());
                    let _ = probabilities_ppm.insert(key, prob);
                }
                let confidence_ppm = decode_opt_u32(decoder)?;
                Self::Choice {
                    selected,
                    probabilities_ppm,
                    confidence_ppm,
                }
            }
            3 => {
                let selected_level = decoder.u8()?;
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if !(MIN_SCORE_LEVELS..=MAX_SCORE_LEVELS).contains(&count) {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut probabilities_ppm = Vec::with_capacity(count);
                for _ in 0..count {
                    probabilities_ppm.push(decoder.u32()?);
                }
                let confidence_ppm = decode_opt_u32(decoder)?;
                Self::Score {
                    selected_level,
                    probabilities_ppm,
                    confidence_ppm,
                }
            }
            4 => Self::Number {
                value_milli: decode_opt_i64(decoder)?,
                raw_text: decoder.text()?.to_owned(),
                tainted: decoder.bool()?,
                confidence_ppm: decode_opt_u32(decoder)?,
            },
            5 => {
                let count = usize::try_from(decoder.u32()?)
                    .map_err(|_| ContractError::CountBoundExceeded)?;
                if count > MAX_BOXES_PER_ANSWER {
                    return Err(ContractError::CountBoundExceeded);
                }
                let mut boxes = Vec::with_capacity(count);
                for _ in 0..count {
                    boxes.push(BoundingBox2dPpm::decode_canonical(decoder)?);
                }
                Self::Boxes2d { boxes }
            }
            6 => Self::Heatmap2d(QuantizedHeatmap2d::decode_canonical(decoder)?),
            7 => Self::Abstained {
                reason_code: decoder.text()?.to_owned(),
            },
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        value.validate().map_err(ContractError::from)?;
        Ok(value)
    }
}

/// One typed answer paired with the `question_id` it responds to inside a [`super::QuestionContract`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundAnswer {
    /// Stable portable identifier referencing [`super::BoundQuestion::question_id`].
    pub question_id: String,
    /// Validated integer-PPM answer payload.
    pub value: ObserverAnswerValue,
}

impl BoundAnswer {
    /// Validates `question_id` and `value`.
    ///
    /// # Errors
    /// Returns [`ObserverContractError`] fail-closed on invalid identifier or answer payload.
    pub fn validate(&self) -> Result<(), ObserverContractError> {
        validate_id(&self.question_id).map_err(|_| ObserverContractError::InvalidIdentifier {
            field: "bound_answer.question_id",
        })?;
        self.value.validate()
    }
}

impl CanonicalEncode for BoundAnswer {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.question_id);
        self.value.encode_canonical(encoder);
    }
}

impl CanonicalDecode for BoundAnswer {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let answer = Self {
            question_id: decoder.text()?.to_owned(),
            value: ObserverAnswerValue::decode_canonical(decoder)?,
        };
        answer.validate().map_err(ContractError::from)?;
        Ok(answer)
    }
}

#[cfg(test)]
mod pass5_heatmap_tests {
    use super::*;

    fn zero_heatmap(peak_mass_ppm: u32, total_mass_ppm: u64) -> QuantizedHeatmap2d {
        QuantizedHeatmap2d {
            width: 4,
            height: 4,
            cells_u16: vec![0; 16],
            mask_applied: true,
            renormalized_over_unmasked: false,
            mask_binding_digest: ContentDigest::sha256(b"mask:pass5"),
            letterbox_inverted: true,
            peak_x_ppm: 0,
            peak_y_ppm: 0,
            peak_mass_ppm,
            total_mass_ppm,
        }
    }

    #[test]
    fn rejects_stale_peak_or_total_mass_on_validate_and_decode() -> Result<(), ContractError> {
        let valid_zero = zero_heatmap(0, 0);
        assert_eq!(valid_zero.validate(), Ok(()));
        let valid_bytes = valid_zero.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&valid_bytes)?,
            valid_zero
        );

        let stale_peak = zero_heatmap(1_000_000, 1_000_000);
        assert_eq!(
            stale_peak.validate(),
            Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.peak_mass_ppm",
            })
        );
        let stale_peak_bytes = stale_peak.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&stale_peak_bytes),
            Err(ContractError::InvalidProbabilityInterval)
        );

        let stale_total = zero_heatmap(0, 1_000_000);
        assert_eq!(
            stale_total.validate(),
            Err(ObserverContractError::InvalidProbabilityPpm {
                field: "heatmap.total_mass_ppm",
            })
        );
        let stale_total_bytes = stale_total.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&stale_total_bytes),
            Err(ContractError::InvalidProbabilityInterval)
        );

        let mut stale_peak_x = zero_heatmap(0, 0);
        stale_peak_x.peak_x_ppm = 900_000;
        assert_eq!(
            stale_peak_x.validate(),
            Err(ObserverContractError::InvalidGeometry {
                detail: "all-zero QuantizedHeatmap2d requires peak_x_ppm == 0 and peak_y_ppm == 0",
            })
        );
        let stale_peak_x_bytes = stale_peak_x.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&stale_peak_x_bytes),
            Err(ContractError::InvalidSpatialExtent)
        );

        let mut stale_peak_y = zero_heatmap(0, 0);
        stale_peak_y.peak_y_ppm = 450_000;
        assert_eq!(
            stale_peak_y.validate(),
            Err(ObserverContractError::InvalidGeometry {
                detail: "all-zero QuantizedHeatmap2d requires peak_x_ppm == 0 and peak_y_ppm == 0",
            })
        );
        let stale_peak_y_bytes = stale_peak_y.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&stale_peak_y_bytes),
            Err(ContractError::InvalidSpatialExtent)
        );

        let mut non_zero = zero_heatmap(0, 0);
        non_zero.cells_u16[0] = 65_535;
        non_zero.cells_u16[1] = 32_768;
        let expected_peak = cell_u16_to_ppm(65_535);
        let expected_total = u64::from(expected_peak) + u64::from(cell_u16_to_ppm(32_768));
        non_zero.peak_mass_ppm = expected_peak;
        non_zero.total_mass_ppm = expected_total;
        assert_eq!(non_zero.validate(), Ok(()));
        let non_zero_bytes = non_zero.try_canonical_bytes()?;
        assert_eq!(
            QuantizedHeatmap2d::from_canonical_bytes(&non_zero_bytes)?,
            non_zero
        );

        Ok(())
    }
}
