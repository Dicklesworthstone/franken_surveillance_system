#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Safe portable `core::simd` codec hot loops with 0-LSB scalar parity and automatic fallback
//! (`RC-23`).
//!
//! Every kernel in this module obeys `#![forbid(unsafe_code)]`, computes exact integer arithmetic
//! matching the scalar reference decoders to `0 LSB`, and provides checked wrappers that fall
//! back automatically to the deterministic scalar reference on any parity discrepancy.

use std::simd::cmp::{SimdOrd, SimdPartialOrd};
use std::simd::num::SimdInt;
use std::simd::{Select, Simd};

use crate::tables::DST_MATRIX;

/// Execution mode for SIMD-accelerated codec kernels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SimdExecutionMode {
    /// Use safe portable `core::simd` kernels directly (exact 0-LSB integer equivalence).
    AutoSimd,
    /// Run `core::simd` and verify 0-LSB equality against scalar reference, automatically falling
    /// back to scalar if any lane diverges.
    CheckedSimdWithFallback,
    /// Force deterministic scalar reference path.
    ScalarReference,
}

/// Outcome metadata from a parity-checked SIMD invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckedSimdOutcome {
    /// Whether the SIMD kernel was executed.
    pub simd_executed: bool,
    /// Whether parity mismatch forced automatic fallback to scalar reference.
    pub fell_back_to_scalar: bool,
    /// Maximum absolute LSB delta observed before any fallback (`0` on exact parity).
    pub max_abs_diff: i64,
}

/// Colorimetry specification shared by the BT.601/BT.709 SIMD YCbCr-to-RGB kernel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum YcbcrColorimetry {
    /// ITU-R BT.601 limited range (`Y: 16..=235`, `Cb/Cr: 16..=240`).
    Bt601Limited,
    /// ITU-R BT.601 full range (`Y/Cb/Cr: 0..=255`).
    Bt601Full,
    /// ITU-R BT.709 limited range (`Y: 16..=235`, `Cb/Cr: 16..=240`).
    Bt709Limited,
    /// ITU-R BT.709 full range (`Y/Cb/Cr: 0..=255`).
    Bt709Full,
}

/// Exact scalar reference of the H.265 1-D inverse transform (`n` in `{4, 8, 16, 32}`).
pub fn inverse_1d_scalar(
    input: &[i32],
    output: &mut [i32],
    n: usize,
    matrix: &[[i32; 32]; 32],
    dst: bool,
) {
    let row_step = 32 / n;
    let mut sums = [0i64; 32];
    for (k, &x) in input.iter().take(n).enumerate() {
        if x == 0 {
            continue;
        }
        let x = i64::from(x);
        let row: &[i32] = if dst {
            &DST_MATRIX[k]
        } else {
            &matrix[k * row_step]
        };
        for (sum, &coefficient) in sums[..n].iter_mut().zip(row) {
            *sum += i64::from(coefficient) * x;
        }
    }
    for (out, &sum) in output.iter_mut().take(n).zip(&sums) {
        *out = sum.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    }
}

/// Safe `core::simd` H.265 1-D inverse transform (`n` in `{4, 8, 16, 32}`).
///
/// Accumulates exact `i64` lane sums using 8-lane (`n >= 8`) or 4-lane (`n == 4`) `core::simd`
/// vectors; bit-exact (`0-LSB`) with [`inverse_1d_scalar`].
pub fn inverse_1d_simd(
    input: &[i32],
    output: &mut [i32],
    n: usize,
    matrix: &[[i32; 32]; 32],
    dst: bool,
) {
    let row_step = 32 / n;
    let lo = Simd::<i64, 4>::splat(i64::from(i32::MIN));
    let hi = Simd::<i64, 4>::splat(i64::from(i32::MAX));
    if n == 4 {
        let mut acc = Simd::<i64, 4>::splat(0);
        for (k, &x) in input.iter().take(4).enumerate() {
            if x == 0 {
                continue;
            }
            let x_vec = Simd::<i64, 4>::splat(i64::from(x));
            let row: &[i32] = if dst {
                &DST_MATRIX[k]
            } else {
                &matrix[k * row_step]
            };
            let coeffs = Simd::<i64, 4>::from_array([
                i64::from(row[0]),
                i64::from(row[1]),
                i64::from(row[2]),
                i64::from(row[3]),
            ]);
            acc += coeffs * x_vec;
        }
        let clamped = acc.simd_clamp(lo, hi).to_array();
        for i in 0..4 {
            output[i] = clamped[i] as i32;
        }
        return;
    }

    let chunks = n / 8;
    let mut acc = [Simd::<i64, 8>::splat(0); 4];
    for (k, &x) in input.iter().take(n).enumerate() {
        if x == 0 {
            continue;
        }
        let x_vec = Simd::<i64, 8>::splat(i64::from(x));
        let row = &matrix[k * row_step];
        for (chunk_idx, acc_vec) in acc.iter_mut().take(chunks).enumerate() {
            let base = chunk_idx * 8;
            let coeffs = Simd::<i64, 8>::from_array([
                i64::from(row[base]),
                i64::from(row[base + 1]),
                i64::from(row[base + 2]),
                i64::from(row[base + 3]),
                i64::from(row[base + 4]),
                i64::from(row[base + 5]),
                i64::from(row[base + 6]),
                i64::from(row[base + 7]),
            ]);
            *acc_vec += coeffs * x_vec;
        }
    }
    let lo8 = Simd::<i64, 8>::splat(i64::from(i32::MIN));
    let hi8 = Simd::<i64, 8>::splat(i64::from(i32::MAX));
    for (chunk_idx, acc_vec) in acc.iter().take(chunks).enumerate() {
        let base = chunk_idx * 8;
        let arr = acc_vec.simd_clamp(lo8, hi8).to_array();
        for lane in 0..8 {
            output[base + lane] = arr[lane] as i32;
        }
    }
}

/// Parity-checked 1-D inverse transform with automatic scalar fallback (and optional test fault
/// injection via `inject_fault_delta != 0`).
pub fn inverse_1d_checked(
    input: &[i32],
    output: &mut [i32],
    n: usize,
    matrix: &[[i32; 32]; 32],
    dst: bool,
    inject_fault_delta: i32,
) -> CheckedSimdOutcome {
    let mut simd_out = [0i32; 32];
    let mut scalar_out = [0i32; 32];
    inverse_1d_simd(input, &mut simd_out, n, matrix, dst);
    if inject_fault_delta != 0 && n > 0 {
        simd_out[0] = simd_out[0].wrapping_add(inject_fault_delta);
    }
    inverse_1d_scalar(input, &mut scalar_out, n, matrix, dst);
    let mut max_diff = 0i64;
    for i in 0..n {
        let diff = (i64::from(simd_out[i]) - i64::from(scalar_out[i])).abs();
        if diff > max_diff {
            max_diff = diff;
        }
    }
    if max_diff == 0 {
        output[..n].copy_from_slice(&simd_out[..n]);
        CheckedSimdOutcome {
            simd_executed: true,
            fell_back_to_scalar: false,
            max_abs_diff: 0,
        }
    } else {
        output[..n].copy_from_slice(&scalar_out[..n]);
        CheckedSimdOutcome {
            simd_executed: true,
            fell_back_to_scalar: true,
            max_abs_diff: max_diff,
        }
    }
}

/// Safe `core::simd` horizontal FIR interpolation (`4`-tap chroma or `8`-tap luma) over one row
/// of width `w`: `out[i] = (sum_t coeffs[t] * row[i + t]) >> shift`.
pub fn interpolate_horiz_row_simd(row: &[i32], coeffs: &[i32], shift: u32, out: &mut [i32]) {
    let w = out.len();
    let shift_v8 = Simd::<i32, 8>::splat(shift as i32);
    let shift_v4 = Simd::<i32, 4>::splat(shift as i32);
    let mut i = 0usize;
    while i + 8 <= w {
        let mut acc = Simd::<i32, 8>::splat(0);
        for (t, &c) in coeffs.iter().enumerate() {
            let src = Simd::<i32, 8>::from_slice(&row[i + t..i + t + 8]);
            acc += src * Simd::<i32, 8>::splat(c);
        }
        (acc >> shift_v8).copy_to_slice(&mut out[i..i + 8]);
        i += 8;
    }
    while i + 4 <= w {
        let mut acc = Simd::<i32, 4>::splat(0);
        for (t, &c) in coeffs.iter().enumerate() {
            let src = Simd::<i32, 4>::from_slice(&row[i + t..i + t + 4]);
            acc += src * Simd::<i32, 4>::splat(c);
        }
        (acc >> shift_v4).copy_to_slice(&mut out[i..i + 4]);
        i += 4;
    }
    while i < w {
        let mut sum = 0i32;
        for (t, &c) in coeffs.iter().enumerate() {
            sum += c * row[i + t];
        }
        out[i] = sum >> shift;
        i += 1;
    }
}

/// Safe `core::simd` vertical FIR interpolation (`4`-tap chroma or `8`-tap luma) over one output
/// row of width `w`: `out[i] = (sum_t coeffs[t] * src[(base_row + t) * stride + base_col + i]) >> shift`.
pub fn interpolate_vert_row_simd(
    src: &[i32],
    stride: usize,
    base_row: usize,
    base_col: usize,
    coeffs: &[i32],
    shift: u32,
    out: &mut [i32],
) {
    let w = out.len();
    let shift_v8 = Simd::<i32, 8>::splat(shift as i32);
    let shift_v4 = Simd::<i32, 4>::splat(shift as i32);
    let mut i = 0usize;
    while i + 8 <= w {
        let mut acc = Simd::<i32, 8>::splat(0);
        for (t, &c) in coeffs.iter().enumerate() {
            let start = (base_row + t) * stride + base_col + i;
            let v = Simd::<i32, 8>::from_slice(&src[start..start + 8]);
            acc += v * Simd::<i32, 8>::splat(c);
        }
        (acc >> shift_v8).copy_to_slice(&mut out[i..i + 8]);
        i += 8;
    }
    while i + 4 <= w {
        let mut acc = Simd::<i32, 4>::splat(0);
        for (t, &c) in coeffs.iter().enumerate() {
            let start = (base_row + t) * stride + base_col + i;
            let v = Simd::<i32, 4>::from_slice(&src[start..start + 4]);
            acc += v * Simd::<i32, 4>::splat(c);
        }
        (acc >> shift_v4).copy_to_slice(&mut out[i..i + 4]);
        i += 4;
    }
    while i < w {
        let mut sum = 0i32;
        for (t, &c) in coeffs.iter().enumerate() {
            sum += c * src[(base_row + t) * stride + base_col + i];
        }
        out[i] = sum >> shift;
        i += 1;
    }
}

/// Safe `core::simd` 4-line parallel HEVC luma weak deblocking kernel (`Simd<i32, 4>`).
///
/// Computes exact `(new_p0, new_p1, new_q0, new_q1)` for all four edge lines simultaneously,
/// bit-identical (`0-LSB`) to ITU-T H.265 clause 8.7.2.5.7 for both 8-bit and 10-bit streams.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn deblock_luma_weak_4lines_simd(
    p0: [i32; 4],
    p1: [i32; 4],
    p2: [i32; 4],
    q0: [i32; 4],
    q1: [i32; 4],
    q2: [i32; 4],
    tc: i32,
    max_sample: i32,
) -> ([i32; 4], [i32; 4], [i32; 4], [i32; 4]) {
    let vp0 = Simd::<i32, 4>::from_array(p0);
    let vp1 = Simd::<i32, 4>::from_array(p1);
    let vp2 = Simd::<i32, 4>::from_array(p2);
    let vq0 = Simd::<i32, 4>::from_array(q0);
    let vq1 = Simd::<i32, 4>::from_array(q1);
    let vq2 = Simd::<i32, 4>::from_array(q2);

    let v9 = Simd::<i32, 4>::splat(9);
    let v3 = Simd::<i32, 4>::splat(3);
    let v8 = Simd::<i32, 4>::splat(8);
    let v4 = Simd::<i32, 4>::splat(4);
    let v1 = Simd::<i32, 4>::splat(1);
    let zero = Simd::<i32, 4>::splat(0);
    let vmax = Simd::<i32, 4>::splat(max_sample);
    let vtc = Simd::<i32, 4>::splat(tc);
    let vneg_tc = Simd::<i32, 4>::splat(-tc);
    let v10tc = Simd::<i32, 4>::splat(tc * 10);
    let half_tc = Simd::<i32, 4>::splat(tc >> 1);
    let neg_half_tc = Simd::<i32, 4>::splat(-(tc >> 1));

    let raw_delta = (v9 * (vq0 - vp0) - v3 * (vq1 - vp1) + v8) >> v4;
    let active = raw_delta.abs().simd_lt(v10tc);
    let delta = raw_delta.simd_clamp(vneg_tc, vtc);

    let out_p0 = active.select((vp0 + delta).simd_clamp(zero, vmax), vp0);
    let out_q0 = active.select((vq0 - delta).simd_clamp(zero, vmax), vq0);

    let dp = ((((vp2 + vp0 + v1) >> v1) - vp1 + delta) >> v1).simd_clamp(neg_half_tc, half_tc);
    let out_p1 = active.select((vp1 + dp).simd_clamp(zero, vmax), vp1);

    let dq = ((((vq2 + vq0 + v1) >> v1) - vq1 - delta) >> v1).simd_clamp(neg_half_tc, half_tc);
    let out_q1 = active.select((vq1 + dq).simd_clamp(zero, vmax), vq1);

    (
        out_p0.to_array(),
        out_p1.to_array(),
        out_q0.to_array(),
        out_q1.to_array(),
    )
}

/// Scalar reference for deterministic Q10 fixed-point BT.601/BT.709 YCbCr -> RGB conversion.
#[must_use]
pub const fn ycbcr_to_rgb_scalar_pixel(
    colorimetry: YcbcrColorimetry,
    y: u8,
    cb: u8,
    cr: u8,
) -> [u8; 3] {
    let cb_off = (cb as i32) - 128;
    let cr_off = (cr as i32) - 128;
    let (r, g, b) = match colorimetry {
        YcbcrColorimetry::Bt601Full => {
            let yv = y as i32;
            (
                yv + ((1_436 * cr_off + 512) >> 10),
                yv - ((352 * cb_off + 731 * cr_off + 512) >> 10),
                yv + ((1_815 * cb_off + 512) >> 10),
            )
        }
        YcbcrColorimetry::Bt601Limited => {
            let c = (y as i32) - 16;
            let yv = if c > 0 { (c * 1_192 + 512) >> 10 } else { 0 };
            (
                yv + ((1_634 * cr_off + 512) >> 10),
                yv - ((401 * cb_off + 832 * cr_off + 512) >> 10),
                yv + ((2_066 * cb_off + 512) >> 10),
            )
        }
        YcbcrColorimetry::Bt709Full => {
            let yv = y as i32;
            (
                yv + ((1_613 * cr_off + 512) >> 10),
                yv - ((192 * cb_off + 479 * cr_off + 512) >> 10),
                yv + ((1_900 * cb_off + 512) >> 10),
            )
        }
        YcbcrColorimetry::Bt709Limited => {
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

/// Scalar reference for tight 4:2:0 YCbCr -> RGB24 conversion.
#[must_use]
pub fn ycbcr420_to_rgb_scalar(
    colorimetry: YcbcrColorimetry,
    width: usize,
    height: usize,
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
) -> Vec<u8> {
    let cw = width.div_ceil(2);
    let mut rgb = Vec::with_capacity(width.saturating_mul(height).saturating_mul(3));
    for y in 0..height {
        let y_row = y * width;
        let c_row = (y / 2) * cw;
        for x in 0..width {
            let c_idx = c_row + (x / 2);
            let px = ycbcr_to_rgb_scalar_pixel(colorimetry, luma[y_row + x], cb[c_idx], cr[c_idx]);
            rgb.extend_from_slice(&px);
        }
    }
    rgb
}

/// Safe `core::simd` 8-pixel-wide BT.601 / BT.709 (limited & full) YCbCr 4:2:0 -> RGB24 kernel.
///
/// Exact `0-LSB` parity with [`ycbcr420_to_rgb_scalar`] across every colorimetry mode.
#[must_use]
pub fn ycbcr420_to_rgb_simd(
    colorimetry: YcbcrColorimetry,
    width: usize,
    height: usize,
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
) -> Vec<u8> {
    let cw = width.div_ceil(2);
    let mut rgb = Vec::with_capacity(width.saturating_mul(height).saturating_mul(3));
    let (limited, c_rv, c_gu, c_gv, c_bu) = match colorimetry {
        YcbcrColorimetry::Bt601Full => (false, 1_436, 352, 731, 1_815),
        YcbcrColorimetry::Bt601Limited => (true, 1_634, 401, 832, 2_066),
        YcbcrColorimetry::Bt709Full => (false, 1_613, 192, 479, 1_900),
        YcbcrColorimetry::Bt709Limited => (true, 1_836, 218, 546, 2_163),
    };
    let v128 = Simd::<i32, 8>::splat(128);
    let v16 = Simd::<i32, 8>::splat(16);
    let v1192 = Simd::<i32, 8>::splat(1_192);
    let v512 = Simd::<i32, 8>::splat(512);
    let v10 = Simd::<i32, 8>::splat(10);
    let v0 = Simd::<i32, 8>::splat(0);
    let v255 = Simd::<i32, 8>::splat(255);
    let v_rv = Simd::<i32, 8>::splat(c_rv);
    let v_gu = Simd::<i32, 8>::splat(c_gu);
    let v_gv = Simd::<i32, 8>::splat(c_gv);
    let v_bu = Simd::<i32, 8>::splat(c_bu);

    for y in 0..height {
        let y_row = y * width;
        let c_row = (y / 2) * cw;
        let mut x = 0usize;
        while x + 8 <= width {
            let y_arr = [
                i32::from(luma[y_row + x]),
                i32::from(luma[y_row + x + 1]),
                i32::from(luma[y_row + x + 2]),
                i32::from(luma[y_row + x + 3]),
                i32::from(luma[y_row + x + 4]),
                i32::from(luma[y_row + x + 5]),
                i32::from(luma[y_row + x + 6]),
                i32::from(luma[y_row + x + 7]),
            ];
            let cx = x / 2;
            let cb_arr = [
                i32::from(cb[c_row + cx]),
                i32::from(cb[c_row + cx]),
                i32::from(cb[c_row + cx + 1]),
                i32::from(cb[c_row + cx + 1]),
                i32::from(cb[c_row + cx + 2]),
                i32::from(cb[c_row + cx + 2]),
                i32::from(cb[c_row + cx + 3]),
                i32::from(cb[c_row + cx + 3]),
            ];
            let cr_arr = [
                i32::from(cr[c_row + cx]),
                i32::from(cr[c_row + cx]),
                i32::from(cr[c_row + cx + 1]),
                i32::from(cr[c_row + cx + 1]),
                i32::from(cr[c_row + cx + 2]),
                i32::from(cr[c_row + cx + 2]),
                i32::from(cr[c_row + cx + 3]),
                i32::from(cr[c_row + cx + 3]),
            ];
            let y_raw = Simd::<i32, 8>::from_array(y_arr);
            let yv = if limited {
                let c = (y_raw - v16).simd_max(v0);
                (c * v1192 + v512) >> v10
            } else {
                y_raw
            };
            let cb_off = Simd::<i32, 8>::from_array(cb_arr) - v128;
            let cr_off = Simd::<i32, 8>::from_array(cr_arr) - v128;
            let r = (yv + ((v_rv * cr_off + v512) >> v10))
                .simd_clamp(v0, v255)
                .to_array();
            let g = (yv - ((v_gu * cb_off + v_gv * cr_off + v512) >> v10))
                .simd_clamp(v0, v255)
                .to_array();
            let b = (yv + ((v_bu * cb_off + v512) >> v10))
                .simd_clamp(v0, v255)
                .to_array();
            for lane in 0..8 {
                rgb.push(r[lane] as u8);
                rgb.push(g[lane] as u8);
                rgb.push(b[lane] as u8);
            }
            x += 8;
        }
        while x < width {
            let c_idx = c_row + (x / 2);
            let px = ycbcr_to_rgb_scalar_pixel(colorimetry, luma[y_row + x], cb[c_idx], cr[c_idx]);
            rgb.extend_from_slice(&px);
            x += 1;
        }
    }
    rgb
}

/// Parity-checked YCbCr 4:2:0 -> RGB24 conversion with automatic scalar fallback.
#[must_use]
pub fn ycbcr420_to_rgb_checked(
    colorimetry: YcbcrColorimetry,
    width: usize,
    height: usize,
    luma: &[u8],
    cb: &[u8],
    cr: &[u8],
    inject_fault_xor: u8,
) -> (Vec<u8>, CheckedSimdOutcome) {
    let mut simd = ycbcr420_to_rgb_simd(colorimetry, width, height, luma, cb, cr);
    if inject_fault_xor != 0 && !simd.is_empty() {
        simd[0] ^= inject_fault_xor;
    }
    let scalar = ycbcr420_to_rgb_scalar(colorimetry, width, height, luma, cb, cr);
    let mut max_diff = 0i64;
    for (&a, &b) in simd.iter().zip(&scalar) {
        let diff = (i64::from(a) - i64::from(b)).abs();
        if diff > max_diff {
            max_diff = diff;
        }
    }
    if max_diff == 0 {
        (
            simd,
            CheckedSimdOutcome {
                simd_executed: true,
                fell_back_to_scalar: false,
                max_abs_diff: 0,
            },
        )
    } else {
        (
            scalar,
            CheckedSimdOutcome {
                simd_executed: true,
                fell_back_to_scalar: true,
                max_abs_diff: max_diff,
            },
        )
    }
}
