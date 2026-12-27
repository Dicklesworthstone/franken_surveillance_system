#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Safe portable `core::simd` H.264 inverse-transform and luma interpolation kernels (`RC-23`).
//!
//! Strictly `#![forbid(unsafe_code)]`, exact `0-LSB` parity with the ITU-T H.264 scalar
//! reference transforms, plus parity-checked wrappers with automatic scalar fallback.

use std::simd::Simd;

/// Parity outcome for checked H.264 SIMD kernels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H264SimdCheckOutcome {
    /// Whether the SIMD path executed.
    pub simd_executed: bool,
    /// Whether a parity discrepancy triggered automatic scalar fallback.
    pub fell_back_to_scalar: bool,
    /// Maximum absolute LSB delta observed before any fallback (`0` on exact parity).
    pub max_abs_diff: i64,
}

/// Safe `core::simd` 4-lane parallel H.264 4x4 inverse integer transform (clause 8.5.12.2).
///
/// Exact `0-LSB` match against [`crate::transform::inverse_transform_4x4_scalar`].
#[must_use]
pub fn inverse_transform_4x4_simd(d: &[i32; 16]) -> [i32; 16] {
    // Load columns as 4-lane SIMD vectors so all 4 rows run the horizontal butterfly in parallel.
    let d0 = Simd::<i32, 4>::from_array([d[0], d[4], d[8], d[12]]);
    let d1 = Simd::<i32, 4>::from_array([d[1], d[5], d[9], d[13]]);
    let d2 = Simd::<i32, 4>::from_array([d[2], d[6], d[10], d[14]]);
    let d3 = Simd::<i32, 4>::from_array([d[3], d[7], d[11], d[15]]);
    let one = Simd::<i32, 4>::splat(1);

    let e0 = d0 + d2;
    let e1 = d0 - d2;
    let e2 = (d1 >> one) - d3;
    let e3 = d1 + (d3 >> one);

    let h0 = (e0 + e3).to_array();
    let h1 = (e1 + e2).to_array();
    let h2 = (e1 - e2).to_array();
    let h3 = (e0 - e3).to_array();

    // Transpose into rows so all 4 columns run the vertical butterfly in parallel.
    let f0 = Simd::<i32, 4>::from_array([h0[0], h1[0], h2[0], h3[0]]);
    let f1 = Simd::<i32, 4>::from_array([h0[1], h1[1], h2[1], h3[1]]);
    let f2 = Simd::<i32, 4>::from_array([h0[2], h1[2], h2[2], h3[2]]);
    let f3 = Simd::<i32, 4>::from_array([h0[3], h1[3], h2[3], h3[3]]);

    let g0 = f0 + f2;
    let g1 = f0 - f2;
    let g2 = (f1 >> one) - f3;
    let g3 = f1 + (f3 >> one);

    let bias = Simd::<i32, 4>::splat(32);
    let shift = Simd::<i32, 4>::splat(6);
    let r0 = ((g0 + g3 + bias) >> shift).to_array();
    let r1 = ((g1 + g2 + bias) >> shift).to_array();
    let r2 = ((g1 - g2 + bias) >> shift).to_array();
    let r3 = ((g0 - g3 + bias) >> shift).to_array();

    [
        r0[0], r0[1], r0[2], r0[3], r1[0], r1[1], r1[2], r1[3], r2[0], r2[1], r2[2], r2[3], r3[0],
        r3[1], r3[2], r3[3],
    ]
}

#[inline]
fn idct8_1d_simd8(x: [Simd<i32, 8>; 8]) -> [Simd<i32, 8>; 8] {
    let s1 = Simd::<i32, 8>::splat(1);
    let s2 = Simd::<i32, 8>::splat(2);
    let a0 = x[0] + x[4];
    let a4 = x[0] - x[4];
    let a2 = (x[2] >> s1) - x[6];
    let a6 = x[2] + (x[6] >> s1);
    let b0 = a0 + a6;
    let b2 = a4 + a2;
    let b4 = a4 - a2;
    let b6 = a0 - a6;
    let a1 = -x[3] + x[5] - x[7] - (x[7] >> s1);
    let a3 = x[1] + x[7] - x[3] - (x[3] >> s1);
    let a5 = -x[1] + x[7] + x[5] + (x[5] >> s1);
    let a7 = x[3] + x[5] + x[1] + (x[1] >> s1);
    let b1 = a1 + (a7 >> s2);
    let b7 = a7 - (a1 >> s2);
    let b3 = a3 + (a5 >> s2);
    let b5 = (a3 >> s2) - a5;
    [
        b0 + b7,
        b2 + b5,
        b4 + b3,
        b6 + b1,
        b6 - b1,
        b4 - b3,
        b2 - b5,
        b0 - b7,
    ]
}

/// Safe `core::simd` 8-lane parallel H.264 8x8 inverse integer transform (clause 8.5.13.2).
///
/// Exact `0-LSB` match against [`crate::transform::inverse_transform_8x8_scalar`].
#[must_use]
pub fn inverse_transform_8x8_simd(d: &[i32; 64]) -> [i32; 64] {
    // Load columns so all 8 rows transform horizontally in parallel.
    let cols: [Simd<i32, 8>; 8] =
        std::array::from_fn(|j| Simd::<i32, 8>::from_array(std::array::from_fn(|i| d[i * 8 + j])));
    let h_cols = idct8_1d_simd8(cols);
    let h_arrays: [[i32; 8]; 8] = std::array::from_fn(|j| h_cols[j].to_array());

    // Transpose into rows so all 8 columns transform vertically in parallel.
    let rows: [Simd<i32, 8>; 8] = std::array::from_fn(|i| {
        Simd::<i32, 8>::from_array(std::array::from_fn(|j| h_arrays[j][i]))
    });
    let v_rows = idct8_1d_simd8(rows);

    let bias = Simd::<i32, 8>::splat(32);
    let shift = Simd::<i32, 8>::splat(6);
    let mut out = [0i32; 64];
    for (i, row_vec) in v_rows.iter().enumerate() {
        let scaled = (*row_vec + bias) >> shift;
        scaled.copy_to_slice(&mut out[i * 8..i * 8 + 8]);
    }
    out
}

/// Safe `core::simd` 8-wide H.264 6-tap half-pel luma FIR filter (`[1, -5, 20, 20, -5, 1]`).
pub fn luma_6tap_horiz_simd(src: &[i32], out: &mut [i32]) {
    let w = out.len();
    let v5 = Simd::<i32, 8>::splat(5);
    let v20 = Simd::<i32, 8>::splat(20);
    let mut i = 0usize;
    while i + 8 <= w {
        let s0 = Simd::<i32, 8>::from_slice(&src[i..i + 8]);
        let s1 = Simd::<i32, 8>::from_slice(&src[i + 1..i + 9]);
        let s2 = Simd::<i32, 8>::from_slice(&src[i + 2..i + 10]);
        let s3 = Simd::<i32, 8>::from_slice(&src[i + 3..i + 11]);
        let s4 = Simd::<i32, 8>::from_slice(&src[i + 4..i + 12]);
        let s5 = Simd::<i32, 8>::from_slice(&src[i + 5..i + 13]);
        let res = s0 - v5 * s1 + v20 * s2 + v20 * s3 - v5 * s4 + s5;
        res.copy_to_slice(&mut out[i..i + 8]);
        i += 8;
    }
    while i < w {
        out[i] = src[i] - 5 * src[i + 1] + 20 * src[i + 2] + 20 * src[i + 3] - 5 * src[i + 4]
            + src[i + 5];
        i += 1;
    }
}

/// Parity-checked 8x8 inverse transform with automatic scalar fallback.
#[must_use]
pub fn inverse_transform_8x8_checked(
    d: &[i32; 64],
    inject_fault_delta: i32,
) -> ([i32; 64], H264SimdCheckOutcome) {
    let mut simd = inverse_transform_8x8_simd(d);
    if inject_fault_delta != 0 {
        simd[0] = simd[0].wrapping_add(inject_fault_delta);
    }
    let scalar = crate::transform::inverse_transform_8x8_scalar(d);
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
            H264SimdCheckOutcome {
                simd_executed: true,
                fell_back_to_scalar: false,
                max_abs_diff: 0,
            },
        )
    } else {
        (
            scalar,
            H264SimdCheckOutcome {
                simd_executed: true,
                fell_back_to_scalar: true,
                max_abs_diff: max_diff,
            },
        )
    }
}

/// Parity-checked 4x4 inverse transform with automatic scalar fallback.
#[must_use]
pub fn inverse_transform_4x4_checked(
    d: &[i32; 16],
    inject_fault_delta: i32,
) -> ([i32; 16], H264SimdCheckOutcome) {
    let mut simd = inverse_transform_4x4_simd(d);
    if inject_fault_delta != 0 {
        simd[0] = simd[0].wrapping_add(inject_fault_delta);
    }
    let scalar = crate::transform::inverse_transform_4x4_scalar(d);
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
            H264SimdCheckOutcome {
                simd_executed: true,
                fell_back_to_scalar: false,
                max_abs_diff: 0,
            },
        )
    } else {
        (
            scalar,
            H264SimdCheckOutcome {
                simd_executed: true,
                fell_back_to_scalar: true,
                max_abs_diff: max_diff,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_simd_transforms_and_6tap_match_scalar_zero_lsb_and_fallback() {
        let mut rng = 0xCAFE_BABE_2640_1234u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng as i32) % 2048
        };
        for _ in 0..32 {
            let block4: [i32; 16] = std::array::from_fn(|_| next());
            let (out4, clean4) = inverse_transform_4x4_checked(&block4, 0);
            assert!(
                clean4.simd_executed && !clean4.fell_back_to_scalar && clean4.max_abs_diff == 0
            );
            assert_eq!(
                out4,
                crate::transform::inverse_transform_4x4_scalar(&block4)
            );

            let (rec4, fault4) = inverse_transform_4x4_checked(&block4, 1);
            assert!(fault4.simd_executed && fault4.fell_back_to_scalar && fault4.max_abs_diff == 1);
            assert_eq!(rec4, out4);

            let block8: [i32; 64] = std::array::from_fn(|_| next());
            let (out8, clean8) = inverse_transform_8x8_checked(&block8, 0);
            assert!(
                clean8.simd_executed && !clean8.fell_back_to_scalar && clean8.max_abs_diff == 0
            );
            assert_eq!(
                out8,
                crate::transform::inverse_transform_8x8_scalar(&block8)
            );

            let (rec8, fault8) = inverse_transform_8x8_checked(&block8, -2);
            assert!(fault8.simd_executed && fault8.fell_back_to_scalar && fault8.max_abs_diff == 2);
            assert_eq!(rec8, out8);
        }

        let src: Vec<i32> = (0..40).map(|i| (i * 19 + 5) % 256).collect();
        let mut out = vec![0i32; 21];
        luma_6tap_horiz_simd(&src, &mut out);
        for (i, &got) in out.iter().enumerate() {
            let want = src[i] - 5 * src[i + 1] + 20 * src[i + 2] + 20 * src[i + 3] - 5 * src[i + 4]
                + src[i + 5];
            assert_eq!(got, want);
        }
    }
}
