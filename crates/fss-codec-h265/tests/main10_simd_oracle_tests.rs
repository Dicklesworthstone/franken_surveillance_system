#![forbid(unsafe_code)]
//! H.265 Main10 (10-bit 4:2:0) & safe `core::simd` bit-exact FFmpeg lab-oracle
//! differential conformance and hostile-input budget suite (`RC-23` / `RC-T16`).

use std::error::Error;

use fss_codec_h265::engine::{
    BoundedH265Engine, H265_PIXEL_FORMAT_10BIT, H265_SCALAR_DECODER_GENERATION_V3_MAIN10,
};
use fss_codec_h265::{DecodeError, Decoder, DecoderLimits, Picture, UnsupportedFeature};
use fss_core::media_kernel::{DecodeGenerationLease, H265_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, Generation};

type TestResult = Result<(), Box<dyn Error>>;

struct OracleFrame {
    bytes: usize,
    sha256: String,
}

fn parse_oracle(text: &str) -> Result<Vec<OracleFrame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    for (index, line) in text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .enumerate()
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3, "oracle line {line:?}");
        assert_eq!(fields[0].parse::<usize>()?, index, "oracle frame order");
        frames.push(OracleFrame {
            bytes: fields[1].parse()?,
            sha256: fields[2].to_owned(),
        });
    }
    Ok(frames)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

fn decode_main10_stream(stream: &[u8]) -> Result<Vec<Picture>, Box<dyn Error>> {
    let mut decoder = Decoder::new_main10(DecoderLimits::default())?;
    let mut pictures = decoder.decode_annex_b(stream)?;
    pictures.extend(decoder.finish()?);
    assert!(
        decoder.used_main10_generation(),
        "Main10 stream must pin v3-main10 generation"
    );
    Ok(pictures)
}

fn assert_matches_10le_oracle(name: &str, stream: &[u8], oracle_text: &str) -> TestResult {
    let expected = parse_oracle(oracle_text)?;
    let pictures = decode_main10_stream(stream)?;
    assert_eq!(
        pictures.len(),
        expected.len(),
        "{name}: frame count mismatch"
    );
    for (idx, (pic, oracle)) in pictures.iter().zip(&expected).enumerate() {
        assert_eq!(pic.bit_depth(), 10, "{name} frame {idx}: expected 10-bit");
        let raw_10le = pic
            .to_i420_10le()
            .ok_or("missing 10-bit planes on Main10 picture")?;
        assert_eq!(
            raw_10le.len(),
            oracle.bytes,
            "{name} frame {idx}: byte length mismatch"
        );
        let got = hex(ContentDigest::sha256(&raw_10le).bytes().as_slice());
        assert_eq!(
            got, oracle.sha256,
            "{name} frame {idx}: 10-bit yuv420p10le SHA-256 differs from FFmpeg lab oracle"
        );

        // Verify deterministic rounded 8-bit view for downstream ML consumers.
        let y10 = pic.luma_10bit().ok_or("missing luma_10bit")?;
        assert_eq!(y10.len(), pic.luma().len());
        for (&s10, &s8) in y10.iter().zip(pic.luma()) {
            assert!(
                s10 <= 1023,
                "{name} frame {idx}: sample out of 10-bit range"
            );
            assert_eq!(s8, ((s10 + 2) >> 2).min(255) as u8);
        }
    }
    Ok(())
}

#[test]
fn main10_existing_fixture_matches_ffmpeg_oracle_while_v2_keeps_refusing() -> TestResult {
    let stream = include_bytes!("fixtures/decode/unsupported_main10.h265");
    // Immutable v2 (8-bit Main) decoder MUST still refuse Main10 explicitly.
    let mut legacy = Decoder::new(DecoderLimits::default())?;
    let err = legacy
        .decode_annex_b(stream)
        .expect_err("v2 Main decoder must keep refusing Main10");
    assert!(matches!(
        err,
        DecodeError::Unsupported(UnsupportedFeature::Profile | UnsupportedFeature::SampleFormat)
    ));

    // Main10 v3 decoder MUST decode bit-identically to FFmpeg yuv420p10le.
    assert_matches_10le_oracle(
        "unsupported_main10",
        stream,
        "0 12288 f2126645f8031aad81da1f0ba0e8020a1224853f5ff37f8468cf244a06164f1e\n",
    )
}

#[test]
fn main10_ipb_sao_deblock_matches_ffmpeg_oracle() -> TestResult {
    assert_matches_10le_oracle(
        "main10_ipb_sao_deblock",
        include_bytes!("fixtures/decode/main10_ipb_sao_deblock.h265"),
        include_str!("fixtures/decode/main10_ipb_sao_deblock.sha256"),
    )
}

#[test]
fn main10_crop_weighted_tskip_matches_ffmpeg_oracle() -> TestResult {
    assert_matches_10le_oracle(
        "main10_crop_weighted",
        include_bytes!("fixtures/decode/main10_crop_weighted.h265"),
        include_str!("fixtures/decode/main10_crop_weighted.sha256"),
    )
}

#[test]
fn main10_lossless_transquant_bypass_matches_ffmpeg_oracle() -> TestResult {
    assert_matches_10le_oracle(
        "main10_lossless_filters",
        include_bytes!("fixtures/decode/main10_lossless_filters.h265"),
        include_str!("fixtures/decode/main10_lossless_filters.sha256"),
    )
}

#[test]
fn bounded_engine_main10_pins_v3_generation_and_10bit_lineage() -> TestResult {
    let stream = include_bytes!("fixtures/decode/main10_ipb_sao_deblock.h265");
    let source_digest = ContentDigest::sha256(stream);
    let lease = DecodeGenerationLease {
        kernel: MediaKernelId::H265,
        contract_digest: H265_CONTRACT.digest(),
        stream_id: 1010,
        leased_generation: Generation::from_u64(1),
        max_units: 64,
        max_work_units: 2_000_000,
        max_output_pictures: 16,
    };
    let mut engine = BoundedH265Engine::new_main10(true, DecoderLimits::default(), lease)?;
    let outcome = engine.decode_annex_b_bounded(
        true,
        stream,
        source_digest,
        || Generation::from_u64(1),
        || false,
    );
    assert!(
        outcome.stopped_by.is_none(),
        "unexpected stop: {:?}",
        outcome.stopped_by
    );
    let (mut flushed, receipt) = engine.finish(true, || Generation::from_u64(1), || false)?;
    let mut all = outcome.pictures;
    all.append(&mut flushed);
    assert_eq!(all.len(), 8);
    assert_eq!(
        receipt.decoder_generation,
        H265_SCALAR_DECODER_GENERATION_V3_MAIN10
    );
    for leased in &all {
        assert!(!leased.may_claim_source_evidence());
        assert_eq!(
            leased.lineage().decoder_generation,
            H265_SCALAR_DECODER_GENERATION_V3_MAIN10
        );
        assert_eq!(leased.lineage().pixel_format, H265_PIXEL_FORMAT_10BIT);
        assert_eq!(leased.picture().bit_depth(), 10);
    }
    Ok(())
}

#[test]
fn malformed_and_fuzzed_main10_nals_fail_closed_under_budget() -> TestResult {
    let valid = include_bytes!("fixtures/decode/main10_ipb_sao_deblock.h265");
    // Deterministic pseudo-random mutations & truncations under tight budget: 0 panics, 0 OOM.
    let mut state = 0x51A0_10B1_CAFE_BEEFu64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let tight = DecoderLimits {
        max_width: 256,
        max_height: 256,
        max_luma_samples: 256 * 256,
        max_nal_bytes: 16 * 1024,
        max_pictures: 8,
        ..DecoderLimits::default()
    };
    for trial in 0..64usize {
        let mut mutated = valid.to_vec();
        let flips = 1 + (next_u64() as usize % 6);
        for _ in 0..flips {
            let pos = (next_u64() as usize) % mutated.len();
            mutated[pos] ^= (1u8 << ((next_u64() % 8) as u8)).max(1);
        }
        if trial % 3 == 0 {
            let trunc = 4 + (next_u64() as usize % mutated.len().saturating_sub(4));
            mutated.truncate(trunc);
        }
        let mut dec = Decoder::new_main10(tight)?;
        let _ = dec.decode_annex_b(&mutated);
        let _ = dec.finish();
    }
    // Over-budget NAL MUST fail closed with DecodeError::Limit.
    let mut dec = Decoder::new_main10(DecoderLimits {
        max_nal_bytes: 32,
        ..tight
    })?;
    let err = dec
        .decode_annex_b(valid)
        .expect_err("over-budget Main10 NAL must fail closed");
    assert_eq!(err, DecodeError::Limit);
    Ok(())
}

#[test]
fn simd_kernels_match_scalar_zero_lsb_and_fallback_automatically_on_fault() -> TestResult {
    use fss_codec_h265::simd_kernels::{
        YcbcrColorimetry, deblock_luma_weak_4lines_simd, interpolate_horiz_row_simd,
        interpolate_vert_row_simd, inverse_1d_checked, inverse_1d_scalar, inverse_1d_simd,
        ycbcr420_to_rgb_checked, ycbcr420_to_rgb_scalar, ycbcr420_to_rgb_simd,
    };

    // 1. H.265 1-D inverse transform (4, 8, 16, 32 DCT + 4x4 DST) 0-LSB parity & auto-fallback
    let matrix = {
        // Deterministic ITU-T H.265 transform matrix check via exact cos64 table values
        let mut m = [[0i32; 32]; 32];
        const COS64: [i32; 33] = [
            0, 90, 90, 90, 89, 88, 87, 85, 83, 82, 80, 78, 75, 73, 70, 67, 64, 61, 57, 54, 50, 46,
            43, 38, 36, 31, 25, 22, 18, 13, 9, 4, 0,
        ];
        for (row, line) in m.iter_mut().enumerate() {
            for (col, val) in line.iter_mut().enumerate() {
                if row == 0 {
                    *val = 64;
                } else {
                    let mut idx = ((2 * col + 1) * row) % 128;
                    if idx > 64 {
                        idx = 128 - idx;
                    }
                    *val = if idx > 32 {
                        -COS64[64 - idx]
                    } else {
                        COS64[idx]
                    };
                }
            }
        }
        m
    };
    let mut rng = 0xDEAD_BEEF_1234_5678u64;
    let mut next_i32 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng as i32) % 4096
    };
    for &(n, dst) in &[(4, true), (4, false), (8, false), (16, false), (32, false)] {
        let input: Vec<i32> = (0..n).map(|_| next_i32()).collect();
        let mut simd_out = [0i32; 32];
        let mut scalar_out = [0i32; 32];
        let mut checked_out = [0i32; 32];
        inverse_1d_simd(&input, &mut simd_out, n, &matrix, dst);
        inverse_1d_scalar(&input, &mut scalar_out, n, &matrix, dst);
        assert_eq!(
            simd_out[..n],
            scalar_out[..n],
            "0-LSB mismatch for n={n} dst={dst}"
        );

        let clean = inverse_1d_checked(&input, &mut checked_out, n, &matrix, dst, 0);
        assert!(clean.simd_executed && !clean.fell_back_to_scalar && clean.max_abs_diff == 0);
        assert_eq!(checked_out[..n], scalar_out[..n]);

        // Inject synthetic 1-LSB SIMD drift -> MUST fall back automatically to scalar!
        let fault = inverse_1d_checked(&input, &mut checked_out, n, &matrix, dst, 1);
        assert!(fault.simd_executed && fault.fell_back_to_scalar && fault.max_abs_diff == 1);
        assert_eq!(checked_out[..n], scalar_out[..n]);
    }

    // 2. Horizontal & vertical 8-tap luma and 4-tap chroma SIMD FIR vs scalar (both 8-bit & 10-bit shifts)
    let luma_coeffs = [-1, 4, -10, 58, 17, -5, 1, 0];
    let row: Vec<i32> = (0..40).map(|i| (i * 23 + 7) % 1024).collect();
    for shift in [0u32, 2u32] {
        let mut simd_row = vec![0i32; 19];
        interpolate_horiz_row_simd(&row, &luma_coeffs, shift, &mut simd_row);
        for (i, &got) in simd_row.iter().enumerate() {
            let want: i32 = luma_coeffs
                .iter()
                .enumerate()
                .map(|(t, &c)| c * row[i + t])
                .sum::<i32>()
                >> shift;
            assert_eq!(got, want, "horiz FIR mismatch at i={i} shift={shift}");
        }
    }
    let grid: Vec<i32> = (0..16 * 20).map(|i| (i * 37) % 1024).collect();
    let mut simd_v = vec![0i32; 13];
    interpolate_vert_row_simd(&grid, 20, 2, 3, &luma_coeffs, 6, &mut simd_v);
    for (i, &got) in simd_v.iter().enumerate() {
        let want: i32 = luma_coeffs
            .iter()
            .enumerate()
            .map(|(t, &c)| c * grid[(2 + t) * 20 + 3 + i])
            .sum::<i32>()
            >> 6;
        assert_eq!(got, want, "vert FIR mismatch at i={i}");
    }

    // 3. 4-line luma weak deblocking SIMD vs scalar on 10-bit dynamic range
    let p0 = [500, 120, 900, 10];
    let p1 = [495, 125, 880, 15];
    let p2 = [490, 130, 860, 20];
    let q0 = [512, 130, 600, 12];
    let q1 = [516, 128, 580, 14];
    let q2 = [520, 126, 560, 16];
    let tc = 12;
    let max_sample = 1023;
    let (sp0, sp1, sq0, sq1) =
        deblock_luma_weak_4lines_simd(p0, p1, p2, q0, q1, q2, tc, max_sample);
    for i in 0..4 {
        let raw_delta = (9 * (q0[i] - p0[i]) - 3 * (q1[i] - p1[i]) + 8) >> 4;
        if raw_delta.abs() >= tc * 10 {
            assert_eq!(
                (sp0[i], sp1[i], sq0[i], sq1[i]),
                (p0[i], p1[i], q0[i], q1[i])
            );
        } else {
            let d = raw_delta.clamp(-tc, tc);
            let wp0 = (p0[i] + d).clamp(0, max_sample);
            let wq0 = (q0[i] - d).clamp(0, max_sample);
            let dp = ((((p2[i] + p0[i] + 1) >> 1) - p1[i] + d) >> 1).clamp(-(tc >> 1), tc >> 1);
            let dq = ((((q2[i] + q0[i] + 1) >> 1) - q1[i] - d) >> 1).clamp(-(tc >> 1), tc >> 1);
            assert_eq!(sp0[i], wp0);
            assert_eq!(sq0[i], wq0);
            assert_eq!(sp1[i], (p1[i] + dp).clamp(0, max_sample));
            assert_eq!(sq1[i], (q1[i] + dq).clamp(0, max_sample));
        }
    }

    // 4. BT.601 & BT.709 (limited & full) YCbCr 4:2:0 -> RGB24 SIMD 0-LSB parity & auto-fallback
    let (w, h) = (35usize, 18usize); // non-multiple-of-8 width tests both SIMD lanes & scalar tail!
    let cw = w.div_ceil(2);
    let ch = h.div_ceil(2);
    let luma: Vec<u8> = (0..w * h).map(|i| ((i * 73 + 11) % 256) as u8).collect();
    let cb: Vec<u8> = (0..cw * ch).map(|i| ((i * 41 + 90) % 256) as u8).collect();
    let cr: Vec<u8> = (0..cw * ch).map(|i| ((i * 59 + 140) % 256) as u8).collect();
    for spec in [
        YcbcrColorimetry::Bt601Limited,
        YcbcrColorimetry::Bt601Full,
        YcbcrColorimetry::Bt709Limited,
        YcbcrColorimetry::Bt709Full,
    ] {
        let simd_rgb = ycbcr420_to_rgb_simd(spec, w, h, &luma, &cb, &cr);
        let scalar_rgb = ycbcr420_to_rgb_scalar(spec, w, h, &luma, &cb, &cr);
        assert_eq!(
            simd_rgb, scalar_rgb,
            "0-LSB YCbCr->RGB mismatch for {spec:?}"
        );

        let (checked_rgb, clean) = ycbcr420_to_rgb_checked(spec, w, h, &luma, &cb, &cr, 0);
        assert!(clean.simd_executed && !clean.fell_back_to_scalar && clean.max_abs_diff == 0);
        assert_eq!(checked_rgb, scalar_rgb);

        let (recovered_rgb, fault) = ycbcr420_to_rgb_checked(spec, w, h, &luma, &cb, &cr, 0x01);
        assert!(fault.simd_executed && fault.fell_back_to_scalar && fault.max_abs_diff == 1);
        assert_eq!(recovered_rgb, scalar_rgb);
    }
    Ok(())
}
