#![forbid(unsafe_code)]
//! Integration and contract tests for safe baseline JPEG decoding into [`fss_tensor::Tensor`].
//!
//! Verifies:
//! - Hand-built minimal byte vectors: rejection of non-JPEG streams, truncated headers,
//!   and unsupported features (progressive SOF2, extended 12-bit sequential, lossless SOF3,
//!   arithmetic coding, 16-bit DQT, 4-component CMYK, Adobe transforms).
//! - Limits validation before allocation (width, height, total pixels, storage bytes,
//!   Huffman symbols, restart intervals).
//! - Truncation detection in entropy stream with no partial image returned.
//! - Grayscale reference acceptance on `brown_luma_96x96` with PSNR >= 30.0 dB and
//!   exact luma-to-tensor equivalence.
//! - Independent fidelity: every grey fixture's max error vs source is bounded by the committed
//!   fixture manifest's independent `encoder_max_error` (quality 100 included), and 4:2:0 chroma
//!   row replication is checked against the source pixels of a stripe pattern.
//! - Adobe APP14 transform 0 on 3 components refused; the 0xFF marker prefix is required while
//!   0xFF fill bytes stay legal; a tiny header claiming a huge image is refused before the planes
//!   are allocated.
//! - Full-color Yuv444, Yuv420, and Yuv422 decode to RGB `[H, W, 3]` with PSNR >= 30.0 dB.
//! - DRI / restart marker resync and bounds enforcement.
//! - Cooperative cancellation via [`ReplayCx`] per MCU row.
//! - Hostile / corrupted input fuzzing: zero crashes, typed errors only.

use std::error::Error;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::Instant;

mod caplog_support;
use caplog_support::Record;

use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
use fss_reference::media_fixture::jpeg::{
    GeneratedJpegFixture, JpegConfig, Subsampling, brown_luma_96x96, build_jpeg_manifest_json,
    compute_psnr, encode_jpeg, generate_all_jpeg_fixtures, generate_colorbars_rgb,
    generate_gradient_rgb, source_pixels,
};
use fss_reference::{
    ADP_REPLAY_ROW_ID, JPEG_DECODER_GENERATION, JpegDecodeError, JpegDecodeLimits, JpegSubsampling,
    ReplayCx, decode_baseline_jpeg,
};

fn test_cx() -> Result<ReplayCx, Box<dyn Error>> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:jpeg-contract-{id}"),
        operation_id: OperationId::parse(format!("operation:jpeg-contract-{id}"))?,
        principal: format!("operator:jpeg-contract-{id}"),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_string()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_string(),
        retention_scope: "retention:ephemeral".to_string(),
        anchor_universe: ContentDigest::sha256(b"test-anchor-universe"),
        generation: 1,
    };
    let root_auth = ContextAuthority::new_root(spec)?;
    let scratch_root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("test-jpeg-cx-{id}"));
    Ok(ReplayCx::from_context_authority(&root_auth, &scratch_root)?)
}

macro_rules! require {
    ($cond:expr, $($arg:tt)+) => {
        if !($cond) {
            return Err(format!($($arg)+).into());
        }
    };
}

fn require_psnr_ge(val: f64, min_val: f64, label: &str) -> Result<(), Box<dyn Error>> {
    if val < min_val || val.is_nan() {
        return Err(format!("{label}: PSNR {val:.2} dB is below required {min_val:.2} dB").into());
    }
    Ok(())
}

fn repo_root() -> Result<PathBuf, Box<dyn Error>> {
    Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .ok_or("failed to locate repo root")?)
}

/// Regenerates the .5 fixtures and proves the committed `fixture_manifest.json` carries exactly
/// their metadata, so `encoder_max_error` below is the committed manifest value. That value is
/// the encoder-side float-IDCT reconstruction error (agreed by the .5 test-side independent
/// decoder), never output of the decoder under test.
fn manifest_checked_fixtures() -> Result<Vec<GeneratedJpegFixture>, Box<dyn Error>> {
    let jpegs = generate_all_jpeg_fixtures()?;
    let manifest_path = repo_root()?.join("tests/fixtures/media/jpeg/fixture_manifest.json");
    let on_disk = fs::read_to_string(&manifest_path)?;
    let regenerated = build_jpeg_manifest_json(&jpegs);
    require!(
        on_disk.trim_end() == regenerated.trim_end(),
        "{} differs from the regenerated manifest",
        manifest_path.display()
    );
    Ok(jpegs)
}

fn max_abs_error(a: &[u8], b: &[u8]) -> Result<u32, Box<dyn Error>> {
    require!(
        a.len() == b.len(),
        "length mismatch: {} vs {}",
        a.len(),
        b.len()
    );
    Ok(a.iter()
        .zip(b)
        .fold(0u32, |m, (x, y)| m.max(u32::from(x.abs_diff(*y)))))
}

fn adobe_app14(transform: u8) -> [u8; 16] {
    [
        0xFF, 0xEE, 0x00, 0x0E, b'A', b'd', b'o', b'b', b'e', 0x00, 0x64, 0x00, 0x00, 0x00, 0x00,
        transform,
    ]
}

fn marker_pos(bytes: &[u8], marker: u8) -> Result<usize, Box<dyn Error>> {
    Ok((0..bytes.len().saturating_sub(1))
        .find(|&i| bytes[i] == 0xFF && bytes[i + 1] == marker)
        .ok_or_else(|| format!("marker 0xFF{marker:02X} not found"))?)
}

#[test]
fn test_invalid_header_rejection() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    // 1. Empty buffer
    let res = decode_baseline_jpeg(&[], limits, &cx);
    let empty_ok = matches!(res, Err(JpegDecodeError::InvalidHeader(_)));

    // 2. Single byte
    let res = decode_baseline_jpeg(&[0xFF], limits, &cx);
    let single_ok = matches!(res, Err(JpegDecodeError::InvalidHeader(_)));

    // 3. Incorrect magic bytes
    let res = decode_baseline_jpeg(&[0x00, 0x11, 0x22, 0x33], limits, &cx);
    let magic_ok = matches!(res, Err(JpegDecodeError::InvalidHeader(_)));

    // 4. SOI followed immediately by EOF
    let res = decode_baseline_jpeg(&[0xFF, 0xD8], limits, &cx);
    let soi_eof_ok = matches!(
        res,
        Err(JpegDecodeError::InvalidSyntax(_)) | Err(JpegDecodeError::Truncated { .. })
    );

    let all_ok = empty_ok && single_ok && magic_ok && soi_eof_ok;
    Record::new("decode_neg_invalid_header")
        .check("empty_invalid_header", true, empty_ok)
        .check("single_invalid_header", true, single_ok)
        .check("magic_invalid_header", true, magic_ok)
        .check("soi_eof_rejected", true, soi_eof_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    require!(empty_ok, "empty buffer must return InvalidHeader");
    require!(single_ok, "single byte must return InvalidHeader");
    require!(magic_ok, "arbitrary magic bytes must return InvalidHeader");
    require!(
        soi_eof_ok,
        "SOI without subsequent segments must return error"
    );

    Ok(())
}

#[test]
fn test_unsupported_processes_refusal() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    // 1. Progressive DCT (SOF2, 0xFFC2)
    let progressive_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC2, // SOF2 marker
        0x00, 0x0B, // Length 11
        0x08, // 8-bit precision
        0x00, 0x10, // Height 16
        0x00, 0x10, // Width 16
        0x01, // 1 component
        0x01, 0x11, 0x00, // Comp 1, 1x1, quant 0
        0xFF, 0xD9, // EOI
    ];
    let res_sof2 = decode_baseline_jpeg(&progressive_bytes, limits, &cx);
    let sof2_ok = matches!(
        res_sof2,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("progressive SOF2")
    );

    // 2. Extended Sequential (SOF1, 0xFFC1)
    let extended_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC1, // SOF1
        0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    let res_sof1 = decode_baseline_jpeg(&extended_bytes, limits, &cx);
    let sof1_ok = matches!(
        res_sof1,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("extended sequential")
    );

    // 3. Lossless (SOF3, 0xFFC3)
    let lossless_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC3, // SOF3
        0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    let res_sof3 = decode_baseline_jpeg(&lossless_bytes, limits, &cx);
    let sof3_ok = matches!(
        res_sof3,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("lossless SOF3")
    );

    // 4. Arithmetic Coding (SOF9, 0xFFC9)
    let arithmetic_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC9, // SOF9
        0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    let res_sof9 = decode_baseline_jpeg(&arithmetic_bytes, limits, &cx);
    let sof9_ok = matches!(
        res_sof9,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("arithmetic coding")
    );

    // 5. 12-bit precision in SOF0
    let twelve_bit_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // Length 11
        0x0C, // 12-bit precision
        0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    let res_12bit = decode_baseline_jpeg(&twelve_bit_bytes, limits, &cx);
    let bit12_ok = matches!(
        res_12bit,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("12-bit")
    );

    // 6. 4-component CMYK
    let cmyk_bytes = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x14, // Length 20 (8 + 3*4)
        0x08, // 8-bit
        0x00, 0x10, 0x00, 0x10, // 16x16
        0x04, // 4 components
        0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0x04, 0x11, 0x01, 0xFF, 0xD9,
    ];
    let res_cmyk = decode_baseline_jpeg(&cmyk_bytes, limits, &cx);
    let cmyk_ok = matches!(
        res_cmyk,
        Err(JpegDecodeError::Unsupported { ref process })
            if process.contains("CMYK") || process.contains("4-component")
    );

    // 7. 16-bit DQT
    let mut dqt_16bit_bytes = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xDB, // DQT
        0x00, 0x43, // Length 67 (2 + 1 + 64)
        0x10, // Precision = 1 (16-bit), table 0
    ];
    dqt_16bit_bytes.resize(71, 0x01);
    dqt_16bit_bytes.extend_from_slice(&[0xFF, 0xD9]);
    let res_dqt16 = decode_baseline_jpeg(&dqt_16bit_bytes, limits, &cx);
    let dqt16_ok = matches!(
        res_dqt16,
        Err(JpegDecodeError::Unsupported { ref process }) if process.contains("16-bit DQT")
    );

    let all_ok = sof2_ok && sof1_ok && sof3_ok && sof9_ok && bit12_ok && cmyk_ok && dqt16_ok;
    Record::new("decode_neg_unsupported_processes")
        .check("sof2_progressive", true, sof2_ok)
        .check("sof1_extended", true, sof1_ok)
        .check("sof3_lossless", true, sof3_ok)
        .check("sof9_arithmetic", true, sof9_ok)
        .check("precision_12bit", true, bit12_ok)
        .check("cmyk_4comp", true, cmyk_ok)
        .check("dqt_16bit", true, dqt16_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    require!(
        sof2_ok,
        "expected Unsupported progressive SOF2, got {res_sof2:?}"
    );
    require!(
        sof1_ok,
        "expected Unsupported extended sequential SOF1, got {res_sof1:?}"
    );
    require!(
        sof3_ok,
        "expected Unsupported lossless SOF3, got {res_sof3:?}"
    );
    require!(
        sof9_ok,
        "expected Unsupported arithmetic coding SOF9, got {res_sof9:?}"
    );
    require!(
        bit12_ok,
        "expected Unsupported 12-bit precision, got {res_12bit:?}"
    );
    require!(
        cmyk_ok,
        "expected Unsupported CMYK 4-component, got {res_cmyk:?}"
    );
    require!(
        dqt16_ok,
        "expected Unsupported 16-bit DQT, got {res_dqt16:?}"
    );

    Ok(())
}

#[test]
fn test_limit_exceeded_before_allocation() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;

    // Create a small valid JPEG to test limit overrides
    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(96, 96, gray_src, &config)?;

    // Header-only stream with SOF0 but no SOS / entropy scan data:
    // Proves that LimitExceeded is raised at SOF0 before any allocation,
    // rather than Truncated at SOS parsing or scan time.
    let header_only_sof = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // length 11 (8 + 3*1 for 1 component)
        0x08, // precision 8
        0x00, 0x60, // height = 96
        0x00, 0x60, // width = 96
        0x01, // 1 component
        0x01, 0x11, 0x00,
    ];

    // 1. max_width limit (must fail before allocation at SOF0, exact message)
    let limits_width = JpegDecodeLimits {
        max_width: 50,
        ..Default::default()
    };
    let res_w = decode_baseline_jpeg(&encoded, limits_width, &cx);
    let res_hdr_w = decode_baseline_jpeg(&header_only_sof, limits_width, &cx);
    let width_ok = matches!(res_w, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "width 96 exceeds max_width 50")
        && matches!(res_hdr_w, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "width 96 exceeds max_width 50");

    // 2. max_height limit (must fail before allocation at SOF0, exact message)
    let limits_height = JpegDecodeLimits {
        max_height: 50,
        ..Default::default()
    };
    let res_h = decode_baseline_jpeg(&encoded, limits_height, &cx);
    let res_hdr_h = decode_baseline_jpeg(&header_only_sof, limits_height, &cx);
    let height_ok = matches!(res_h, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "height 96 exceeds max_height 50")
        && matches!(res_hdr_h, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "height 96 exceeds max_height 50");

    // 3. max_pixels limit (must fail before allocation at SOF0, exact message)
    let limits_pixels = JpegDecodeLimits {
        max_pixels: 5000,
        ..Default::default()
    };
    let res_p = decode_baseline_jpeg(&encoded, limits_pixels, &cx);
    let res_hdr_p = decode_baseline_jpeg(&header_only_sof, limits_pixels, &cx);
    let pixels_ok = matches!(res_p, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "total pixels 9216 exceeds max_pixels 5000")
        && matches!(res_hdr_p, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "total pixels 9216 exceeds max_pixels 5000");

    // 4. max_tensor_bytes limit (must fail before allocation at SOF0, exact message)
    let limits_tensor = JpegDecodeLimits {
        max_tensor_bytes: 5000,
        ..Default::default()
    };
    let res_t = decode_baseline_jpeg(&encoded, limits_tensor, &cx);
    let res_hdr_t = decode_baseline_jpeg(&header_only_sof, limits_tensor, &cx);
    let tensor_ok = matches!(res_t, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "tensor bytes 9216 exceeds max_tensor_bytes 5000")
        && matches!(res_hdr_t, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit == "tensor bytes 9216 exceeds max_tensor_bytes 5000");

    // 5. max_huffman_symbols limit
    let limits_huff = JpegDecodeLimits {
        max_huffman_symbols: 5,
        ..Default::default()
    };
    let res_huff = decode_baseline_jpeg(&encoded, limits_huff, &cx);
    let huff_ok = matches!(
        res_huff,
        Err(JpegDecodeError::LimitExceeded { ref limit }) if limit.contains("Huffman")
    );

    // 6. Test clamping max_tensor_bytes to MAX_STORAGE_BYTES:
    let limits_clamped = JpegDecodeLimits {
        max_tensor_bytes: usize::MAX,
        max_width: 65535,
        max_height: 65535,
        max_pixels: u64::MAX,
        ..Default::default()
    };
    let huge_hdr = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x11, // length 17
        0x08, // 8-bit precision
        0x40, 0x00, // height = 16384
        0x40, 0x00, // width = 16384
        0x03, // 3 components -> 16384*16384*3 = 805,306,368 bytes (> MAX_STORAGE_BYTES 256MB)
        0x01, 0x11, 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00, 0xFF, 0xD9, // EOI
    ];
    let res_huge = decode_baseline_jpeg(&huge_hdr, limits_clamped, &cx);
    let huge_ok = matches!(
        res_huge,
        Err(JpegDecodeError::LimitExceeded { ref limit }) if limit.contains("exceeds max_tensor_bytes")
    );

    let all_ok = width_ok && height_ok && pixels_ok && tensor_ok && huff_ok && huge_ok;
    Record::new("decode_neg_limits")
        .check("max_width", true, width_ok)
        .check("max_height", true, height_ok)
        .check("max_pixels", true, pixels_ok)
        .check("max_tensor_bytes", true, tensor_ok)
        .check("max_huffman_symbols", true, huff_ok)
        .check("clamped_max_storage", true, huge_ok)
        .emit_checked(t0.elapsed().as_millis(), all_ok);

    require!(
        width_ok,
        "max_width limit failed: encoded={res_w:?}, hdr={res_hdr_w:?}"
    );
    require!(
        height_ok,
        "max_height limit failed: encoded={res_h:?}, hdr={res_hdr_h:?}"
    );
    require!(
        pixels_ok,
        "max_pixels limit failed: encoded={res_p:?}, hdr={res_hdr_p:?}"
    );
    require!(
        tensor_ok,
        "max_tensor_bytes limit failed: encoded={res_t:?}, hdr={res_hdr_t:?}"
    );
    require!(huff_ok, "max_huffman_symbols limit failed: {res_huff:?}");
    require!(
        huge_ok,
        "huge dimensions must exceed clamped MAX_STORAGE_BYTES before allocation, got {res_huge:?}"
    );

    Ok(())
}

#[test]
fn test_truncation_detection() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(96, 96, gray_src, &config)?;

    // Truncate stream halfway through
    let cut_point = encoded.len() / 2;
    let truncated_slice = &encoded[..cut_point];

    let halfway_res = decode_baseline_jpeg(truncated_slice, limits, &cx);
    let halfway_truncated_ok = matches!(
        halfway_res,
        Err(JpegDecodeError::Truncated { mcu_row }) if mcu_row < 12
    );

    // Truncation at every 128th byte must return a typed error (never Ok).
    let mut step_cuts_checked = 0usize;
    let mut step_cuts_failed = 0usize;
    for cut in (0..encoded.len()).step_by(128) {
        step_cuts_checked += 1;
        let step_res = decode_baseline_jpeg(&encoded[..cut], limits, &cx);
        let typed_err = matches!(
            step_res,
            Err(JpegDecodeError::InvalidHeader(_)
                | JpegDecodeError::InvalidSyntax(_)
                | JpegDecodeError::Truncated { .. })
        );
        if !typed_err {
            step_cuts_failed += 1;
        }
    }
    let expected_cuts = encoded.len().div_ceil(128);
    let all_cuts_rejected = step_cuts_checked == expected_cuts && step_cuts_failed == 0;
    let all_ok = halfway_truncated_ok && all_cuts_rejected;
    Record::new("decode_neg_truncation_128")
        .check("halfway_truncated_in_bounds", true, halfway_truncated_ok)
        .check("all_128_step_cuts_rejected", true, all_cuts_rejected)
        .check("cuts_checked", expected_cuts, step_cuts_checked)
        .emit_checked(t0.elapsed().as_millis(), all_ok);
    require!(
        halfway_truncated_ok,
        "expected Truncated {{ mcu_row < 12 }}, got {halfway_res:?}"
    );
    require!(
        all_cuts_rejected,
        "{step_cuts_failed} of {step_cuts_checked} 128-byte truncation cuts did not return a typed error"
    );

    Ok(())
}

#[test]
fn test_brown_luma_grayscale_acceptance() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    require!(gray_src.len() == 96 * 96, "brown_luma size mismatch");

    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(96, 96, gray_src, &config)?;

    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;

    // Dimensions and metadata
    require!(decoded.width == 96, "width mismatch: {}", decoded.width);
    require!(decoded.height == 96, "height mismatch: {}", decoded.height);
    require!(
        decoded.components == 1,
        "components mismatch: {}",
        decoded.components
    );
    require!(
        decoded.sampling == JpegSubsampling::Grayscale,
        "sampling should be Grayscale"
    );
    require!(
        decoded.decoder_generation == JPEG_DECODER_GENERATION,
        "decoder_generation mismatch: {}",
        decoded.decoder_generation
    );
    require!(
        !decoded.decoder_generation.contains('@'),
        "decoder_generation must not contain '@'"
    );

    // Tensor checks
    let shape = decoded.tensor.shape();
    require!(
        shape.dims() == [96, 96, 1],
        "tensor shape mismatch: {:?}",
        shape.dims()
    );

    let tensor_bytes = decoded.tensor.to_vec::<u8>()?;
    require!(
        tensor_bytes.len() == 96 * 96,
        "tensor bytes length mismatch: {}",
        tensor_bytes.len()
    );

    // Luma plane equivalence: for grey fixture, luma equals tensor single channel byte for byte
    let luma = decoded.luma();
    require!(
        luma == tensor_bytes.as_slice(),
        "luma() must equal tensor single channel byte-for-byte on grayscale"
    );

    // SHA-256 validation
    let expected_luma_digest = ContentDigest::sha256(luma);
    let mut expected_hex = String::with_capacity(64);
    for b in expected_luma_digest.bytes() {
        use std::fmt::Write;
        let _ = write!(&mut expected_hex, "{b:02x}");
    }
    require!(
        decoded.luma_sha256 == expected_hex,
        "luma_sha256 mismatch: {} vs {}",
        decoded.luma_sha256,
        expected_hex
    );

    // PSNR vs ground truth source: >= 30.0 dB
    let psnr = compute_psnr(gray_src, luma)?;
    require_psnr_ge(psnr, 30.0, "brown_luma_96x96")?;

    // Tensor generation check
    let canonical_digest = decoded.tensor.content_digest()?;
    require!(
        canonical_digest.algorithm().as_str() == "sha256",
        "tensor digest algorithm mismatch"
    );

    Ok(())
}

#[test]
fn test_brown_luma_q100_bounded_error() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let jpegs = manifest_checked_fixtures()?;
    let q100 = jpegs
        .iter()
        .find(|j| j.name == "brown_luma_q100.jpg")
        .ok_or("brown_luma_q100.jpg missing from the fixture set")?;
    require!(
        q100.quality == 100,
        "brown_luma_q100 quality {}",
        q100.quality
    );
    let bound = q100
        .encoder_max_error
        .ok_or("brown_luma_q100 manifest row carries no encoder_max_error")?;
    let min_psnr = q100
        .encoder_psnr
        .ok_or("brown_luma_q100 manifest row carries no encoder_psnr")?
        - Q100_PSNR_MARGIN_DB;

    let src = source_pixels(&q100.name)?;
    require!(
        src.as_slice() == brown_luma_96x96(),
        "brown_luma_q100 source must be brown_luma_96x96"
    );

    let decoded = decode_baseline_jpeg(&q100.file_bytes, limits, &cx)?;
    let luma = decoded.luma();

    // At Q100 the error is dominated by IDCT arithmetic; the bound is the independent
    // float-IDCT reconstruction error recorded in the committed manifest (1 at .5).
    let max_err = max_abs_error(&src, luma)?;
    require!(
        max_err <= bound,
        "Q100 max error vs source {max_err} exceeds the manifest's independent encoder_max_error {bound}"
    );

    let psnr = compute_psnr(&src, luma)?;
    require_psnr_ge(
        psnr,
        min_psnr,
        "Q100 brown_luma_96x96 vs manifest encoder_psnr",
    )?;

    Ok(())
}

/// Allowed PSNR shortfall at Q100 against the manifest's independent float reconstruction.
const Q100_PSNR_MARGIN_DB: f64 = 1.0;

#[test]
fn test_every_gray_fixture_within_independent_manifest_max_error() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let jpegs = manifest_checked_fixtures()?;
    let mut checked = 0usize;
    for j in jpegs.iter().filter(|j| j.channels == 1) {
        let bound = j
            .encoder_max_error
            .ok_or_else(|| format!("{} manifest row carries no encoder_max_error", j.name))?;
        let src = source_pixels(&j.name)?;
        let decoded = decode_baseline_jpeg(&j.file_bytes, limits, &cx)?;
        let max_err = max_abs_error(&src, decoded.luma())?;
        require!(
            max_err <= bound,
            "{}: max error vs source {max_err} exceeds the manifest's independent encoder_max_error {bound}",
            j.name
        );
        checked += 1;
    }
    require!(checked == 5, "expected 5 grey fixtures, checked {checked}");

    Ok(())
}

#[test]
fn test_yuv420_chroma_row_replication_matches_source_stripes() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    // Two-row horizontal bands alternating between two colours. With 4:2:0 each chroma sample
    // row covers exactly one band, so correct replication (chroma row y/2) reproduces every
    // band, while pairing the wrong luma rows gives the other band's chroma to odd rows.
    let (width, height) = (32u32, 32u32);
    let band_a = [200u8, 60, 60];
    let band_b = [60u8, 60, 200];
    let mut rgb_src = Vec::with_capacity((width * height * 3) as usize);
    for y in 0..height {
        let colour = if (y / 2) % 2 == 0 { band_a } else { band_b };
        for _ in 0..width {
            rgb_src.extend_from_slice(&colour);
        }
    }
    let config = JpegConfig {
        quality: 100,
        subsampling: Subsampling::Yuv420,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(width, height, &rgb_src, &config)?;
    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;
    require!(
        decoded.sampling == JpegSubsampling::Yuv420,
        "sampling mismatch"
    );

    let decoded_rgb = decoded.tensor.to_vec::<u8>()?;
    let max_err = max_abs_error(&rgb_src, &decoded_rgb)?;
    let psnr = compute_psnr(&rgb_src, &decoded_rgb)?;
    require!(
        max_err <= STRIPE_MAX_ERROR,
        "4:2:0 stripe max error vs source {max_err} > {STRIPE_MAX_ERROR} (psnr {psnr:.2} dB)"
    );
    require_psnr_ge(psnr, 40.0, "4:2:0 stripes")?;

    Ok(())
}

/// Source-referenced bound for the Q100 4:2:0 stripe pattern (colour conversion rounding only).
const STRIPE_MAX_ERROR: u32 = 8;

#[test]
fn test_adobe_app14_transform_refusal() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let (w, h) = (16u32, 16u32);
    let colour = encode_jpeg(
        w,
        h,
        &generate_colorbars_rgb(w, h),
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Yuv444,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?;
    let colour_base = decode_baseline_jpeg(&colour, limits, &cx)?;

    let with_app14 = |bytes: &[u8], at: usize, transform: u8| {
        let mut out = bytes[..at].to_vec();
        out.extend_from_slice(&adobe_app14(transform));
        out.extend_from_slice(&bytes[at..]);
        out
    };

    // 1. Transform 0 (RGB) on 3 components, APP14 before SOF0: refused, never decoded as YCbCr.
    let res = decode_baseline_jpeg(&with_app14(&colour, 2, 0), limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("Adobe APP14 transform 0")),
        "Adobe transform 0 on 3 components must be Unsupported, got {res:?}"
    );

    // 2. The same refusal when APP14 follows SOF0 (component count already known).
    let sos = marker_pos(&colour, 0xDA)?;
    let res = decode_baseline_jpeg(&with_app14(&colour, sos, 0), limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("Adobe APP14 transform 0")),
        "Adobe transform 0 after SOF0 must be Unsupported, got {res:?}"
    );

    // 3. Transform 1 (YCbCr) on 3 components decodes with identical pixels.
    let ok = decode_baseline_jpeg(&with_app14(&colour, 2, 1), limits, &cx)?;
    require!(
        ok.pixels() == colour_base.pixels(),
        "Adobe transform 1 must decode identically to the plain stream"
    );

    // 4. Transform 2 (YCCK) is refused.
    let res = decode_baseline_jpeg(&with_app14(&colour, 2, 2), limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("Adobe APP14 transform 2")),
        "Adobe transform 2 must be Unsupported, got {res:?}"
    );

    // 5. Transform 0 on a 1-component image is ordinary greyscale and decodes identically.
    let gray = encode_jpeg(
        96,
        96,
        brown_luma_96x96(),
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?;
    let gray_base = decode_baseline_jpeg(&gray, limits, &cx)?;
    let ok = decode_baseline_jpeg(&with_app14(&gray, 2, 0), limits, &cx)?;
    require!(
        ok.pixels() == gray_base.pixels(),
        "Adobe transform 0 on a grey image must decode identically"
    );

    Ok(())
}

#[test]
fn test_marker_prefix_required_and_fill_bytes_allowed() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray = encode_jpeg(
        96,
        96,
        brown_luma_96x96(),
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?;
    let base = decode_baseline_jpeg(&gray, limits, &cx)?;
    let insert = |at: usize, extra: &[u8]| {
        let mut out = gray[..at].to_vec();
        out.extend_from_slice(extra);
        out.extend_from_slice(&gray[at..]);
        out
    };

    // 1. A bare COM code (no 0xFF prefix) after SOI is invalid syntax.
    let res = decode_baseline_jpeg(&insert(2, &[0xFE, 0x00, 0x02]), limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("expected marker prefix 0xFF at offset 2, found 0xFE")),
        "bare COM without 0xFF prefix must be InvalidSyntax, got {res:?}"
    );

    // 2. A stray non-0xFF byte where a marker is expected is invalid syntax.
    let res = decode_baseline_jpeg(&insert(2, &[0x00]), limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("expected marker prefix 0xFF")),
        "stray byte before a marker must be InvalidSyntax, got {res:?}"
    );

    // 3. Legal 0xFF fill bytes before the first marker decode identically.
    let ok = decode_baseline_jpeg(&insert(2, &[0xFF, 0xFF, 0xFF]), limits, &cx)?;
    require!(
        ok.pixels() == base.pixels(),
        "fill bytes after SOI must be legal"
    );

    // 4. Fill bytes before a prefixed COM segment decode identically.
    let ok = decode_baseline_jpeg(&insert(2, &[0xFF, 0xFF, 0xFE, 0x00, 0x02]), limits, &cx)?;
    require!(
        ok.pixels() == base.pixels(),
        "fill bytes before COM must be legal"
    );

    // 5. Fill bytes before SOS decode identically.
    let sos = marker_pos(&gray, 0xDA)?;
    let ok = decode_baseline_jpeg(&insert(sos, &[0xFF, 0xFF]), limits, &cx)?;
    require!(
        ok.pixels() == base.pixels(),
        "fill bytes before SOS must be legal"
    );

    Ok(())
}

#[test]
fn test_tiny_header_claiming_huge_image_refused_before_allocation() -> Result<(), Box<dyn Error>> {
    let limits = JpegDecodeLimits::default();

    // A small real stream whose SOF0 is patched to claim 8192 x 4096. The default limits admit
    // that size (33_554_432 pixels, 96 MiB of RGB), so only the scan-byte bound can refuse it.
    let patch_dims = |mut bytes: Vec<u8>| -> Result<Vec<u8>, Box<dyn Error>> {
        let sof = marker_pos(&bytes, 0xC0)?;
        bytes[sof + 5..sof + 7].copy_from_slice(&4096u16.to_be_bytes());
        bytes[sof + 7..sof + 9].copy_from_slice(&8192u16.to_be_bytes());
        Ok(bytes)
    };
    let (w, h) = (16u32, 16u32);
    let colour = patch_dims(encode_jpeg(
        w,
        h,
        &generate_colorbars_rgb(w, h),
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Yuv444,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?)?;
    let gray = patch_dims(encode_jpeg(
        w,
        h,
        &fss_reference::media_fixture::jpeg::generate_gradient_gray(w, h),
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?)?;

    for (label, bytes) in [("colour 4:4:4", &colour), ("grey", &gray)] {
        require!(
            bytes.len() < 1024,
            "{label}: stream must stay tiny, got {} bytes",
            bytes.len()
        );

        // 1. Refused as Truncated at MCU row 0: the scan bytes cannot hold row 0's blocks.
        let cx = test_cx()?;
        let res = decode_baseline_jpeg(bytes, limits, &cx);
        require!(
            matches!(res, Err(JpegDecodeError::Truncated { mcu_row: 0 })),
            "{label}: huge header with tiny scan must be Truncated at row 0, got {res:?}"
        );

        // 2. Refused BEFORE allocation. The luma/RGB planes (128 MiB for colour here) are the
        // only size-proportional allocations and they precede the first per-MCU-row
        // cancellation checkpoint. With a pre-cancelled context any stream that reaches the
        // allocation ends Cancelled; Truncated proves the refusal came first.
        let cancelled = test_cx()?;
        cancelled.request_cancellation();
        let res = decode_baseline_jpeg(bytes, limits, &cancelled);
        require!(
            matches!(res, Err(JpegDecodeError::Truncated { mcu_row: 0 })),
            "{label}: scan-byte bound must refuse before the planes are allocated, got {res:?}"
        );
    }

    Ok(())
}

#[test]
fn test_color_yuv444_roundtrip() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let width = 32u32;
    let height = 32u32;
    let rgb_src = generate_gradient_rgb(width, height);

    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Yuv444,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(width, height, &rgb_src, &config)?;

    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;

    require!(decoded.width == width, "width mismatch");
    require!(decoded.height == height, "height mismatch");
    require!(decoded.components == 3, "components mismatch");
    require!(
        decoded.sampling == JpegSubsampling::Yuv444,
        "sampling mismatch"
    );

    let shape = decoded.tensor.shape();
    require!(
        shape.dims() == [height as usize, width as usize, 3],
        "shape mismatch: {:?}",
        shape.dims()
    );

    let decoded_rgb = decoded.tensor.to_vec::<u8>()?;
    let psnr = compute_psnr(&rgb_src, &decoded_rgb)?;
    require_psnr_ge(psnr, 30.0, "YUV444")?;

    require!(
        decoded.luma().len() == (width * height) as usize,
        "luma length mismatch"
    );

    Ok(())
}

#[test]
fn test_color_yuv420_roundtrip() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let width = 32u32;
    let height = 32u32;
    let rgb_src = generate_colorbars_rgb(width, height);

    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Yuv420,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(width, height, &rgb_src, &config)?;

    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;

    require!(decoded.width == width, "width mismatch");
    require!(decoded.height == height, "height mismatch");
    require!(decoded.components == 3, "components mismatch");
    require!(
        decoded.sampling == JpegSubsampling::Yuv420,
        "sampling mismatch"
    );

    let shape = decoded.tensor.shape();
    require!(
        shape.dims() == [height as usize, width as usize, 3],
        "shape mismatch: {:?}",
        shape.dims()
    );

    let decoded_rgb = decoded.tensor.to_vec::<u8>()?;
    let psnr = compute_psnr(&rgb_src, &decoded_rgb)?;
    require_psnr_ge(psnr, 30.0, "YUV420")?;

    Ok(())
}

#[test]
fn test_color_yuv422_roundtrip() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let width = 32u32;
    let height = 32u32;
    let rgb_src = generate_colorbars_rgb(width, height);

    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Yuv422,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(width, height, &rgb_src, &config)?;

    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;

    require!(decoded.width == width, "width mismatch");
    require!(decoded.height == height, "height mismatch");
    require!(decoded.components == 3, "components mismatch");
    require!(
        decoded.sampling == JpegSubsampling::Yuv422,
        "sampling mismatch"
    );

    let shape = decoded.tensor.shape();
    require!(
        shape.dims() == [height as usize, width as usize, 3],
        "shape mismatch: {:?}",
        shape.dims()
    );

    let decoded_rgb = decoded.tensor.to_vec::<u8>()?;
    let psnr = compute_psnr(&rgb_src, &decoded_rgb)?;
    require_psnr_ge(psnr, 30.0, "YUV422")?;

    Ok(())
}

#[test]
fn test_restart_interval_resync() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Grayscale,
        restart_interval: 4, // 144 MCUs total -> 36 restart intervals
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(96, 96, gray_src, &config)?;

    // Successful decode with restart intervals
    let decoded = decode_baseline_jpeg(&encoded, limits, &cx)?;
    let psnr = compute_psnr(gray_src, decoded.luma())?;
    require_psnr_ge(psnr, 30.0, "DRI")?;

    // Limit exceeded check on restart intervals
    let tight_limits = JpegDecodeLimits {
        max_restart_intervals: 2,
        ..Default::default()
    };
    let res = decode_baseline_jpeg(&encoded, tight_limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::LimitExceeded { ref limit }) if limit.contains("restart")),
        "should fail when restart interval count exceeds limit"
    );

    Ok(())
}

#[test]
fn test_cooperative_cancellation() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(96, 96, gray_src, &config)?;

    // Signal cancellation before execution
    cx.request_cancellation();

    let res = decode_baseline_jpeg(&encoded, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Cancelled)),
        "cancelled context must yield JpegDecodeError::Cancelled"
    );

    Ok(())
}

#[test]
fn test_corrupt_fuzzed_no_panic() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let fx = generate_all_jpeg_fixtures()?;
    require!(fx.len() == 13, "expected 13 fixtures for fuzzing");

    let scan_start = |b: &[u8]| -> usize {
        let mut pos = 2usize;
        while pos + 4 <= b.len() && b[pos] == 0xFF {
            let m = b[pos + 1];
            let len = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
            if m == 0xDA {
                return pos + 2 + len;
            }
            pos += 2 + len;
        }
        b.len()
    };

    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let t0 = Instant::now();
    let mut panics = 0usize;
    let total = 10_000usize;
    let mut completed_trials = 0usize;
    for _ in 0..total {
        completed_trials += 1;
        let f = &fx[(next() as usize) % fx.len()];
        let mut b = f.file_bytes.clone();
        let hdr = scan_start(&b);
        let nmut = 1 + (next() % 4) as usize;
        for _ in 0..nmut {
            let r = next();
            let region = if r & 1 == 0 { hdr.max(3) } else { b.len() };
            let off = ((r >> 8) as usize) % region.max(1);
            if off >= b.len() {
                continue;
            }
            match (r >> 40) % 7 {
                0 => b[off] = (r >> 16) as u8,
                1 => b[off] ^= 1 << ((r >> 20) % 8),
                2 => b[off] = 0xFF,
                3 => b.insert(off, (r >> 24) as u8),
                4 => {
                    b.remove(off);
                }
                5 => b.truncate(off.max(2)),
                _ => {
                    b[off] = [0x00, 0x01, 0x7F, 0x80, 0xFE, 0x10, 0x0F][((r >> 28) % 7) as usize];
                }
            }
        }
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            decode_baseline_jpeg(&b, JpegDecodeLimits::default(), &cx)
        }));
        if res.is_err() {
            panics += 1;
        }
    }

    let fuzz_ok = panics == 0 && completed_trials == total;
    Record::new("decode_neg_fuzz_10k")
        .check("panics", 0usize, panics)
        .check("trials", total, completed_trials)
        .emit_checked(t0.elapsed().as_millis(), fuzz_ok);
    require!(
        fuzz_ok,
        "decoder panicked {panics} times out of {total} fuzz trials"
    );

    Ok(())
}

/// Decoder self-output digests (regression pins, not independent evidence). Re-pinned in
/// fss-2h5zq.39 round 2 solely as a consequence of the IDCT pass-1 precision change (two extra
/// fractional bits); the new output is at or closer to an independent libjpeg decode for every
/// fixture. Independent checks live in the manifest and source-referenced tests above.
const GOLDEN_TENSOR_DIGESTS: &[(&str, &str)] = &[
    (
        "gray_16x16_flat.jpg",
        "sha256:0920952e15b0efcdbb399ee883ce6c115f3ad4dbe73d788961f80633c2eb7d3a",
    ),
    (
        "gray_16x16_gradient.jpg",
        "sha256:6931bb098658f4417dea0f2cc893023034e2bce63dfe7f3975efda8363ccc778",
    ),
    (
        "gray_33x17_checkerboard.jpg",
        "sha256:48935ccd5743de19f7e011edc261317c7b57ec8f777db72e161cba6f2dfd8478",
    ),
    (
        "brown_luma_q100.jpg",
        // [fss-l0azz regen 2026-10-12] the regenerated fixture (generator unchanged
        // here; see the jpeg pin note) decodes to this tensor digest.
        "sha256:a90b339449686d4b20d73e3221e3b375bd312d8359108636e193e0ecce7a291f",
    ),
    (
        "brown_luma_qfix.jpg",
        "sha256:72031dccb8d142e8c3a95820557f59b12aae5c1f1d01ba3764c56bafbe21bc5c",
    ),
    (
        "rgb_16x16_flat_444.jpg",
        "sha256:fb7bb29e7ffd1dec57d03f2dfafc8bcd0c6cbac4ca2c0720ce7fc756ca581de1",
    ),
    (
        "rgb_16x16_gradient_420.jpg",
        "sha256:b471b5c145c8df3034b0fa878105e85d147fefe73454b6010d7f74928c2851d1",
    ),
    (
        "rgb_33x17_checkerboard_420.jpg",
        "sha256:0e3bc9fafb704bde71fe09d1ab5e8e510acc2d78b84b87f8728cc211a0efbaad",
    ),
    (
        "rgb_64x48_colorbars_420.jpg",
        "sha256:ac14d34813e93bbadda47151a0e1d02623bc817f3693ab0109bcbbe9fd0e105a",
    ),
    (
        "rgb_64x48_colorbars_444.jpg",
        "sha256:e3f8c5a884996e873b4ebacb27265d68997938fea26c3386be0e8a98a81e2c2f",
    ),
    (
        "rgb_64x48_colorbars_422.jpg",
        "sha256:ac14d34813e93bbadda47151a0e1d02623bc817f3693ab0109bcbbe9fd0e105a",
    ),
    (
        "rgb_64x48_restart_ri5.jpg",
        "sha256:ac14d34813e93bbadda47151a0e1d02623bc817f3693ab0109bcbbe9fd0e105a",
    ),
    (
        "rgb_64x48_app_com_ffd9.jpg",
        "sha256:ac14d34813e93bbadda47151a0e1d02623bc817f3693ab0109bcbbe9fd0e105a",
    ),
];

#[test]
fn test_every_fixjpeg_fixture_decodes_and_matches_golden_tensor_digest()
-> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .ok_or("Failed to locate repo root")?;

    let jpeg_dir = repo_root.join("tests/fixtures/media/jpeg");
    let jpegs = manifest_checked_fixtures()?;
    require!(jpegs.len() == 13, "expected 13 JPEG fixtures");

    for j in &jpegs {
        let t0 = Instant::now();
        let path = jpeg_dir.join(&j.name);
        require!(path.is_file(), "missing fixture file: {}", path.display());
        let disk_bytes = fs::read(&path)?;
        require!(
            disk_bytes == j.file_bytes,
            "disk bytes differ from generator for {}",
            j.name
        );

        let decoded = decode_baseline_jpeg(&disk_bytes, limits, &cx)?;

        let shape = decoded.tensor.shape();
        let expected_shape = [j.height as usize, j.width as usize, j.channels as usize];
        let dims_ok = decoded.height == j.height
            && decoded.width == j.width
            && decoded.components == j.channels;
        let shape_ok = shape.dims() == expected_shape;

        let luma_digest = ContentDigest::sha256(decoded.luma());
        let mut luma_hex = String::with_capacity(64);
        for b in luma_digest.bytes() {
            use std::fmt::Write;
            let _ = write!(&mut luma_hex, "{b:02x}");
        }
        let luma_sha_ok = decoded.luma_sha256 == luma_hex;

        let src = source_pixels(&j.name)?;
        let decoded_pixel_bytes = decoded.tensor.to_vec::<u8>()?;
        let psnr = if decoded_pixel_bytes.len() == src.len() {
            compute_psnr(&src, &decoded_pixel_bytes)?
        } else {
            f64::NAN
        };

        let actual_digest = decoded.tensor.content_digest()?.to_string();
        let expected_golden = GOLDEN_TENSOR_DIGESTS
            .iter()
            .find(|(name, _)| *name == j.name)
            .map(|(_, digest)| *digest)
            .ok_or_else(|| format!("fixture {} missing from golden table", j.name))?;

        let psnr_ok = j
            .psnr_threshold
            .is_none_or(|min_psnr| psnr >= min_psnr && !psnr.is_nan());
        let digest_ok = actual_digest == expected_golden;
        let metadata_ok = decoded.tensor.dtype() == fss_tensor::DType::U8
            && decoded.tensor.generation()
                == fss_reference::decode::JPEG_DECODER_GENERATION_NUMERIC
            && decoded.decoder_generation == fss_reference::decode::JPEG_DECODER_GENERATION
            && !decoded.decoder_generation.contains('@');
        let gray_luma_match = j.channels != 1 || decoded.luma() == decoded_pixel_bytes.as_slice();
        let step = format!("decode_{}", j.name.trim_end_matches(".jpg"));
        Record::new(&step)
            .check(
                "dims",
                [j.height, j.width, u32::from(j.channels)],
                [decoded.height, decoded.width, u32::from(decoded.components)],
            )
            .check("shape", expected_shape, shape.dims())
            .check("luma_sha256", &luma_hex, &decoded.luma_sha256)
            .check(
                "metadata_and_gray_luma_ok",
                true,
                metadata_ok && gray_luma_match,
            )
            .check("psnr_ok", true, psnr_ok)
            .check("tensor_digest", expected_golden, &actual_digest)
            .emit_checked(
                t0.elapsed().as_millis(),
                dims_ok
                    && shape_ok
                    && luma_sha_ok
                    && metadata_ok
                    && gray_luma_match
                    && psnr_ok
                    && digest_ok,
            );

        require!(
            decoded.width == j.width,
            "width mismatch on {}: {} != {}",
            j.name,
            decoded.width,
            j.width
        );
        require!(
            decoded.height == j.height,
            "height mismatch on {}: {} != {}",
            j.name,
            decoded.height,
            j.height
        );
        require!(
            decoded.components == j.channels,
            "components mismatch on {}: {} != {}",
            j.name,
            decoded.components,
            j.channels
        );
        require!(
            shape_ok,
            "shape dims mismatch on {}: {:?}",
            j.name,
            shape.dims()
        );
        require!(
            decoded.tensor.dtype() == fss_tensor::DType::U8,
            "dtype must be U8"
        );
        require!(
            decoded.tensor.generation() == fss_reference::decode::JPEG_DECODER_GENERATION_NUMERIC,
            "generation mismatch"
        );
        require!(
            decoded.decoder_generation == fss_reference::decode::JPEG_DECODER_GENERATION,
            "decoder generation mismatch"
        );
        require!(
            !decoded.decoder_generation.contains('@'),
            "decoder generation must not contain @"
        );

        if j.channels == 1 {
            require!(
                decoded.luma() == decoded_pixel_bytes.as_slice(),
                "luma() must equal tensor bytes byte-for-byte on grayscale fixture {}",
                j.name
            );
        }
        require!(
            luma_sha_ok,
            "luma_sha256 mismatch on {}: {} != {}",
            j.name,
            decoded.luma_sha256,
            luma_hex
        );

        if let Some(min_psnr) = j.psnr_threshold {
            require_psnr_ge(psnr, min_psnr, &j.name)?;
        }
        require!(
            digest_ok,
            "golden tensor digest mismatch on {}: actual {} != expected {}",
            j.name,
            actual_digest,
            expected_golden
        );
    }

    Ok(())
}

#[test]
fn test_huffman_table_validation() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;

    // 1. Over-subscribed Huffman table: count at length l exceeds remaining code space
    let dht_pos = (0..gray.len() - 1)
        .find(|&i| gray[i] == 0xFF && gray[i + 1] == 0xC4)
        .ok_or("DHT not found in valid JPEG")?;
    let mut oversub = gray.clone();
    let bits_pos = dht_pos + 5;
    let donor = (1..16)
        .rev()
        .find(|&i| oversub[bits_pos + i] >= 3)
        .ok_or("no donor length with >= 3 codes")?;
    oversub[bits_pos + donor] -= 3;
    oversub[bits_pos] += 3;
    let res = decode_baseline_jpeg(&oversub, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("over-subscribed")),
        "over-subscribed table must be rejected with InvalidSyntax, got: {res:?}"
    );

    // 2. More than 256 symbols in a DHT table
    let mut table = vec![0xFFu8, 0xC4];
    let len = 2 + 17 + 300;
    table.extend_from_slice(&(len as u16).to_be_bytes());
    table.push(0x13); // AC class, id 3
    let mut bits = [0u8; 16];
    bits[8] = 255;
    bits[9] = 45; // 255 + 45 = 300 symbols
    table.extend_from_slice(&bits);
    table.extend((0..300u32).map(|i| (i % 256) as u8));
    let mut big_dht = gray[..2].to_vec();
    big_dht.extend_from_slice(&table);
    big_dht.extend_from_slice(&gray[2..]);
    let res = decode_baseline_jpeg(&big_dht, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("exceeds 256 symbols")),
        "DHT with >256 symbols must be rejected with InvalidSyntax, got: {res:?}"
    );

    Ok(())
}

#[test]
fn test_single_component_non_1x1_sampling_decodes_non_interleaved() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;

    let baseline = decode_baseline_jpeg(&gray, limits, &cx)?;

    let sof_pos = (0..gray.len() - 1)
        .find(|&i| gray[i] == 0xFF && gray[i + 1] == 0xC0)
        .ok_or("SOF0 not found")?;

    // Component sampling factor is at sof_pos + 11 (2 marker + 2 len + 1 prec + 2 height + 2 width + 1 ncomp + 1 cid)
    for samp in [0x22u8, 0x12, 0x21, 0x44] {
        let mut mutated = gray.clone();
        mutated[sof_pos + 11] = samp;
        let decoded = decode_baseline_jpeg(&mutated, limits, &cx)?;
        require!(decoded.width == 96, "width mismatch: {}", decoded.width);
        require!(decoded.height == 96, "height mismatch: {}", decoded.height);
        require!(
            decoded.components == 1,
            "components mismatch: {}",
            decoded.components
        );
        require!(
            decoded.sampling == JpegSubsampling::Grayscale,
            "must decode as Grayscale"
        );
        require!(
            decoded.luma().len() == 96 * 96,
            "luma length mismatch: {}",
            decoded.luma().len()
        );
        require!(
            decoded.pixels() == baseline.pixels(),
            "pixels must be byte-equal to 1x1 decode for sampling 0x{samp:02X}"
        );
    }

    // Zero sampling factors must be rejected as invalid syntax
    let mut zero_samp = gray.clone();
    zero_samp[sof_pos + 11] = 0x00;
    let res = decode_baseline_jpeg(&zero_samp, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(_))),
        "zero sampling factors must be rejected as InvalidSyntax"
    );

    Ok(())
}

#[test]
fn test_post_mcu_stream_strictness() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;
    let n = gray.len();

    // 1. Missing EOI (len - 2)
    let res = decode_baseline_jpeg(&gray[..n - 2], limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Truncated { .. })),
        "missing EOI must return Truncated, got: {res:?}"
    );

    // 2. Truncated half-EOI (len - 1)
    let res = decode_baseline_jpeg(&gray[..n - 1], limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Truncated { .. })),
        "truncated half-EOI must return Truncated, got: {res:?}"
    );

    // 3. Trailing garbage after EOI
    let mut trailing = gray.clone();
    trailing.extend(std::iter::repeat_n(0xABu8, 100));
    let res = decode_baseline_jpeg(&trailing, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("trailing data")),
        "trailing garbage after EOI must return InvalidSyntax, got: {res:?}"
    );

    // 4. EOI replaced by garbage
    let mut eoi_garbage = gray[..n - 2].to_vec();
    eoi_garbage.extend(std::iter::repeat_n(0xABu8, 10));
    let res = decode_baseline_jpeg(&eoi_garbage, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("missing EOI marker")),
        "EOI replaced by garbage must return InvalidSyntax, got: {res:?}"
    );

    // 5. Second JPEG concatenated
    let mut concat = gray.clone();
    concat.extend_from_slice(&gray);
    let res = decode_baseline_jpeg(&concat, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("trailing data")),
        "second JPEG concatenated must return InvalidSyntax, got: {res:?}"
    );

    // 6. Second SOS after complete scan (multi-scan)
    let mut second_sos = gray[..n - 2].to_vec();
    second_sos.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
    ]);
    second_sos.extend_from_slice(&[0xFF, 0xD9]);
    let res = decode_baseline_jpeg(&second_sos, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("multi-scan")),
        "second SOS must return Unsupported multi-scan, got: {res:?}"
    );

    // 7. Missing RST marker is InvalidSyntax, not Truncated
    let rst_config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 4,
        custom_markers: Vec::new(),
    };
    let rst_jpeg = encode_jpeg(96, 96, gray_src, &rst_config)?;
    let rst_pos = (2..rst_jpeg.len() - 1)
        .find(|&i| rst_jpeg[i] == 0xFF && (0xD0..=0xD7).contains(&rst_jpeg[i + 1]))
        .ok_or("RST marker not found")?;
    let mut missing_rst = rst_jpeg.clone();
    missing_rst.drain(rst_pos..rst_pos + 2);
    let res = decode_baseline_jpeg(&missing_rst, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("missing restart marker")),
        "missing RST marker must be InvalidSyntax, got: {res:?}"
    );

    // 8. DNL segment in header is Unsupported, not silently skipped
    let sos_pos = (0..gray.len() - 1)
        .find(|&i| gray[i] == 0xFF && gray[i + 1] == 0xDA)
        .ok_or("SOS not found")?;
    let mut dnl_hdr = gray.clone();
    dnl_hdr.splice(sos_pos..sos_pos, [0xFF, 0xDC, 0x00, 0x04, 0x00, 0x10]);
    let res = decode_baseline_jpeg(&dnl_hdr, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("DNL")),
        "DNL segment in header must be Unsupported, got: {res:?}"
    );

    // 9. DNL segment after scan is Unsupported
    let mut dnl_scan = gray[..n - 2].to_vec();
    dnl_scan.extend_from_slice(&[0xFF, 0xDC, 0x00, 0x04, 0x00, 0x10, 0xFF, 0xD9]);
    let res = decode_baseline_jpeg(&dnl_scan, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::Unsupported { ref process }) if process.contains("DNL")),
        "DNL segment after scan must be Unsupported, got: {res:?}"
    );

    Ok(())
}

#[test]
fn test_sos_table_id_bounds() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;

    let sos_pos = (0..gray.len() - 1)
        .find(|&i| gray[i] == 0xFF && gray[i + 1] == 0xDA)
        .ok_or("SOS not found")?;

    // SOS component 0 huffman table ids: sos_pos + 6 (2 marker + 2 len + 1 ncomp + 1 cid)
    // 1. Td=4 (>3)
    let mut td4 = gray.clone();
    td4[sos_pos + 6] = 0x40;
    let res = decode_baseline_jpeg(&td4, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("DC Huffman table id 4 > 3")),
        "SOS Td > 3 must be InvalidSyntax, got: {res:?}"
    );

    // 2. Ta=4 (>3)
    let mut ta4 = gray.clone();
    ta4[sos_pos + 6] = 0x04;
    let res = decode_baseline_jpeg(&ta4, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("AC Huffman table id 4 > 3")),
        "SOS Ta > 3 must be InvalidSyntax, got: {res:?}"
    );

    // 3. Td=15 Ta=15
    let mut td15 = gray.clone();
    td15[sos_pos + 6] = 0xFF;
    let res = decode_baseline_jpeg(&td15, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("Huffman table id 15 > 3")),
        "SOS Td/Ta = 15 must be InvalidSyntax, got: {res:?}"
    );

    // 4. Undefined table id (e.g. 2 when only table 0 defined)
    let mut undef_table = gray.clone();
    undef_table[sos_pos + 6] = 0x22;
    let res = decode_baseline_jpeg(&undef_table, limits, &cx);
    require!(
        matches!(res, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("missing")),
        "undefined table in SOS must be InvalidSyntax, got: {res:?}"
    );

    Ok(())
}

#[test]
fn test_sos_component_order_mismatch_rejected() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();
    let (w, h) = (96, 96);
    let src = generate_colorbars_rgb(w, h);
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Yuv444,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let encoded = encode_jpeg(w, h, &src, &config)?;

    let sos_pos = (0..encoded.len() - 1)
        .find(|&i| encoded[i] == 0xFF && encoded[i + 1] == 0xDA)
        .ok_or("SOS not found")?;

    require!(encoded[sos_pos + 5] == 1, "comp 0 id must be 1");
    require!(encoded[sos_pos + 7] == 2, "comp 1 id must be 2");
    require!(encoded[sos_pos + 9] == 3, "comp 2 id must be 3");

    // 1. Swap Y and Cb (components 0 and 1)
    let mut swap_y_cb = encoded.clone();
    swap_y_cb[sos_pos + 5] = 2;
    swap_y_cb[sos_pos + 7] = 1;
    let res1 = decode_baseline_jpeg(&swap_y_cb, limits, &cx);
    require!(
        matches!(res1, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("SOS component order mismatch")),
        "swapping Y and Cb in SOS must be rejected with InvalidSyntax, got {res1:?}"
    );

    // 2. Swap Cb and Cr (components 1 and 2)
    let mut swap_cb_cr = encoded.clone();
    swap_cb_cr[sos_pos + 7] = 3;
    swap_cb_cr[sos_pos + 9] = 2;
    let res2 = decode_baseline_jpeg(&swap_cb_cr, limits, &cx);
    require!(
        matches!(res2, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("SOS component order mismatch")),
        "swapping Cb and Cr in SOS must be rejected with InvalidSyntax, got {res2:?}"
    );

    Ok(())
}

#[test]
fn test_sampling_factors_range_validation() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();
    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;

    let sof_pos = (0..gray.len() - 1)
        .find(|&i| gray[i] == 0xFF && gray[i + 1] == 0xC0)
        .ok_or("SOF0 not found")?;

    // Component sampling factor is at sof_pos + 11
    // 1. 0x55 (H=5, V=5 > 4): must refuse with InvalidSyntax
    let mut mutated_55 = gray.clone();
    mutated_55[sof_pos + 11] = 0x55;
    let res_55 = decode_baseline_jpeg(&mutated_55, limits, &cx);
    require!(
        matches!(res_55, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("sampling factor")),
        "sampling factor 0x55 must be rejected with InvalidSyntax, got {res_55:?}"
    );

    // 2. 0xFF (H=15, V=15 > 4): must refuse with InvalidSyntax
    let mut mutated_ff = gray.clone();
    mutated_ff[sof_pos + 11] = 0xFF;
    let res_ff = decode_baseline_jpeg(&mutated_ff, limits, &cx);
    require!(
        matches!(res_ff, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("sampling factor")),
        "sampling factor 0xFF must be rejected with InvalidSyntax, got {res_ff:?}"
    );

    // 3. 0x44 (H=4, V=4 <= 4): must decode Ok
    let mut mutated_44 = gray.clone();
    mutated_44[sof_pos + 11] = 0x44;
    let res_44 = decode_baseline_jpeg(&mutated_44, limits, &cx);
    require!(
        res_44.is_ok(),
        "sampling factor 0x44 must decode Ok, got {res_44:?}"
    );

    Ok(())
}

#[test]
fn test_com_and_app_segments_between_last_mcu_and_eoi() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();
    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;
    let baseline = decode_baseline_jpeg(&gray, limits, &cx)?;

    let n = gray.len();
    require!(
        gray[n - 2] == 0xFF && gray[n - 1] == 0xD9,
        "encoded JPEG must end with EOI"
    );

    // 1. Insert COM segment (0xFF, 0xFE, len=8, 6 comment bytes) before EOI
    let mut with_com = gray[..n - 2].to_vec();
    with_com.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x08, b'c', b'o', b'm', b'm', b'e', b'n']);
    with_com.extend_from_slice(&[0xFF, 0xD9]);
    let decoded_com = decode_baseline_jpeg(&with_com, limits, &cx)?;
    require!(
        decoded_com.pixels() == baseline.pixels(),
        "COM segment between last MCU and EOI must decode with identical pixels"
    );

    // 2. Insert APP1 segment (0xFF, 0xE1, len=6, 4 payload bytes) before EOI
    let mut with_app = gray[..n - 2].to_vec();
    with_app.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x06, 0x01, 0x02, 0x03, 0x04]);
    with_app.extend_from_slice(&[0xFF, 0xD9]);
    let decoded_app = decode_baseline_jpeg(&with_app, limits, &cx)?;
    require!(
        decoded_app.pixels() == baseline.pixels(),
        "APP1 segment between last MCU and EOI must decode with identical pixels"
    );

    // 3. Insert both APP2 and COM segments before EOI
    let mut with_both = gray[..n - 2].to_vec();
    with_both.extend_from_slice(&[0xFF, 0xE2, 0x00, 0x05, 0x10, 0x20, 0x30]);
    with_both.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x06, b't', b'e', b's', b't']);
    with_both.extend_from_slice(&[0xFF, 0xD9]);
    let decoded_both = decode_baseline_jpeg(&with_both, limits, &cx)?;
    require!(
        decoded_both.pixels() == baseline.pixels(),
        "Multiple APP/COM segments between last MCU and EOI must decode with identical pixels"
    );

    // 4. Trailing data after EOI must still be refused
    let mut trailing = with_com.clone();
    trailing.extend_from_slice(&[0x00, 0x01]);
    let res_trailing = decode_baseline_jpeg(&trailing, limits, &cx);
    require!(
        matches!(res_trailing, Err(JpegDecodeError::InvalidSyntax(ref msg)) if msg.contains("trailing data after EOI marker")),
        "trailing data after EOI must be rejected with InvalidSyntax, got {res_trailing:?}"
    );

    // 5. Truncated COM segment before EOI must be rejected as Truncated
    let mut truncated_com = gray[..n - 2].to_vec();
    truncated_com.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x20, 0x01, 0x02]);
    let res_trunc = decode_baseline_jpeg(&truncated_com, limits, &cx);
    require!(
        matches!(res_trunc, Err(JpegDecodeError::Truncated { .. })),
        "truncated COM segment before EOI must be rejected as Truncated, got {res_trunc:?}"
    );

    // 6. COM and APP segments with length 0 or 1 before EOI must be refused as Truncated
    for (marker_name, marker_byte) in [("COM", 0xFEu8), ("APP0", 0xE0u8), ("APP15", 0xEFu8)] {
        for seg_len in [0u16, 1u16] {
            let mut bad_seg = gray[..n - 2].to_vec();
            bad_seg.extend_from_slice(&[0xFF, marker_byte]);
            bad_seg.extend_from_slice(&seg_len.to_be_bytes());
            bad_seg.extend_from_slice(&[0xFF, 0xD9]);
            let res = decode_baseline_jpeg(&bad_seg, limits, &cx);
            require!(
                matches!(res, Err(JpegDecodeError::Truncated { .. })),
                "{marker_name} segment with length {seg_len} before EOI must be rejected as Truncated, got {res:?}"
            );
        }
    }

    Ok(())
}

#[test]
fn test_com_or_app_segment_length_zero_or_one_before_eoi_refused() -> Result<(), Box<dyn Error>> {
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();
    let gray_src = brown_luma_96x96();
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let gray = encode_jpeg(96, 96, gray_src, &config)?;
    let n = gray.len();
    require!(
        gray[n - 2] == 0xFF && gray[n - 1] == 0xD9,
        "encoded JPEG must end with EOI"
    );

    for (name, marker) in [("COM", 0xFEu8), ("APP0", 0xE0u8), ("APP15", 0xEFu8)] {
        for len in [0u16, 1u16] {
            let mut buf = gray[..n - 2].to_vec();
            buf.extend_from_slice(&[0xFF, marker]);
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(&[0xFF, 0xD9]);
            let res = decode_baseline_jpeg(&buf, limits, &cx);
            require!(
                matches!(res, Err(JpegDecodeError::Truncated { .. })),
                "{name} with length {len} before EOI must be rejected as Truncated, got {res:?}"
            );
        }
    }

    Ok(())
}

#[test]
fn test_rgb_33x17_color_luma_plane_and_psnr() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();
    let jpegs = manifest_checked_fixtures()?;
    let fix = jpegs
        .iter()
        .find(|j| j.name == "rgb_33x17_checkerboard_420.jpg")
        .ok_or("rgb_33x17_checkerboard_420.jpg missing")?;
    let decoded = decode_baseline_jpeg(&fix.file_bytes, limits, &cx)?;

    let shape = decoded.tensor.shape().dims();
    let luma_len = decoded.luma().len();
    let src_rgb = source_pixels(&fix.name)?;
    let mut expected_y = Vec::with_capacity(33 * 17);
    let (pixels, remainder) = src_rgb.as_chunks::<3>();
    require!(remainder.is_empty(), "incomplete source RGB pixel");
    for px in pixels {
        let y = (0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]))
            .round()
            .clamp(0.0, 255.0) as u8;
        expected_y.push(y);
    }
    let luma_psnr = compute_psnr(&expected_y, decoded.luma())?;
    let shape_ok = shape == [17, 33, 3];
    let len_ok = luma_len == 561;
    let psnr_ok = !luma_psnr.is_nan() && luma_psnr >= 30.0;
    Record::new("decode_rgb_33x17_luma")
        .check("shape", [17usize, 33, 3], shape)
        .check("luma_len", 561usize, luma_len)
        .check("luma_psnr_ge_30", true, psnr_ok)
        .emit_checked(t0.elapsed().as_millis(), shape_ok && len_ok && psnr_ok);

    require!(shape_ok, "expected shape [17, 33, 3], got {:?}", shape);
    require!(len_ok, "expected luma().len() == 561, got {luma_len}");
    require_psnr_ge(luma_psnr, 30.0, "rgb_33x17_checkerboard_420 luma")?;
    Ok(())
}

/// Builds a minimal valid 8x8 grayscale baseline JPEG with an all-ones DQT and
/// minimal 2-symbol DC/AC Huffman tables for exact IDCT basis verification.
fn build_minimal_8x8_gray_jpeg(scan_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // DQT: precision 0, id 0, all 1s
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend_from_slice(&[1u8; 64]);
    // SOF0: 8-bit, 8x8, 1 component (id=1, 1x1, qt=0)
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
    ]);
    // DHT DC table 0: len1 -> sym 0x00 (code 0), len2 -> sym 0x09 (code 10)
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x15, 0x00]);
    out.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&[0x00, 0x09]);
    // DHT AC table 0: len1 -> sym 0x00 EOB (code 0), len2 -> sym 0x07 run0/size7 (code 10)
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x15, 0x10]);
    out.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&[0x00, 0x07]);
    // SOS: 1 component (id=1, dc=0, ac=0), Ss=0, Se=63, Ah/Al=0
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    out.extend_from_slice(scan_payload);
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

#[test]
fn test_idct_dc_only_and_single_ac_basis_reference() -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    let cx = test_cx()?;
    let limits = JpegDecodeLimits::default();

    // 1. DC-only block: F[0][0] = 336 (cat 9 -> code 10 + 101010000), EOB (0) + 1-pad -> 0xAA 0x0F.
    // Expected exact flat block: 128 + 336 / 8 = 170 on every pixel.
    let dc_jpeg = build_minimal_8x8_gray_jpeg(&[0xAA, 0x0F]);
    let dc_dec = decode_baseline_jpeg(&dc_jpeg, limits, &cx)?;
    let dc_expected = [170u8; 64];
    let dc_exact = dc_dec.luma() == dc_expected;

    // 2. Single-AC-basis block: DC = 0 (code 0), F[0][1] = 80 (run0/size7 -> code 10 + 1010000),
    // EOB (0) + 1-pad -> 0x54 0x1F.
    // Exact integer IDCT reference row: [142, 140, 136, 131, 125, 120, 116, 114] on all 8 rows.
    let ac_jpeg = build_minimal_8x8_gray_jpeg(&[0x54, 0x1F]);
    let ac_dec = decode_baseline_jpeg(&ac_jpeg, limits, &cx)?;
    let expected_row: [u8; 8] = [142, 140, 136, 131, 125, 120, 116, 114];
    let mut ac_expected = Vec::with_capacity(64);
    for _ in 0..8 {
        ac_expected.extend_from_slice(&expected_row);
    }
    let ac_exact = ac_dec.luma() == ac_expected.as_slice();

    Record::new("decode_idct_basis_reference")
        .check("dc_only_flat_exact", true, dc_exact)
        .check("single_ac_basis_exact", true, ac_exact)
        .emit_checked(t0.elapsed().as_millis(), dc_exact && ac_exact);

    require!(
        dc_exact,
        "DC-only 8x8 block mismatch: got {:?}",
        dc_dec.luma()
    );
    require!(
        ac_exact,
        "single-AC-basis 8x8 block mismatch: expected {:?}, got {:?}",
        ac_expected,
        ac_dec.luma()
    );
    Ok(())
}
