#![forbid(unsafe_code)]
//! Independent checks of the byte and work quantities charged in complete responses.

use super::*;
use crate::query_cmd::hydration::budget::Meter;
use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb};

type Test = Result<(), Box<dyn std::error::Error>>;

#[test]
fn decimal_width_changes_do_not_move_the_token_limit() -> Test {
    let dir = TempDir::new("decimal");
    let cx = test_cx(&dir.0);
    let placeholder = super::super::h2::zero_h2_budget()?;
    let quoted = placeholder.to_json().len();
    for target in [
        1_000_usize,
        4_000,
        10_000,
        40_000,
        100_000,
        400_000,
        1_000_000,
    ] {
        let meter = Meter::h3(None);
        meter.reads.reserve_read(9_999)?;
        // Find the transition by measuring an output, without guessing the width
        // of the report. Exercise both sides, including every rounding residue.
        let estimate = meter.finish(target, &placeholder, &cx)?;
        for body_bytes in (target - 12..=target + 12).map(|size| size - estimate.to_json().len()) {
            let initial = body_bytes + quoted;
            let result = meter.finish(initial, &placeholder, &cx)?;
            let delivered = body_bytes + result.to_json().len();
            assert_eq!(result.serialized_bytes, delivered);
            assert_eq!(result.vector.bytes, 9_999 + delivered as u64);
            let tokens = delivered.div_ceil(4) as u64;
            assert_eq!(result.payload_tokens, tokens);
            let exact = Meter::h3(Some(tokens));
            exact.reads.reserve_read(9_999)?;
            assert_eq!(exact.finish(initial, &placeholder, &cx)?, result);
            let short = Meter::h3(Some(tokens - 1));
            short.reads.reserve_read(9_999)?;
            assert!(matches!(
                short.finish(initial, &placeholder, &cx),
                Err(HydrationError::BoundsExceeded(_))
            ));
        }
    }
    for bad in [
        quoted - 1,
        super::super::MAX_H3_OUTPUT_BYTES + quoted,
        usize::MAX,
    ] {
        assert!(matches!(
            Meter::h3(None).finish(bad, &placeholder, &cx),
            Err(HydrationError::BoundsExceeded(_))
        ));
    }
    cx.request_cancellation();
    assert!(matches!(
        Meter::h2(None).finish(4_000, &placeholder, &cx),
        Err(HydrationError::Cancelled)
    ));
    Ok(())
}

#[test]
fn grayscale_fallback_charges_both_attempts_and_preserves_masking() -> Test {
    let luma = vec![200_u8; 128 * 96];
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Grayscale));
    let bytes = encode_jpeg(
        128,
        96,
        &luma,
        ContentDigest::sha256(&luma).bytes(),
        EncodeConfig {
            quality: 85,
            format: PixelFormat::Grayscale,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes();
    let digest = ContentDigest::sha256(&bytes).bytes();
    let limits = RgbDecodeLimits::default();
    let mut color = DecodeBudget::new(limits.rgb_work_bound());
    let mut gray = DecodeBudget::new(limits.rgb_work_bound());
    assert!(matches!(
        decode_rgb(
            &bytes,
            digest,
            ComponentInterpretation::YCbCr,
            limits,
            &mut color
        ),
        Err(fss_codec_mjpeg::DecodeError::Unsupported)
    ));
    decode_rgb(
        &bytes,
        digest,
        ComponentInterpretation::Grayscale,
        limits,
        &mut gray,
    )?;
    let f = MaskedFixture::recorded("gray", &bytes, None, [128, 96]);
    let req = f.h3_req(
        vec![0],
        BTreeSet::from([CAP_AGENT_HYDRATE_H3.to_owned()]),
        true,
    );
    let answer = hydrate_h3(&req, &|| false)?;
    assert!(color.used() > 0 && gray.used() > 0);
    assert_eq!(answer.budget.decode_work_units, color.used() + gray.used());
    let (pixels, dims) = decode_luma(&decode_base64(&answer.frames[0].jpeg_base64)?);
    assert_eq!(dims, [128, 96]);
    assert_masked_rect_dark(&pixels, 128, 64, 48, "gray");
    Ok(())
}

#[test]
fn admitted_visual_payload_can_exceed_the_ordinary_request_string_limit() -> Test {
    let mut state = 17_u32;
    let pixels: Vec<u8> = (0..384 * 288 * 3)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    let jpeg = encode_jpeg(
        384,
        288,
        &pixels,
        ContentDigest::sha256(&pixels).bytes(),
        EncodeConfig {
            quality: 95,
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes();
    let f = MaskedFixture::recorded("large", &jpeg, None, [384, 288]);
    let mut req = f.h3_req(
        vec![0],
        BTreeSet::from([CAP_AGENT_HYDRATE_H3.to_owned()]),
        true,
    );
    let answer = hydrate_h3(&req, &|| false)?;
    assert!(answer.frames[0].jpeg_base64.len() > 65_536);
    let bytes = answer.to_json().len();
    assert_eq!(answer.budget.serialized_bytes, bytes);
    let tokens = bytes.div_ceil(4) as u64;
    for (limit, expected) in [
        (tokens, ExitIdentity::SUCCESS),
        (tokens - 1, ExitIdentity::AGENT_REFUSED),
    ] {
        req.budget_tokens = Some(limit);
        let (doc, status) = execute_extended(
            &ExtendedHydrationRequest::H3(req.clone()),
            &crate::RequestControl::uncancelled(),
        );
        assert_eq!(status, expected);
        assert_eq!(doc.contains("\"jpegBase64\""), limit == tokens);
        assert_eq!(
            doc.contains(&answer.receipt_digest.to_text()),
            limit == tokens
        );
    }
    Ok(())
}
