#![forbid(unsafe_code)]
//! Fail-closed H.264 interlaced / MBAFF / 4:2:2 classification & degraded `CoverageWitness`
//! verification against real FFmpeg-generated fixtures (`RC-23` / `RC-T16`).

use std::error::Error;

use fss_codec_h264::{DecodeStatus, Decoder, DecoderLimits, UnsupportedFeature};
use fss_core::KnowledgeState;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn interlaced_paff_mbaff_and_422_fail_closed_with_degraded_coverage_witness() -> TestResult {
    let cases: &[(&str, &[u8], &[UnsupportedFeature])] = &[
        (
            "interlaced_paff",
            include_bytes!("fixtures/decode/unsupported_interlaced_paff.h264"),
            &[UnsupportedFeature::Interlaced],
        ),
        (
            "mbaff",
            include_bytes!("fixtures/decode/unsupported_mbaff.h264"),
            &[UnsupportedFeature::Interlaced],
        ),
        (
            "high_422",
            include_bytes!("fixtures/decode/unsupported_422.h264"),
            &[
                UnsupportedFeature::Profile,
                UnsupportedFeature::SampleFormat,
            ],
        ),
    ];

    for &(name, stream, allowed_features) in cases {
        let mut decoder = Decoder::new(DecoderLimits::default())?;
        let status = decoder.decode_annex_b_with_status(stream);
        match status {
            DecodeStatus::UnsupportedProfileFailClosed {
                feature,
                coverage_witness,
            } => {
                assert!(
                    allowed_features.contains(&feature),
                    "{name}: unexpected unsupported feature {feature:?}"
                );
                assert_eq!(
                    coverage_witness.knowledge_state,
                    KnowledgeState::NotObservable,
                    "{name}: coverage witness must be NotObservable"
                );
                assert!(
                    !coverage_witness.certifies_absence,
                    "{name}: degraded witness must NEVER certify absence"
                );
                assert_eq!(coverage_witness.feature, feature);
                assert_eq!(
                    decoder.pictures_decoded(),
                    0,
                    "{name}: zero garbled pixels may be decoded"
                );
                assert!(
                    decoder.next_output().is_none(),
                    "{name}: output queue must remain empty"
                );
            }
            other => {
                return Err(format!(
                    "{name}: expected UnsupportedProfileFailClosed, got {other:?}"
                )
                .into());
            }
        }
    }

    // Contrast: progressive 8-bit 4:2:0 stream decodes cleanly as DecodeStatus::Decoded.
    let progressive = include_bytes!("fixtures/decode/ip_100x60_crop.h264");
    let mut decoder = Decoder::new(DecoderLimits::default())?;
    match decoder.decode_annex_b_with_status(progressive) {
        DecodeStatus::Decoded(pics) => {
            assert!(!pics.is_empty(), "progressive stream must emit pictures");
        }
        other => {
            return Err(format!("progressive stream expected Decoded, got {other:?}").into());
        }
    }
    Ok(())
}
