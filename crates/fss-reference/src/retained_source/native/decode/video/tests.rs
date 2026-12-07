#![forbid(unsafe_code)]

mod chain;
use super::*;
use crate::ingest::recorded_decode::video_rgb::i420_to_rgb;
use fss_core::{ClockBasis, TimestampNs};
use fss_pack::{BuiltMediaChunk, MediaChunkBuilder};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const AVC: &[u8] =
    include_bytes!("../../../../../../fss-codec-h264/tests/fixtures/decode/m_b_spatial.h264");
const HEVC: &[u8] =
    include_bytes!("../../../../../../fss-codec-h265/tests/fixtures/decode/b_128x96_weighted.h265");

fn chunk(codec: MediaCodec, rows: &[(u64, u16, Vec<u8>)]) -> Test<BuiltMediaChunk> {
    let mut builder = MediaChunkBuilder::new("stream:test", codec, ClockBasis::HostMonotonic)?;
    for (sequence, flags, bytes) in rows {
        builder.push_frame(*sequence, TimestampNs(i128::from(*sequence)), *flags, bytes)?;
    }
    Ok(builder.build()?)
}

#[test]
fn every_predictor_requires_custody_and_a_continuous_bounded_prefix() -> Test {
    let rows = [
        (1, MEDIA_FRAME_FLAG_KEYFRAME, vec![7]),
        (2, 0, vec![8]),
        (3, 0, vec![9]),
    ];
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let clean = chunk(codec, &rows)?;
        let media = MediaChunkView::parse(&clean.bytes)?;
        let observed = std::cell::RefCell::new(Vec::new());
        VideoRange::open(&media, 2, &|| Ok(()), |d| {
            observed.borrow_mut().push(d);
            Ok(())
        })?;
        assert_eq!(*observed.borrow(), clean.frame_digests);
        assert!(
            VideoRange::open(&media, 2, &|| Ok(()), |d| if d == clean.frame_digests[1] {
                Err(Error::CustodyMismatch)
            } else {
                Ok(())
            })
            .is_err()
        );
        assert!(VideoRange::open(&media, 2, &|| Err(Error::Cancelled), |_| Ok(())).is_err());
        for (sequence, flags) in [(4, 0), (3, MEDIA_FRAME_FLAG_DISCONTINUITY)] {
            let mut bad = rows.clone();
            bad[2].0 = sequence;
            bad[2].1 = flags;
            let broken = chunk(codec, &bad)?;
            assert!(
                VideoRange::open(
                    &MediaChunkView::parse(&broken.bytes)?,
                    2,
                    &|| Ok(()),
                    |_| Ok(())
                )
                .is_err()
            );
        }
    }
    let mut rows: Vec<_> = (0..=MAX_FRAMES)
        .map(|i| (i as u64 + 1, 0, vec![7]))
        .collect();
    rows[0].1 = MEDIA_FRAME_FLAG_KEYFRAME;
    let long = chunk(MediaCodec::H264, &rows)?;
    let media = MediaChunkView::parse(&long.bytes)?;
    assert!(VideoRange::open(&media, MAX_FRAMES - 1, &|| Ok(()), |_| Ok(())).is_ok());
    assert!(matches!(
        VideoRange::open(&media, MAX_FRAMES, &|| Ok(()), |_| Ok(())),
        Err(Error::Limit)
    ));
    Ok(())
}

#[test]
fn reordered_avc_and_hevc_return_the_exact_requested_source_picture() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let mut rows = Vec::new();
        let mut access_unit = Vec::new();
        // These reference streams use a single slice per picture and in-band parameters.
        for nal in fss_codec_h264::annex_b_nal_units(bytes) {
            access_unit.extend_from_slice(&[0, 0, 0, 1]);
            access_unit.extend_from_slice(nal);
            let slice = match codec {
                MediaCodec::H264 => matches!(nal[0] & 31, 1 | 5),
                _ => (nal[0] >> 1) & 63 < 32,
            };
            if slice {
                let flags = if rows.is_empty() {
                    MEDIA_FRAME_FLAG_KEYFRAME
                } else {
                    0
                };
                rows.push((
                    rows.len() as u64 + 1,
                    flags,
                    std::mem::take(&mut access_unit),
                ));
            }
        }
        let mut expected = Vec::new();
        macro_rules! whole_stream {
            ($d:expr) => {{
                let mut decoder = $d;
                let mut pictures = decoder.decode_annex_b(bytes)?;
                pictures.extend(decoder.finish()?);
                for p in pictures {
                    let rgb = i420_to_rgb(p.luma(), p.cb(), p.cr(), [p.width(), p.height()])?;
                    expected.push((
                        p.decode_index() as usize,
                        ContentDigest::sha256(&rgb),
                        ContentDigest::sha256(p.luma()),
                        p.width(),
                        p.height(),
                    ));
                }
            }};
        }
        match codec {
            MediaCodec::H264 => whole_stream!(fss_codec_h264::Decoder::new(Default::default())?),
            _ => whole_stream!(fss_codec_h265::Decoder::new(Default::default())?),
        }
        assert_eq!(rows.len(), expected.len());
        assert!(
            expected
                .iter()
                .enumerate()
                .any(|(display, (decode, ..))| display != *decode)
        );
        let source = chunk(codec, &rows)?;
        let media = MediaChunkView::parse(&source.bytes)?;
        for (index, expected_rgb, expected_luma, width, height) in expected {
            let range = VideoRange::open(&media, index, &|| Ok(()), |_| Ok(()))?;
            let (rgb, _, work) = range.decode(
                codec,
                source.frame_digests[index],
                &MaskBinding::NoPolicy,
                &|| Ok(()),
            )?;
            assert_eq!(
                ContentDigest::sha256(&rgb),
                expected_rgb,
                "{codec:?} frame {index}"
            );
            assert_eq!(
                work,
                range.bytes as u64 + (index as u64 + 1) * u64::from(width) * u64::from(height)
            );
            // Camera localization uses original decoded Y, never a reconstruction from
            // privacy-screened RGB. The whole-stream codec is the independent oracle.
            let luma = range.decode_luma(codec, NativeLumaDecodeLimits::default(), &|| Ok(()))?;
            assert_eq!(
                ContentDigest::sha256(&luma.pixels),
                expected_luma,
                "{codec:?} luma {index}"
            );
            assert_eq!(luma.dimensions, [width, height]);
            assert_eq!(luma.work, work);

            // The same requested coding-order picture must survive independent native
            // chunk boundaries, including output reordered by the codec's DPB.
            let chunks = rows[..=index]
                .iter()
                .map(|row| chunk(codec, std::slice::from_ref(row)))
                .collect::<Test<Vec<_>>>()?;
            let views = chunks
                .iter()
                .map(|chunk| MediaChunkView::parse(&chunk.bytes))
                .collect::<Result<Vec<_>, _>>()?;
            let split = VideoRange::open_chain(&views, 0, &|| Ok(()), |_| Ok(()))?;
            let split_luma =
                split.decode_luma(codec, NativeLumaDecodeLimits::default(), &|| Ok(()))?;
            assert_eq!(split_luma.pixels, luma.pixels);
            assert_eq!(split_luma.decoder_identity, luma.decoder_identity);
            assert_eq!(split_luma.work, luma.work);

            for limits in [
                NativeLumaDecodeLimits {
                    max_dimension: width.min(height) - 1,
                    ..Default::default()
                },
                NativeLumaDecodeLimits {
                    max_pixels: u64::from(width) * u64::from(height) - 1,
                    ..Default::default()
                },
                NativeLumaDecodeLimits {
                    max_work_units: split_luma.work - 1,
                    ..Default::default()
                },
            ] {
                assert!(
                    split.decode_luma(codec, limits, &|| Ok(())).is_err(),
                    "{codec:?} must enforce every caller decode bound across the complete prefix"
                );
            }
            assert!(matches!(
                split.decode_luma(codec, NativeLumaDecodeLimits::default(), &|| Err(
                    Error::Cancelled
                )),
                Err(Error::Cancelled)
            ));
        }
    }
    Ok(())
}
