#![forbid(unsafe_code)]
//! Real reordered pictures and global custody/work bounds across FSMC boundaries.

use super::*;

fn fixture_rows(codec: MediaCodec) -> Vec<(u64, u16, Vec<u8>)> {
    let bytes = if codec == MediaCodec::H264 { AVC } else { HEVC };
    let mut rows = Vec::new();
    let mut sample = Vec::new();
    // These sealed decoder fixtures have one complete slice per access unit.
    for nal in fss_codec_h264::annex_b_nal_units(bytes) {
        sample.extend_from_slice(&[0, 0, 0, 1]);
        sample.extend_from_slice(nal);
        let (slice, key) = if codec == MediaCodec::H264 {
            (matches!(nal[0] & 31, 1 | 5), nal[0] & 31 == 5)
        } else {
            (
                (nal[0] >> 1) & 63 < 32,
                matches!((nal[0] >> 1) & 63, 16..=21),
            )
        };
        if slice {
            rows.push((
                rows.len() as u64 + 1,
                if key { MEDIA_FRAME_FLAG_KEYFRAME } else { 0 },
                std::mem::take(&mut sample),
            ));
        }
    }
    assert!(rows.len() >= 5);
    assert_ne!(rows[0].1 & MEDIA_FRAME_FLAG_KEYFRAME, 0);
    assert!(
        rows[1..5]
            .iter()
            .all(|row| row.1 & MEDIA_FRAME_FLAG_KEYFRAME == 0)
    );
    rows
}

fn views(chunks: &[BuiltMediaChunk]) -> Test<Vec<MediaChunkView<'_>>> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.push(MediaChunkView::parse(&chunk.bytes)?);
    }
    Ok(out)
}

#[test]
fn split_reordered_avc_and_hevc_match_one_chunk_pixels_work_and_exact_spans() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let rows = fixture_rows(codec);
        let whole = chunk(codec, &rows[..5])?;
        let whole_media = MediaChunkView::parse(&whole.bytes)?;
        let whole_range = VideoRange::open(&whole_media, 4, &|| Ok(()), |_| Ok(()))?;
        let expected = whole_range.decode(
            codec,
            whole.frame_digests[4],
            &MaskBinding::NoPolicy,
            &|| Ok(()),
        )?;
        let split = [
            chunk(codec, &rows[..2])?,
            chunk(codec, &rows[2..4])?,
            chunk(codec, &rows[4..5])?,
        ];
        let media = views(&split)?;
        let observed = std::cell::RefCell::new(Vec::new());
        let range = VideoRange::open_chain(&media, 0, &|| Ok(()), |digest| {
            observed.borrow_mut().push(digest);
            Ok(())
        })?;
        assert_eq!(*observed.borrow(), whole.frame_digests);
        assert_eq!(
            range.spans(),
            &[
                ChunkSpan {
                    chunk_index: 0,
                    first_frame_index: 0,
                    frame_count: 2
                },
                ChunkSpan {
                    chunk_index: 1,
                    first_frame_index: 0,
                    frame_count: 2
                },
                ChunkSpan {
                    chunk_index: 2,
                    first_frame_index: 0,
                    frame_count: 1
                },
            ]
        );
        let actual = range.decode(
            codec,
            split[2].frame_digests[0],
            &MaskBinding::NoPolicy,
            &|| Ok(()),
        )?;
        assert_eq!(
            actual.0, expected.0,
            "{codec:?}: selected B/P picture is bound to decode order"
        );
        assert_eq!(actual.1.decoder, expected.1.decoder);
        assert_eq!(actual.1.dimensions, expected.1.dimensions);
        assert_eq!(
            actual.2, expected.2,
            "discarded predictor and flush work is charged"
        );
    }
    Ok(())
}

#[test]
fn predecessor_uses_only_the_suffix_from_its_actual_local_reset() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let rows = fixture_rows(codec);
        let older = chunk(
            codec,
            &[
                (1, 0, rows[1].2.clone()),
                (2, MEDIA_FRAME_FLAG_KEYFRAME, rows[0].2.clone()),
            ],
        )?;
        let newer = chunk(
            codec,
            &[(3, 0, rows[1].2.clone()), (4, 0, rows[2].2.clone())],
        )?;
        let chunks = [older, newer];
        let media = views(&chunks)?;
        let consumed = std::cell::RefCell::new(Vec::new());
        let range = VideoRange::open_chain(&media, 1, &|| Ok(()), |digest| {
            consumed.borrow_mut().push(digest);
            Ok(())
        })?;
        assert_eq!(
            range.spans(),
            &[
                ChunkSpan {
                    chunk_index: 0,
                    first_frame_index: 1,
                    frame_count: 1
                },
                ChunkSpan {
                    chunk_index: 1,
                    first_frame_index: 0,
                    frame_count: 2
                },
            ]
        );
        assert_eq!(
            *consumed.borrow(),
            vec![
                chunks[0].frame_digests[1],
                chunks[1].frame_digests[0],
                chunks[1].frame_digests[1],
            ]
        );
        let original = chunk(codec, &rows[..3])?;
        let original_media = MediaChunkView::parse(&original.bytes)?;
        let baseline = VideoRange::open(&original_media, 2, &|| Ok(()), |_| Ok(()))?.decode(
            codec,
            original.frame_digests[2],
            &MaskBinding::NoPolicy,
            &|| Ok(()),
        )?;
        let actual = range.decode(
            codec,
            chunks[1].frame_digests[1],
            &MaskBinding::NoPolicy,
            &|| Ok(()),
        )?;
        assert_eq!(actual.0, baseline.0);
        assert_eq!(actual.2, baseline.2);
    }
    Ok(())
}

#[test]
fn frame_limit_is_global_across_chunks_and_refuses_before_more_reads() -> Test {
    let rows: Vec<_> = (0..=MAX_FRAMES)
        .map(|index| {
            (
                index as u64 + 1,
                if index == 0 {
                    MEDIA_FRAME_FLAG_KEYFRAME
                } else {
                    0
                },
                vec![7],
            )
        })
        .collect();
    let chunks = [
        chunk(MediaCodec::H264, &rows[..32])?,
        chunk(MediaCodec::H264, &rows[32..MAX_FRAMES])?,
        chunk(MediaCodec::H264, &rows[MAX_FRAMES..])?,
    ];
    let media = views(&chunks)?;
    assert!(VideoRange::open_chain(&media[..2], 31, &|| Ok(()), |_| Ok(())).is_ok());
    assert!(matches!(
        VideoRange::open_chain(&media, 0, &|| Ok(()), |_| Ok(())),
        Err(Error::Limit)
    ));
    let mut scan = PrefixScan::default();
    assert!(scan.include(&media[2], 0, &|| Ok(()))?.is_none());
    assert!(scan.include(&media[1], 31, &|| Ok(()))?.is_none());
    // The next included frame remains contiguous with source sequence33.
    let prefix = chunk(MediaCodec::H264, &rows[1..32])?;
    let prefix = MediaChunkView::parse(&prefix.bytes)?;
    assert!(scan.include(&prefix, 30, &|| Ok(()))?.is_none());
    assert!(matches!(scan.admit_predecessor(), Err(Error::Limit)));
    Ok(())
}

#[test]
fn encoded_byte_limit_is_global_across_multiple_small_native_objects() -> Test {
    let older = chunk(
        MediaCodec::H264,
        &[(1, MEDIA_FRAME_FLAG_KEYFRAME, vec![7; MAX_BYTES / 2])],
    )?;
    let newer = chunk(MediaCodec::H264, &[(2, 0, vec![8; MAX_BYTES / 2])])?;
    let overflow = chunk(MediaCodec::H264, &[(3, 0, vec![9])])?;
    let chunks = [older, newer, overflow];
    let media = views(&chunks)?;
    let range = VideoRange::open_chain(&media[..2], 0, &|| Ok(()), |_| Ok(()))?;
    assert_eq!(range.bytes, MAX_BYTES);
    assert!(matches!(
        VideoRange::open_chain(&media, 0, &|| Ok(()), |_| Ok(())),
        Err(Error::Limit)
    ));
    Ok(())
}

#[test]
fn chunk_edges_preserve_identity_time_continuity_and_all_predictor_custody() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let older = chunk(codec, &[(1, MEDIA_FRAME_FLAG_KEYFRAME, vec![7])])?;
        for fault in [
            "sequence",
            "time",
            "discontinuity",
            "stream",
            "codec",
            "clock",
        ] {
            let other_codec = if codec == MediaCodec::H264 {
                MediaCodec::H265
            } else {
                MediaCodec::H264
            };
            let mut builder = MediaChunkBuilder::new(
                if fault == "stream" {
                    "stream:other"
                } else {
                    "stream:test"
                },
                if fault == "codec" { other_codec } else { codec },
                if fault == "clock" {
                    ClockBasis::UtcDisciplined
                } else {
                    ClockBasis::HostMonotonic
                },
            )?;
            builder.push_frame(
                if fault == "sequence" { 3 } else { 2 },
                TimestampNs(if fault == "time" { 0 } else { 2 }),
                if fault == "discontinuity" {
                    MEDIA_FRAME_FLAG_DISCONTINUITY
                } else {
                    0
                },
                &[8],
            )?;
            let newer = builder.build()?;
            let chunks = [
                MediaChunkView::parse(&older.bytes)?,
                MediaChunkView::parse(&newer.bytes)?,
            ];
            assert!(
                VideoRange::open_chain(&chunks, 0, &|| Ok(()), |_| Ok(())).is_err(),
                "{codec:?}/{fault}"
            );
        }
        let newer = chunk(codec, &[(2, 0, vec![8])])?;
        let chunks = [
            MediaChunkView::parse(&older.bytes)?,
            MediaChunkView::parse(&newer.bytes)?,
        ];
        assert!(
            VideoRange::open_chain(&chunks, 0, &|| Ok(()), |digest| {
                if digest == older.frame_digests[0] {
                    Err(Error::CustodyMismatch)
                } else {
                    Ok(())
                }
            })
            .is_err()
        );
        assert!(matches!(
            VideoRange::open_chain(&chunks, 0, &|| Err(Error::Cancelled), |_| Ok(())),
            Err(Error::Cancelled)
        ));
    }
    Ok(())
}

#[test]
fn predecessor_keyframe_flags_cannot_substitute_for_native_reset_configuration() -> Test {
    for codec in [MediaCodec::H264, MediaCodec::H265] {
        let rows = fixture_rows(codec);
        for false_start in ["p_picture", "missing_parameters"] {
            let first = if false_start == "p_picture" {
                rows[1].2.clone()
            } else {
                let mut bytes = Vec::new();
                for nal in fss_codec_h264::annex_b_nal_units(&rows[0].2) {
                    let parameter = if codec == MediaCodec::H264 {
                        matches!(nal[0] & 31, 7 | 8)
                    } else {
                        matches!((nal[0] >> 1) & 63, 32..=34)
                    };
                    if !parameter {
                        bytes.extend_from_slice(&[0, 0, 0, 1]);
                        bytes.extend_from_slice(nal);
                    }
                }
                bytes
            };
            let chunks = [
                chunk(codec, &[(1, MEDIA_FRAME_FLAG_KEYFRAME, first)])?,
                chunk(codec, &[(2, 0, rows[2].2.clone())])?,
            ];
            let media = views(&chunks)?;
            let range = VideoRange::open_chain(&media, 0, &|| Ok(()), |_| Ok(()))?;
            assert!(
                range
                    .decode(
                        codec,
                        chunks[1].frame_digests[0],
                        &MaskBinding::NoPolicy,
                        &|| Ok(())
                    )
                    .is_err(),
                "{codec:?}/{false_start}"
            );
        }
    }
    Ok(())
}
