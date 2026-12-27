#![forbid(unsafe_code)]
//! Compressed H.264/AVC and H.265/HEVC Matroska (`.mkv`) mux round-trip, keyframe `Cues`,
//! `ffprobe`/`ffmpeg` lab-oracle verification, and truncated-cluster adversarial suite
//! (`RC-23` / `RC-T16`).

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

use fss_container::demux::{
    DemuxError, DemuxLimits, MatroskaVideo, VideoCodec, length_prefixed_nals,
};
use fss_container::matroska_avc_hevc::{
    CompressedAccessUnit, CompressedVideoTrack, DEFAULT_MKV_TIMESTAMP_SCALE_NS, MKV_CODEC_ID_AVC,
    MKV_CODEC_ID_HEVC, MatroskaAvcHevcConfig, MatroskaMuxError, MatroskaMuxLimits,
    mux_compressed_mkv, parse_cues_from_mkv, split_annex_b_nals,
};

type TestResult = Result<(), Box<dyn Error>>;
type GroupedAccessUnits<'a> = Vec<(bool, Vec<&'a [u8]>)>;
type AvcGroupedStream<'a> = (Vec<u8>, Vec<u8>, GroupedAccessUnits<'a>);
type HevcGroupedStream<'a> = (Vec<u8>, Vec<u8>, Vec<u8>, GroupedAccessUnits<'a>);

/// Groups an Annex-B elementary stream into `(param_sets, access_units)` where each access unit
/// holds its VCL slices (one picture per VCL NAL for these single-slice fixtures).
fn group_avc_stream(annex_b: &[u8]) -> Result<AvcGroupedStream<'_>, Box<dyn Error>> {
    let nals = split_annex_b_nals(annex_b);
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut aus: Vec<(bool, Vec<&[u8]>)> = Vec::new();
    for nal in nals {
        let kind = nal[0] & 0x1F;
        match kind {
            7 => {
                if sps.is_none() {
                    sps = Some(nal.to_vec());
                }
            }
            8 => {
                if pps.is_none() {
                    pps = Some(nal.to_vec());
                }
            }
            1 | 5 => {
                aus.push((kind == 5, vec![nal]));
            }
            _ => {}
        }
    }
    Ok((
        sps.ok_or("missing AVC SPS")?,
        pps.ok_or("missing AVC PPS")?,
        aus,
    ))
}

fn group_hevc_stream(annex_b: &[u8]) -> Result<HevcGroupedStream<'_>, Box<dyn Error>> {
    let nals = split_annex_b_nals(annex_b);
    let mut vps: Option<Vec<u8>> = None;
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut aus: Vec<(bool, Vec<&[u8]>)> = Vec::new();
    for nal in nals {
        if nal.len() < 2 {
            continue;
        }
        let kind = (nal[0] >> 1) & 0x3F;
        match kind {
            32 => {
                if vps.is_none() {
                    vps = Some(nal.to_vec());
                }
            }
            33 => {
                if sps.is_none() {
                    sps = Some(nal.to_vec());
                }
            }
            34 => {
                if pps.is_none() {
                    pps = Some(nal.to_vec());
                }
            }
            0..=9 | 16..=21 => {
                let is_irap = (16..=21).contains(&kind);
                aus.push((is_irap, vec![nal]));
            }
            _ => {}
        }
    }
    Ok((
        vps.ok_or("missing HEVC VPS")?,
        sps.ok_or("missing HEVC SPS")?,
        pps.ok_or("missing HEVC PPS")?,
        aus,
    ))
}

fn temp_mkv_path(tag: &str) -> PathBuf {
    let pid = std::process::id();
    std::env::temp_dir().join(format!("fss_rc23_{tag}_{pid}.mkv"))
}

fn verify_with_ffprobe_and_ffmpeg(
    tag: &str,
    mkv_bytes: &[u8],
    expected_codec_name: &str,
    expected_width: u16,
    expected_height: u16,
    expected_samples: &[CompressedAccessUnit<'_>],
    expected_pix_fmt: &str,
) -> TestResult {
    let require_oracle = std::env::var("FSS_REQUIRE_FFMPEG_ORACLE").is_ok_and(|v| v == "1");
    let ffprobe_ok = Command::new("ffprobe").arg("-version").output().is_ok();
    let ffmpeg_ok = Command::new("ffmpeg").arg("-version").output().is_ok();
    if !ffprobe_ok || !ffmpeg_ok {
        if require_oracle {
            return Err("FSS_REQUIRE_FFMPEG_ORACLE=1 but ffprobe/ffmpeg not available".into());
        }
        return Ok(());
    }

    let path = temp_mkv_path(tag);
    std::fs::write(&path, mkv_bytes)?;

    let probe_res = (|| -> TestResult {
        // 1. Verify stream metadata with ffprobe.
        let out = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,width,height,pix_fmt",
                "-of",
                "default=noprint_wrappers=1:nokey=1",
            ])
            .arg(&path)
            .output()?;
        assert!(
            out.status.success(),
            "ffprobe failed on {tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<String> = String::from_utf8(out.stdout)?
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            lines.len(),
            4,
            "unexpected ffprobe stream output: {lines:?}"
        );
        assert_eq!(lines[0], expected_codec_name);
        assert_eq!(lines[1], expected_width.to_string());
        assert_eq!(lines[2], expected_height.to_string());
        assert_eq!(lines[3], expected_pix_fmt);

        // 2. Verify packet count, PTS, and keyframe flags via ffprobe.
        let pkt_out = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "packet=pts,flags",
                "-of",
                "csv=p=0",
            ])
            .arg(&path)
            .output()?;
        assert!(
            pkt_out.status.success(),
            "ffprobe packet inspection failed on {tag}: {}",
            String::from_utf8_lossy(&pkt_out.stderr)
        );
        let pkt_lines: Vec<String> = String::from_utf8(pkt_out.stdout)?
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            pkt_lines.len(),
            expected_samples.len(),
            "{tag}: ffprobe packet count mismatch"
        );
        for (idx, (line, expected)) in pkt_lines.iter().zip(expected_samples).enumerate() {
            let parts: Vec<&str> = line.split(',').collect();
            assert_eq!(parts.len(), 2, "{tag} pkt {idx}: bad csv {line:?}");
            let pts: u64 = parts[0].parse()?;
            assert_eq!(
                pts, expected.pts_ticks,
                "{tag} pkt {idx}: PTS mismatch vs ffprobe"
            );
            let is_key = parts[1].contains('K');
            assert_eq!(
                is_key, expected.keyframe,
                "{tag} pkt {idx}: keyframe flag mismatch vs ffprobe"
            );
        }

        // 3. Stream-copy back to Annex-B via ffmpeg (zero re-encoding) and verify every VCL NAL
        // payload is byte-identical!
        let (bsf, out_fmt) = if expected_codec_name == "h264" {
            ("h264_mp4toannexb", "h264")
        } else {
            ("hevc_mp4toannexb", "hevc")
        };
        let copy_out = Command::new("ffmpeg")
            .args(["-nostdin", "-v", "error", "-f", "matroska", "-i"])
            .arg(&path)
            .args(["-c:v", "copy", "-bsf:v", bsf, "-f", out_fmt, "-"])
            .output()?;
        assert!(
            copy_out.status.success(),
            "ffmpeg stream-copy failed on {tag}: {}",
            String::from_utf8_lossy(&copy_out.stderr)
        );
        let copied_nals = split_annex_b_nals(&copy_out.stdout);
        let copied_vcl: Vec<&[u8]> = copied_nals
            .into_iter()
            .filter(|nal| {
                if expected_codec_name == "h264" {
                    matches!(nal[0] & 0x1F, 1 | 5)
                } else {
                    let k = (nal[0] >> 1) & 0x3F;
                    k <= 9 || (16..=21).contains(&k)
                }
            })
            .collect();
        let expected_vcl: Vec<&[u8]> = expected_samples
            .iter()
            .flat_map(|s| s.nals.iter().copied())
            .collect();
        assert_eq!(
            copied_vcl.len(),
            expected_vcl.len(),
            "{tag}: copied VCL NAL count mismatch"
        );
        for (i, (got, want)) in copied_vcl.iter().zip(&expected_vcl).enumerate() {
            assert_eq!(
                got, want,
                "{tag}: VCL NAL {i} bytes drifted in ffmpeg stream-copy"
            );
        }

        // 4. Verify ffmpeg decodes every frame from the muxed MKV with 0 errors.
        let dec_out = Command::new("ffmpeg")
            .args(["-nostdin", "-v", "error", "-f", "matroska", "-i"])
            .arg(&path)
            .args(["-f", "null", "-"])
            .output()?;
        assert!(
            dec_out.status.success(),
            "ffmpeg decode failed on {tag}: {}",
            String::from_utf8_lossy(&dec_out.stderr)
        );
        Ok(())
    })();

    let _ = std::fs::remove_file(&path);
    probe_res
}

#[test]
fn mux_avc_high_gop_roundtrips_demux_cues_and_ffmpeg_oracle() -> TestResult {
    let raw = include_bytes!("../../fss-codec-h264/tests/fixtures/decode/ip_100x60_crop.h264");
    let (sps, pps, gop_aus) = group_avc_stream(raw)?;
    assert!(gop_aus.len() >= 2);
    assert!(gop_aus[0].0, "first AVC picture must be IDR");

    // Concatenate two full GOPs so we test multiple Clusters and multiple CuePoints!
    let mut samples = Vec::new();
    let frame_step_ms = 100u64;
    for gop in 0..2u64 {
        for (i, (keyframe, nals)) in gop_aus.iter().enumerate() {
            let ordinal = gop * (gop_aus.len() as u64) + (i as u64);
            samples.push(CompressedAccessUnit {
                pts_ticks: ordinal * frame_step_ms,
                dts_ticks: Some(ordinal * frame_step_ms),
                keyframe: *keyframe,
                nals: nals.clone(),
            });
        }
    }

    let mut config = MatroskaAvcHevcConfig::new(CompressedVideoTrack::Avc {
        width: 100,
        height: 60,
        sps: sps.clone(),
        pps: pps.clone(),
    });
    config.default_duration_ns = Some(frame_step_ms * DEFAULT_MKV_TIMESTAMP_SCALE_NS);
    assert_eq!(config.track.codec_id(), MKV_CODEC_ID_AVC);

    let muxed = mux_compressed_mkv(&config, &samples)?;
    assert_eq!(muxed.sample_count, samples.len());
    assert_eq!(
        muxed.cue_points.len(),
        2,
        "expected 2 GOP keyframe CuePoints"
    );
    assert_eq!(muxed.cluster_offsets.len(), 2);

    // Round-trip via fss-container's strict MatroskaVideo demuxer.
    let parsed = MatroskaVideo::parse(&muxed.bytes, None, DemuxLimits::default())?;
    assert_eq!(parsed.codec(), VideoCodec::Avc);
    assert_eq!(parsed.dimensions(), [100, 60]);
    assert_eq!(parsed.nal_length_bytes(), 4);
    assert_eq!(parsed.timestamp_scale_ns(), DEFAULT_MKV_TIMESTAMP_SCALE_NS);
    assert_eq!(parsed.default_duration_ns(), Some(100_000_000));
    assert_eq!(parsed.parameter_sets().len(), 2);
    assert_eq!(
        &muxed.bytes[parsed.parameter_sets()[0].clone()],
        sps.as_slice()
    );
    assert_eq!(
        &muxed.bytes[parsed.parameter_sets()[1].clone()],
        pps.as_slice()
    );
    assert_eq!(parsed.samples().len(), samples.len());

    for (got, want) in parsed.samples().iter().zip(&samples) {
        assert_eq!(got.timestamp, want.pts_ticks as i64);
        assert_eq!(got.keyframe, want.keyframe);
        assert_eq!(got.contains_idr, want.keyframe);
        let sample_bytes = &muxed.bytes[got.source.clone()];
        let nal_ranges = length_prefixed_nals(sample_bytes, 4)?;
        assert_eq!(nal_ranges.len(), want.nals.len());
        for (r, want_nal) in nal_ranges.iter().zip(&want.nals) {
            assert_eq!(&sample_bytes[r.clone()], *want_nal);
        }
    }

    // Verify serialized Cues parse back and every CueClusterPosition lands on a real Cluster ID.
    let parsed_cues = parse_cues_from_mkv(&muxed.bytes)?;
    assert_eq!(parsed_cues, muxed.cue_points);
    for cue in &parsed_cues {
        let abs = muxed.segment_data_offset + usize::try_from(cue.cluster_position)?;
        assert_eq!(&muxed.bytes[abs..abs + 4], &[0x1F, 0x43, 0xB6, 0x75]);
    }

    // Sealed FFmpeg / ffprobe laboratory oracle check.
    verify_with_ffprobe_and_ffmpeg(
        "avc_high_2gop",
        &muxed.bytes,
        "h264",
        100,
        60,
        &samples,
        "yuv420p",
    )
}

#[test]
fn mux_hevc_main_and_main10_roundtrip_demux_cues_and_ffmpeg_oracle() -> TestResult {
    // 1. 8-bit Main HEVC GOP
    let main_raw = include_bytes!("../../fss-codec-h265/tests/fixtures/decode/f_100x60_full.h265");
    let (vps, sps, pps, main_aus) = group_hevc_stream(main_raw)?;
    assert!(!main_aus.is_empty());
    let main_samples: Vec<CompressedAccessUnit<'_>> = main_aus
        .iter()
        .enumerate()
        .map(|(i, (kf, nals))| CompressedAccessUnit {
            pts_ticks: (i as u64) * 100,
            dts_ticks: Some((i as u64) * 100),
            keyframe: *kf,
            nals: nals.clone(),
        })
        .collect();
    let main_cfg = MatroskaAvcHevcConfig::new(CompressedVideoTrack::Hevc {
        width: 100,
        height: 60,
        vps: vps.clone(),
        sps: sps.clone(),
        pps: pps.clone(),
        bit_depth: 8,
    });
    assert_eq!(main_cfg.track.codec_id(), MKV_CODEC_ID_HEVC);
    let main_mux = mux_compressed_mkv(&main_cfg, &main_samples)?;
    let parsed_main = MatroskaVideo::parse(&main_mux.bytes, None, DemuxLimits::default())?;
    assert_eq!(parsed_main.codec(), VideoCodec::Hevc);
    assert_eq!(parsed_main.dimensions(), [100, 60]);
    assert_eq!(parsed_main.parameter_sets().len(), 3);
    assert_eq!(
        &main_mux.bytes[parsed_main.parameter_sets()[0].clone()],
        vps.as_slice()
    );
    assert_eq!(
        &main_mux.bytes[parsed_main.parameter_sets()[1].clone()],
        sps.as_slice()
    );
    assert_eq!(
        &main_mux.bytes[parsed_main.parameter_sets()[2].clone()],
        pps.as_slice()
    );
    assert_eq!(parse_cues_from_mkv(&main_mux.bytes)?, main_mux.cue_points);
    verify_with_ffprobe_and_ffmpeg(
        "hevc_main8",
        &main_mux.bytes,
        "hevc",
        100,
        60,
        &main_samples,
        "yuv420p",
    )?;

    // 2. 10-bit Main10 HEVC GOP with B-frame reordered PTS!
    let m10_raw =
        include_bytes!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.h265");
    let (v10, s10, p10, m10_aus) = group_hevc_stream(m10_raw)?;
    assert_eq!(m10_aus.len(), 8);
    // Display order PTS for an I-P-B-B GOP (decode indices 0..8 -> PTS 0, 300, 100, 200, 600, 400, 500, 700).
    let reordered_pts: [u64; 8] = [0, 300, 100, 200, 600, 400, 500, 700];
    let m10_samples: Vec<CompressedAccessUnit<'_>> = m10_aus
        .iter()
        .enumerate()
        .map(|(i, (kf, nals))| CompressedAccessUnit {
            pts_ticks: reordered_pts[i],
            dts_ticks: Some((i as u64) * 100),
            keyframe: *kf,
            nals: nals.clone(),
        })
        .collect();
    let m10_cfg = MatroskaAvcHevcConfig::new(CompressedVideoTrack::Hevc {
        width: 128,
        height: 96,
        vps: v10,
        sps: s10,
        pps: p10,
        bit_depth: 10,
    });
    let m10_mux = mux_compressed_mkv(&m10_cfg, &m10_samples)?;
    let parsed_m10 = MatroskaVideo::parse(&m10_mux.bytes, None, DemuxLimits::default())?;
    assert_eq!(parsed_m10.codec(), VideoCodec::Hevc);
    assert_eq!(parsed_m10.dimensions(), [128, 96]);
    assert_eq!(parsed_m10.samples().len(), 8);
    for (got, want) in parsed_m10.samples().iter().zip(&m10_samples) {
        assert_eq!(got.timestamp, want.pts_ticks as i64);
        assert_eq!(got.keyframe, want.keyframe);
    }
    let cues_10 = parse_cues_from_mkv(&m10_mux.bytes)?;
    assert_eq!(cues_10.len(), 1);
    assert_eq!(cues_10[0].cue_time_ticks, 0);
    verify_with_ffprobe_and_ffmpeg(
        "hevc_main10",
        &m10_mux.bytes,
        "hevc",
        128,
        96,
        &m10_samples,
        "yuv420p10le",
    )
}

#[test]
fn truncated_cluster_and_hostile_mux_inputs_fail_closed() -> TestResult {
    let raw = include_bytes!("../../fss-codec-h264/tests/fixtures/decode/ip_100x60_crop.h264");
    let (sps, pps, gop_aus) = group_avc_stream(raw)?;
    let cfg = MatroskaAvcHevcConfig::new(CompressedVideoTrack::Avc {
        width: 100,
        height: 60,
        sps: sps.clone(),
        pps: pps.clone(),
    });

    // Empty stream -> EmptyStream
    assert_eq!(
        mux_compressed_mkv(&cfg, &[]),
        Err(MatroskaMuxError::EmptyStream)
    );

    // Non-IDR first sample -> RandomAccessRequired
    let non_idr = CompressedAccessUnit {
        pts_ticks: 0,
        dts_ticks: Some(0),
        keyframe: false,
        nals: gop_aus[1].1.clone(),
    };
    assert_eq!(
        mux_compressed_mkv(&cfg, &[non_idr]),
        Err(MatroskaMuxError::RandomAccessRequired)
    );

    // Lying keyframe flag on non-IDR -> RandomAccessRequired
    let lying_kf = CompressedAccessUnit {
        pts_ticks: 0,
        dts_ticks: Some(0),
        keyframe: true,
        nals: gop_aus[1].1.clone(),
    };
    assert_eq!(
        mux_compressed_mkv(&cfg, &[lying_kf]),
        Err(MatroskaMuxError::RandomAccessRequired)
    );

    // Non-monotonic DTS -> Timeline
    let bad_dts = vec![
        CompressedAccessUnit {
            pts_ticks: 100,
            dts_ticks: Some(100),
            keyframe: true,
            nals: gop_aus[0].1.clone(),
        },
        CompressedAccessUnit {
            pts_ticks: 200,
            dts_ticks: Some(50),
            keyframe: false,
            nals: gop_aus[1].1.clone(),
        },
    ];
    assert_eq!(
        mux_compressed_mkv(&cfg, &bad_dts),
        Err(MatroskaMuxError::Timeline)
    );

    // Output byte limit -> Limit
    let mut tight_cfg = cfg.clone();
    tight_cfg.limits = MatroskaMuxLimits {
        max_output_bytes: 256,
        ..MatroskaMuxLimits::default()
    };
    let valid_samples: Vec<CompressedAccessUnit<'_>> = gop_aus
        .iter()
        .enumerate()
        .map(|(i, (kf, nals))| CompressedAccessUnit {
            pts_ticks: (i as u64) * 100,
            dts_ticks: Some((i as u64) * 100),
            keyframe: *kf,
            nals: nals.clone(),
        })
        .collect();
    assert_eq!(
        mux_compressed_mkv(&tight_cfg, &valid_samples),
        Err(MatroskaMuxError::Limit)
    );

    // Truncated cluster in serialized MKV: strict parse refuses Truncated; tail recovery keeps
    // only complete prior blocks with zero panics!
    let muxed = mux_compressed_mkv(&cfg, &valid_samples)?;
    let truncated = &muxed.bytes[..muxed.bytes.len() - 40];
    let strict_err = MatroskaVideo::parse(truncated, None, DemuxLimits::default())
        .expect_err("truncated cluster must fail closed in strict parse");
    assert_eq!(strict_err, DemuxError::Truncated);
    let recovered =
        MatroskaVideo::parse_recovering_tail(truncated, None, DemuxLimits::default(), &mut || {
            Ok(())
        })?;
    assert!(recovered.truncated_tail().is_some());
    assert!(recovered.samples().len() <= valid_samples.len());
    assert!(!recovered.samples().is_empty());
    Ok(())
}
