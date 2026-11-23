#![forbid(unsafe_code)]
//! Vertical integration, fault, cancellation, stale-generation, pressure, and container round-trip
//! contract suite for the pure-Rust keyframe-aware chunker (`FSS-056` / `fss-x4a.12.5`).
//!
//! Composes checked-in AVC (`baseline.264`, `high_cropped.264`) and HEVC (`remux_main8.nals.hex`)
//! fixtures through:
//! `H264/H265Depacketizer -> Avc/HevcAssembler -> Avc/HevcKeyframeChunker -> Avc/HevcMuxer -> AvcMp4 demux`.
//!
//! No-Claim: verifies checked-in AVC/HEVC fixtures and deterministic fault schedules; does not
//! certify live camera connectivity, decoder conformance, or aggregate GATE-040 release authority.

#[allow(dead_code)]
mod common;

use std::cell::Cell;
use std::time::Instant;

use common::{BASELINE, Error, HIGH, KEY, groups};
use fss_container::demux::{AvcMp4, DemuxLimits, VideoCodec};
use fss_container::{AvcMuxer, HevcMuxer, Mp4Limits, TimedAvcPicture, TimedHevcPicture};
use fss_core::ContentDigest;
use fss_packet::avc::AvcPictureGroup;
use fss_packet::chunker::{
    AvcKeyframeChunker, ChunkSample, ChunkStep, ChunkerCodec, ChunkerError, ChunkerGenerationLease,
    ChunkerPolicy, ChunkerState, FlushOutcome, HevcKeyframeChunker, KeyframeChunk,
    LeadingNonKeyframePolicy,
};
use fss_packet::hevc::{
    HevcAssembler, HevcAssemblyLimits, HevcAssemblyStep, HevcConfiguration,
    HevcConfigurationLimits, HevcPictureGroup,
};
use fss_packet::{H265Depacketizer, H265Limits, PacketLimits, RtpPacket, StreamKey};

type TestResult = Result<(), Error>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

const HEVC_KEY: StreamKey = StreamKey {
    ingress: 2,
    generation: 5,
    ssrc: 99,
};
const HEVC_FIXTURE: &str = include_str!("../../../tests/fixtures/media/hevc/remux_main8.nals.hex");

fn decode_hex(s: &str) -> Vec<u8> {
    let compact: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    compact
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let digit = |b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => 0,
            };
            digit(p[0]) * 16 + digit(p[1])
        })
        .collect()
}

fn hevc_nals() -> Vec<Vec<u8>> {
    HEVC_FIXTURE
        .lines()
        .filter(|l| !l.is_empty())
        .map(decode_hex)
        .collect()
}

fn hevc_config() -> Result<HevcConfiguration, Error> {
    let n = hevc_nals();
    Ok(HevcConfiguration::parse(
        &n[0],
        &n[1],
        &n[2],
        HevcConfigurationLimits::default(),
    )?)
}

/// Builds `gop_repeats` sequential AVC GOPs with strictly advancing RTP packet sequences.
fn build_avc_gops(
    data: &[u8],
    key: StreamKey,
    gop_repeats: usize,
) -> Result<Vec<AvcPictureGroup>, Error> {
    let mut single = Vec::new();
    let mut at = 0;
    let mut start = None;
    while at + 3 <= data.len() {
        let prefix = if data.get(at..at + 4) == Some(&[0, 0, 0, 1]) {
            4
        } else if data[at..at + 3] == [0, 0, 1] {
            3
        } else {
            0
        };
        if prefix != 0 {
            if let Some(begin) = start {
                let mut end = at;
                while end > begin && data[end - 1] == 0 {
                    end -= 1;
                }
                if begin < end {
                    single.push(&data[begin..end]);
                }
            }
            start = Some(at + prefix);
            at += prefix;
        } else {
            at += 1;
        }
    }
    if let Some(begin) = start
        && begin < data.len()
    {
        single.push(&data[begin..]);
    }

    let syntax = fss_packet::avc::AvcSyntaxLimits::default();
    let sps = fss_packet::avc::parse_sps(single[0], syntax)?;
    let pps = fss_packet::avc::parse_pps(single[1], &sps, syntax)?;
    let mut assembler = fss_packet::avc::AvcAssembler::new(
        key,
        sps,
        pps,
        syntax,
        fss_packet::avc::AvcAssemblyLimits::default(),
    )?;
    let mut dep = fss_packet::H264Depacketizer::new(
        key,
        96,
        fss_packet::H264Mode::NonInterleaved,
        fss_packet::H264Limits::default(),
    )?;
    let mut out = Vec::new();
    let mut seq: u64 = 0;
    let mut frame: u32 = 0;

    for _ in 0..gop_repeats {
        for nal in &single {
            seq += 1;
            let is_vcl = matches!(nal[0] & 31, 1 | 5);
            let mut wire = vec![0x80, 96 | if is_vcl { 128 } else { 0 }];
            wire.extend_from_slice(&(seq as u16).to_be_bytes());
            wire.extend_from_slice(&(frame * 3600).to_be_bytes());
            wire.extend_from_slice(&key.ssrc.to_be_bytes());
            wire.extend_from_slice(nal);
            let packet = RtpPacket::parse(&wire, PacketLimits::default())?;
            for unit in dep.push(key, seq, packet, seq)?.nals {
                match assembler.push(unit, seq) {
                    fss_packet::avc::AvcAssemblyStep::Accepted(step) => {
                        if let Some(picture) = step.picture {
                            out.push(picture);
                        }
                    }
                    fss_packet::avc::AvcAssemblyStep::Refused(r) => return Err(r.reason.into()),
                }
            }
            if is_vcl {
                frame += 1;
            }
        }
    }
    if let Some(tail) = assembler.finish(seq + 1)?.picture {
        out.push(tail);
    }
    Ok(out)
}

/// Builds `repeats` sequential 4-picture HEVC GOPs (each containing 2 IDRs + 2 trailing pictures).
fn build_hevc_gops(key: StreamKey, repeats: usize) -> Result<Vec<HevcPictureGroup>, Error> {
    let raw_nals = hevc_nals();
    let base_ts = [
        0u32, 0, 0, 0, 18_000, 36_000, 36_000, 36_000, 36_000, 54_000,
    ];
    let mut dep = H265Depacketizer::new(key, 96, 0, H265Limits::default())?;
    let mut assembler = HevcAssembler::new(key, HevcAssemblyLimits::default())?;
    let mut out = Vec::new();
    let mut seq: u64 = 0;

    for rep in 0..repeats {
        let ts_offset = (rep as u32) * 72_000;
        for (ts, payload) in base_ts.iter().zip(raw_nals.iter()) {
            seq += 1;
            let mut wire = vec![0x80, 96 | 128];
            wire.extend_from_slice(&(seq as u16).to_be_bytes());
            wire.extend_from_slice(&(ts + ts_offset).to_be_bytes());
            wire.extend_from_slice(&key.ssrc.to_be_bytes());
            wire.extend_from_slice(payload);
            let packet = RtpPacket::parse(&wire, PacketLimits::default())?;
            for nal in dep.push(key, seq, packet, seq)?.nals {
                match assembler.push(nal, seq) {
                    HevcAssemblyStep::Accepted(step) => {
                        if let Some(p) = step.picture {
                            out.push(p);
                        }
                    }
                    HevcAssemblyStep::Refused(r) => return Err(r.reason.into()),
                }
            }
        }
    }
    // Close final group with explicit synthetic EOS NAL at the final picture's RTP timestamp.
    seq += 1;
    let final_ts = (repeats.saturating_sub(1) as u32) * 72_000 + 54_000;
    let mut eos = vec![0x80, 96 | 128];
    eos.extend_from_slice(&(seq as u16).to_be_bytes());
    eos.extend_from_slice(&final_ts.to_be_bytes());
    eos.extend_from_slice(&key.ssrc.to_be_bytes());
    eos.extend_from_slice(&[0x48, 1, 0x80]);
    let packet = RtpPacket::parse(&eos, PacketLimits::default())?;
    for nal in dep.push(key, seq, packet, seq)?.nals {
        match assembler.push(nal, seq) {
            HevcAssemblyStep::Accepted(step) => {
                if let Some(p) = step.picture {
                    out.push(p);
                }
            }
            HevcAssemblyStep::Refused(r) => return Err(r.reason.into()),
        }
    }
    Ok(out)
}

fn mux_avc_chunk(
    muxer: &mut AvcMuxer,
    chunk: &KeyframeChunk<AvcPictureGroup>,
) -> Result<fss_container::AvcFragment, Error> {
    let timed: Vec<TimedAvcPicture<'_>> = chunk
        .samples()
        .iter()
        .map(|s| TimedAvcPicture {
            picture: &s.picture,
            decode_time: s.decode_time,
            duration: s.duration,
            composition_offset: s.composition_offset,
        })
        .collect();
    Ok(muxer.fragment(&timed)?)
}

fn mux_hevc_chunk(
    muxer: &mut HevcMuxer,
    chunk: &KeyframeChunk<HevcPictureGroup>,
) -> Result<fss_container::HevcFragment, Error> {
    let timed: Vec<TimedHevcPicture<'_>> = chunk
        .samples()
        .iter()
        .map(|s| TimedHevcPicture {
            picture: &s.picture,
            decode_time: s.decode_time,
            duration: s.duration,
            composition_offset: s.composition_offset,
        })
        .collect();
    Ok(muxer.fragment(&timed)?)
}

#[test]
fn avc_keyframe_chunker_cuts_only_on_idr_coalesces_short_gops_and_roundtrips_mp4() -> TestResult {
    // 3 repeats of baseline.264 ([IDR, P, P, IDR]) = 12 pictures (IDRs at 0, 3, 4, 7, 8, 11),
    // each 3600 ticks (40ms @ 90kHz). With target_duration_ticks = 20_000, chunk 1 coalesces
    // short GOPs across IDRs 0, 3, 4 up to 7 samples (25_200 ticks >= 20_000), then cuts at
    // IDR #7 and flushes chunk 2 (5 samples, 3 keyframes, 18_000 ticks, end_of_stream = true).
    let pictures = build_avc_gops(BASELINE, KEY, 3)?;
    assert_eq!(pictures.len(), 12);
    let lease = ChunkerGenerationLease::new(KEY)?;
    let policy = ChunkerPolicy {
        target_duration_ticks: 20_000,
        max_duration_ticks: 60_000,
        ..ChunkerPolicy::default()
    };
    let sps = pictures[0].sps().clone();
    let pps = pictures[0].pps().clone();
    let mut chunker = AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), policy)?;
    let mut muxer = AvcMuxer::new(KEY, sps, pps, 90_000, Mp4Limits::default())?;

    let mut chunks = Vec::new();
    for (idx, picture) in pictures.into_iter().enumerate() {
        let sample = ChunkSample {
            picture,
            decode_time: idx as u64 * 3600,
            duration: 3600,
            composition_offset: 0,
        };
        match chunker.push(sample, || KEY.generation, || false)? {
            ChunkStep::Buffered { .. } => {}
            ChunkStep::Emitted(chunk) => chunks.push(*chunk),
            ChunkStep::OmittedPreKeyframe(_) => return Err("unexpected omission".into()),
        }
    }
    match chunker.flush(|| KEY.generation, || false)? {
        FlushOutcome::Emitted(chunk) => chunks.push(*chunk),
        FlushOutcome::Empty => return Err("expected final chunk on flush".into()),
    }

    assert_eq!(chunker.state(), ChunkerState::Drained);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].receipt().sequence, 1);
    assert_eq!(chunks[0].receipt().sample_count, 7);
    assert_eq!(chunks[0].receipt().keyframe_count, 3);
    assert_eq!(chunks[0].receipt().duration_ticks, 25_200);
    assert!(!chunks[0].receipt().end_of_stream);
    assert!(!chunks[0].may_claim_source_evidence());
    assert!(!chunks[0].receipt().may_claim_source_evidence());
    assert_eq!(
        chunks[0].receipt().receipt_sha256,
        chunks[0].receipt().compute_digest()
    );

    assert_eq!(chunks[1].receipt().sequence, 2);
    assert_eq!(chunks[1].receipt().sample_count, 5);
    assert_eq!(chunks[1].receipt().keyframe_count, 3);
    assert_eq!(chunks[1].receipt().first_decode_time, 25_200);
    assert_eq!(chunks[1].receipt().duration_ticks, 18_000);
    assert!(chunks[1].receipt().end_of_stream);
    assert!(chunks[1].receipt().timeline_gap.is_none());

    // Verify full container mux + native MP4 demux roundtrip across emitted chunks.
    let mut mp4_stream = muxer.initialization().bytes().to_vec();
    for chunk in &chunks {
        assert!(chunk.samples()[0].picture.identity().idr_pic_id().is_some());
        let fragment = mux_avc_chunk(&mut muxer, chunk)?;
        mp4_stream.extend_from_slice(fragment.bytes());
        println!(
            "{}",
            chunk.receipt().to_jsonl_line(
                "avc-coalesce-and-cut",
                "cargo test -p fss-container --test keyframe_chunker_contract"
            )
        );
    }
    let parsed = AvcMp4::parse(&mp4_stream, None, DemuxLimits::default())?;
    assert_eq!(parsed.codec(), VideoCodec::Avc);
    assert_eq!(parsed.samples().len(), 12);
    assert!(parsed.samples()[0].sync_sample && parsed.samples()[0].contains_idr);
    assert!(parsed.samples()[7].sync_sample && parsed.samples()[7].contains_idr);

    // Verify accounting totals match emitted chunks exactly.
    let acc = chunker.accounting();
    assert_eq!(acc.accepted_pictures, 12);
    assert_eq!(acc.emitted_chunks, 2);
    assert_eq!(acc.omitted_pre_keyframe_pictures, 0);
    assert_eq!(acc.peak_buffered_pictures, 7);
    emit_caplog(
        "avc_idr_coalesce_mp4_roundtrip",
        Instant::now(),
        "{\"chunks\":2,\"samples\":12,\"omitted\":0}",
        &format!(
            "{{\"chunks\":{},\"samples\":{},\"omitted\":{}}}",
            chunks.len(),
            parsed.samples().len(),
            acc.omitted_pre_keyframe_pictures
        ),
    );
    Ok(())
}

#[test]
fn avc_high_b_pictures_preserve_signed_composition_offsets_and_determinism() -> TestResult {
    let start = Instant::now();
    let pts_per_gop = [0u64, 10_800, 3_600, 7_200, 18_000, 14_400];
    let run_once = || -> Result<Vec<[u8; 32]>, Error> {
        let pictures = build_avc_gops(HIGH, KEY, 2)?;
        assert_eq!(pictures.len(), 12);
        let lease = ChunkerGenerationLease::new(KEY)?;
        let policy = ChunkerPolicy {
            target_duration_ticks: 18_000,
            max_duration_ticks: 40_000,
            ..ChunkerPolicy::default()
        };
        let sps = pictures[0].sps().clone();
        let pps = pictures[0].pps().clone();
        let mut chunker = AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), policy)?;
        let mut muxer = AvcMuxer::new(KEY, sps, pps, 90_000, Mp4Limits::default())?;

        let mut digests = Vec::new();
        for (idx, picture) in pictures.into_iter().enumerate() {
            let gop = idx / 6;
            let local = idx % 6;
            let dts = idx as u64 * 3600;
            let pts = gop as u64 * 21_600 + pts_per_gop[local];
            let sample = ChunkSample {
                picture,
                decode_time: dts,
                duration: 3600,
                composition_offset: (pts as i64 - dts as i64) as i32,
            };
            if let ChunkStep::Emitted(chunk) = chunker.push(sample, || KEY.generation, || false)? {
                let _frag = mux_avc_chunk(&mut muxer, &chunk)?;
                digests.push(chunk.receipt().receipt_sha256);
            }
        }
        if let FlushOutcome::Emitted(chunk) = chunker.flush(|| KEY.generation, || false)? {
            let _frag = mux_avc_chunk(&mut muxer, &chunk)?;
            digests.push(chunk.receipt().receipt_sha256);
        }
        Ok(digests)
    };

    let first = run_once()?;
    let second = run_once()?;
    assert_eq!(first.len(), 2);
    assert_eq!(first, second, "chunk receipts must be bit-deterministic");
    emit_caplog(
        "avc_high_b_picture_determinism",
        start,
        "{\"chunks\":2,\"deterministic\":true}",
        &format!(
            "{{\"chunks\":{},\"deterministic\":{}}}",
            first.len(),
            first == second
        ),
    );
    Ok(())
}

#[test]
fn hevc_closed_gop_chunker_emits_verified_chunks_and_roundtrips_hevc_muxer() -> TestResult {
    // 2 repeats x 4 pictures = 8 HEVC pictures (IDRs at 0, 2, 4, 6), 18_000 ticks each.
    // Target = 36_000 ticks -> 4 chunks of 2 pictures each!
    let pictures = build_hevc_gops(HEVC_KEY, 2)?;
    assert_eq!(pictures.len(), 8);
    let lease = ChunkerGenerationLease::new(HEVC_KEY)?;
    let policy = ChunkerPolicy {
        target_duration_ticks: 36_000,
        max_duration_ticks: 100_000,
        ..ChunkerPolicy::default()
    };
    let mut chunker = HevcKeyframeChunker::new(lease, hevc_config()?, policy)?;
    let mut muxer = HevcMuxer::new(HEVC_KEY, hevc_config()?, 90_000, Mp4Limits::default())?;

    let mut chunks = Vec::new();
    for (idx, picture) in pictures.into_iter().enumerate() {
        let sample = ChunkSample {
            picture,
            decode_time: idx as u64 * 18_000,
            duration: 18_000,
            composition_offset: 0,
        };
        if let ChunkStep::Emitted(chunk) = chunker.push(sample, || HEVC_KEY.generation, || false)? {
            chunks.push(*chunk);
        }
    }
    if let FlushOutcome::Emitted(chunk) = chunker.flush(|| HEVC_KEY.generation, || false)? {
        chunks.push(*chunk);
    }

    assert_eq!(chunks.len(), 4);
    let mut mp4_stream = muxer.initialization().bytes().to_vec();
    for (i, chunk) in chunks.iter().enumerate() {
        let r = chunk.receipt();
        assert_eq!(r.codec, ChunkerCodec::Hevc);
        assert_eq!(r.sequence, (i + 1) as u32);
        assert_eq!(r.sample_count, 2);
        assert_eq!(r.keyframe_count, 1);
        assert_eq!(r.duration_ticks, 36_000);
        assert!(!chunk.may_claim_source_evidence());
        assert_eq!(r.receipt_sha256, r.compute_digest());
        // Cross-check chunker's zero-dep SHA-256 against fss-core ContentDigest.
        let fragment = mux_hevc_chunk(&mut muxer, chunk)?;
        assert_eq!(
            fss_packet::chunker::format_sha256(&fss_packet::chunker::sha256(fragment.bytes())),
            ContentDigest::sha256(fragment.bytes()).to_text()
        );
        mp4_stream.extend_from_slice(fragment.bytes());
    }
    let parsed = AvcMp4::parse(&mp4_stream, None, DemuxLimits::default())?;
    assert_eq!(parsed.codec(), VideoCodec::Hevc);
    assert_eq!(parsed.samples().len(), 8);
    emit_caplog(
        "hevc_closed_gop_mp4_roundtrip",
        Instant::now(),
        "{\"chunks\":4,\"samples\":8}",
        &format!(
            "{{\"chunks\":{},\"samples\":{}}}",
            chunks.len(),
            parsed.samples().len()
        ),
    );
    Ok(())
}

#[test]
fn leading_non_keyframe_policy_refuses_or_emits_explicit_omission_receipt() -> TestResult {
    let start = Instant::now();
    // Refuse policy (default): leading P-frame fails closed without advancing state.
    let mut pics = build_avc_gops(BASELINE, KEY, 2)?;
    let sps = pics[0].sps().clone();
    let pps = pics[0].pps().clone();
    let lease = ChunkerGenerationLease::new(KEY)?;

    let mut strict =
        AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), ChunkerPolicy::default())?;
    let leading_p = pics.remove(1);
    assert_eq!(
        strict.push(
            ChunkSample {
                picture: leading_p,
                decode_time: 3600,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::RandomAccessRequired)
    );
    assert_eq!(strict.pending_samples(), 0);
    assert_eq!(strict.accounting().omitted_pre_keyframe_pictures, 0);

    // ExplicitOmissionReceipt policy: leading non-keyframes produce verifiable omission receipts
    // and the first IDR starts chunk 1 cleanly without losing monotonicity.
    let pics2 = build_avc_gops(BASELINE, KEY, 2)?;
    let mut omit_chunker = AvcKeyframeChunker::new(
        lease,
        sps,
        pps,
        ChunkerPolicy {
            leading_non_keyframe: LeadingNonKeyframePolicy::ExplicitOmissionReceipt,
            ..ChunkerPolicy::default()
        },
    )?;
    let mut iter = pics2.into_iter();
    let _first_idr = iter.next().ok_or("missing first idr")?;
    let mut omissions = 0u64;
    for (idx, picture) in iter.enumerate() {
        let dts = (idx as u64 + 1) * 3600;
        let step = omit_chunker.push(
            ChunkSample {
                picture,
                decode_time: dts,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        )?;
        match step {
            ChunkStep::OmittedPreKeyframe(receipt) => {
                omissions += 1;
                assert_eq!(receipt.omission_ordinal, omissions);
                assert_eq!(receipt.omitted_decode_range, dts..dts + 3600);
                assert_eq!(receipt.receipt_sha256, receipt.compute_digest());
            }
            ChunkStep::Buffered { .. } | ChunkStep::Emitted(_) => {}
        }
    }
    assert_eq!(omissions, 2);
    let FlushOutcome::Emitted(chunk) = omit_chunker.flush(|| KEY.generation, || false)? else {
        return Err("expected chunk after pre-keyframe omissions".into());
    };
    assert_eq!(chunk.receipt().sequence, 1);
    assert_eq!(chunk.receipt().sample_count, 5);
    assert_eq!(chunk.receipt().keyframe_count, 3);
    assert_eq!(chunk.receipt().first_decode_time, 10_800);
    assert_eq!(omit_chunker.accounting().omitted_pre_keyframe_pictures, 2);
    emit_caplog(
        "leading_non_keyframe_policy",
        start,
        "{\"omissions\":2,\"chunk_samples\":5}",
        &format!(
            "{{\"omissions\":{},\"chunk_samples\":{}}}",
            omissions,
            chunk.receipt().sample_count
        ),
    );
    Ok(())
}

#[test]
fn timeline_gap_at_keyframe_cuts_with_receipt_while_mid_gop_gap_refuses() -> TestResult {
    let pics = build_avc_gops(BASELINE, KEY, 2)?;
    let sps = pics[0].sps().clone();
    let pps = pics[0].pps().clone();
    let lease = ChunkerGenerationLease::new(KEY)?;
    // Large target_duration_ticks so a gap MUST force a keyframe cut even below target.
    let policy = ChunkerPolicy {
        target_duration_ticks: 90_000,
        max_duration_ticks: 180_000,
        ..ChunkerPolicy::default()
    };
    let mut chunker = AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), policy)?;

    let mut iter = pics.into_iter();
    let p0 = iter.next().ok_or("p0")?;
    let p1 = iter.next().ok_or("p1")?;
    let p2 = iter.next().ok_or("p2")?;
    let p3 = iter.next().ok_or("p3")?;
    let p4_idr = iter.next().ok_or("p4")?;

    chunker.push(
        ChunkSample {
            picture: p0,
            decode_time: 0,
            duration: 3600,
            composition_offset: 0,
        },
        || KEY.generation,
        || false,
    )?;

    // Mid-GOP timeline gap on non-keyframe refuses transactionally without corrupting pending.
    assert_eq!(
        chunker.push(
            ChunkSample {
                picture: p1,
                decode_time: 10_000,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::TimelineGapMidGop)
    );
    assert_eq!(chunker.pending_samples(), 1);
    assert_eq!(chunker.next_sequence(), Some(1));

    // Backward DTS refuses transactionally.
    assert_eq!(
        chunker.push(
            ChunkSample {
                picture: p2,
                decode_time: 100,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::Timeline)
    );
    assert_eq!(chunker.pending_samples(), 1);

    // Zero duration refuses transactionally.
    assert_eq!(
        chunker.push(
            ChunkSample {
                picture: p3,
                decode_time: 3600,
                duration: 0,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::Timeline)
    );
    assert_eq!(chunker.pending_samples(), 1);

    // Keyframe after an explicit timeline gap (3600..90000) forces a cut and receipts the gap on chunk 2.
    let ChunkStep::Emitted(chunk1) = chunker.push(
        ChunkSample {
            picture: p4_idr,
            decode_time: 90_000,
            duration: 3600,
            composition_offset: 0,
        },
        || KEY.generation,
        || false,
    )?
    else {
        return Err("expected timeline-gap keyframe cut".into());
    };
    assert_eq!(chunk1.receipt().sequence, 1);
    assert!(chunk1.receipt().timeline_gap.is_none());

    let FlushOutcome::Emitted(chunk2) = chunker.flush(|| KEY.generation, || false)? else {
        return Err("expected chunk2 on flush".into());
    };
    assert_eq!(chunk2.receipt().sequence, 2);
    assert_eq!(chunk2.receipt().timeline_gap, Some(3600..90_000));

    // Confirm AvcMuxer accepts both chunks and reproduces the exact same timeline_gap.
    let mut muxer = AvcMuxer::new(KEY, sps, pps, 90_000, Mp4Limits::default())?;
    let f1 = mux_avc_chunk(&mut muxer, &chunk1)?;
    let f2 = mux_avc_chunk(&mut muxer, &chunk2)?;
    assert_eq!(f1.timeline_gap(), None);
    assert_eq!(f2.timeline_gap(), Some(3600..90_000));
    emit_caplog(
        "timeline_gap_cut_and_mid_gop_refusal",
        Instant::now(),
        "{\"chunk1_gap\":null,\"chunk2_gap\":\"3600..90000\"}",
        "{\"chunk1_gap\":null,\"chunk2_gap\":\"3600..90000\"}",
    );
    Ok(())
}

#[test]
fn stale_generation_cancellation_drain_quarantine_and_gop_pressure_fail_closed() -> TestResult {
    let pics = build_avc_gops(BASELINE, KEY, 2)?;
    let sps = pics[0].sps().clone();
    let pps = pics[0].pps().clone();
    let lease = ChunkerGenerationLease::new(KEY)?;

    // 1. Pre-push and mid-push generation rotation fail closed with StaleGeneration.
    let mut chunker =
        AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), ChunkerPolicy::default())?;
    let mut iter = pics.into_iter();
    let p0 = iter.next().ok_or("p0")?;
    let p1 = iter.next().ok_or("p1")?;
    assert_eq!(
        chunker.push(
            ChunkSample {
                picture: p0,
                decode_time: 0,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation + 1,
            || false,
        ),
        Err(ChunkerError::StaleGeneration {
            leased: KEY.generation,
            current: KEY.generation + 1,
        })
    );
    assert_eq!(chunker.pending_samples(), 0);

    let gen_calls = Cell::new(0u8);
    assert_eq!(
        chunker.push(
            ChunkSample {
                picture: p1,
                decode_time: 0,
                duration: 3600,
                composition_offset: 0,
            },
            || {
                let n = gen_calls.get();
                gen_calls.set(n + 1);
                if n == 0 {
                    KEY.generation
                } else {
                    KEY.generation + 2
                }
            },
            || false,
        ),
        Err(ChunkerError::StaleGeneration {
            leased: KEY.generation,
            current: KEY.generation + 2,
        })
    );
    assert_eq!(gen_calls.get(), 2);
    assert_eq!(chunker.pending_samples(), 0);

    // 2. Cooperative cancellation preserves buffered partial evidence via drain_cancelled().
    let pics2 = build_avc_gops(BASELINE, KEY, 1)?;
    let mut iter2 = pics2.into_iter();
    let mut c2 =
        AvcKeyframeChunker::new(lease, sps.clone(), pps.clone(), ChunkerPolicy::default())?;
    c2.push(
        ChunkSample {
            picture: iter2.next().ok_or("g0")?,
            decode_time: 0,
            duration: 3600,
            composition_offset: 0,
        },
        || KEY.generation,
        || false,
    )?;
    assert_eq!(
        c2.push(
            ChunkSample {
                picture: iter2.next().ok_or("g1")?,
                decode_time: 3600,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || true,
        ),
        Err(ChunkerError::Cancelled)
    );
    assert_eq!(c2.state(), ChunkerState::Cancelled);
    let drained = c2.drain_cancelled()?;
    assert_eq!(drained.pending_samples.len(), 1);
    assert_eq!(drained.receipt.returned_pending_samples, 1);
    assert_eq!(
        drained.receipt.receipt_sha256,
        drained.receipt.compute_digest()
    );
    assert_eq!(c2.state(), ChunkerState::Drained);
    assert_eq!(
        c2.flush(|| KEY.generation, || false),
        Err(ChunkerError::AlreadyDrained)
    );

    // 3. Oversized GOP fails closed with GopBudgetExceeded instead of cutting on a non-keyframe.
    let pics3 = build_avc_gops(BASELINE, KEY, 1)?;
    let mut iter3 = pics3.into_iter();
    let mut tight = AvcKeyframeChunker::new(
        lease,
        sps.clone(),
        pps.clone(),
        ChunkerPolicy {
            target_duration_ticks: 3600,
            max_duration_ticks: 3600,
            max_samples_per_chunk: 1,
            ..ChunkerPolicy::default()
        },
    )?;
    tight.push(
        ChunkSample {
            picture: iter3.next().ok_or("t0")?,
            decode_time: 0,
            duration: 3600,
            composition_offset: 0,
        },
        || KEY.generation,
        || false,
    )?;
    assert_eq!(
        tight.push(
            ChunkSample {
                picture: iter3.next().ok_or("t1")?,
                decode_time: 3600,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::GopBudgetExceeded)
    );
    // Pending IDR remains intact and quarantine blocks all future pushes/flushes permanently.
    assert_eq!(tight.pending_samples(), 1);
    tight.quarantine();
    assert_eq!(tight.state(), ChunkerState::Quarantined);
    assert_eq!(
        tight.flush(|| KEY.generation, || false),
        Err(ChunkerError::Quarantined)
    );

    // 4. Unverified boundary, discontinuity, and stream mismatch all refuse cleanly.
    let mut c4 = AvcKeyframeChunker::new(lease, sps, pps, ChunkerPolicy::default())?;
    let unmarked = groups(BASELINE, KEY, false, false)?;
    assert_eq!(
        c4.push(
            ChunkSample {
                picture: unmarked.into_iter().last().ok_or("tail")?,
                decode_time: 0,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::UnverifiedPicture)
    );
    let interrupted = groups(BASELINE, KEY, true, true)?;
    assert_eq!(
        c4.push(
            ChunkSample {
                picture: interrupted.into_iter().next().ok_or("disc")?,
                decode_time: 0,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::Discontinuity)
    );
    let other_key = StreamKey {
        ingress: KEY.ingress,
        generation: KEY.generation,
        ssrc: KEY.ssrc + 1,
    };
    let foreign = groups(BASELINE, other_key, true, false)?;
    assert_eq!(
        c4.push(
            ChunkSample {
                picture: foreign.into_iter().next().ok_or("foreign")?,
                decode_time: 0,
                duration: 3600,
                composition_offset: 0,
            },
            || KEY.generation,
            || false,
        ),
        Err(ChunkerError::StreamMismatch)
    );
    emit_caplog(
        "stale_generation_cancel_pressure_quarantine",
        Instant::now(),
        "{\"stale_gen\":true,\"cancelled_drain\":1,\"quarantined\":true}",
        "{\"stale_gen\":true,\"cancelled_drain\":1,\"quarantined\":true}",
    );
    Ok(())
}
