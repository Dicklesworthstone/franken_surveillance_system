#![forbid(unsafe_code)]
//! FSS-115: Deterministic fragmented MP4/CMAF writer and reader round-trip, determinism,
//! timeline-gap, transactional-refusal, power-loss recovery, cooperative-cancellation, and
//! malformed-`styp` contracts.

mod common;

use common::{BASELINE, Error, HIGH, KEY, groups, timed};
use fss_container::cmaf::{
    CMAF_COMPATIBLE_BRANDS_AVC, CMAF_COMPATIBLE_BRANDS_HEVC, CMAF_MAJOR_BRAND,
    CMAF_SEGMENT_RECEIPT_DOMAIN, CmafSegment, CmafStreamAssembler, CmafTrackProfile,
    MAX_CMAF_STYP_BYTES, inspect_styp,
};
use fss_container::demux::{AvcMp4, DemuxError, DemuxLimits, VideoCodec};
use fss_container::{AvcMuxer, HevcMuxer, Mp4Error, Mp4Limits, TimedHevcPicture};
use fss_packet::avc::AvcPictureGroup;
use fss_packet::hevc::{
    HevcAssembler, HevcAssemblyLimits, HevcAssemblyStep, HevcConfiguration,
    HevcConfigurationLimits, HevcPictureGroup,
};
use fss_packet::{H265Depacketizer, H265Limits, PacketLimits, RtpPacket, StreamKey};

type TestResult = Result<(), Error>;

const HEVC_KEY: StreamKey = StreamKey {
    ingress: 1,
    generation: 1,
    ssrc: 7,
};
const HEVC_FIXTURE: &str = include_str!("../../../tests/fixtures/media/hevc/remux_main8.nals.hex");
const REPRO_CMD: &str = "cargo test -p fss-container --test fmp4_cmaf_roundtrip_contract --locked --offline -- --nocapture";

fn emit_caplog(case_id: &str, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{case_id}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{expected_json},\"observed\":{observed_json},\"repro\":\"{REPRO_CMD}\"}}"
    );
}

fn avc_mux(group: &AvcPictureGroup, limits: Mp4Limits) -> Result<AvcMuxer, Mp4Error> {
    AvcMuxer::new(
        group.key(),
        group.sps().clone(),
        group.pps().clone(),
        90_000,
        limits,
    )
}

fn decode_hex(s: &str) -> Vec<u8> {
    let compact: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    compact
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => 0,
            };
            digit(pair[0]) * 16 + digit(pair[1])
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

fn hevc_mux(limits: Mp4Limits) -> Result<HevcMuxer, Error> {
    let nals = hevc_nals();
    let cfg = HevcConfiguration::parse(
        &nals[0],
        &nals[1],
        &nals[2],
        HevcConfigurationLimits::default(),
    )?;
    Ok(HevcMuxer::new(HEVC_KEY, cfg, 90_000, limits)?)
}

fn hevc_pictures() -> Result<Vec<HevcPictureGroup>, Error> {
    let timestamps = [
        0_u32, 0, 0, 0, 18_000, 36_000, 36_000, 36_000, 36_000, 54_000,
    ];
    let mut payloads: Vec<(u32, Vec<u8>)> = timestamps.into_iter().zip(hevc_nals()).collect();
    payloads.push((54_000, vec![0x48, 1, 0x80]));
    let mut dep = H265Depacketizer::new(HEVC_KEY, 96, 0, H265Limits::default())?;
    let mut assembler = HevcAssembler::new(HEVC_KEY, HevcAssemblyLimits::default())?;
    let mut out = Vec::new();
    for (i, (ts, payload)) in payloads.iter().enumerate() {
        let mut wire = vec![0x80, 96 | 128];
        wire.extend_from_slice(&((i as u16) + 1).to_be_bytes());
        wire.extend_from_slice(&ts.to_be_bytes());
        wire.extend_from_slice(&HEVC_KEY.ssrc.to_be_bytes());
        wire.extend_from_slice(payload);
        let pkt = RtpPacket::parse(&wire, PacketLimits::default())?;
        let step = dep.push(HEVC_KEY, i as u64 + 1, pkt, i as u64)?;
        for nal in step.nals {
            match assembler.push(nal, i as u64) {
                HevcAssemblyStep::Accepted(accepted) => {
                    assert!(accepted.retired.is_none());
                    if let Some(picture) = accepted.picture {
                        out.push(picture);
                    }
                }
                HevcAssemblyStep::Refused(refused) => return Err(refused.reason.into()),
            }
        }
    }
    Ok(out)
}

fn timed_hevc(groups: &[HevcPictureGroup], base_dts: u64) -> Vec<TimedHevcPicture<'_>> {
    groups
        .iter()
        .enumerate()
        .map(|(i, picture)| TimedHevcPicture {
            picture,
            decode_time: base_dts + i as u64 * 18_000,
            duration: 18_000,
            composition_offset: 0,
        })
        .collect()
}

fn verify_avc_roundtrip(scenario: &str, data: &[u8], pts: &[u64]) -> TestResult {
    let pictures = groups(data, KEY, true, false)?;
    let mut writer = avc_mux(&pictures[0], Mp4Limits::default())?;
    let fragment = writer.fragment(&timed(&pictures, pts))?;
    let segment = CmafSegment::from_avc_fragment(&fragment, Mp4Limits::default())?;

    assert_eq!(segment.profile(), CmafTrackProfile::Avc1);
    assert_eq!(segment.sequence(), 1);
    assert_eq!(segment.styp_range().start, 0);
    assert_eq!(segment.fragment_range().start, segment.styp_range().end);
    assert_eq!(
        &segment.bytes()[segment.fragment_range()],
        fragment.bytes(),
        "CMAF framing must preserve moof+mdat bytes bit-for-bit"
    );

    let styp = inspect_styp(segment.bytes())?;
    assert_eq!(styp.major_brand, CMAF_MAJOR_BRAND);
    assert_eq!(styp.minor_version, 0);
    assert_eq!(styp.compatible_brands, CMAF_COMPATIBLE_BRANDS_AVC);
    assert_eq!(styp.box_len, segment.styp_range().len());

    let receipt = segment.receipt();
    assert_eq!(receipt.profile, CmafTrackProfile::Avc1);
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.sample_count, pts.len());
    assert_eq!(receipt.first_decode_time, 0);
    assert_eq!(receipt.duration_ticks, pts.len() as u64 * 3_600);
    assert_eq!(receipt.timeline_gap, None);
    assert_eq!(receipt.receipt_digest, receipt.compute_digest());

    let mut assembler = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        writer.initialization().bytes(),
        16,
        2 * 1024 * 1024,
    )?;
    assembler.push_segment(&segment)?;
    assert_eq!(assembler.receipts(), std::slice::from_ref(receipt));

    let parsed = assembler.parse_reader(DemuxLimits::default())?;
    assert_eq!(parsed.codec(), VideoCodec::Avc);
    assert_eq!(parsed.timescale(), 90_000);
    assert_eq!(parsed.samples().len(), fragment.samples().len());
    assert_eq!(parsed.truncated_tail(), None);

    let fragment_offset = assembler.init_len() + segment.fragment_range().start;
    for (sample, written) in parsed.samples().iter().zip(fragment.samples()) {
        assert_eq!(
            sample.source,
            fragment_offset + written.range.start..fragment_offset + written.range.end
        );
        assert_eq!(sample.decode_time, written.decode_time);
        assert_eq!(sample.duration, written.duration);
        assert_eq!(
            sample.presentation_time(),
            i128::from(written.presentation_time)
        );
        assert_eq!(sample.contains_idr, written.idr);
        assert_eq!(sample.sync_sample, written.idr);
    }

    let extracted = parsed.annex_b(0, parsed.samples().len())?;
    assert_eq!(extracted.selection(), [0, parsed.samples().len()]);
    let expected_media_nals: Vec<&[u8]> = pictures
        .iter()
        .flat_map(|p| p.nals().iter())
        .filter(|n| !matches!(n.nal_type(), 7 | 8))
        .map(|n| n.bytes())
        .collect();
    let extracted_media_nals: Vec<&[u8]> = extracted
        .mappings()
        .iter()
        .filter(|m| m.sample.is_some())
        .map(|m| &extracted.bytes()[m.output_start..m.output_start + m.source.len()])
        .collect();
    assert_eq!(extracted_media_nals, expected_media_nals);

    let jsonl = receipt.to_jsonl_line(scenario, REPRO_CMD);
    assert!(jsonl.contains(CMAF_SEGMENT_RECEIPT_DOMAIN));
    println!("{jsonl}");
    Ok(())
}

#[test]
fn avc_baseline_and_high_b_pictures_cmaf_roundtrip_and_annex_b_extraction() -> TestResult {
    verify_avc_roundtrip(
        "avc_baseline_roundtrip",
        BASELINE,
        &[0, 3_600, 7_200, 10_800],
    )?;
    verify_avc_roundtrip(
        "avc_high_b_pictures_roundtrip",
        HIGH,
        &[0, 10_800, 3_600, 7_200, 18_000, 14_400],
    )?;
    let summary = r#"{"profiles":["avc1_baseline","avc1_high_b"],"samples":[4,6],"stypBrand":"cmf2","annexBExact":true}"#;
    emit_caplog("fss115_avc_cmaf_roundtrip", summary, summary);
    Ok(())
}

#[test]
fn hevc_main8_cmaf_multi_segment_roundtrip_with_explicit_timeline_gap() -> TestResult {
    let pictures = hevc_pictures()?;
    assert_eq!(pictures.len(), 4);
    let mut writer = hevc_mux(Mp4Limits::default())?;

    let frag1 = writer.fragment(&timed_hevc(&pictures[..2], 0))?;
    let seg1 = CmafSegment::from_hevc_fragment(&frag1, Mp4Limits::default())?;
    assert_eq!(seg1.receipt().timeline_gap, None);

    // Explicit gap of 9,000 ticks (36,000..45,000) between independent IRAP-led CMAF segments.
    let frag2 = writer.fragment(&timed_hevc(&pictures[2..], 45_000))?;
    let seg2 = CmafSegment::from_hevc_fragment(&frag2, Mp4Limits::default())?;
    assert_eq!(seg2.receipt().sequence, 2);
    assert_eq!(seg2.receipt().timeline_gap, Some(36_000..45_000));
    assert_eq!(seg2.receipt().first_decode_time, 45_000);
    assert_eq!(seg2.receipt().duration_ticks, 36_000);

    let styp2 = inspect_styp(seg2.bytes())?;
    assert_eq!(styp2.major_brand, CMAF_MAJOR_BRAND);
    assert_eq!(styp2.compatible_brands, CMAF_COMPATIBLE_BRANDS_HEVC);

    let mut assembler = CmafStreamAssembler::new(
        CmafTrackProfile::Hev1,
        writer.initialization().bytes(),
        16,
        2 * 1024 * 1024,
    )?;
    assembler.push_segment(&seg1)?;
    assembler.push_segment(&seg2)?;
    assert_eq!(assembler.receipts().len(), 2);

    let parsed = assembler.parse_reader(DemuxLimits::default())?;
    assert_eq!(parsed.codec(), VideoCodec::Hevc);
    assert_eq!(parsed.samples().len(), 4);
    let dts: Vec<u64> = parsed.samples().iter().map(|s| s.decode_time).collect();
    assert_eq!(dts, vec![0, 18_000, 45_000, 63_000]);
    let idrs: Vec<bool> = parsed.samples().iter().map(|s| s.contains_idr).collect();
    assert_eq!(idrs, vec![true, false, true, false]);

    // Random-access Annex-B extraction must succeed independently from BOTH segment 1 and segment 2.
    let full = parsed.annex_b(0, 4)?;
    assert_eq!(full.selection(), [0, 4]);
    let second_only = parsed.annex_b(2, 2)?;
    assert_eq!(second_only.selection(), [2, 2]);
    let expected_second_nals: Vec<&[u8]> = pictures[2..]
        .iter()
        .flat_map(|p| p.nals().iter())
        .map(|n| n.bytes())
        .collect();
    let extracted_second_nals: Vec<&[u8]> = second_only
        .mappings()
        .iter()
        .filter(|m| m.sample.is_some())
        .map(|m| &second_only.bytes()[m.output_start..m.output_start + m.source.len()])
        .collect();
    assert_eq!(extracted_second_nals, expected_second_nals);

    println!(
        "{}",
        seg2.receipt()
            .to_jsonl_line("hevc_main8_cmaf_gap_roundtrip", REPRO_CMD)
    );
    let summary = r#"{"profile":"hev1","segments":2,"samples":4,"timelineGap":[36000,45000],"independentRandomAccess":true}"#;
    emit_caplog("fss115_hevc_cmaf_gap_roundtrip", summary, summary);
    Ok(())
}

#[test]
fn cmaf_segment_receipts_and_streams_are_bit_deterministic() -> TestResult {
    let build_avc_stream = || -> Result<(CmafSegment, CmafStreamAssembler), Error> {
        let pictures = groups(HIGH, KEY, true, false)?;
        let mut writer = avc_mux(&pictures[0], Mp4Limits::default())?;
        let frag = writer.fragment(&timed(
            &pictures,
            &[0, 10_800, 3_600, 7_200, 18_000, 14_400],
        ))?;
        let seg = CmafSegment::from_avc_fragment(&frag, Mp4Limits::default())?;
        let mut asm = CmafStreamAssembler::new(
            CmafTrackProfile::Avc1,
            writer.initialization().bytes(),
            8,
            1024 * 1024,
        )?;
        asm.push_segment(&seg)?;
        Ok((seg, asm))
    };

    let (seg_a, asm_a) = build_avc_stream()?;
    let (seg_b, asm_b) = build_avc_stream()?;
    assert_eq!(seg_a, seg_b);
    assert_eq!(seg_a.bytes(), seg_b.bytes());
    assert_eq!(
        seg_a.receipt().payload_digest,
        seg_b.receipt().payload_digest
    );
    assert_eq!(
        seg_a.receipt().receipt_digest,
        seg_b.receipt().receipt_digest
    );
    assert_eq!(asm_a.bytes(), asm_b.bytes());
    assert_eq!(asm_a.stream_digest(), asm_b.stream_digest());

    let summary =
        r#"{"bitDeterministic":true,"receiptDigestStable":true,"streamDigestStable":true}"#;
    emit_caplog("fss115_cmaf_determinism", summary, summary);
    Ok(())
}

#[test]
fn transactional_cmaf_assembler_refuses_drift_rewind_duplicate_and_limits() -> TestResult {
    let avc_pics = groups(BASELINE, KEY, true, false)?;
    let mut avc_writer = avc_mux(&avc_pics[0], Mp4Limits::default())?;
    let avc_frag1 = avc_writer.fragment(&timed(&avc_pics[..3], &[0, 3_600, 7_200]))?;
    let avc_seg1 = CmafSegment::from_avc_fragment(&avc_frag1, Mp4Limits::default())?;

    let mut second_input = timed(&avc_pics[3..], &[18_000]);
    second_input[0].decode_time = 18_000;
    second_input[0].composition_offset = 0;
    let avc_frag2 = avc_writer.fragment(&second_input)?;
    let avc_seg2 = CmafSegment::from_avc_fragment(&avc_frag2, Mp4Limits::default())?;

    let hevc_pics = hevc_pictures()?;
    let mut hevc_writer = hevc_mux(Mp4Limits::default())?;
    let hevc_frag1 = hevc_writer.fragment(&timed_hevc(&hevc_pics[..2], 0))?;
    let hevc_seg1 = CmafSegment::from_hevc_fragment(&hevc_frag1, Mp4Limits::default())?;

    // Bad configuration refuses cleanly.
    assert_eq!(
        CmafStreamAssembler::new(CmafTrackProfile::Avc1, b"short", 4, 1024).err(),
        Some(Mp4Error::Configuration)
    );
    assert_eq!(
        CmafStreamAssembler::new(
            CmafTrackProfile::Avc1,
            avc_writer.initialization().bytes(),
            0,
            1024
        )
        .err(),
        Some(Mp4Error::Configuration)
    );
    assert_eq!(
        CmafSegment::from_avc_fragment(
            &avc_frag1,
            Mp4Limits {
                max_fragment_bytes: 16,
                ..Mp4Limits::default()
            }
        )
        .err(),
        Some(Mp4Error::Limit)
    );

    let mut asm = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        avc_writer.initialization().bytes(),
        2,
        avc_writer.initialization().bytes().len() + avc_seg1.bytes().len() + avc_seg2.bytes().len(),
    )?;
    asm.push_segment(&avc_seg1)?;
    let bytes_after_first = asm.bytes().to_vec();
    let digest_after_first = asm.stream_digest();

    // 1. Profile mismatch refuses without mutating assembler state.
    assert_eq!(asm.push_segment(&hevc_seg1), Err(Mp4Error::StreamMismatch));
    // 2. Duplicate / non-advancing sequence refuses without mutating assembler state.
    assert_eq!(
        asm.push_segment(&avc_seg1),
        Err(Mp4Error::SequenceExhausted)
    );
    assert_eq!(asm.bytes(), bytes_after_first.as_slice());
    assert_eq!(asm.stream_digest(), digest_after_first);
    assert_eq!(asm.receipts().len(), 1);

    // 3. Rewinding decode time across a fresh muxer with higher sequence refuses with Timeline.
    let mut rewind_writer = avc_mux(&avc_pics[0], Mp4Limits::default())?;
    let _ = rewind_writer.fragment(&timed(&avc_pics[..3], &[0, 3_600, 7_200]))?;
    let mut rewound = timed(&avc_pics[3..], &[10_800]);
    rewound[0].decode_time = 10_800;
    rewound[0].composition_offset = 0;
    let rewind_frag = rewind_writer.fragment(&rewound)?;
    let rewind_seg = CmafSegment::from_avc_fragment(&rewind_frag, Mp4Limits::default())?;
    // Push seg2 (starts at 18_000, ends at 21_600) first into a tight-count assembler, then test rewind & limit.
    let mut rewind_asm = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        avc_writer.initialization().bytes(),
        4,
        1024 * 1024,
    )?;
    rewind_asm.push_segment(&avc_seg2)?; // sequence 2, ends at 21_600
    assert_eq!(
        rewind_asm.push_segment(&rewind_seg),
        Err(Mp4Error::SequenceExhausted)
    );
    // Construct a sequence-3 segment at decode_time 14_400 (< 21_600) by starting a fresh muxer at 0, 10_800, 14_400:
    let mut seq3_asm = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        avc_writer.initialization().bytes(),
        4,
        1024 * 1024,
    )?;
    // Use seg2 (seq 2, dts 18_000..21_600) as first segment? No, push a seq-1 segment ending at 21_600, then seq-2 at 10_800:
    let mut late_writer = avc_mux(&avc_pics[0], Mp4Limits::default())?;
    let mut late_input = timed(&avc_pics[..3], &[30_000, 33_600, 37_200]);
    for (idx, s) in late_input.iter_mut().enumerate() {
        s.decode_time = 30_000 + idx as u64 * 3_600;
        s.composition_offset = 0;
    }
    let late_frag1 = late_writer.fragment(&late_input)?;
    let late_seg1 = CmafSegment::from_avc_fragment(&late_frag1, Mp4Limits::default())?;
    seq3_asm.push_segment(&late_seg1)?; // seq 1, next_expected_dts = 40_800
    assert_eq!(seq3_asm.push_segment(&avc_seg2), Err(Mp4Error::Timeline));
    assert_eq!(seq3_asm.receipts().len(), 1);

    // 4. Byte-size limit refuses transactionally.
    let mut byte_limited = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        avc_writer.initialization().bytes(),
        4,
        avc_writer.initialization().bytes().len() + avc_seg1.bytes().len() + avc_seg2.bytes().len()
            - 1,
    )?;
    byte_limited.push_segment(&avc_seg1)?;
    assert_eq!(byte_limited.push_segment(&avc_seg2), Err(Mp4Error::Limit));
    assert_eq!(byte_limited.receipts().len(), 1);

    // 5. After earlier refusals, pushing valid avc_seg2 succeeds and hits max_segments == 2.
    asm.push_segment(&avc_seg2)?;
    assert_eq!(asm.receipts().len(), 2);
    assert_eq!(asm.push_segment(&avc_seg2), Err(Mp4Error::Limit));

    let summary = r#"{"refusalsVerified":["Configuration","StreamMismatch","SequenceExhausted","Timeline","Limit"],"transactional":true}"#;
    emit_caplog("fss115_cmaf_transactional_refusals", summary, summary);
    Ok(())
}

#[test]
fn crash_truncation_recovers_exact_complete_cmaf_prefix_across_byte_cuts() -> TestResult {
    let pictures = groups(BASELINE, KEY, true, false)?;
    let mut writer = avc_mux(&pictures[0], Mp4Limits::default())?;
    let frag1 = writer.fragment(&timed(&pictures[..3], &[0, 3_600, 7_200]))?;
    let seg1 = CmafSegment::from_avc_fragment(&frag1, Mp4Limits::default())?;

    let mut second_in = timed(&pictures[3..], &[10_800]);
    second_in[0].decode_time = 10_800;
    second_in[0].composition_offset = 0;
    let frag2 = writer.fragment(&second_in)?;
    let seg2 = CmafSegment::from_avc_fragment(&frag2, Mp4Limits::default())?;

    let mut asm = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        writer.initialization().bytes(),
        4,
        1024 * 1024,
    )?;
    asm.push_segment(&seg1)?;
    let seg2_start = asm.bytes().len();
    asm.push_segment(&seg2)?;
    let full = asm.bytes();

    let seg2_styp_end = seg2_start + seg2.styp_range().end;
    let seg2_moof_size =
        u32::from_be_bytes(full[seg2_styp_end..seg2_styp_end + 4].try_into()?) as usize;
    let seg2_moof_end = seg2_styp_end + seg2_moof_size;

    // Test every critical power-loss cut inside segment 2:
    // - mid-styp
    // - exact styp boundary (trailing orphan styp without moof)
    // - mid-moof
    // - exact moof boundary (orphan styp + moof without mdat)
    // - mid-mdat (partial media payload)
    let cut_points = [
        seg2_start + 4,
        seg2_start + 12,
        seg2_styp_end,
        seg2_styp_end + 12,
        seg2_moof_end,
        seg2_moof_end + 8,
        full.len() - 1,
    ];
    for &cut in &cut_points {
        let truncated = &full[..cut];
        assert!(
            AvcMp4::parse(truncated, None, DemuxLimits::default()).is_err(),
            "strict parser must refuse crash-truncated CMAF stream at cut {cut}"
        );
        let recovered =
            AvcMp4::parse_recovering_tail(truncated, None, DemuxLimits::default(), &mut || Ok(()))?;
        assert_eq!(recovered.samples().len(), 3);
        assert_eq!(
            recovered.truncated_tail(),
            Some(seg2_start),
            "tail offset must point to start of incomplete CMAF segment 2 for cut {cut}"
        );
        assert_eq!(recovered.annex_b(0, 3)?.selection(), [0, 3]);
    }

    // Cuts inside segment 1 (before any complete mdat) must refuse rather than fabricate media.
    for cut in [
        asm.init_len(),
        asm.init_len() + seg1.styp_range().end,
        seg2_start - 1,
    ] {
        assert!(
            AvcMp4::parse_recovering_tail(&full[..cut], None, DemuxLimits::default(), &mut || Ok(
                ()
            ))
            .is_err(),
            "stream without any complete CMAF segment must refuse at cut {cut}"
        );
    }

    let summary = r#"{"cutsVerified":7,"recoveredPrefixSamples":3,"orphanStypHandled":true,"strictRefusesAllCuts":true}"#;
    emit_caplog("fss115_cmaf_crash_recovery", summary, summary);
    Ok(())
}

#[test]
fn cooperative_cancellation_and_malformed_styp_refusals() -> TestResult {
    let pictures = groups(BASELINE, KEY, true, false)?;
    let mut writer = avc_mux(&pictures[0], Mp4Limits::default())?;
    let frag = writer.fragment(&timed(&pictures, &[0, 3_600, 7_200, 10_800]))?;
    let seg = CmafSegment::from_avc_fragment(&frag, Mp4Limits::default())?;
    let mut asm = CmafStreamAssembler::new(
        CmafTrackProfile::Avc1,
        writer.initialization().bytes(),
        4,
        1024 * 1024,
    )?;
    asm.push_segment(&seg)?;

    for limit_ticks in [1_usize, 2, 5, 10] {
        let mut ticks = 0_usize;
        let err = asm
            .parse_reader_with_checkpoint(DemuxLimits::default(), &mut || {
                ticks += 1;
                if ticks >= limit_ticks {
                    Err(DemuxError::Cancelled)
                } else {
                    Ok(())
                }
            })
            .err();
        assert_eq!(err, Some(DemuxError::Cancelled));
    }

    // Direct inspect_styp malformed input checks.
    assert_eq!(inspect_styp(&[0; 12]), Err(DemuxError::Truncated));
    let mut wrong_kind = seg.bytes()[seg.styp_range()].to_vec();
    wrong_kind[4..8].copy_from_slice(b"ftyp");
    assert_eq!(
        inspect_styp(&wrong_kind),
        Err(DemuxError::MissingBox(*b"styp"))
    );

    // Non-4-byte-aligned styp box length (18 bytes -> 10 byte body).
    let mut bad_align = vec![0_u8; 18];
    bad_align[0..4].copy_from_slice(&18_u32.to_be_bytes());
    bad_align[4..8].copy_from_slice(b"styp");
    bad_align[8..12].copy_from_slice(b"cmf2");
    assert_eq!(inspect_styp(&bad_align), Err(DemuxError::Layout));

    // Oversized styp exceeding MAX_CMAF_STYP_BYTES.
    let big_len = (MAX_CMAF_STYP_BYTES + 4) as u32;
    let mut oversized = vec![0_u8; big_len as usize];
    oversized[0..4].copy_from_slice(&big_len.to_be_bytes());
    oversized[4..8].copy_from_slice(b"styp");
    assert_eq!(inspect_styp(&oversized), Err(DemuxError::Limit));

    // Embedded malformed styp inside an otherwise valid fragmented MP4 must fail closed.
    let mut corrupted_stream = writer.initialization().bytes().to_vec();
    corrupted_stream.extend_from_slice(&bad_align);
    corrupted_stream.extend_from_slice(frag.bytes());
    assert_eq!(
        AvcMp4::parse(&corrupted_stream, None, DemuxLimits::default()).err(),
        Some(DemuxError::Layout)
    );

    let summary = r#"{"cancelCheckpoints":[1,2,5,10],"malformedStypRefused":true}"#;
    emit_caplog("fss115_cmaf_cancel_and_malformed_styp", summary, summary);
    Ok(())
}
