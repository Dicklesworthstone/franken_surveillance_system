#![forbid(unsafe_code)]

use std::error::Error;

use fss_packet::h265_access_unit::{H265AccessUnit, H265AccessUnitAssembler, H265AccessUnitLimits};
use fss_packet::hevc::{
    HevcAssembler, HevcAssemblyLimits, HevcAssemblyStep, HevcConfigurationLimits,
};
use fss_packet::{H265Depacketizer, H265Limits, PacketLimits, RtpPacket, StreamKey};

use super::*;

type Test = Result<(), Box<dyn Error>>;
pub(crate) const B_PICTURES: &[u8] =
    include_bytes!("../../../../fss-codec-h265/tests/fixtures/decode/b_qcif_pyramid.h265");
pub(crate) const INTRA: &[u8] =
    include_bytes!("../../../../fss-codec-h265/tests/fixtures/decode/i_64x64_ctu32_qp30.h265");
const B_ORACLE: &str =
    include_str!("../../../../fss-codec-h265/tests/fixtures/decode/b_qcif_pyramid.sha256");

pub(crate) fn configuration(bytes: &[u8]) -> Result<HevcConfiguration, Box<dyn Error>> {
    let find = |kind| {
        annex_b_nal_units(bytes)
            .find(|nal| (nal[0] >> 1) & 63 == kind)
            .ok_or("missing fixture parameter")
    };
    Ok(HevcConfiguration::parse(
        find(32)?,
        find(33)?,
        find(34)?,
        HevcConfigurationLimits::default(),
    )?)
}

pub(crate) fn units(bytes: &[u8]) -> Result<Vec<H265AccessUnit>, Box<dyn Error>> {
    let mut parser = H265AccessUnitAssembler::new(H265AccessUnitLimits::default())?;
    let mut units = Vec::new();
    for nal in annex_b_nal_units(bytes) {
        if let Some(unit) = parser.push(nal)? {
            units.push(unit);
        }
    }
    if let Some(unit) = parser.flush() {
        units.push(unit);
    }
    units.retain(|unit| unit.nals.iter().any(|nal| (nal[0] >> 1) & 63 < 32));
    Ok(units)
}

fn groups(
    units: &[H265AccessUnit],
    timestamps: &[u32],
) -> Result<Vec<HevcPictureGroup>, Box<dyn Error>> {
    let key = StreamKey {
        ingress: 1,
        generation: 1,
        ssrc: 7,
    };
    let mut depacketizer = H265Depacketizer::new(key, 96, 0, H265Limits::default())?;
    let mut assembler = HevcAssembler::new(key, HevcAssemblyLimits::default())?;
    let mut sequence = 0_u64;
    let mut groups = Vec::new();
    for (unit, timestamp) in units.iter().zip(timestamps) {
        for nal in &unit.nals {
            sequence += 1;
            let mut wire = vec![0x80, 96];
            wire.extend_from_slice(&(sequence as u16).to_be_bytes());
            wire.extend_from_slice(&timestamp.to_be_bytes());
            wire.extend_from_slice(&key.ssrc.to_be_bytes());
            wire.extend_from_slice(nal);
            let result = depacketizer.push(
                key,
                sequence,
                RtpPacket::parse(&wire, PacketLimits::default())?,
                sequence,
            )?;
            assert!(!result.gap_before);
            assert!(result.discarded.is_none());
            for nal in result.nals {
                match assembler.push(nal, sequence) {
                    HevcAssemblyStep::Accepted(output) => {
                        assert!(output.retired.is_none());
                        if let Some(picture) = output.picture {
                            groups.push(picture);
                        }
                    }
                    HevcAssemblyStep::Refused(refusal) => return Err(refusal.reason.into()),
                }
            }
        }
    }
    if let Some(picture) = assembler.finish(sequence)?.picture {
        groups.push(picture);
    }
    assert_eq!(groups.len(), units.len());
    Ok(groups)
}

#[test]
fn reordered_hevc_keeps_each_original_access_unit_with_its_exact_pixels_and_clock() -> Test {
    let units = units(B_PICTURES)?;
    let timestamps: Vec<u32> = (0..units.len())
        .map(|i| {
            90_000
                + if i % 2 == 0 {
                    i as u32 * 3_000
                } else {
                    i as u32 * 3_000 + 6_000
                }
        })
        .collect();
    let groups = groups(&units, &timestamps)?;
    let mut decoder = HevcSourceDecoder::new(configuration(B_PICTURES)?)?;
    let mut decoded = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        decoder.push(group, index as i128 * 1_000_000)?;
        while let Some(frame) = decoder.take_ready() {
            decoded.push(frame);
        }
    }
    decoder.finish()?;
    while let Some(frame) = decoder.take_ready() {
        decoded.push(frame);
    }
    assert_eq!(decoded.len(), units.len());
    for (index, frame) in decoded.iter().enumerate() {
        assert_eq!(frame.picture.decode_index(), index as u64);
        assert_eq!(
            frame.source.media_pts_ns,
            i128::from(timestamps[index]) * 1_000_000_000 / 90_000
        );
        assert_eq!(frame.source.host_receive_ns, index as i128 * 1_000_000);
        assert_eq!(
            ContentDigest::sha256(&frame.source.encoded),
            frame.source.digest
        );
        let mut original = Vec::new();
        for nal in &units[index].nals {
            append_nal(&mut original, nal);
        }
        assert!(frame.source.encoded.ends_with(&original));
    }
    assert!(
        decoded
            .windows(2)
            .any(|frames| frames[0].picture.poc() > frames[1].picture.poc()),
        "fixture exercises real B-picture reordering"
    );
    decoded.sort_by_key(|frame| frame.picture.poc());
    let oracle: Vec<&str> = B_ORACLE
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| line.split_whitespace().last().unwrap_or(""))
        .collect();
    assert_eq!(decoded.len(), oracle.len());
    for (frame, digest) in decoded.iter().zip(oracle) {
        let ours: String = frame
            .picture
            .i420_sha256()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(ours, digest, "independent offline I420 oracle");
    }
    assert_eq!(decoder.pending_bytes, 0);
    Ok(())
}

#[test]
fn hevc_clock_wrap_and_ambiguous_epoch_preserve_or_refuse_generation() -> Test {
    let units = units(INTRA)?;
    assert!(units.len() >= 2);
    let groups = groups(&units[..2], &[u32::MAX - 1_499, 1_500])?;
    let mut decoder = HevcSourceDecoder::new(configuration(INTRA)?)?;
    decoder.push(&groups[0], 0)?;
    decoder.push(&groups[1], 1_000_000)?;
    decoder.finish()?;
    let first = decoder.take_ready().ok_or("first wrapped picture")?;
    let second = decoder.take_ready().ok_or("second wrapped picture")?;
    assert_eq!(
        first.source.media_pts_ns,
        i128::from(u32::MAX - 1_499) * 1_000_000_000 / 90_000
    );
    assert_eq!(
        second.source.media_pts_ns,
        ((1_i128 << 32) + 1_500) * 1_000_000_000 / 90_000
    );
    let mut ambiguous = HevcSourceDecoder::new(configuration(INTRA)?)?;
    ambiguous.push(&groups[0], 0)?;
    assert!(ambiguous.push(&groups[1], RTP_HALF_CYCLE_NS).is_err());
    assert!(ambiguous.take_ready().is_none());
    assert!(ambiguous.push(&groups[1], RTP_HALF_CYCLE_NS + 1).is_err());
    Ok(())
}

#[test]
fn hevc_refuses_changed_configuration_truncated_picture_and_unsupported_profile() -> Test {
    let mut units = units(INTRA)?;
    let nal = units[0]
        .nals
        .iter_mut()
        .find(|nal| (nal[0] >> 1) & 63 < 32)
        .ok_or("fixture VCL")?;
    nal.truncate(4);
    let broken = groups(&units[..1], &[90_000])?;
    let mut decoder = HevcSourceDecoder::new(configuration(INTRA)?)?;
    assert!(decoder.push(&broken[0], 0).is_err());
    assert!(decoder.take_ready().is_none());
    let changed_units = self::units(B_PICTURES)?;
    let changed = groups(&changed_units[..1], &[90_000])?;
    let mut decoder = HevcSourceDecoder::new(configuration(INTRA)?)?;
    assert_eq!(
        decoder.push(&changed[0], 0),
        Err("HEVC configuration changed within a stream generation")
    );
    // RC-98: Main10 (10-bit 4:2:0) is accepted on live ingest, while unsupported chroma
    // subsampling (4:2:2) and Range Extensions (RExt) profiles remain refused fail-closed.
    let main10 =
        include_bytes!("../../../../fss-codec-h265/tests/fixtures/decode/unsupported_main10.h265");
    assert!(HevcSourceDecoder::new(configuration(main10)?).is_ok());
    let unsupported_422 =
        include_bytes!("../../../../fss-codec-h265/tests/fixtures/decode/unsupported_422.h265");
    assert!(
        configuration(unsupported_422)
            .map_err(|_| "unsupported HEVC configuration")
            .and_then(HevcSourceDecoder::new)
            .is_err()
    );
    let unsupported_rext = include_bytes!(
        "../../../../fss-codec-h265/tests/fixtures/decode/unsupported_rext_main_intra.h265"
    );
    assert!(
        configuration(unsupported_rext)
            .map_err(|_| "unsupported HEVC configuration")
            .and_then(HevcSourceDecoder::new)
            .is_err()
    );
    Ok(())
}
