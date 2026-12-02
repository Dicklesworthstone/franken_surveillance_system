#![forbid(unsafe_code)]
//! RFC 3550 §6.6 BYE inspection is available only after complete datagram validation.

use fss_packet::{PacketError, PacketLimits, RtcpCompound, RtcpMode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn goodbye(sources: &[u32], reason: Option<&[u8]>) -> Vec<u8> {
    assert!(sources.len() <= 31);
    let mut wire = vec![0x80 | sources.len() as u8, 203, 0, 0];
    for source in sources {
        wire.extend_from_slice(&source.to_be_bytes());
    }
    if let Some(reason) = reason {
        assert!(reason.len() <= 255);
        wire.push(reason.len() as u8);
        wire.extend_from_slice(reason);
        while wire.len() % 4 != 0 {
            wire.push(0);
        }
    }
    let words = (wire.len() / 4 - 1) as u16;
    wire[2..4].copy_from_slice(&words.to_be_bytes());
    wire
}

fn parse(wire: &[u8]) -> Result<RtcpCompound<'_>, PacketError> {
    RtcpCompound::parse(wire, PacketLimits::default(), RtcpMode::ReducedSize)
}

#[test]
fn goodbye_source_list_is_exact_bounded_and_fused() -> TestResult {
    let sources = [0, 7, u32::MAX];
    let wire = goodbye(&sources, None);
    let compound = parse(&wire)?;
    assert!(compound.has_goodbye_for(0));
    assert!(compound.has_goodbye_for(7));
    assert!(compound.has_goodbye_for(u32::MAX));
    assert!(!compound.has_goodbye_for(8));
    let packet = compound.packets().next().ok_or("missing BYE")?;
    let mut list = packet.goodbye_sources();
    assert_eq!(list.len(), 3);
    assert_eq!(list.next(), Some(0));
    assert_eq!(list.len(), 2);
    assert_eq!(list.clone().collect::<Vec<_>>(), [7, u32::MAX]);
    assert_eq!(list.next(), Some(7));
    assert_eq!(list.next(), Some(u32::MAX));
    assert_eq!(list.next(), None);
    assert_eq!(list.next(), None);
    assert_eq!(packet.goodbye_reason(), None);
    assert_eq!(packet.wire_bytes(), wire);
    Ok(())
}

#[test]
fn zero_source_bye_is_valid_but_cannot_end_any_source() -> TestResult {
    let wire = goodbye(&[], Some(b"finished"));
    let compound = parse(&wire)?;
    assert!(!compound.has_goodbye_for(0));
    assert!(!compound.has_goodbye_for(7));
    let packet = compound.packets().next().ok_or("missing BYE")?;
    assert_eq!(packet.goodbye_sources().len(), 0);
    assert_eq!(packet.goodbye_reason(), Some(&b"finished"[..]));
    Ok(())
}

#[test]
fn non_bye_packets_cannot_supply_sources_or_reason() -> TestResult {
    // A valid receiver report from source 7 is not a BYE.
    let wire = [0x80, 201, 0, 1, 0, 0, 0, 7];
    let compound = parse(&wire)?;
    assert!(!compound.has_goodbye_for(7));
    let packet = compound.packets().next().ok_or("missing RR")?;
    assert_eq!(packet.goodbye_sources().len(), 0);
    assert_eq!(packet.goodbye_reason(), None);
    Ok(())
}

#[test]
fn reason_preserves_exact_untrusted_octets_and_distinguishes_absent_from_empty() -> TestResult {
    for reason in [
        None,
        Some(&b""[..]),
        Some(&b"a"[..]),
        Some(&b"abc"[..]),
        Some(&b"private\0\xff reason"[..]),
    ] {
        let wire = goodbye(&[7], reason);
        let compound = parse(&wire)?;
        let packet = compound.packets().next().ok_or("missing BYE")?;
        assert_eq!(packet.goodbye_reason(), reason);
        assert!(!format!("{compound:?} {packet:?}").contains("private"));
    }
    let reason = [b'x'; 255];
    let sources: Vec<u32> = (0..31).collect();
    let wire = goodbye(&sources, Some(&reason));
    let compound = parse(&wire)?;
    let packet = compound.packets().next().ok_or("missing BYE")?;
    assert_eq!(packet.goodbye_sources().collect::<Vec<_>>(), sources);
    assert_eq!(packet.goodbye_reason(), Some(reason.as_slice()));
    Ok(())
}

#[test]
fn rtcp_padding_is_separate_from_reason_alignment() -> TestResult {
    let mut wire = goodbye(&[7], Some(b"x"));
    wire[0] |= 0x20;
    wire.extend_from_slice(&[0, 0, 0, 4]);
    let words = (wire.len() / 4 - 1) as u16;
    wire[2..4].copy_from_slice(&words.to_be_bytes());
    let compound = parse(&wire)?;
    let packet = compound.packets().next().ok_or("missing BYE")?;
    assert_eq!(packet.goodbye_reason(), Some(&b"x"[..]));
    assert_eq!(packet.goodbye_sources().collect::<Vec<_>>(), [7]);
    assert_eq!(packet.wire_bytes(), wire);
    Ok(())
}

#[test]
fn invalid_reason_source_count_or_later_packet_refuses_whole_datagram() {
    let mut wrong_alignment = goodbye(&[7], Some(b"x"));
    let last = wrong_alignment.len() - 1;
    wrong_alignment[last] = 1;
    assert_eq!(parse(&wrong_alignment), Err(PacketError::Goodbye));

    let mut missing_source = goodbye(&[7], None);
    missing_source[0] = 0x82;
    assert_eq!(parse(&missing_source), Err(PacketError::Goodbye));

    let mut truncated_reason = goodbye(&[7], Some(b"x"));
    truncated_reason[8] = 255;
    assert_eq!(parse(&truncated_reason), Err(PacketError::Goodbye));

    // A valid matching BYE cannot escape validation of a malformed trailing report.
    let mut bad_suffix = goodbye(&[7], None);
    bad_suffix.extend_from_slice(&[0x80, 200, 0, 0]);
    assert_eq!(parse(&bad_suffix), Err(PacketError::Report));
}

#[test]
fn conventional_compound_requires_the_report_and_cname_before_bye_is_visible() -> TestResult {
    let bye = goodbye(&[9, 7], Some(b"end"));
    assert_eq!(
        RtcpCompound::parse(&bye, PacketLimits::default(), RtcpMode::Compound),
        Err(PacketError::Compound)
    );
    let mut wire = vec![0x80, 201, 0, 1, 0, 0, 0, 7];
    wire.extend_from_slice(&[0x81, 202, 0, 2, 0, 0, 0, 7, 1, 1, b'x', 0]);
    wire.extend_from_slice(&bye);
    let compound = RtcpCompound::parse(&wire, PacketLimits::default(), RtcpMode::Compound)?;
    assert_eq!(compound.packet_count(), 3);
    assert!(compound.has_goodbye_for(7));
    assert!(compound.has_goodbye_for(9));
    assert!(!compound.has_goodbye_for(8));
    Ok(())
}
