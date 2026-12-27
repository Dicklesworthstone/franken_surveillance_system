#![forbid(unsafe_code)]
//! Bounded diagnostics over fragment retirement receipts in a verified recording.

use fss_reference::ingest::rtpdump::import::RtpImportReport;
use std::io::{self, Write};

const PAGE_SIZE: usize = 32;

pub(super) fn write_report(
    report: &RtpImportReport,
    offset: Option<usize>,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut count = 0;
    let mut packets = 0_u64;
    let mut bytes = 0_u64;
    let end = offset.map(|first| first.saturating_add(PAGE_SIZE));
    for receipt in report.retired_fragments() {
        if offset
            .zip(end)
            .is_some_and(|(first, end)| (first..end).contains(&count))
        {
            writeln!(
                out,
                "retired_chain={count} generation={} ssrc={} reason={:?} first_sequence={} last_sequence={} packets={} nal_bytes={}",
                receipt.key.generation,
                receipt.key.ssrc,
                receipt.reason,
                receipt.first_sequence,
                receipt.last_sequence,
                receipt.fragments,
                receipt.byte_len,
            )?;
        }
        count += 1;
        packets += receipt.fragments as u64;
        bytes += receipt.byte_len as u64;
    }
    writeln!(out, "retired_fragment_chains={count}")?;
    writeln!(out, "retired_fragment_packets={packets}")?;
    writeln!(out, "retired_fragment_nal_bytes={bytes}")?;
    if let Some(next) = end.filter(|end| *end < count) {
        writeln!(out, "next_fragment_offset={next}")?;
    }
    Ok(())
}
