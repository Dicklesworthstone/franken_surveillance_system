#![forbid(unsafe_code)]
//! Read-only operator inspection of recorded transport windows.

use std::io::Write;

use fss_reference::ingest::rtp_continuity::{
    MAX_REORDER_TOLERANCE, MAX_WINDOW_PACKETS, RtpContinuityPolicy, RtpWindowOutcome,
};
use fss_reference::ingest::rtpdump::{import::ImportEnd, recovery::inspect_rtp_continuity};
use fss_reference::{ReferenceDeployment, ReplayCx};

use super::{ERR_CLI_MALFORMED_VALUE, Options, ParseResult, Result, Values, number};

pub(super) const OPTIONS: [&str; 4] = [
    "--window-packets",
    "--reorder-tolerance",
    "--max-jitter-ns",
    "--window-offset",
];
const PAGE: usize = 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Settings {
    policy: RtpContinuityPolicy,
    offset: usize,
}

impl Settings {
    pub(super) fn read_options(&mut self, values: &Values) -> ParseResult<()> {
        let p = &mut self.policy;
        p.window_packets = number(values, "--window-packets", p.window_packets)?;
        p.reorder_tolerance_packets =
            number(values, "--reorder-tolerance", p.reorder_tolerance_packets)?;
        p.max_jitter_threshold_ns = number(values, "--max-jitter-ns", p.max_jitter_threshold_ns)?;
        self.offset = number(values, "--window-offset", 0)?;
        if !(2..=MAX_WINDOW_PACKETS).contains(&p.window_packets)
            || p.reorder_tolerance_packets > MAX_REORDER_TOLERANCE
        {
            return Err((
                ERR_CLI_MALFORMED_VALUE,
                "invalid RTP continuity window or reorder tolerance",
            ));
        }
        Ok(())
    }
}

pub(super) fn run(
    options: &Options,
    settings: Settings,
    cx: &ReplayCx,
    deployment: &ReferenceDeployment,
    out: &mut impl Write,
) -> Result<()> {
    let p = settings.policy;
    let (retained, continuity) =
        inspect_rtp_continuity(options.source_root, options.policy, p, cx, deployment)?;
    let source = retained.report();
    let end = match source.end() {
        ImportEnd::Ended => "ended",
        ImportEnd::FramingRefused(_) => "framing_refused",
    };
    writeln!(
        out,
        "operation=retained_rtp_continuity\nsource_root={}\nsource_sha256={}\nsource_records={}\nimport_complete=true\ncontainer_end={end}",
        retained.root(), source.input_digest(), source.records().len()
    )?;
    writeln!(
        out,
        "time_basis=recorder_offset\ncapture_time_class=unknown\nlive_coverage=false\nabsence_certifiable=false"
    )?;
    writeln!(
        out,
        "window_packets={}\nreorder_tolerance_packets={}\nmax_jitter_ns={}\nrtp_clock_hz={}",
        p.window_packets, p.reorder_tolerance_packets, p.max_jitter_threshold_ns, p.clock_rate
    )?;
    writeln!(out, "generations={}", continuity.generations().len())?;
    for generation in continuity.generations() {
        let cause = generation.cause.map_or("initial", |why| why.as_str());
        write!(
            out,
            "generation={} cause={cause} start_offset_ns={} end_offset_ns={}",
            generation.generation, generation.interval.earliest.0, generation.interval.latest.0
        )?;
        if let Some(first) = &generation.first_picture {
            writeln!(
                out,
                " first_picture=verified first_sequence={} last_sequence={}",
                first.sequence, first.completed_at_sequence
            )?;
        } else {
            writeln!(
                out,
                " first_picture=unverified reasons={}",
                generation.pre_first_frame_lost.join(",")
            )?;
        }
    }
    let windows = continuity.windows();
    let mut verified = 0;
    let mut degraded = 0;
    let mut clean_unverified = 0;
    let mut too_short = 0;
    let mut missing_positions = 0_u64;
    for window in windows {
        match &window.outcome {
            RtpWindowOutcome::Verified { .. } => verified += 1,
            RtpWindowOutcome::Degraded { .. } => degraded += 1,
            RtpWindowOutcome::CleanNotVerified { .. } => clean_unverified += 1,
            RtpWindowOutcome::TooShort => too_short += 1,
        }
        missing_positions += window.missing_positions;
    }
    writeln!(
        out,
        "windows={}\nverified_windows={verified}\ndegraded_windows={degraded}\nclean_not_verified_windows={clean_unverified}\ntoo_short_windows={too_short}\nwindow_missing_positions={missing_positions}",
        windows.len()
    )?;
    for (index, window) in windows.iter().enumerate().skip(settings.offset).take(PAGE) {
        writeln!(
            out,
            "window={index} generation={} outcome={} start_sequence={} end_sequence={} start_offset_ns={} end_offset_ns={} packets_observed={} missing_positions={} discontinuities={} jitter_ns={} lost_dimensions={}",
            window.generation,
            window.outcome.as_str(),
            window.start_seq,
            window.end_seq,
            window.interval.earliest.0,
            window.interval.latest.0,
            window.packets_observed,
            window.missing_positions,
            window.discontinuities,
            window.observed_jitter_ns,
            window.lost_dimensions.join(",")
        )?;
    }
    let next = settings.offset.saturating_add(PAGE);
    if next < windows.len() {
        writeln!(out, "next_window_offset={next}")?;
    }
    Ok(())
}
