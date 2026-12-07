#![forbid(unsafe_code)]
//! Operator inspection of recorded transport windows without effect reconciliation.

use std::io::Write;

use fss_core::{CaptureInterval, TimestampNs};

use fss_reference::ReplayCx;
use fss_reference::ingest::rtp_continuity::{
    MAX_REORDER_TOLERANCE, MAX_WINDOW_PACKETS, RtpAbsenceAnswer, RtpAbsenceRefusal,
    RtpContinuityPolicy, RtpContinuityReport, RtpWindowOutcome,
};
use fss_reference::ingest::rtpdump::{
    import::ImportEnd, recovery::inspect_existing_rtp_continuity,
};

use super::{
    ERR_CLI_MALFORMED_VALUE, ERR_CLI_MISSING_VALUE, Options, ParseResult, Result, Values, number,
};

pub(super) const OPTIONS: [&str; 7] = [
    "--window-packets",
    "--reorder-tolerance",
    "--max-jitter-ns",
    "--window-offset",
    "--generation-offset",
    "--from-offset-ns",
    "--through-offset-ns",
];
const PAGE: usize = 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Settings {
    policy: RtpContinuityPolicy,
    offset: usize,
    generation_offset: usize,
    interval: Option<(u64, u64)>,
}

impl Settings {
    pub(super) fn read_options(&mut self, values: &Values) -> ParseResult<()> {
        let p = &mut self.policy;
        p.window_packets = number(values, "--window-packets", p.window_packets)?;
        p.reorder_tolerance_packets =
            number(values, "--reorder-tolerance", p.reorder_tolerance_packets)?;
        p.max_jitter_threshold_ns = number(values, "--max-jitter-ns", p.max_jitter_threshold_ns)?;
        self.offset = number(values, "--window-offset", 0)?;
        self.generation_offset = number(values, "--generation-offset", 0)?;
        if !(2..=MAX_WINDOW_PACKETS).contains(&p.window_packets)
            || p.reorder_tolerance_packets > MAX_REORDER_TOLERANCE
        {
            return Err((
                ERR_CLI_MALFORMED_VALUE,
                "invalid RTP continuity window or reorder tolerance",
            ));
        }
        self.interval = match (
            values.contains_key("--from-offset-ns"),
            values.contains_key("--through-offset-ns"),
        ) {
            (false, false) => None,
            (true, true) => {
                let from = number(values, "--from-offset-ns", 0_u64)?;
                let through = number(values, "--through-offset-ns", 0_u64)?;
                if from > through {
                    return Err((
                        ERR_CLI_MALFORMED_VALUE,
                        "recorder interval ends before it starts",
                    ));
                }
                Some((from, through))
            }
            _ => {
                return Err((
                    ERR_CLI_MISSING_VALUE,
                    "supply both recorder interval endpoints",
                ));
            }
        };
        Ok(())
    }
}

pub(super) fn run(
    options: &Options,
    settings: Settings,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> Result<()> {
    let p = settings.policy;
    let (retained, continuity) =
        inspect_existing_rtp_continuity(&options.site, options.source_root, options.policy, p, cx)?;
    let source = retained.report();
    let end = match source.end() {
        ImportEnd::Ended => "ended",
        ImportEnd::FramingRefused(_) => "framing_refused",
    };
    writeln!(
        out,
        "operation=retained_rtp_continuity\nsource_root={}\nsource_sha256={}\nsource_records={}\nimport_complete=true\ncontainer_end={end}",
        retained.root(),
        source.input_digest(),
        source.records().len()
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
    for generation in continuity
        .generations()
        .iter()
        .skip(settings.generation_offset)
        .take(PAGE)
    {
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
    if let Some((from, through)) = settings.interval {
        write_interval(&continuity, from, through, out)?;
    }
    let next_generation = settings.generation_offset.saturating_add(PAGE);
    if next_generation < continuity.generations().len() {
        writeln!(out, "next_generation_offset={next_generation}")?;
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

fn write_interval(
    report: &RtpContinuityReport,
    from: u64,
    through: u64,
    out: &mut impl Write,
) -> Result<()> {
    let interval = CaptureInterval::new(
        TimestampNs(i128::from(from)),
        TimestampNs(i128::from(through)),
    )?;
    writeln!(
        out,
        "query_from_offset_ns={from}\nquery_through_offset_ns={through}"
    )?;
    // Only the native interval evaluator knows whether *every* intersecting window was in
    // one contiguous, verified generation. Its storage check runs after that condition.
    match report.absence_over(interval) {
        RtpAbsenceAnswer::NotCertified(RtpAbsenceRefusal::GapOverlaps { gaps }) => {
            writeln!(
                out,
                "query_transport=gap_overlap\nquery_gap_windows={}",
                gaps.len()
            )?;
            for (generation, start, end, offsets) in gaps.iter().take(PAGE) {
                writeln!(
                    out,
                    "query_gap_generation={generation} start_sequence={start} end_sequence={end} start_offset_ns={} end_offset_ns={}",
                    offsets.earliest.0, offsets.latest.0
                )?;
            }
            writeln!(
                out,
                "query_omitted_gap_windows={}",
                gaps.len().saturating_sub(PAGE)
            )?;
        }
        RtpAbsenceAnswer::NotCertified(RtpAbsenceRefusal::NotVerified { windows }) => {
            writeln!(
                out,
                "query_transport=window_unverified\nquery_unverified_windows={}",
                windows.len()
            )?;
        }
        RtpAbsenceAnswer::NotCertified(RtpAbsenceRefusal::GenerationUnverified { generations }) => {
            writeln!(
                out,
                "query_transport=generation_unverified\nquery_unverified_generations={}",
                generations.len()
            )?;
        }
        RtpAbsenceAnswer::NotCertified(RtpAbsenceRefusal::OutsideVerifiedCoverage) => {
            writeln!(out, "query_transport=outside_verified_coverage")?;
        }
        RtpAbsenceAnswer::NotCertified(RtpAbsenceRefusal::StoredWitnessRule(_))
        | RtpAbsenceAnswer::RequiresRetention(_) => {
            writeln!(out, "query_transport=verified")?;
        }
    }
    Ok(())
}
