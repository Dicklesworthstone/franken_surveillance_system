#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Read-only, digest-pinned moving-feature clock hypothesis scans.

#[cfg(test)]
#[path = "fss-clock-align/tests.rs"]
mod tests;

use fss_cli::agent_json::{object, string};
use fss_cli::clock_alignment::{self, MAX_INPUT_BYTES, MAX_REPORT_BYTES, Result, failure, input};
#[cfg(test)]
use fss_cli::json_input::parse;
use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
use fss_reference::ReplayCx;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_WORK: u64 = 100_000_000;
const MAX_WORK: u64 = 1_000_000_000;
const HELP: &str = "fss-clock-align --input QUERY.json --input-digest sha256:HEX [--work-units N]\n\nRead one explicitly pinned local query and report EVERY supplied clock hypothesis over\nnative moving-feature fits. fss.clock_alignment_query.v1 searches constant offsets;\nfss.clock_drift_query.v1 searches explicit offset/rate pairs at a declared target anchor.\nfss.clock_validation_query.v1 checks the frozen inventory across disjoint capture sessions\nand projects time intervals with ALL supplied hypotheses, including unsupported ones.\nNo camera contact, source hydration, clock activation, coverage or effects. Source,\nassociation and calibration pins remain caller assertions. See docs/MOVING_TARGET_CLOCK_ALIGNMENT.md.\nExit 0: complete scan with at least one all-times-supported hypothesis (possibly ambiguous);\nfor clock validation, that hypothesis must pass the search and every additional session.\nExit 3: complete inventory without such support. Exit 2: refused/incomplete.\n";

#[derive(Debug)]
struct Options {
    input: PathBuf,
    digest: ContentDigest,
    work: u64,
}
fn options(args: impl IntoIterator<Item = OsString>) -> Result<Option<Options>> {
    let args: Vec<_> = args.into_iter().collect();
    if args.len() == 1 && matches!(args[0].to_str(), Some("--help" | "-h")) {
        return Ok(None);
    }
    let mut fields = BTreeMap::new();
    let mut it = args.into_iter();
    while let Some(key) = it.next() {
        let key = key
            .to_str()
            .ok_or_else(|| failure("input", "option is not UTF-8"))?
            .to_owned();
        if !["--input", "--input-digest", "--work-units"].contains(&key.as_str()) {
            return Err(failure("input", "unknown option; use --help"));
        }
        let value = it
            .next()
            .ok_or_else(|| failure("input", "option needs a value"))?;
        if fields.insert(key, value).is_some() {
            return Err(failure("input", "duplicate option"));
        }
    }
    let path = fields
        .get("--input")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| failure("input", "missing input file"))?;
    let digest = fields
        .get("--input-digest")
        .and_then(|s| s.to_str())
        .ok_or_else(|| failure("input", "missing independent input digest"))?;
    let work = fields
        .get("--work-units")
        .map(|s| {
            s.to_str()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|v| (1..=MAX_WORK).contains(v))
                .ok_or_else(|| failure("input", "work-units must be 1..=1000000000"))
        })
        .transpose()?
        .unwrap_or(DEFAULT_WORK);
    Ok(Some(Options {
        input: path,
        digest: input::digest(digest)?,
        work,
    }))
}
fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<()> {
    cx.checkpoint(stage).map_err(|error| match error {
        fss_reference::ReplayAdapterError::CancellationRequested => {
            failure("cancelled", "clock analysis cancelled")
        }
        _ => failure("authority", "local analysis admission refused"),
    })
}
fn read_input(path: &Path, cx: &ReplayCx) -> Result<Vec<u8>> {
    checkpoint(cx, "clock_alignment:before_read")?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| failure("io", "input cannot be inspected"))?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_INPUT_BYTES as u64 {
        return Err(failure(
            "io",
            "input must be a bounded regular file, not a symlink",
        ));
    }
    let file = File::open(path).map_err(|_| failure("io", "input cannot be opened"))?;
    let opened = file
        .metadata()
        .map_err(|_| failure("io", "opened input cannot be inspected"))?;
    if !opened.is_file() || opened.len() > MAX_INPUT_BYTES as u64 {
        return Err(failure("io", "opened input exceeds regular-file bound"));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(opened.len() as usize)
        .map_err(|_| failure("limit", "input allocation refused"))?;
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| failure("io", "input read failed"))?;
    checkpoint(cx, "clock_alignment:after_read")?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(failure("limit", "input exceeds byte limit"));
    }
    Ok(bytes)
}
#[cfg(test)]
fn analyze(bytes: &[u8], expected: ContentDigest, work_limit: u64) -> Result<(String, bool)> {
    clock_alignment::analyze_with_probe(bytes, expected, work_limit, &|| false)
}

fn replay_context() -> Result<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:clock-alignment".into(),
        operation_id: OperationId::parse("operation:clock-alignment")
            .map_err(|_| failure("authority", "operation identity refused"))?,
        principal: "principal:local-operator".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes((MAX_INPUT_BYTES + MAX_REPORT_BYTES) as u64)
            .build()
            .map_err(|_| failure("authority", "local resource allowance refused"))?,
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:no-publication".into(),
        anchor_universe: ContentDigest::sha256(input::SCHEMA.as_bytes()),
        generation: 1,
    })
    .map_err(|_| failure("authority", "local authority refused"))?;
    // The inspection owner requires an exact absolute root. Resolving the existing
    // working directory preserves this standalone reader's scope without creating a store.
    let root = std::env::current_dir()
        .map_err(|_| failure("authority", "local working directory unavailable"))?;
    ReplayCx::from_context_authority_read_only(&authority, root)
        .map_err(|_| failure("authority", "local file context refused"))
}

fn execute(options: &Options, cx: &ReplayCx, out: &mut impl Write) -> Result<bool> {
    let result = (|| {
        let bytes = read_input(&options.input, cx)?;
        checkpoint(cx, "clock_alignment:before_scan")?;
        let cancelled = || cx.is_cancelled();
        let (report, supported) =
            clock_alignment::analyze_with_probe(&bytes, options.digest, options.work, &cancelled)?;
        checkpoint(cx, "clock_alignment:before_output")?;
        out.write_all(report.as_bytes())
            .and_then(|_| out.write_all(b"\n"))
            .and_then(|_| out.flush())
            .map_err(|_| failure("output", "report output or flush failed"))?;
        Ok(supported)
    })();
    cx.drain_and_finalize();
    result
}
pub(crate) fn main() -> ExitCode {
    let result = options(std::env::args_os().skip(1)).and_then(|options| match options {
        None => io::stdout()
            .lock()
            .write_all(HELP.as_bytes())
            .map(|_| true)
            .map_err(|_| failure("output", "help output failed")),
        Some(options) => execute(&options, &replay_context()?, &mut io::stdout().lock()),
    });
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(error) => {
            let outcome = if error.code == "ERR-CLOCK-ALIGNMENT-CANCELLED-001" {
                "cancelled"
            } else {
                "refused"
            };
            eprintln!(
                "{}",
                object(&[
                    ("schema", string("fss.clock_alignment_error.v1")),
                    ("outcome", string(outcome)),
                    ("code", string(error.code)),
                    ("detail", string(&error.detail))
                ])
            );
            ExitCode::from(2)
        }
    }
}
