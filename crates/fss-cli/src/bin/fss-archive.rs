#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Explicit local archive operator utility, not a second agent protocol.
use fss_cli::ExitIdentity;
use fss_cli::archive_cmd::{ArchiveCommandError, HELP, execute_archive, parse_archive_args};
use std::io::{self, Write};
use std::process::ExitCode;

#[path = "fss-archive/hevc_author.rs"]
mod hevc_author;
#[path = "fss-archive/http.rs"]
mod http;
#[path = "fss-archive/mirror_sealed.rs"]
mod mirror_sealed;
#[path = "fss-archive/pins.rs"]
mod pins;
#[path = "fss-archive/recipes.rs"]
mod recipes;
#[path = "fss-archive/replay.rs"]
mod replay;
#[path = "fss-archive/restore_matrix.rs"]
mod restore_matrix;
#[path = "fss-archive/s3.rs"]
mod s3;
#[path = "fss-archive/upload.rs"]
mod upload;
#[path = "fss-archive/work.rs"]
mod work;

pub(crate) fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(97).collect();
    if args.len() > 96 {
        eprintln!(
            "ERR-CLI-MALFORMED-VALUE-001: argument count exceeds bounded limit of 96 arguments"
        );
        return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
    }
    if mirror_sealed::handles(&args) {
        return mirror_sealed::dispatch(&args);
    }
    if hevc_author::handles(&args) {
        return hevc_author::dispatch(&args);
    }
    if http::handles(&args) {
        return http::dispatch(&args);
    }
    if recipes::handles(&args) {
        return recipes::dispatch(&args);
    }
    if replay::handles(&args) {
        return replay::dispatch(&args);
    }
    if restore_matrix::handles(&args) {
        return restore_matrix::dispatch(&args);
    }
    if pins::handles(&args) {
        return pins::dispatch(&args);
    }
    if s3::handles(&args) {
        return s3::dispatch(&args);
    }
    if upload::handles(&args) {
        return upload::dispatch(&args);
    }
    let result = if work::handles(&args) {
        work::execute(&args)
    } else {
        match parse_archive_args(&args) {
            Ok(None) => Ok(format!(
                "{HELP}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                work::HELP,
                pins::HELP,
                recipes::HELP,
                http::HELP,
                hevc_author::HELP,
                upload::HELP,
                replay::HELP,
                replay::TIME_HELP,
                restore_matrix::HELP,
                s3::HELP,
                mirror_sealed::HELP
            )),
            Ok(Some(options)) => execute_archive(&options),
            Err(error) => Err(error),
        }
    };
    match result {
        Ok(report) => match emit(&mut io::stdout().lock(), report.as_bytes()) {
            Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        },
        Err(error) => {
            let usage = matches!(&error, ArchiveCommandError::Argument { .. });
            let code = error.code();
            if let Some(report) = error.partial_report() {
                // Observed partial durability is useful even when the command fails. Never
                // convert a partial report (or a stdout failure) into a successful exit.
                let _ = emit(&mut io::stdout().lock(), report.as_bytes());
            }
            eprintln!("{code}: {error}");
            if error.partial_report().is_some() {
                eprintln!(
                    "Restoration is incomplete. The new private archive may retain durable windows or catalog pages; preserve it for inspection. Do not treat a visible receipt as durable unless the report acknowledges its sync. No automatic cleanup or retry occurred. Use fss-archive help."
                );
            } else if work::handles(&args) {
                eprintln!(
                    "No complete report was emitted. Only exact checkpointed roots may have committed. Retain the original work pin, inspect storage and reconcile before retrying; no automatic cleanup occurred. Use fss-archive help."
                );
            } else {
                eprintln!(
                    "No complete report was emitted. Existing roots are not repaired, deleted or replaced. An incomplete export may remain; reconcile COMPLETE.json before reuse. Use fss-archive help."
                );
            }
            ExitCode::from(if usage {
                ExitIdentity::MALFORMED_VALUE.code
            } else {
                ExitIdentity::RUNTIME_FAILURE.code
            })
        }
    }
}

// Do not let repeated EINTR turn the final report into an unbounded retry loop.
fn emit(writer: &mut impl Write, mut bytes: &[u8]) -> io::Result<()> {
    let mut interrupted = 0;
    while !bytes.is_empty() {
        let chunk = &bytes[..bytes.len().min(64 * 1024)];
        match writer.write(chunk) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) if n <= chunk.len() => {
                bytes = &bytes[n..];
                interrupted = 0;
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted && interrupted < 7 => interrupted += 1,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
