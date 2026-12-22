#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Bounded, explicitly approved native RTSP recording with durable recovery pins.

use std::io::{self, Write};
use std::process::ExitCode;

use fss_cli::ExitIdentity;

#[path = "fss-capture-rtsp/authentication.rs"]
mod authentication;
#[path = "fss-capture-rtsp/driver.rs"]
mod driver;
#[path = "fss-capture-rtsp/from_onvif.rs"]
mod from_onvif;
#[path = "fss-capture-rtsp/from_onvif_replay.rs"]
mod from_onvif_replay;
#[path = "fss-capture-rtsp/from_unifi.rs"]
mod from_unifi;
#[path = "fss-capture-rtsp/jpeg.rs"]
mod jpeg;
#[path = "fss-capture-rtsp/plan.rs"]
mod plan;
#[path = "fss-capture-rtsp/reconnect.rs"]
mod reconnect;
#[path = "fss-capture-rtsp/sentinel.rs"]
mod sentinel;
#[path = "fss-capture-rtsp/single.rs"]
mod single;
#[path = "fss-capture-rtsp/source_mode.rs"]
mod source_mode;
#[path = "fss-capture-rtsp/timing.rs"]
mod timing;

#[cfg(test)]
#[path = "../../../fss-reference/tests/hevc_recording_support/mod.rs"]
mod hevc_recording_support;
#[cfg(test)]
#[path = "fss-capture-rtsp/plan_mode_tests.rs"]
mod plan_mode_tests;

pub(crate) fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .take(
            from_onvif::MAX_ARGUMENTS
                .max(from_onvif_replay::MAX_ARGUMENTS)
                .max(from_unifi::MAX_ARGUMENTS)
                .max(sentinel::MAX_ARGUMENTS)
                + 2,
        )
        .collect();
    if args.first().and_then(|arg| arg.to_str()) == Some("jpeg") {
        return jpeg_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("sentinel") {
        return sentinel_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("retain-source") {
        return source_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("reconnect") {
        return reconnect_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("campaign-inspect") {
        return campaign_inspect_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("from-onvif") {
        return onvif_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("from-onvif-replay") {
        return onvif_replay_main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("from-unifi") {
        return unifi_main(&args[1..]);
    }
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return match write_bounded(plan::HELP.as_bytes()).and_then(|()| {
            write_bounded(single::HELP.as_bytes()).and_then(|()| {
                write_bounded(b"\nBounded reconnects: fss-capture-rtsp reconnect --help\nSource-first retention: fss-capture-rtsp retain-source --help\nNative JPEG capture/cold replay: fss-capture-rtsp jpeg --help\nPrivate ONVIF handoff: fss-capture-rtsp from-onvif --help\nPrivate ONVIF recorder replay: fss-capture-rtsp from-onvif-replay --help\nPrivate UniFi Protect selection: fss-capture-rtsp from-unifi --help\nLive trained detection: fss-capture-rtsp sentinel --help\n")
            })
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        };
    }
    let mut options = match single::SinglePlan::parse(&args) {
        Ok(options) => options,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    let result = if options.approved() {
        options.execute()
    } else {
        options
            .preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    };
    finish(result)
}

fn jpeg_main(args: &[std::ffi::OsString]) -> ExitCode {
    let help_args = if args.first().is_some_and(|arg| arg == "replay") {
        &args[1..]
    } else {
        args
    };
    if help_args.len() == 1 && matches!(help_args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(jpeg::HELP.as_bytes()));
    }
    let options = match jpeg::plan::Options::parse(args) {
        Ok(options) => options,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use jpeg --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(jpeg::run(&options))
}

fn sentinel_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(sentinel::HELP.as_bytes()));
    }
    let mut options = match sentinel::Options::parse(args) {
        Ok(options) => options,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use sentinel --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(if options.approved() {
        sentinel::execute(&mut options)
    } else {
        options
            .preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    })
}

fn campaign_inspect_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(reconnect::history::HELP.as_bytes()));
    }
    let inspection = match reconnect::history::Inspection::parse(args) {
        Ok(inspection) => inspection,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use campaign-inspect --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(inspection.execute())
}

fn onvif_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(from_onvif::HELP.as_bytes()));
    }
    let plan = match from_onvif::SourcePlan::parse(args) {
        Ok(plan) => plan,
        Err(code) => {
            eprintln!("{code}: invalid private ONVIF handoff plan; use from-onvif --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(if plan.approved() {
        plan.execute()
    } else {
        plan.preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    })
}

fn onvif_replay_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(from_onvif_replay::HELP.as_bytes()));
    }
    let plan = match from_onvif_replay::SourcePlan::parse(args) {
        Ok(plan) => plan,
        Err(code) => {
            eprintln!("{code}: invalid private recorder replay plan; use from-onvif-replay --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(if plan.approved() {
        plan.execute()
    } else {
        plan.preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    })
}

fn unifi_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(from_unifi::HELP.as_bytes()));
    }
    let plan = match from_unifi::SourcePlan::parse(args) {
        Ok(plan) => plan,
        Err(code) => {
            eprintln!("{code}: invalid private UniFi selection; use from-unifi --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    let result = if plan.approved() {
        plan.execute()
    } else {
        plan.preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}: {}", from_unifi::remediation(code));
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
    }
}

fn source_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(source_mode::HELP.as_bytes()));
    }
    let plan = match source_mode::SourcePlan::parse(args) {
        Ok(plan) => plan,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use retain-source --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    finish(if plan.approved() {
        plan.execute()
    } else {
        plan.preview()
            .and_then(|s| write_bounded((s + "\n").as_bytes()))
    })
}

fn reconnect_main(args: &[std::ffi::OsString]) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h")) {
        return finish(write_bounded(reconnect::HELP.as_bytes()));
    }
    let mut plan = match reconnect::ReconnectPlan::parse(args) {
        Ok(plan) => plan,
        Err(reason) => {
            eprintln!("ERR-CAPTURE-RTSP-ARGUMENT-001: {reason}; use reconnect --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    let result = if plan.approved() {
        reconnect::execute(&mut plan)
    } else {
        plan.preview()
            .and_then(|preview| write_bounded((preview + "\n").as_bytes()))
    };
    finish(result)
}

fn finish(result: Result<(), &'static str>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!(
                "{code}: capture not complete; preserve archive, pin journal and complete JSONL rows"
            );
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
    }
}

// Each call consumes bytes or one of eight permitted interruptions at that offset.
// Preview/help are bounded before reaching this writer; no write_all retry loop is hidden here.
fn write_bounded(bytes: &[u8]) -> Result<(), &'static str> {
    let mut out = io::stdout().lock();
    let mut offset = 0;
    let mut interrupted = 0_u8;
    while offset < bytes.len() {
        let end = (offset + 4096).min(bytes.len());
        match out.write(&bytes[offset..end]) {
            Ok(0) => return Err("ERR-CAPTURE-RTSP-OUTPUT-001"),
            Ok(count) => {
                offset += count;
                interrupted = 0;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 7 => {
                interrupted += 1;
            }
            Err(_) => return Err("ERR-CAPTURE-RTSP-OUTPUT-001"),
        }
    }
    out.flush().map_err(|_| "ERR-CAPTURE-RTSP-OUTPUT-001")
}
