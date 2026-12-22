#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Consolidated agent-friendly CLI and multicall `argv[0]` dispatcher for Franken Surveillance
//! System (`RC-10`).
//!
//! When invoked via a symlink or `argv[0]` basename matching one of the 46 legacy companion tools
//! (`fss-archive`, `fss-probe`, `fss-dashboard`, `fss-file`, `fss-event`, `fss-infer`, etc.) or
//! with `FSS_MULTICALL_ARGV0` set, dispatches directly into that tool with zero namespace collision
//! against unified `fss <domain> <verb>` subcommands (for example `fss archive` vs `fss-archive`).

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use fss_cli::multicall::normalize_argv0_name;
use fss_cli::{
    ERR_CLI_RUNTIME_FAILURE, ExitIdentity, FssCommand, emit_diagnostic, execute_live_fss_with_exit,
    parse_fss_args,
};

mod legacy_bins;

fn main() -> ExitCode {
    if let Some(override_name) = env::var_os("FSS_MULTICALL_ARGV0")
        && let Some(name) = normalize_argv0_name(&override_name)
        && let Some(code) = legacy_bins::dispatch(&name)
    {
        return code;
    }
    if let Some(argv0) = env::args_os().next()
        && let Some(name) = normalize_argv0_name(&argv0)
        && let Some(code) = legacy_bins::dispatch(&name)
    {
        return code;
    }

    match parse_fss_args(env::args_os().skip(1)) {
        Ok(command) => {
            let is_json = command.is_json();
            let metered =
                matches!(&command, FssCommand::EventHydrationQuery(args) if args.request.is_some());
            let (output, exit_id) = execute_live_fss_with_exit(command);
            let status = emit_reply(
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
                &output,
                exit_id,
                is_json,
                metered,
            );
            ExitCode::from(status.code)
        }
        Err(error) => {
            emit_diagnostic(&error, "fss", None);
            ExitCode::from(error.exit_identity().code)
        }
    }
}

// A read can commit before its reply reaches the caller. Never rerun the
// command, copy a failed reply to stderr, or report success after a short write.
fn emit_reply(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    output: &str,
    exit: ExitIdentity,
    is_json: bool,
    metered: bool,
) -> ExitIdentity {
    if !is_json && exit.code != 0 {
        let _ = writeln!(stderr, "{output}").and_then(|()| stderr.flush());
        return exit;
    }
    if writeln!(stdout, "{output}")
        .and_then(|()| stdout.flush())
        .is_ok()
    {
        return exit;
    }
    let status = if exit.code == 0 {
        ExitIdentity::RUNTIME_FAILURE
    } else {
        exit
    };
    if metered {
        // Only registered constants reach this diagnostic. Even a refusal can
        // follow a durable debit. No external effect is involved in H0/H1.
        let _ = writeln!(
            stderr,
            concat!(
                r#"{{"schema":"fss.cli_diagnostic.v1","phase":"reply_delivery","binary":"fss","command":"query","#,
                r#""argument_index":null,"redacted_input":"[redacted]","error_id":"{error}","exit_id":"{id}","exit_code":{code},"#,
                r#""contract_basis":"fss/1","effect_started":false,"retryable":false,"recovery_class":"reconciliation_required","#,
                r#""correlation_id":"corr-fss-{error}","proof_handle":"fss://proof/cli/query-delivery","#,
                r#""detail":"Could not confirm the complete reply. Session tokens may have been charged and a cursor consumed.","#,
                r#""recovery_hint":"Check the retained session journal and root pin before any further request. Do not retry automatically."}}"#,
            ),
            error = ERR_CLI_RUNTIME_FAILURE,
            id = status.identifier,
            code = status.code,
        ).and_then(|()| stderr.flush());
    }
    status
}

#[cfg(test)]
mod output_tests {
    use super::*;

    #[test]
    fn successful_writes_preserve_stream_newline_and_status() {
        let success = ExitIdentity::SUCCESS;
        let refused = ExitIdentity::AGENT_REFUSED;
        for (json, status, to_stdout) in [
            (true, success, true),
            (false, success, true),
            (true, refused, true),
            (false, refused, false),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                emit_reply(&mut out, &mut err, "reply", status, json, true),
                status
            );
            let (used, unused) = if to_stdout { (out, err) } else { (err, out) };
            assert_eq!(used, b"reply\n");
            assert!(unused.is_empty());
        }
    }

    #[test]
    fn partial_delivery_never_repeats_a_payload_or_masks_a_refusal() {
        let mut prefix = [0; 3];
        let mut err = Vec::new();
        let exit = ExitIdentity::AGENT_REFUSED;
        let status = emit_reply(
            &mut prefix.as_mut_slice(),
            &mut err,
            "private",
            exit,
            true,
            true,
        );
        assert_eq!(status, exit);
        assert_eq!(&prefix, b"pri");
        let reason = String::from_utf8_lossy(&err);
        assert!(reason.contains(exit.identifier) && !reason.contains("private"));
        assert_eq!(
            emit_reply(
                &mut &mut [][..],
                &mut &mut [][..],
                "private",
                ExitIdentity::SUCCESS,
                true,
                true
            ),
            ExitIdentity::RUNTIME_FAILURE
        );
    }

    #[test]
    fn a_failed_flush_is_a_delivery_failure_even_after_a_complete_write() {
        struct FailedFlush(Vec<u8>);
        impl Write for FailedFlush {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut out = FailedFlush(Vec::new());
        let mut err = Vec::new();
        assert_eq!(
            emit_reply(
                &mut out,
                &mut err,
                "body",
                ExitIdentity::SUCCESS,
                false,
                false
            ),
            ExitIdentity::RUNTIME_FAILURE
        );
        assert_eq!(out.0, b"body\n");
        assert!(err.is_empty());
    }
}
