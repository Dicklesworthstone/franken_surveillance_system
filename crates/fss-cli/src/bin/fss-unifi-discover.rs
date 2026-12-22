#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Owner-scoped UniFi discovery laboratory command. Results are untrusted
//! observations, not authentication, setup authority, or evidence of absence.

use asupersync::runtime::RuntimeBuilder;
use fss_cli::unifi_discover::{
    CliAction, parse_cli_args, print_help, print_usage_error, report_runtime_error, run_parsed,
};
use std::process::ExitCode;

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&args) {
        CliAction::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        CliAction::InvalidArgs(error) => {
            print_usage_error(error);
            ExitCode::FAILURE
        }
        CliAction::Run(options) => {
            let Ok(runtime) = RuntimeBuilder::current_thread()
                .blocking_threads(1, 1)
                .build()
            else {
                return report_runtime_error(&options, "runtime unavailable");
            };
            runtime.block_on(async {
                let Some(cx) = asupersync::Cx::current() else {
                    return report_runtime_error(&options, "runtime context unavailable");
                };
                run_parsed(options, &cx).await
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use fss_cli::unifi_discover::{CliAction, parse_cli_args, prepare_scopes};

    #[test]
    fn binary_delegate_validates_private_scopes_and_rejects_public_or_unapproved()
    -> Result<(), Box<dyn std::error::Error>> {
        let approval = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let prepared = prepare_scopes(&["192.168.4.0/22".to_owned()], "principal:owner", approval)?;
        assert_eq!(prepared.len(), 1);
        assert!(prepare_scopes(&["8.8.8.0/24".to_owned()], "principal:owner", approval).is_err());
        assert!(
            prepare_scopes(&["192.168.4.0/22".to_owned()], "principal:owner", "invalid").is_err()
        );
        assert!(matches!(
            parse_cli_args(&["--help".to_owned()]),
            CliAction::Help
        ));
        assert!(matches!(parse_cli_args(&[]), CliAction::InvalidArgs(_)));
        Ok(())
    }
}
