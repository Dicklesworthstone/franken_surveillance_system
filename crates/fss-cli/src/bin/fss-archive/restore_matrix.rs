#![forbid(unsafe_code)]
//! Deterministic local operator CLI subcommand exposing the `FSS-068` incident retrieval
//! verification engine and `FSS-069` 14-scenario archive restore & fault matrix proof suite.
//!
//! No remote network endpoint, disk archive mutation, live KMS/HSM unwrap, or effect authority
//! is ever granted or contacted.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::process::ExitCode;

use fss_cli::{
    ERR_CLI_DUPLICATE_OPTION, ERR_CLI_INVALID_UNICODE, ERR_CLI_MALFORMED_VALUE,
    ERR_CLI_MISSING_VALUE, ERR_CLI_RUNTIME_FAILURE, ERR_CLI_UNKNOWN_OPTION, ExitIdentity,
};
use fss_core::{ContentDigest, DigestAlgorithm};
use fss_object::incident_retrieval::{ERR_SECRET, contains_secret_or_credential_pattern};
use fss_object::restore_fault_matrix::proof_suite::{
    run_restore_fault_matrix, verify_restore_matrix_proof,
};

const DEFAULT_SEED: u64 = 20_261_122_001;
const DEFAULT_BASIS_LABEL: &str = "contract-basis:fss-069-v1";
const MAX_BASIS_LABEL_BYTES: usize = 256;

pub(super) const HELP: &str = "fss-archive restore-matrix [options]\n\
  Optional: --seed U64 --contract-basis sha256:HEX | --basis-label TEXT --json\n\
  Runs the deterministic 14-scenario FSS-068/FSS-069 archive restore, encryption-rotation,\n\
  retrievability-witness, eventual-lag, corruption, cancellation, and tamper proof matrix\n\
  and independently verifies the sealed proof bundle before emitting JSONL.\n\
  Excludes live S3 network I/O, physical RaptorQ coding, and live KMS/HSM unwrap.\n\
  Never grants effect authority, writes disk archives, or echoes secret-bearing inputs.\n";

pub(super) fn handles(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|value| value == OsStr::new("restore-matrix"))
}

enum Error {
    Argument(&'static str, &'static str),
    SecretRejected,
    Matrix(String),
    Verification(&'static str, String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(_, message) => f.write_str(message),
            Self::SecretRejected => {
                f.write_str("basis label rejected: secret or credential pattern detected")
            }
            Self::Matrix(detail) => write!(f, "restore fault matrix execution failed: {detail}"),
            Self::Verification(_, detail) => {
                write!(f, "standalone restore proof verification failed: {detail}")
            }
        }
    }
}

struct Options {
    seed: u64,
    contract_basis: ContentDigest,
}

fn parse_sha256(raw: &str) -> Result<ContentDigest, Error> {
    let digest = ContentDigest::parse(raw).map_err(|_| {
        Error::Argument(
            ERR_CLI_MALFORMED_VALUE,
            "contract basis must be a canonical lowercase sha256:HEX digest",
        )
    })?;
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes().iter().all(|&b| b == 0) {
        return Err(Error::Argument(
            ERR_CLI_MALFORMED_VALUE,
            "contract basis must be a nonzero sha256 digest",
        ));
    }
    Ok(digest)
}

fn parse(args: &[OsString]) -> Result<Options, Error> {
    if !handles(args)
        || args.len() > 16
        || args.iter().any(|arg| arg.as_encoded_bytes().len() > 4096)
    {
        return Err(Error::Argument(
            ERR_CLI_MALFORMED_VALUE,
            "restore-matrix argument count or length exceeds bound",
        ));
    }
    let mut seed: Option<u64> = None;
    let mut basis_digest: Option<ContentDigest> = None;
    let mut basis_label: Option<String> = None;
    let mut saw_json = false;

    let mut idx = 1usize;
    while idx < args.len() {
        let token = args[idx].to_str().ok_or(Error::Argument(
            ERR_CLI_INVALID_UNICODE,
            "restore-matrix arguments must be valid UTF-8",
        ))?;
        let (flag, inline_value) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        match flag {
            "--json" => {
                if inline_value.is_some() {
                    return Err(Error::Argument(
                        ERR_CLI_MALFORMED_VALUE,
                        "--json takes no value",
                    ));
                }
                if saw_json {
                    return Err(Error::Argument(
                        ERR_CLI_DUPLICATE_OPTION,
                        "duplicate --json option",
                    ));
                }
                saw_json = true;
                idx += 1;
            }
            "--seed" => {
                if seed.is_some() {
                    return Err(Error::Argument(
                        ERR_CLI_DUPLICATE_OPTION,
                        "duplicate --seed option",
                    ));
                }
                let raw = match inline_value {
                    Some(v) => {
                        idx += 1;
                        v
                    }
                    None => {
                        idx += 1;
                        let next = args.get(idx).ok_or(Error::Argument(
                            ERR_CLI_MISSING_VALUE,
                            "--seed requires an unsigned 64-bit integer value",
                        ))?;
                        idx += 1;
                        next.to_str().ok_or(Error::Argument(
                            ERR_CLI_INVALID_UNICODE,
                            "--seed value must be valid UTF-8",
                        ))?
                    }
                };
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::Argument(
                        ERR_CLI_MALFORMED_VALUE,
                        "--seed must be a canonical unsigned decimal integer",
                    ));
                }
                let parsed = raw.parse::<u64>().map_err(|_| {
                    Error::Argument(ERR_CLI_MALFORMED_VALUE, "--seed exceeds u64 range")
                })?;
                seed = Some(parsed);
            }
            "--contract-basis" => {
                if basis_digest.is_some() {
                    return Err(Error::Argument(
                        ERR_CLI_DUPLICATE_OPTION,
                        "duplicate --contract-basis option",
                    ));
                }
                let raw = match inline_value {
                    Some(v) => {
                        idx += 1;
                        v
                    }
                    None => {
                        idx += 1;
                        let next = args.get(idx).ok_or(Error::Argument(
                            ERR_CLI_MISSING_VALUE,
                            "--contract-basis requires a sha256:HEX digest",
                        ))?;
                        idx += 1;
                        next.to_str().ok_or(Error::Argument(
                            ERR_CLI_INVALID_UNICODE,
                            "--contract-basis must be valid UTF-8",
                        ))?
                    }
                };
                basis_digest = Some(parse_sha256(raw)?);
            }
            "--basis-label" => {
                if basis_label.is_some() {
                    return Err(Error::Argument(
                        ERR_CLI_DUPLICATE_OPTION,
                        "duplicate --basis-label option",
                    ));
                }
                let raw = match inline_value {
                    Some(v) => {
                        idx += 1;
                        v
                    }
                    None => {
                        idx += 1;
                        let next = args.get(idx).ok_or(Error::Argument(
                            ERR_CLI_MISSING_VALUE,
                            "--basis-label requires a bounded non-secret UTF-8 string",
                        ))?;
                        idx += 1;
                        next.to_str().ok_or(Error::Argument(
                            ERR_CLI_INVALID_UNICODE,
                            "--basis-label must be valid UTF-8",
                        ))?
                    }
                };
                if raw.trim().is_empty()
                    || raw.len() > MAX_BASIS_LABEL_BYTES
                    || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err(Error::Argument(
                        ERR_CLI_MALFORMED_VALUE,
                        "--basis-label must be non-empty control-free UTF-8 <= 256 bytes",
                    ));
                }
                if contains_secret_or_credential_pattern(raw) {
                    return Err(Error::SecretRejected);
                }
                basis_label = Some(raw.to_owned());
            }
            _ => {
                return Err(Error::Argument(
                    ERR_CLI_UNKNOWN_OPTION,
                    "unknown restore-matrix option; use fss-archive help",
                ));
            }
        }
    }

    if basis_digest.is_some() && basis_label.is_some() {
        return Err(Error::Argument(
            ERR_CLI_MALFORMED_VALUE,
            "--contract-basis and --basis-label are mutually exclusive",
        ));
    }

    let contract_basis = match (basis_digest, basis_label) {
        (Some(d), None) => d,
        (None, Some(label)) => ContentDigest::sha256(label.as_bytes()),
        (None, None) => ContentDigest::sha256(DEFAULT_BASIS_LABEL.as_bytes()),
        (Some(_), Some(_)) => {
            return Err(Error::Argument(
                ERR_CLI_MALFORMED_VALUE,
                "--contract-basis and --basis-label are mutually exclusive",
            ));
        }
    };

    Ok(Options {
        seed: seed.unwrap_or(DEFAULT_SEED),
        contract_basis,
    })
}

fn execute(options: &Options) -> Result<String, Error> {
    let proof = run_restore_fault_matrix(options.seed, options.contract_basis)
        .map_err(|e| Error::Matrix(e.to_string()))?;
    verify_restore_matrix_proof(&proof).map_err(|e| Error::Verification(e.code, e.detail))?;
    let repro = format!(
        "fss-archive restore-matrix --seed {} --contract-basis {} --json",
        options.seed, options.contract_basis
    );
    let mut line = proof.to_jsonl_line(&repro);
    line.push('\n');
    Ok(line)
}

pub(super) fn dispatch(args: &[OsString]) -> ExitCode {
    if args.len() == 2
        && args[1]
            .to_str()
            .is_some_and(|v| matches!(v, "--help" | "-h" | "help"))
    {
        return match super::emit(&mut io::stdout().lock(), HELP.as_bytes()) {
            Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        };
    }
    match parse(args).and_then(|options| execute(&options)) {
        Ok(report) => match super::emit(&mut io::stdout().lock(), report.as_bytes()) {
            Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        },
        Err(error) => {
            let (code, identity) = match error {
                Error::Argument(code, _) => (code, ExitIdentity::MALFORMED_VALUE),
                Error::SecretRejected => (ERR_SECRET, ExitIdentity::MALFORMED_VALUE),
                Error::Verification(code, _) => (code, ExitIdentity::RUNTIME_FAILURE),
                Error::Matrix(_) => (ERR_CLI_RUNTIME_FAILURE, ExitIdentity::RUNTIME_FAILURE),
            };
            eprintln!("{code}: {error}");
            ExitCode::from(identity.code)
        }
    }
}
