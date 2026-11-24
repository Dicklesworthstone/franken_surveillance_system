#![forbid(unsafe_code)]
//! Canonical CLI surface `fss calibration` for North Star `NS-5` manual drone-assisted
//! calibration proof bundle publication and standalone fail-closed verification
//! (`fss-x4a.5.58.5`).
//!
//! All I/O, time (`--now-unix-ns`), authority (`--principal`, `--capability`), and work budgets
//! are explicit. Raw credentials, PEM keys, credentialed URIs, and Luhn-valid PANs are refused
//! fail-closed with zero input echo. Autonomous flight is outside v1 and NEVER exposed.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use fss_core::{ContentDigest, ResourcePressure};
use fss_reference::adapter_compatibility::{
    CompatibilityAccessLevel, CompatibilityAuthority, ERR_COMPAT_LIMIT, parse_sha256_digest,
    reject_sensitive_material,
};
use fss_reference::ns_5_manual_drone_calibration::{
    NS_5_BEAD_ID, NS_5_SCENARIO_ID, Ns5CancelStage, Ns5RunConfig, run_and_publish_ns5_proof_bundle,
    verify_ns5_proof_bundle,
};

use crate::error::{CliError, ExitIdentity};
use crate::orient_cmd::{collect_options_with_repeatable, take};
use crate::token::ArgToken;

/// Maximum complete CLI JSON output bytes (refused rather than truncated).
pub const MAX_CALIBRATION_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CAPABILITY_FLAGS: usize = 16;
const DEFAULT_VALID_FOR_NS: u64 = 30 * 24 * 60 * 60 * 1_000_000_000;

/// Parsed subcommands for `fss calibration`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalibrationCommand {
    /// Execute the 20-step deterministic `NS-5` proof matrix and publish a root-last bundle.
    ProveNs5 {
        /// Output proof bundle directory (`artifacts/`, `events.jsonl`, `manifest.json`, `PROOF_ROOT`).
        bundle_dir: PathBuf,
        /// Explicit run configuration.
        config: Ns5RunConfig,
    },
    /// Independently verify a published `NS-5` proof bundle fail-closed.
    VerifyNs5 {
        /// Published proof bundle directory.
        bundle_dir: PathBuf,
        /// Explicit verification UTC timestamp in nanoseconds.
        now_unix_ns: u64,
        /// Optional pinned `ContractBasis` SHA-256 digest expected in `PROOF_ROOT`/`manifest.json`.
        expected_contract_basis: Option<ContentDigest>,
    },
}

fn sanitize_cli_err_value(raw: &str) -> String {
    if reject_sensitive_material("cli_arg", raw).is_err() {
        "<redacted-sensitive-input>".to_owned()
    } else if raw.len() > 96 {
        let cut = raw.floor_char_boundary(96);
        format!("{}...", &raw[..cut])
    } else {
        raw.to_owned()
    }
}

fn req_opt<'a>(
    options: &'a [(String, String, usize)],
    flag: &'static str,
    command_label: &str,
    expected: &str,
) -> Result<&'a str, CliError> {
    let (_, val, idx) = take(options, flag).ok_or_else(|| CliError::MissingValue {
        option: flag.to_owned(),
        command: Some(command_label.to_owned()),
        expected: expected.to_owned(),
    })?;
    if reject_sensitive_material(flag, val).is_err() {
        return Err(CliError::MalformedValue {
            option: flag.to_owned(),
            value: "<redacted-sensitive-input>".to_owned(),
            reason: "raw credentials, keys, or PANs are prohibited in CLI arguments".to_owned(),
            command: Some(command_label.to_owned()),
            index: *idx,
        });
    }
    Ok(val.as_str())
}

fn opt_u64_opt(
    options: &[(String, String, usize)],
    flag: &str,
    command_label: &str,
) -> Result<Option<u64>, CliError> {
    let Some((_, raw, idx)) = take(options, flag) else {
        return Ok(None);
    };
    let parsed = raw.parse::<u64>().map_err(|_| CliError::MalformedValue {
        option: flag.to_owned(),
        value: sanitize_cli_err_value(raw),
        reason: "must be an unsigned 64-bit integer".to_owned(),
        command: Some(command_label.to_owned()),
        index: *idx,
    })?;
    Ok(Some(parsed))
}

fn req_u64_opt(
    options: &[(String, String, usize)],
    flag: &str,
    command_label: &str,
) -> Result<u64, CliError> {
    opt_u64_opt(options, flag, command_label)?.ok_or_else(|| CliError::MissingValue {
        option: flag.to_owned(),
        command: Some(command_label.to_owned()),
        expected: "unsigned 64-bit integer".to_owned(),
    })
}

/// Validates and parses tokens for `fss calibration <prove-ns5|verify-ns5> ... --json`.
pub fn parse_calibration_args(tokens: &[ArgToken]) -> Result<CalibrationCommand, CliError> {
    if tokens.len() < 2 {
        return Err(CliError::MissingValue {
            option: "<subcommand>".to_owned(),
            command: Some("calibration".to_owned()),
            expected: "prove-ns5 or verify-ns5".to_owned(),
        });
    }
    let action = &tokens[1];

    match action.as_str() {
        "prove-ns5" => {
            let command_label = "calibration prove-ns5";
            let options = collect_options_with_repeatable(
                command_label,
                &tokens[1..],
                &[
                    "--bundle-dir",
                    "--principal",
                    "--capability",
                    "--access-level",
                    "--now-unix-ns",
                    "--valid-for-ns",
                    "--max-work-units",
                    "--pressure",
                    "--contract-basis",
                    "--seed",
                ],
                &[("--capability", MAX_CAPABILITY_FLAGS)],
            )?;
            let bundle_dir = PathBuf::from(req_opt(
                &options,
                "--bundle-dir",
                command_label,
                "output NS-5 proof bundle directory",
            )?);
            let principal_id = req_opt(
                &options,
                "--principal",
                command_label,
                "non-empty principal identifier",
            )?
            .to_owned();
            let now_unix_ns = req_u64_opt(&options, "--now-unix-ns", command_label)?;
            let valid_for_ns = opt_u64_opt(&options, "--valid-for-ns", command_label)?
                .unwrap_or(DEFAULT_VALID_FOR_NS);
            let max_work_units =
                opt_u64_opt(&options, "--max-work-units", command_label)?.unwrap_or(1_000);
            let seed =
                opt_u64_opt(&options, "--seed", command_label)?.unwrap_or(0x05_4e53_3500_0001);

            let access_level = match take(&options, "--access-level") {
                None => CompatibilityAccessLevel::Owner,
                Some((_, raw, idx)) => match raw.as_str() {
                    "owner" => CompatibilityAccessLevel::Owner,
                    "operator" => CompatibilityAccessLevel::Operator,
                    _ => {
                        return Err(CliError::MalformedValue {
                            option: "--access-level".to_owned(),
                            value: sanitize_cli_err_value(raw),
                            reason: "must be 'owner' or 'operator'".to_owned(),
                            command: Some(command_label.to_owned()),
                            index: *idx,
                        });
                    }
                },
            };

            let pressure = match take(&options, "--pressure") {
                None => ResourcePressure::Nominal,
                Some((_, raw, idx)) => match raw.as_str() {
                    "nominal" => ResourcePressure::Nominal,
                    "elevated" => ResourcePressure::Elevated,
                    "critical" => ResourcePressure::Critical,
                    _ => {
                        return Err(CliError::MalformedValue {
                            option: "--pressure".to_owned(),
                            value: sanitize_cli_err_value(raw),
                            reason: "must be 'nominal', 'elevated', or 'critical'".to_owned(),
                            command: Some(command_label.to_owned()),
                            index: *idx,
                        });
                    }
                },
            };

            let contract_basis_digest = match take(&options, "--contract-basis") {
                None => ContentDigest::sha256(b"contract_basis:fss.ns_5_calibration.v1"),
                Some((_, raw, idx)) => {
                    parse_sha256_digest("contract_basis", raw).map_err(|_| {
                        CliError::MalformedValue {
                            option: "--contract-basis".to_owned(),
                            value: sanitize_cli_err_value(raw),
                            reason: "must be sha256:<64 lowercase hex>".to_owned(),
                            command: Some(command_label.to_owned()),
                            index: *idx,
                        }
                    })?
                }
            };

            let mut capabilities = BTreeSet::new();
            let mut cap_count = 0_usize;
            for (flag, raw, idx) in &options {
                if flag == "--capability" {
                    cap_count += 1;
                    if cap_count > MAX_CAPABILITY_FLAGS {
                        return Err(CliError::MalformedValue {
                            option: "--capability".to_owned(),
                            value: "<too-many-capabilities>".to_owned(),
                            reason: format!(
                                "at most {MAX_CAPABILITY_FLAGS} --capability flags allowed"
                            ),
                            command: Some(command_label.to_owned()),
                            index: *idx,
                        });
                    }
                    if reject_sensitive_material("--capability", raw).is_err() {
                        return Err(CliError::MalformedValue {
                            option: "--capability".to_owned(),
                            value: "<redacted-sensitive-input>".to_owned(),
                            reason: "sensitive material prohibited in capability label".to_owned(),
                            command: Some(command_label.to_owned()),
                            index: *idx,
                        });
                    }
                    capabilities.insert(raw.clone());
                }
            }

            Ok(CalibrationCommand::ProveNs5 {
                bundle_dir,
                config: Ns5RunConfig {
                    seed,
                    now_unix_ns,
                    valid_for_ns,
                    authority: CompatibilityAuthority {
                        principal_id,
                        access_level,
                        capabilities,
                        authority_anchor: ContentDigest::sha256(b"authority_anchor:fss.ns_5.v1"),
                        expected_contract_basis: contract_basis_digest,
                        expected_policy_generation: "gen:fss1:policy-v1".to_owned(),
                    },
                    max_work_units,
                    pressure,
                    contract_basis_digest,
                    cancel_stage: Ns5CancelStage::None,
                },
            })
        }
        "verify-ns5" => {
            let command_label = "calibration verify-ns5";
            let options = collect_options_with_repeatable(
                command_label,
                &tokens[1..],
                &["--bundle-dir", "--now-unix-ns", "--expected-contract-basis"],
                &[],
            )?;
            let bundle_dir = PathBuf::from(req_opt(
                &options,
                "--bundle-dir",
                command_label,
                "published NS-5 proof bundle directory",
            )?);
            let now_unix_ns = req_u64_opt(&options, "--now-unix-ns", command_label)?;
            let expected_contract_basis = match take(&options, "--expected-contract-basis") {
                None => None,
                Some((_, raw, idx)) => {
                    let digest =
                        parse_sha256_digest("expected_contract_basis", raw).map_err(|_| {
                            CliError::MalformedValue {
                                option: "--expected-contract-basis".to_owned(),
                                value: sanitize_cli_err_value(raw),
                                reason: "must be sha256:<64 lowercase hex>".to_owned(),
                                command: Some(command_label.to_owned()),
                                index: *idx,
                            }
                        })?;
                    Some(digest)
                }
            };
            Ok(CalibrationCommand::VerifyNs5 {
                bundle_dir,
                now_unix_ns,
                expected_contract_basis,
            })
        }
        _ => Err(CliError::UnknownCommand {
            command: "calibration: unsupported subcommand".to_owned(),
            context: Some("calibration".to_owned()),
            index: action.index,
        }),
    }
}

/// Executes one validated `fss calibration` command and returns JSON + exit identity.
#[must_use]
pub fn execute_calibration(command: &CalibrationCommand) -> (String, ExitIdentity) {
    let (json, exit) = match command {
        CalibrationCommand::ProveNs5 { bundle_dir, config } => {
            match run_and_publish_ns5_proof_bundle(bundle_dir, config) {
                Ok(published) => {
                    let payload = format!(
                        "{{\"ok\":true,\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"bead_id\":\"{NS_5_BEAD_ID}\",\"run_id\":\"{}\",\"bundle_dir\":\"{}\",\"step_count\":{},\"manifest_file_sha256\":\"{}\",\"manifest_digest\":\"{}\",\"events_jsonl_sha256\":\"{}\",\"proof_root_sha256\":\"{}\",\"expires_at_unix_ns\":{},\"autonomous_flight_available\":false,\"grants_flight_control_authority\":false,\"grants_effect_authority\":false,\"certifies_physical_absence\":false}}",
                        json_escape(&published.manifest.run_id),
                        json_escape(&published.bundle_dir.to_string_lossy()),
                        published.manifest.steps.len(),
                        published.manifest_file_sha256.to_text(),
                        published.manifest.manifest_digest.to_text(),
                        published.manifest.events_jsonl_sha256.to_text(),
                        published.proof_root_sha256.to_text(),
                        published.manifest.expires_at_unix_ns,
                    );
                    (payload, ExitIdentity::SUCCESS)
                }
                Err(err) => {
                    let payload = format!(
                        "{{\"ok\":false,\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"error_id\":\"{}\",\"detail\":\"{}\"}}",
                        json_escape(err.error_id),
                        json_escape(&err.detail),
                    );
                    (payload, ExitIdentity::RUNTIME_FAILURE)
                }
            }
        }
        CalibrationCommand::VerifyNs5 {
            bundle_dir,
            now_unix_ns,
            expected_contract_basis,
        } => match verify_ns5_proof_bundle(bundle_dir, *now_unix_ns, *expected_contract_basis) {
            Ok(verdict) => {
                let exit = if verdict.passed {
                    ExitIdentity::SUCCESS
                } else {
                    ExitIdentity::RUNTIME_FAILURE
                };
                (verdict.to_json(), exit)
            }
            Err(err) => {
                let payload = format!(
                    "{{\"ok\":false,\"scenario_id\":\"{NS_5_SCENARIO_ID}\",\"error_id\":\"{}\",\"detail\":\"{}\"}}",
                    json_escape(err.error_id),
                    json_escape(&err.detail),
                );
                (payload, ExitIdentity::RUNTIME_FAILURE)
            }
        },
    };

    if json.len() > MAX_CALIBRATION_OUTPUT_BYTES {
        let payload = format!(
            "{{\"ok\":false,\"error_id\":\"{ERR_COMPAT_LIMIT}\",\"detail\":\"calibration CLI output exceeded 2 MiB ceiling\"}}"
        );
        (payload, ExitIdentity::RUNTIME_FAILURE)
    } else {
        (json, exit)
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::write(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_cli_err_value;

    #[test]
    fn sanitize_cli_err_value_truncates_multibyte_utf8_without_panicking() {
        // Byte index 96 lands right inside the 2-byte 'é' (bytes 95..97).
        let boundary_straddling = format!("{}ééé", "a".repeat(95));
        let truncated = sanitize_cli_err_value(&boundary_straddling);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.len(), 95 + 3);
        assert!(truncated.starts_with(&"a".repeat(95)));

        // Pure 4-byte emoji string > 96 bytes must truncate on a valid UTF-8 boundary.
        let emoji = "🚀".repeat(30);
        let emoji_truncated = sanitize_cli_err_value(&emoji);
        assert!(emoji_truncated.ends_with("..."));
        assert!(emoji_truncated.len() <= 96 + 3);

        // Sensitive credentials remain redacted regardless of length.
        assert_eq!(
            sanitize_cli_err_value("rtsp://admin:secret123@10.0.0.5/stream"),
            "<redacted-sensitive-input>"
        );
    }
}
