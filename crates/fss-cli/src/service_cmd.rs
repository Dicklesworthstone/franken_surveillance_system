#![forbid(unsafe_code)]
//! Canonical read-only operator CLI surface `fss service` for cross-platform daemon
//! specification validation, hardened unit/plist/manifest rendering, and `SVLC` v1
//! binary checkpoint verification (`DOC-019` / `fss-x4a.5.19`).
//!
//! All file reads flow through [`crate::site_cmd::InputAuthority`] (`O_NONBLOCK | O_NOFOLLOW`,
//! strict byte ceilings, TOCTOU identity checks). No command invokes live host `systemctl`,
//! `launchctl`, or Windows SCM daemons (`host_activation_performed = false`).

use std::path::PathBuf;

use fss_core::ContentDigest;
use fss_runtime::service_lifecycle::{
    MAX_SERVICE_CHECKPOINT_BYTES, MAX_SERVICE_SPEC_INPUT_BYTES, ServiceDaemonController,
    ServicePlatform, parse_service_install_spec_json, render_platform_unit,
};

use crate::agent_json::{array, object, string};
use crate::error::{CliError, ExitIdentity};
use crate::orient_cmd::{collect_options_with_repeatable, take};
use crate::site_cmd::InputAuthority;
use crate::token::ArgToken;

/// Schema of the bounded, non-activating service specification validation output (`DOC-019`).
pub const SERVICE_SPEC_VALIDATION_SCHEMA: &str = "fss.service_spec_validation.v1";
/// Schema of the deterministic hardened platform unit/plist/manifest render output (`DOC-019`).
pub const SERVICE_UNIT_RENDER_SCHEMA: &str = "fss.service_unit_render.v1";
/// Schema of the verified `SVLC` v1 binary checkpoint inspection output (`DOC-019`).
pub const SERVICE_CHECKPOINT_INSPECTION_SCHEMA: &str = "fss.service_checkpoint_inspection.v1";
/// Complete service command output ceiling; results are refused rather than truncated.
pub const MAX_SERVICE_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const INPUT_ERROR: &str = "ERR-SERVICE-INPUT-001";
const OUTPUT_ERROR: &str = "ERR-SERVICE-OUTPUT-BOUND-001";

/// Operator-only `fss service` commands. No variant activates host daemons or grants effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceCommand {
    /// Parse and validate one bounded JSON `ServiceInstallSpec` without host side effects.
    ValidateSpec {
        /// Exact path to the bounded JSON `ServiceInstallSpec` document.
        spec: PathBuf,
    },
    /// Validate one bounded JSON `ServiceInstallSpec` and render its hardened platform descriptor.
    RenderUnit {
        /// Exact path to the bounded JSON `ServiceInstallSpec` document.
        spec: PathBuf,
    },
    /// Verify and inspect one canonical `SVLC` v1 binary service checkpoint file.
    InspectCheckpoint {
        /// Exact path to the bounded binary `SVLC` v1 checkpoint file.
        checkpoint: PathBuf,
    },
}

/// Parse `fss service <validate-spec|render-unit|inspect-checkpoint> ... --json` with exact exhaustion.
pub fn parse_service_args(tokens: &[ArgToken]) -> Result<ServiceCommand, CliError> {
    let action = tokens.get(1).ok_or_else(|| CliError::MissingValue {
        option: "service".to_owned(),
        command: Some("service".to_owned()),
        expected: "validate-spec, render-unit or inspect-checkpoint".to_owned(),
    })?;
    let (command, allowed): (&str, &[&str]) = match action.as_str() {
        "validate-spec" => ("service validate-spec", &["--spec"]),
        "render-unit" => ("service render-unit", &["--spec"]),
        "inspect-checkpoint" => ("service inspect-checkpoint", &["--checkpoint"]),
        _ => {
            return Err(CliError::UnknownCommand {
                command: "service: unsupported subcommand".to_owned(),
                context: Some("service".to_owned()),
                index: action.index,
            });
        }
    };
    let values = collect_options_with_repeatable(command, &tokens[1..], allowed, &[])?;
    let required = |name: &str| -> Result<PathBuf, CliError> {
        take(&values, name)
            .map(|(_, value, _)| PathBuf::from(value))
            .ok_or_else(|| CliError::MissingValue {
                option: name.to_owned(),
                command: Some(command.to_owned()),
                expected: format!("a file path for {name}"),
            })
    };
    match action.as_str() {
        "validate-spec" => Ok(ServiceCommand::ValidateSpec {
            spec: required("--spec")?,
        }),
        "render-unit" => Ok(ServiceCommand::RenderUnit {
            spec: required("--spec")?,
        }),
        "inspect-checkpoint" => Ok(ServiceCommand::InspectCheckpoint {
            checkpoint: required("--checkpoint")?,
        }),
        _ => Err(CliError::UnknownCommand {
            command: "service: unsupported subcommand".to_owned(),
            context: Some("service".to_owned()),
            index: action.index,
        }),
    }
}

/// Execute one read-only `fss service` command within strict file and output bounds.
#[must_use]
pub fn execute_service(command: &ServiceCommand) -> (String, ExitIdentity) {
    let output = match command {
        ServiceCommand::ValidateSpec { spec } => {
            let mut authority =
                InputAuthority::for_inputs(&[(spec.as_path(), MAX_SERVICE_SPEC_INPUT_BYTES)]);
            let bytes = match authority.read(spec) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return service_refusal(
                        INPUT_ERROR,
                        "service spec input could not be read within its bounds",
                    );
                }
            };
            let parsed = match parse_service_install_spec_json(&bytes) {
                Ok(parsed) => parsed,
                Err(err) => return service_refusal(err.code(), &err.to_string()),
            };
            let workers: Vec<_> = parsed.workers.iter().map(|w| string(w)).collect();
            object(&[
                ("schema", string(SERVICE_SPEC_VALIDATION_SCHEMA)),
                ("status", string("validated")),
                ("instance_id", string(&parsed.instance_id)),
                ("platform", string(parsed.platform.as_str())),
                ("spec_digest", string(&parsed.canonical_digest())),
                ("app_generation", string(&parsed.app_generation)),
                ("policy_generation", parsed.policy_generation.to_string()),
                ("config_generation", parsed.config_generation.to_string()),
                (
                    "contract_basis_digest",
                    string(&parsed.contract_basis_digest),
                ),
                (
                    "initial_published_root_digest",
                    string(&parsed.initial_published_root_digest),
                ),
                ("workers", array(&workers)),
                ("zero_secret_leak_verified", "true".to_owned()),
                ("host_activation_performed", "false".to_owned()),
                ("grants_effect_authority", "false".to_owned()),
            ])
        }
        ServiceCommand::RenderUnit { spec } => {
            let mut authority =
                InputAuthority::for_inputs(&[(spec.as_path(), MAX_SERVICE_SPEC_INPUT_BYTES)]);
            let bytes = match authority.read(spec) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return service_refusal(
                        INPUT_ERROR,
                        "service spec input could not be read within its bounds",
                    );
                }
            };
            let parsed = match parse_service_install_spec_json(&bytes) {
                Ok(parsed) => parsed,
                Err(err) => return service_refusal(err.code(), &err.to_string()),
            };
            let unit = match render_platform_unit(&parsed) {
                Ok(unit) => unit,
                Err(err) => return service_refusal(err.code(), &err.to_string()),
            };
            object(&[
                ("schema", string(SERVICE_UNIT_RENDER_SCHEMA)),
                ("status", string("rendered")),
                ("instance_id", string(&parsed.instance_id)),
                ("platform", string(unit.platform.as_str())),
                ("spec_digest", string(&parsed.canonical_digest())),
                ("descriptor_path", string(&unit.descriptor_path)),
                ("content_digest", string(&unit.content_digest)),
                ("content", string(&unit.content)),
                ("zero_secret_leak_verified", "true".to_owned()),
                (
                    "host_activation_performed",
                    if unit.host_activation_performed {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                ("grants_effect_authority", "false".to_owned()),
            ])
        }
        ServiceCommand::InspectCheckpoint { checkpoint } => {
            let mut authority =
                InputAuthority::for_inputs(&[(checkpoint.as_path(), MAX_SERVICE_CHECKPOINT_BYTES)]);
            let bytes = match authority.read(checkpoint) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return service_refusal(
                        INPUT_ERROR,
                        "service checkpoint input could not be read within its bounds",
                    );
                }
            };
            let decoded = match ServiceDaemonController::decode_checkpoint(&bytes) {
                Ok(decoded) => decoded,
                Err(err) => return service_refusal(err.code(), &err.to_string()),
            };
            let platform = match ServicePlatform::from_tag(decoded.platform_tag) {
                Ok(platform) => platform,
                Err(err) => return service_refusal(err.code(), &err.to_string()),
            };
            let checkpoint_digest = ContentDigest::sha256(&bytes).to_text();
            object(&[
                ("schema", string(SERVICE_CHECKPOINT_INSPECTION_SCHEMA)),
                ("status", string("verified")),
                ("instance_id", string(&decoded.instance_id)),
                ("platform", string(platform.as_str())),
                ("platform_tag", decoded.platform_tag.to_string()),
                ("state", string(decoded.state.as_str())),
                ("spec_digest", string(&decoded.spec_digest)),
                ("config_generation", decoded.config_generation.to_string()),
                (
                    "contract_basis_digest",
                    string(&decoded.contract_basis_digest),
                ),
                (
                    "published_root_digest",
                    string(&decoded.published_root_digest),
                ),
                ("last_lease_fence", decoded.last_lease_fence.to_string()),
                ("last_timestamp_ns", decoded.last_timestamp_ns.to_string()),
                (
                    "total_quarantined_staged_objects",
                    decoded.total_quarantined_staged_objects.to_string(),
                ),
                (
                    "total_log_disk_bytes",
                    decoded.total_log_disk_bytes.to_string(),
                ),
                (
                    "rotations_completed",
                    decoded.rotations_completed.to_string(),
                ),
                (
                    "staged_uncommitted_count",
                    decoded.staged_uncommitted_count.to_string(),
                ),
                ("checkpoint_digest", string(&checkpoint_digest)),
                ("host_activation_performed", "false".to_owned()),
                ("grants_effect_authority", "false".to_owned()),
            ])
        }
    };
    if output.len() > MAX_SERVICE_OUTPUT_BYTES {
        return service_refusal(
            OUTPUT_ERROR,
            "complete service result exceeds its output bound",
        );
    }
    (output, ExitIdentity::SUCCESS)
}

fn service_refusal(code: &str, reason: &str) -> (String, ExitIdentity) {
    let exit = ExitIdentity::MALFORMED_VALUE;
    (
        object(&[
            ("schema", string("fss.service_diagnostic.v1")),
            ("phase", string("execution")),
            ("binary", string("fss")),
            ("command", string("service")),
            ("error_id", string(code)),
            ("exit_id", string(exit.identifier)),
            ("exit_code", exit.code.to_string()),
            ("reason", string(reason)),
            ("host_activation_performed", "false".to_owned()),
            ("effect_started", "false".to_owned()),
        ]),
        exit,
    )
}
