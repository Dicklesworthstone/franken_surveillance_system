#![forbid(unsafe_code)]
//! Read-only operator CLI surface `fss config explain <path>` (`RC-28` / `RC-T21`, Plan §26.7,
//! `GOAL-019`).
//!
//! Routes directly through [`fss_daemon::config_explain::resolve_effective_site_config`] — the
//! exact same typed 5-layer precedence resolver and [`fss_daemon::SiteManifest`] validator used at
//! startup. Strictly read-only: never initializes, mutates, or repairs a deployment root.
//!
//! Every output and diagnostic (stdout and stderr) is pre-redacted so secret values, private
//! filesystem paths, and raw untrusted arguments are never disclosed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use fss_core::ContentDigest;
use fss_daemon::config_explain::{
    CONFIG_EXPLAIN_FORMAT_TAG, ConfigExplainError, ConfigExplainReport, ConfigExplainRequest,
    ConfigSourceClass, ERR_CONFIG_CANCELLED, ERR_CONFIG_MALFORMED_PATH, ERR_CONFIG_VALIDATION,
    ExplainedSetting, resolve_effective_site_config,
};

use crate::agent_json::{array, object, string};
use crate::error::{CliError, ExitIdentity};
use crate::token::ArgToken;

/// Default local principal when `--principal` is omitted.
pub const DEFAULT_CONFIG_PRINCIPAL: &str = "principal:owner";

/// Parsed `fss config explain <path>` arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainArgs {
    /// Target path (`site` or a registered `site.*` setting or alias).
    pub query_path: String,
    /// Optional CLI `--root <dir>` override (also locates `<root>/site.json` when `--manifest` absent).
    pub root: Option<PathBuf>,
    /// Optional explicit `--manifest <file>` deployment configuration path.
    pub manifest: Option<PathBuf>,
    /// Optional `--user-config <file>` bounded user configuration JSON path.
    pub user_config: Option<PathBuf>,
    /// Raw `--set <key=value>` entries (validated & redacted inside execution so canaries never leak).
    pub raw_sets: Vec<String>,
    /// Requesting principal identity (scoped before reading configuration files).
    pub principal: String,
    /// Optional raw `--expected-generation <sha256:...>` pin (validated without echoing raw input).
    pub raw_expected_generation: Option<String>,
    /// Emit machine-readable JSON instead of human-readable text.
    pub json: bool,
}

/// Supported `fss config` subcommands (strictly read-only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigCommand {
    /// Explain winning effective configuration source, precedence, defaults, and validation.
    Explain(Box<ConfigExplainArgs>),
}

impl ConfigCommand {
    /// Whether JSON output was requested.
    #[must_use]
    pub const fn is_json(&self) -> bool {
        match self {
            Self::Explain(args) => args.json,
        }
    }
}

/// Parse `fss config explain <path> [options]` with exact argument exhaustion.
pub fn parse_config_args(tokens: &[ArgToken]) -> Result<ConfigCommand, CliError> {
    let action = tokens.get(1).ok_or_else(|| CliError::MissingValue {
        option: "config".to_owned(),
        command: Some("config".to_owned()),
        expected: "explain".to_owned(),
    })?;
    if action.as_str() != "explain" {
        return Err(CliError::UnknownCommand {
            command: "config: unsupported subcommand".to_owned(),
            context: Some("config".to_owned()),
            index: action.index,
        });
    }

    let mut query_path: Option<String> = None;
    let mut root: Option<PathBuf> = None;
    let mut manifest: Option<PathBuf> = None;
    let mut user_config: Option<PathBuf> = None;
    let mut raw_sets: Vec<String> = Vec::new();
    let mut principal: Option<String> = None;
    let mut raw_expected_generation: Option<String> = None;
    let mut json = false;

    let mut idx = 2_usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let raw = tok.as_str();
        if raw == "--json" {
            if json {
                return Err(CliError::DuplicateOption {
                    option: "--json".to_owned(),
                    command: Some("config explain".to_owned()),
                    index: tok.index,
                });
            }
            json = true;
            idx += 1;
            continue;
        }
        if let Some((opt, inline_val)) = split_inline_flag(raw) {
            let value = match inline_val {
                Some(v) => {
                    idx += 1;
                    v.to_owned()
                }
                None => {
                    let next = tokens.get(idx + 1).ok_or_else(|| CliError::MissingValue {
                        option: opt.to_owned(),
                        command: Some("config explain".to_owned()),
                        expected: format!("a value for {opt}"),
                    })?;
                    idx += 2;
                    next.raw.clone()
                }
            };
            match opt {
                "--root" => {
                    if root.is_some() {
                        return Err(CliError::DuplicateOption {
                            option: "--root".to_owned(),
                            command: Some("config explain".to_owned()),
                            index: tok.index,
                        });
                    }
                    root = Some(PathBuf::from(value));
                }
                "--manifest" => {
                    if manifest.is_some() {
                        return Err(CliError::DuplicateOption {
                            option: "--manifest".to_owned(),
                            command: Some("config explain".to_owned()),
                            index: tok.index,
                        });
                    }
                    manifest = Some(PathBuf::from(value));
                }
                "--user-config" => {
                    if user_config.is_some() {
                        return Err(CliError::DuplicateOption {
                            option: "--user-config".to_owned(),
                            command: Some("config explain".to_owned()),
                            index: tok.index,
                        });
                    }
                    user_config = Some(PathBuf::from(value));
                }
                "--set" => {
                    raw_sets.push(value);
                }
                "--principal" => {
                    if principal.is_some() {
                        return Err(CliError::DuplicateOption {
                            option: "--principal".to_owned(),
                            command: Some("config explain".to_owned()),
                            index: tok.index,
                        });
                    }
                    principal = Some(value);
                }
                "--expected-generation" => {
                    if raw_expected_generation.is_some() {
                        return Err(CliError::DuplicateOption {
                            option: "--expected-generation".to_owned(),
                            command: Some("config explain".to_owned()),
                            index: tok.index,
                        });
                    }
                    raw_expected_generation = Some(value);
                }
                _ => {
                    return Err(CliError::UnknownOption {
                        option: opt.to_owned(),
                        command: Some("config explain".to_owned()),
                        index: tok.index,
                    });
                }
            }
            continue;
        }
        if raw.starts_with('-') {
            return Err(CliError::UnknownOption {
                option: "unsupported option".to_owned(),
                command: Some("config explain".to_owned()),
                index: tok.index,
            });
        }
        if query_path.is_some() {
            return Err(CliError::UnexpectedPositional {
                argument: "<redacted-positional>".to_owned(),
                command: Some("config explain".to_owned()),
                index: tok.index,
            });
        }
        query_path = Some(tok.raw.clone());
        idx += 1;
    }

    let query_path = query_path.ok_or_else(|| CliError::MissingValue {
        option: "<path>".to_owned(),
        command: Some("config explain".to_owned()),
        expected: "configuration path (for example `site` or `site.retain_hot_ns`)".to_owned(),
    })?;

    Ok(ConfigCommand::Explain(Box::new(ConfigExplainArgs {
        query_path,
        root,
        manifest,
        user_config,
        raw_sets,
        principal: principal.unwrap_or_else(|| DEFAULT_CONFIG_PRINCIPAL.to_owned()),
        raw_expected_generation,
        json,
    })))
}

fn split_inline_flag(raw: &str) -> Option<(&str, Option<&str>)> {
    const VALUE_FLAGS: &[&str] = &[
        "--root",
        "--manifest",
        "--user-config",
        "--set",
        "--principal",
        "--expected-generation",
    ];
    for flag in VALUE_FLAGS {
        if raw == *flag {
            return Some((*flag, None));
        }
        if let Some(rest) = raw.strip_prefix(flag)
            && let Some(val) = rest.strip_prefix('=')
        {
            return Some((*flag, Some(val)));
        }
    }
    None
}

/// Execute `fss config` with live environment snapshot and explicit cooperative cancellation probe.
#[must_use]
pub fn execute_config_with_control(
    command: &ConfigCommand,
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    let env_vars: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("FSS_"))
        .collect();
    execute_config_with_env(command, &env_vars, control.is_cancelled())
}

/// Execute `fss config` with an explicit deterministic environment map (used by both live CLI and
/// deterministic unit/integration tests without mutating process globals).
#[must_use]
pub fn execute_config_with_env(
    command: &ConfigCommand,
    env_vars: &BTreeMap<String, String>,
    cancelled: bool,
) -> (String, ExitIdentity) {
    match command {
        ConfigCommand::Explain(args) => execute_explain(args, env_vars, cancelled),
    }
}

fn execute_explain(
    args: &ConfigExplainArgs,
    env_vars: &BTreeMap<String, String>,
    cancelled: bool,
) -> (String, ExitIdentity) {
    if cancelled {
        let err = ConfigExplainError::new(
            ERR_CONFIG_CANCELLED,
            "configuration explanation cancelled before read",
            "retry without cancellation",
        );
        return render_error(&err, args.json, ExitIdentity::AGENT_REFUSED);
    }

    // Parse `--set key=value` without EVER echoing raw values in diagnostics!
    let mut cli_overrides = Vec::with_capacity(args.raw_sets.len());
    for entry in &args.raw_sets {
        let Some((k, v)) = entry.split_once('=') else {
            let err = ConfigExplainError::new(
                ERR_CONFIG_MALFORMED_PATH,
                "malformed `--set` override syntax (expected `key=value`)",
                "pass `--set <canonical-key>=<value>`, for example `--set site.retain_hot_ns=3600000000000`",
            );
            return render_error(&err, args.json, ExitIdentity::MALFORMED_VALUE);
        };
        cli_overrides.push((k.to_owned(), v.to_owned()));
    }

    let expected_generation = match &args.raw_expected_generation {
        None => None,
        Some(raw) => match ContentDigest::parse(raw) {
            Ok(d) => Some(d),
            Err(_) => {
                let err = ConfigExplainError::new(
                    ERR_CONFIG_VALIDATION,
                    "malformed `--expected-generation` digest (expected `sha256:<64hex>`)",
                    "pass the exact `sha256:<64hex>` digest reported by `fss config explain`",
                );
                return render_error(&err, args.json, ExitIdentity::MALFORMED_VALUE);
            }
        },
    };

    let req = ConfigExplainRequest {
        query_path: args.query_path.clone(),
        cli_root: args.root.clone(),
        manifest_path: args.manifest.clone(),
        user_config_path: args.user_config.clone(),
        cli_overrides,
        env_vars: env_vars.clone(),
        principal: args.principal.clone(),
        expected_generation,
        cancelled,
    };

    match resolve_effective_site_config(&req) {
        Ok((_effective_manifest, report)) => {
            let rendered = if args.json {
                render_report_json(&report)
            } else {
                render_report_human(&report)
            };
            (rendered, ExitIdentity::SUCCESS)
        }
        Err(err) => {
            let exit = if err.code == ERR_CONFIG_MALFORMED_PATH {
                ExitIdentity::MALFORMED_VALUE
            } else {
                ExitIdentity::AGENT_REFUSED
            };
            render_error(&err, args.json, exit)
        }
    }
}

fn render_error(
    err: &ConfigExplainError,
    json: bool,
    exit: ExitIdentity,
) -> (String, ExitIdentity) {
    if json {
        let payload = object(&[
            ("format", string(CONFIG_EXPLAIN_FORMAT_TAG)),
            ("ok", "false".to_owned()),
            ("error_id", string(err.code)),
            ("exit_identity", string(exit.identifier)),
            ("exit_code", exit.code.to_string()),
            ("message", string(&err.message)),
            ("safe_remediation", string(&err.remediation)),
            ("site_mutated", "false".to_owned()),
        ]);
        (payload, exit)
    } else {
        let text = format!(
            "error[{}]: {}\nremediation: {}\nsite_mutated: false",
            err.code, err.message, err.remediation
        );
        (text, exit)
    }
}

fn render_report_json(report: &ConfigExplainReport) -> String {
    let allowed = array(
        &report
            .allowed_source_classes
            .iter()
            .map(|c| string(c.as_str()))
            .collect::<Vec<_>>(),
    );
    let inspected = array(
        &report
            .inspected_sources
            .iter()
            .map(|s| string(s))
            .collect::<Vec<_>>(),
    );
    let settings = array(
        &report
            .settings
            .iter()
            .map(render_setting_json)
            .collect::<Vec<_>>(),
    );
    let rejected = array(
        &report
            .rejected_overrides
            .iter()
            .map(|r| {
                object(&[
                    ("canonical_key", string(&r.canonical_key)),
                    ("source_class", string(r.source_class.as_str())),
                    ("error_code", string(r.error_code)),
                    ("remediation", string(&r.remediation)),
                ])
            })
            .collect::<Vec<_>>(),
    );
    let query_alias = report
        .query_alias_resolved_from
        .as_deref()
        .map_or_else(|| "null".to_owned(), string);

    object(&[
        ("format", string(CONFIG_EXPLAIN_FORMAT_TAG)),
        ("ok", "true".to_owned()),
        ("target", string(&report.target)),
        ("query_alias_resolved_from", query_alias),
        ("principal", string(&report.principal)),
        ("site_id", string(&report.site_id)),
        ("generation_domain", string(&report.generation_domain)),
        (
            "base_manifest_digest",
            string(&report.base_manifest_digest.to_text()),
        ),
        (
            "effective_generation_digest",
            string(&report.effective_generation_digest.to_text()),
        ),
        (
            "validation_passed",
            if report.validation_passed {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        ("camera_count", report.camera_count.to_string()),
        ("allowed_source_classes", allowed),
        ("inspected_sources", inspected),
        ("settings", settings),
        ("rejected_overrides", rejected),
        ("safe_remediation", string(&report.safe_remediation)),
        (
            "site_mutated",
            if report.site_mutated {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
    ])
}

fn render_setting_json(s: &ExplainedSetting) -> String {
    let alias = s
        .alias_resolved_from
        .as_deref()
        .map_or_else(|| "null".to_owned(), string);
    let allowed = array(
        &s.allowed_source_classes
            .iter()
            .map(|c| string(c.as_str()))
            .collect::<Vec<_>>(),
    );
    let overridden = array(
        &s.overridden_candidates
            .iter()
            .map(|c| {
                object(&[
                    ("source_class", string(c.source_class.as_str())),
                    ("rank", c.source_class.rank().to_string()),
                    ("redacted_value", string(&c.redacted_value)),
                    ("redacted_origin", string(&c.redacted_origin)),
                ])
            })
            .collect::<Vec<_>>(),
    );

    object(&[
        ("canonical_path", string(&s.canonical_path)),
        ("alias_resolved_from", alias),
        ("concern", string(&s.concern)),
        (
            "redacted",
            if s.redacted {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        ("winning_source", string(s.winning_source.as_str())),
        ("winning_rank", s.winning_rank.to_string()),
        ("winning_origin", string(&s.winning_origin)),
        ("effective_value", string(&s.effective_value)),
        ("default_value", string(&s.default_value)),
        ("allowed_source_classes", allowed),
        ("overridden_candidates", overridden),
    ])
}

fn render_report_human(report: &ConfigExplainReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "FSS Configuration Explanation (read-only, pre-redacted)"
    );
    let _ = writeln!(out, "  target:               {}", report.target);
    if let Some(alias) = &report.query_alias_resolved_from {
        let _ = writeln!(out, "  alias_resolved_from:  {alias}");
    }
    let _ = writeln!(out, "  site_id:              {}", report.site_id);
    let _ = writeln!(out, "  principal:            {}", report.principal);
    let _ = writeln!(
        out,
        "  effective_generation: {}",
        report.effective_generation_digest.to_text()
    );
    let _ = writeln!(
        out,
        "  base_manifest_digest: {}",
        report.base_manifest_digest.to_text()
    );
    let _ = writeln!(
        out,
        "  validation_passed:    {} (site_mutated=false, cameras={})",
        report.validation_passed, report.camera_count
    );
    let precedence = ConfigSourceClass::ORDERED_ALL
        .iter()
        .map(|c| format!("{}={}", c.rank(), c.as_str()))
        .collect::<Vec<_>>()
        .join(" > ");
    let _ = writeln!(out, "  precedence_order:     {precedence}");
    let _ = writeln!(out, "SETTINGS:");
    for s in &report.settings {
        let _ = writeln!(
            out,
            "  {} [{}] = {} (winner: #{} {} via {}; default: {}; overridden: {})",
            s.canonical_path,
            s.concern,
            s.effective_value,
            s.winning_rank,
            s.winning_source.as_str(),
            s.winning_origin,
            s.default_value,
            s.overridden_candidates.len()
        );
    }
    let _ = writeln!(out, "REMEDIATION: {}", report.safe_remediation);
    out.trim_end().to_owned()
}
