#![forbid(unsafe_code)]
//! CLI argument routing and parsing for the four operational `AOP-007 plan` / `AOP-008 commit`
//! intent families (`privacy-mask`, `evidence-hold`, `retention-policy`, `camera-supervision`).
//!
//! Routes CLI `fss plan --intent <op>` and `fss commit --intent <op>` directly into the exact
//! same [`OpsDispatch::PlanIntent`] / [`OpsDispatch::CommitIntent`] engine used by `fss-mcp`,
//! derived from the single-source [`PlanIntentId`] / [`CommitIntentId`] registry (`RC-91`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, PrincipalId, SensorId, SessionId};
use fss_ipc::BoundedControlOp;
use fss_reference::agent_query::{DEFAULT_QUERY_ENTRIES, EventQueryFilter, EventQueryRequest};

use crate::error::CliError;
use crate::fss_cmd::FssCommand;
use crate::query_cmd::QueryArgs;
use crate::query_cmd::ops_targets::OpsDispatch;
use crate::query_cmd::ops_targets::intents::{
    CommitIntentId, OpsIntentKind, OpsIntentRequest, PlanIntentId,
};
use crate::token::ArgToken;

const MAX_CLI_CAPABILITIES: usize = 32;
const MAX_PRIVACY_MASK_RECTS: usize = 32;

/// Extracts the raw `--intent` value from command tokens (skipping the command name at index 0
/// and properly skipping values of other value-taking `--flag <value>` options so free-text values
/// like `--reason --intent` can never spoof intent routing).
fn extract_intent_value(tokens: &[ArgToken]) -> Option<&str> {
    let mut idx = 1usize;
    while idx < tokens.len() {
        let text = tokens[idx].as_str();
        if text == "--" {
            break;
        }
        if text == "--intent" {
            return tokens.get(idx + 1).map(ArgToken::as_str);
        }
        if let Some(val) = text.strip_prefix("--intent=") {
            return Some(val);
        }
        if text.starts_with("--") && !text.contains('=') && !matches!(text, "--json" | "--help") {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    None
}

/// Returns `true` when `fss plan` tokens select one of the operational intents owned by
/// `ops_targets::intents` (`privacy-mask`, `evidence-hold`, `retention-policy`,
/// `camera-supervision`).
#[must_use]
pub fn selects_ops_plan(tokens: &[ArgToken]) -> bool {
    extract_intent_value(tokens)
        .and_then(PlanIntentId::parse)
        .is_some_and(PlanIntentId::is_operational)
}

/// Returns `true` when `fss commit` tokens select one of the operational intents owned by
/// `ops_targets::intents` (`privacy-mask`, `evidence-hold`, `retention-policy`,
/// `camera-supervision`).
#[must_use]
pub fn selects_ops_commit(tokens: &[ArgToken]) -> bool {
    extract_intent_value(tokens)
        .and_then(CommitIntentId::parse)
        .is_some_and(CommitIntentId::is_operational)
}

/// Parses `fss plan --json --root <dir> --intent <privacy-mask|evidence-hold|retention-policy|camera-supervision> ...`.
pub fn parse_cli_ops_plan(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    parse_cli_ops_intent(tokens, false)
}

/// Parses `fss commit --json --root <dir> --intent <privacy-mask|evidence-hold|retention-policy|camera-supervision> --approve <sha256:...> ...`.
pub fn parse_cli_ops_commit(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    parse_cli_ops_intent(tokens, true)
}

fn malformed(command: &str, option: &str, value: &str, reason: &str, index: usize) -> CliError {
    CliError::MalformedValue {
        option: option.to_owned(),
        value: value.to_owned(),
        reason: reason.to_owned(),
        command: Some(command.to_owned()),
        index,
    }
}

fn missing(command: &str, option: &str, expected: &str) -> CliError {
    CliError::MissingValue {
        option: option.to_owned(),
        command: Some(command.to_owned()),
        expected: expected.to_owned(),
    }
}

fn set_once<T>(
    slot: &mut Option<T>,
    command: &str,
    option: &str,
    index: usize,
    value: T,
) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::DuplicateOption {
            option: option.to_owned(),
            command: Some(command.to_owned()),
            index,
        });
    }
    *slot = Some(value);
    Ok(())
}

fn parse_sha256_flag(
    command: &str,
    option: &str,
    raw: &str,
    index: usize,
) -> Result<ContentDigest, CliError> {
    let digest = ContentDigest::parse(raw).map_err(|_| {
        malformed(
            command,
            option,
            raw,
            "expected a canonical sha256:<64 hex> digest",
            index,
        )
    })?;
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0u8; 32] {
        return Err(malformed(
            command,
            option,
            raw,
            "digest must be a nonzero SHA-256 value",
            index,
        ));
    }
    Ok(digest)
}

fn parse_resolution(
    command: &str,
    raw: &str,
    index: usize,
) -> Result<[u32; 2], CliError> {
    let parts: Vec<&str> = raw.split(['x', 'X', ',']).collect();
    if parts.len() != 2 {
        return Err(malformed(
            command,
            "--resolution",
            raw,
            "resolution must be WIDTHxHEIGHT or WIDTH,HEIGHT with positive integers",
            index,
        ));
    }
    let w = parts[0].parse::<u32>().map_err(|_| {
        malformed(
            command,
            "--resolution",
            raw,
            "resolution width must be a positive u32",
            index,
        )
    })?;
    let h = parts[1].parse::<u32>().map_err(|_| {
        malformed(
            command,
            "--resolution",
            raw,
            "resolution height must be a positive u32",
            index,
        )
    })?;
    if w == 0 || h == 0 {
        return Err(malformed(
            command,
            "--resolution",
            raw,
            "resolution width and height must be positive",
            index,
        ));
    }
    Ok([w, h])
}

fn parse_rect(command: &str, raw: &str, index: usize) -> Result<[u32; 4], CliError> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 4 {
        return Err(malformed(
            command,
            "--rect",
            raw,
            "rect must be x,y,width,height",
            index,
        ));
    }
    let mut vals = [0u32; 4];
    for (i, part) in parts.iter().enumerate() {
        vals[i] = part.parse::<u32>().map_err(|_| {
            malformed(
                command,
                "--rect",
                raw,
                "rect components must be unsigned 32-bit integers",
                index,
            )
        })?;
    }
    if vals[2] == 0 || vals[3] == 0 {
        return Err(malformed(
            command,
            "--rect",
            raw,
            "rect width and height must be positive",
            index,
        ));
    }
    Ok(vals)
}

fn parse_cli_ops_intent(tokens: &[ArgToken], is_commit: bool) -> Result<FssCommand, CliError> {
    let command = if is_commit { "commit" } else { "plan" };
    let intent_raw = extract_intent_value(tokens)
        .ok_or_else(|| missing(command, "--intent", "an operational intent"))?;

    let mut saw_json = false;
    let mut root: Option<PathBuf> = None;
    let mut principal_raw: Option<String> = None;
    let mut session_raw: Option<String> = None;
    let mut intent_seen = false;
    let mut approval_digest: Option<ContentDigest> = None;
    let mut granted_capabilities = BTreeSet::new();

    // Intent-specific options.
    let mut sensor_raw: Option<String> = None;
    let mut resolution: Option<[u32; 2]> = None;
    let mut rectangles: Vec<[u32; 4]> = Vec::new();
    let mut action_raw: Option<String> = None;
    let mut hold_id: Option<String> = None;
    let mut import_id: Option<ContentDigest> = None;
    let mut reason: Option<String> = None;
    let mut until_ns: Option<i128> = None;
    let mut attested_earliest_ns: Option<i128> = None;
    let mut attested_latest_ns: Option<i128> = None;
    let mut enabled: Option<bool> = None;
    let mut retain_for_ns: Option<u64> = None;
    let mut max_retained_source_bytes: Option<u64> = None;
    let mut expected_policy: Option<ContentDigest> = None;
    let mut op_raw: Option<String> = None;
    let mut camera_id: Option<String> = None;
    let mut site_id: Option<String> = None;
    let mut idempotency_key: Option<ContentDigest> = None;

    let mut idx = 1usize;
    while idx < tokens.len() {
        let token = tokens[idx].as_str();
        if token == "--json" {
            if saw_json {
                return Err(CliError::DuplicateOption {
                    option: "--json".to_owned(),
                    command: Some(command.to_owned()),
                    index: idx,
                });
            }
            saw_json = true;
            idx += 1;
            continue;
        }
        if !token.starts_with("--") {
            return Err(CliError::UnexpectedPositional {
                argument: token.to_owned(),
                command: Some(command.to_owned()),
                index: idx,
            });
        }
        let (flag, val, flag_idx) = if let Some((k, v)) = token.split_once('=') {
            let i = idx;
            idx += 1;
            (k, v.to_owned(), i)
        } else {
            let i = idx;
            let Some(next) = tokens.get(idx + 1) else {
                return Err(missing(command, token, "an option value"));
            };
            idx += 2;
            (token, next.as_str().to_owned(), i)
        };

        match flag {
            "--root" => {
                if val.is_empty() {
                    return Err(malformed(
                        command,
                        "--root",
                        "",
                        "deployment root path must not be empty",
                        flag_idx,
                    ));
                }
                set_once(&mut root, command, "--root", flag_idx, PathBuf::from(val))?;
            }
            "--intent" => {
                if intent_seen {
                    return Err(CliError::DuplicateOption {
                        option: "--intent".to_owned(),
                        command: Some(command.to_owned()),
                        index: flag_idx,
                    });
                }
                intent_seen = true;
            }
            "--principal" => set_once(&mut principal_raw, command, "--principal", flag_idx, val)?,
            "--session" => set_once(&mut session_raw, command, "--session", flag_idx, val)?,
            "--capability" => {
                if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
                    return Err(malformed(
                        command,
                        "--capability",
                        "[redacted]",
                        "capability must be 1..=128 control-free characters",
                        flag_idx,
                    ));
                }
                if granted_capabilities.len() >= MAX_CLI_CAPABILITIES
                    && !granted_capabilities.contains(&val)
                {
                    return Err(malformed(
                        command,
                        "--capability",
                        "[redacted]",
                        "too many --capability grants (max 32)",
                        flag_idx,
                    ));
                }
                granted_capabilities.insert(val);
            }
            "--approve" | "--approval-digest" if is_commit => {
                let parsed = parse_sha256_flag(command, flag, &val, flag_idx)?;
                set_once(&mut approval_digest, command, flag, flag_idx, parsed)?;
            }
            "--sensor" if matches!(intent_raw, "privacy-mask" | "retention-policy") => {
                set_once(&mut sensor_raw, command, "--sensor", flag_idx, val)?;
            }
            "--resolution" if intent_raw == "privacy-mask" => {
                let parsed = parse_resolution(command, &val, flag_idx)?;
                set_once(&mut resolution, command, "--resolution", flag_idx, parsed)?;
            }
            "--rect" if intent_raw == "privacy-mask" => {
                if rectangles.len() >= MAX_PRIVACY_MASK_RECTS {
                    return Err(malformed(
                        command,
                        "--rect",
                        &val,
                        "at most 32 privacy-mask rectangles are permitted",
                        flag_idx,
                    ));
                }
                rectangles.push(parse_rect(command, &val, flag_idx)?);
            }
            "--action" if intent_raw == "evidence-hold" => {
                set_once(&mut action_raw, command, "--action", flag_idx, val)?;
            }
            "--hold-id" if intent_raw == "evidence-hold" => {
                set_once(&mut hold_id, command, "--hold-id", flag_idx, val)?;
            }
            "--import-id" if intent_raw == "evidence-hold" => {
                let parsed = parse_sha256_flag(command, "--import-id", &val, flag_idx)?;
                set_once(&mut import_id, command, "--import-id", flag_idx, parsed)?;
            }
            "--reason" if matches!(intent_raw, "evidence-hold" | "retention-policy") => {
                set_once(&mut reason, command, "--reason", flag_idx, val)?;
            }
            "--until-ns" if intent_raw == "evidence-hold" => {
                let parsed = val.parse::<i128>().map_err(|_| {
                    malformed(
                        command,
                        "--until-ns",
                        &val,
                        "until-ns must be a signed 128-bit integer",
                        flag_idx,
                    )
                })?;
                set_once(&mut until_ns, command, "--until-ns", flag_idx, parsed)?;
            }
            "--attested-earliest-ns"
                if matches!(intent_raw, "evidence-hold" | "retention-policy") =>
            {
                let parsed = val.parse::<i128>().map_err(|_| {
                    malformed(
                        command,
                        "--attested-earliest-ns",
                        &val,
                        "attested-earliest-ns must be a signed 128-bit integer",
                        flag_idx,
                    )
                })?;
                set_once(
                    &mut attested_earliest_ns,
                    command,
                    "--attested-earliest-ns",
                    flag_idx,
                    parsed,
                )?;
            }
            "--attested-latest-ns"
                if matches!(intent_raw, "evidence-hold" | "retention-policy") =>
            {
                let parsed = val.parse::<i128>().map_err(|_| {
                    malformed(
                        command,
                        "--attested-latest-ns",
                        &val,
                        "attested-latest-ns must be a signed 128-bit integer",
                        flag_idx,
                    )
                })?;
                set_once(
                    &mut attested_latest_ns,
                    command,
                    "--attested-latest-ns",
                    flag_idx,
                    parsed,
                )?;
            }
            "--enabled" if intent_raw == "retention-policy" => {
                let parsed = match val.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(malformed(
                            command,
                            "--enabled",
                            &val,
                            "enabled must be true or false",
                            flag_idx,
                        ));
                    }
                };
                set_once(&mut enabled, command, "--enabled", flag_idx, parsed)?;
            }
            "--retain-for-ns" if intent_raw == "retention-policy" => {
                let parsed = val.parse::<u64>().map_err(|_| {
                    malformed(
                        command,
                        "--retain-for-ns",
                        &val,
                        "retain-for-ns must be a positive u64",
                        flag_idx,
                    )
                })?;
                if parsed == 0 {
                    return Err(malformed(
                        command,
                        "--retain-for-ns",
                        &val,
                        "retain-for-ns must be positive",
                        flag_idx,
                    ));
                }
                set_once(
                    &mut retain_for_ns,
                    command,
                    "--retain-for-ns",
                    flag_idx,
                    parsed,
                )?;
            }
            "--max-retained-source-bytes" if intent_raw == "retention-policy" => {
                let parsed = val.parse::<u64>().map_err(|_| {
                    malformed(
                        command,
                        "--max-retained-source-bytes",
                        &val,
                        "max-retained-source-bytes must be a positive u64",
                        flag_idx,
                    )
                })?;
                if parsed == 0 {
                    return Err(malformed(
                        command,
                        "--max-retained-source-bytes",
                        &val,
                        "max-retained-source-bytes must be positive",
                        flag_idx,
                    ));
                }
                set_once(
                    &mut max_retained_source_bytes,
                    command,
                    "--max-retained-source-bytes",
                    flag_idx,
                    parsed,
                )?;
            }
            "--expected-policy" if intent_raw == "retention-policy" => {
                let parsed = parse_sha256_flag(command, "--expected-policy", &val, flag_idx)?;
                set_once(
                    &mut expected_policy,
                    command,
                    "--expected-policy",
                    flag_idx,
                    parsed,
                )?;
            }
            "--op" if intent_raw == "camera-supervision" => {
                set_once(&mut op_raw, command, "--op", flag_idx, val)?;
            }
            "--camera-id" if intent_raw == "camera-supervision" => {
                if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
                    return Err(malformed(
                        command,
                        "--camera-id",
                        "[redacted]",
                        "camera-id must be 1..=128 control-free characters",
                        flag_idx,
                    ));
                }
                set_once(&mut camera_id, command, "--camera-id", flag_idx, val)?;
            }
            "--site-id" if intent_raw == "camera-supervision" => {
                if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
                    return Err(malformed(
                        command,
                        "--site-id",
                        "[redacted]",
                        "site-id must be 1..=128 control-free characters",
                        flag_idx,
                    ));
                }
                set_once(&mut site_id, command, "--site-id", flag_idx, val)?;
            }
            "--idempotency-key" if intent_raw == "camera-supervision" => {
                let parsed = parse_sha256_flag(command, "--idempotency-key", &val, flag_idx)?;
                set_once(
                    &mut idempotency_key,
                    command,
                    "--idempotency-key",
                    flag_idx,
                    parsed,
                )?;
            }
            _ => {
                return Err(CliError::UnknownOption {
                    option: flag.to_owned(),
                    command: Some(command.to_owned()),
                    index: flag_idx,
                });
            }
        }
    }

    if !saw_json {
        return Err(missing(
            command,
            "--json",
            "agent operational intents require --json",
        ));
    }
    let root = root.ok_or_else(|| missing(command, "--root", "existing deployment directory"))?;
    let principal = PrincipalId::parse(
        principal_raw.unwrap_or_else(|| crate::orient_cmd::DEFAULT_PRINCIPAL.to_owned()),
    )
    .map_err(|_| {
            malformed(
                command,
                "--principal",
                "[redacted]",
                "principal identity must be 1..128 characters of [A-Za-z0-9._:-]",
                0,
            )
        })?;
    let session_id = session_raw
        .map(|raw| {
            SessionId::parse(raw).map_err(|_| {
                malformed(
                    command,
                    "--session",
                    "[redacted]",
                    "session identity must be 1..128 characters of [A-Za-z0-9._:-]",
                    0,
                )
            })
        })
        .transpose()?;

    let intent = match intent_raw {
        "privacy-mask" => {
            let sensor_str =
                sensor_raw.ok_or_else(|| missing(command, "--sensor", "camera sensor identity"))?;
            let sensor = SensorId::parse(sensor_str).map_err(|_| {
                malformed(command, "--sensor", "[redacted]", "invalid sensor id", 0)
            })?;
            let resolution =
                resolution.ok_or_else(|| missing(command, "--resolution", "WIDTHxHEIGHT"))?;
            if rectangles.is_empty() {
                return Err(missing(
                    command,
                    "--rect",
                    "at least one x,y,width,height redaction rectangle",
                ));
            }
            OpsIntentKind::PrivacyMask {
                sensor,
                resolution,
                rectangles,
            }
        }
        "evidence-hold" => {
            let action = action_raw.unwrap_or_else(|| "place".to_owned());
            let hold_id =
                hold_id.ok_or_else(|| missing(command, "--hold-id", "stable hold identity"))?;
            let import_id = import_id
                .ok_or_else(|| missing(command, "--import-id", "sha256:<64 hex> import digest"))?;
            let reason =
                reason.ok_or_else(|| missing(command, "--reason", "non-secret hold rationale"))?;
            let attested_now_ns = match (attested_earliest_ns, attested_latest_ns) {
                (Some(a), Some(b)) if a <= b => Some((a, b)),
                (Some(_), Some(_)) => {
                    return Err(malformed(
                        command,
                        "--attested-earliest-ns",
                        "[redacted]",
                        "attested-earliest-ns must be <= attested-latest-ns",
                        0,
                    ));
                }
                (None, None) => None,
                _ => {
                    return Err(malformed(
                        command,
                        "--attested-earliest-ns",
                        "[redacted]",
                        "supply both --attested-earliest-ns and --attested-latest-ns",
                        0,
                    ));
                }
            };
            OpsIntentKind::EvidenceHold {
                action,
                hold_id,
                import_id,
                reason,
                until_ns,
                attested_now_ns,
            }
        }
        "retention-policy" => {
            let sensor_str =
                sensor_raw.ok_or_else(|| missing(command, "--sensor", "camera sensor identity"))?;
            let sensor = SensorId::parse(sensor_str).map_err(|_| {
                malformed(command, "--sensor", "[redacted]", "invalid sensor id", 0)
            })?;
            let retain_for_ns = retain_for_ns
                .ok_or_else(|| missing(command, "--retain-for-ns", "positive retention ns"))?;
            let earliest = attested_earliest_ns
                .ok_or_else(|| missing(command, "--attested-earliest-ns", "signed 128-bit ns"))?;
            let latest = attested_latest_ns
                .ok_or_else(|| missing(command, "--attested-latest-ns", "signed 128-bit ns"))?;
            if earliest > latest {
                return Err(malformed(
                    command,
                    "--attested-earliest-ns",
                    "[redacted]",
                    "attested-earliest-ns must be <= attested-latest-ns",
                    0,
                ));
            }
            let reason = reason
                .ok_or_else(|| missing(command, "--reason", "non-secret retention rationale"))?;
            OpsIntentKind::RetentionPolicy {
                sensor,
                enabled: enabled.unwrap_or(true),
                retain_for_ns,
                max_retained_source_bytes,
                expected_policy,
                attested_now_ns: (earliest, latest),
                reason,
            }
        }
        "camera-supervision" => {
            let op_str = op_raw
                .ok_or_else(|| missing(command, "--op", "bounded supervisor control operation"))?;
            let op = match op_str.as_str() {
                "start_camera" => BoundedControlOp::StartCamera,
                "stop_camera" => BoundedControlOp::StopCamera,
                "snapshot_camera" => BoundedControlOp::SnapshotCamera,
                "reload_manifest" => BoundedControlOp::ReloadManifest,
                "probe_detect" => BoundedControlOp::ProbeDetect,
                "trigger_scrub" => BoundedControlOp::TriggerScrub,
                _ => {
                    return Err(malformed(
                        command,
                        "--op",
                        &op_str,
                        "unsupported camera-supervision op",
                        0,
                    ));
                }
            };
            OpsIntentKind::CameraSupervision {
                op,
                camera_id,
                site_id,
                idempotency_key,
            }
        }
        other => {
            return Err(malformed(
                command,
                "--intent",
                other,
                "unsupported operational intent",
                0,
            ));
        }
    };

    let req = OpsIntentRequest {
        root: root.clone(),
        principal: principal.clone(),
        session_id,
        intent,
        approval_digest,
        granted_capabilities,
    };
    let dispatch = if is_commit {
        OpsDispatch::CommitIntent(req)
    } else {
        OpsDispatch::PlanIntent(req)
    };
    Ok(FssCommand::Query(QueryArgs {
        root,
        at: None,
        request: EventQueryRequest {
            filter: EventQueryFilter {
                event_id: None,
                kind: None,
                state: None,
                zone: None,
                from_ns: None,
                through_ns: None,
            },
            principal,
            max_entries: DEFAULT_QUERY_ENTRIES,
            expected_anchor: None,
            continuation: None,
        },
        ops: Some(dispatch),
    }))
}
