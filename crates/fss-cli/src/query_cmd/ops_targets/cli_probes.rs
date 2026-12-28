#![forbid(unsafe_code)]
//! Explicit, session-bound operational probes. Supervision recipes keep their own parser.

use crate::envelope_dispatch::probe_input::parse_probe;
use crate::error::CliError;
use crate::fss_cmd::FssCommand;
use crate::orient_cmd::{collect_options_with_repeatable, required_root, take};
use crate::query_cmd::QueryArgs;
use crate::token::ArgToken;
use fss_core::contract_basis::operations;
use fss_core::json_input::{self, Value};
use fss_core::{AgentOperation, PrincipalId};
use std::collections::{BTreeMap, BTreeSet};

const COMMAND: &str = "investigate";

pub(crate) fn selected(tokens: &[ArgToken]) -> bool {
    let mut iter = tokens.iter().skip(1).map(ArgToken::as_str);
    while let Some(flag) = iter.next() {
        if flag == "--json" {
            continue;
        }
        let (flag, value) = match flag.split_once('=') {
            Some(pair) => pair,
            None => (flag, iter.next().unwrap_or_default()),
        };
        if flag == "--transition" {
            return matches!(value, "probe-detect" | "probe-corroborate");
        }
    }
    false
}

fn invalid(option: &str, index: usize, reason: &str) -> CliError {
    CliError::MalformedValue {
        command: Some(COMMAND.into()),
        option: option.into(),
        value: "[redacted]".into(),
        reason: reason.into(),
        index,
    }
}

pub(crate) fn parse(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    let options = collect_options_with_repeatable(
        COMMAND,
        tokens,
        &[
            "--root",
            "--transition",
            "--principal",
            "--session",
            "--capability",
            "--case-id",
            "--hypothesis-id",
            "--event-id",
            "--import-id",
            "--max-frames",
            "--cameras",
            "--corridors",
            "--observations",
            "--max-clock-uncertainty-ns",
            "--shared-zone-max-separation-ns",
            "--use-probe-calibration",
        ],
        &[("--capability", 32)],
    )?;
    let root = required_root(COMMAND, &options)?;
    let owner = take(&options, "--principal");
    let principal =
        PrincipalId::parse(owner.map_or("principal:local-operator", |(_, s, _)| s.as_str()))
            .map_err(|_| invalid("--principal", owner.map_or(0, |v| v.2), "invalid principal"))?;
    let mut args = BTreeMap::new();
    let mut grants = BTreeSet::new();
    for (name, val, index) in options {
        let arg = match name.as_str() {
            "--root" | "--principal" => continue,
            "--capability" => {
                if val.len() > 128 || val.chars().any(char::is_control) {
                    return Err(invalid(&name, index, "invalid capability"));
                }
                grants.insert(val);
                continue;
            }
            "--cameras" | "--corridors" | "--observations" | "--use-probe-calibration" => {
                json_input::parse(&val)
                    .map_err(|_| invalid(&name, index, "expected bounded JSON"))?
            }
            _ => Value::Text(val),
        };
        args.insert(name.trim_start_matches("--").replace('-', "_"), arg);
    }
    let input = Value::Object(args);
    if !operations::valid_request(AgentOperation::Investigate, &input) {
        return Err(invalid(
            "--transition",
            0,
            "expected a registered operational probe request",
        ));
    }
    let args = input
        .object()
        .ok_or_else(|| invalid("--transition", 0, "expected probe arguments"))?;
    let dispatch = parse_probe(&root, &principal, grants, args)
        .map_err(|reason| invalid("--transition", 0, reason))?;
    Ok(FssCommand::Query(QueryArgs::operational(
        root, principal, dispatch,
    )))
}

pub(crate) fn fusion_evidence(
    raw: &str,
) -> Result<Vec<super::fusion::FusionEvidenceInput>, &'static str> {
    let value = json_input::parse(raw).map_err(|_| "expected a bounded JSON evidence array")?;
    let query = Value::Object(BTreeMap::from([
        ("target".into(), Value::Text("fusion".into())),
        ("evidence".into(), value),
    ]));
    if !operations::valid_request(AgentOperation::Query, &query) {
        return Err("expected a registered fusion evidence array");
    }
    let items = query
        .object()
        .and_then(|args| args.get("evidence"))
        .ok_or("missing fusion evidence")?;
    crate::envelope_dispatch::parse_fusion_evidence(items)
}
