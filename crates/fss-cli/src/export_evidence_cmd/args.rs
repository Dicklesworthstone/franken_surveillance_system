#![forbid(unsafe_code)]
//! Exact offline report scope. Old root requests are recognizable but never publish.

use super::{ExportEvidenceArgs, ExportEvidenceCommand, VerifyEvidenceArgs, digest, media};
use crate::error::CliError;
use crate::orient_cmd::{collect_options, principal, take};
use crate::token::ArgToken;
use fss_core::{ContentDigest, EventId, PrincipalId};
use fss_reference::export_package::PackageScope;
use std::path::PathBuf;

const CMD: &str = "export-evidence";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Action {
    PrepareOrWrite {
        input: PathBuf,
        out: PathBuf,
        principal: PrincipalId,
        approval: Option<ContentDigest>,
    },
    Verify(PathBuf),
}

/// A closed command. Its fields are constructed only after all arguments are checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportRequest {
    pub(super) action: Action,
    pub(super) root: ContentDigest,
    pub(super) scope: PackageScope,
    pub(super) event: Option<EventId>,
    pub(super) whole_source: bool,
    pub(super) json: bool,
}

fn invalid(name: &str, index: usize, reason: &str) -> CliError {
    CliError::MalformedValue {
        option: name.to_owned(),
        value: "[redacted]".into(),
        reason: reason.to_owned(),
        command: Some(CMD.into()),
        index,
    }
}

/// Parse approved portable inputs and independent verification pins. A bare
/// legacy request gets actionable upgrade guidance on the execution channel.
pub fn parse_export_evidence_args(tokens: &[ArgToken]) -> Result<ExportEvidenceCommand, CliError> {
    if tokens.len() > 24 || tokens.iter().any(|arg| arg.raw.len() > 4096) {
        return Err(invalid(CMD, 0, "report arguments exceed their bounds"));
    }
    let json = tokens.iter().any(|t| t.as_str() == "--json");
    let mut args = tokens.to_vec();
    if !json {
        args.push(ArgToken::new(args.len(), "--json".to_owned()));
    }
    let values = collect_options(
        CMD,
        &args,
        &[
            "--root",
            "--out",
            "--input",
            "--verify",
            "--event-id",
            "--export-root",
            "--attested-now-ns",
            "--recipient",
            "--principal",
            "--whole-source",
            "--approve",
            "--signing-seed-hex",
        ],
    )?;
    let option = |name| take(&values, name).map(|(_, v, i)| (v.as_str(), *i));
    let required = |name: &'static str| {
        option(name).ok_or_else(|| CliError::MissingValue {
            option: name.into(),
            command: Some(CMD.into()),
            expected: format!("explicit {name}"),
        })
    };
    let check_only = |allowed: &[&str]| {
        for (name, _, index) in &values {
            if !allowed.contains(&name.as_str()) {
                return Err(invalid(
                    name,
                    *index,
                    "option is not valid for this export operation",
                ));
            }
        }
        Ok(())
    };
    if let Some((_, i)) = option("--signing-seed-hex") {
        return Err(invalid(
            "--signing-seed-hex",
            i,
            "report signing material is not accepted in arguments",
        ));
    }
    if let Some((root, _)) = option("--root") {
        check_only(&["--root", "--out", "--event-id", "--principal"])?;
        return Ok(ExportEvidenceCommand::Export(ExportEvidenceArgs {
            root: root.into(),
            out: required("--out")?.0.into(),
            event_id: option("--event-id").map(|(s, _)| s.to_owned()),
            signing_seed_hex: None,
            principal: principal(CMD, &values)?,
            json,
        }));
    }
    if let Some((path, _)) = option("--verify")
        && values.len() == 1
    {
        return Ok(ExportEvidenceCommand::Verify(VerifyEvidenceArgs {
            bundle: path.into(),
            json,
        }));
    }
    let parse_pin = |name: &str, value: &str, index: usize| {
        digest(value).map_err(|_| invalid(name, index, "expected canonical nonzero SHA-256 digest"))
    };
    let (pin, i) = required("--export-root")?;
    let root = parse_pin("--export-root", pin, i)?;
    let (at, i) = required("--attested-now-ns")?;
    let attested_now = media::interval(at)
        .map_err(|_| invalid("--attested-now-ns", i, "expected EARLIEST:LATEST"))?;
    let (recipient, i) = required("--recipient")?;
    let scope = PackageScope {
        recipient: recipient.into(),
        attested_now,
    };
    scope
        .validate()
        .map_err(|_| invalid("--recipient", i, "invalid recipient or interval"))?;
    let event = option("--event-id")
        .map(|(s, i)| {
            EventId::parse(s).map_err(|_| invalid("--event-id", i, "invalid event identity"))
        })
        .transpose()?;
    let whole_source = match option("--whole-source") {
        None => false,
        Some(("yes", _)) => true,
        Some((_, i)) => {
            return Err(invalid(
                "--whole-source",
                i,
                "whole recording requires explicit yes",
            ));
        }
    };
    let action = if let Some((dir, _)) = option("--verify") {
        check_only(&[
            "--verify",
            "--export-root",
            "--event-id",
            "--recipient",
            "--attested-now-ns",
            "--whole-source",
        ])?;
        Action::Verify(dir.into())
    } else {
        let approval = option("--approve")
            .map(|(s, i)| parse_pin("--approve", s, i))
            .transpose()?;
        Action::PrepareOrWrite {
            input: required("--input")?.0.into(),
            out: required("--out")?.0.into(),
            principal: principal(CMD, &values)?,
            approval,
        }
    };
    Ok(ExportEvidenceCommand::Report(Box::new(ReportRequest {
        action,
        root,
        scope,
        event,
        whole_source,
        json,
    })))
}
