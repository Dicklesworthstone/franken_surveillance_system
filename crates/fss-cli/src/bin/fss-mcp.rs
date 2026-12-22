#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Owner-launched MCP stdio transport for native FSS reads and agent-session continuity.
//! Unix requests run under owned Asupersync cancellation/drain; other platforms remain synchronous.
//! This reference adapter is not a production network service.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

#[path = "fss_mcp/control.rs"]
mod control;
#[path = "fss_mcp/coordination.rs"]
mod coordination;
#[path = "fss_mcp/event_hydration.rs"]
mod event_hydration;
#[path = "fss_mcp/feedback.rs"]
mod feedback;
#[path = "fss_mcp/investigate.rs"]
mod investigate;
#[path = "fss_mcp/json.rs"]
mod json;
#[path = "fss_mcp/localizations.rs"]
mod localizations;
#[path = "fss_mcp/onvif.rs"]
mod onvif;
#[cfg(unix)]
#[path = "fss_mcp/outbox.rs"]
mod outbox;
#[path = "fss_mcp/qsr.rs"]
mod qsr;
#[path = "fss_mcp/recordings.rs"]
mod recordings;
#[path = "fss_mcp/report_catalog.rs"]
mod report_catalog;
#[path = "fss_mcp/server.rs"]
mod server;
#[path = "fss_mcp/sources.rs"]
mod sources;
#[cfg(unix)]
#[path = "fss_mcp/stdio.rs"]
mod stdio;
#[path = "fss_mcp/tracks.rs"]
mod tracks;
#[cfg(unix)]
#[path = "fss_mcp/transport.rs"]
mod transport;

const HELP: &str = "fss-mcp --root EXISTING_DEPLOYMENT [--principal PRINCIPAL_ID] [--archive-root EXISTING_ARCHIVE]\n\
        [--allow-replay-source-verification] [--allow-qsr-source-verification]\n\
        [--allow-tracks-source-verification] [--allow-visual-hydration]\n\
        [--grant-capability CAPABILITY_ID] [--inline-schemas]\n\
MCP 2025-06-18 over newline-delimited JSON-RPC on stdin/stdout.\n\
The operator fixes root, optional archive root and principal; clients cannot override them.\n\
Catalog queries and archive recorder replay require the optional archive binding.\n\
Explicit retained-import recorder queries use the fixed deployment without an archive.\n\
Recorder UTC replay requires the launcher's explicit source-verification grant in either mode;\n\
clients cannot enable it. The grant permits bounded verification in the fixed source owner,\n\
with exact replay pins and no source disclosure, pixel decode, network or publication.\n\
QSR reads require the separate QSR source-verification grant and an exact retained report.\n\
They verify original encoded evidence without returning media or creating retained state.\n\
Detector track reads require the separate tracks source-verification grant and exact report.\n\
They return matched observations with tentative/confirmed state and continuity boundaries.\n\
Report discovery returns retained metadata handles without a source-verification grant.\n\
Localizations discovers retained recipes/receipts by sensor, stream, import and twin.\n\
No source or archive payload read, pose replay or calibration adoption is implied.\n\
Event evidence-hydration supports H0/H1 session-owned metadata plus capability-gated H2/H3.\n\
H0 costs 5000 and H1 costs 16000 cumulative tokens; agent-journal charge/cursor writes\n\
precede output. Use the full receipt.continuation JSON for H1; consumed cursors never replay.\n\
H2 requires CAP-AGENT-HYDRATE-H2-001; H3 visual keyframe/crop hydration requires BOTH the\n\
launcher-only --allow-visual-hydration flag AND CAP-AGENT-HYDRATE-H3-001, enforcing active\n\
sensor privacy masks before cropping, downscaling, or JPEG encoding.\n\
The principal is an audit label, not authentication. Session open/handoff/resume and explicit\n\
durable follow, investigate and advisory feedback write agent state. Alert controls\n\
use native exact approvals and durable receipts; inspect with wait after response loss.\n\
No network listener. Follow/wait reads are at most 10 seconds; source verification\n\
event hydration and approved dispatch are at most 60 seconds (cooperative).\n\
Mission text is literal, never a file to read. Session budgets are cumulative;\n\
same-head retry and resume behavior comes from the native session implementation.\n\
Input frames are limited to 64 KiB; semantic responses to 4 MiB before escaping.\n\
Unix stdio runs one native request with at most 16 queued; ping and cancellation stay live.\n\
Cancellation is cooperative: completed native results and effects are never rolled back.\n\
Other platforms retain synchronous stdio without in-flight cancellation.\n\
Diagnostics go only to stderr. EOF drains admitted work. Reference-only, not qualified.\n";

#[derive(Debug, Eq, PartialEq)]
struct Options {
    root: OsString,
    principal: String,
    archive_root: Option<OsString>,
    allow_replay_source_verification: bool,
    allow_qsr_source_verification: bool,
    allow_tracks_source_verification: bool,
    allow_visual_hydration: bool,
    granted_capabilities: Vec<String>,
    inline_schemas: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum CommandAction {
    Help,
    Version { json: bool },
    Serve(Options),
}

fn parse_action(args: impl IntoIterator<Item = OsString>) -> Result<CommandAction, &'static str> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.is_empty() {
        return Err("--root is required");
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        let mut saw_version = false;
        let mut saw_json = false;
        for arg in args {
            if arg == "--version" || arg == "-V" {
                if saw_version {
                    return Err("duplicate version flag");
                }
                saw_version = true;
            } else if arg == "--json" {
                if saw_json {
                    return Err("duplicate json flag");
                }
                saw_json = true;
            } else {
                return Err("unexpected version argument");
            }
        }
        return Ok(CommandAction::Version { json: saw_json });
    }
    match options(args)? {
        Some(opts) => Ok(CommandAction::Serve(opts)),
        None => Ok(CommandAction::Help),
    }
}

fn options(args: impl IntoIterator<Item = OsString>) -> Result<Option<Options>, &'static str> {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Err("--root is required");
    };
    if first == "--help" || first == "-h" {
        return if args.next().is_none() {
            Ok(None)
        } else {
            Err("unexpected help argument")
        };
    }
    let mut root = None;
    let mut principal = None;
    let mut archive_root = None;
    let mut allow_replay_source_verification = false;
    let mut allow_qsr_source_verification = false;
    let mut allow_tracks_source_verification = false;
    let mut allow_visual_hydration = false;
    let mut granted_capabilities: Vec<String> = Vec::new();
    let mut inline_schemas = false;
    let mut flag = Some(first);
    while let Some(current) = flag {
        if current == "--allow-replay-source-verification" {
            if allow_replay_source_verification {
                return Err("duplicate replay source-verification grant");
            }
            allow_replay_source_verification = true;
            flag = args.next();
            continue;
        }
        if current == "--allow-qsr-source-verification" {
            if allow_qsr_source_verification {
                return Err("duplicate QSR source-verification grant");
            }
            allow_qsr_source_verification = true;
            flag = args.next();
            continue;
        }
        if current == "--allow-tracks-source-verification" {
            if allow_tracks_source_verification {
                return Err("duplicate tracks source-verification grant");
            }
            allow_tracks_source_verification = true;
            flag = args.next();
            continue;
        }
        if current == "--allow-visual-hydration" {
            if allow_visual_hydration {
                return Err("duplicate visual hydration grant");
            }
            allow_visual_hydration = true;
            flag = args.next();
            continue;
        }
        if current == "--inline-schemas" {
            if inline_schemas {
                return Err("duplicate inline schemas flag");
            }
            inline_schemas = true;
            flag = args.next();
            continue;
        }
        if current == "--grant-capability" {
            let value = args.next().ok_or("missing capability value")?;
            let text = value
                .into_string()
                .map_err(|_| "capability must be UTF-8")?;
            if text.is_empty()
                || text.len() > 128
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
                || granted_capabilities.contains(&text)
                || granted_capabilities.len() >= 8
            {
                return Err("invalid, duplicate, or excessive capability grant");
            }
            granted_capabilities.push(text);
            flag = args.next();
            continue;
        }
        if current != "--root" && current != "--principal" && current != "--archive-root" {
            return Err("unknown option");
        }
        let value = args.next().ok_or("missing option value")?;
        if current == "--root" {
            if root.replace(value).is_some() {
                return Err("duplicate root");
            }
        } else if current == "--archive-root" {
            if value.is_empty() || archive_root.replace(value).is_some() {
                return Err("empty or duplicate archive root");
            }
        } else if principal.replace(value).is_some() {
            return Err("duplicate principal");
        }
        flag = args.next();
    }
    let root = root.ok_or("--root is required")?;
    let principal = principal.map_or_else(
        || Ok(fss_cli::orient_cmd::DEFAULT_PRINCIPAL.to_owned()),
        |value| value.into_string().map_err(|_| "principal must be UTF-8"),
    )?;
    // Use the real CLI parser to validate the fixed principal and path without executing a read.
    fss_cli::parse_fss_args([
        OsString::from("orient"),
        "--json".into(),
        "--root".into(),
        root.clone(),
        format!("--principal={principal}").into(),
    ])
    .map_err(|_| "invalid root or principal")?;
    Ok(Some(Options {
        root,
        principal,
        archive_root,
        allow_replay_source_verification,
        allow_qsr_source_verification,
        allow_tracks_source_verification,
        allow_visual_hydration,
        granted_capabilities,
        inline_schemas,
    }))
}

fn main() -> ExitCode {
    let Options {
        root,
        principal,
        archive_root,
        allow_replay_source_verification,
        allow_qsr_source_verification,
        allow_tracks_source_verification,
        allow_visual_hydration,
        granted_capabilities,
        inline_schemas,
    } = match parse_action(std::env::args_os().skip(1)) {
        Ok(CommandAction::Serve(options)) => options,
        Ok(CommandAction::Help) => {
            eprint!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(CommandAction::Version { json: true }) => {
            let provenance = fss_core::build_provenance::BuildProvenance::current().to_json();
            println!(
                "{{\"schema\":\"fss.mcp_version.v1\",\"version\":\"{}\",\"buildProvenance\":{provenance}}}",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        Ok(CommandAction::Version { json: false }) => {
            println!("fss-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("fss-mcp: {message}");
            return ExitCode::from(2);
        }
    };
    let root = match PathBuf::from(root).canonicalize() {
        Ok(path) if path.is_dir() => path,
        _ => {
            eprintln!("fss-mcp: root must be an accessible existing directory");
            return ExitCode::from(2);
        }
    };
    let mut server = server::Server::new(root.into_os_string(), principal);
    if let Some(archive_root) = archive_root {
        let archive_root = match PathBuf::from(archive_root).canonicalize() {
            Ok(path) if path.is_dir() => path,
            _ => {
                eprintln!("fss-mcp: archive root must be an accessible existing directory");
                return ExitCode::from(2);
            }
        };
        server = server.with_archive(archive_root.into_os_string());
    }
    if allow_replay_source_verification {
        server = server.with_replay_source_verification();
    }
    if allow_qsr_source_verification {
        server = server.with_qsr_source_verification();
    }
    if allow_tracks_source_verification {
        server = server.with_tracks_source_verification();
    }
    if allow_visual_hydration {
        server = server.with_visual_hydration();
    }
    if !granted_capabilities.is_empty() {
        server = server.with_granted_capabilities(granted_capabilities);
    }
    if inline_schemas {
        server = server.with_inline_schemas();
    }
    #[cfg(unix)]
    let result = transport::serve_stdio(&mut server);
    #[cfg(not(unix))]
    let result = server::serve(&mut server, io::stdin().lock(), io::stdout().lock());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("fss-mcp: transport stopped after an I/O or framing failure");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_action_parses_json_and_rejects_extra_args() {
        assert_eq!(
            parse_action([OsString::from("--version")]),
            Ok(CommandAction::Version { json: false })
        );
        assert_eq!(
            parse_action([OsString::from("--version"), OsString::from("--json")]),
            Ok(CommandAction::Version { json: true })
        );
        assert_eq!(
            parse_action([OsString::from("--json"), OsString::from("--version")]),
            Ok(CommandAction::Version { json: true })
        );
        assert!(parse_action([OsString::from("--version"), OsString::from("--root")]).is_err());
    }

    #[test]
    fn owner_scope_is_explicit_and_options_are_total() {
        for args in [
            vec![],
            vec!["--root"],
            vec!["--root", "/x", "--root", "/y"],
            vec!["--root", "/x", "--listen", "0.0.0.0"],
            vec!["--help", "extra"],
            vec!["--root", "/x", "--principal", "invalid principal"],
            vec!["--root", "/x", "--archive-root"],
            vec!["--root", "/x", "--archive-root", ""],
            vec![
                "--root",
                "/x",
                "--archive-root",
                "/a",
                "--archive-root",
                "/b",
            ],
        ] {
            assert!(options(args.into_iter().map(OsString::from)).is_err());
        }
        assert!(options([OsString::from("--help")]).is_ok_and(|value| value.is_none()));
        assert!(
            options(["--root", "/owner/deployment"].map(OsString::from))
                .is_ok_and(|value| value.is_some())
        );
    }

    #[test]
    fn archive_binding_is_explicit_and_preserves_owner_paths() {
        let parsed = options(
            [
                "--archive-root",
                "/owner/archive with spaces",
                "--root",
                "/owner/deployment",
                "--principal",
                "principal:archive-operator",
            ]
            .map(OsString::from),
        );
        assert_eq!(
            parsed,
            Ok(Some(Options {
                root: "/owner/deployment".into(),
                principal: "principal:archive-operator".into(),
                archive_root: Some("/owner/archive with spaces".into()),
                allow_replay_source_verification: false,
                allow_qsr_source_verification: false,
                allow_tracks_source_verification: false,
                allow_visual_hydration: false,
                granted_capabilities: Vec::new(),
                inline_schemas: false,
            }))
        );
        assert!(
            options(["--root", "/owner/deployment", "--inline-schemas"].map(OsString::from))
                .is_ok_and(|value| value.is_some_and(|v| v.inline_schemas))
        );
        assert!(
            options(
                [
                    "--root",
                    "/owner/deployment",
                    "--inline-schemas",
                    "--inline-schemas"
                ]
                .map(OsString::from)
            )
            .is_err()
        );
        assert!(
            options(["--root", "/owner/deployment"].map(OsString::from))
                .is_ok_and(|value| value.is_some_and(|value| value.archive_root.is_none()))
        );
    }

    #[test]
    fn replay_source_verification_is_an_explicit_launcher_only_grant() -> Result<(), &'static str> {
        let parsed = options(
            [
                "--root",
                "/owner/deployment",
                "--archive-root",
                "/owner/archive",
                "--allow-replay-source-verification",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing launcher options")?;
        assert!(parsed.allow_replay_source_verification);
        let retained = options(
            [
                "--root",
                "/owner/deployment with spaces",
                "--allow-replay-source-verification",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing retained-source launcher options")?;
        assert!(retained.allow_replay_source_verification);
        assert!(retained.archive_root.is_none());
        assert_eq!(
            retained.root,
            OsString::from("/owner/deployment with spaces")
        );
        for args in [
            vec![
                "--root",
                "/owner/deployment",
                "--archive-root",
                "/owner/archive",
                "--allow-replay-source-verification",
                "--allow-replay-source-verification",
            ],
            vec![
                "--root",
                "/owner/deployment",
                "--archive-root",
                "/owner/archive",
                "--allow-replay-source-verification=yes",
            ],
        ] {
            assert!(options(args.into_iter().map(OsString::from)).is_err());
        }
        let ordinary = options(
            [
                "--root",
                "/owner/deployment",
                "--archive-root",
                "/owner/archive",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing ordinary options")?;
        assert!(!ordinary.allow_replay_source_verification);
        assert!(!ordinary.allow_qsr_source_verification);
        assert!(!ordinary.allow_tracks_source_verification);
        Ok(())
    }

    #[test]
    fn tracks_grant_is_separate_and_cannot_be_renewed_by_client_flags() -> Result<(), &'static str>
    {
        let tracks = options(
            [
                "--root",
                "/owner/deployment",
                "--allow-tracks-source-verification",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing tracks launcher options")?;
        assert!(tracks.allow_tracks_source_verification);
        assert!(!tracks.allow_qsr_source_verification);
        assert!(!tracks.allow_replay_source_verification);
        for flags in [
            vec![
                "--allow-tracks-source-verification",
                "--allow-tracks-source-verification",
            ],
            vec!["--allow-tracks-source-verification=yes"],
            vec!["--verify-tracks-source=yes"],
        ] {
            assert!(
                options(
                    ["--root", "/owner/deployment"]
                        .into_iter()
                        .chain(flags)
                        .map(OsString::from)
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn qsr_source_verification_is_a_separate_launcher_grant() -> Result<(), &'static str> {
        let qsr = options(
            [
                "--allow-qsr-source-verification",
                "--root",
                "/owner/deployment with spaces",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing QSR launcher options")?;
        assert!(qsr.allow_qsr_source_verification);
        assert!(!qsr.allow_replay_source_verification);
        assert!(!qsr.allow_tracks_source_verification);
        assert!(qsr.archive_root.is_none());
        let replay = options(
            [
                "--root",
                "/owner/deployment",
                "--allow-replay-source-verification",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing recorder options")?;
        assert!(!replay.allow_qsr_source_verification);
        assert!(!replay.allow_tracks_source_verification);
        let both = options(
            [
                "--root",
                "/owner/deployment",
                "--allow-replay-source-verification",
                "--allow-qsr-source-verification",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing combined options")?;
        assert!(both.allow_qsr_source_verification && both.allow_replay_source_verification);
        assert!(!both.allow_tracks_source_verification);
        for args in [
            vec![
                "--root",
                "/owner/deployment",
                "--allow-qsr-source-verification",
                "--allow-qsr-source-verification",
            ],
            vec![
                "--root",
                "/owner/deployment",
                "--allow-qsr-source-verification=yes",
            ],
            vec!["--root", "/owner/deployment", "--verify-qsr-source=yes"],
        ] {
            assert!(options(args.into_iter().map(OsString::from)).is_err());
        }
        Ok(())
    }

    #[test]
    fn visual_hydration_is_an_explicit_launcher_only_grant() -> Result<(), &'static str> {
        let visual = options(
            [
                "--root",
                "/owner/deployment",
                "--allow-visual-hydration",
                "--grant-capability",
                "CAP-AGENT-HYDRATE-H3-001",
            ]
            .map(OsString::from),
        )?
        .ok_or("missing visual hydration launcher options")?;
        assert!(visual.allow_visual_hydration);
        assert_eq!(
            visual.granted_capabilities,
            vec!["CAP-AGENT-HYDRATE-H3-001".to_owned()]
        );
        assert!(!visual.allow_replay_source_verification);
        for bad in [
            vec![
                "--root",
                "/owner/deployment",
                "--allow-visual-hydration",
                "--allow-visual-hydration",
            ],
            vec![
                "--root",
                "/owner/deployment",
                "--allow-visual-hydration=yes",
            ],
            vec!["--root", "/owner/deployment", "--grant-capability"],
            vec![
                "--root",
                "/owner/deployment",
                "--grant-capability",
                "bad cap",
            ],
        ] {
            assert!(options(bad.into_iter().map(OsString::from)).is_err());
        }
        Ok(())
    }
}
