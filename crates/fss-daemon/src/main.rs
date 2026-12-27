#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Standalone always-on multi-camera daemon binary (`fss-daemon`).
//!
//! Semantic plane: `"authority"`.

mod alert_cli;
mod event_holds_cli;
mod event_review_cli;
mod notification_cli;

use std::collections::BTreeSet;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fss_core::PrincipalId;
use fss_daemon::{
    DaemonError, DaemonStartConfig, DaemonSupervisor, SensorHealthPolicy, SiteManifest,
    escape_json, query_camera_health, query_camera_retention_forecast, query_live_daemon_status,
    render_camera_health, render_live_status_json, render_live_status_text,
    render_stop_accepted_json, request_live_daemon_stop,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let raw_args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let json = raw_args.iter().any(|arg| arg == "--json");
    // Scan every argv token BEFORE --help, --version, UTF-8 conversion, or subcommand dispatch
    // (no fss-daemon subcommand implements `--` end-of-options parsing, so `--` may be consumed as
    // an option value) so plaintext secrets on CLI option flags are always refused with
    // ERR-DAEMON-VAULT-001 without echoing secret values (and invalid UTF-8 never panics or echoes
    // raw bytes).
    if has_forbidden_argv_secret_flag(&raw_args) {
        return fail_json(
            json,
            "ERR-DAEMON-VAULT-001",
            "plaintext secrets and passphrases are forbidden on CLI argv; use --vault-dir and --passphrase-file (0600)",
        );
    }
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let Ok(text) = raw.into_string() else {
            return fail_json(
                json,
                "ERR-DAEMON-MANIFEST-INVALID-001",
                "CLI arguments must be valid UTF-8",
            );
        };
        args.push(text);
    }
    if args.is_empty() || matches!(args[0].as_str(), "help" | "--help" | "-h") {
        println!("{}\n\n{}", help_text(), event_review_cli::HELP);
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "version" | "--version" | "-V") {
        if json {
            let provenance = fss_core::build_provenance::BuildProvenance::current().to_json();
            println!(
                "{{\"schema\":\"fss.daemon_version.v1\",\"version\":\"{VERSION}\",\"buildProvenance\":{provenance}}}"
            );
        } else {
            println!("fss-daemon {VERSION}");
        }
        return ExitCode::SUCCESS;
    }

    let subcmd = args[0].as_str();
    let rest = &args[1..];
    if rest
        .iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
        && let Some(usage) = subcommand_help(subcmd)
    {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }

    // Each of these routes accepts singleton flags only. Check before any
    // manifest read or transport open. The other verbs own their grammars.
    if matches!(
        subcmd,
        "run"
            | "status"
            | "camera-health"
            | "retention-forecast"
            | "stop"
            | "control-history"
            | "calibration-basis"
    ) {
        let mut seen = BTreeSet::new();
        if rest
            .iter()
            .any(|arg| arg.starts_with("--") && !seen.insert(arg))
        {
            return fail_json(
                json || subcmd == "calibration-basis",
                "ERR-DAEMON-MANIFEST-INVALID-001",
                "Each option may be supplied only once. Check the subcommand help.",
            );
        }
    }
    match subcmd {
        "run" => run_cmd(rest),
        "status" => status_cmd(rest),
        "camera-health" => camera_health_cmd(rest),
        "retention-forecast" => retention_forecast_cmd(rest),
        "stop" => stop_cmd(rest),
        "control-history" => control_history_cmd(rest),
        "notification-outbox" => notification_cli::run(rest),
        "event-holds" => event_holds_cli::run(rest),
        "event-review" => event_review_cli::run(rest),
        "alert" => alert_cli::run(rest),
        "calibration-basis" => calibration_basis_cmd(rest),
        _ => {
            emit_failure(
                json,
                "ERR-DAEMON-MANIFEST-INVALID-001",
                "Unknown subcommand. See fss-daemon --help.",
                None,
            );
            ExitCode::from(2)
        }
    }
}

fn subcommand_help(subcmd: &str) -> Option<String> {
    match subcmd {
        "event-review" => Some(event_review_cli::HELP.to_owned()),
        "run"
        | "status"
        | "camera-health"
        | "retention-forecast"
        | "stop"
        | "control-history"
        | "notification-outbox"
        | "event-holds"
        | "alert"
        | "calibration-basis" => {
            let prefix = format!("  fss-daemon {subcmd}");
            let mut lines = Vec::new();
            let mut capturing = false;
            for line in help_text().lines() {
                if line.starts_with(&prefix)
                    && line.as_bytes().get(prefix.len()).is_none_or(|b| *b == b' ')
                {
                    capturing = true;
                    lines.push(line);
                } else if capturing && line.starts_with("    ") {
                    lines.push(line);
                } else {
                    capturing = false;
                }
            }
            if lines.is_empty() {
                Some(help_text().to_owned())
            } else {
                Some(format!("USAGE:\n{}", lines.join("\n")))
            }
        }
        _ => None,
    }
}

const FORBIDDEN_ARGV_SECRET_FLAGS: &[&str] = &[
    "--passphrase",
    "--password",
    "--passwd",
    "--pass",
    "--pwd",
    "--secret",
    "--secret-value",
    "--plaintext-secret",
    "--token",
    "--access-token",
    "--auth-token",
    "--refresh-token",
    "--api-key",
    "--apikey",
    "--hmac-key",
    "--private-key",
    "--signing-key",
    "--local-key",
    "--bearer",
    "--auth",
    "--authorization",
    "--basic-auth",
    "--credentials",
    "--key",
    "-p",
    "-s",
    "-t",
    "-k",
];

fn is_attached_short_secret_flag(arg: &str) -> bool {
    let prefix = arg.split_once('=').map_or(arg, |(flag, _)| flag);
    let b = prefix.as_bytes();
    b.len() > 2
        && b[0] == b'-'
        && b[1] != b'-'
        && b[1..]
            .iter()
            .any(|c| matches!(c.to_ascii_lowercase(), b'p' | b's' | b't' | b'k'))
}

fn is_forbidden_argv_secret_flag(arg: &str) -> bool {
    if is_attached_short_secret_flag(arg) {
        return true;
    }
    let flag = arg.split_once('=').map_or(arg, |(flag, _)| flag);
    let b = flag.as_bytes();
    if b.len() >= 2
        && b[0] == b'-'
        && b[1] != b'-'
        && b[1..]
            .iter()
            .any(|c| matches!(c.to_ascii_lowercase(), b'p' | b's' | b't' | b'k'))
    {
        return true;
    }
    let normalized: String = flag
        .chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    FORBIDDEN_ARGV_SECRET_FLAGS.contains(&normalized.as_str())
}

fn has_forbidden_argv_secret_flag<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> bool {
    args.iter()
        .any(|arg| is_forbidden_argv_secret_flag(&arg.as_ref().to_string_lossy()))
}

fn strip_inline_value(arg: &str) -> &str {
    if arg.contains("://") {
        return "[REDACTED]";
    }
    if is_attached_short_secret_flag(arg) {
        return match arg.as_bytes()[1] {
            b'p' => "-p[REDACTED]",
            b'P' => "-P[REDACTED]",
            b's' => "-s[REDACTED]",
            b'S' => "-S[REDACTED]",
            b't' => "-t[REDACTED]",
            b'T' => "-T[REDACTED]",
            b'k' => "-k[REDACTED]",
            b'K' => "-K[REDACTED]",
            _ => "[REDACTED]",
        };
    }
    let prefix = arg.split_once('=').map_or(arg, |(flag, _)| flag);
    let b = prefix.as_bytes();
    if b.len() > 2 && b[0] == b'-' && b[1] != b'-' {
        return "[REDACTED]";
    }
    prefix
}

fn option_value(args: &[String], index: usize) -> Option<&str> {
    args.get(index)
        .map(String::as_str)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
}

fn tick_value(args: &[String], index: usize) -> Option<u64> {
    let raw = option_value(args, index)?;
    raw.parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == raw)
}

fn unknown_option(arg: &str) -> &'static str {
    if strip_inline_value(arg) == arg {
        "Unknown option. Check the subcommand help."
    } else {
        "Unexpected argument. Supply options and their values as separate arguments."
    }
}

fn calibration_basis_cmd(args: &[String]) -> ExitCode {
    let mut path = None;
    let mut perception_config = fss_daemon::PerceptionConfig::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--manifest" => {
                index += 1;
                let Some(value) = option_value(args, index) else {
                    return fail_json(
                        true,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --manifest value",
                    );
                };
                path = Some(PathBuf::from(value));
            }
            "--motion-sampling" | "--sentinel-frames" => {
                let flag = args[index].as_str();
                index += 1;
                let Some(value) = option_value(args, index) else {
                    return fail_json(
                        true,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing sampling option value",
                    );
                };
                if let Err(message) = set_perception_option(&mut perception_config, flag, value) {
                    return fail_json(true, "ERR-DAEMON-MANIFEST-INVALID-001", message);
                }
            }
            "--json" => {}
            _ => {
                return fail_json(
                    true,
                    "ERR-DAEMON-MANIFEST-INVALID-001",
                    "unknown calibration-basis option",
                );
            }
        }
        index += 1;
    }
    let Some(path) = path else {
        return fail_json(
            true,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "--manifest is required",
        );
    };
    #[allow(clippy::result_large_err)]
    let result = SiteManifest::from_file(&path).and_then(|mut manifest| {
        // Inspect the requested recipe even when an existing profile binds another sampling
        // version. This command never activates calibration or starts acquisition.
        manifest.detector_calibration = None;
        fss_daemon::PerceptionEngine::new(&manifest, perception_config)?
            .detector_calibration_basis_json()
    });
    match result {
        Ok(basis) => {
            println!("{basis}");
            ExitCode::SUCCESS
        }
        Err(error) => fail_json(
            true,
            error.error_id(),
            "Cannot determine the calibration basis. Check the manifest and sampling policy.",
        ),
    }
}

fn run_cmd(args: &[String]) -> ExitCode {
    let mut manifest_path: Option<PathBuf> = None;
    let mut root_override: Option<PathBuf> = None;
    let mut vault_dir: Option<PathBuf> = None;
    let mut vault_passphrase_file: Option<PathBuf> = None;
    let mut once_ticks: Option<u64> = None;
    let mut tick_ms: u64 = 50;
    let mut sensor_health_policy = None;
    let mut perception_config = fss_daemon::PerceptionConfig::default();
    let json = args.iter().any(|arg| arg == "--json");

    let mut idx = 0_usize;
    while idx < args.len() {
        if is_forbidden_argv_secret_flag(&args[idx]) {
            return fail_json(
                json,
                "ERR-DAEMON-VAULT-001",
                "plaintext secrets and passphrases are forbidden on CLI argv; use --vault-dir and --passphrase-file (0600)",
            );
        }
        match args[idx].as_str() {
            "--manifest" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --manifest value",
                    );
                };
                manifest_path = Some(PathBuf::from(val));
            }
            "--root" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --root value",
                    );
                };
                root_override = Some(PathBuf::from(val));
            }
            "--vault-dir" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return fail_json(json, "ERR-DAEMON-VAULT-001", "missing --vault-dir value");
                };
                vault_dir = Some(PathBuf::from(val));
            }
            "--passphrase-file" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-VAULT-001",
                        "missing --passphrase-file value",
                    );
                };
                vault_passphrase_file = Some(PathBuf::from(val));
            }
            "--once-ticks" => {
                idx += 1;
                let Some(val) = tick_value(args, idx).filter(|value| *value > 0) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "--once-ticks requires a positive decimal integer",
                    );
                };
                once_ticks = Some(val);
            }
            "--sensor-health" => {
                idx += 1;
                let Some(value) = option_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --sensor-health policy",
                    );
                };
                sensor_health_policy = match SensorHealthPolicy::parse(value) {
                    Ok(policy) => Some(policy),
                    Err(error) => {
                        return fail_json(
                            json,
                            error.error_id(),
                            "Choose conservative-v1 or conservative-optical-v1 for --sensor-health.",
                        );
                    }
                };
            }
            "--motion-sampling" | "--sentinel-frames" => {
                let flag = args[idx].as_str();
                idx += 1;
                let Some(value) = option_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing sampling option value",
                    );
                };
                if let Err(message) = set_perception_option(&mut perception_config, flag, value) {
                    return fail_json(json, "ERR-DAEMON-MANIFEST-INVALID-001", message);
                }
            }
            "--tick-ms" => {
                idx += 1;
                let Some(val) = tick_value(args, idx) else {
                    return fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "invalid --tick-ms integer",
                    );
                };
                tick_ms = val;
            }
            "--json" => {}
            other => {
                return fail_json(
                    json,
                    "ERR-DAEMON-MANIFEST-INVALID-001",
                    unknown_option(other),
                );
            }
        }
        idx += 1;
    }

    let Some(path) = manifest_path else {
        return fail_json(
            json,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "--manifest is required",
        );
    };
    let manifest = match SiteManifest::from_file(&path) {
        Ok(m) => m,
        Err(err) => return fail_json(json, err.error_id(), err.manifest_guidance()),
    };
    let effective_root = root_override
        .clone()
        .unwrap_or_else(|| manifest.deployment_root.clone());
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.manifest_path = Some(path);
    cfg.root_override = root_override;
    cfg.vault_dir = vault_dir.clone();
    cfg.vault_passphrase_file = vault_passphrase_file.clone();
    cfg.sensor_health_policy = sensor_health_policy;
    cfg.perception_config = perception_config;
    cfg.handle_os_signals = true;
    let supervisor = match DaemonSupervisor::start(cfg) {
        Ok(s) => s,
        Err(err) => {
            return fail_daemon(
                json,
                &err,
                "Startup failed. Inspect the site and reconcile its state before restarting.",
            );
        }
    };
    let report = match supervisor.run_until_stopped_with_standing_alerts(
        once_ticks,
        Duration::from_millis(tick_ms),
        &effective_root,
        vault_dir.as_deref(),
        vault_passphrase_file.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            return fail_daemon(
                json,
                &err,
                "Supervision failed. Reconcile retained evidence, effects and shutdown before restarting.",
            );
        }
    };
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "fss-daemon stopped site={} ticks={} head_seq={} active_tasks={} leaked_obligations={}",
            report.site_id,
            report.ticks_executed,
            report.head_commit_sequence,
            report.active_tasks,
            report.leaked_obligations
        );
    }
    ExitCode::SUCCESS
}

fn set_perception_option(
    config: &mut fss_daemon::PerceptionConfig,
    flag: &str,
    value: &str,
) -> Result<(), &'static str> {
    match flag {
        "--motion-sampling" => {
            config.motion_sampling_policy = fss_daemon::MotionSamplingPolicy::parse(value)
                .map_err(|_| "motion sampling must be keyframe-v1 or continuous-v1")?;
        }
        "--sentinel-frames" => {
            config.sentinel_interval_frames = value
                .parse::<u64>()
                .ok()
                .filter(|frames| (1..=1_000_000).contains(frames))
                .ok_or("sentinel frames must be an integer in 1..=1000000")?;
        }
        _ => return Err("unknown sampling option"),
    }
    Ok(())
}

fn status_cmd(args: &[String]) -> ExitCode {
    let (root, site_id, json) = match parse_root_and_site(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let Ok(principal) = PrincipalId::parse("principal:local-operator") else {
        return fail_json(json, "ERR-DAEMON-IPC-001", "invalid operator principal");
    };
    let (desc, status) = match query_live_daemon_status(&root, site_id.as_deref(), principal) {
        Ok(v) => v,
        Err(err) => {
            return fail_daemon(
                json,
                &err,
                "Cannot confirm status. Check the selected site and local daemon.",
            );
        }
    };
    if json {
        println!("{}", render_live_status_json(&desc, &status));
    } else {
        println!(
            "fss-daemon running {}",
            render_live_status_text(&desc, &status)
        );
    }
    ExitCode::SUCCESS
}

fn camera_health_cmd(args: &[String]) -> ExitCode {
    let Some((camera_id, options)) = args.split_first().filter(|(id, _)| !id.starts_with("--"))
    else {
        return fail_json(
            args.iter().any(|arg| arg == "--json"),
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "camera-health requires a camera identifier",
        );
    };
    let (root, site_id, json) = match parse_root_and_site(options) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let Ok(principal) = PrincipalId::parse("principal:local-operator") else {
        return fail_json(json, "ERR-DAEMON-IPC-001", "invalid operator principal");
    };
    let (desc, row) = match query_camera_health(&root, site_id.as_deref(), principal, camera_id) {
        Ok(v) => v,
        Err(err) => {
            return fail_daemon(
                json,
                &err,
                "Cannot confirm camera health. Check the selected site, camera and local daemon.",
            );
        }
    };
    println!("{}", render_camera_health(&desc, &row, json));
    ExitCode::SUCCESS
}

fn retention_forecast_cmd(args: &[String]) -> ExitCode {
    let Some((camera_id, options)) = args.split_first().filter(|(id, _)| !id.starts_with("--"))
    else {
        return fail_json(
            args.iter().any(|arg| arg == "--json"),
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "retention-forecast requires a camera identifier",
        );
    };
    let (root, site_id, json) = match parse_root_and_site(options) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let Ok(principal) = PrincipalId::parse("principal:local-operator") else {
        return fail_json(json, "ERR-DAEMON-IPC-001", "invalid operator principal");
    };
    let (desc, row) =
        match query_camera_retention_forecast(&root, site_id.as_deref(), principal, camera_id) {
            Ok(v) => v,
            Err(err) => {
                return fail_daemon(
                    json,
                    &err,
                    "Cannot confirm retention. Check the selected site, camera and local daemon.",
                );
            }
        };
    let state = match &row.oldest {
        None => "no_recordings",
        Some(window) if window.known_pin => "pinned",
        Some(window) if window.age_deadline_ns <= row.assessed_at_ns => "age_deadline_reached",
        Some(_) => "before_age_deadline",
    };
    if json {
        let oldest = row.oldest.as_ref().map_or_else(|| "null".to_owned(), |window| {
            format!(
                "{{\"capture_start_ns\":\"{}\",\"capture_end_ns\":\"{}\",\"age_deadline_ns\":\"{}\",\"known_pin\":{}}}",
                window.capture_start_ns, window.capture_end_ns, window.age_deadline_ns, window.known_pin
            )
        });
        println!(
            concat!(
                "{{\"schema\":\"fss.daemon_retention_forecast.v1\",\"site_id\":\"{}\",\"camera_id\":\"{}\",",
                "\"assessed_at_ns\":\"{}\",\"retain_hot_ns\":{},\"max_sensor_bytes\":{},",
                "\"retained_windows\":{},\"retained_bytes\":{},\"state\":\"{}\",\"oldest\":{}}}"
            ),
            escape_json(&desc.site_id),
            escape_json(&row.camera_id),
            row.assessed_at_ns,
            row.retain_hot_ns,
            row.max_sensor_bytes,
            row.retained_windows,
            row.retained_bytes,
            state,
            oldest
        );
    } else {
        println!(
            "{} retention at {} ns: {} windows, {} accounted media bytes, {} byte camera cap, state={}",
            row.camera_id,
            row.assessed_at_ns,
            row.retained_windows,
            row.retained_bytes,
            row.max_sensor_bytes,
            state
        );
        if let Some(window) = row.oldest {
            println!(
                "Oldest capture {}..{} ns. Time-policy deadline {} ns. Byte pressure can reclaim sooner and pins can extend retention.",
                window.capture_start_ns, window.capture_end_ns, window.age_deadline_ns
            );
        }
    }
    ExitCode::SUCCESS
}

fn stop_cmd(args: &[String]) -> ExitCode {
    let (root, site_id, json) = match parse_root_and_site(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let Ok(principal) = PrincipalId::parse("principal:local-operator") else {
        return fail_json(json, "ERR-DAEMON-IPC-001", "invalid operator principal");
    };
    let (desc, op_id, state) = match request_live_daemon_stop(&root, site_id.as_deref(), principal)
    {
        Ok(v) => v,
        Err(err) => {
            return fail_daemon(
                json,
                &err,
                "Stop was not confirmed. Check the site and its shutdown record before retrying.",
            );
        }
    };
    if json {
        println!("{}", render_stop_accepted_json(&desc, &op_id, state));
    } else {
        println!(
            "fss-daemon stop accepted site={} operation_id={} state={state:?}",
            desc.site_id,
            op_id.as_str()
        );
    }
    ExitCode::SUCCESS
}

fn control_history_cmd(args: &[String]) -> ExitCode {
    let (root, site_id, json) = match parse_root_and_site(args) {
        Ok(values) => values,
        Err(code) => return code,
    };
    let Some(site_id) = site_id else {
        return fail_json(
            json,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "--site-id is required to bind offline control history to its deployment",
        );
    };
    let report = match fss_daemon::control::journal::inspect_control_history(
        &root,
        &site_id,
        Arc::new(fss_object::HostSpoolIo),
        fss_daemon::control::journal::MAX_CONTROL_INSPECTION_ENTRIES,
    ) {
        Ok(report) => report,
        Err(error) => {
            let error = fss_daemon::DaemonError::ControlHistory(error);
            return fail_daemon(
                json,
                &error,
                "Cannot confirm control history. Inspect the selected deployment and reconcile outstanding operations.",
            );
        }
    };
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "fss-daemon control history site={} head={} entries={} omitted={} automatic_replay=false",
            report.deployment_id,
            report.head.sequence,
            report.total_entries,
            report.omitted_entries
        );
        for entry in &report.entries {
            println!(
                "operation_id={} operation={} target={} progress={} principal={}",
                entry.command.operation_id,
                entry.command.op.as_str(),
                entry
                    .command
                    .target_camera_id
                    .as_deref()
                    .unwrap_or("deployment"),
                entry.progress.as_str(),
                entry.principal
            );
        }
        println!(
            "Subsystem return is not semantic completion. Inspect or reconcile before issuing a replacement request."
        );
    }
    ExitCode::SUCCESS
}

fn parse_root_and_site(args: &[String]) -> Result<(PathBuf, Option<String>, bool), ExitCode> {
    let mut root: Option<PathBuf> = None;
    let mut site_id: Option<String> = None;
    let json = args.iter().any(|arg| arg == "--json");
    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--root" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return Err(fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --root value",
                    ));
                };
                root = Some(PathBuf::from(val));
            }
            "--site-id" => {
                idx += 1;
                let Some(val) = option_value(args, idx) else {
                    return Err(fail_json(
                        json,
                        "ERR-DAEMON-MANIFEST-INVALID-001",
                        "missing --site-id value",
                    ));
                };
                site_id = Some(val.to_owned());
            }
            "--json" => {}
            other => {
                return Err(fail_json(
                    json,
                    "ERR-DAEMON-MANIFEST-INVALID-001",
                    unknown_option(other),
                ));
            }
        }
        idx += 1;
    }
    let Some(root) = root else {
        return Err(fail_json(
            json,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "--root is required",
        ));
    };
    Ok((root, site_id, json))
}

fn fail_json(json: bool, error_id: &str, message: &'static str) -> ExitCode {
    emit_failure(json, error_id, message, None);
    ExitCode::FAILURE
}

fn fail_daemon(json: bool, error: &DaemonError, message: &'static str) -> ExitCode {
    emit_failure(
        json,
        error.error_id(),
        failure_guidance(error, message),
        error.control_evidence_json().as_deref(),
    );
    ExitCode::FAILURE
}

fn failure_guidance(error: &DaemonError, fallback: &'static str) -> &'static str {
    use fss_object::effect_journal::EFFECT_JOURNAL_NAMESPACE_CHANGED;
    match error {
        DaemonError::ControlHistory(EFFECT_JOURNAL_NAMESPACE_CHANGED)
        | DaemonError::NotificationHistory(EFFECT_JOURNAL_NAMESPACE_CHANGED) => {
            "The effect journal physical namespace changed. Inspect the original stopped site and reconcile outstanding operations. Do not replay or resend from a copy."
        }
        _ => fallback,
    }
}

// Keep untrusted paths, routes, and manifest details out of both renderers.
// A failure can still carry a verified shutdown or an indeterminate effect.
fn emit_failure(json: bool, error_id: &str, message: &str, evidence: Option<&str>) {
    if json {
        println!("{}", refusal_json(error_id, message, evidence));
    } else {
        eprintln!("{error_id}: {message}");
        if let Some(value) = evidence {
            eprintln!("{value}");
        }
    }
}

fn refusal_json(error_id: &str, message: &str, evidence: Option<&str>) -> String {
    let extra = evidence.map_or_else(String::new, |value| {
        format!(",\"control_evidence\":{value}")
    });
    format!(
        "{{\"schema\":\"fss.daemon_error.v1\",\"error_id\":\"{}\",\"reason\":\"{}\"{extra}}}",
        escape_json(error_id),
        escape_json(message),
    )
}

const fn help_text() -> &'static str {
    "fss-daemon — Always-on Asupersync-owned multi-camera supervisor\n\nUSAGE:\n  fss-daemon run --manifest <site.json> [--root <deploy>] [--vault-dir <dir> --passphrase-file <0600-file>] [--once-ticks <N>] [--tick-ms <N>] [--sensor-health conservative-v1|conservative-optical-v1] [--motion-sampling keyframe-v1|continuous-v1] [--sentinel-frames <1..1000000>] [--json]\n  fss-daemon status --root <deploy> [--site-id <id>] [--json]\n  fss-daemon camera-health <camera-id> --root <deploy> [--site-id <id>] [--json]\n  fss-daemon retention-forecast <camera-id> --root <deploy> [--site-id <id>] [--json]\n  fss-daemon stop --root <deploy> [--site-id <id>] [--json]\n  fss-daemon control-history --root <deploy> --site-id <id> [--json]  (daemon stopped)\n  fss-daemon notification-outbox --root <deploy> --site-id <id> [--max-entries <1..256>] [--json]  (daemon stopped; review only)\n  fss-daemon notification-outbox --root <deploy> --site-id <id> --history <all|gaps-and-holds> [--max-entries <1..256>] [--json]\n    [--after-record <N> --head-sequence <N> --head-root <sha256:digest>]  (daemon stopped, site-wide history)\n  fss-daemon notification-outbox --root <deploy> --site-id <id> --history-event-id <id> [--max-entries <1..256>] [--json]\n    [--after-record <N> --head-sequence <N> --head-root <sha256:digest>]  (daemon stopped, retained revisions only)\n  fss-daemon notification-outbox --live [--admissions [--filter <attention|unknown|gaps-and-holds>]] --root <deploy> [--site-id <id>] [--max-entries <1..256>] [--json]\n    [--after-event-id <id> --head-sequence <N> --head-root <sha256:digest>]  (same retained inventory; review only)\n  fss-daemon event-holds preview --manifest <site.json> [--root <deploy>] --event-id <id> [--json]  (daemon stopped)\n  fss-daemon event-holds release --manifest <site.json> [--root <deploy>] --event-id <id> --approve <sha256:digest> [--json]\n  fss-daemon alert preview --manifest <site.json> [--root <deploy>] --event-id <id> --target-id <id> --url <https-url> --secret-id <id> --pin-spki <sha256:digest> [--timeout-ms <1..30000>] [--json]  (daemon stopped)\n  fss-daemon alert dispatch <same route options> --approve <sha256:digest> --vault-dir <vault> --passphrase-file <0600-file> [--json]\n  fss-daemon alert outbox-preview --manifest <site.json> [--root <deploy>] --target-id <id> --url <https-url> --secret-id <id> --pin-spki <sha256:digest> [--timeout-ms <1..30000>] [--max-entries <1..16>] [--json]  (daemon stopped)\n    [--after-event-id <id> --head-sequence <N> --head-root <sha256:digest>]  (fixed bounded page)\n  fss-daemon alert outbox-dispatch <same route and page options> --approve <sha256:digest> --vault-dir <vault> --passphrase-file <0600-file> [--json]\n  fss-daemon alert status --manifest <site.json> [--root <deploy>] --operation-id <op-id> [--json]\n  fss-daemon alert cancel-preview --manifest <site.json> [--root <deploy>] --operation-id <op-id> [--json]  (unsent Prepared only)\n  fss-daemon alert cancel <same operation options> --approve <sha256:digest> [--json]\n  fss-daemon alert reconcile-preview --manifest <site.json> [--root <deploy>] --operation-id <op-id> --outcome <delivered|not_delivered|acknowledged> --evidence-digest <sha256:digest> --statement-file <0600-file> [--json]\n  fss-daemon alert reconcile <same attestation options> --approve <sha256:digest> [--json]\n  fss-daemon calibration-basis --manifest <site.json> [--motion-sampling keyframe-v1|continuous-v1] [--sentinel-frames <1..1000000>] [--json]\n  fss-daemon version\n  fss-daemon help"
}

#[cfg(test)]
mod sampling_cli_tests {
    use super::*;

    #[test]
    fn copied_histories_keep_the_public_reason_without_echoing_private_storage_details() {
        use fss_object::effect_journal::EFFECT_JOURNAL_NAMESPACE_CHANGED;
        use fss_runtime::effect_journal::EffectPersistenceError;
        let fallback = "Inspect the stopped site.";
        for wrap in [
            DaemonError::ControlHistory,
            DaemonError::NotificationHistory,
        ] {
            let copied = wrap(EFFECT_JOURNAL_NAMESPACE_CHANGED);
            assert_eq!(copied.error_id(), "ERR-OP-RECONCILIATION-REQUIRED-001");
            let reason = failure_guidance(&copied, fallback);
            assert!(reason.contains("effect journal physical namespace changed"));
            assert!(reason.contains("Do not replay or resend"));
            for other in [
                EffectPersistenceError::Storage("/private/site".into()),
                EffectPersistenceError::InvalidHistory(
                    "effect journal physical namespace changed /private/site",
                ),
                EffectPersistenceError::PinMismatch,
            ] {
                assert_eq!(failure_guidance(&wrap(other), fallback), fallback);
            }
        }
    }

    #[test]
    fn indeterminate_operation_survives_private_io_refusal()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_core::json_input::{Value, parse};
        let err = DaemonError::ControlExecutionIndeterminate {
            operation_id: fss_core::OperationId::parse("op:pending")?,
            cause: Box::new(DaemonError::Io {
                operation: "write",
                detail: "/private/site".into(),
            }),
        };
        let raw = refusal_json(
            err.error_id(),
            "Reconcile before retrying.",
            err.control_evidence_json().as_deref(),
        );
        assert!(!raw.contains("/private"));
        let doc = parse(&raw)?;
        let fields = doc.object().ok_or("missing refusal")?;
        assert_eq!(
            fields.get("error_id").and_then(Value::text),
            Some("ERR-EFFECT-INDETERMINATE-001")
        );
        let expected =
            parse(r#"{"indeterminate_operation":"op:pending","cause_id":"ERR-DAEMON-IO-001"}"#)?;
        assert_eq!(fields.get("control_evidence"), Some(&expected));
        Ok(())
    }

    #[test]
    fn sampling_options_select_exact_recipe_and_refuse_invalid_values() {
        let mut config = fss_daemon::PerceptionConfig::default();
        assert_eq!(
            config.motion_sampling_policy,
            fss_daemon::MotionSamplingPolicy::KeyframeV1
        );
        assert!(set_perception_option(&mut config, "--motion-sampling", "continuous-v1").is_ok());
        assert_eq!(
            config.motion_sampling_policy,
            fss_daemon::MotionSamplingPolicy::ContinuousV1
        );
        assert!(set_perception_option(&mut config, "--sentinel-frames", "4").is_ok());
        assert_eq!(config.sentinel_interval_frames, 4);
        for value in ["", "0", "-1", "1000001", "18446744073709551616"] {
            assert!(set_perception_option(&mut config, "--sentinel-frames", value).is_err());
            assert_eq!(config.sentinel_interval_frames, 4);
        }
        assert!(set_perception_option(&mut config, "--motion-sampling", "continuous-v2").is_err());
        assert_eq!(
            config.motion_sampling_policy,
            fss_daemon::MotionSamplingPolicy::ContinuousV1
        );
    }
}

#[cfg(test)]
mod argv_secret_tests {
    use super::*;

    #[test]
    fn forbidden_secret_flags_rejected_even_with_help_and_inline_values_stripped() {
        let with_help = vec!["--help".to_owned(), "--secret=hunter2".to_owned()];
        assert!(has_forbidden_argv_secret_flag(&with_help));
        let with_short = vec!["version".to_owned(), "-p=hunter2".to_owned()];
        assert!(has_forbidden_argv_secret_flag(&with_short));
        let with_hmac = vec!["run".to_owned(), "--HMAC-KEY=abc".to_owned()];
        assert!(has_forbidden_argv_secret_flag(&with_hmac));
        for attached in ["-phunter2", "-Phunter2", "-smysecret", "-ttok", "-kkey"] {
            assert!(
                is_forbidden_argv_secret_flag(attached),
                "attached short flag {attached} must be rejected"
            );
        }
        for long_synonym in [
            "--passwd=x",
            "--pwd=x",
            "--secret_value=x",
            "--api_key=x",
            "--hmac_key=x",
            "--access-token=x",
            "--auth_token=x",
            "--refresh-token=x",
            "--private_key=x",
            "--signing-key=x",
            "--local_key=x",
            "--basic-auth=x",
        ] {
            assert!(
                is_forbidden_argv_secret_flag(long_synonym),
                "long secret flag {long_synonym} must be rejected"
            );
        }
        let safe = vec![
            "run".to_owned(),
            "--vault-dir".to_owned(),
            "/tmp/v".to_owned(),
            "--passphrase-file".to_owned(),
            "/tmp/p".to_owned(),
            "--secret-id".to_owned(),
            "secret:cam1".to_owned(),
            "-h".to_owned(),
            "-V".to_owned(),
        ];
        assert!(!has_forbidden_argv_secret_flag(&safe));
        assert_eq!(strip_inline_value("--unknown=secret123"), "--unknown");
        assert!(help_text().contains("--vault-dir <dir> --passphrase-file <0600-file>"));
    }

    #[test]
    fn double_dash_does_not_bypass_forbidden_secret_flag_scan() {
        // Supersedes the pass-5 `--` stop test: no fss-daemon subcommand implements `--`
        // end-of-options parsing, so `--` can be consumed as an option value (e.g. `--root --`).
        let consumed_as_option_value = vec![
            "status".to_owned(),
            "--root".to_owned(),
            "--".to_owned(),
            "-pCANARY_SECRET".to_owned(),
        ];
        assert!(has_forbidden_argv_secret_flag(&consumed_as_option_value));

        let with_help_after_marker = vec![
            "camera-health".to_owned(),
            "--".to_owned(),
            "--password=CANARY".to_owned(),
            "--help".to_owned(),
        ];
        assert!(has_forbidden_argv_secret_flag(&with_help_after_marker));

        let leading_marker = vec!["--".to_owned(), "--token=CANARY".to_owned()];
        assert!(has_forbidden_argv_secret_flag(&leading_marker));

        let before_marker = vec![
            "camera-health".to_owned(),
            "--secret=hunter2".to_owned(),
            "--".to_owned(),
            "cam1".to_owned(),
        ];
        assert!(has_forbidden_argv_secret_flag(&before_marker));

        let non_exact_marker = vec![
            "run".to_owned(),
            "--=value".to_owned(),
            "--secret=hunter2".to_owned(),
        ];
        assert!(has_forbidden_argv_secret_flag(&non_exact_marker));

        // Benign `--` without any forbidden secret flag remains allowed by the pre-scanner.
        let benign_double_dash = vec![
            "status".to_owned(),
            "--root".to_owned(),
            "--".to_owned(),
            "--json".to_owned(),
        ];
        assert!(!has_forbidden_argv_secret_flag(&benign_double_dash));

        // `strip_inline_value` never echoes attached short secret flag payloads.
        for (raw, expected) in [
            ("-pCANARY_SECRET", "-p[REDACTED]"),
            ("-PCANARY_SECRET", "-P[REDACTED]"),
            ("-sCANARY_SECRET", "-s[REDACTED]"),
            ("-tCANARY_SECRET", "-t[REDACTED]"),
            ("-kCANARY_SECRET", "-k[REDACTED]"),
            ("-pCANARY_SECRET=extra", "-p[REDACTED]"),
            ("-p=CANARY_SECRET", "-p"),
            ("-vkCANARY_SECRET", "[REDACTED]"),
            ("-xpCANARY_SECRET", "[REDACTED]"),
            ("-vxCANARY_SECRET", "[REDACTED]"),
            ("--rtsp://u:CANARY_SECRET@host/stream", "[REDACTED]"),
            ("--rtsp://u:CANARY_SECRET=pad@host/stream", "[REDACTED]"),
        ] {
            let stripped = strip_inline_value(raw);
            assert_eq!(stripped, expected, "strip_inline_value({raw})");
            assert!(!stripped.contains("CANARY_SECRET"), "{stripped}");
        }
        for bundled in ["-vkCANARY_SECRET", "-xpCANARY_SECRET"] {
            assert!(
                is_attached_short_secret_flag(bundled),
                "bundled short flag {bundled} must count as attached short secret flag"
            );
            assert!(
                is_forbidden_argv_secret_flag(bundled),
                "bundled short flag {bundled} must be rejected"
            );
        }
    }
}
