#![forbid(unsafe_code)]
//! `fss observer <key|probe|status|reset|audit-egress>` — operator CLI for managing scope-bound
//! [`fss_vault::AdapterFamily::SemanticObserver`] API keys (`ADR-0017`, `SSO-03`), running
//! fail-closed offline dry-run or synthetic geometric live capability probes (`SSO-06`), and
//! inspecting status, issuing fail-closed live session resets, and auditing bounded egress
//! accounting (`SSO-10`).
//!
//! Semantic plane: `"authority"`.
//!
//! # Security Invariants
//! - Delegates vault file reading (`O_NOFOLLOW | O_NONBLOCK`, `is_file()`, `(dev, ino)`,
//!   `(mode & 0o7177) == 0`, zeroizing read buffer), locking, initialization, and AEAD
//!   persistence directly to [`crate::vault_cmd`]; zero duplicated crypto or file-read code.
//! - Rejects inline secret CLI flags (`--api-key`, `--apikey`, `--key`, `--token`, `--secret`,
//!   `--password`, `--passphrase`, `-k`, `-t`, `-p`, `-s`, including `=` and attached short forms
//!   `-k...`) fail-closed BEFORE any filesystem or network I/O and with ZERO secret echo.
//! - Canonicalizes `--endpoint` / `--base-url` via [`fss_vault::canonicalize_observer_endpoint_scope`]
//!   and [`ObserverDnsPolicy::validate_endpoint`] before opening any key, PEM, or passphrase file,
//!   refusing credential query params, inline userinfo, fragments, non-loopback plaintext
//!   `http://`/`ws://`, unpinned off-loopback LAN TLS targets, and scopes exceeding `256` bytes.
//! - `fss observer probe` runs offline dry-run by default (zero network packets); `--allow-live-probe`
//!   sends ONLY synthetic text or `build_synthetic_probe_frame_280x280()` (never a live camera
//!   frame) and immediately wipes/revokes its short-lived [`SystemOneBearerLease`].
//! - Bounds observer API key files to [`MAX_OBSERVER_SECRET_BYTES`] (`4096` bytes, strictly
//!   within [`fss_vault::MAX_SECRET_BYTES`]) and `--ca-pem` bundles to `256 KiB`.
//! - Never prints raw secret bytes, passphrase bytes, proxy env values, or raw un-canonicalized
//!   endpoint queries to stdout, stderr, or JSON responses.

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fss_core::json_input;
use fss_core::semantic_observer::{
    ERR_NET_STALE_GENERATION_001, MAX_OBSERVER_LINEAGE_FIELD_BYTES, ObserverExecutionTier,
    ObserverLineage, ObserverResetReason, RateCard, is_unpinned_model_alias,
};
use fss_core::{ContentDigest, DigestAlgorithm, PrincipalId, TimestampNs};
use fss_daemon::control::DaemonRuntimeDescriptor;
use fss_daemon::observer_manifest::{
    ObserverSiteConfig, check_manifest_file_permissions, parse_observer_site_config_from_object,
};
use fss_daemon::observer_supervisor::{
    PersistedObserverBudget, load_offline_observer_budget, load_offline_observer_egress_audit,
};
use fss_daemon::{DaemonError, ERR_DAEMON_IO_001};
use fss_ipc::{
    CAP_AGENT_CAMERA_CONTROL, DAEMON_SOCKET_NAME, ERR_DAEMON_OFFLINE_001, ERR_IPC_WIRE_CORRUPT_001,
    IpcClient, IpcClientConfig, IpcError, MAX_IPC_OBSERVER_AUDIT_RECORDS, MAX_IPC_OBSERVER_CAMERAS,
    ObserverCameraStatusSnapshot, ObserverEgressAuditRecord, ObserverStatusSnapshot, RUN_DIR_NAME,
    validate_reset_request,
};
#[cfg(unix)]
use fss_reference::notify::x509::MAX_PEM_BUNDLE_BYTES;
use fss_reference::notify::x509::{ERR_NOTIFY_TLS_CERT_001, TlsTrustPolicy};
use fss_reference::observer_net::dns::{
    DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS, MAX_OBSERVER_CONNECT_TIMEOUT_MS, ObserverDnsPolicy,
    ValidatedObserverEndpoint, detect_ignored_proxy_env_present,
};
use fss_reference::observer_net::http_pool::{
    DEFAULT_HTTP_IO_TIMEOUT_MS, ERR_OBSERVER_AUTH_001, ERR_OBSERVER_CAPABILITY_001,
    ERR_OBSERVER_CREDITS_001, ERR_OBSERVER_UPSTREAM_AUTH_001, HttpPoolConfig,
    MAX_HTTP_IO_TIMEOUT_MS,
};
use fss_reference::observer_net::systemone::{
    DEFAULT_LAN_COLD_START_TIMEOUT_MS, RespanPrivacyOptOut, SYSTEMONE_LAN_DRIVER_ID,
    SYSTEMONE_RESPAN_DRIVER_ID, SystemOneAuthMode, SystemOneBearerLease, SystemOneConfig,
    SystemOneObserver, SystemOneProbeReport, SystemOneReasoningMode,
};
use fss_reference::observer_net::{
    ERR_OBSERVER_EGRESS_DENIED_001, ObserverTransportError, ProviderCapabilities,
};
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, ERR_SECRET_INVALID_INPUT_001,
    ERR_SECRET_NOT_FOUND_001, ERR_SECRET_PERMISSION_DENIED_001, ERR_SECRET_REVOKED_001,
    ERR_SECRET_STORAGE_IO_001, MAX_SECRET_BYTES, MAX_SECRET_LEASE_TTL_NS, SecretAccessCx,
    SecretHandle, SecretId, SecretScope, SecretStore, VAULT_FILENAME, VaultBackendPolicy,
    canonicalize_observer_endpoint_scope,
};

use crate::agent_json::{array, object, optional_string, string, strings};
use crate::error::{
    ERR_CLI_DUPLICATE_OPTION, ERR_CLI_MALFORMED_VALUE, ERR_CLI_MISSING_VALUE,
    ERR_CLI_READ_CANCELLED, ERR_CLI_UNEXPECTED_POSITIONAL, ERR_CLI_UNKNOWN_COMMAND,
    ERR_CLI_UNKNOWN_OPTION, ExitIdentity,
};
use crate::query_cmd::ops_targets::CAP_OBSERVE_STATUS;
use crate::redact::{redact_argument, redact_value_or_digest};
use crate::token::ArgToken;
use crate::vault_cmd::{
    VaultOpError, VaultRevokeRequest, VaultWriteRequest, build_secret_cx, current_timestamp_ns,
    read_secret_file_0600_checked, render_handle_json, revoke_secret, store_or_rotate_secret,
};

/// Canonical JSON response schema for `fss observer key <import|rotate|revoke>`.
pub const OBSERVER_KEY_CLI_RESPONSE_SCHEMA: &str = "fss.observer_key_response.v1";

/// Canonical JSON error schema for `fss observer key <import|rotate|revoke>`.
pub const OBSERVER_KEY_CLI_ERROR_SCHEMA: &str = "fss.observer_key_error.v1";

/// Canonical JSON response schema for `fss observer probe`.
pub const OBSERVER_PROBE_CLI_RESPONSE_SCHEMA: &str = "fss.observer_probe_response.v1";

/// Canonical JSON error schema for `fss observer probe`.
pub const OBSERVER_PROBE_CLI_ERROR_SCHEMA: &str = "fss.observer_probe_error.v1";

/// Canonical JSON response schema for `fss observer status`.
pub const OBSERVER_STATUS_CLI_RESPONSE_SCHEMA: &str = "fss.observer_status_response.v1";

/// Canonical JSON error schema for `fss observer status`.
pub const OBSERVER_STATUS_CLI_ERROR_SCHEMA: &str = "fss.observer_status_error.v1";

/// Canonical JSON response schema for `fss observer reset`.
pub const OBSERVER_RESET_CLI_RESPONSE_SCHEMA: &str = "fss.observer_reset_response.v1";

/// Canonical JSON error schema for `fss observer reset`.
pub const OBSERVER_RESET_CLI_ERROR_SCHEMA: &str = "fss.observer_reset_error.v1";

/// Canonical JSON response schema for `fss observer audit-egress`.
pub const OBSERVER_AUDIT_EGRESS_CLI_RESPONSE_SCHEMA: &str = "fss.observer_audit_egress_response.v1";

/// Canonical JSON error schema for `fss observer audit-egress`.
pub const OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA: &str = "fss.observer_audit_egress_error.v1";

const DEFAULT_AUDIT_WINDOW: &str = "24h";
const NS_PER_SECOND_U64: u64 = 1_000_000_000;
const SECONDS_PER_MINUTE_U64: u64 = 60;
const SECONDS_PER_HOUR_U64: u64 = 3_600;
const SECONDS_PER_DAY_U64: u64 = 86_400;
const MAX_AUDIT_WINDOW_DAYS: u64 = 365;
const MAX_AUDIT_WINDOW_NS: u64 = MAX_AUDIT_WINDOW_DAYS * SECONDS_PER_DAY_U64 * NS_PER_SECOND_U64;
const BYTES_PER_MIB_U128: u128 = 1_048_576;
const MAX_OFFLINE_SITE_MANIFEST_BYTES: u64 = 1024 * 1024;
const OBSERVER_IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_OBSERVER_PRINCIPAL: &str = "principal:local-operator";
const OFFLINE_STATE_NOTICE: &str = "daemon is not running; displaying persisted offline state";

/// Inclusive lower bound in milliseconds accepted for `fss observer probe --timeout-ms`.
pub const MIN_OBSERVER_PROBE_TIMEOUT_MS: u64 = 1;

/// Inclusive upper bound in milliseconds accepted for `fss observer probe --timeout-ms` (`120 s`).
pub const MAX_OBSERVER_PROBE_TIMEOUT_MS: u64 = MAX_HTTP_IO_TIMEOUT_MS;

/// Maximum permitted decoded byte length for a semantic observer API key (`4 KiB`).
pub const MAX_OBSERVER_SECRET_BYTES: usize = 4 * 1024;

/// Maximum permitted ASCII byte length for `--provider <id>`.
pub const MAX_OBSERVER_PROVIDER_ID_LEN: usize = 64;

/// Canonical normalized (`-` and `.` mapped to `_`, ASCII lowercase, all leading `-` bytes
/// stripped when prefixed with `--`) inline long secret flags forbidden on `fss observer` CLI argv.
/// Matched strictly by exact equality before `'='` so file-path and identifier options (such as
/// `--secret-file`, `--secret-id`, `--passphrase-file`, `--vault-passphrase-file`, and
/// `--pin-spki`) remain accepted.
const FORBIDDEN_LONG_SECRET_FLAGS: &[&str] = &[
    "api_key",
    "apikey",
    "x_api_key",
    "x_goog_api_key",
    "respan_api_key",
    "openai_api_key",
    "anthropic_api_key",
    "key",
    "token",
    "access_token",
    "refresh_token",
    "bearer_token",
    "auth_token",
    "secret",
    "secret_key",
    "secret_value",
    "plaintext_secret",
    "client_secret",
    "private_key",
    "signing_key",
    "local_key",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "pass",
    "bearer",
    "auth",
    "basic_auth",
    "authorization",
    "credential",
    "credentials",
    "hmac_key",
    "value",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyAction {
    Import,
    Rotate,
    Revoke,
}

impl KeyAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Rotate => "rotate",
            Self::Revoke => "revoke",
        }
    }

    const fn status_str(self) -> &'static str {
        match self {
            Self::Import => "stored",
            Self::Rotate => "rotated",
            Self::Revoke => "revoked",
        }
    }

    const fn op_id(self) -> &'static str {
        match self {
            Self::Import => "op:observer:key:import",
            Self::Rotate => "op:observer:key:rotate",
            Self::Revoke => "op:observer:key:revoke",
        }
    }
}

struct ObserverKeyOpts {
    root: PathBuf,
    provider: String,
    endpoint: String,
    secret_file: Option<PathBuf>,
    passphrase_file: PathBuf,
    secret_id: Option<String>,
    principal: String,
    json: bool,
}

struct ObserverProbeOpts {
    root: PathBuf,
    provider: String,
    base_url: Option<String>,
    model: Option<String>,
    secret_id: Option<String>,
    passphrase_file: Option<PathBuf>,
    ca_pem: Option<PathBuf>,
    pin_spki: Option<String>,
    timeout_ms: Option<u64>,
    principal: String,
    allow_live_probe: bool,
    allow_unpinned_lab_alias: bool,
    allow_insecure_loopback_sidecar: bool,
    lan_no_auth: bool,
    json: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProbeDriverKind {
    SystemOneRespan,
    SystemOneLan,
    NonSystemOneCloud,
}

struct ProviderPreset {
    tier: ObserverExecutionTier,
    is_respan_gateway: bool,
    driver_kind: ProbeDriverKind,
    driver_id: &'static str,
    default_base_url: Option<&'static str>,
    default_model: &'static str,
    model_family: &'static str,
    backbone_family: &'static str,
    training_lineage: &'static str,
    license_id: &'static str,
    default_capabilities: ProviderCapabilities,
    use_assets_mode: bool,
    is_custom: bool,
}

const KEY_VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--provider",
    "--endpoint",
    "--secret-file",
    "--passphrase-file",
    "--vault-passphrase-file",
    "--secret-id",
    "--principal",
];

const KEY_REVOKE_VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--provider",
    "--endpoint",
    "--passphrase-file",
    "--vault-passphrase-file",
    "--secret-id",
    "--principal",
];

const PROBE_VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--provider",
    "--base-url",
    "--model",
    "--secret-id",
    "--passphrase-file",
    "--vault-passphrase-file",
    "--ca-pem",
    "--pin-spki",
    "--timeout-ms",
    "--principal",
];

const STATUS_VALUE_TAKING_FLAGS: &[&str] = &["--root", "--socket"];

const RESET_VALUE_TAKING_FLAGS: &[&str] = &["--root", "--camera", "--reason", "--socket"];

const AUDIT_EGRESS_VALUE_TAKING_FLAGS: &[&str] = &["--root", "--last", "--socket"];

#[cfg(all(test, unix))]
const VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--provider",
    "--endpoint",
    "--base-url",
    "--model",
    "--secret-file",
    "--passphrase-file",
    "--vault-passphrase-file",
    "--secret-id",
    "--principal",
    "--ca-pem",
    "--pin-spki",
    "--timeout-ms",
];

fn value_taking_flags_for_verb(verb: &str, args: &[ArgToken]) -> &'static [&'static str] {
    match verb {
        "key" => {
            if args.first().map(ArgToken::as_str) == Some("revoke") {
                KEY_REVOKE_VALUE_TAKING_FLAGS
            } else {
                KEY_VALUE_TAKING_FLAGS
            }
        }
        "probe" => PROBE_VALUE_TAKING_FLAGS,
        "status" => STATUS_VALUE_TAKING_FLAGS,
        "reset" => RESET_VALUE_TAKING_FLAGS,
        "audit-egress" => AUDIT_EGRESS_VALUE_TAKING_FLAGS,
        _ => &[],
    }
}

fn contains_standalone_flag(
    args: &[ArgToken],
    value_taking_flags: &[&str],
    predicate: fn(&str) -> bool,
) -> bool {
    let mut i = 0_usize;
    while i < args.len() {
        let s = args[i].as_str();
        if value_taking_flags.contains(&s) {
            i = i.saturating_add(2);
            continue;
        }
        if predicate(s) {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` when `args` contains a standalone `--json` flag for observer `verb` (`"key"` or
/// `"probe"`), rather than `--json` consumed as the value of an option accepted by that verb
/// (excluding `--secret-file` when the `key` sub-action is `"revoke"`).
pub(crate) fn has_standalone_json_for_verb(verb: &str, args: &[ArgToken]) -> bool {
    let flags = value_taking_flags_for_verb(verb, args);
    contains_standalone_flag(args, flags, |s| s == "--json")
}

/// Returns `true` when `args` contains a standalone `--help` or `-h` flag for observer `verb`
/// (`"key"` or `"probe"`), rather than a value consumed by an option accepted by that verb
/// (excluding `--secret-file` when the `key` sub-action is `"revoke"`).
pub(crate) fn has_standalone_help_for_verb(verb: &str, args: &[ArgToken]) -> bool {
    let flags = value_taking_flags_for_verb(verb, args);
    contains_standalone_flag(args, flags, |s| matches!(s, "--help" | "-h"))
}

#[cfg(all(test, unix))]
pub(crate) fn has_standalone_json(args: &[ArgToken]) -> bool {
    contains_standalone_flag(args, VALUE_TAKING_FLAGS, |s| s == "--json")
}

/// Executes an in-process `fss observer <verb>` command (`key <import|rotate|revoke>`, `probe`,
/// `status`, `reset`, or `audit-egress`).
#[must_use]
pub fn execute_observer_command(
    verb: &str,
    args: &[ArgToken],
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    let json = has_standalone_json_for_verb(verb, args);
    let err_schema = err_schema_for_verb(verb);
    if control.is_cancelled() {
        return err_out_with_schema(
            json,
            err_schema,
            ERR_CLI_READ_CANCELLED,
            "observer operation cancelled before dispatch",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }

    // Refuse inline secret flags fail-closed BEFORE action dispatch or any filesystem/network I/O,
    // with ZERO echo of any argument value.
    if contains_forbidden_argv_secret_flag_for_verb(verb, args) {
        return err_out_with_schema(
            json,
            err_schema,
            ERR_SECRET_INVALID_INPUT_001,
            "inline secrets and passphrases are forbidden on CLI argv; use owner-only mode-0600 --secret-file and --passphrase-file (or --vault-passphrase-file)",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    match verb {
        "help" | "--help" | "-h" => (observer_help_text().to_owned(), ExitIdentity::SUCCESS),
        "key" => execute_observer_key(args, json),
        "probe" => execute_observer_probe(args, json, control),
        "status" => execute_observer_status(args, json),
        "reset" => execute_observer_reset(args, json),
        "audit-egress" => execute_observer_audit_egress(args, json),
        other => err_out(
            json,
            ERR_CLI_UNKNOWN_COMMAND,
            &format!(
                "unknown observer verb `{}` (expected `key`, `probe`, `status`, `reset`, or `audit-egress`)",
                redact_value_or_digest(other)
            ),
            ExitIdentity::UNKNOWN_COMMAND,
        ),
    }
}

fn matches_normalized_long_flag(flag_name: &str, canonical_snake: &str) -> bool {
    flag_name.len() == canonical_snake.len()
        && flag_name
            .bytes()
            .zip(canonical_snake.bytes())
            .all(|(a, b)| {
                let normalized = match a.to_ascii_lowercase() {
                    b'-' | b'.' => b'_',
                    other => other,
                };
                normalized == b
            })
}

fn redact_unknown_option(option: &str) -> String {
    if !option.starts_with("--") {
        let prefix = option.split_once('=').map_or(option, |(k, _)| k);
        if prefix.len() > 2 {
            return "[redacted]".to_owned();
        }
        return redact_value_or_digest(option);
    }
    redact_argument(option)
}

fn is_forbidden_long_secret_flag_token(s: &str) -> bool {
    if !s.starts_with("--") {
        return false;
    }
    let long_rest = s.trim_start_matches('-');
    let flag_name = long_rest.split_once('=').map_or(long_rest, |(k, _)| k);
    FORBIDDEN_LONG_SECRET_FLAGS
        .iter()
        .any(|forbidden| matches_normalized_long_flag(flag_name, forbidden))
}

fn is_forbidden_secret_flag_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    // Catch standalone (`-k`), equals (`-k=...`), bundled (`-vk...`), and attached (`-kSECRET`)
    // single-dash short forms containing `k`, `t`, `p`, or `s` (ASCII case-insensitive) before
    // any `'='` delimiter.
    if bytes.len() >= 2 && bytes[0] == b'-' && bytes[1] != b'-' {
        let prefix = s.split_once('=').map_or(s, |(k, _)| k);
        if prefix.as_bytes()[1..]
            .iter()
            .any(|b| matches!(b.to_ascii_lowercase(), b'k' | b't' | b'p' | b's'))
        {
            return true;
        }
    }
    is_forbidden_long_secret_flag_token(s)
}

fn contains_inline_uri_credentials(raw: &str) -> bool {
    let mut rest = raw;
    while let Some(pos) = rest.find("://") {
        let prefix = &rest[..pos];
        let has_scheme = prefix
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            .last()
            .is_some_and(|b| b.is_ascii_alphabetic());
        let after = &rest[pos + 3..];
        if has_scheme {
            let authority = after
                .split(['/', '\\', '?', '#', ' ', '\t', '\r', '\n'])
                .next()
                .unwrap_or("");
            if authority.contains('@') {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// Returns `true` when `args` contains any forbidden inline short (including bundled/attached such
/// as `-vkSECRET`), normalized long secret CLI flag, or inline URI credentials.
pub(crate) fn contains_forbidden_argv_secret_flag(args: &[ArgToken]) -> bool {
    args.iter().any(|tok| {
        let s = tok.as_str();
        is_forbidden_secret_flag_token(s) || contains_inline_uri_credentials(s)
    })
}

/// Returns `true` when `args` for observer `verb` (`"key"`, `"probe"`, `"status"`, `"reset"`, or
/// `"audit-egress"`) contains any forbidden inline short (including bundled/attached such as
/// `-vkSECRET`) or normalized long secret CLI flag, or (for ops verbs `status`, `reset`, and
/// `audit-egress`) inline URI credentials in either flag/positional or option-value position. When
/// a token immediately follows a value-taking flag accepted by `verb`, only forbidden normalized
/// long flags (`--...` / `---...`, with or without `=VAL`) — plus inline URI credentials on ops
/// verbs — are rejected so legitimate single-dash values such as `--root -tmp`,
/// `--model -span-02`, or `--secret-file -key.pem` do not trigger false positives.
pub(crate) fn contains_forbidden_argv_secret_flag_for_verb(verb: &str, args: &[ArgToken]) -> bool {
    let value_taking_flags = value_taking_flags_for_verb(verb, args);
    let check_inline_uri_creds = matches!(verb, "status" | "reset" | "audit-egress");
    let mut i = 0_usize;
    while i < args.len() {
        let s = args[i].as_str();
        if is_forbidden_secret_flag_token(s)
            || (check_inline_uri_creds && contains_inline_uri_credentials(s))
        {
            return true;
        }
        if value_taking_flags.contains(&s) {
            if args.get(i.saturating_add(1)).is_some_and(|next| {
                let next_s = next.as_str();
                is_forbidden_long_secret_flag_token(next_s)
                    || (check_inline_uri_creds && contains_inline_uri_credentials(next_s))
            }) {
                return true;
            }
            i = i.saturating_add(2);
            continue;
        }
        i += 1;
    }
    false
}

fn execute_observer_key(args: &[ArgToken], json: bool) -> (String, ExitIdentity) {
    let Some(first) = args.first() else {
        return err_out(
            json,
            ERR_CLI_MISSING_VALUE,
            "missing action for `fss observer key` (expected `import`, `rotate`, or `revoke`)",
            ExitIdentity::MISSING_VALUE,
        );
    };

    let action = match first.as_str() {
        "help" | "--help" | "-h" => {
            return (observer_key_help_text().to_owned(), ExitIdentity::SUCCESS);
        }
        "import" => KeyAction::Import,
        "rotate" => KeyAction::Rotate,
        "revoke" => KeyAction::Revoke,
        other if other.starts_with('-') => {
            return err_out(
                json,
                ERR_CLI_UNKNOWN_OPTION,
                &format!(
                    "unknown option `{}` for `fss observer key` (expected `import`, `rotate`, or `revoke`)",
                    redact_unknown_option(other)
                ),
                ExitIdentity::UNKNOWN_OPTION,
            );
        }
        other => {
            return err_out(
                json,
                ERR_CLI_UNKNOWN_COMMAND,
                &format!(
                    "unknown observer key action `{}` (expected `import`, `rotate`, or `revoke`)",
                    redact_value_or_digest(other)
                ),
                ExitIdentity::UNKNOWN_COMMAND,
            );
        }
    };

    let tail = &args[1..];
    if has_standalone_help_for_verb("key", args) {
        return (observer_key_help_text().to_owned(), ExitIdentity::SUCCESS);
    }

    let opts = match parse_key_opts(action, tail, json) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };

    if let Err(reason) = validate_provider_id(&opts.provider) {
        return err_out(
            opts.json,
            ERR_SECRET_INVALID_INPUT_001,
            &reason,
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let canonical_endpoint = match canonicalize_observer_endpoint_scope(&opts.endpoint) {
        Ok(ep) => ep,
        Err(err) => {
            return err_out(
                opts.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    let raw_secret_id = opts
        .secret_id
        .unwrap_or_else(|| format!("secret:observer:{}", opts.provider));
    let secret_id = match SecretId::parse(raw_secret_id) {
        Ok(id) => id,
        Err(err) => {
            return err_out(
                opts.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    let target_id = format!("observer:{}", opts.provider);
    let scope = match SecretScope::new(
        AdapterFamily::SemanticObserver,
        target_id,
        canonical_endpoint,
    ) {
        Ok(scope) => scope,
        Err(err) => {
            return err_out(
                opts.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    if let Err(err) = validate_deployment_root(&opts.root) {
        return vault_err_out(opts.json, err);
    }

    let passphrase =
        match read_secret_file_0600_checked(&opts.passphrase_file, false, MAX_SECRET_BYTES) {
            Ok(bytes) => bytes,
            Err(err) => return vault_err_out(opts.json, err),
        };

    let vault_dir = opts.root.join("vault");
    match action {
        KeyAction::Import | KeyAction::Rotate => {
            let Some(secret_path) = opts.secret_file.as_deref() else {
                return err_out(
                    opts.json,
                    ERR_CLI_MISSING_VALUE,
                    &format!(
                        "`fss observer key {}` requires `--secret-file <0600-file>`",
                        action.as_str()
                    ),
                    ExitIdentity::MISSING_VALUE,
                );
            };
            let secret_bytes = match read_secret_file_0600_checked(
                secret_path,
                false,
                MAX_OBSERVER_SECRET_BYTES,
            ) {
                Ok(bytes) => bytes,
                Err(err) => return vault_err_out(opts.json, err),
            };
            match store_or_rotate_secret(VaultWriteRequest {
                vault_dir: &vault_dir,
                passphrase: &passphrase,
                secret_id: &secret_id,
                scope,
                secret_bytes,
                rotate: action == KeyAction::Rotate,
                auto_init: action == KeyAction::Import,
                principal: &opts.principal,
                op_id: action.op_id(),
            }) {
                Ok((handle, vault_initialized)) => (
                    render_success(
                        opts.json,
                        action,
                        &opts.provider,
                        &handle,
                        vault_initialized,
                    ),
                    ExitIdentity::SUCCESS,
                ),
                Err(err) => vault_err_out(opts.json, err),
            }
        }
        KeyAction::Revoke => match revoke_secret(VaultRevokeRequest {
            vault_dir: &vault_dir,
            passphrase: &passphrase,
            secret_id: &secret_id,
            scope,
            principal: &opts.principal,
            op_id: action.op_id(),
            caps: &[CAP_SECRET_ROTATE_001],
        }) {
            Ok(handle) => (
                render_success(opts.json, action, &opts.provider, &handle, false),
                ExitIdentity::SUCCESS,
            ),
            Err(err) => vault_err_out(opts.json, err),
        },
    }
}

fn parse_key_opts(
    action: KeyAction,
    tokens: &[ArgToken],
    json: bool,
) -> Result<ObserverKeyOpts, (String, ExitIdentity)> {
    let label = format!("fss observer key {}", action.as_str());
    let mut root: Option<PathBuf> = None;
    let mut provider: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut secret_file: Option<PathBuf> = None;
    let mut passphrase_file: Option<(PathBuf, &'static str)> = None;
    let mut secret_id: Option<String> = None;
    let mut principal: Option<String> = None;
    let mut seen_json = false;

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if !raw.starts_with('-') {
            return Err(err_out(
                json,
                ERR_CLI_UNEXPECTED_POSITIONAL,
                &format!(
                    "unexpected positional argument `{}` for `{label}`",
                    redact_value_or_digest(raw)
                ),
                ExitIdentity::UNEXPECTED_POSITIONAL,
            ));
        }
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                if v.is_empty() {
                    return Err(err_out(
                        json,
                        ERR_SECRET_INVALID_INPUT_001,
                        &format!("empty value for `{name}` in `{label}`"),
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = tokens.get(*idx) else {
                return Err(err_out(
                    json,
                    ERR_CLI_MISSING_VALUE,
                    &format!("missing value for `{name}` in `{label}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            if tok.as_str().is_empty() {
                return Err(err_out(
                    json,
                    ERR_SECRET_INVALID_INPUT_001,
                    &format!("empty value for `{name}` in `{label}`"),
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
            Ok(tok.as_str().to_owned())
        };

        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(duplicate_opt_err(json, "--root", &label));
                }
                root = Some(PathBuf::from(next_val(&mut i, "--root")?));
            }
            "--provider" => {
                if provider.is_some() {
                    return Err(duplicate_opt_err(json, "--provider", &label));
                }
                provider = Some(next_val(&mut i, "--provider")?);
            }
            "--endpoint" => {
                if endpoint.is_some() {
                    return Err(duplicate_opt_err(json, "--endpoint", &label));
                }
                endpoint = Some(next_val(&mut i, "--endpoint")?);
            }
            "--secret-file" => {
                if action == KeyAction::Revoke {
                    return Err(err_out(
                        json,
                        ERR_CLI_UNKNOWN_OPTION,
                        "`--secret-file` is not accepted for `fss observer key revoke`",
                        ExitIdentity::UNKNOWN_OPTION,
                    ));
                }
                if secret_file.is_some() {
                    return Err(duplicate_opt_err(json, "--secret-file", &label));
                }
                secret_file = Some(PathBuf::from(next_val(&mut i, "--secret-file")?));
            }
            "--passphrase-file" => {
                if let Some((_, prev_flag)) = &passphrase_file {
                    return Err(passphrase_conflict_err(
                        json,
                        prev_flag,
                        "--passphrase-file",
                        &label,
                    ));
                }
                passphrase_file = Some((
                    PathBuf::from(next_val(&mut i, "--passphrase-file")?),
                    "--passphrase-file",
                ));
            }
            "--vault-passphrase-file" => {
                if let Some((_, prev_flag)) = &passphrase_file {
                    return Err(passphrase_conflict_err(
                        json,
                        prev_flag,
                        "--vault-passphrase-file",
                        &label,
                    ));
                }
                passphrase_file = Some((
                    PathBuf::from(next_val(&mut i, "--vault-passphrase-file")?),
                    "--vault-passphrase-file",
                ));
            }
            "--secret-id" => {
                if secret_id.is_some() {
                    return Err(duplicate_opt_err(json, "--secret-id", &label));
                }
                secret_id = Some(next_val(&mut i, "--secret-id")?);
            }
            "--principal" => {
                if principal.is_some() {
                    return Err(duplicate_opt_err(json, "--principal", &label));
                }
                principal = Some(next_val(&mut i, "--principal")?);
            }
            "--json" => {
                if inline.is_some() {
                    return Err(err_out(
                        json,
                        ERR_CLI_MALFORMED_VALUE,
                        "`--json` does not accept a value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_json {
                    return Err(duplicate_opt_err(json, "--json", &label));
                }
                seen_json = true;
            }
            other => {
                return Err(err_out(
                    json,
                    ERR_CLI_UNKNOWN_OPTION,
                    &format!(
                        "unknown option `{}` for `{label}`",
                        redact_unknown_option(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(root) = root else {
        return Err(missing_opt_err(json, "--root <dir>", &label));
    };
    let Some(provider) = provider else {
        return Err(missing_opt_err(json, "--provider <id>", &label));
    };
    let Some(endpoint) = endpoint else {
        return Err(missing_opt_err(json, "--endpoint <url>", &label));
    };
    if matches!(action, KeyAction::Import | KeyAction::Rotate) && secret_file.is_none() {
        return Err(missing_opt_err(json, "--secret-file <0600-file>", &label));
    }
    let Some((passphrase_file, _)) = passphrase_file else {
        return Err(missing_opt_err(
            json,
            "--passphrase-file <0600-file> (or --vault-passphrase-file <0600-file>)",
            &label,
        ));
    };

    Ok(ObserverKeyOpts {
        root,
        provider,
        endpoint,
        secret_file,
        passphrase_file,
        secret_id,
        principal: principal.unwrap_or_else(|| "principal:local-operator".to_owned()),
        json: seen_json,
    })
}

fn validate_provider_id(provider: &str) -> Result<(), String> {
    let bytes = provider.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OBSERVER_PROVIDER_ID_LEN {
        return Err(format!(
            "`--provider` length must be within 1..={MAX_OBSERVER_PROVIDER_ID_LEN}"
        ));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(
            "`--provider` must start with a lowercase ASCII letter or digit `[a-z0-9]`".to_owned(),
        );
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("`--provider` must match `[a-z0-9][a-z0-9._-]*`".to_owned());
    }
    Ok(())
}

fn validate_deployment_root(root: &Path) -> Result<(), VaultOpError> {
    let meta = fs::symlink_metadata(root).map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("deployment `--root` directory cannot be inspected: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "deployment `--root` must be a regular non-symlink directory".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    Ok(())
}

fn render_success(
    json: bool,
    action: KeyAction,
    provider: &str,
    handle: &SecretHandle,
    vault_initialized: bool,
) -> String {
    let scope_digest = handle.scope_digest.to_text();
    if json {
        object(&[
            ("schema", string(OBSERVER_KEY_CLI_RESPONSE_SCHEMA)),
            ("action", string(action.as_str())),
            ("status", string(action.status_str())),
            ("provider", string(provider)),
            ("secret_id", string(handle.secret_id.as_str())),
            (
                "adapter_family",
                string(handle.scope.adapter_family().as_str()),
            ),
            ("target_id", string(handle.scope.sensor_or_target_id())),
            ("endpoint_scope", string(handle.scope.endpoint_scope())),
            ("generation", handle.generation.to_string()),
            ("scope_digest", string(&scope_digest)),
            ("revoked", handle.revoked.to_string()),
            ("backend", string(handle.backend_kind.as_str())),
            ("vault_initialized", vault_initialized.to_string()),
            ("handle", render_handle_json(handle)),
        ])
    } else {
        format!(
            "observer key {}: status={} provider={} secret_id={} adapter_family={} target_id={} endpoint_scope={} generation={} scope_digest={} revoked={} backend={}",
            action.as_str(),
            action.status_str(),
            provider,
            handle.secret_id.as_str(),
            handle.scope.adapter_family().as_str(),
            handle.scope.sensor_or_target_id(),
            handle.scope.endpoint_scope(),
            handle.generation,
            scope_digest,
            handle.revoked,
            handle.backend_kind.as_str(),
        )
    }
}

fn missing_opt_err(json: bool, opt: &str, label: &str) -> (String, ExitIdentity) {
    err_out(
        json,
        ERR_CLI_MISSING_VALUE,
        &format!("`{label}` requires `{opt}`"),
        ExitIdentity::MISSING_VALUE,
    )
}

fn duplicate_opt_err(json: bool, opt: &str, label: &str) -> (String, ExitIdentity) {
    err_out(
        json,
        ERR_CLI_DUPLICATE_OPTION,
        &format!("duplicate option `{opt}` for `{label}`"),
        ExitIdentity::DUPLICATE_OPTION,
    )
}

fn passphrase_conflict_err(
    json: bool,
    prev_flag: &str,
    next_flag: &str,
    label: &str,
) -> (String, ExitIdentity) {
    if prev_flag == next_flag {
        duplicate_opt_err(json, next_flag, label)
    } else {
        err_out(
            json,
            ERR_CLI_DUPLICATE_OPTION,
            &format!(
                "`--passphrase-file` and `--vault-passphrase-file` are synonyms and cannot both be specified for `{label}`"
            ),
            ExitIdentity::DUPLICATE_OPTION,
        )
    }
}

fn vault_err_out(json: bool, err: VaultOpError) -> (String, ExitIdentity) {
    err_out(json, err.code, &err.message, err.exit)
}

fn err_schema_for_verb(verb: &str) -> &'static str {
    match verb {
        "probe" => OBSERVER_PROBE_CLI_ERROR_SCHEMA,
        "status" => OBSERVER_STATUS_CLI_ERROR_SCHEMA,
        "reset" => OBSERVER_RESET_CLI_ERROR_SCHEMA,
        "audit-egress" => OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
        _ => OBSERVER_KEY_CLI_ERROR_SCHEMA,
    }
}

fn probe_err_out(
    json: bool,
    code: &str,
    message: &str,
    exit: ExitIdentity,
) -> (String, ExitIdentity) {
    err_out_with_schema(json, OBSERVER_PROBE_CLI_ERROR_SCHEMA, code, message, exit)
}

fn probe_vault_err_out(json: bool, err: VaultOpError) -> (String, ExitIdentity) {
    probe_err_out(json, err.code, &err.message, err.exit)
}

fn err_out(json: bool, code: &str, message: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    err_out_with_schema(json, OBSERVER_KEY_CLI_ERROR_SCHEMA, code, message, exit)
}

fn err_out_with_schema(
    json: bool,
    schema: &str,
    code: &str,
    message: &str,
    exit: ExitIdentity,
) -> (String, ExitIdentity) {
    if json {
        (
            object(&[
                ("schema", string(schema)),
                ("error_id", string(code)),
                ("message", string(message)),
            ]),
            exit,
        )
    } else {
        (format!("error [{code}]: {message}"), exit)
    }
}

fn resolve_provider_preset(provider: &str) -> ProviderPreset {
    match provider {
        "respan" | "respan-span02" => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: true,
            driver_kind: ProbeDriverKind::SystemOneRespan,
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID,
            default_base_url: Some("https://gateway.respan.ai/api/v1/systemone"),
            default_model: "span-02",
            model_family: "span",
            backbone_family: "systemone-unknown",
            training_lineage: "respan-systemone",
            license_id: "Commercial-API-ToS",
            default_capabilities: ProviderCapabilities::respan_span02(),
            use_assets_mode: false,
            is_custom: false,
        },
        "respan-jev" => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: true,
            driver_kind: ProbeDriverKind::SystemOneRespan,
            driver_id: SYSTEMONE_RESPAN_DRIVER_ID,
            default_base_url: Some("https://gateway.respan.ai/api/v1/systemone"),
            default_model: "jev",
            model_family: "jev",
            backbone_family: "systemone-vlm",
            training_lineage: "respan-systemone",
            license_id: "Commercial-API-ToS",
            default_capabilities: ProviderCapabilities::respan_jev(),
            use_assets_mode: true,
            is_custom: false,
        },
        "lan" | "lan-systemone" => ProviderPreset {
            tier: ObserverExecutionTier::OwnerHostedLanSidecar,
            is_respan_gateway: false,
            driver_kind: ProbeDriverKind::SystemOneLan,
            driver_id: SYSTEMONE_LAN_DRIVER_ID,
            default_base_url: None,
            default_model: "span-02",
            model_family: "span",
            backbone_family: "systemone-unknown",
            training_lineage: "owner-lan-systemone",
            license_id: "Owner-Hosted-LAN",
            default_capabilities: ProviderCapabilities::lan_span02_sidecar(),
            use_assets_mode: false,
            is_custom: false,
        },
        "openai" => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: false,
            driver_kind: ProbeDriverKind::NonSystemOneCloud,
            driver_id: "openai.chat.v1",
            default_base_url: Some("https://api.openai.com/v1/chat/completions"),
            default_model: "gpt-4o-mini-2024-07-18",
            model_family: "gpt",
            backbone_family: "openai-gpt",
            training_lineage: "openai",
            license_id: "Commercial-API-ToS",
            default_capabilities: ProviderCapabilities::default(),
            use_assets_mode: false,
            is_custom: false,
        },
        "anthropic" => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: false,
            driver_kind: ProbeDriverKind::NonSystemOneCloud,
            driver_id: "anthropic.messages.v1",
            default_base_url: Some("https://api.anthropic.com/v1/messages"),
            default_model: "claude-sonnet-4-20250514",
            model_family: "claude",
            backbone_family: "anthropic-claude",
            training_lineage: "anthropic",
            license_id: "Commercial-API-ToS",
            default_capabilities: ProviderCapabilities::default(),
            use_assets_mode: false,
            is_custom: false,
        },
        "gemini" => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: false,
            driver_kind: ProbeDriverKind::NonSystemOneCloud,
            driver_id: "gemini.generate.v1",
            default_base_url: Some("https://generativelanguage.googleapis.com/v1beta/models"),
            default_model: "gemini-2.5-flash-001",
            model_family: "gemini",
            backbone_family: "google-gemini",
            training_lineage: "google-gemini",
            license_id: "Commercial-API-ToS",
            default_capabilities: ProviderCapabilities::default(),
            use_assets_mode: false,
            is_custom: false,
        },
        _ => ProviderPreset {
            tier: ObserverExecutionTier::ExternalCloudApi,
            is_respan_gateway: false,
            driver_kind: ProbeDriverKind::NonSystemOneCloud,
            driver_id: "custom.observer.v1",
            default_base_url: None,
            default_model: "custom-model",
            model_family: "custom",
            backbone_family: "custom-unknown",
            training_lineage: "custom",
            license_id: "Unreviewed-Custom-ToS",
            default_capabilities: ProviderCapabilities::default(),
            use_assets_mode: false,
            is_custom: true,
        },
    }
}

fn effective_probe_profile(
    preset: &ProviderPreset,
    model: &str,
) -> (ProviderCapabilities, bool, &'static str) {
    match preset.driver_kind {
        ProbeDriverKind::SystemOneRespan => {
            let lower = model.to_ascii_lowercase();
            if lower == "jev" || lower.starts_with("jev-") {
                (ProviderCapabilities::respan_jev(), true, "jev")
            } else if lower == "span-02" || lower.starts_with("span-") {
                (ProviderCapabilities::respan_span02(), false, "span")
            } else {
                (
                    preset.default_capabilities,
                    preset.use_assets_mode,
                    preset.model_family,
                )
            }
        }
        ProbeDriverKind::SystemOneLan => {
            (ProviderCapabilities::lan_span02_sidecar(), false, "span")
        }
        ProbeDriverKind::NonSystemOneCloud => {
            (ProviderCapabilities::default(), false, preset.model_family)
        }
    }
}

fn validate_model_id(model: &str) -> Result<(), &'static str> {
    if model.is_empty()
        || model.len() > MAX_OBSERVER_LINEAGE_FIELD_BYTES
        || !model.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(
            "`--model` must be 1..=128 printable graphic ASCII bytes without whitespace or control characters",
        );
    }
    Ok(())
}

fn is_unversioned_family_alias(model: &str) -> bool {
    matches!(model.to_ascii_lowercase().as_str(), "jev" | "span-02")
}

fn is_exact_loopback_endpoint(endpoint: &ValidatedObserverEndpoint) -> bool {
    endpoint.host() == "127.0.0.1" || endpoint.host() == "::1"
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_spki_pin(raw: &str) -> Result<ContentDigest, &'static str> {
    let hex = match raw.split_once(':') {
        Some((prefix, rest)) => {
            if !prefix.eq_ignore_ascii_case("sha256") {
                return Err("`--pin-spki` prefix must be `sha256:` or omitted");
            }
            rest
        }
        None => raw,
    };
    if hex.len() != 64 {
        return Err("`--pin-spki` must be exactly 64 hex characters (optional `sha256:` prefix)");
    }
    let hex_bytes = hex.as_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(hex_bytes[idx * 2])
            .ok_or("`--pin-spki` contains a non-hex character")?;
        let lo = decode_hex_nibble(hex_bytes[idx * 2 + 1])
            .ok_or("`--pin-spki` contains a non-hex character")?;
        *slot = (hi << 4) | lo;
    }
    if out == [0_u8; 32] {
        return Err("`--pin-spki` must not be the all-zero SHA-256 digest");
    }
    Ok(ContentDigest::new(DigestAlgorithm::Sha256, out))
}

fn parse_probe_timeout_ms(raw: &str) -> Result<u64, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("`--timeout-ms` must be an unsigned integer within 1..=120000");
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| "`--timeout-ms` must be an unsigned integer within 1..=120000")?;
    if !(MIN_OBSERVER_PROBE_TIMEOUT_MS..=MAX_OBSERVER_PROBE_TIMEOUT_MS).contains(&parsed) {
        return Err("`--timeout-ms` must be within 1..=120000");
    }
    Ok(parsed)
}

#[cfg(unix)]
fn load_ca_pem_policy(pem_path: &Path) -> Result<TlsTrustPolicy, VaultOpError> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let meta = fs::symlink_metadata(pem_path).map_err(|err| VaultOpError {
        code: ERR_NOTIFY_TLS_CERT_001,
        message: format!("cannot stat `--ca-pem`: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PEM_BUNDLE_BYTES as u64
    {
        return Err(VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: "`--ca-pem` must be a regular non-symlink file <= 256 KiB".to_owned(),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    open_opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = open_opts.open(pem_path).map_err(|err| {
        let is_symlink = err.raw_os_error() == Some(nix::libc::ELOOP);
        VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: if is_symlink {
                "`--ca-pem` must be a regular non-symlink file <= 256 KiB".to_owned()
            } else {
                format!("cannot open `--ca-pem`: {err}")
            },
            exit: if is_symlink {
                ExitIdentity::MALFORMED_VALUE
            } else {
                ExitIdentity::RUNTIME_FAILURE
            },
        }
    })?;
    let opened_meta = file.metadata().map_err(|err| VaultOpError {
        code: ERR_NOTIFY_TLS_CERT_001,
        message: format!("cannot stat opened `--ca-pem`: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_PEM_BUNDLE_BYTES as u64 {
        return Err(VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: "`--ca-pem` must be a regular non-symlink file <= 256 KiB".to_owned(),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
        return Err(VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: "`--ca-pem` file identity changed during open (TOCTOU)".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    let mut pem_bytes = Vec::new();
    file.take((MAX_PEM_BUNDLE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut pem_bytes)
        .map_err(|err| VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: format!("cannot read `--ca-pem`: {err}"),
            exit: ExitIdentity::RUNTIME_FAILURE,
        })?;
    if pem_bytes.is_empty() || pem_bytes.len() > MAX_PEM_BUNDLE_BYTES {
        return Err(VaultOpError {
            code: ERR_NOTIFY_TLS_CERT_001,
            message: "`--ca-pem` must contain 1..=262144 bytes (<= 256 KiB)".to_owned(),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    let pem = String::from_utf8(pem_bytes).map_err(|_| VaultOpError {
        code: ERR_NOTIFY_TLS_CERT_001,
        message: "`--ca-pem` must be valid UTF-8 PEM text".to_owned(),
        exit: ExitIdentity::MALFORMED_VALUE,
    })?;
    TlsTrustPolicy::from_pem_bundle(&pem).map_err(|err| VaultOpError {
        code: err.error_code(),
        message: err.to_string(),
        exit: ExitIdentity::MALFORMED_VALUE,
    })
}

/// Fails closed on non-Unix targets where POSIX `O_NOFOLLOW` and `(dev, ino)` verification are
/// unavailable for `--ca-pem`.
#[cfg(not(unix))]
fn load_ca_pem_policy(_pem_path: &Path) -> Result<TlsTrustPolicy, VaultOpError> {
    Err(VaultOpError {
        code: ERR_NOTIFY_TLS_CERT_001,
        message: "CA PEM symlink/identity enforcement requires a Unix target (fail-closed)"
            .to_owned(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })
}

fn build_probe_tls_trust(
    ca_pem: Option<&Path>,
    pin_spki: Option<ContentDigest>,
    endpoint_is_tls: bool,
    allow_live_probe: bool,
) -> Result<(Option<TlsTrustPolicy>, &'static str), VaultOpError> {
    let explicit_policy = match (ca_pem, pin_spki) {
        (Some(pem_path), Some(pin)) => {
            let policy = load_ca_pem_policy(pem_path)?.with_pinned_leaf_spki(pin);
            Some((policy, "ca_pem_and_pin_spki"))
        }
        (Some(pem_path), None) => {
            let policy = load_ca_pem_policy(pem_path)?;
            Some((policy, "ca_pem"))
        }
        (None, Some(pin)) => Some((TlsTrustPolicy::from_pinned_leaf_spki(pin), "pin_spki")),
        (None, None) => None,
    };

    if !endpoint_is_tls {
        return Ok((None, "plaintext_loopback_opt_in"));
    }
    if let Some((policy, source)) = explicit_policy {
        return Ok((Some(policy), source));
    }
    if allow_live_probe {
        let policy = TlsTrustPolicy::from_system_roots().map_err(|err| VaultOpError {
            code: err.error_code(),
            message: format!(
                "{err}; supply explicit `--ca-pem <path>` or `--pin-spki <sha256-hex>`"
            ),
            exit: ExitIdentity::RUNTIME_FAILURE,
        })?;
        Ok((Some(policy), "system_roots"))
    } else {
        Ok((None, "system_roots_on_live_probe"))
    }
}

fn check_vault_presence(vault_dir: &Path) -> Result<bool, VaultOpError> {
    match fs::symlink_metadata(vault_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(VaultOpError {
                code: ERR_SECRET_PERMISSION_DENIED_001,
                message: "vault directory `<root>/vault` must be a regular non-symlink directory"
                    .to_owned(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(VaultOpError {
                code: ERR_SECRET_STORAGE_IO_001,
                message: format!("cannot inspect `<root>/vault` directory: {err}"),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
    }
    let vault_file = vault_dir.join(VAULT_FILENAME);
    match fs::symlink_metadata(&vault_file) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            Err(VaultOpError {
                code: ERR_SECRET_PERMISSION_DENIED_001,
                message: "vault file `<root>/vault/vault.fssv` must be a regular non-symlink file"
                    .to_owned(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            })
        }
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(VaultOpError {
            code: ERR_SECRET_STORAGE_IO_001,
            message: format!("cannot inspect `<root>/vault/vault.fssv`: {err}"),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }),
    }
}

fn build_probe_secret_cx(
    principal: &str,
    scope: SecretScope,
) -> Result<SecretAccessCx, VaultOpError> {
    build_secret_cx(principal, "op:observer:probe", &[CAP_SECRET_READ_001], scope).map_err(
        |(_, exit)| VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: "failed building scoped SecretAccessCx for observer probe (verify `--principal` identity)".to_owned(),
            exit,
        },
    )
}

fn inspect_vault_secret_handle(
    vault_dir: &Path,
    passphrase_file: &Path,
    secret_id: &SecretId,
    scope: SecretScope,
    principal: &str,
) -> Result<SecretHandle, VaultOpError> {
    let passphrase = read_secret_file_0600_checked(passphrase_file, false, MAX_SECRET_BYTES)?;
    if !check_vault_presence(vault_dir)? {
        return Err(VaultOpError {
            code: ERR_SECRET_NOT_FOUND_001,
            message: "vault file `<root>/vault/vault.fssv` does not exist; import a key first with `fss observer key import`".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    let cx = build_probe_secret_cx(principal, scope)?;
    let mut vault = crate::vault_cmd::open_managed_vault(
        vault_dir,
        VaultBackendPolicy::LocalEncrypted,
        Some(&passphrase),
        false,
    )?;
    let handles_res = vault.list_handles(&cx);
    vault.lock();
    drop(passphrase);
    let handles = handles_res.map_err(|err| VaultOpError {
        code: err.error_id(),
        message: err.to_string(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    let Some(handle) = handles.into_iter().find(|h| &h.secret_id == secret_id) else {
        return Err(VaultOpError {
            code: ERR_SECRET_NOT_FOUND_001,
            message: "no active SemanticObserver secret handle found matching exact secret_id and canonical endpoint scope".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    };
    if handle.revoked {
        return Err(VaultOpError {
            code: ERR_SECRET_REVOKED_001,
            message: "scoped SemanticObserver secret handle is revoked; rotate or import a new key"
                .to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    Ok(handle)
}

struct VaultLeaseRequest<'a> {
    vault_dir: &'a Path,
    passphrase_file: &'a Path,
    secret_id: &'a SecretId,
    scope: SecretScope,
    principal: &'a str,
    now_ns: TimestampNs,
    timeout_ms: u64,
}

fn load_vault_bearer_lease(
    req: VaultLeaseRequest<'_>,
) -> Result<(SecretHandle, SystemOneBearerLease), VaultOpError> {
    let passphrase = read_secret_file_0600_checked(req.passphrase_file, false, MAX_SECRET_BYTES)?;
    if !check_vault_presence(req.vault_dir)? {
        return Err(VaultOpError {
            code: ERR_SECRET_NOT_FOUND_001,
            message: "vault file `<root>/vault/vault.fssv` does not exist; import a key first with `fss observer key import`".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    let cx = build_probe_secret_cx(req.principal, req.scope)?;
    let mut vault = crate::vault_cmd::open_managed_vault(
        req.vault_dir,
        VaultBackendPolicy::LocalEncrypted,
        Some(&passphrase),
        false,
    )?;
    let fetched_res = vault.fetch(&cx, req.secret_id);
    vault.lock();
    drop(passphrase);
    let fetched = fetched_res.map_err(|err| VaultOpError {
        code: err.error_id(),
        message: err.to_string(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    let handle = fetched.handle().clone();
    let raw_bytes = fetched.secret().as_slice();
    let raw_str = if raw_bytes.is_empty() || raw_bytes.len() > MAX_OBSERVER_SECRET_BYTES {
        None
    } else {
        std::str::from_utf8(raw_bytes)
            .ok()
            .filter(|s| s.bytes().all(|b| b.is_ascii_graphic()))
    };
    let Some(valid_token) = raw_str else {
        drop(fetched);
        return Err(VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: "vault observer secret must be 1..=4096 printable graphic ASCII bytes without whitespace".to_owned(),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    };
    // Bound lease TTL to cover up to 5 sequential synthetic probe steps while staying strictly
    // inside `MAX_SECRET_LEASE_TTL_NS` (`900 s`).
    let ttl_ns = req
        .timeout_ms
        .saturating_mul(5)
        .max(10_000)
        .saturating_mul(1_000_000)
        .min(MAX_SECRET_LEASE_TTL_NS);
    let expires_at_ns = TimestampNs(req.now_ns.0.saturating_add(i128::from(ttl_ns)));
    // Converts directly into `zeroize::Zeroizing<String>` via `From<String>`.
    let lease_res = SystemOneBearerLease::new(
        valid_token.to_owned().into(),
        handle.generation,
        req.now_ns,
        expires_at_ns,
    );
    drop(fetched);
    let lease = lease_res.map_err(|err| VaultOpError {
        code: observer_transport_error_code(&err),
        message: err.to_string(),
        exit: ExitIdentity::MALFORMED_VALUE,
    })?;
    Ok((handle, lease))
}

const fn observer_transport_error_code(err: &ObserverTransportError) -> &'static str {
    match err {
        ObserverTransportError::AuthRejected { .. } => ERR_OBSERVER_AUTH_001,
        ObserverTransportError::UpstreamAuthRejected { .. } => ERR_OBSERVER_UPSTREAM_AUTH_001,
        ObserverTransportError::CreditsExhausted { .. } => ERR_OBSERVER_CREDITS_001,
        ObserverTransportError::CapabilityUnsupported { .. } => ERR_OBSERVER_CAPABILITY_001,
        _ => err.error_code(),
    }
}

fn execute_observer_probe(
    args: &[ArgToken],
    json: bool,
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    if args.first().is_some_and(|tok| tok.as_str() == "help")
        || has_standalone_help_for_verb("probe", args)
    {
        return (observer_probe_help_text().to_owned(), ExitIdentity::SUCCESS);
    }

    let opts = match parse_probe_opts(args, json) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };

    if let Err(reason) = validate_provider_id(&opts.provider) {
        return probe_err_out(
            opts.json,
            ERR_SECRET_INVALID_INPUT_001,
            &reason,
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let preset = resolve_provider_preset(&opts.provider);
    let raw_base_url = match opts.base_url.as_deref().or(preset.default_base_url) {
        Some(url) => url,
        None => {
            return probe_err_out(
                opts.json,
                ERR_CLI_MISSING_VALUE,
                &format!(
                    "`fss observer probe` requires `--base-url <url>` for provider `{}`",
                    opts.provider
                ),
                ExitIdentity::MISSING_VALUE,
            );
        }
    };

    if opts.lan_no_auth && preset.tier != ObserverExecutionTier::OwnerHostedLanSidecar {
        return probe_err_out(
            opts.json,
            ERR_OBSERVER_EGRESS_DENIED_001,
            "`--lan-no-auth` is forbidden for ExternalCloudApi endpoints; use a scoped fss-vault credential",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let timeout_ms = opts.timeout_ms.unwrap_or(match preset.tier {
        ObserverExecutionTier::OwnerHostedLanSidecar => DEFAULT_LAN_COLD_START_TIMEOUT_MS,
        ObserverExecutionTier::ExternalCloudApi | ObserverExecutionTier::LocalPureRustFmpk => {
            DEFAULT_HTTP_IO_TIMEOUT_MS
        }
    });
    let connect_timeout_ms = if opts.timeout_ms.is_some() {
        u32::try_from(timeout_ms.min(u64::from(MAX_OBSERVER_CONNECT_TIMEOUT_MS)))
            .unwrap_or(MAX_OBSERVER_CONNECT_TIMEOUT_MS)
    } else {
        DEFAULT_OBSERVER_CONNECT_TIMEOUT_MS
    };

    let mut dns_policy = ObserverDnsPolicy::for_tier(preset.tier)
        .with_insecure_loopback_sidecar(opts.allow_insecure_loopback_sidecar);
    dns_policy.connect_timeout_ms = connect_timeout_ms;

    let endpoint = match dns_policy.validate_endpoint(raw_base_url) {
        Ok(ep) => ep,
        Err(err) => {
            return probe_err_out(
                opts.json,
                observer_transport_error_code(&err),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    if endpoint.is_websocket()
        && matches!(
            preset.driver_kind,
            ProbeDriverKind::SystemOneRespan | ProbeDriverKind::SystemOneLan
        )
    {
        return probe_err_out(
            opts.json,
            ERR_CLI_MALFORMED_VALUE,
            "SystemOne HTTP probe requires `https://` (or loopback `http://` with `--allow-insecure-loopback-sidecar`), not `ws://`/`wss://`",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let is_loopback = is_exact_loopback_endpoint(&endpoint);
    if preset.tier == ObserverExecutionTier::OwnerHostedLanSidecar
        && !is_loopback
        && opts.ca_pem.is_none()
        && opts.pin_spki.is_none()
    {
        return probe_err_out(
            opts.json,
            ERR_OBSERVER_EGRESS_DENIED_001,
            "non-loopback OwnerHostedLanSidecar endpoint requires explicit `--ca-pem <path>` or `--pin-spki <sha256-hex>`",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let pin_spki = match opts.pin_spki.as_deref() {
        Some(raw) => match parse_spki_pin(raw) {
            Ok(pin) => Some(pin),
            Err(reason) => {
                return probe_err_out(
                    opts.json,
                    ERR_CLI_MALFORMED_VALUE,
                    reason,
                    ExitIdentity::MALFORMED_VALUE,
                );
            }
        },
        None => None,
    };

    let model_was_defaulted = opts.model.is_none();
    let model = opts
        .model
        .unwrap_or_else(|| preset.default_model.to_owned());
    if let Err(reason) = validate_model_id(&model) {
        return probe_err_out(
            opts.json,
            ERR_CLI_MALFORMED_VALUE,
            reason,
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let unpinned_alias = is_unpinned_model_alias(&model);
    if unpinned_alias && !opts.allow_unpinned_lab_alias {
        return probe_err_out(
            opts.json,
            ERR_NET_STALE_GENERATION_001,
            "requested `--model` is an unpinned mutable alias; pass a pinned `--model <version>` or explicitly opt in for lab probing with `--allow-unpinned-lab-alias`",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    let raw_secret_id = opts
        .secret_id
        .unwrap_or_else(|| format!("secret:observer:{}", opts.provider));
    let secret_id = match SecretId::parse(raw_secret_id) {
        Ok(id) => id,
        Err(err) => {
            return probe_err_out(
                opts.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    let target_id = format!("observer:{}", opts.provider);
    let scope = match SecretScope::new(
        AdapterFamily::SemanticObserver,
        target_id,
        endpoint.canonical_scope(),
    ) {
        Ok(scope) => scope,
        Err(err) => {
            return probe_err_out(
                opts.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    if let Err(err) = validate_deployment_root(&opts.root) {
        return probe_vault_err_out(opts.json, err);
    }

    let (tls_trust_policy, tls_trust_source) = match build_probe_tls_trust(
        opts.ca_pem.as_deref(),
        pin_spki,
        endpoint.is_tls(),
        opts.allow_live_probe,
    ) {
        Ok(pair) => pair,
        Err(err) => return probe_vault_err_out(opts.json, err),
    };
    let tls_trust_policy_digest = tls_trust_policy.as_ref().map(|p| p.digest().to_text());

    let vault_dir = opts.root.join("vault");
    let vault_present = match check_vault_presence(&vault_dir) {
        Ok(present) => present,
        Err(err) => return probe_vault_err_out(opts.json, err),
    };

    let ignored_proxy_env_vars = detect_ignored_proxy_env_present();
    let (capabilities, use_assets_mode, model_family) = effective_probe_profile(&preset, &model);
    let unversioned_family_alias = is_unversioned_family_alias(&model);

    let mut warnings: Vec<String> = Vec::new();
    if unpinned_alias {
        warnings.push(
            "unpinned lab alias opt-in (`--allow-unpinned-lab-alias`) is active; not eligible for production"
                .to_owned(),
        );
    } else if unversioned_family_alias {
        warnings.push(format!(
            "model `{model}` is an unversioned floating family alias; prefer a pinned `--model <version>` for production (or pass `--allow-unpinned-lab-alias` for lab probing)"
        ));
    }
    if preset.is_custom && model_was_defaulted {
        warnings.push(
            "custom provider preset defaulted `--model` to `custom-model`; pass explicit pinned `--model <version>`"
                .to_owned(),
        );
    }
    if !endpoint.is_tls() && (opts.ca_pem.is_some() || pin_spki.is_some()) {
        warnings.push(
            "explicit TLS trust anchor validated but unused on plaintext loopback `--base-url`"
                .to_owned(),
        );
    }
    if !ignored_proxy_env_vars.is_empty() {
        warnings.push(format!(
            "direct-only egress ignores ambient proxy env vars: {}",
            ignored_proxy_env_vars.join(", ")
        ));
    }

    let privacy_opt_out = RespanPrivacyOptOut::default();
    let allow_provider_logging = privacy_opt_out.allow_provider_logging;
    let opt_out_requested = preset.is_respan_gateway
        && capabilities.supports_disable_log_header
        && !allow_provider_logging;
    let retention_class = match preset.driver_kind {
        ProbeDriverKind::SystemOneRespan | ProbeDriverKind::SystemOneLan => Some(
            privacy_opt_out
                .retention_class(preset.tier, opt_out_requested)
                .as_str(),
        ),
        ProbeDriverKind::NonSystemOneCloud => None,
    };
    let auth_mode_label = if opts.lan_no_auth {
        "none_local_lan"
    } else {
        "bearer_vault_lease"
    };

    if !opts.allow_live_probe {
        let (vault_checked, secret_status, secret_handle) = if opts.lan_no_auth {
            (false, "not_required_lan_no_auth", None)
        } else if let Some(pass_path) = opts.passphrase_file.as_deref() {
            match inspect_vault_secret_handle(
                &vault_dir,
                pass_path,
                &secret_id,
                scope,
                &opts.principal,
            ) {
                Ok(handle) => (true, "active", Some(handle)),
                Err(err) => return probe_vault_err_out(opts.json, err),
            }
        } else if vault_present {
            (false, "unchecked_passphrase_not_provided", None)
        } else {
            (false, "vault_not_initialized", None)
        };

        let view = ProbeRenderView {
            provider: opts.provider,
            driver_id: preset.driver_id.to_owned(),
            tier: preset.tier,
            is_respan_gateway: preset.is_respan_gateway,
            endpoint_scope: endpoint.canonical_scope().to_owned(),
            scheme: endpoint.scheme().to_owned(),
            is_tls: endpoint.is_tls(),
            is_plaintext_loopback: endpoint.is_plaintext_loopback(),
            tls_trust_source,
            tls_trust_policy_digest,
            tls_alpn: None,
            requested_model: model,
            resolved_model: None,
            unpinned_model_alias: unpinned_alias,
            allow_unpinned_lab_alias: opts.allow_unpinned_lab_alias,
            unversioned_family_alias,
            timeout_ms,
            auth_mode: auth_mode_label,
            secret_id: secret_id.as_str().to_owned(),
            vault_present,
            vault_checked,
            secret_status,
            secret_handle,
            privacy_opt_out_enabled: opt_out_requested,
            retention_class,
            ignored_proxy_env_vars,
            live_probed: false,
            capabilities,
            supports_images_observed: None,
            supports_assets_observed: None,
            supports_box_observed: None,
            supports_number_with_assets_observed: None,
            supports_reasoning_budget_observed: None,
            respan_log_id: None,
            key_quarantined: false,
            warnings,
            diagnostic: "offline dry-run validation succeeded (zero network packets sent; pass `--allow-live-probe` for active synthetic probe)".to_owned(),
        };
        return (
            render_probe_success(opts.json, &view),
            ExitIdentity::SUCCESS,
        );
    }

    // Live probe (`--allow-live-probe`).
    let now_ns = current_timestamp_ns();
    let (auth_mode, vault_checked, secret_status, secret_handle) = if opts.lan_no_auth {
        (
            SystemOneAuthMode::NoneLocalLan,
            false,
            "not_required_lan_no_auth",
            None,
        )
    } else {
        let Some(pass_path) = opts.passphrase_file.as_deref() else {
            return probe_err_out(
                opts.json,
                ERR_CLI_MISSING_VALUE,
                "`fss observer probe --allow-live-probe` requires `--passphrase-file <0600-file>` (or `--vault-passphrase-file <0600-file>`, or `--lan-no-auth` for LAN sidecars)",
                ExitIdentity::MISSING_VALUE,
            );
        };
        match load_vault_bearer_lease(VaultLeaseRequest {
            vault_dir: &vault_dir,
            passphrase_file: pass_path,
            secret_id: &secret_id,
            scope,
            principal: &opts.principal,
            now_ns,
            timeout_ms,
        }) {
            Ok((handle, lease)) => (
                SystemOneAuthMode::bearer_with_lease(lease),
                true,
                "active",
                Some(handle),
            ),
            Err(err) => return probe_vault_err_out(opts.json, err),
        }
    };

    if preset.driver_kind == ProbeDriverKind::NonSystemOneCloud {
        if let SystemOneAuthMode::BearerVaultLease {
            lease: Some(mut active),
            ..
        } = auth_mode
        {
            active.revoke();
        }
        return probe_err_out(
            opts.json,
            ERR_OBSERVER_CAPABILITY_001,
            "live active synthetic capability probe currently supports only SystemOne providers (`respan`, `respan-span02`, `respan-jev`, `lan`, `lan-systemone`); endpoint and scoped vault lease validated successfully and zero network requests were sent (omit `--allow-live-probe` for offline dry-run output)",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }

    let probe_terms_digest = {
        let mut enc = fss_core::CanonicalEncoder::new();
        enc.text(preset.driver_id);
        enc.text(preset.license_id);
        enc.text(model_family);
        enc.text(preset.backbone_family);
        enc.text(preset.training_lineage);
        enc.text(endpoint.canonical_scope());
        ContentDigest::sha256(&enc.finish())
    };
    let lineage_template = ObserverLineage {
        tier: preset.tier,
        provider_id: opts.provider.clone(),
        requested_model: model.clone(),
        resolved_model: model.clone(),
        model_family: model_family.to_owned(),
        backbone_family: preset.backbone_family.to_owned(),
        training_lineage: preset.training_lineage.to_owned(),
        preprocess_id: "preproc:synthetic-probe-280x280".to_owned(),
        license_id: preset.license_id.to_owned(),
        license_approved: false,
        commercial_use_allowed: false,
        terms_digest: probe_terms_digest,
        unpinned_lab_alias: opts.allow_unpinned_lab_alias,
    };

    let http_config = HttpPoolConfig {
        connect_timeout_ms,
        io_timeout_ms: timeout_ms,
        tls_trust_policy,
        ..HttpPoolConfig::default()
    };

    let config = SystemOneConfig {
        driver_id: preset.driver_id.to_owned(),
        is_respan_gateway: preset.is_respan_gateway,
        endpoint: endpoint.clone(),
        dns_policy,
        http_config,
        auth_mode,
        lineage_template,
        capabilities,
        privacy_opt_out,
        reasoning_mode: SystemOneReasoningMode::Auto,
        default_reasoning_budget_ms: None,
        max_inflight_requests: 1,
        cold_start_timeout_ms: timeout_ms,
        use_assets_mode,
        supports_number_with_assets: capabilities.supports_number_with_assets,
        retention_policy_id: SystemOneConfig::default_retention_policy_id(preset.tier, false)
            .to_owned(),
        rate_card: RateCard::FreeLocal,
        clock_unix_ns: now_ns,
    };

    let mut observer = match SystemOneObserver::new(config) {
        Ok(obs) => obs,
        Err(err) => {
            return probe_err_out(
                opts.json,
                observer_transport_error_code(&err),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    let cancel = || control.is_cancelled();
    let probe_res = observer.probe_capabilities(true, &cancel);
    let quarantined = observer.key_quarantined();
    observer.clear_bearer_token();
    drop(observer);

    let report = match probe_res {
        Ok(report) => report,
        Err(err) => {
            let detail = if quarantined {
                format!("{err} (observer key handle quarantined; rotate key before retrying)")
            } else {
                err.to_string()
            };
            return probe_err_out(
                opts.json,
                observer_transport_error_code(&err),
                &detail,
                ExitIdentity::RUNTIME_FAILURE,
            );
        }
    };

    let view = build_live_probe_view(
        report,
        ProbeViewContext {
            provider: opts.provider,
            tier: preset.tier,
            is_respan_gateway: preset.is_respan_gateway,
            allow_provider_logging,
            endpoint,
            tls_trust_source,
            tls_trust_policy_digest,
            requested_model: model,
            unpinned_model_alias: unpinned_alias,
            allow_unpinned_lab_alias: opts.allow_unpinned_lab_alias,
            unversioned_family_alias,
            timeout_ms,
            auth_mode: auth_mode_label,
            secret_id: secret_id.as_str().to_owned(),
            vault_present,
            vault_checked,
            secret_status,
            secret_handle,
            retention_class,
            ignored_proxy_env_vars,
            warnings,
        },
    );
    (
        render_probe_success(opts.json, &view),
        ExitIdentity::SUCCESS,
    )
}

struct ProbeViewContext {
    provider: String,
    tier: ObserverExecutionTier,
    is_respan_gateway: bool,
    allow_provider_logging: bool,
    endpoint: ValidatedObserverEndpoint,
    tls_trust_source: &'static str,
    tls_trust_policy_digest: Option<String>,
    requested_model: String,
    unpinned_model_alias: bool,
    allow_unpinned_lab_alias: bool,
    unversioned_family_alias: bool,
    timeout_ms: u64,
    auth_mode: &'static str,
    secret_id: String,
    vault_present: bool,
    vault_checked: bool,
    secret_status: &'static str,
    secret_handle: Option<SecretHandle>,
    retention_class: Option<&'static str>,
    ignored_proxy_env_vars: Vec<&'static str>,
    warnings: Vec<String>,
}

struct ProbeRenderView {
    provider: String,
    driver_id: String,
    tier: ObserverExecutionTier,
    is_respan_gateway: bool,
    endpoint_scope: String,
    scheme: String,
    is_tls: bool,
    is_plaintext_loopback: bool,
    tls_trust_source: &'static str,
    tls_trust_policy_digest: Option<String>,
    tls_alpn: Option<String>,
    requested_model: String,
    resolved_model: Option<String>,
    unpinned_model_alias: bool,
    allow_unpinned_lab_alias: bool,
    unversioned_family_alias: bool,
    timeout_ms: u64,
    auth_mode: &'static str,
    secret_id: String,
    vault_present: bool,
    vault_checked: bool,
    secret_status: &'static str,
    secret_handle: Option<SecretHandle>,
    privacy_opt_out_enabled: bool,
    retention_class: Option<&'static str>,
    ignored_proxy_env_vars: Vec<&'static str>,
    live_probed: bool,
    capabilities: ProviderCapabilities,
    supports_images_observed: Option<bool>,
    supports_assets_observed: Option<bool>,
    supports_box_observed: Option<bool>,
    supports_number_with_assets_observed: Option<bool>,
    supports_reasoning_budget_observed: Option<bool>,
    respan_log_id: Option<String>,
    key_quarantined: bool,
    warnings: Vec<String>,
    diagnostic: String,
}

fn build_live_probe_view(report: SystemOneProbeReport, ctx: ProbeViewContext) -> ProbeRenderView {
    ProbeRenderView {
        provider: ctx.provider,
        driver_id: report.driver_id,
        tier: ctx.tier,
        is_respan_gateway: ctx.is_respan_gateway,
        endpoint_scope: report.endpoint_scope,
        scheme: ctx.endpoint.scheme().to_owned(),
        is_tls: ctx.endpoint.is_tls(),
        is_plaintext_loopback: ctx.endpoint.is_plaintext_loopback(),
        tls_trust_source: ctx.tls_trust_source,
        tls_trust_policy_digest: ctx.tls_trust_policy_digest,
        tls_alpn: report.tls_alpn,
        requested_model: ctx.requested_model,
        resolved_model: report.resolved_model,
        unpinned_model_alias: ctx.unpinned_model_alias,
        allow_unpinned_lab_alias: ctx.allow_unpinned_lab_alias,
        unversioned_family_alias: ctx.unversioned_family_alias,
        timeout_ms: ctx.timeout_ms,
        auth_mode: ctx.auth_mode,
        secret_id: ctx.secret_id,
        vault_present: ctx.vault_present,
        vault_checked: ctx.vault_checked,
        secret_status: ctx.secret_status,
        secret_handle: ctx.secret_handle,
        privacy_opt_out_enabled: ctx.is_respan_gateway
            && report.capabilities.supports_disable_log_header
            && !ctx.allow_provider_logging,
        retention_class: ctx.retention_class,
        ignored_proxy_env_vars: ctx.ignored_proxy_env_vars,
        live_probed: report.live_probed,
        capabilities: report.capabilities,
        supports_images_observed: report.supports_images_observed,
        supports_assets_observed: report.supports_assets_observed,
        supports_box_observed: report.supports_box_observed,
        supports_number_with_assets_observed: report.supports_number_with_assets_observed,
        supports_reasoning_budget_observed: report.supports_reasoning_budget_observed,
        respan_log_id: report.respan_log_id,
        key_quarantined: report.key_quarantined,
        warnings: ctx.warnings,
        diagnostic: report.diagnostic,
    }
}

fn optional_bool_json(value: Option<bool>) -> String {
    value.map_or_else(|| "null".to_owned(), |b| b.to_string())
}

fn render_capabilities_json(caps: &ProviderCapabilities) -> String {
    object(&[
        ("supports_noul", caps.supports_noul.to_string()),
        ("supports_choice", caps.supports_choice.to_string()),
        ("supports_score", caps.supports_score.to_string()),
        ("supports_number", caps.supports_number.to_string()),
        ("supports_box2d", caps.supports_box2d.to_string()),
        ("supports_heatmap2d", caps.supports_heatmap2d.to_string()),
        ("supports_images", caps.supports_images.to_string()),
        (
            "supports_number_with_assets",
            caps.supports_number_with_assets.to_string(),
        ),
        (
            "supports_streaming_ws",
            caps.supports_streaming_ws.to_string(),
        ),
        (
            "supports_binary_ws_frames",
            caps.supports_binary_ws_frames.to_string(),
        ),
        (
            "supports_reasoning_budget_ms",
            caps.supports_reasoning_budget_ms.to_string(),
        ),
        (
            "supports_disable_log_header",
            caps.supports_disable_log_header.to_string(),
        ),
        (
            "supports_token_logprobs",
            caps.supports_token_logprobs.to_string(),
        ),
        ("min_image_edge_px", caps.min_image_edge_px.to_string()),
        ("max_image_edge_px", caps.max_image_edge_px.to_string()),
        (
            "max_images_per_request",
            caps.max_images_per_request.to_string(),
        ),
    ])
}

fn render_probe_success(json: bool, view: &ProbeRenderView) -> String {
    let status = if view.live_probed {
        "probed"
    } else {
        "dry_run_valid"
    };
    if json {
        let observed = object(&[
            (
                "supports_images",
                optional_bool_json(view.supports_images_observed),
            ),
            (
                "supports_assets",
                optional_bool_json(view.supports_assets_observed),
            ),
            (
                "supports_box",
                optional_bool_json(view.supports_box_observed),
            ),
            (
                "supports_number_with_assets",
                optional_bool_json(view.supports_number_with_assets_observed),
            ),
            (
                "supports_reasoning_budget",
                optional_bool_json(view.supports_reasoning_budget_observed),
            ),
        ]);
        let handle_json = view
            .secret_handle
            .as_ref()
            .map_or_else(|| "null".to_owned(), render_handle_json);
        object(&[
            ("schema", string(OBSERVER_PROBE_CLI_RESPONSE_SCHEMA)),
            ("action", string("probe")),
            ("status", string(status)),
            ("provider", string(&view.provider)),
            ("driver_id", string(&view.driver_id)),
            ("tier", string(view.tier.as_str())),
            ("is_respan_gateway", view.is_respan_gateway.to_string()),
            ("endpoint_scope", string(&view.endpoint_scope)),
            ("scheme", string(&view.scheme)),
            ("is_tls", view.is_tls.to_string()),
            (
                "is_plaintext_loopback",
                view.is_plaintext_loopback.to_string(),
            ),
            ("tls_trust_source", string(view.tls_trust_source)),
            (
                "tls_trust_policy_digest",
                optional_string(view.tls_trust_policy_digest.as_deref()),
            ),
            ("tls_alpn", optional_string(view.tls_alpn.as_deref())),
            ("requested_model", string(&view.requested_model)),
            (
                "resolved_model",
                optional_string(view.resolved_model.as_deref()),
            ),
            (
                "unpinned_model_alias",
                view.unpinned_model_alias.to_string(),
            ),
            (
                "allow_unpinned_lab_alias",
                view.allow_unpinned_lab_alias.to_string(),
            ),
            (
                "unversioned_family_alias",
                view.unversioned_family_alias.to_string(),
            ),
            ("timeout_ms", view.timeout_ms.to_string()),
            ("auth_mode", string(view.auth_mode)),
            ("secret_id", string(&view.secret_id)),
            ("vault_present", view.vault_present.to_string()),
            ("vault_checked", view.vault_checked.to_string()),
            ("secret_status", string(view.secret_status)),
            ("secret_handle", handle_json),
            (
                "privacy_opt_out_enabled",
                view.privacy_opt_out_enabled.to_string(),
            ),
            ("retention_class", optional_string(view.retention_class)),
            ("direct_only_egress", "true".to_owned()),
            (
                "ignored_proxy_env_vars",
                strings(view.ignored_proxy_env_vars.iter().copied()),
            ),
            ("live_probed", view.live_probed.to_string()),
            ("synthetic_frame_only", "true".to_owned()),
            ("capabilities", render_capabilities_json(&view.capabilities)),
            ("observed", observed),
            (
                "respan_log_id",
                optional_string(view.respan_log_id.as_deref()),
            ),
            ("key_quarantined", view.key_quarantined.to_string()),
            ("warnings", strings(&view.warnings)),
            ("diagnostic", string(&view.diagnostic)),
        ])
    } else {
        let mut line = format!(
            "observer probe: status={status} provider={} driver_id={} tier={} endpoint_scope={} tls_trust={} requested_model={} resolved_model={} live_probed={} synthetic_frame_only=true auth_mode={} secret_status={} vault_present={} privacy_opt_out={} key_quarantined={} supports_images={} supports_box2d={} supports_reasoning_budget_ms={}",
            view.provider,
            view.driver_id,
            view.tier.as_str(),
            view.endpoint_scope,
            view.tls_trust_source,
            view.requested_model,
            view.resolved_model.as_deref().unwrap_or("none"),
            view.live_probed,
            view.auth_mode,
            view.secret_status,
            view.vault_present,
            view.privacy_opt_out_enabled,
            view.key_quarantined,
            view.capabilities.supports_images,
            view.capabilities.supports_box2d,
            view.capabilities.supports_reasoning_budget_ms,
        );
        if let Some(ref log_id) = view.respan_log_id {
            line.push_str(&format!(" respan_log_id={log_id}"));
        }
        if !view.ignored_proxy_env_vars.is_empty() {
            line.push_str(&format!(
                " ignored_proxy_env_vars={}",
                view.ignored_proxy_env_vars.join(",")
            ));
        }
        for warning in &view.warnings {
            line.push_str(&format!("\nwarning: {warning}"));
        }
        line
    }
}

fn set_probe_bool_flag(
    slot: &mut bool,
    flag: &str,
    inline: Option<&str>,
    json: bool,
) -> Result<(), (String, ExitIdentity)> {
    if inline.is_some() {
        return Err(probe_err_out(
            json,
            ERR_CLI_MALFORMED_VALUE,
            &format!("`{flag}` does not accept a value"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if *slot {
        return Err(probe_err_out(
            json,
            ERR_CLI_DUPLICATE_OPTION,
            &format!("duplicate option `{flag}` for `fss observer probe`"),
            ExitIdentity::DUPLICATE_OPTION,
        ));
    }
    *slot = true;
    Ok(())
}

fn parse_probe_opts(
    tokens: &[ArgToken],
    json: bool,
) -> Result<ObserverProbeOpts, (String, ExitIdentity)> {
    const LABEL: &str = "fss observer probe";
    let mut root: Option<PathBuf> = None;
    let mut provider: Option<String> = None;
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    let mut secret_id: Option<String> = None;
    let mut passphrase_file: Option<(PathBuf, &'static str)> = None;
    let mut ca_pem: Option<PathBuf> = None;
    let mut pin_spki: Option<String> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut principal: Option<String> = None;
    let mut allow_live_probe = false;
    let mut allow_unpinned_lab_alias = false;
    let mut allow_insecure_loopback_sidecar = false;
    let mut lan_no_auth = false;
    let mut seen_json = false;

    let dup = |opt: &str| {
        probe_err_out(
            json,
            ERR_CLI_DUPLICATE_OPTION,
            &format!("duplicate option `{opt}` for `{LABEL}`"),
            ExitIdentity::DUPLICATE_OPTION,
        )
    };

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if !raw.starts_with('-') {
            return Err(probe_err_out(
                json,
                ERR_CLI_UNEXPECTED_POSITIONAL,
                &format!(
                    "unexpected positional argument `{}` for `{LABEL}`",
                    redact_value_or_digest(raw)
                ),
                ExitIdentity::UNEXPECTED_POSITIONAL,
            ));
        }
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                if v.is_empty() {
                    return Err(probe_err_out(
                        json,
                        ERR_CLI_MALFORMED_VALUE,
                        &format!("empty value for `{name}` in `{LABEL}`"),
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = tokens.get(*idx) else {
                return Err(probe_err_out(
                    json,
                    ERR_CLI_MISSING_VALUE,
                    &format!("missing value for `{name}` in `{LABEL}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            if tok.as_str().is_empty() {
                return Err(probe_err_out(
                    json,
                    ERR_CLI_MALFORMED_VALUE,
                    &format!("empty value for `{name}` in `{LABEL}`"),
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
            Ok(tok.as_str().to_owned())
        };

        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(dup("--root"));
                }
                root = Some(PathBuf::from(next_val(&mut i, "--root")?));
            }
            "--provider" => {
                if provider.is_some() {
                    return Err(dup("--provider"));
                }
                provider = Some(next_val(&mut i, "--provider")?);
            }
            "--base-url" => {
                if base_url.is_some() {
                    return Err(dup("--base-url"));
                }
                base_url = Some(next_val(&mut i, "--base-url")?);
            }
            "--model" => {
                if model.is_some() {
                    return Err(dup("--model"));
                }
                model = Some(next_val(&mut i, "--model")?);
            }
            "--secret-id" => {
                if secret_id.is_some() {
                    return Err(dup("--secret-id"));
                }
                secret_id = Some(next_val(&mut i, "--secret-id")?);
            }
            "--passphrase-file" => {
                if let Some((_, prev_flag)) = &passphrase_file {
                    return Err(if *prev_flag == "--passphrase-file" {
                        dup("--passphrase-file")
                    } else {
                        probe_err_out(
                            json,
                            ERR_CLI_DUPLICATE_OPTION,
                            "`--passphrase-file` and `--vault-passphrase-file` are synonyms and cannot both be specified for `fss observer probe`",
                            ExitIdentity::DUPLICATE_OPTION,
                        )
                    });
                }
                passphrase_file = Some((
                    PathBuf::from(next_val(&mut i, "--passphrase-file")?),
                    "--passphrase-file",
                ));
            }
            "--vault-passphrase-file" => {
                if let Some((_, prev_flag)) = &passphrase_file {
                    return Err(if *prev_flag == "--vault-passphrase-file" {
                        dup("--vault-passphrase-file")
                    } else {
                        probe_err_out(
                            json,
                            ERR_CLI_DUPLICATE_OPTION,
                            "`--passphrase-file` and `--vault-passphrase-file` are synonyms and cannot both be specified for `fss observer probe`",
                            ExitIdentity::DUPLICATE_OPTION,
                        )
                    });
                }
                passphrase_file = Some((
                    PathBuf::from(next_val(&mut i, "--vault-passphrase-file")?),
                    "--vault-passphrase-file",
                ));
            }
            "--ca-pem" => {
                if ca_pem.is_some() {
                    return Err(dup("--ca-pem"));
                }
                ca_pem = Some(PathBuf::from(next_val(&mut i, "--ca-pem")?));
            }
            "--pin-spki" => {
                if pin_spki.is_some() {
                    return Err(dup("--pin-spki"));
                }
                pin_spki = Some(next_val(&mut i, "--pin-spki")?);
            }
            "--timeout-ms" => {
                if timeout_ms.is_some() {
                    return Err(dup("--timeout-ms"));
                }
                let raw_ms = next_val(&mut i, "--timeout-ms")?;
                let parsed = parse_probe_timeout_ms(&raw_ms).map_err(|reason| {
                    probe_err_out(
                        json,
                        ERR_CLI_MALFORMED_VALUE,
                        reason,
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
                timeout_ms = Some(parsed);
            }
            "--principal" => {
                if principal.is_some() {
                    return Err(dup("--principal"));
                }
                principal = Some(next_val(&mut i, "--principal")?);
            }
            "--allow-live-probe" => {
                set_probe_bool_flag(&mut allow_live_probe, "--allow-live-probe", inline, json)?;
            }
            "--allow-unpinned-lab-alias" => {
                set_probe_bool_flag(
                    &mut allow_unpinned_lab_alias,
                    "--allow-unpinned-lab-alias",
                    inline,
                    json,
                )?;
            }
            "--allow-insecure-loopback-sidecar" => {
                set_probe_bool_flag(
                    &mut allow_insecure_loopback_sidecar,
                    "--allow-insecure-loopback-sidecar",
                    inline,
                    json,
                )?;
            }
            "--lan-no-auth" => {
                set_probe_bool_flag(&mut lan_no_auth, "--lan-no-auth", inline, json)?;
            }
            "--json" => {
                set_probe_bool_flag(&mut seen_json, "--json", inline, json)?;
            }
            other => {
                return Err(probe_err_out(
                    json,
                    ERR_CLI_UNKNOWN_OPTION,
                    &format!(
                        "unknown option `{}` for `{LABEL}`",
                        redact_unknown_option(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(root) = root else {
        return Err(probe_err_out(
            json,
            ERR_CLI_MISSING_VALUE,
            "`fss observer probe` requires `--root <dir>`",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    let Some(provider) = provider else {
        return Err(probe_err_out(
            json,
            ERR_CLI_MISSING_VALUE,
            "`fss observer probe` requires `--provider <id>`",
            ExitIdentity::MISSING_VALUE,
        ));
    };

    Ok(ObserverProbeOpts {
        root,
        provider,
        base_url,
        model,
        secret_id,
        passphrase_file: passphrase_file.map(|(p, _)| p),
        ca_pem,
        pin_spki,
        timeout_ms,
        principal: principal.unwrap_or_else(|| "principal:local-operator".to_owned()),
        allow_live_probe,
        allow_unpinned_lab_alias,
        allow_insecure_loopback_sidecar,
        lan_no_auth,
        json: seen_json,
    })
}

struct ObserverStatusOpts {
    root: PathBuf,
    socket: Option<PathBuf>,
    json: bool,
}

struct ObserverResetOpts {
    root: PathBuf,
    camera: String,
    reason: String,
    socket: Option<PathBuf>,
    json: bool,
}

struct ObserverAuditEgressOpts {
    root: PathBuf,
    last: String,
    socket: Option<PathBuf>,
    json: bool,
}

struct ManifestPermissionsReport {
    status: &'static str,
    warning: Option<String>,
}

enum ObserverIpcConnectError {
    Offline(String),
    Fatal {
        code: String,
        message: String,
        exit: ExitIdentity,
    },
}

#[derive(Default)]
struct ProviderAuditSummary {
    frames_sent: u64,
    bytes_sent: u64,
    cost_micro_usd: u64,
    opt_out_frames_sent: u64,
}

struct AuditCumulativeTotals {
    frames_sent: u64,
    frames_admitted: u64,
}

struct AuditEgressReport {
    source: &'static str,
    offline_notice: Option<&'static str>,
    window: String,
    since_unix_ns: i128,
    frames_sent: u64,
    total_frames_sent_cumulative: u64,
    frames_admitted: u64,
    bytes_sent: u64,
    masked_frames_sent: u64,
    mask_binding_digests: Vec<String>,
    opt_out_frames_sent: u64,
    total_cost_micro_usd: u64,
    biometric_queries_sent: u64,
    manifest: ManifestPermissionsReport,
    records_count: u64,
    window_records_cap: usize,
    audit_records_truncated: bool,
    providers: BTreeMap<String, ProviderAuditSummary>,
}

fn has_secret_stem_assignment(lower: &str, stem: &str, allow_whitespace_scheme: bool) -> bool {
    let mut rest = lower;
    while let Some(pos) = rest.find(stem) {
        let after = &rest[pos + stem.len()..];
        if allow_whitespace_scheme
            && after
                .as_bytes()
                .first()
                .is_some_and(|b| matches!(b, b' ' | b'\t'))
        {
            return true;
        }
        let trimmed = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.starts_with('=') || trimmed.starts_with(':') {
            return true;
        }
        rest = after;
    }
    false
}

fn contains_secret_pattern(raw: &str) -> bool {
    if contains_inline_uri_credentials(raw) {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    const AUTH_SCHEME_STEMS: &[&str] = &["bearer", "basic"];
    const SECRET_ASSIGN_STEMS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "authorization",
    ];
    const TOKEN_PREFIX_MARKERS: &[&str] = &[
        "sk_live",
        "sk_test",
        "sk-",
        "aiza",
        "ghp_",
        "github_pat_",
        "gho_",
        "xoxb-",
    ];
    if AUTH_SCHEME_STEMS
        .iter()
        .any(|stem| has_secret_stem_assignment(&lower, stem, true))
        || SECRET_ASSIGN_STEMS
            .iter()
            .any(|stem| has_secret_stem_assignment(&lower, stem, false))
        || TOKEN_PREFIX_MARKERS.iter().any(|m| lower.contains(m))
    {
        return true;
    }
    lower
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | ':' | ',' | ';'))
        .any(|tok| tok.starts_with("eyj") && tok.contains('.'))
}

fn parse_audit_window_ns(raw: &str) -> Result<(u64, String), &'static str> {
    let Some((&unit, digit_bytes)) = raw.as_bytes().split_last() else {
        return Err(
            "`--last` must be a positive integer followed by `s`, `m`, `h`, or `d` (max 365d)",
        );
    };
    let multiplier_secs = match unit {
        b's' => 1_u64,
        b'm' => SECONDS_PER_MINUTE_U64,
        b'h' => SECONDS_PER_HOUR_U64,
        b'd' => SECONDS_PER_DAY_U64,
        _ => return Err("`--last` unit must be one of `s`, `m`, `h`, or `d`"),
    };
    if digit_bytes.is_empty() || !digit_bytes.iter().all(u8::is_ascii_digit) {
        return Err(
            "`--last` must contain only ASCII digits before its unit (`s`, `m`, `h`, or `d`)",
        );
    }
    let digits =
        core::str::from_utf8(digit_bytes).map_err(|_| "`--last` duration must be valid ASCII")?;
    let count = digits
        .parse::<u64>()
        .map_err(|_| "`--last` duration overflows u64")?;
    if count == 0 {
        return Err("`--last` duration must be greater than zero");
    }
    let total_ns = count
        .checked_mul(multiplier_secs)
        .and_then(|secs| secs.checked_mul(NS_PER_SECOND_U64))
        .ok_or("`--last` duration overflows u64 nanoseconds")?;
    if total_ns > MAX_AUDIT_WINDOW_NS {
        return Err("`--last` duration exceeds maximum window of 365d");
    }
    Ok((total_ns, format!("{count}{}", char::from(unit))))
}

fn format_fixed_decimal(val: u128, scale_digits: u32) -> String {
    if scale_digits == 0 {
        return val.to_string();
    }
    let width = scale_digits as usize;
    if let Some(scale) = 10_u128.checked_pow(scale_digits) {
        let whole = val / scale;
        let frac = val % scale;
        format!("{whole}.{frac:0width$}")
    } else {
        let raw = val.to_string();
        let pad = width.saturating_sub(raw.len());
        let mut out = String::with_capacity(2 + pad + raw.len());
        out.push_str("0.");
        for _ in 0..pad {
            out.push('0');
        }
        out.push_str(&raw);
        out
    }
}

fn format_bytes_mib(bytes_sent: u64) -> String {
    let mib_hundredths = u128::from(bytes_sent).saturating_mul(100) / BYTES_PER_MIB_U128;
    format_fixed_decimal(mib_hundredths, 2)
}

fn format_pct_bps(numerator: u64, denominator: u64) -> String {
    if denominator == 0 {
        return "0.00%".to_owned();
    }
    let clamped = numerator.min(denominator);
    let hundredths = u128::from(clamped).saturating_mul(10_000) / u128::from(denominator);
    format!("{}%", format_fixed_decimal(hundredths, 2))
}

fn read_ops_opt_value(
    tokens: &[ArgToken],
    idx: &mut usize,
    inline: Option<&str>,
    name: &str,
    label: &str,
    json: bool,
    err_schema: &str,
) -> Result<String, (String, ExitIdentity)> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(err_out_with_schema(
                json,
                err_schema,
                ERR_CLI_MALFORMED_VALUE,
                &format!("empty value for `{name}` in `{label}`"),
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        return Ok(val.to_owned());
    }
    *idx += 1;
    let Some(tok) = tokens.get(*idx) else {
        return Err(err_out_with_schema(
            json,
            err_schema,
            ERR_CLI_MISSING_VALUE,
            &format!("missing value for `{name}` in `{label}`"),
            ExitIdentity::MISSING_VALUE,
        ));
    };
    if tok.as_str().is_empty() {
        return Err(err_out_with_schema(
            json,
            err_schema,
            ERR_CLI_MALFORMED_VALUE,
            &format!("empty value for `{name}` in `{label}`"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    Ok(tok.as_str().to_owned())
}

fn ops_dup_err(json: bool, err_schema: &str, opt: &str, label: &str) -> (String, ExitIdentity) {
    err_out_with_schema(
        json,
        err_schema,
        ERR_CLI_DUPLICATE_OPTION,
        &format!("duplicate option `{opt}` for `{label}`"),
        ExitIdentity::DUPLICATE_OPTION,
    )
}

fn ops_missing_err(json: bool, err_schema: &str, opt: &str, label: &str) -> (String, ExitIdentity) {
    err_out_with_schema(
        json,
        err_schema,
        ERR_CLI_MISSING_VALUE,
        &format!("`{label}` requires `{opt}`"),
        ExitIdentity::MISSING_VALUE,
    )
}

fn parse_status_opts(
    tokens: &[ArgToken],
    json: bool,
) -> Result<ObserverStatusOpts, (String, ExitIdentity)> {
    const LABEL: &str = "fss observer status";
    const SCHEMA: &str = OBSERVER_STATUS_CLI_ERROR_SCHEMA;
    let mut root: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut seen_json = false;

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if !raw.starts_with('-') {
            return Err(err_out_with_schema(
                json,
                SCHEMA,
                ERR_CLI_UNEXPECTED_POSITIONAL,
                &format!(
                    "unexpected positional argument `{}` for `{LABEL}`",
                    redact_value_or_digest(raw)
                ),
                ExitIdentity::UNEXPECTED_POSITIONAL,
            ));
        }
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--root", LABEL));
                }
                root = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--root", LABEL, json, SCHEMA,
                )?));
            }
            "--socket" => {
                if socket.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--socket", LABEL));
                }
                socket = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--socket", LABEL, json, SCHEMA,
                )?));
            }
            "--json" => {
                if inline.is_some() {
                    return Err(err_out_with_schema(
                        json,
                        SCHEMA,
                        ERR_CLI_MALFORMED_VALUE,
                        "`--json` does not accept a value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_json {
                    return Err(ops_dup_err(json, SCHEMA, "--json", LABEL));
                }
                seen_json = true;
            }
            other => {
                return Err(err_out_with_schema(
                    json,
                    SCHEMA,
                    ERR_CLI_UNKNOWN_OPTION,
                    &format!(
                        "unknown option `{}` for `{LABEL}`",
                        redact_unknown_option(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(root) = root else {
        return Err(ops_missing_err(json, SCHEMA, "--root <dir>", LABEL));
    };
    Ok(ObserverStatusOpts {
        root,
        socket,
        json: json || seen_json,
    })
}

fn parse_reset_opts(
    tokens: &[ArgToken],
    json: bool,
) -> Result<ObserverResetOpts, (String, ExitIdentity)> {
    const LABEL: &str = "fss observer reset";
    const SCHEMA: &str = OBSERVER_RESET_CLI_ERROR_SCHEMA;
    let mut root: Option<PathBuf> = None;
    let mut camera: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut socket: Option<PathBuf> = None;
    let mut seen_json = false;

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if !raw.starts_with('-') {
            return Err(err_out_with_schema(
                json,
                SCHEMA,
                ERR_CLI_UNEXPECTED_POSITIONAL,
                &format!(
                    "unexpected positional argument `{}` for `{LABEL}`",
                    redact_value_or_digest(raw)
                ),
                ExitIdentity::UNEXPECTED_POSITIONAL,
            ));
        }
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--root", LABEL));
                }
                root = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--root", LABEL, json, SCHEMA,
                )?));
            }
            "--camera" => {
                if camera.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--camera", LABEL));
                }
                camera = Some(read_ops_opt_value(
                    tokens, &mut i, inline, "--camera", LABEL, json, SCHEMA,
                )?);
            }
            "--reason" => {
                if reason.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--reason", LABEL));
                }
                reason = Some(read_ops_opt_value(
                    tokens, &mut i, inline, "--reason", LABEL, json, SCHEMA,
                )?);
            }
            "--socket" => {
                if socket.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--socket", LABEL));
                }
                socket = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--socket", LABEL, json, SCHEMA,
                )?));
            }
            "--json" => {
                if inline.is_some() {
                    return Err(err_out_with_schema(
                        json,
                        SCHEMA,
                        ERR_CLI_MALFORMED_VALUE,
                        "`--json` does not accept a value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_json {
                    return Err(ops_dup_err(json, SCHEMA, "--json", LABEL));
                }
                seen_json = true;
            }
            other => {
                return Err(err_out_with_schema(
                    json,
                    SCHEMA,
                    ERR_CLI_UNKNOWN_OPTION,
                    &format!(
                        "unknown option `{}` for `{LABEL}`",
                        redact_unknown_option(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(root) = root else {
        return Err(ops_missing_err(json, SCHEMA, "--root <dir>", LABEL));
    };
    let Some(camera) = camera else {
        return Err(ops_missing_err(json, SCHEMA, "--camera <id>", LABEL));
    };
    let Some(reason) = reason else {
        return Err(ops_missing_err(json, SCHEMA, "--reason <text>", LABEL));
    };
    Ok(ObserverResetOpts {
        root,
        camera,
        reason,
        socket,
        json: json || seen_json,
    })
}

fn parse_audit_egress_opts(
    tokens: &[ArgToken],
    json: bool,
) -> Result<ObserverAuditEgressOpts, (String, ExitIdentity)> {
    const LABEL: &str = "fss observer audit-egress";
    const SCHEMA: &str = OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA;
    let mut root: Option<PathBuf> = None;
    let mut last: Option<String> = None;
    let mut socket: Option<PathBuf> = None;
    let mut seen_json = false;

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if !raw.starts_with('-') {
            return Err(err_out_with_schema(
                json,
                SCHEMA,
                ERR_CLI_UNEXPECTED_POSITIONAL,
                &format!(
                    "unexpected positional argument `{}` for `{LABEL}`",
                    redact_value_or_digest(raw)
                ),
                ExitIdentity::UNEXPECTED_POSITIONAL,
            ));
        }
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--root", LABEL));
                }
                root = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--root", LABEL, json, SCHEMA,
                )?));
            }
            "--last" => {
                if last.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--last", LABEL));
                }
                last = Some(read_ops_opt_value(
                    tokens, &mut i, inline, "--last", LABEL, json, SCHEMA,
                )?);
            }
            "--socket" => {
                if socket.is_some() {
                    return Err(ops_dup_err(json, SCHEMA, "--socket", LABEL));
                }
                socket = Some(PathBuf::from(read_ops_opt_value(
                    tokens, &mut i, inline, "--socket", LABEL, json, SCHEMA,
                )?));
            }
            "--json" => {
                if inline.is_some() {
                    return Err(err_out_with_schema(
                        json,
                        SCHEMA,
                        ERR_CLI_MALFORMED_VALUE,
                        "`--json` does not accept a value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_json {
                    return Err(ops_dup_err(json, SCHEMA, "--json", LABEL));
                }
                seen_json = true;
            }
            other => {
                return Err(err_out_with_schema(
                    json,
                    SCHEMA,
                    ERR_CLI_UNKNOWN_OPTION,
                    &format!(
                        "unknown option `{}` for `{LABEL}`",
                        redact_unknown_option(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(root) = root else {
        return Err(ops_missing_err(json, SCHEMA, "--root <dir>", LABEL));
    };
    Ok(ObserverAuditEgressOpts {
        root,
        last: last.unwrap_or_else(|| DEFAULT_AUDIT_WINDOW.to_owned()),
        socket,
        json: json || seen_json,
    })
}

fn resolve_observer_ipc_root(
    root: &Path,
    socket_override: Option<&Path>,
) -> Result<PathBuf, ObserverIpcConnectError> {
    let Some(explicit) = socket_override else {
        return Ok(root.to_path_buf());
    };
    let raw_bytes = explicit.as_os_str().as_encoded_bytes();
    let has_trailing_sep = raw_bytes.ends_with(b"/") || raw_bytes.ends_with(b"\\");
    let ipc_root = if !has_trailing_sep
        && explicit.file_name().and_then(|n| n.to_str()) == Some(DAEMON_SOCKET_NAME)
        && let Some(run_dir) = explicit.parent()
        && run_dir.file_name().and_then(|n| n.to_str()) == Some(RUN_DIR_NAME)
        && let Some(parent_root) = run_dir.parent()
    {
        if parent_root.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent_root.to_path_buf()
        }
    } else {
        return Err(ObserverIpcConnectError::Fatal {
            code: ERR_CLI_MALFORMED_VALUE.to_owned(),
            message: format!(
                "explicit `--socket` must use the canonical `<ipc-root>/{RUN_DIR_NAME}/{DAEMON_SOCKET_NAME}` path"
            ),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    };
    validate_deployment_root(&ipc_root).map_err(|err| ObserverIpcConnectError::Fatal {
        code: err.code.to_owned(),
        message: err.message,
        exit: err.exit,
    })?;
    let run_dir = ipc_root.join(RUN_DIR_NAME);
    match fs::symlink_metadata(&run_dir) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(ObserverIpcConnectError::Fatal {
                code: ERR_SECRET_PERMISSION_DENIED_001.to_owned(),
                message: format!(
                    "explicit `--socket` parent `{RUN_DIR_NAME}` must be a regular non-symlink directory"
                ),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(ObserverIpcConnectError::Offline(
                IpcError::daemon_offline(
                    &ipc_root,
                    explicit,
                    "explicit daemon runtime directory does not exist",
                )
                .to_string(),
            ));
        }
        Err(err) => {
            return Err(ObserverIpcConnectError::Fatal {
                code: ERR_DAEMON_IO_001.to_owned(),
                message: format!("cannot inspect explicit `--socket` runtime directory: {err}"),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
    }
    let sock_path = run_dir.join(DAEMON_SOCKET_NAME);
    match fs::symlink_metadata(&sock_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ObserverIpcConnectError::Fatal {
            code: ERR_SECRET_PERMISSION_DENIED_001.to_owned(),
            message: format!(
                "explicit `--socket` `{DAEMON_SOCKET_NAME}` must not be a symbolic link"
            ),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }),
        Ok(_) => Ok(ipc_root),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(ObserverIpcConnectError::Offline(
            IpcError::daemon_offline(
                &ipc_root,
                &sock_path,
                "explicit daemon socket path does not exist",
            )
            .to_string(),
        )),
        Err(err) => Err(ObserverIpcConnectError::Fatal {
            code: ERR_DAEMON_IO_001.to_owned(),
            message: format!("cannot inspect explicit `--socket` path: {err}"),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }),
    }
}

fn connect_observer_ipc(
    root: &Path,
    socket_override: Option<&Path>,
    capabilities: Vec<String>,
) -> Result<IpcClient, ObserverIpcConnectError> {
    let ipc_root = resolve_observer_ipc_root(root, socket_override)?;
    let descriptor = match DaemonRuntimeDescriptor::read_from_root(&ipc_root) {
        Ok(desc) => desc,
        Err(DaemonError::Ipc(err @ IpcError::DaemonOffline { .. })) => {
            return Err(ObserverIpcConnectError::Offline(err.to_string()));
        }
        Err(err) => {
            return Err(ObserverIpcConnectError::Fatal {
                code: err.error_id().to_owned(),
                message: err.to_string(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
    };
    let principal = PrincipalId::parse(DEFAULT_OBSERVER_PRINCIPAL).map_err(|_| {
        ObserverIpcConnectError::Fatal {
            code: ERR_CLI_MALFORMED_VALUE.to_owned(),
            message: "internal default principal identifier is invalid".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }
    })?;
    IpcClient::connect(IpcClientConfig {
        deployment_root: ipc_root,
        deployment_id: descriptor.site_id,
        contract_basis_digest: descriptor.contract_basis_digest,
        principal,
        capabilities,
        io_timeout: OBSERVER_IPC_IO_TIMEOUT,
    })
    .map_err(|err| match err {
        IpcError::DaemonOffline { .. }
        | IpcError::Io {
            kind: io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound,
            ..
        } => ObserverIpcConnectError::Offline(err.to_string()),
        other => ObserverIpcConnectError::Fatal {
            code: other.error_id().to_owned(),
            message: other.to_string(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        },
    })
}

#[cfg(unix)]
fn is_daemon_io_not_found(detail: &str) -> bool {
    detail == io::Error::from_raw_os_error(nix::libc::ENOENT).to_string()
}

#[cfg(not(unix))]
fn is_daemon_io_not_found(detail: &str) -> bool {
    detail == io::Error::from(io::ErrorKind::NotFound).to_string()
}

fn inspect_manifest_permissions(root: &Path) -> ManifestPermissionsReport {
    let manifest_path = root.join("site.json");
    match check_manifest_file_permissions(&manifest_path) {
        Ok(()) => ManifestPermissionsReport {
            status: "ok",
            warning: None,
        },
        Err(DaemonError::InvalidManifest { detail }) => ManifestPermissionsReport {
            status: "insecure",
            warning: Some(detail),
        },
        Err(DaemonError::Io { operation, detail }) => {
            if operation == "open_observer_manifest" && is_daemon_io_not_found(&detail) {
                ManifestPermissionsReport {
                    status: "missing",
                    warning: None,
                }
            } else {
                ManifestPermissionsReport {
                    status: "insecure",
                    warning: Some(format!("cannot inspect site.json ({operation}): {detail}")),
                }
            }
        }
        Err(err) => ManifestPermissionsReport {
            status: "insecure",
            warning: Some(format!(
                "site.json permission check failed ({})",
                err.error_id()
            )),
        },
    }
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn load_offline_observer_site_config(
    root: &Path,
) -> Result<Option<ObserverSiteConfig>, DaemonError> {
    use std::fs::OpenOptions;
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let path = root.join("site.json");
    let pre_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DaemonError::io("stat_offline_site_manifest", err)),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(DaemonError::InvalidManifest {
            detail: "site.json must be a regular non-symlink file".to_owned(),
        });
    }
    if pre_meta.len() > MAX_OFFLINE_SITE_MANIFEST_BYTES {
        return Err(DaemonError::InvalidManifest {
            detail: format!(
                "site.json exceeds maximum allowed size of {MAX_OFFLINE_SITE_MANIFEST_BYTES} bytes"
            ),
        });
    }
    let mut open_opts = OpenOptions::new();
    open_opts
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = match open_opts.open(&path) {
        Ok(file) => file,
        Err(err) if err.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(DaemonError::InvalidManifest {
                detail: "site.json must be a regular non-symlink file".to_owned(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(DaemonError::InvalidManifest {
                detail: "site.json identity changed during open (TOCTOU)".to_owned(),
            });
        }
        Err(err) => return Err(DaemonError::io("open_offline_site_manifest", err)),
    };
    let opened_meta = file
        .metadata()
        .map_err(|err| DaemonError::io("fstat_offline_site_manifest", err))?;
    if !opened_meta.file_type().is_file()
        || (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino())
    {
        return Err(DaemonError::InvalidManifest {
            detail: "site.json identity changed or is not a regular file during open".to_owned(),
        });
    }
    if opened_meta.len() > MAX_OFFLINE_SITE_MANIFEST_BYTES {
        return Err(DaemonError::InvalidManifest {
            detail: format!(
                "site.json exceeds maximum allowed size of {MAX_OFFLINE_SITE_MANIFEST_BYTES} bytes"
            ),
        });
    }
    let mut buf = Vec::new();
    file.take(MAX_OFFLINE_SITE_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| DaemonError::io("read_offline_site_manifest", err))?;
    if !u64::try_from(buf.len()).is_ok_and(|n| n <= MAX_OFFLINE_SITE_MANIFEST_BYTES) {
        return Err(DaemonError::InvalidManifest {
            detail: format!(
                "site.json exceeds maximum allowed size of {MAX_OFFLINE_SITE_MANIFEST_BYTES} bytes"
            ),
        });
    }
    let text = String::from_utf8(buf).map_err(|_| DaemonError::InvalidManifest {
        detail: "site.json must contain valid UTF-8 text".to_owned(),
    })?;
    let value = json_input::parse(&text).map_err(|_| DaemonError::InvalidManifest {
        detail: "site.json is not valid bounded JSON".to_owned(),
    })?;
    let obj = value.object().ok_or_else(|| DaemonError::InvalidManifest {
        detail: "site.json top-level JSON value must be an object".to_owned(),
    })?;
    parse_observer_site_config_from_object(obj)
}

/// Fails closed on non-Unix targets where POSIX `O_NOFOLLOW` and `(dev, ino)` verification are
/// unavailable for offline `site.json` loading.
#[cfg(not(unix))]
fn load_offline_observer_site_config(
    _root: &Path,
) -> Result<Option<ObserverSiteConfig>, DaemonError> {
    Err(DaemonError::InvalidManifest {
        detail:
            "offline site.json symlink/identity enforcement requires a Unix target (fail-closed)"
                .to_owned(),
    })
}

fn build_offline_status_snapshot(
    persisted: &PersistedObserverBudget,
    site_cfg: Option<&ObserverSiteConfig>,
) -> ObserverStatusSnapshot {
    let budget_cfg = site_cfg.map(|cfg| cfg.budget.clone()).unwrap_or_default();
    let rung = persisted.current_rung(&budget_cfg);
    let mut sensor_ids = BTreeSet::new();
    if let Some(cfg) = site_cfg {
        for wc in &cfg.watch_contracts {
            sensor_ids.insert(wc.sensor_id.clone());
        }
    }
    for sensor_id in persisted.per_camera_daily_spend.keys() {
        sensor_ids.insert(sensor_id.clone());
    }
    let cameras: Vec<ObserverCameraStatusSnapshot> = sensor_ids
        .into_iter()
        .take(MAX_IPC_OBSERVER_CAMERAS)
        .map(|sensor_id| {
            let contract = site_cfg.and_then(|cfg| {
                cfg.watch_contracts
                    .iter()
                    .find(|wc| wc.sensor_id == sensor_id)
            });
            let mode =
                contract.map_or_else(|| "offline".to_owned(), |wc| wc.mode.as_str().to_owned());
            let active_provider_id = contract
                .and_then(|wc| wc.provider_chain.first())
                .cloned()
                .unwrap_or_default();
            let spend = persisted
                .per_camera_daily_spend
                .get(&sensor_id)
                .copied()
                .unwrap_or(0);
            let daily_cap_micro_usd = budget_cfg
                .per_camera_daily_caps_micro_usd
                .get(&sensor_id)
                .copied()
                .unwrap_or(0);
            ObserverCameraStatusSnapshot {
                sensor_id,
                mode,
                active_provider_id,
                active_tier: String::new(),
                session_id: None,
                memory_epoch: 0,
                mask_epoch: 0,
                mask_binding_digest: None,
                connected: false,
                frames_sent: 0,
                frames_admitted: 0,
                frames_dropped_queue: 0,
                frames_dropped_shaper: 0,
                frames_dropped_stale_mask: 0,
                bytes_sent: 0,
                beats_received: 0,
                beats_dropped_stale: 0,
                reset_count: 0,
                last_reset_reason: None,
                daily_spend_micro_usd: spend,
                daily_cap_micro_usd,
                pre_roll_len: 0,
                opt_out_frames_sent: 0,
                lease_expires_at_ns: None,
                last_error_id: None,
            }
        })
        .collect();
    ObserverStatusSnapshot {
        request_id: 0,
        configured: site_cfg.is_some(),
        budget_rung: rung.as_u8(),
        budget_rung_label: rung.label().to_owned(),
        session_spend_micro_usd: persisted.session_spend_micro_usd,
        session_cap_micro_usd: budget_cfg.session_cap_micro_usd,
        daily_spend_micro_usd: persisted.daily_spend_micro_usd,
        daily_cap_micro_usd: budget_cfg.daily_cap_micro_usd,
        monthly_spend_micro_usd: persisted.monthly_spend_micro_usd,
        monthly_cap_micro_usd: budget_cfg.monthly_cap_micro_usd,
        high_loss_reserve_pct: budget_cfg.high_loss_reserve_pct,
        daily_exceeds_monthly_warning: budget_cfg.daily_exceeds_monthly_warning(),
        max_egress_kbps: budget_cfg.max_egress_kbps,
        total_frames_sent: persisted.total_frames_sent,
        total_frames_admitted: persisted.total_frames_admitted,
        total_bytes_sent: persisted.total_bytes_sent,
        total_masked_frames_sent: persisted.total_masked_frames_sent,
        total_opt_out_frames_sent: persisted.total_opt_out_frames_sent,
        biometric_queries_sent: 0,
        egress_audit_records: Vec::new(),
        cameras,
    }
}

fn render_camera_status_json(cam: &ObserverCameraStatusSnapshot) -> String {
    let mask_digest = cam.mask_binding_digest.map(|d| d.to_text());
    let lease_expires = cam
        .lease_expires_at_ns
        .map_or_else(|| "null".to_owned(), |ts| ts.to_string());
    object(&[
        ("sensor_id", string(&cam.sensor_id)),
        ("mode", string(&cam.mode)),
        ("active_provider_id", string(&cam.active_provider_id)),
        ("active_tier", string(&cam.active_tier)),
        ("session_id", optional_string(cam.session_id.as_deref())),
        ("memory_epoch", cam.memory_epoch.to_string()),
        ("mask_epoch", cam.mask_epoch.to_string()),
        (
            "mask_binding_digest",
            optional_string(mask_digest.as_deref()),
        ),
        ("connected", cam.connected.to_string()),
        ("frames_sent", cam.frames_sent.to_string()),
        ("frames_admitted", cam.frames_admitted.to_string()),
        ("frames_dropped_queue", cam.frames_dropped_queue.to_string()),
        (
            "frames_dropped_shaper",
            cam.frames_dropped_shaper.to_string(),
        ),
        (
            "frames_dropped_stale_mask",
            cam.frames_dropped_stale_mask.to_string(),
        ),
        ("bytes_sent", cam.bytes_sent.to_string()),
        ("beats_received", cam.beats_received.to_string()),
        ("beats_dropped_stale", cam.beats_dropped_stale.to_string()),
        ("reset_count", cam.reset_count.to_string()),
        (
            "last_reset_reason",
            optional_string(cam.last_reset_reason.as_deref()),
        ),
        (
            "daily_spend_micro_usd",
            cam.daily_spend_micro_usd.to_string(),
        ),
        ("daily_cap_micro_usd", cam.daily_cap_micro_usd.to_string()),
        ("pre_roll_len", cam.pre_roll_len.to_string()),
        ("opt_out_frames_sent", cam.opt_out_frames_sent.to_string()),
        ("lease_expires_at_ns", lease_expires),
        (
            "last_error_id",
            optional_string(cam.last_error_id.as_deref()),
        ),
    ])
}

fn render_observer_status_output(
    json: bool,
    source: &str,
    offline_notice: Option<&str>,
    snapshot: &ObserverStatusSnapshot,
    manifest: &ManifestPermissionsReport,
) -> String {
    let total_usd = format_fixed_decimal(u128::from(snapshot.daily_spend_micro_usd), 6);
    if json {
        let camera_rows: Vec<String> = snapshot
            .cameras
            .iter()
            .take(MAX_IPC_OBSERVER_CAMERAS)
            .map(render_camera_status_json)
            .collect();
        return object(&[
            ("schema", string(OBSERVER_STATUS_CLI_RESPONSE_SCHEMA)),
            ("source", string(source)),
            ("offline_notice", optional_string(offline_notice)),
            ("configured", snapshot.configured.to_string()),
            ("budget_rung", snapshot.budget_rung.to_string()),
            ("budget_rung_label", string(&snapshot.budget_rung_label)),
            (
                "session_spend_micro_usd",
                snapshot.session_spend_micro_usd.to_string(),
            ),
            (
                "session_cap_micro_usd",
                snapshot.session_cap_micro_usd.to_string(),
            ),
            (
                "daily_spend_micro_usd",
                snapshot.daily_spend_micro_usd.to_string(),
            ),
            (
                "daily_cap_micro_usd",
                snapshot.daily_cap_micro_usd.to_string(),
            ),
            (
                "monthly_spend_micro_usd",
                snapshot.monthly_spend_micro_usd.to_string(),
            ),
            (
                "monthly_cap_micro_usd",
                snapshot.monthly_cap_micro_usd.to_string(),
            ),
            ("daily_usd", string(&total_usd)),
            ("total_usd", string(&total_usd)),
            (
                "high_loss_reserve_pct",
                snapshot.high_loss_reserve_pct.to_string(),
            ),
            (
                "daily_exceeds_monthly_warning",
                snapshot.daily_exceeds_monthly_warning.to_string(),
            ),
            ("max_egress_kbps", snapshot.max_egress_kbps.to_string()),
            ("total_frames_sent", snapshot.total_frames_sent.to_string()),
            (
                "total_frames_admitted",
                snapshot.total_frames_admitted.to_string(),
            ),
            ("total_bytes_sent", snapshot.total_bytes_sent.to_string()),
            (
                "total_masked_frames_sent",
                snapshot.total_masked_frames_sent.to_string(),
            ),
            (
                "total_opt_out_frames_sent",
                snapshot.total_opt_out_frames_sent.to_string(),
            ),
            (
                "biometric_queries_sent",
                snapshot.biometric_queries_sent.to_string(),
            ),
            ("manifest_permissions", string(manifest.status)),
            (
                "manifest_warning",
                optional_string(manifest.warning.as_deref()),
            ),
            ("cameras", array(&camera_rows)),
        ]);
    }

    let mib = format_bytes_mib(snapshot.total_bytes_sent);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "observer status: source={source} configured={} budget_rung={} ({}) total_usd={total_usd} manifest_permissions={} biometric_queries_sent={}",
        snapshot.configured,
        snapshot.budget_rung,
        snapshot.budget_rung_label,
        manifest.status,
        snapshot.biometric_queries_sent,
    );
    if let Some(notice) = offline_notice {
        let _ = writeln!(out, "notice: {notice}");
    }
    if let Some(warning) = &manifest.warning {
        let _ = writeln!(out, "warning: {warning}");
    }
    let _ = writeln!(
        out,
        "budget_micro_usd: session={}/{} daily={}/{} monthly={}/{} high_loss_reserve_pct={} max_egress_kbps={}",
        snapshot.session_spend_micro_usd,
        snapshot.session_cap_micro_usd,
        snapshot.daily_spend_micro_usd,
        snapshot.daily_cap_micro_usd,
        snapshot.monthly_spend_micro_usd,
        snapshot.monthly_cap_micro_usd,
        snapshot.high_loss_reserve_pct,
        snapshot.max_egress_kbps,
    );
    if snapshot.daily_exceeds_monthly_warning {
        let _ = writeln!(
            out,
            "warning: configured daily budget cap times 30 exceeds monthly budget cap"
        );
    }
    let total_cameras = snapshot.cameras.len();
    let shown = total_cameras.min(MAX_IPC_OBSERVER_CAMERAS);
    let cameras_display = if total_cameras > MAX_IPC_OBSERVER_CAMERAS {
        format!("{shown} of {total_cameras}")
    } else {
        shown.to_string()
    };
    let _ = writeln!(
        out,
        "egress: frames_sent={} frames_admitted={} bytes_sent={} mib={mib} masked_frames={} opt_out_frames={} cameras={cameras_display}",
        snapshot.total_frames_sent,
        snapshot.total_frames_admitted,
        snapshot.total_bytes_sent,
        snapshot.total_masked_frames_sent,
        snapshot.total_opt_out_frames_sent,
    );
    for cam in snapshot.cameras.iter().take(MAX_IPC_OBSERVER_CAMERAS) {
        let _ = writeln!(
            out,
            "  camera={} mode={} provider={} tier={} connected={} mask_epoch={} memory_epoch={} frames_sent={} daily_spend_micro_usd={}/{}",
            cam.sensor_id,
            cam.mode,
            if cam.active_provider_id.is_empty() {
                "none"
            } else {
                cam.active_provider_id.as_str()
            },
            if cam.active_tier.is_empty() {
                "none"
            } else {
                cam.active_tier.as_str()
            },
            cam.connected,
            cam.mask_epoch,
            cam.memory_epoch,
            cam.frames_sent,
            cam.daily_spend_micro_usd,
            cam.daily_cap_micro_usd,
        );
    }
    out
}

fn execute_observer_status(args: &[ArgToken], json: bool) -> (String, ExitIdentity) {
    if has_standalone_help_for_verb("status", args) {
        return (
            observer_status_help_text().to_owned(),
            ExitIdentity::SUCCESS,
        );
    }
    let opts = match parse_status_opts(args, json) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };
    if let Err(err) = validate_deployment_root(&opts.root) {
        return err_out_with_schema(
            opts.json,
            OBSERVER_STATUS_CLI_ERROR_SCHEMA,
            err.code,
            &err.message,
            err.exit,
        );
    }
    let manifest = inspect_manifest_permissions(&opts.root);
    let caps = vec![CAP_OBSERVE_STATUS.to_owned()];
    match connect_observer_ipc(&opts.root, opts.socket.as_deref(), caps) {
        Ok(mut client) => {
            let req_id = client.next_request_id();
            match client.query_observer_status(req_id, false, None) {
                Ok(snapshot) => {
                    if snapshot.biometric_queries_sent != 0 {
                        return err_out_with_schema(
                            opts.json,
                            OBSERVER_STATUS_CLI_ERROR_SCHEMA,
                            ERR_IPC_WIRE_CORRUPT_001,
                            "observer status snapshot violated zero-biometric invariant",
                            ExitIdentity::RUNTIME_FAILURE,
                        );
                    }
                    (
                        render_observer_status_output(
                            opts.json,
                            "daemon_ipc",
                            None,
                            &snapshot,
                            &manifest,
                        ),
                        ExitIdentity::SUCCESS,
                    )
                }
                Err(err) => err_out_with_schema(
                    opts.json,
                    OBSERVER_STATUS_CLI_ERROR_SCHEMA,
                    err.error_id(),
                    &err.to_string(),
                    ExitIdentity::RUNTIME_FAILURE,
                ),
            }
        }
        Err(ObserverIpcConnectError::Offline(msg)) if opts.socket.is_some() => err_out_with_schema(
            opts.json,
            OBSERVER_STATUS_CLI_ERROR_SCHEMA,
            ERR_DAEMON_OFFLINE_001,
            &msg,
            ExitIdentity::RUNTIME_FAILURE,
        ),
        Err(ObserverIpcConnectError::Offline(_)) => {
            let persisted = match load_offline_observer_budget(&opts.root) {
                Ok(Some(budget)) => budget,
                Ok(None) => PersistedObserverBudget::default(),
                Err(err) => {
                    return err_out_with_schema(
                        opts.json,
                        OBSERVER_STATUS_CLI_ERROR_SCHEMA,
                        err.error_id(),
                        &err.to_string(),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let site_cfg = match load_offline_observer_site_config(&opts.root) {
                Ok(cfg) => cfg,
                Err(err) => {
                    return err_out_with_schema(
                        opts.json,
                        OBSERVER_STATUS_CLI_ERROR_SCHEMA,
                        err.error_id(),
                        &err.to_string(),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let snapshot = build_offline_status_snapshot(&persisted, site_cfg.as_ref());
            (
                render_observer_status_output(
                    opts.json,
                    "offline_state",
                    Some(OFFLINE_STATE_NOTICE),
                    &snapshot,
                    &manifest,
                ),
                ExitIdentity::SUCCESS,
            )
        }
        Err(ObserverIpcConnectError::Fatal {
            code,
            message,
            exit,
        }) => err_out_with_schema(
            opts.json,
            OBSERVER_STATUS_CLI_ERROR_SCHEMA,
            &code,
            &message,
            exit,
        ),
    }
}

fn execute_observer_reset(args: &[ArgToken], json: bool) -> (String, ExitIdentity) {
    if has_standalone_help_for_verb("reset", args) {
        return (observer_reset_help_text().to_owned(), ExitIdentity::SUCCESS);
    }
    let opts = match parse_reset_opts(args, json) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };
    if contains_secret_pattern(&opts.camera) || contains_secret_pattern(&opts.reason) {
        return err_out_with_schema(
            opts.json,
            OBSERVER_RESET_CLI_ERROR_SCHEMA,
            ERR_SECRET_INVALID_INPUT_001,
            "`--camera` and `--reason` must not contain credentials or secret-like tokens",
            ExitIdentity::MALFORMED_VALUE,
        );
    }
    if validate_reset_request(&opts.camera, &opts.reason).is_err() {
        return err_out_with_schema(
            opts.json,
            OBSERVER_RESET_CLI_ERROR_SCHEMA,
            ERR_CLI_MALFORMED_VALUE,
            "`--camera` and `--reason` must be non-empty, within protocol byte bounds, and free of control or NUL characters",
            ExitIdentity::MALFORMED_VALUE,
        );
    }
    match fs::symlink_metadata(&opts.root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return err_out_with_schema(
                opts.json,
                OBSERVER_RESET_CLI_ERROR_SCHEMA,
                ERR_SECRET_PERMISSION_DENIED_001,
                "deployment `--root` must be a regular non-symlink directory",
                ExitIdentity::RUNTIME_FAILURE,
            );
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return err_out_with_schema(
                opts.json,
                OBSERVER_RESET_CLI_ERROR_SCHEMA,
                ERR_DAEMON_IO_001,
                &format!("deployment `--root` directory cannot be inspected: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            );
        }
    }
    let caps = vec![
        CAP_OBSERVE_STATUS.to_owned(),
        CAP_AGENT_CAMERA_CONTROL.to_owned(),
    ];
    let mut client = match connect_observer_ipc(&opts.root, opts.socket.as_deref(), caps) {
        Ok(client) => client,
        Err(ObserverIpcConnectError::Offline(msg)) => {
            return err_out_with_schema(
                opts.json,
                OBSERVER_RESET_CLI_ERROR_SCHEMA,
                ERR_DAEMON_OFFLINE_001,
                &msg,
                ExitIdentity::RUNTIME_FAILURE,
            );
        }
        Err(ObserverIpcConnectError::Fatal {
            code,
            message,
            exit,
        }) => {
            return err_out_with_schema(
                opts.json,
                OBSERVER_RESET_CLI_ERROR_SCHEMA,
                &code,
                &message,
                exit,
            );
        }
    };
    let req_id = client.next_request_id();
    match client.reset_observer_session(req_id, &opts.camera, &opts.reason) {
        Ok((new_mask_epoch, new_memory_epoch)) => {
            let (canonical_reason, reason_is_canonical) =
                match ObserverResetReason::parse(&opts.reason) {
                    Ok(parsed) => (parsed.as_str(), true),
                    Err(_) => (ObserverResetReason::OperatorPrivacyPause.as_str(), false),
                };
            let reason_len = opts.reason.len();
            let output = if opts.json {
                let mut fields = vec![
                    ("schema", string(OBSERVER_RESET_CLI_RESPONSE_SCHEMA)),
                    ("status", string("accepted")),
                    ("sensor_id", string(&opts.camera)),
                    ("reason", string(canonical_reason)),
                    ("reason_accepted", "true".to_owned()),
                    ("reason_redacted", "true".to_owned()),
                    ("new_mask_epoch", new_mask_epoch.to_string()),
                    ("new_memory_epoch", new_memory_epoch.to_string()),
                ];
                if !reason_is_canonical {
                    fields.push(("reason_len", reason_len.to_string()));
                }
                object(&fields)
            } else if reason_is_canonical {
                format!(
                    "observer reset: status=accepted sensor_id={} new_mask_epoch={new_mask_epoch} new_memory_epoch={new_memory_epoch} reason={canonical_reason} reason_accepted=true reason_redacted=true",
                    opts.camera,
                )
            } else {
                format!(
                    "observer reset: status=accepted sensor_id={} new_mask_epoch={new_mask_epoch} new_memory_epoch={new_memory_epoch} reason={canonical_reason} reason_accepted=true reason_redacted=true reason_len={reason_len}",
                    opts.camera,
                )
            };
            (output, ExitIdentity::SUCCESS)
        }
        Err(err) => err_out_with_schema(
            opts.json,
            OBSERVER_RESET_CLI_ERROR_SCHEMA,
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        ),
    }
}

fn summarize_audit_egress(
    source: &'static str,
    offline_notice: Option<&'static str>,
    window: String,
    since_unix_ns: i128,
    cumulative: AuditCumulativeTotals,
    records: &[ObserverEgressAuditRecord],
    manifest: ManifestPermissionsReport,
) -> AuditEgressReport {
    let records_in_snapshot = records.len();
    let audit_records_truncated = records_in_snapshot >= MAX_IPC_OBSERVER_AUDIT_RECORDS
        || u64::try_from(records_in_snapshot).is_ok_and(|count| cumulative.frames_sent > count);
    let mut frames_sent = 0_u64;
    let mut bytes_sent = 0_u64;
    let mut masked_frames_sent = 0_u64;
    let mut opt_out_frames_sent = 0_u64;
    let mut total_cost_micro_usd = 0_u64;
    let mut digests = BTreeSet::new();
    let mut providers: BTreeMap<String, ProviderAuditSummary> = BTreeMap::new();

    for rec in records
        .iter()
        .filter(|rec| rec.timestamp_ns >= since_unix_ns)
    {
        frames_sent = frames_sent.saturating_add(1);
        bytes_sent = bytes_sent.saturating_add(rec.bytes_sent);
        total_cost_micro_usd = total_cost_micro_usd.saturating_add(rec.cost_micro_usd);
        if !rec.mask_binding_digest.is_laboratory() && rec.mask_binding_digest.bytes() != [0_u8; 32]
        {
            masked_frames_sent = masked_frames_sent.saturating_add(1);
            digests.insert(rec.mask_binding_digest.to_text());
        }
        if rec.opt_out_requested {
            opt_out_frames_sent = opt_out_frames_sent.saturating_add(1);
        }
        let entry = providers.entry(rec.provider_id.clone()).or_default();
        entry.frames_sent = entry.frames_sent.saturating_add(1);
        entry.bytes_sent = entry.bytes_sent.saturating_add(rec.bytes_sent);
        entry.cost_micro_usd = entry.cost_micro_usd.saturating_add(rec.cost_micro_usd);
        if rec.opt_out_requested {
            entry.opt_out_frames_sent = entry.opt_out_frames_sent.saturating_add(1);
        }
    }

    AuditEgressReport {
        source,
        offline_notice,
        window,
        since_unix_ns,
        frames_sent,
        total_frames_sent_cumulative: cumulative.frames_sent,
        frames_admitted: cumulative.frames_admitted,
        bytes_sent,
        masked_frames_sent,
        mask_binding_digests: digests.into_iter().collect(),
        opt_out_frames_sent,
        total_cost_micro_usd,
        biometric_queries_sent: 0,
        manifest,
        records_count: frames_sent,
        window_records_cap: MAX_IPC_OBSERVER_AUDIT_RECORDS,
        audit_records_truncated,
        providers,
    }
}

fn render_audit_egress_output(json: bool, report: &AuditEgressReport) -> String {
    let footage_pct = format_pct_bps(report.frames_sent, report.frames_admitted);
    let mib = format_bytes_mib(report.bytes_sent);
    let masked_pct = format_pct_bps(report.masked_frames_sent, report.frames_sent);
    let disable_log_opt_out_pct = format_pct_bps(report.opt_out_frames_sent, report.frames_sent);
    let total_usd = format_fixed_decimal(u128::from(report.total_cost_micro_usd), 6);
    if json {
        let provider_rows: Vec<String> = report
            .providers
            .iter()
            .take(MAX_IPC_OBSERVER_AUDIT_RECORDS)
            .map(|(provider_id, summary)| {
                let prov_mib = format_bytes_mib(summary.bytes_sent);
                let prov_usd = format_fixed_decimal(u128::from(summary.cost_micro_usd), 6);
                object(&[
                    ("provider_id", string(provider_id)),
                    ("frames_sent", summary.frames_sent.to_string()),
                    ("bytes_sent", summary.bytes_sent.to_string()),
                    ("mib", string(&prov_mib)),
                    ("cost_micro_usd", summary.cost_micro_usd.to_string()),
                    ("total_usd", string(&prov_usd)),
                    (
                        "opt_out_frames_sent",
                        summary.opt_out_frames_sent.to_string(),
                    ),
                ])
            })
            .collect();
        return object(&[
            ("schema", string(OBSERVER_AUDIT_EGRESS_CLI_RESPONSE_SCHEMA)),
            ("source", string(report.source)),
            ("offline_notice", optional_string(report.offline_notice)),
            ("window", string(&report.window)),
            ("since_unix_ns", report.since_unix_ns.to_string()),
            ("frames_sent", report.frames_sent.to_string()),
            ("frames_admitted", report.frames_admitted.to_string()),
            (
                "frames_admitted_cumulative",
                report.frames_admitted.to_string(),
            ),
            ("window_records_cap", report.window_records_cap.to_string()),
            (
                "audit_records_truncated",
                report.audit_records_truncated.to_string(),
            ),
            ("footage_pct", string(&footage_pct)),
            ("bytes_sent", report.bytes_sent.to_string()),
            ("mib", string(&mib)),
            ("masked_frames_sent", report.masked_frames_sent.to_string()),
            ("masked_pct", string(&masked_pct)),
            (
                "mask_binding_digests",
                strings(&report.mask_binding_digests),
            ),
            (
                "opt_out_frames_sent",
                report.opt_out_frames_sent.to_string(),
            ),
            ("disable_log_opt_out_pct", string(&disable_log_opt_out_pct)),
            (
                "total_cost_micro_usd",
                report.total_cost_micro_usd.to_string(),
            ),
            ("total_usd", string(&total_usd)),
            (
                "biometric_queries_sent",
                report.biometric_queries_sent.to_string(),
            ),
            ("manifest_permissions", string(report.manifest.status)),
            (
                "manifest_warning",
                optional_string(report.manifest.warning.as_deref()),
            ),
            ("records_count", report.records_count.to_string()),
            ("providers", array(&provider_rows)),
        ]);
    }

    let digests_text = if report.mask_binding_digests.is_empty() {
        "none".to_owned()
    } else {
        report.mask_binding_digests.join(", ")
    };
    let truncation_note = if report.audit_records_truncated {
        " (truncated)"
    } else {
        ""
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "observer audit-egress: source={} window={} since_unix_ns={} records={} (cap={}){truncation_note}",
        report.source,
        report.window,
        report.since_unix_ns,
        report.records_count,
        report.window_records_cap,
    );
    if let Some(notice) = report.offline_notice {
        let _ = writeln!(out, "notice: {notice}");
    }
    if report.audit_records_truncated {
        let _ = writeln!(
            out,
            "warning: audit record window may be truncated (cap={} records; cumulative frames_sent={})",
            report.window_records_cap, report.total_frames_sent_cumulative,
        );
    }
    let _ = writeln!(out, "manifest_permissions: {}", report.manifest.status);
    if let Some(warning) = &report.manifest.warning {
        let _ = writeln!(out, "warning: {warning}");
    }
    let _ = writeln!(
        out,
        "frames_sent: {} / {} admitted cumulative ({footage_pct}), bytes_sent: {} ({mib} MiB)",
        report.frames_sent, report.frames_admitted, report.bytes_sent,
    );
    let _ = writeln!(out, "{masked_pct} masked under digest(s): {digests_text}");
    let _ = writeln!(
        out,
        "disable_log opt-out: {disable_log_opt_out_pct} ({}/{} frames)",
        report.opt_out_frames_sent, report.frames_sent,
    );
    let _ = writeln!(
        out,
        "total_usd: ${total_usd} ({} micro-USD), {} biometric queries",
        report.total_cost_micro_usd, report.biometric_queries_sent,
    );
    for (provider_id, summary) in report.providers.iter().take(MAX_IPC_OBSERVER_AUDIT_RECORDS) {
        let prov_mib = format_bytes_mib(summary.bytes_sent);
        let prov_usd = format!(
            "${}",
            format_fixed_decimal(u128::from(summary.cost_micro_usd), 6)
        );
        let _ = writeln!(
            out,
            "  provider={provider_id} frames_sent={} bytes_sent={} mib={prov_mib} total_usd={prov_usd} opt_out_frames={}",
            summary.frames_sent, summary.bytes_sent, summary.opt_out_frames_sent,
        );
    }
    out
}

fn execute_observer_audit_egress(args: &[ArgToken], json: bool) -> (String, ExitIdentity) {
    if has_standalone_help_for_verb("audit-egress", args) {
        return (
            observer_audit_egress_help_text().to_owned(),
            ExitIdentity::SUCCESS,
        );
    }
    let opts = match parse_audit_egress_opts(args, json) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };
    run_audit_egress_at(&opts, current_timestamp_ns().0)
}

fn run_audit_egress_at(
    opts: &ObserverAuditEgressOpts,
    now_unix_ns: i128,
) -> (String, ExitIdentity) {
    let (window_ns, canonical_window) = match parse_audit_window_ns(&opts.last) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return err_out_with_schema(
                opts.json,
                OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
                ERR_CLI_MALFORMED_VALUE,
                reason,
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };
    if let Err(err) = validate_deployment_root(&opts.root) {
        return err_out_with_schema(
            opts.json,
            OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
            err.code,
            &err.message,
            err.exit,
        );
    }
    let since_unix_ns = now_unix_ns.saturating_sub(i128::from(window_ns)).max(0);
    let manifest = inspect_manifest_permissions(&opts.root);
    let caps = vec![CAP_OBSERVE_STATUS.to_owned()];
    match connect_observer_ipc(&opts.root, opts.socket.as_deref(), caps) {
        Ok(mut client) => {
            let req_id = client.next_request_id();
            match client.query_observer_status(req_id, true, Some(since_unix_ns)) {
                Ok(snapshot) => {
                    if snapshot.biometric_queries_sent != 0 {
                        return err_out_with_schema(
                            opts.json,
                            OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
                            ERR_IPC_WIRE_CORRUPT_001,
                            "observer status snapshot violated zero-biometric invariant",
                            ExitIdentity::RUNTIME_FAILURE,
                        );
                    }
                    let report = summarize_audit_egress(
                        "daemon_ipc",
                        None,
                        canonical_window,
                        since_unix_ns,
                        AuditCumulativeTotals {
                            frames_sent: snapshot.total_frames_sent,
                            frames_admitted: snapshot.total_frames_admitted,
                        },
                        &snapshot.egress_audit_records,
                        manifest,
                    );
                    (
                        render_audit_egress_output(opts.json, &report),
                        ExitIdentity::SUCCESS,
                    )
                }
                Err(err) => err_out_with_schema(
                    opts.json,
                    OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
                    err.error_id(),
                    &err.to_string(),
                    ExitIdentity::RUNTIME_FAILURE,
                ),
            }
        }
        Err(ObserverIpcConnectError::Offline(msg)) if opts.socket.is_some() => err_out_with_schema(
            opts.json,
            OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
            ERR_DAEMON_OFFLINE_001,
            &msg,
            ExitIdentity::RUNTIME_FAILURE,
        ),
        Err(ObserverIpcConnectError::Offline(_)) => {
            let budget = match load_offline_observer_budget(&opts.root) {
                Ok(budget) => budget,
                Err(err) => {
                    return err_out_with_schema(
                        opts.json,
                        OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
                        err.error_id(),
                        &err.to_string(),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let records = match load_offline_observer_egress_audit(&opts.root, Some(since_unix_ns))
            {
                Ok(records) => records,
                Err(err) => {
                    return err_out_with_schema(
                        opts.json,
                        OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
                        err.error_id(),
                        &err.to_string(),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let cumulative = AuditCumulativeTotals {
                frames_sent: budget.as_ref().map_or(0, |b| b.total_frames_sent),
                frames_admitted: budget.as_ref().map_or(0, |b| b.total_frames_admitted),
            };
            let report = summarize_audit_egress(
                "offline_state",
                Some(OFFLINE_STATE_NOTICE),
                canonical_window,
                since_unix_ns,
                cumulative,
                &records,
                manifest,
            );
            (
                render_audit_egress_output(opts.json, &report),
                ExitIdentity::SUCCESS,
            )
        }
        Err(ObserverIpcConnectError::Fatal {
            code,
            message,
            exit,
        }) => err_out_with_schema(
            opts.json,
            OBSERVER_AUDIT_EGRESS_CLI_ERROR_SCHEMA,
            &code,
            &message,
            exit,
        ),
    }
}

fn observer_help_text() -> &'static str {
    "fss observer — Semantic observer key management, probing, status, reset, and egress audit (zero argv secrets)\n\n\
     USAGE:\n  \
       fss observer key <import|rotate|revoke> [OPTIONS]\n  \
       fss observer probe --root <dir> --provider <id> [OPTIONS]\n  \
       fss observer status --root <dir> [--socket <path>] [--json]\n  \
       fss observer reset --root <dir> --camera <id> --reason <text> [--socket <path>] [--json]\n  \
       fss observer audit-egress --root <dir> [--last <duration>] [--socket <path>] [--json]\n\n\
     VERBS:\n  \
       key           Import, rotate, or revoke scope-bound SemanticObserver API keys via 0600 files\n  \
       probe         Validate observer endpoint/TLS/vault posture offline, or run a synthetic live probe\n  \
       status        Inspect live daemon semantic observer telemetry or persisted offline budget state\n  \
       reset         Tear down and epoch-reset one camera's live observer session (fail-closed offline)\n  \
       audit-egress  Summarize bounded observer egress frames, bytes, privacy mask digests, opt-out, and spend\n\n\
     Run `fss observer <verb> --help` for full option documentation.\n"
}

fn observer_status_help_text() -> &'static str {
    "fss observer status — Inspect live daemon semantic observer telemetry or persisted offline budget state\n\n\
     USAGE:\n  \
       fss observer status --root <dir> [--socket <path>] [--json]\n\n\
     OPTIONS:\n  \
       --root <dir>       Existing deployment root directory\n  \
       --socket <path>    Optional canonical daemon Unix socket (<ipc-root>/run/daemon.sock); fails closed if unreachable\n  \
       --json             Emit deterministic machine-readable JSON output\n  \
       --help, -h         Print this usage summary and exit 0\n"
}

fn observer_reset_help_text() -> &'static str {
    "fss observer reset — Tear down and epoch-reset a live camera's semantic observer session (fails closed if offline)\n\n\
     USAGE:\n  \
       fss observer reset --root <dir> --camera <id> --reason <text> [--socket <path>] [--json]\n\n\
     OPTIONS:\n  \
       --root <dir>       Deployment root directory\n  \
       --camera <id>      Target sensor identifier to tear down and reset\n  \
       --reason <text>    Non-secret bounded reset reason (1..=256 bytes, no control or NUL characters)\n  \
       --socket <path>    Optional canonical daemon Unix socket (<ipc-root>/run/daemon.sock)\n  \
       --json             Emit deterministic machine-readable JSON output\n  \
       --help, -h         Print this usage summary and exit 0\n"
}

fn observer_audit_egress_help_text() -> &'static str {
    "fss observer audit-egress — Summarize bounded observer egress volume, mask digests, opt-out coverage, and spend\n\n\
     USAGE:\n  \
       fss observer audit-egress --root <dir> [--last <duration>] [--socket <path>] [--json]\n\n\
     OPTIONS:\n  \
       --root <dir>         Existing deployment root directory\n  \
       --last <duration>    Bounded lookback window (<positive-int><s|m|h|d>, default 24h, max 365d)\n  \
       --socket <path>      Optional canonical daemon Unix socket (<ipc-root>/run/daemon.sock); fails closed if unreachable\n  \
       --json               Emit deterministic machine-readable JSON output\n  \
       --help, -h           Print this usage summary and exit 0\n"
}

fn observer_probe_help_text() -> &'static str {
    "fss observer probe — Offline dry-run validation and synthetic geometric capability probe (never sends live camera frames)\n\n\
     USAGE:\n  \
       fss observer probe --root <dir> --provider <id> [--base-url <url>] [--model <id>] [--secret-id <id>] [--passphrase-file <0600>] [--principal <principal-id>] [--ca-pem <path>] [--pin-spki <sha256-hex>] [--timeout-ms <ms>] [--allow-live-probe] [--allow-unpinned-lab-alias] [--allow-insecure-loopback-sidecar] [--lan-no-auth] [--json]\n\n\
     PROVIDERS:\n  \
       respan, respan-span02           Default https://gateway.respan.ai/api/v1/systemone (model: span-02, respan.systemone.v1)\n  \
       respan-jev                      Default https://gateway.respan.ai/api/v1/systemone (model: jev [unversioned alias], respan.systemone.v1)\n  \
       lan, lan-systemone              Owner-hosted ON-LAN sidecar; requires --base-url (lan.systemone.v1)\n  \
       openai, anthropic, gemini       ExternalCloudApi presets (offline validation; live probe returns ERR-OBSERVER-CAPABILITY-001)\n  \
       <custom-id>                     ExternalCloudApi fail-closed SSRF policy; requires --base-url\n\n\
     OPTIONS:\n  \
       --root <dir>                        Existing deployment root directory (vault at <root>/vault)\n  \
       --provider <id>                     Lowercase provider ID matching [a-z0-9][a-z0-9._-]* (1..=64)\n  \
       --base-url <url>                    Override/supply endpoint URL (secret-free; https or loopback http)\n  \
       --model <id>                        Pinned model ID (unpinned aliases require --allow-unpinned-lab-alias)\n  \
       --secret-id <id>                    Optional canonical SecretId (default secret:observer:<provider>)\n  \
       --passphrase-file <0600>            Owner-only 0600 regular file supplying vault passphrase\n  \
       --vault-passphrase-file <0600>      Explicit synonym for --passphrase-file (mutually exclusive)\n  \
       --ca-pem <path>                     Regular non-symlink PEM root CA bundle (<= 256 KiB)\n  \
       --pin-spki <sha256-hex>             Non-zero 64-hex leaf SPKI SHA-256 pin (optional sha256: prefix)\n  \
       --timeout-ms <ms>                   HTTP timeout in milliseconds (1..=120000)\n  \
       --principal <id>                    Audit principal identity (default principal:local-operator)\n  \
       --allow-live-probe                  Execute live synthetic probe (default: offline dry-run, 0 packets)\n  \
       --allow-unpinned-lab-alias          Permit mutable lab model aliases (e.g. latest, *-preview)\n  \
       --allow-insecure-loopback-sidecar   Permit plaintext http:// strictly on 127.0.0.1 or [::1] for LAN\n  \
       --lan-no-auth                       Skip bearer auth for OwnerHostedLanSidecar (forbidden on cloud)\n  \
       --json                              Emit deterministic machine-readable JSON output\n  \
       --help, -h                          Print this usage summary and exit 0\n"
}

fn observer_key_help_text() -> &'static str {
    "fss observer key — Manage scope-bound semantic observer API keys via mode-0600 files (zero argv secrets)\n\n\
     USAGE:\n  \
       fss observer key import --root <dir> --provider <id> --endpoint <url> --secret-file <0600> --passphrase-file <0600> [--secret-id <id>] [--principal <id>] [--json]\n  \
       fss observer key rotate --root <dir> --provider <id> --endpoint <url> --secret-file <0600> --passphrase-file <0600> [--secret-id <id>] [--principal <id>] [--json]\n  \
       fss observer key revoke --root <dir> --provider <id> --endpoint <url> --passphrase-file <0600> [--secret-id <id>] [--principal <id>] [--json]\n\n\
     OPTIONS:\n  \
       --root <dir>                    Existing deployment root directory (vault at <root>/vault)\n  \
       --provider <id>                 Lowercase provider ID matching [a-z0-9][a-z0-9._-]* (1..=64)\n  \
       --endpoint <url>                Observer URL (https/wss, or loopback http/ws; stripped of queries)\n  \
       --secret-file <0600>            Owner-only 0600 regular file supplying API key (<= 4 KiB; import/rotate)\n  \
       --passphrase-file <0600>        Owner-only 0600 regular file supplying vault passphrase\n  \
       --vault-passphrase-file <0600>  Explicit synonym for --passphrase-file (mutually exclusive)\n  \
       --secret-id <id>                Optional canonical SecretId (default secret:observer:<provider>)\n  \
       --principal <id>                Audit principal identity (default principal:local-operator)\n  \
       --json                          Emit deterministic machine-readable JSON output\n  \
       --help, -h                      Print this usage summary and exit 0\n"
}

#[cfg(test)]
mod portable_tests {
    use super::*;

    #[test]
    fn provider_id_validation_enforces_strict_grammar() {
        assert!(validate_provider_id("a").is_ok());
        assert!(validate_provider_id("respan-jev_01.prod").is_ok());
        assert!(validate_provider_id(&"a".repeat(MAX_OBSERVER_PROVIDER_ID_LEN)).is_ok());

        for bad in [
            "",
            "Respan",
            "-respan",
            ".respan",
            "_respan",
            "respan:jev",
            "respan/jev",
            "respan jev",
            "respan\njev",
        ] {
            assert!(
                validate_provider_id(bad).is_err(),
                "expected provider `{bad}` to be rejected"
            );
        }
        assert!(validate_provider_id(&"a".repeat(MAX_OBSERVER_PROVIDER_ID_LEN + 1)).is_err());
    }

    #[test]
    fn cancelled_control_refuses_before_dispatch() {
        let control = crate::RequestControl::new(&|| true);
        let tok = ArgToken {
            raw: "--json".to_owned(),
            index: 0,
        };
        let (out, exit) = execute_observer_command("key", &[tok], &control);
        assert_eq!(exit, ExitIdentity::RUNTIME_FAILURE);
        assert!(out.contains(ERR_CLI_READ_CANCELLED));
    }

    fn ptoks(xs: &[&str]) -> Vec<ArgToken> {
        xs.iter()
            .enumerate()
            .map(|(index, raw)| ArgToken {
                raw: (*raw).to_owned(),
                index,
            })
            .collect()
    }

    #[test]
    fn parse_audit_window_ns_enforces_units_bounds_and_overflow() {
        assert_eq!(
            parse_audit_window_ns("30s"),
            Ok((30 * NS_PER_SECOND_U64, "30s".to_owned()))
        );
        assert_eq!(
            parse_audit_window_ns("15m"),
            Ok((
                15 * SECONDS_PER_MINUTE_U64 * NS_PER_SECOND_U64,
                "15m".to_owned()
            ))
        );
        assert_eq!(
            parse_audit_window_ns("24h"),
            Ok((
                24 * SECONDS_PER_HOUR_U64 * NS_PER_SECOND_U64,
                "24h".to_owned()
            ))
        );
        assert_eq!(
            parse_audit_window_ns("7d"),
            Ok((7 * SECONDS_PER_DAY_U64 * NS_PER_SECOND_U64, "7d".to_owned()))
        );
        assert_eq!(
            parse_audit_window_ns("365d"),
            Ok((MAX_AUDIT_WINDOW_NS, "365d".to_owned()))
        );

        for invalid in [
            "",
            "h",
            "24",
            "0s",
            "0h",
            "-1h",
            "+1h",
            "366d",
            "1.5h",
            "24x",
            "24H",
            "24h ",
            " 24h",
            "24µ",
            "18446744073709551615s",
            "999999999999999999999999999d",
        ] {
            assert!(
                parse_audit_window_ns(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn format_fixed_decimal_handles_zero_leading_zeros_mib_and_u64_max() {
        assert_eq!(format_fixed_decimal(0, 6), "0.000000");
        assert_eq!(format_fixed_decimal(5, 6), "0.000005");
        assert_eq!(format_fixed_decimal(123_456, 6), "0.123456");
        assert_eq!(format_fixed_decimal(1_000_000, 6), "1.000000");
        assert_eq!(
            format_fixed_decimal(u128::from(u64::MAX), 6),
            "18446744073709.551615"
        );
        assert_eq!(format_fixed_decimal(42, 0), "42");
        assert_eq!(format_bytes_mib(0), "0.00");
        assert_eq!(format_bytes_mib(1_048_576), "1.00");
        assert_eq!(format_bytes_mib(1_572_864), "1.50");
        assert_eq!(format_pct_bps(0, 0), "0.00%");
        assert_eq!(format_pct_bps(1, 2), "50.00%");
        assert_eq!(format_pct_bps(2, 2), "100.00%");
    }

    #[test]
    fn ops_verbs_reject_secret_flags_and_inline_uri_credentials() {
        let control = crate::RequestControl::uncancelled();
        for verb in ["status", "reset", "audit-egress"] {
            assert!(
                !contains_forbidden_argv_secret_flag_for_verb(
                    verb,
                    &ptoks(&["--root", "/tmp/deploy", "--json"]),
                ),
                "unexpected false positive for {verb}"
            );
            for bad in [
                vec!["--root", "/tmp/deploy", "--api-key", "SECRET_CANARY"],
                vec!["--root", "/tmp/deploy", "-kSECRET_CANARY"],
                vec!["--root", "/tmp/deploy", "--token=SECRET_CANARY"],
                vec!["--root", "--api-key=SECRET_CANARY"],
                vec!["--root", "/tmp/deploy", "https://user:SECRET_CANARY@host"],
                vec!["--root", "https://user:SECRET_CANARY@host/path"],
                vec!["--root=https://user:SECRET_CANARY@host/path"],
                vec!["--root", "--", "-pSECRET_CANARY"],
            ] {
                assert!(
                    contains_forbidden_argv_secret_flag_for_verb(verb, &ptoks(&bad)),
                    "expected forbidden secret guard hit for {verb} {bad:?}"
                );
                let (out, exit) = execute_observer_command(verb, &ptoks(&bad), &control);
                assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{verb} {bad:?}: {out}");
                assert!(
                    out.contains(ERR_SECRET_INVALID_INPUT_001),
                    "{verb} {bad:?}: {out}"
                );
                assert!(
                    !out.contains("SECRET_CANARY"),
                    "leaked secret canary for {verb} {bad:?}: {out}"
                );
            }
        }
        assert!(contains_forbidden_argv_secret_flag_for_verb(
            "reset",
            &ptoks(&[
                "--root",
                "/tmp/deploy",
                "--camera",
                "cam-1",
                "--reason",
                "https://user:SECRET_CANARY@host",
            ]),
        ));
        assert!(!contains_secret_pattern("secret_rotated_or_revoked"));
        assert!(!contains_secret_pattern("mask_audit"));
        assert!(contains_secret_pattern("Bearer SECRET_CANARY"));
        assert!(contains_secret_pattern("https://user:SECRET_CANARY@host"));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use fss_core::json_input::{Value, parse as parse_json};
    use fss_vault::SecretBytes;

    use super::*;
    use crate::fss_cmd::{execute_live_fss_with_exit, parse_fss_args};
    use crate::vault_cmd::execute_vault_command;

    const CANARY_V1: &str = "TEST-CANARY-OBSERVER-KEY-1111";
    const CANARY_V2: &str = "TEST-CANARY-OBSERVER-KEY-2222";
    const CANARY_PASS: &str = "TEST-CANARY-PASSPHRASE-9999";

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "fss-observer-cmd-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path)?;
            Ok(Self(path))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_mode_file(
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        fs::write(path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    fn assert_no_canaries(text: &str, context: &str) {
        for canary in [CANARY_V1, CANARY_V2, CANARY_PASS] {
            assert!(
                !text.contains(canary),
                "{context}: leaked canary `{canary}` in `{text}`"
            );
        }
    }

    fn run_cli(args: &[&str]) -> Result<(String, ExitIdentity, bool), Box<dyn std::error::Error>> {
        let cmd = parse_fss_args(args.iter().map(OsString::from))?;
        let is_json = cmd.is_json();
        let (out, exit) = execute_live_fss_with_exit(cmd);
        Ok((out, exit, is_json))
    }

    #[test]
    fn full_import_rotate_revoke_cycle_json_and_zero_leak() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDirGuard::new("json-cycle")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let pass_file = tmp.path().join("vault.pass");
        let key_v1_file = tmp.path().join("observer-v1.key");
        let key_v2_file = tmp.path().join("observer-v2.key");
        write_mode_file(&pass_file, format!("{CANARY_PASS}\n").as_bytes(), 0o600)?;
        write_mode_file(&key_v1_file, format!("{CANARY_V1}\n").as_bytes(), 0o600)?;
        write_mode_file(&key_v2_file, format!("{CANARY_V2}\r\n").as_bytes(), 0o600)?;

        let root_s = root.to_str().ok_or("utf-8 root")?;
        let pass_s = pass_file.to_str().ok_or("utf-8 pass")?;
        let v1_s = key_v1_file.to_str().ok_or("utf-8 v1")?;
        let v2_s = key_v2_file.to_str().ok_or("utf-8 v2")?;

        let endpoint_with_query =
            "HTTPS://Gateway.Respan.AI/api/v1/systemone/?model=gemini-live-foo";
        let expected_scope = "https://gateway.respan.ai:443/api/v1/systemone";

        // 1. Import (auto-initializes `<root>/vault` at generation 1).
        let (imp_out, imp_exit, imp_is_json) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--endpoint",
            endpoint_with_query,
            "--secret-file",
            v1_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert!(imp_is_json);
        assert_eq!(imp_exit, ExitIdentity::SUCCESS, "{imp_out}");
        assert_no_canaries(&imp_out, "import json");
        assert!(
            !imp_out.contains("gemini-live-foo"),
            "raw query string must not appear in output: {imp_out}"
        );
        let imp_doc = parse_json(&imp_out)?;
        let imp_obj = imp_doc.object().ok_or("import json object")?;
        assert_eq!(
            imp_obj.get("schema").and_then(Value::text),
            Some(OBSERVER_KEY_CLI_RESPONSE_SCHEMA)
        );
        assert_eq!(imp_obj.get("action").and_then(Value::text), Some("import"));
        assert_eq!(
            imp_obj.get("adapter_family").and_then(Value::text),
            Some("semantic_observer")
        );
        assert_eq!(
            imp_obj.get("secret_id").and_then(Value::text),
            Some("secret:observer:respan-jev")
        );
        assert_eq!(
            imp_obj.get("target_id").and_then(Value::text),
            Some("observer:respan-jev")
        );
        assert_eq!(
            imp_obj.get("endpoint_scope").and_then(Value::text),
            Some(expected_scope)
        );
        assert_eq!(imp_obj.get("generation").and_then(Value::integer), Some(1));
        assert_eq!(imp_obj.get("revoked").and_then(Value::boolean), Some(false));
        assert_eq!(
            imp_obj.get("vault_initialized").and_then(Value::boolean),
            Some(true)
        );
        let scope_digest = imp_obj
            .get("scope_digest")
            .and_then(Value::text)
            .ok_or("scope_digest")?
            .to_owned();
        assert!(scope_digest.starts_with("sha256:"));

        // Duplicate import fails closed without overwriting.
        let (dup_out, dup_exit, _) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--endpoint",
            expected_scope,
            "--secret-file",
            v2_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert_ne!(dup_exit, ExitIdentity::SUCCESS);
        assert_no_canaries(&dup_out, "duplicate import");

        // 2. Rotate (bumps generation 1 -> 2).
        let (rot_out, rot_exit, rot_is_json) = run_cli(&[
            "observer",
            "key",
            "rotate",
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--endpoint",
            "https://gateway.respan.ai/api/v1/systemone",
            "--secret-file",
            v2_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert!(rot_is_json);
        assert_eq!(rot_exit, ExitIdentity::SUCCESS, "{rot_out}");
        assert_no_canaries(&rot_out, "rotate json");
        let rot_doc = parse_json(&rot_out)?;
        let rot_obj = rot_doc.object().ok_or("rotate json object")?;
        assert_eq!(rot_obj.get("action").and_then(Value::text), Some("rotate"));
        assert_eq!(rot_obj.get("generation").and_then(Value::integer), Some(2));
        assert_eq!(rot_obj.get("revoked").and_then(Value::boolean), Some(false));
        assert_eq!(
            rot_obj.get("adapter_family").and_then(Value::text),
            Some("semantic_observer")
        );
        assert_eq!(
            rot_obj.get("scope_digest").and_then(Value::text),
            Some(scope_digest.as_str())
        );
        assert_eq!(
            rot_obj.get("vault_initialized").and_then(Value::boolean),
            Some(false)
        );

        // Verify stored bytes in vault match CANARY_V2 under exact scope and zero plaintext on disk.
        let raw_vault = fs::read(root.join("vault").join(fss_vault::VAULT_FILENAME))?;
        let raw_lossy = String::from_utf8_lossy(&raw_vault);
        assert_no_canaries(&raw_lossy, "encrypted vault.fssv bytes");
        let mut vault = fss_vault::LocalEncryptedVault::open(root.join("vault"));
        let pass_sb = SecretBytes::from_slice(CANARY_PASS.as_bytes())?;
        vault.unlock(&pass_sb)?;
        let sid = SecretId::parse("secret:observer:respan-jev")?;
        let exact_scope = SecretScope::new(
            AdapterFamily::SemanticObserver,
            "observer:respan-jev",
            expected_scope,
        )?;
        let read_cx = build_secret_cx(
            "principal:local-operator",
            "op:observer:test:read",
            &[CAP_SECRET_READ_001],
            exact_scope,
        )
        .map_err(|(m, _)| m)?;
        let fetched = vault.fetch(&read_cx, &sid)?;
        assert_eq!(fetched.secret().as_slice(), CANARY_V2.as_bytes());
        assert_eq!(fetched.handle().generation, 2);
        let rtsp_scope =
            SecretScope::new(AdapterFamily::Rtsp, "observer:respan-jev", expected_scope)?;
        let rtsp_cx = build_secret_cx(
            "principal:local-operator",
            "op:observer:test:rtsp",
            &[CAP_SECRET_READ_001],
            rtsp_scope,
        )
        .map_err(|(m, _)| m)?;
        assert!(vault.fetch(&rtsp_cx, &sid).is_err());
        vault.lock();

        // 3. Revoke (generation stays 2, revoked=true).
        let (rev_out, rev_exit, rev_is_json) = run_cli(&[
            "observer",
            "key",
            "revoke",
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--endpoint",
            expected_scope,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert!(rev_is_json);
        assert_eq!(rev_exit, ExitIdentity::SUCCESS, "{rev_out}");
        assert_no_canaries(&rev_out, "revoke json");
        let rev_doc = parse_json(&rev_out)?;
        let rev_obj = rev_doc.object().ok_or("revoke json object")?;
        assert_eq!(rev_obj.get("action").and_then(Value::text), Some("revoke"));
        assert_eq!(rev_obj.get("generation").and_then(Value::integer), Some(2));
        assert_eq!(rev_obj.get("revoked").and_then(Value::boolean), Some(true));
        assert_eq!(
            rev_obj.get("adapter_family").and_then(Value::text),
            Some("semantic_observer")
        );
        assert_eq!(
            rev_obj.get("scope_digest").and_then(Value::text),
            Some(scope_digest.as_str())
        );

        // Rotate after revoke fails closed.
        let (after_out, after_exit, _) = run_cli(&[
            "observer",
            "key",
            "rotate",
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--endpoint",
            expected_scope,
            "--secret-file",
            v1_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert_ne!(after_exit, ExitIdentity::SUCCESS);
        assert_no_canaries(&after_out, "rotate after revoke");
        Ok(())
    }

    #[test]
    fn full_import_rotate_revoke_cycle_human_mode_and_passphrase_synonym()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("human-cycle")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let pass_file = tmp.path().join("vault.pass");
        let key_v1_file = tmp.path().join("sidecar-v1.key");
        let key_v2_file = tmp.path().join("sidecar-v2.key");
        write_mode_file(&pass_file, CANARY_PASS.as_bytes(), 0o600)?;
        write_mode_file(&key_v1_file, CANARY_V1.as_bytes(), 0o600)?;
        write_mode_file(&key_v2_file, CANARY_V2.as_bytes(), 0o600)?;

        let root_s = root.to_str().ok_or("utf-8 root")?;
        let pass_s = pass_file.to_str().ok_or("utf-8 pass")?;
        let v1_s = key_v1_file.to_str().ok_or("utf-8 v1")?;
        let v2_s = key_v2_file.to_str().ok_or("utf-8 v2")?;

        // Reject supplying both `--passphrase-file` and `--vault-passphrase-file`.
        let (both_out, both_exit, both_is_json) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "lan.sidecar",
            "--endpoint",
            "http://127.0.0.1:8000/v1/systemone/",
            "--secret-file",
            v1_s,
            "--passphrase-file",
            pass_s,
            "--vault-passphrase-file",
            pass_s,
        ])?;
        assert!(!both_is_json);
        assert_eq!(both_exit, ExitIdentity::DUPLICATE_OPTION);
        assert_no_canaries(&both_out, "both passphrase flags");

        let (imp_out, imp_exit, imp_is_json) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "lan.sidecar",
            "--endpoint",
            "http://127.0.0.1:8000/v1/systemone/",
            "--secret-file",
            v1_s,
            "--vault-passphrase-file",
            pass_s,
            "--secret-id",
            "secret:observer:custom-01",
        ])?;
        assert!(!imp_is_json);
        assert_eq!(imp_exit, ExitIdentity::SUCCESS, "{imp_out}");
        assert_no_canaries(&imp_out, "import human");
        assert!(imp_out.contains("generation=1"));
        assert!(imp_out.contains("revoked=false"));
        assert!(imp_out.contains("adapter_family=semantic_observer"));
        assert!(imp_out.contains("secret_id=secret:observer:custom-01"));
        assert!(imp_out.contains("endpoint_scope=http://127.0.0.1:8000/v1/systemone"));
        assert!(imp_out.contains("scope_digest=sha256:"));

        let (rot_out, rot_exit, _) = run_cli(&[
            "observer",
            "key",
            "rotate",
            "--root",
            root_s,
            "--provider",
            "lan.sidecar",
            "--endpoint",
            "http://127.0.0.1:8000/v1/systemone",
            "--secret-file",
            v2_s,
            "--vault-passphrase-file",
            pass_s,
            "--secret-id",
            "secret:observer:custom-01",
        ])?;
        assert_eq!(rot_exit, ExitIdentity::SUCCESS, "{rot_out}");
        assert_no_canaries(&rot_out, "rotate human");
        assert!(rot_out.contains("generation=2"));
        assert!(rot_out.contains("revoked=false"));

        // Revoke refuses stray `--secret-file`.
        let (bad_rev_out, bad_rev_exit, _) = run_cli(&[
            "observer",
            "key",
            "revoke",
            "--root",
            root_s,
            "--provider",
            "lan.sidecar",
            "--endpoint",
            "http://127.0.0.1:8000/v1/systemone",
            "--secret-file",
            v2_s,
            "--vault-passphrase-file",
            pass_s,
            "--secret-id",
            "secret:observer:custom-01",
        ])?;
        assert_eq!(bad_rev_exit, ExitIdentity::UNKNOWN_OPTION);
        assert_no_canaries(&bad_rev_out, "revoke with secret-file");

        let (rev_out, rev_exit, _) = run_cli(&[
            "observer",
            "key",
            "revoke",
            "--root",
            root_s,
            "--provider",
            "lan.sidecar",
            "--endpoint",
            "http://127.0.0.1:8000/v1/systemone",
            "--vault-passphrase-file",
            pass_s,
            "--secret-id",
            "secret:observer:custom-01",
        ])?;
        assert_eq!(rev_exit, ExitIdentity::SUCCESS, "{rev_out}");
        assert_no_canaries(&rev_out, "revoke human");
        assert!(rev_out.contains("generation=2"));
        assert!(rev_out.contains("revoked=true"));
        assert!(rev_out.contains("adapter_family=semantic_observer"));
        Ok(())
    }

    #[test]
    fn planted_negatives_inline_flags_and_endpoint_secrets_never_echo_or_touch_vault()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("neg-flags")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let root_s = root.to_str().ok_or("utf-8 root")?;
        let missing_s = tmp.path().join("nonexistent.key");
        let missing_str = missing_s.to_str().ok_or("utf-8 missing")?;

        let inline_api_eq = format!("--api-key={CANARY_V1}");
        let inline_token_eq = format!("--token={CANARY_V1}");
        let inline_secret_eq = format!("--secret={CANARY_V1}");
        let inline_pw_eq = format!("--password={CANARY_V1}");
        let inline_pp_eq = format!("--passphrase={CANARY_PASS}");
        let short_k_attached = format!("-k{CANARY_V1}");
        let short_t_attached = format!("-t{CANARY_V1}");
        let short_p_attached = format!("-p{CANARY_PASS}");
        let short_s_attached = format!("-s{CANARY_V1}");
        let ep_key = format!("https://gateway.respan.ai/api/v1/systemone?key={CANARY_V1}");
        let ep_api_key = format!("https://gateway.respan.ai/api/v1/systemone?api_key={CANARY_V1}");
        let ep_encoded_key =
            format!("https://gateway.respan.ai/api/v1/systemone?%61%70%69%5f%6b%65%79={CANARY_V1}");
        let ep_userinfo = format!("https://user:{CANARY_V1}@gateway.respan.ai/api/v1/systemone");
        let ep_frag = format!("https://gateway.respan.ai/api/v1/systemone#{CANARY_V1}");

        let cases: &[&[&str]] = &[
            &["observer", "key", "import", &inline_api_eq],
            &["observer", "key", "import", "--key", CANARY_V1],
            &["observer", "key", "import", &inline_token_eq],
            &["observer", "key", "import", &inline_secret_eq],
            &["observer", "key", "import", &inline_pw_eq],
            &["observer", "key", "import", &inline_pp_eq],
            &["observer", "key", "import", &short_k_attached],
            &["observer", "key", "import", &short_t_attached],
            &["observer", "key", "import", &short_p_attached],
            &["observer", "key", "import", &short_s_attached],
            &["observer", "key", "import", "-k", CANARY_V1],
            &["observer", "key", &short_k_attached],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                &ep_key,
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                &ep_api_key,
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                &ep_encoded_key,
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                &ep_userinfo,
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                &ep_frag,
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
            &[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                "http://gateway.respan.ai/api/v1/systemone",
                "--secret-file",
                missing_str,
                "--passphrase-file",
                missing_str,
            ],
        ];

        for &base in cases {
            for with_json in [false, true] {
                let mut argv = base.to_vec();
                if with_json {
                    argv.push("--json");
                }
                let (out, exit, _) = run_cli(&argv)?;
                assert_eq!(
                    exit,
                    ExitIdentity::MALFORMED_VALUE,
                    "expected MALFORMED_VALUE for {argv:?}, got {out}"
                );
                assert!(
                    out.contains(ERR_SECRET_INVALID_INPUT_001),
                    "expected {ERR_SECRET_INVALID_INPUT_001} for {argv:?}, got {out}"
                );
                assert_no_canaries(&out, "planted negative inline/endpoint");
            }
        }
        // Even before selecting `key`, domain-level unknown option diagnostics redact `-kCANARY`
        // while keeping `observer` unredacted.
        let Err(parse_err) = parse_fss_args([
            OsString::from("observer"),
            OsString::from(&short_k_attached),
        ]) else {
            return Err("expected domain-level -kCANARY to fail parsing".into());
        };
        let rendered_parse_err = format!("{parse_err} | {}", parse_err.repair_guidance());
        assert!(rendered_parse_err.contains("observer"));
        assert_no_canaries(&rendered_parse_err, "domain-level attached short flag");
        assert!(
            !root.join("vault").exists(),
            "refused commands must not initialize <root>/vault"
        );
        Ok(())
    }

    #[test]
    fn planted_negatives_secret_file_symlink_mode_fifo_and_size_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("neg-files")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let pass_file = tmp.path().join("vault.pass");
        write_mode_file(&pass_file, CANARY_PASS.as_bytes(), 0o600)?;

        let root_s = root.to_str().ok_or("utf-8 root")?;
        let pass_s = pass_file.to_str().ok_or("utf-8 pass")?;
        let endpoint = "https://gateway.respan.ai/api/v1/systemone";

        // 1. Symlink `--secret-file`.
        let real_key = tmp.path().join("real.key");
        write_mode_file(&real_key, CANARY_V1.as_bytes(), 0o600)?;
        let sym_key = tmp.path().join("link.key");
        symlink(&real_key, &sym_key)?;

        // 2. Permissive `0644` `--secret-file`.
        let mode_644 = tmp.path().join("mode644.key");
        write_mode_file(&mode_644, CANARY_V1.as_bytes(), 0o644)?;

        // 3. Executable `0700` `--secret-file`.
        let mode_700 = tmp.path().join("mode700.key");
        write_mode_file(&mode_700, CANARY_V1.as_bytes(), 0o700)?;

        // 4. Unix FIFO (`mkfifo`) `--secret-file` — must refuse immediately without blocking.
        let fifo_path = tmp.path().join("pipe.key");
        nix::unistd::mkfifo(
            &fifo_path,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )?;

        for (label, path) in [
            ("symlink", &sym_key),
            ("mode_0644", &mode_644),
            ("mode_0700", &mode_700),
            ("fifo", &fifo_path),
        ] {
            let p_str = path.to_str().ok_or("utf-8 path")?;
            let (out, exit, _) = run_cli(&[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                endpoint,
                "--secret-file",
                p_str,
                "--passphrase-file",
                pass_s,
                "--json",
            ])?;
            assert_ne!(exit, ExitIdentity::SUCCESS, "{label}: {out}");
            assert!(
                out.contains(ERR_SECRET_PERMISSION_DENIED_001),
                "{label}: expected {ERR_SECRET_PERMISSION_DENIED_001}, got {out}"
            );
            assert_no_canaries(&out, label);
        }

        // 5. Oversized `--secret-file`: 4097 bytes, 4097 + '\n', and `MAX_SECRET_BYTES + 1`.
        let make_oversized = |total_key_bytes: usize, suffix: &[u8]| {
            let mut data = CANARY_V1.as_bytes().to_vec();
            data.resize(total_key_bytes, b'x');
            data.extend_from_slice(suffix);
            data
        };
        let over_4k = tmp.path().join("over4k.key");
        write_mode_file(
            &over_4k,
            &make_oversized(MAX_OBSERVER_SECRET_BYTES + 1, b""),
            0o600,
        )?;
        let over_4k_nl = tmp.path().join("over4k_nl.key");
        write_mode_file(
            &over_4k_nl,
            &make_oversized(MAX_OBSERVER_SECRET_BYTES + 1, b"\n"),
            0o600,
        )?;
        let over_max = tmp.path().join("over_max.key");
        write_mode_file(&over_max, &make_oversized(MAX_SECRET_BYTES + 1, b""), 0o600)?;

        for (label, path) in [
            ("4097_bytes", &over_4k),
            ("4097_bytes_nl", &over_4k_nl),
            ("vault_max_plus_1", &over_max),
        ] {
            let p_str = path.to_str().ok_or("utf-8 path")?;
            let (out, exit, _) = run_cli(&[
                "observer",
                "key",
                "import",
                "--root",
                root_s,
                "--provider",
                "respan",
                "--endpoint",
                endpoint,
                "--secret-file",
                p_str,
                "--passphrase-file",
                pass_s,
                "--json",
            ])?;
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{label}: {out}");
            assert!(
                out.contains(ERR_SECRET_INVALID_INPUT_001),
                "{label}: expected {ERR_SECRET_INVALID_INPUT_001}, got {out}"
            );
            assert_no_canaries(&out, label);
        }

        // 6. Exact 4096-byte key with trailing `\n` succeeds.
        let exact_4k = tmp.path().join("exact4k.key");
        write_mode_file(
            &exact_4k,
            &make_oversized(MAX_OBSERVER_SECRET_BYTES, b"\n"),
            0o600,
        )?;
        let exact_s = exact_4k.to_str().ok_or("utf-8 exact")?;
        let (ok_out, ok_exit, _) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "respan",
            "--endpoint",
            endpoint,
            "--secret-file",
            exact_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert_eq!(ok_exit, ExitIdentity::SUCCESS, "{ok_out}");
        assert_no_canaries(&ok_out, "exact 4k import");
        Ok(())
    }

    #[test]
    fn vault_cmd_accepts_semantic_observer_family_and_canonicalizes_endpoint()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("vault-family")?;
        let vault_dir = tmp.path().join("vault");
        let pass_file = tmp.path().join("vault.pass");
        let key_file = tmp.path().join("obs.key");
        write_mode_file(&pass_file, CANARY_PASS.as_bytes(), 0o600)?;
        write_mode_file(&key_file, CANARY_V1.as_bytes(), 0o600)?;

        let vd = vault_dir.to_str().ok_or("utf-8 vd")?;
        let pf = pass_file.to_str().ok_or("utf-8 pf")?;
        let kf = key_file.to_str().ok_or("utf-8 kf")?;
        let control = crate::RequestControl::uncancelled();

        let toks = |xs: &[&str]| -> Vec<ArgToken> {
            xs.iter()
                .enumerate()
                .map(|(index, raw)| ArgToken {
                    raw: (*raw).to_owned(),
                    index,
                })
                .collect()
        };

        let (init_out, init_exit) = execute_vault_command(
            "init",
            &toks(&["--vault-dir", vd, "--passphrase-file", pf, "--json"]),
            &control,
        );
        assert_eq!(init_exit, ExitIdentity::SUCCESS, "{init_out}");

        // Reject query secret on `fss vault set --family semantic_observer`.
        let bad_ep = format!("https://gateway.respan.ai/api/v1?key={CANARY_V1}");
        let (bad_out, bad_exit) = execute_vault_command(
            "set",
            &toks(&[
                "--vault-dir",
                vd,
                "--secret-id",
                "secret:observer:direct",
                "--family",
                "semantic_observer",
                "--target",
                "observer:direct",
                "--endpoint",
                &bad_ep,
                "--passphrase-file",
                pf,
                "--secret-file",
                kf,
                "--json",
            ]),
            &control,
        );
        assert_eq!(bad_exit, ExitIdentity::MALFORMED_VALUE);
        assert_no_canaries(&bad_out, "vault set bad endpoint");

        let (set_out, set_exit) = execute_vault_command(
            "set",
            &toks(&[
                "--vault-dir",
                vd,
                "--secret-id",
                "secret:observer:direct",
                "--family",
                "semantic_observer",
                "--target",
                "observer:direct",
                "--endpoint",
                "https://gateway.respan.ai/api/v1/systemone/?model=foo",
                "--passphrase-file",
                pf,
                "--secret-file",
                kf,
                "--json",
            ]),
            &control,
        );
        assert_eq!(set_exit, ExitIdentity::SUCCESS, "{set_out}");
        assert_no_canaries(&set_out, "vault set semantic_observer");
        assert!(set_out.contains("\"adapter_family\":\"semantic_observer\""));
        assert!(
            set_out
                .contains("\"endpoint_scope\":\"https://gateway.respan.ai:443/api/v1/systemone\"")
        );
        Ok(())
    }

    #[test]
    fn pass4_has_standalone_json_ignores_flag_values() {
        let toks = |xs: &[&str]| -> Vec<ArgToken> {
            xs.iter()
                .enumerate()
                .map(|(index, raw)| ArgToken {
                    raw: (*raw).to_owned(),
                    index,
                })
                .collect()
        };
        assert!(!has_standalone_json(&toks(&["import", "--root", "--json"])));
        assert!(!has_standalone_json(&toks(&[
            "import",
            "--provider",
            "--json"
        ])));
        assert!(has_standalone_json(&toks(&[
            "import", "--root", "/tmp/r", "--json"
        ])));
        assert!(has_standalone_json(&toks(&[
            "import",
            "--root=--json",
            "--json"
        ])));
        assert!(has_standalone_json(&toks(&[
            "import", "--root", "--json", "--json"
        ])));

        let control = crate::RequestControl::uncancelled();
        let (text_out, text_exit) =
            execute_observer_command("key", &toks(&["import", "--root", "--json"]), &control);
        assert_eq!(text_exit, ExitIdentity::MISSING_VALUE);
        assert!(
            !text_out.trim_start().starts_with('{'),
            "expected plain-text error when `--json` is a value of `--root`: {text_out}"
        );

        let (json_out, json_exit) = execute_observer_command(
            "key",
            &toks(&["import", "--root", "--json", "--json"]),
            &control,
        );
        assert_eq!(json_exit, ExitIdentity::MISSING_VALUE);
        assert!(
            json_out.trim_start().starts_with('{'),
            "expected JSON error when standalone `--json` follows value: {json_out}"
        );

        let parsed_text = crate::unified::parse_unified_tokens(&toks(&[
            "observer", "key", "import", "--root", "--json",
        ]));
        assert!(matches!(
            parsed_text,
            Ok(crate::unified::UnifiedParseOutcome::Command(ref cmd)) if !cmd.is_json()
        ));

        let parsed_json = crate::unified::parse_unified_tokens(&toks(&[
            "observer", "key", "import", "--root", "--json", "--json",
        ]));
        assert!(matches!(
            parsed_json,
            Ok(crate::unified::UnifiedParseOutcome::Command(ref cmd)) if cmd.is_json()
        ));
    }

    const CANARY_PROBE: &str = "CANARY-PROBE-9911";

    fn make_tokens(xs: &[&str]) -> Vec<ArgToken> {
        xs.iter()
            .enumerate()
            .map(|(index, raw)| ArgToken {
                raw: (*raw).to_owned(),
                index,
            })
            .collect()
    }

    fn run_probe(args: &[&str]) -> (String, ExitIdentity) {
        let control = crate::RequestControl::uncancelled();
        execute_observer_command("probe", &make_tokens(args), &control)
    }

    fn read_http1_request(
        stream: &mut std::net::TcpStream,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        use std::io::Read as _;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_len: usize = 0;

        loop {
            if let Some(end) = header_end
                && buf.len() >= end.saturating_add(content_len)
            {
                break;
            }
            if buf.len() > 128 * 1024 {
                return Err("mock server request exceeded 128 KiB".into());
            }
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                let head_str = std::str::from_utf8(&buf[..pos])?;
                for line in head_str.split("\r\n").skip(1) {
                    if let Some((name, val)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = val.trim().parse::<usize>()?;
                    }
                }
                header_end = Some(end);
            }
        }
        let end = header_end.ok_or("incomplete HTTP/1.1 request headers")?;
        let head = std::str::from_utf8(&buf[..end])?.to_owned();
        let body_slice = buf
            .get(end..end.saturating_add(content_len))
            .ok_or("truncated HTTP/1.1 request body")?;
        let body = std::str::from_utf8(body_slice)?.to_owned();
        Ok((head, body))
    }

    #[test]
    fn probe_offline_dry_run_respan_json_and_text_zero_io() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDirGuard::new("probe-dry-respan")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let root_s = root.to_str().ok_or("utf-8 root")?;

        let (out, exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--model",
            "span-02-2026-12",
            "--json",
        ]);
        assert_eq!(exit, ExitIdentity::SUCCESS, "{out}");
        let doc = parse_json(&out)?;
        let obj = doc.object().ok_or("probe json object")?;
        assert_eq!(
            obj.get("schema").and_then(Value::text),
            Some(OBSERVER_PROBE_CLI_RESPONSE_SCHEMA)
        );
        assert_eq!(obj.get("action").and_then(Value::text), Some("probe"));
        assert_eq!(
            obj.get("status").and_then(Value::text),
            Some("dry_run_valid")
        );
        assert_eq!(obj.get("provider").and_then(Value::text), Some("respan"));
        assert_eq!(
            obj.get("driver_id").and_then(Value::text),
            Some(SYSTEMONE_RESPAN_DRIVER_ID)
        );
        assert_eq!(
            obj.get("tier").and_then(Value::text),
            Some("external_cloud_api")
        );
        assert_eq!(
            obj.get("is_respan_gateway").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("endpoint_scope").and_then(Value::text),
            Some("https://gateway.respan.ai:443/api/v1/systemone")
        );
        assert_eq!(
            obj.get("requested_model").and_then(Value::text),
            Some("span-02-2026-12")
        );
        assert_eq!(obj.get("resolved_model"), Some(&Value::Null));
        assert_eq!(obj.get("live_probed").and_then(Value::boolean), Some(false));
        assert_eq!(
            obj.get("synthetic_frame_only").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("direct_only_egress").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("privacy_opt_out_enabled").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("vault_present").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            obj.get("vault_checked").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            obj.get("unpinned_model_alias").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            obj.get("unversioned_family_alias").and_then(Value::boolean),
            Some(false)
        );
        assert!(
            !root.join("vault").exists(),
            "dry-run probe must not create <root>/vault"
        );

        // Human-readable mode.
        let (text_out, text_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan-jev",
            "--timeout-ms",
            "5000",
        ]);
        assert_eq!(text_exit, ExitIdentity::SUCCESS, "{text_out}");
        assert!(text_out.contains("status=dry_run_valid"));
        assert!(text_out.contains("live_probed=false"));
        assert!(text_out.contains("synthetic_frame_only=true"));
        assert!(text_out.contains("requested_model=jev"));
        assert!(text_out.contains("supports_images=true"));
        assert!(text_out.contains("warning: model `jev`"));

        // Verify `--help` / `-h` on both `observer` and `observer probe`.
        let control = crate::RequestControl::uncancelled();
        let (obs_help, obs_help_exit) = execute_observer_command("--help", &[], &control);
        assert_eq!(obs_help_exit, ExitIdentity::SUCCESS);
        assert!(obs_help.contains("probe"));
        assert!(obs_help.contains("key"));

        let (probe_help, probe_help_exit) = run_probe(&["--help"]);
        assert_eq!(probe_help_exit, ExitIdentity::SUCCESS);
        assert!(probe_help.contains("--allow-live-probe"));
        assert!(probe_help.contains("--pin-spki"));
        Ok(())
    }

    #[test]
    fn probe_rejects_inline_secret_flags_and_url_secrets_before_io_with_zero_echo()
    -> Result<(), Box<dyn std::error::Error>> {
        let missing_root = "/nonexistent-fss-probe-root-never-touched";
        let api_eq = format!("--api-key={CANARY_PROBE}");
        let apikey_eq = format!("--apikey={CANARY_PROBE}");
        let key_eq = format!("--key={CANARY_PROBE}");
        let tok_eq = format!("--token={CANARY_PROBE}");
        let sec_eq = format!("--secret={CANARY_PROBE}");
        let pw_eq = format!("--password={CANARY_PROBE}");
        let pp_eq = format!("--passphrase={CANARY_PROBE}");
        let short_k = format!("-k{CANARY_PROBE}");
        let short_t = format!("-t{CANARY_PROBE}");
        let short_p = format!("-p{CANARY_PROBE}");
        let short_s = format!("-s{CANARY_PROBE}");

        let flag_cases: &[&[&str]] = &[
            &["--root", missing_root, "--provider", "respan", &api_eq],
            &["--root", missing_root, "--provider", "respan", &apikey_eq],
            &["--root", missing_root, "--provider", "respan", &key_eq],
            &["--root", missing_root, "--provider", "respan", &tok_eq],
            &["--root", missing_root, "--provider", "respan", &sec_eq],
            &["--root", missing_root, "--provider", "respan", &pw_eq],
            &["--root", missing_root, "--provider", "respan", &pp_eq],
            &["--root", missing_root, "--provider", "respan", &short_k],
            &["--root", missing_root, "--provider", "respan", &short_t],
            &["--root", missing_root, "--provider", "respan", &short_p],
            &["--root", missing_root, "--provider", "respan", &short_s],
            &["--api-key", CANARY_PROBE],
            &["-k", CANARY_PROBE],
        ];
        for &base in flag_cases {
            for with_json in [false, true] {
                let mut argv = base.to_vec();
                if with_json {
                    argv.push("--json");
                }
                let (out, exit) = run_probe(&argv);
                assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{argv:?}: {out}");
                assert!(out.contains(ERR_SECRET_INVALID_INPUT_001), "{out}");
                assert!(
                    !out.contains(CANARY_PROBE),
                    "leaked canary in inline flag error: {out}"
                );
            }
        }

        let url_key = format!("https://gateway.respan.ai/api/v1/systemone?key={CANARY_PROBE}");
        let url_api_key =
            format!("https://gateway.respan.ai/api/v1/systemone?api_key={CANARY_PROBE}");
        let url_userinfo =
            format!("https://user:{CANARY_PROBE}@gateway.respan.ai/api/v1/systemone");
        let url_frag = format!("https://gateway.respan.ai/api/v1/systemone#{CANARY_PROBE}");

        for bad_url in [&url_key, &url_api_key, &url_userinfo, &url_frag] {
            for with_json in [false, true] {
                let mut argv = vec![
                    "--root",
                    missing_root,
                    "--provider",
                    "respan",
                    "--base-url",
                    bad_url.as_str(),
                ];
                if with_json {
                    argv.push("--json");
                }
                let (out, exit) = run_probe(&argv);
                assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{out}");
                assert!(
                    !out.contains(CANARY_PROBE),
                    "leaked canary in endpoint error: {out}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn probe_enforces_lan_plaintext_tls_pinning_and_auth_policies()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("probe-lan-policy")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let root_s = root.to_str().ok_or("utf-8 root")?;

        // 1. Plaintext non-loopback LAN refused even with `--allow-insecure-loopback-sidecar`.
        let (pt_out, pt_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "lan",
            "--base-url",
            "http://192.168.1.50:8000/v1/systemone",
            "--allow-insecure-loopback-sidecar",
            "--json",
        ]);
        assert_eq!(pt_exit, ExitIdentity::MALFORMED_VALUE, "{pt_out}");
        assert!(pt_out.contains(ERR_OBSERVER_EGRESS_DENIED_001), "{pt_out}");

        // 2. Plaintext loopback LAN refused WITHOUT `--allow-insecure-loopback-sidecar`.
        let (lb_out, lb_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "lan",
            "--base-url",
            "http://127.0.0.1:8000/v1/systemone",
            "--json",
        ]);
        assert_eq!(lb_exit, ExitIdentity::MALFORMED_VALUE, "{lb_out}");
        assert!(lb_out.contains(ERR_OBSERVER_EGRESS_DENIED_001), "{lb_out}");

        // 3. Non-loopback TLS LAN WITHOUT `--ca-pem` or `--pin-spki` refused fail-closed.
        let (nopin_out, nopin_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "lan",
            "--base-url",
            "https://192.168.1.50:8000/v1/systemone",
            "--json",
        ]);
        assert_eq!(nopin_exit, ExitIdentity::MALFORMED_VALUE, "{nopin_out}");
        assert!(
            nopin_out.contains(ERR_OBSERVER_EGRESS_DENIED_001),
            "{nopin_out}"
        );

        // 4. Non-loopback TLS LAN WITH `--pin-spki sha256:<64hex>` (and bare 64-hex) accepted.
        let pin_hex = "ab".repeat(32);
        let pin_prefixed = format!("sha256:{pin_hex}");
        for pin_arg in [pin_prefixed.as_str(), pin_hex.as_str()] {
            let (ok_out, ok_exit) = run_probe(&[
                "--root",
                root_s,
                "--provider",
                "lan",
                "--base-url",
                "https://192.168.1.50:8000/v1/systemone",
                "--pin-spki",
                pin_arg,
                "--json",
            ]);
            assert_eq!(ok_exit, ExitIdentity::SUCCESS, "{ok_out}");
            let doc = parse_json(&ok_out)?;
            let obj = doc.object().ok_or("lan pin json")?;
            assert_eq!(
                obj.get("tls_trust_source").and_then(Value::text),
                Some("pin_spki")
            );
            assert!(
                obj.get("tls_trust_policy_digest")
                    .and_then(Value::text)
                    .is_some_and(|d| d.starts_with("sha256:"))
            );
            assert_eq!(
                obj.get("privacy_opt_out_enabled").and_then(Value::boolean),
                Some(false)
            );
        }

        // All-zero SPKI pin refused.
        let zero_pin = format!("sha256:{}", "00".repeat(32));
        let (zp_out, zp_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "lan",
            "--base-url",
            "https://192.168.1.50:8000/v1/systemone",
            "--pin-spki",
            &zero_pin,
            "--json",
        ]);
        assert_eq!(zp_exit, ExitIdentity::MALFORMED_VALUE, "{zp_out}");

        // Symlink `--ca-pem` refused.
        let real_pem = tmp.path().join("real.pem");
        fs::write(&real_pem, b"not-a-cert")?;
        let sym_pem = tmp.path().join("link.pem");
        symlink(&real_pem, &sym_pem)?;
        let sym_s = sym_pem.to_str().ok_or("utf-8 sym")?;
        let (sp_out, sp_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "lan",
            "--base-url",
            "https://192.168.1.50:8000/v1/systemone",
            "--ca-pem",
            sym_s,
            "--json",
        ]);
        assert_eq!(sp_exit, ExitIdentity::MALFORMED_VALUE, "{sp_out}");
        assert!(sp_out.contains(ERR_NOTIFY_TLS_CERT_001), "{sp_out}");

        // 5. `--lan-no-auth` on ExternalCloudApi (`respan`) refused fail-closed.
        let (cloud_out, cloud_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--lan-no-auth",
            "--json",
        ]);
        assert_eq!(cloud_exit, ExitIdentity::MALFORMED_VALUE, "{cloud_out}");
        assert!(
            cloud_out.contains(ERR_OBSERVER_EGRESS_DENIED_001),
            "{cloud_out}"
        );
        Ok(())
    }

    #[test]
    fn probe_enforces_unpinned_model_alias_and_flag_hygiene()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("probe-alias")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let root_s = root.to_str().ok_or("utf-8 root")?;

        // `--model latest` refused without `--allow-unpinned-lab-alias`.
        let (ref_out, ref_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--model",
            "latest",
            "--json",
        ]);
        assert_eq!(ref_exit, ExitIdentity::MALFORMED_VALUE, "{ref_out}");
        assert!(ref_out.contains(ERR_NET_STALE_GENERATION_001), "{ref_out}");

        // Accepted with `--allow-unpinned-lab-alias`.
        let (ok_out, ok_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--model",
            "latest",
            "--allow-unpinned-lab-alias",
            "--json",
        ]);
        assert_eq!(ok_exit, ExitIdentity::SUCCESS, "{ok_out}");
        let doc = parse_json(&ok_out)?;
        let obj = doc.object().ok_or("alias json")?;
        assert_eq!(
            obj.get("unpinned_model_alias").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("allow_unpinned_lab_alias").and_then(Value::boolean),
            Some(true)
        );

        // Invalid `--timeout-ms` rejected.
        for bad_ms in ["0", "120001", "abc", "+500"] {
            let (out, exit) = run_probe(&[
                "--root",
                root_s,
                "--provider",
                "respan",
                "--timeout-ms",
                bad_ms,
                "--json",
            ]);
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{bad_ms}: {out}");
        }

        // Duplicate flags, unknown flags, unexpected positionals, boolean inline values rejected.
        let (_, dup_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--provider",
            "respan",
        ]);
        assert_eq!(dup_exit, ExitIdentity::DUPLICATE_OPTION);

        let (_, unk_exit) = run_probe(&["--root", root_s, "--provider", "respan", "--bogus"]);
        assert_eq!(unk_exit, ExitIdentity::UNKNOWN_OPTION);

        let (_, pos_exit) = run_probe(&["--root", root_s, "--provider", "respan", "extra"]);
        assert_eq!(pos_exit, ExitIdentity::UNEXPECTED_POSITIONAL);

        let (_, bool_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--allow-live-probe=true",
        ]);
        assert_eq!(bool_exit, ExitIdentity::MALFORMED_VALUE);

        // `has_standalone_json` accurately skips values of all new value-taking probe flags.
        assert!(!has_standalone_json(&make_tokens(&[
            "observer",
            "probe",
            "--root",
            "/tmp/x",
            "--provider",
            "respan",
            "--base-url",
            "--json",
        ])));
        assert!(has_standalone_json(&make_tokens(&[
            "observer",
            "probe",
            "--root",
            "/tmp/x",
            "--provider",
            "respan",
            "--base-url",
            "--json",
            "--json",
        ])));
        for flag in [
            "--base-url",
            "--model",
            "--ca-pem",
            "--pin-spki",
            "--timeout-ms",
        ] {
            assert!(
                !has_standalone_json(&make_tokens(&[flag, "--json"])),
                "expected false for `{flag} --json`"
            );
            assert!(
                has_standalone_json(&make_tokens(&[flag, "--json", "--json"])),
                "expected true for `{flag} --json --json`"
            );
        }
        Ok(())
    }

    #[test]
    fn probe_vault_readiness_and_non_systemone_live_refusal_zero_leak()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("probe-vault")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let pass_file = tmp.path().join("vault.pass");
        let key_file = tmp.path().join("openai.key");
        write_mode_file(&pass_file, CANARY_PASS.as_bytes(), 0o600)?;
        write_mode_file(&key_file, CANARY_PROBE.as_bytes(), 0o600)?;

        let root_s = root.to_str().ok_or("utf-8 root")?;
        let pass_s = pass_file.to_str().ok_or("utf-8 pass")?;
        let key_s = key_file.to_str().ok_or("utf-8 key")?;

        let (imp_out, imp_exit, _) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "openai",
            "--endpoint",
            "https://api.openai.com/v1/chat/completions",
            "--secret-file",
            key_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert_eq!(imp_exit, ExitIdentity::SUCCESS, "{imp_out}");

        // Offline dry-run with passphrase verifies active handle metadata without echoing secrets.
        let (dry_out, dry_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "openai",
            "--passphrase-file",
            pass_s,
            "--json",
        ]);
        assert_eq!(dry_exit, ExitIdentity::SUCCESS, "{dry_out}");
        assert!(!dry_out.contains(CANARY_PROBE));
        assert_no_canaries(&dry_out, "openai dry-run");
        let dry_doc = parse_json(&dry_out)?;
        let dry_obj = dry_doc.object().ok_or("openai dry json")?;
        assert_eq!(
            dry_obj.get("vault_present").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            dry_obj.get("vault_checked").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            dry_obj.get("secret_status").and_then(Value::text),
            Some("active")
        );
        assert_eq!(
            dry_obj.get("live_probed").and_then(Value::boolean),
            Some(false)
        );

        // Live probe on non-SystemOne cloud returns structured ERR-OBSERVER-CAPABILITY-001.
        let (live_out, live_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "openai",
            "--passphrase-file",
            pass_s,
            "--allow-live-probe",
            "--json",
        ]);
        assert_eq!(live_exit, ExitIdentity::RUNTIME_FAILURE, "{live_out}");
        assert!(live_out.contains(ERR_OBSERVER_CAPABILITY_001), "{live_out}");
        assert!(!live_out.contains(CANARY_PROBE));
        assert_no_canaries(&live_out, "openai live refusal");
        Ok(())
    }

    #[test]
    fn probe_live_loopback_lan_no_auth_and_vault_bearer_zero_respan_header()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;
        use std::net::TcpListener;

        let synth = fss_reference::observer_net::systemone::build_synthetic_probe_frame_280x280()?;
        assert_eq!(synth.width(), 280);
        assert_eq!(synth.height(), 280);

        let tmp = TempDirGuard::new("probe-live-lan")?;
        let root = tmp.path().join("deploy");
        fs::create_dir_all(&root)?;
        let root_s = root.to_str().ok_or("utf-8 root")?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://127.0.0.1:{}/v1/systemone", addr.port());

        // Case 1: unauthenticated `--lan-no-auth` loopback live probe.
        let (out, exit, captured_head, captured_body) = std::thread::scope(
            |scope| -> Result<(String, ExitIdentity, String, String), Box<dyn std::error::Error>> {
                let server = scope.spawn(
                    || -> Result<(String, String), String> {
                        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
                        let (head, body) =
                            read_http1_request(&mut stream).map_err(|e| e.to_string())?;
                        let resp_body = r#"{"model":"span-02-local-2026-12","answers":{"q_probe_noul":{"type":"noul","yes":0.9,"no":0.1}},"usage":{"input_tokens":12,"output_tokens":0,"reasoning_tokens":0,"latency_ms":4}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        stream
                            .write_all(resp.as_bytes())
                            .map_err(|e| e.to_string())?;
                        stream.flush().map_err(|e| e.to_string())?;
                        Ok((head, body))
                    },
                );

                let (out, exit) = run_probe(&[
                    "--root",
                    root_s,
                    "--provider",
                    "lan",
                    "--base-url",
                    &base_url,
                    "--lan-no-auth",
                    "--allow-insecure-loopback-sidecar",
                    "--allow-live-probe",
                    "--timeout-ms",
                    "5000",
                    "--json",
                ]);
                let (head, body) = server
                    .join()
                    .map_err(|_| "mock loopback server thread panicked")?
                    .map_err(io::Error::other)?;
                Ok((out, exit, head, body))
            },
        )?;

        assert_eq!(exit, ExitIdentity::SUCCESS, "{out}");
        assert!(
            captured_head.starts_with("POST /v1/systemone HTTP/1.1\r\n"),
            "unexpected request line: {captured_head}"
        );
        let head_lower = captured_head.to_ascii_lowercase();
        assert!(
            !head_lower.contains("x-data-respan-params"),
            "LAN probe must NEVER send X-Data-Respan-Params header: {captured_head}"
        );
        assert!(
            !head_lower.contains("\r\nauthorization:"),
            "--lan-no-auth probe must not send Authorization header: {captured_head}"
        );
        assert!(
            !captured_body.contains("respan_params"),
            "LAN probe must NEVER send respan_params in body: {captured_body}"
        );

        let doc = parse_json(&out)?;
        let obj = doc.object().ok_or("live probe json")?;
        assert_eq!(
            obj.get("schema").and_then(Value::text),
            Some(OBSERVER_PROBE_CLI_RESPONSE_SCHEMA)
        );
        assert_eq!(obj.get("status").and_then(Value::text), Some("probed"));
        assert_eq!(
            obj.get("driver_id").and_then(Value::text),
            Some(SYSTEMONE_LAN_DRIVER_ID)
        );
        assert_eq!(obj.get("live_probed").and_then(Value::boolean), Some(true));
        assert_eq!(
            obj.get("synthetic_frame_only").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("resolved_model").and_then(Value::text),
            Some("span-02-local-2026-12")
        );
        assert_eq!(
            obj.get("privacy_opt_out_enabled").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            obj.get("key_quarantined").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(obj.get("respan_log_id"), Some(&Value::Null));
        let observed = obj
            .get("observed")
            .and_then(Value::object)
            .ok_or("observed object")?;
        assert_eq!(
            observed
                .get("supports_reasoning_budget")
                .and_then(Value::boolean),
            Some(true)
        );

        // Case 2: vault-leased bearer token loopback live probe (verifies Authorization header
        // and zero canary leakage in CLI output).
        let pass_file = tmp.path().join("vault.pass");
        let key_file = tmp.path().join("lan.key");
        write_mode_file(&pass_file, CANARY_PASS.as_bytes(), 0o600)?;
        write_mode_file(&key_file, CANARY_PROBE.as_bytes(), 0o600)?;
        let pass_s = pass_file.to_str().ok_or("utf-8 pass")?;
        let key_s = key_file.to_str().ok_or("utf-8 key")?;

        let (imp_out, imp_exit, _) = run_cli(&[
            "observer",
            "key",
            "import",
            "--root",
            root_s,
            "--provider",
            "lan",
            "--endpoint",
            &base_url,
            "--secret-file",
            key_s,
            "--passphrase-file",
            pass_s,
            "--json",
        ])?;
        assert_eq!(imp_exit, ExitIdentity::SUCCESS, "{imp_out}");

        let (out2, exit2, head2, body2) = std::thread::scope(
            |scope| -> Result<(String, ExitIdentity, String, String), Box<dyn std::error::Error>> {
                let server = scope.spawn(|| -> Result<(String, String), String> {
                    let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
                    let (head, body) =
                        read_http1_request(&mut stream).map_err(|e| e.to_string())?;
                    let resp_body = r#"{"model":"span-02-local-2026-12","answers":{"q_probe_noul":{"type":"noul","yes":0.9,"no":0.1}},"usage":{"input_tokens":12,"output_tokens":0,"reasoning_tokens":0,"latency_ms":4}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    stream
                        .write_all(resp.as_bytes())
                        .map_err(|e| e.to_string())?;
                    stream.flush().map_err(|e| e.to_string())?;
                    Ok((head, body))
                });

                let (out, exit) = run_probe(&[
                    "--root",
                    root_s,
                    "--provider",
                    "lan",
                    "--base-url",
                    &base_url,
                    "--passphrase-file",
                    pass_s,
                    "--allow-insecure-loopback-sidecar",
                    "--allow-live-probe",
                    "--timeout-ms",
                    "5000",
                    "--json",
                ]);
                let (head, body) = server
                    .join()
                    .map_err(|_| "mock loopback server thread panicked")?
                    .map_err(io::Error::other)?;
                Ok((out, exit, head, body))
            },
        )?;

        assert_eq!(exit2, ExitIdentity::SUCCESS, "{out2}");
        assert!(!out2.contains(CANARY_PROBE), "leaked bearer canary: {out2}");
        assert_no_canaries(&out2, "live lan bearer");
        assert!(
            head2.contains(&format!("Authorization: Bearer {CANARY_PROBE}\r\n")),
            "expected Bearer header on wire"
        );
        assert!(!head2.to_ascii_lowercase().contains("x-data-respan-params"));
        assert!(!body2.contains("respan_params"));
        Ok(())
    }

    #[test]
    fn pass7_bundled_short_normalized_long_secret_flags_help_ordering_and_verb_scoped_flags() {
        const CANARY_P7: &str = "CANARY_SECRET_999";
        let control = crate::RequestControl::uncancelled();

        // [#19] Bundled short secret flags and normalized long secret flags rejected with zero echo.
        for bad_args in [
            vec!["-vkCANARY_SECRET_999"],
            vec!["-vkFOOBAR_999"],
            vec!["-vKFOOBAR_999"],
            vec!["-vt=CANARY_SECRET_999"],
            vec!["-vpFOOBAR_999"],
            vec!["-vsFOOBAR_999"],
            vec!["--x-api-key=CANARY_SECRET_999"],
            vec!["--x_api_key=CANARY_SECRET_999"],
            vec!["--x-goog-api-key=CANARY_SECRET_999"],
            vec!["--respan-api-key", CANARY_P7],
            vec!["--openai-api-key", CANARY_P7],
            vec!["--anthropic-api-key=CANARY_SECRET_999"],
            vec!["--access-token=CANARY_SECRET_999"],
            vec!["--refresh-token=CANARY_SECRET_999"],
            vec!["--bearer-token=CANARY_SECRET_999"],
            vec!["--secret-key=CANARY_SECRET_999"],
            vec!["--client-secret=CANARY_SECRET_999"],
            vec!["--passwd=CANARY_SECRET_999"],
            vec!["--pwd=CANARY_SECRET_999"],
            vec!["--credential=CANARY_SECRET_999"],
            vec!["--credentials=CANARY_SECRET_999"],
        ] {
            let (out, exit) = run_probe(&bad_args);
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{bad_args:?}: {out}");
            assert!(
                out.contains(ERR_SECRET_INVALID_INPUT_001),
                "{bad_args:?}: {out}"
            );
            assert!(
                !out.contains(CANARY_P7) && !out.contains("FOOBAR_999"),
                "leaked canary for {bad_args:?}: {out}"
            );
        }

        // Unknown bundled single-dash flag without k/t/p/s must still redact attached payload.
        let (unk_probe_out, unk_probe_exit) = run_probe(&["-vzFOOBAR_999"]);
        assert_eq!(unk_probe_exit, ExitIdentity::UNKNOWN_OPTION);
        assert!(
            !unk_probe_out.contains("FOOBAR_999"),
            "probe echoed unknown attached short flag: {unk_probe_out}"
        );
        let (unk_key_out, unk_key_exit) =
            execute_observer_command("key", &make_tokens(&["import", "-vzFOOBAR_999"]), &control);
        assert_eq!(unk_key_exit, ExitIdentity::UNKNOWN_OPTION);
        assert!(
            !unk_key_out.contains("FOOBAR_999"),
            "key echoed unknown attached short flag: {unk_key_out}"
        );

        // Legitimate observer flags must NOT falsely match forbidden secret flag names.
        assert!(!contains_forbidden_argv_secret_flag(&make_tokens(&[
            "--root",
            "/tmp/deploy",
            "--provider",
            "respan",
            "--secret-file",
            "/tmp/key",
            "--secret-id",
            "secret:observer:respan",
            "--passphrase-file",
            "/tmp/pass",
            "--vault-passphrase-file",
            "/tmp/pass",
            "--pin-spki",
            "sha256:01",
            "--help",
            "-h",
        ])));

        // [#18] Unified parser dispatches `--api-key ... --help` so inline secret refusal runs
        // before help rendering, renders help for benign `observer probe --help`, and ignores
        // `--help` consumed as the value of a probe option (`--model --help`).
        let secret_help_tokens =
            make_tokens(&["observer", "probe", "--api-key", CANARY_P7, "--help"]);
        let parsed_secret_help = crate::unified::parse_unified_tokens(&secret_help_tokens);
        assert!(
            matches!(
                parsed_secret_help,
                Ok(crate::unified::UnifiedParseOutcome::Command(_))
            ),
            "expected Command dispatch for secret + --help, got {parsed_secret_help:?}"
        );
        if let Ok(crate::unified::UnifiedParseOutcome::Command(cmd)) = parsed_secret_help {
            let (out, exit) = crate::unified::execute_unified_with_control(&cmd, &control);
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{out}");
            assert!(out.contains(ERR_SECRET_INVALID_INPUT_001), "{out}");
            assert!(!out.contains(CANARY_P7), "leaked canary: {out}");
        }

        let benign_help =
            crate::unified::parse_unified_tokens(&make_tokens(&["observer", "probe", "--help"]));
        assert!(
            matches!(
                benign_help,
                Ok(crate::unified::UnifiedParseOutcome::Help(_))
            ),
            "expected Help for benign observer probe --help, got {benign_help:?}"
        );

        let model_val_help = crate::unified::parse_unified_tokens(&make_tokens(&[
            "observer",
            "probe",
            "--root",
            "/r",
            "--provider",
            "respan",
            "--model",
            "--help",
        ]));
        assert!(
            matches!(
                model_val_help,
                Ok(crate::unified::UnifiedParseOutcome::Command(_))
            ),
            "expected Command when --help is the value of --model, got {model_val_help:?}"
        );

        // `execute_observer_key` ignores `--help` consumed as the value of a key option, while
        // `key revoke` does not treat `--secret-file` as value-taking.
        let (key_val_out, key_val_exit) = execute_observer_command(
            "key",
            &make_tokens(&["import", "--root", "--help"]),
            &control,
        );
        assert_eq!(key_val_exit, ExitIdentity::MISSING_VALUE, "{key_val_out}");
        assert!(!has_standalone_help_for_verb(
            "key",
            &make_tokens(&["import", "--secret-file", "--help"])
        ));
        assert!(has_standalone_help_for_verb(
            "key",
            &make_tokens(&["revoke", "--secret-file", "--help"])
        ));

        // [#30] Cross-verb value flags do not swallow standalone `--json` or `--help`.
        assert!(has_standalone_json_for_verb(
            "probe",
            &make_tokens(&["--endpoint", "--json"])
        ));
        assert!(has_standalone_json_for_verb(
            "key",
            &make_tokens(&["import", "--model", "--json"])
        ));
        assert!(has_standalone_json_for_verb(
            "key",
            &make_tokens(&["revoke", "--secret-file", "--json"])
        ));
        assert!(!has_standalone_json_for_verb(
            "key",
            &make_tokens(&["import", "--secret-file", "--json"])
        ));
        assert!(!has_standalone_json_for_verb(
            "probe",
            &make_tokens(&["--model", "--json"])
        ));

        // [#29] Probe usage line advertises `[--principal <principal-id>]`.
        assert!(observer_probe_help_text().contains("[--principal <principal-id>]"));
    }

    #[test]
    fn pass8_verb_aware_secret_flag_filter_normalization_and_verb_slot_redaction()
    -> Result<(), Box<dyn std::error::Error>> {
        const CANARY_P8: &str = "CANARY_SECRET";

        // [M4] Single-dash option values following verb-accepted value-taking flags must not false-
        // positive, while `--` in value slot still leaves the next token scanned in flag position.
        assert!(!contains_forbidden_argv_secret_flag_for_verb(
            "probe",
            &make_tokens(&[
                "--root",
                "-tmp",
                "--provider",
                "respan",
                "--model",
                "-span-02",
                "--json",
            ]),
        ));
        assert!(!contains_forbidden_argv_secret_flag_for_verb(
            "key",
            &make_tokens(&["import", "--secret-file", "-key.pem"]),
        ));
        assert!(contains_forbidden_argv_secret_flag_for_verb(
            "probe",
            &make_tokens(&["--root", "--", "-pCANARY_SECRET"]),
        ));

        let (missing_dash_out, missing_dash_exit) = run_probe(&[
            "--root",
            "-tmp",
            "--provider",
            "respan",
            "--model",
            "-span-02",
            "--json",
        ]);
        assert_eq!(
            missing_dash_exit,
            ExitIdentity::RUNTIME_FAILURE,
            "{missing_dash_out}"
        );
        assert!(
            !missing_dash_out.contains("inline secrets"),
            "unexpected inline-secret false positive: {missing_dash_out}"
        );

        let tmp = TempDirGuard::new("dash-model")?;
        let root_s = tmp.path().to_str().ok_or("utf-8 temp root")?;
        let (ok_out, ok_exit) = run_probe(&[
            "--root",
            root_s,
            "--provider",
            "respan",
            "--model",
            "-span-02",
            "--json",
        ]);
        assert_eq!(ok_exit, ExitIdentity::SUCCESS, "{ok_out}");

        // [M4] Long secret flags in flag slot or value slot, multi-dash prefixes, dot separators,
        // and newly added long aliases are all rejected with ERR-SECRET-INVALID-INPUT-001 and zero
        // echo.
        for bad_args in [
            vec!["--root", "/r", "--api-key=CANARY"],
            vec!["--root", "--api-key=CANARY"],
            vec!["--root", "--api-key", "CANARY"],
            vec!["--root", "--", "-pCANARY"],
            vec!["---api-key=CANARY"],
            vec!["--api.key=CANARY"],
            vec!["--auth-token=CANARY"],
            vec!["--secret-value=CANARY"],
            vec!["--plaintext-secret=CANARY"],
            vec!["--private-key=CANARY"],
            vec!["--signing-key=CANARY"],
            vec!["--local-key=CANARY"],
            vec!["--basic-auth=CANARY"],
        ] {
            let (out, exit) = run_probe(&bad_args);
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{bad_args:?}: {out}");
            assert!(
                out.contains(ERR_SECRET_INVALID_INPUT_001),
                "{bad_args:?}: {out}"
            );
            assert!(
                !out.contains("CANARY"),
                "leaked canary for {bad_args:?}: {out}"
            );
        }

        // [H2] Forbidden secret flags placed in the `observer` verb slot never echo secret bytes
        // in Display, repair guidance, or Debug formatting.
        for verb_slot in ["-vkCANARY_SECRET", "--api-key=CANARY_SECRET"] {
            let parsed =
                crate::unified::parse_unified_tokens(&make_tokens(&["observer", verb_slot]));
            let rendered_dbg = format!("{parsed:?}");
            assert!(
                !rendered_dbg.contains(CANARY_P8),
                "parse_unified_tokens Debug leaked canary for {verb_slot}: {rendered_dbg}"
            );
            let Err(err) = parsed else {
                return Err(format!("expected verb-slot rejection for {verb_slot}").into());
            };
            let rendered = format!("{err} | {}", err.repair_guidance());
            assert!(rendered.contains("observer"), "{rendered}");
            assert!(
                rendered.contains(ERR_SECRET_INVALID_INPUT_001),
                "{rendered}"
            );
            assert!(
                !rendered.contains(CANARY_P8),
                "parse_unified_tokens Display leaked canary for {verb_slot}: {rendered}"
            );
        }
        Ok(())
    }

    fn write_test_observer_audit_file(
        state_dir: &Path,
        records: &[ObserverEgressAuditRecord],
    ) -> Result<(), Box<dyn std::error::Error>> {
        use fss_core::{CanonicalEncode, CanonicalEncoder};
        use fss_daemon::observer_supervisor::OBSERVER_AUDIT_FILENAME;

        fs::create_dir_all(state_dir)?;
        let mut enc = CanonicalEncoder::new();
        enc.u64(u64::try_from(records.len())?);
        for rec in records {
            rec.encode_canonical(&mut enc);
        }
        let body = enc.finish();
        let body_len = u32::try_from(body.len())?;
        let mut framed = Vec::with_capacity(10 + body.len() + 32);
        framed.extend_from_slice(b"FSOA");
        framed.extend_from_slice(&1_u16.to_be_bytes());
        framed.extend_from_slice(&body_len.to_be_bytes());
        framed.extend_from_slice(&body);
        let mut preimage = Vec::with_capacity(37 + framed.len());
        preimage.extend_from_slice(b"fss-internal-observer-egress-audit-v1");
        preimage.extend_from_slice(&framed);
        let checksum = ContentDigest::sha256(&preimage).bytes();
        framed.extend_from_slice(&checksum);
        write_mode_file(&state_dir.join(OBSERVER_AUDIT_FILENAME), &framed, 0o600)
    }

    #[test]
    fn observer_status_offline_reads_persisted_budget_and_manifest_permissions()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_daemon::observer_manifest::ObserverBudgetConfig;
        use fss_daemon::observer_supervisor::{
            OBSERVER_BUDGET_FILENAME, ObserverChargeKind, ObserverMonetaryBudget,
        };

        let tmp = TempDirGuard::new("status-offline")?;
        let root_s = tmp.path().to_str().ok_or("utf-8 temp root")?;
        let now_ns = 1_796_791_610_i128 * 1_000_000_000_i128;
        let budget_cfg = ObserverBudgetConfig {
            session_cap_micro_usd: 100_000,
            daily_cap_micro_usd: 100_000,
            monthly_cap_micro_usd: 1_000_000,
            high_loss_reserve_pct: 20,
            per_camera_daily_caps_micro_usd: BTreeMap::new(),
            max_egress_kbps: 512,
        };
        let mut budget = ObserverMonetaryBudget::new_at(now_ns);
        budget.record_charge(
            &budget_cfg,
            now_ns,
            "cam:front",
            ObserverChargeKind::StreamBeat,
            80_000,
            100,
            50,
            16_384,
        );
        budget.record_frame_admitted();
        budget.record_egress_frame(16_384, true, true);
        budget.save_atomic(&tmp.path().join("state"))?;

        let site_json = br#"{"observer_budget":{"session_cap_micro_usd":100000,"daily_cap_micro_usd":100000,"monthly_cap_micro_usd":1000000,"high_loss_reserve_pct":20,"max_egress_kbps":512}}"#;
        let site_path = tmp.path().join("site.json");
        write_mode_file(&site_path, site_json, 0o600)?;

        let control = crate::RequestControl::uncancelled();
        let (out_ok, exit_ok) = execute_observer_command(
            "status",
            &make_tokens(&["--root", root_s, "--json"]),
            &control,
        );
        assert_eq!(exit_ok, ExitIdentity::SUCCESS, "{out_ok}");
        assert_no_canaries(&out_ok, "observer status 0600");
        let parsed = parse_json(&out_ok)?;
        let obj = parsed.object().ok_or("expected JSON object")?;
        assert_eq!(
            obj.get("source").and_then(Value::text),
            Some("offline_state")
        );
        assert_eq!(obj.get("configured").and_then(Value::boolean), Some(true));
        assert_eq!(obj.get("budget_rung").and_then(Value::integer), Some(1));
        assert_eq!(
            obj.get("budget_rung_label").and_then(Value::text),
            Some("conserve_75pct")
        );
        assert_eq!(
            obj.get("daily_spend_micro_usd").and_then(Value::integer),
            Some(80_000)
        );
        assert_eq!(obj.get("daily_usd").and_then(Value::text), Some("0.080000"));
        assert_eq!(obj.get("total_usd").and_then(Value::text), Some("0.080000"));
        assert_eq!(
            obj.get("daily_exceeds_monthly_warning")
                .and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            obj.get("biometric_queries_sent").and_then(Value::integer),
            Some(0)
        );
        assert_eq!(
            obj.get("manifest_permissions").and_then(Value::text),
            Some("ok")
        );

        fs::set_permissions(&site_path, fs::Permissions::from_mode(0o644))?;
        let (out_bad, exit_bad) = execute_observer_command(
            "status",
            &make_tokens(&["--root", root_s, "--json"]),
            &control,
        );
        assert_eq!(exit_bad, ExitIdentity::SUCCESS, "{out_bad}");
        let parsed_bad = parse_json(&out_bad)?;
        let obj_bad = parsed_bad.object().ok_or("expected JSON object")?;
        assert_eq!(
            obj_bad.get("manifest_permissions").and_then(Value::text),
            Some("insecure")
        );

        let (human_bad, human_exit) =
            execute_observer_command("status", &make_tokens(&["--root", root_s]), &control);
        assert_eq!(human_exit, ExitIdentity::SUCCESS, "{human_bad}");
        assert!(human_bad.contains("warning:"), "{human_bad}");
        assert!(human_bad.contains("0644"), "{human_bad}");

        let explicit_sock = tmp.path().join("run").join("daemon.sock");
        let explicit_sock_s = explicit_sock.to_str().ok_or("utf-8 socket path")?;
        let (sock_out, sock_exit) = execute_observer_command(
            "status",
            &make_tokens(&["--root", root_s, "--socket", explicit_sock_s, "--json"]),
            &control,
        );
        assert_eq!(sock_exit, ExitIdentity::RUNTIME_FAILURE, "{sock_out}");
        assert!(sock_out.contains(ERR_DAEMON_OFFLINE_001), "{sock_out}");

        // Corrupt budget binary must fail closed rather than silently zeroing spend.
        fs::write(
            tmp.path().join("state").join(OBSERVER_BUDGET_FILENAME),
            b"CORRUPT",
        )?;
        let (corrupt_out, corrupt_exit) = execute_observer_command(
            "status",
            &make_tokens(&["--root", root_s, "--json"]),
            &control,
        );
        assert_eq!(corrupt_exit, ExitIdentity::RUNTIME_FAILURE, "{corrupt_out}");
        Ok(())
    }

    #[test]
    fn observer_audit_egress_offline_filters_window_and_formats_metrics()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_daemon::observer_supervisor::ObserverMonetaryBudget;

        let tmp = TempDirGuard::new("audit-egress-offline")?;
        let state_dir = tmp.path().join("state");
        let now_ns = 1_796_791_610_i128 * 1_000_000_000_i128;
        let since_ns = now_ns - i128::from(24 * SECONDS_PER_HOUR_U64 * NS_PER_SECOND_U64);

        let mut budget = ObserverMonetaryBudget::new_at(now_ns);
        for _ in 0..4 {
            budget.record_frame_admitted();
        }
        budget.save_atomic(&state_dir)?;
        write_mode_file(&tmp.path().join("site.json"), b"{}", 0o600)?;

        let digest_a = ContentDigest::sha256(b"mask-front-v1");
        let digest_b = ContentDigest::sha256(b"mask-rear-v2");
        let mut expected_digests = vec![digest_a.to_text(), digest_b.to_text()];
        expected_digests.sort();

        write_test_observer_audit_file(
            &state_dir,
            &[
                ObserverEgressAuditRecord {
                    timestamp_ns: since_ns - 1,
                    sensor_id: "cam:stale".to_owned(),
                    provider_id: "respan".to_owned(),
                    session_id: "obs:old".to_owned(),
                    memory_epoch: 1,
                    mask_binding_digest: ContentDigest::sha256(b"mask-old"),
                    bytes_sent: 9_999_999,
                    cost_micro_usd: 999_999,
                    opt_out_requested: false,
                    high_loss: false,
                },
                ObserverEgressAuditRecord {
                    timestamp_ns: since_ns,
                    sensor_id: "cam:front".to_owned(),
                    provider_id: "respan".to_owned(),
                    session_id: "obs:s1".to_owned(),
                    memory_epoch: 2,
                    mask_binding_digest: digest_a,
                    bytes_sent: 1_048_576,
                    cost_micro_usd: 120_000,
                    opt_out_requested: true,
                    high_loss: false,
                },
                ObserverEgressAuditRecord {
                    timestamp_ns: now_ns - 60_000_000_000,
                    sensor_id: "cam:rear".to_owned(),
                    provider_id: "lan".to_owned(),
                    session_id: "obs:s2".to_owned(),
                    memory_epoch: 3,
                    mask_binding_digest: digest_b,
                    bytes_sent: 524_288,
                    cost_micro_usd: 5_005,
                    opt_out_requested: false,
                    high_loss: true,
                },
            ],
        )?;

        let opts_json = ObserverAuditEgressOpts {
            root: tmp.path().to_path_buf(),
            last: "24h".to_owned(),
            socket: None,
            json: true,
        };
        let (out, exit) = run_audit_egress_at(&opts_json, now_ns);
        assert_eq!(exit, ExitIdentity::SUCCESS, "{out}");
        assert_no_canaries(&out, "observer audit-egress json");
        let parsed = parse_json(&out)?;
        let obj = parsed.object().ok_or("expected JSON object")?;
        assert_eq!(
            obj.get("source").and_then(Value::text),
            Some("offline_state")
        );
        assert_eq!(obj.get("window").and_then(Value::text), Some("24h"));
        assert_eq!(
            obj.get("since_unix_ns").and_then(Value::integer),
            Some(since_ns)
        );
        assert_eq!(obj.get("frames_sent").and_then(Value::integer), Some(2));
        assert_eq!(obj.get("frames_admitted").and_then(Value::integer), Some(4));
        assert_eq!(
            obj.get("frames_admitted_cumulative")
                .and_then(Value::integer),
            Some(4)
        );
        assert_eq!(
            obj.get("window_records_cap").and_then(Value::integer),
            Some(i128::try_from(MAX_IPC_OBSERVER_AUDIT_RECORDS)?)
        );
        assert_eq!(
            obj.get("audit_records_truncated").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(obj.get("footage_pct").and_then(Value::text), Some("50.00%"));
        assert_eq!(
            obj.get("bytes_sent").and_then(Value::integer),
            Some(1_572_864)
        );
        assert_eq!(obj.get("mib").and_then(Value::text), Some("1.50"));
        assert_eq!(
            obj.get("masked_frames_sent").and_then(Value::integer),
            Some(2)
        );
        assert_eq!(obj.get("masked_pct").and_then(Value::text), Some("100.00%"));
        let actual_digests: Vec<String> = obj
            .get("mask_binding_digests")
            .and_then(Value::array)
            .ok_or("expected mask_binding_digests array")?
            .iter()
            .filter_map(|v| v.text().map(ToOwned::to_owned))
            .collect();
        assert_eq!(actual_digests, expected_digests);
        assert_eq!(
            obj.get("opt_out_frames_sent").and_then(Value::integer),
            Some(1)
        );
        assert_eq!(
            obj.get("disable_log_opt_out_pct").and_then(Value::text),
            Some("50.00%")
        );
        assert_eq!(
            obj.get("total_cost_micro_usd").and_then(Value::integer),
            Some(125_005)
        );
        assert_eq!(obj.get("total_usd").and_then(Value::text), Some("0.125005"));
        assert_eq!(
            obj.get("biometric_queries_sent").and_then(Value::integer),
            Some(0)
        );
        assert_eq!(
            obj.get("manifest_permissions").and_then(Value::text),
            Some("ok")
        );
        assert_eq!(obj.get("records_count").and_then(Value::integer), Some(2));
        let providers = obj
            .get("providers")
            .and_then(Value::array)
            .ok_or("expected providers array")?;
        assert_eq!(providers.len(), 2);

        let opts_text = ObserverAuditEgressOpts {
            root: tmp.path().to_path_buf(),
            last: "24h".to_owned(),
            socket: None,
            json: false,
        };
        let (text_out, text_exit) = run_audit_egress_at(&opts_text, now_ns);
        assert_eq!(text_exit, ExitIdentity::SUCCESS, "{text_out}");
        assert!(
            text_out.contains("100.00% masked under digest(s):"),
            "{text_out}"
        );
        assert!(
            text_out.contains("disable_log opt-out: 50.00%"),
            "{text_out}"
        );
        assert!(text_out.contains("total_usd: $0.125005"), "{text_out}");
        assert!(text_out.contains("0 biometric queries"), "{text_out}");
        assert!(!text_out.contains("cam:stale"), "{text_out}");
        assert_no_canaries(&text_out, "observer audit-egress text");
        Ok(())
    }

    #[test]
    fn observer_reset_fails_closed_offline_and_rejects_invalid_operands()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("reset-fail-closed")?;
        let root_s = tmp.path().to_str().ok_or("utf-8 temp root")?;
        let control = crate::RequestControl::uncancelled();

        let (out, exit) = execute_observer_command(
            "reset",
            &make_tokens(&[
                "--root",
                root_s,
                "--camera",
                "cam-1",
                "--reason",
                "mask_audit",
                "--json",
            ]),
            &control,
        );
        assert_eq!(exit, ExitIdentity::RUNTIME_FAILURE, "{out}");
        assert!(out.contains(ERR_DAEMON_OFFLINE_001), "{out}");

        for (camera, reason) in [
            ("cam\0bad", "mask_audit"),
            ("cam\nbad", "mask_audit"),
            ("cam-1", "line\nbreak"),
            ("cam-1", "nul\0byte"),
        ] {
            let (bad_out, bad_exit) = execute_observer_command(
                "reset",
                &make_tokens(&[
                    "--root", root_s, "--camera", camera, "--reason", reason, "--json",
                ]),
                &control,
            );
            assert_eq!(bad_exit, ExitIdentity::MALFORMED_VALUE, "{bad_out}");
            assert!(bad_out.contains(ERR_CLI_MALFORMED_VALUE), "{bad_out}");
        }

        let secret_reason = format!("token={CANARY_V1}");
        let (sec_out, sec_exit) = execute_observer_command(
            "reset",
            &make_tokens(&[
                "--root",
                root_s,
                "--camera",
                "cam-1",
                "--reason",
                &secret_reason,
                "--json",
            ]),
            &control,
        );
        assert_eq!(sec_exit, ExitIdentity::MALFORMED_VALUE, "{sec_out}");
        assert!(sec_out.contains(ERR_SECRET_INVALID_INPUT_001), "{sec_out}");
        assert_no_canaries(&sec_out, "observer reset secret reason");
        Ok(())
    }
}
