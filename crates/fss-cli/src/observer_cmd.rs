#![forbid(unsafe_code)]
//! `fss observer key <import|rotate|revoke>` — operator CLI for managing scope-bound
//! [`fss_vault::AdapterFamily::SemanticObserver`] API keys under `ADR-0017` (`SSO-03`).
//!
//! Semantic plane: `"authority"`.
//!
//! # Security Invariants
//! - Delegates vault file reading (`O_NOFOLLOW | O_NONBLOCK`, `is_file()`, `(dev, ino)`,
//!   `(mode & 0o7177) == 0`, zeroizing read buffer), locking, initialization, and AEAD
//!   persistence directly to [`crate::vault_cmd`]; zero duplicated crypto or file-read code.
//! - Rejects inline secret CLI flags (`--api-key`, `--key`, `--token`, `--secret`, `--password`,
//!   `--passphrase`, `-k`, `-t`, `-p`, `-s`, including `=` and attached short forms `-k...`)
//!   fail-closed BEFORE any filesystem I/O and with ZERO secret echo.
//! - Canonicalizes `--endpoint` via [`fss_vault::canonicalize_observer_endpoint_scope`] before
//!   opening any key or passphrase file, refusing credential query params, inline userinfo,
//!   fragments, non-loopback plaintext `http://`/`ws://`, and scopes exceeding `256` bytes.
//! - Bounds observer API key files to [`MAX_OBSERVER_SECRET_BYTES`] (`4096` bytes, strictly
//!   within [`fss_vault::MAX_SECRET_BYTES`]).
//! - Never prints raw secret bytes, passphrase bytes, or raw un-canonicalized endpoint queries
//!   to stdout, stderr, or JSON responses.

use std::fs;
use std::path::{Path, PathBuf};

use fss_vault::{
    AdapterFamily, CAP_SECRET_ROTATE_001, ERR_SECRET_INVALID_INPUT_001,
    ERR_SECRET_PERMISSION_DENIED_001, MAX_SECRET_BYTES, SecretHandle, SecretId, SecretScope,
    canonicalize_observer_endpoint_scope,
};

use crate::agent_json::{object, string};
use crate::error::{
    ERR_CLI_DUPLICATE_OPTION, ERR_CLI_MALFORMED_VALUE, ERR_CLI_MISSING_VALUE,
    ERR_CLI_READ_CANCELLED, ERR_CLI_UNEXPECTED_POSITIONAL, ERR_CLI_UNKNOWN_COMMAND,
    ERR_CLI_UNKNOWN_OPTION, ExitIdentity,
};
use crate::redact::{redact_argument, redact_value_or_digest};
use crate::token::ArgToken;
use crate::vault_cmd::{
    VaultOpError, VaultRevokeRequest, VaultWriteRequest, read_secret_file_0600_checked,
    render_handle_json, revoke_secret, store_or_rotate_secret,
};

/// Canonical JSON response schema for `fss observer key <import|rotate|revoke>`.
pub const OBSERVER_KEY_CLI_RESPONSE_SCHEMA: &str = "fss.observer_key_response.v1";

/// Canonical JSON error schema for `fss observer key <import|rotate|revoke>`.
pub const OBSERVER_KEY_CLI_ERROR_SCHEMA: &str = "fss.observer_key_error.v1";

/// Maximum permitted decoded byte length for a semantic observer API key (`4 KiB`).
pub const MAX_OBSERVER_SECRET_BYTES: usize = 4 * 1024;

/// Maximum permitted ASCII byte length for `--provider <id>`.
pub const MAX_OBSERVER_PROVIDER_ID_LEN: usize = 64;

const FORBIDDEN_LONG_SECRET_FLAGS: &[&str] = &[
    "--api-key",
    "--apikey",
    "--key",
    "--token",
    "--secret",
    "--password",
    "--passphrase",
    "--pass",
    "--bearer",
    "--auth",
    "--authorization",
    "--hmac-key",
    "--value",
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

const VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--provider",
    "--endpoint",
    "--secret-file",
    "--passphrase-file",
    "--vault-passphrase-file",
    "--secret-id",
    "--principal",
];

/// Returns `true` when `args` contains a standalone `--json` flag rather than `--json` consumed
/// as the value of a preceding value-taking observer option.
pub(crate) fn has_standalone_json(args: &[ArgToken]) -> bool {
    let mut i = 0_usize;
    while i < args.len() {
        let s = args[i].as_str();
        if VALUE_TAKING_FLAGS.contains(&s) {
            i = i.saturating_add(2);
            continue;
        }
        if s == "--json" {
            return true;
        }
        i += 1;
    }
    false
}

/// Executes an in-process `fss observer <verb>` command (`key <import|rotate|revoke>`).
#[must_use]
pub fn execute_observer_command(
    verb: &str,
    args: &[ArgToken],
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    let json = has_standalone_json(args);
    if control.is_cancelled() {
        return err_out(
            json,
            ERR_CLI_READ_CANCELLED,
            "observer operation cancelled before dispatch",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }

    // Refuse inline secret flags fail-closed BEFORE action dispatch or any filesystem I/O,
    // with ZERO echo of any argument value.
    if contains_forbidden_argv_secret_flag(args) {
        return err_out(
            json,
            ERR_SECRET_INVALID_INPUT_001,
            "inline secrets and passphrases are forbidden on CLI argv; use owner-only mode-0600 --secret-file and --passphrase-file (or --vault-passphrase-file)",
            ExitIdentity::MALFORMED_VALUE,
        );
    }

    if verb != "key" {
        return err_out(
            json,
            ERR_CLI_UNKNOWN_COMMAND,
            &format!(
                "unknown observer verb `{}` (expected `key`)",
                redact_value_or_digest(verb)
            ),
            ExitIdentity::UNKNOWN_COMMAND,
        );
    }

    execute_observer_key(args, json)
}

fn contains_forbidden_argv_secret_flag(args: &[ArgToken]) -> bool {
    for tok in args {
        let s = tok.as_str();
        let bytes = s.as_bytes();
        // Catch standalone (`-k`), equals (`-k=...`), and attached (`-kSECRET`) short forms.
        if bytes.len() >= 2
            && bytes[0] == b'-'
            && matches!(bytes[1].to_ascii_lowercase(), b'k' | b't' | b'p' | b's')
        {
            return true;
        }
        let flag_name = s.split_once('=').map_or(s, |(k, _)| k);
        if FORBIDDEN_LONG_SECRET_FLAGS
            .iter()
            .any(|forbidden| forbidden.eq_ignore_ascii_case(flag_name))
        {
            return true;
        }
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
                    redact_argument(other)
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
    if tail
        .iter()
        .any(|tok| matches!(tok.as_str(), "--help" | "-h"))
    {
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
                    render_success(opts.json, action, &opts.provider, &handle, vault_initialized),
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
                    &format!("unknown option `{}` for `{label}`", redact_argument(other)),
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
    if !bytes[1..].iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
    }) {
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

fn err_out(json: bool, code: &str, message: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    if json {
        (
            object(&[
                ("schema", string(OBSERVER_KEY_CLI_ERROR_SCHEMA)),
                ("error_id", string(code)),
                ("message", string(message)),
            ]),
            exit,
        )
    } else {
        (format!("error [{code}]: {message}"), exit)
    }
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
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use fss_core::json_input::{Value, parse as parse_json};
    use fss_vault::{CAP_SECRET_READ_001, LocalEncryptedVault, SecretBytes, SecretStore};

    use super::*;
    use crate::fss_cmd::{execute_live_fss_with_exit, parse_fss_args};
    use crate::vault_cmd::{build_secret_cx, execute_vault_command};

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
    fn full_import_rotate_revoke_cycle_json_and_zero_leak()
    -> Result<(), Box<dyn std::error::Error>> {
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
        let mut vault = LocalEncryptedVault::open(root.join("vault"));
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
        let Err(parse_err) = parse_fss_args([OsString::from("observer"), OsString::from(&short_k_attached)]) else {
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
        assert!(set_out.contains("\"endpoint_scope\":\"https://gateway.respan.ai:443/api/v1/systemone\""));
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
}
