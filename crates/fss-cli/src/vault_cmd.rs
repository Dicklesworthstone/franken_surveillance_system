#![forbid(unsafe_code)]
//! `fss vault <init|set|list|revoke|doctor>` — operator CLI over `fss-vault` (`LocalEncryptedVault`,
//! macOS Keychain, and Linux Secret Service) with strict zero-argv-secret and `0600`/`0700` file guards.
//!
//! Semantic plane: `"authority"`.
//!
//! # Security Invariants
//! - Raw secret values and passphrases are NEVER accepted on CLI argv (`--secret`, `--password`,
//!   `--passphrase`, `--token` are refused fail-closed with `ERR-SECRET-INVALID-INPUT-001`).
//! - Secret and passphrase files (`--secret-file`, `--passphrase-file`) MUST be regular non-symlink
//!   files with owner-only `0600` permissions (no group/other bits on Unix).
//! - Secret material lives exclusively in `fss_vault::SecretBytes` (`Zeroizing<Vec<u8>>`) and NEVER
//!   appears in stdout, stderr, JSON receipts, or error messages.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{BudgetVector, ContextAuthority, OperationId, RootAuthoritySpec, TimestampNs};
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001,
    ERR_SECRET_INVALID_INPUT_001, ERR_SECRET_PERMISSION_DENIED_001, ERR_SECRET_STORAGE_IO_001,
    LocalEncryptedVault, MAX_SECRET_BYTES, SecretAccessCx, SecretBytes, SecretError, SecretHandle,
    SecretId, SecretScope, SecretStore, VAULT_DIR_MODE, VAULT_FILE_MODE, VAULT_FILENAME,
    VAULT_FORMAT_VERSION, VAULT_HEADER_LEN, VAULT_MAGIC,
};

use crate::agent_json::{array, object, string};
use crate::error::ExitIdentity;
use crate::token::ArgToken;

/// Canonical JSON response schema for `fss vault` operations.
pub const VAULT_CLI_RESPONSE_SCHEMA: &str = "fss.vault_response.v1";

/// Structured non-secret error returned by shared `vault_cmd` helpers.
pub(crate) struct VaultOpError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) exit: ExitIdentity,
}

impl VaultOpError {
    pub(crate) fn into_json(self) -> (String, ExitIdentity) {
        err_json(self.code, &self.message, self.exit)
    }
}

/// Parameters for storing or rotating a secret via [`store_or_rotate_secret`].
pub(crate) struct VaultWriteRequest<'a> {
    pub(crate) vault_dir: &'a Path,
    pub(crate) passphrase: &'a SecretBytes,
    pub(crate) secret_id: &'a SecretId,
    pub(crate) scope: SecretScope,
    pub(crate) secret_bytes: SecretBytes,
    pub(crate) rotate: bool,
    pub(crate) auto_init: bool,
    pub(crate) principal: &'a str,
    pub(crate) op_id: &'a str,
}

/// Parameters for revoking a secret via [`revoke_secret`].
pub(crate) struct VaultRevokeRequest<'a> {
    pub(crate) vault_dir: &'a Path,
    pub(crate) passphrase: &'a SecretBytes,
    pub(crate) secret_id: &'a SecretId,
    pub(crate) scope: SecretScope,
    pub(crate) principal: &'a str,
    pub(crate) op_id: &'a str,
    pub(crate) caps: &'a [&'a str],
}

const VAULT_LOCK_FILENAME: &str = "vault.lock";

const FORBIDDEN_ARGV_SECRET_FLAGS: &[&str] = &[
    "--secret",
    "--password",
    "--passphrase",
    "--pass",
    "--token",
    "--api-key",
    "--apikey",
    "--hmac-key",
    "--bearer",
    "--auth",
    "--authorization",
    "--key",
    "--value",
];

fn is_forbidden_argv_secret_flag(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == b'-'
        && matches!(bytes[1].to_ascii_lowercase(), b'k' | b't' | b'p' | b's')
    {
        return true;
    }
    let flag_name = raw.split_once('=').map_or(raw, |(k, _)| k);
    FORBIDDEN_ARGV_SECRET_FLAGS
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(flag_name))
}

/// Executes an in-process `fss vault <verb>` command (`init`, `set`, `list`, `revoke`, `doctor`).
#[must_use]
pub fn execute_vault_command(
    verb: &str,
    args: &[ArgToken],
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    if control.is_cancelled() {
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "vault operation cancelled before dispatch",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    for tok in args {
        if is_forbidden_argv_secret_flag(tok.as_str()) {
            return err_json(
                ERR_SECRET_INVALID_INPUT_001,
                "plaintext secrets and passphrases are forbidden on CLI argv; use --secret-file/--passphrase-file (0600) or --secret-stdin/--passphrase-stdin",
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    }
    match verb {
        "init" => exec_init(args),
        "set" => exec_set(args),
        "list" => exec_list(args),
        "revoke" => exec_revoke(args),
        "doctor" => exec_doctor(args),
        other => err_json(
            "ERR-CLI-UNKNOWN-COMMAND-001",
            &format!(
                "unknown vault verb `{}` (expected init, set, list, revoke, doctor)",
                crate::redact::redact_argument(other)
            ),
            ExitIdentity::UNKNOWN_COMMAND,
        ),
    }
}

struct VaultOpts {
    vault_dir: PathBuf,
    passphrase_file: Option<PathBuf>,
    passphrase_stdin: bool,
    secret_file: Option<PathBuf>,
    secret_stdin: bool,
    secret_id: Option<String>,
    family: Option<String>,
    target: Option<String>,
    endpoint: Option<String>,
    rotate: bool,
    raw_bytes: bool,
    principal: String,
}

fn parse_vault_opts(verb: &str, tokens: &[ArgToken]) -> Result<VaultOpts, (String, ExitIdentity)> {
    let mut vault_dir: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    let mut passphrase_stdin = false;
    let mut secret_file: Option<PathBuf> = None;
    let mut secret_stdin = false;
    let mut secret_id: Option<String> = None;
    let mut family: Option<String> = None;
    let mut target: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut rotate = false;
    let mut raw_bytes = false;
    let mut principal = "principal:local-operator".to_owned();

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                if v.is_empty() {
                    return Err(err_json(
                        ERR_SECRET_INVALID_INPUT_001,
                        &format!("empty value for `{name}`"),
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = tokens.get(*idx) else {
                return Err(err_json(
                    ERR_SECRET_INVALID_INPUT_001,
                    &format!("missing value for `{name}` in `fss vault {verb}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            Ok(tok.as_str().to_owned())
        };
        match flag {
            "--vault-dir" => vault_dir = Some(PathBuf::from(next_val(&mut i, "--vault-dir")?)),
            "--passphrase-file" => {
                passphrase_file = Some(PathBuf::from(next_val(&mut i, "--passphrase-file")?));
            }
            "--passphrase-stdin" => passphrase_stdin = true,
            "--secret-file" => {
                secret_file = Some(PathBuf::from(next_val(&mut i, "--secret-file")?));
            }
            "--secret-stdin" => secret_stdin = true,
            "--secret-id" => secret_id = Some(next_val(&mut i, "--secret-id")?),
            "--family" => family = Some(next_val(&mut i, "--family")?),
            "--target" => target = Some(next_val(&mut i, "--target")?),
            "--endpoint" => endpoint = Some(next_val(&mut i, "--endpoint")?),
            "--principal" => principal = next_val(&mut i, "--principal")?,
            "--rotate" => rotate = true,
            "--raw" | "--raw-bytes" => raw_bytes = true,
            "--json" => {}
            other => {
                return Err(err_json(
                    "ERR-CLI-UNKNOWN-OPTION-001",
                    &format!(
                        "unknown option `{}` for `fss vault {verb}`",
                        crate::redact::redact_argument(other)
                    ),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let Some(vault_dir) = vault_dir else {
        return Err(err_json(
            ERR_SECRET_INVALID_INPUT_001,
            &format!("`fss vault {verb}` requires `--vault-dir <dir>`"),
            ExitIdentity::MISSING_VALUE,
        ));
    };
    if passphrase_stdin && secret_stdin {
        return Err(err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "`--passphrase-stdin` and `--secret-stdin` cannot both read from stdin simultaneously",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }

    Ok(VaultOpts {
        vault_dir,
        passphrase_file,
        passphrase_stdin,
        secret_file,
        secret_stdin,
        secret_id,
        family,
        target,
        endpoint,
        rotate,
        raw_bytes,
        principal,
    })
}

fn exec_init(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_vault_opts("init", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let passphrase = match read_passphrase(&opts) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let _lock = match acquire_vault_write_lock(&opts.vault_dir, true) {
        Ok(lock) => lock,
        Err(err) => return err.into_json(),
    };
    let mut vault = LocalEncryptedVault::open(&opts.vault_dir);
    if let Err(err) = vault.initialize(&passphrase) {
        return err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    let vault_path = vault.vault_path().display().to_string();
    let backend = vault.backend_kind().as_str().to_owned();
    vault.lock();
    (
        object(&[
            ("schema", string(VAULT_CLI_RESPONSE_SCHEMA)),
            ("action", string("init")),
            ("status", string("initialized")),
            ("vault_path", string(&vault_path)),
            ("backend", string(&backend)),
            ("plaintext_on_disk", "false".to_owned()),
        ]),
        ExitIdentity::SUCCESS,
    )
}

fn exec_set(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_vault_opts("set", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let secret_id = match parse_required_secret_id(&opts) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let scope = match parse_required_scope(&opts) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let passphrase = match read_passphrase(&opts) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let secret_bytes = match read_secret_payload(&opts) {
        Ok(s) => s,
        Err(e) => return e,
    };
    match store_or_rotate_secret(VaultWriteRequest {
        vault_dir: &opts.vault_dir,
        passphrase: &passphrase,
        secret_id: &secret_id,
        scope,
        secret_bytes,
        rotate: opts.rotate,
        auto_init: false,
        principal: &opts.principal,
        op_id: "op:vault:set",
    }) {
        Ok((handle, _)) => (
            object(&[
                ("schema", string(VAULT_CLI_RESPONSE_SCHEMA)),
                ("action", string(if opts.rotate { "rotate" } else { "set" })),
                ("status", string("stored")),
                ("handle", render_handle_json(&handle)),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Err(err) => err.into_json(),
    }
}

/// Stores a new secret (`rotate = false`, `CAP-SECRET-WRITE-001`) or rotates an existing secret
/// (`rotate = true`, `CAP-SECRET-ROTATE-001`) inside `<vault_dir>/vault.fssv`.
///
/// When `auto_init` is `true` and `vault.fssv` does not yet exist, initializes an owner-only
/// `0700`/`0600` encrypted vault first and returns `(handle, true)`. Always locks the vault
/// before returning.
pub(crate) fn store_or_rotate_secret(
    req: VaultWriteRequest<'_>,
) -> Result<(SecretHandle, bool), VaultOpError> {
    reject_symlinked_vault_dir(req.vault_dir)?;
    let cap = if req.rotate {
        CAP_SECRET_ROTATE_001
    } else {
        CAP_SECRET_WRITE_001
    };
    let cx = build_secret_cx_checked(req.principal, req.op_id, &[cap], req.scope)?;
    let _lock = acquire_vault_write_lock(req.vault_dir, req.auto_init)?;
    let mut vault = LocalEncryptedVault::open(req.vault_dir);
    let vault_initialized = match fs::symlink_metadata(vault.vault_path()) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(VaultOpError {
                code: ERR_SECRET_PERMISSION_DENIED_001,
                message: "vault file must be a regular non-symlink file".to_owned(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
        Ok(_) => {
            if let Err(err) = vault.unlock(req.passphrase) {
                vault.lock();
                return Err(VaultOpError {
                    code: err.error_id(),
                    message: err.to_string(),
                    exit: ExitIdentity::RUNTIME_FAILURE,
                });
            }
            false
        }
        Err(err) if req.auto_init && err.kind() == io::ErrorKind::NotFound => {
            if let Err(init_err) = vault.initialize(req.passphrase) {
                vault.lock();
                return Err(VaultOpError {
                    code: init_err.error_id(),
                    message: init_err.to_string(),
                    exit: ExitIdentity::RUNTIME_FAILURE,
                });
            }
            true
        }
        Err(_) => {
            if let Err(err) = vault.unlock(req.passphrase) {
                vault.lock();
                return Err(VaultOpError {
                    code: err.error_id(),
                    message: err.to_string(),
                    exit: ExitIdentity::RUNTIME_FAILURE,
                });
            }
            false
        }
    };
    let res = if req.rotate {
        vault.rotate(&cx, req.secret_id, req.secret_bytes)
    } else {
        vault.store(&cx, req.secret_id, req.secret_bytes)
    };
    vault.lock();
    match res {
        Ok(handle) => Ok((handle, vault_initialized)),
        Err(err) => Err(VaultOpError {
            code: err.error_id(),
            message: err.to_string(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }),
    }
}

/// Permanently revokes and tombstones an existing scoped secret inside `<vault_dir>/vault.fssv`.
/// Always locks the vault before returning.
pub(crate) fn revoke_secret(req: VaultRevokeRequest<'_>) -> Result<SecretHandle, VaultOpError> {
    reject_symlinked_vault_dir(req.vault_dir)?;
    let cx = build_secret_cx_checked(req.principal, req.op_id, req.caps, req.scope)?;
    let _lock = acquire_vault_write_lock(req.vault_dir, false)?;
    let mut vault = LocalEncryptedVault::open(req.vault_dir);
    if let Ok(meta) = fs::symlink_metadata(vault.vault_path())
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "vault file must be a regular non-symlink file".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    if let Err(err) = vault.unlock(req.passphrase) {
        vault.lock();
        return Err(VaultOpError {
            code: err.error_id(),
            message: err.to_string(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    let res = vault.revoke(&cx, req.secret_id);
    vault.lock();
    res.map_err(|err| VaultOpError {
        code: err.error_id(),
        message: err.to_string(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })
}

fn reject_symlinked_vault_dir(vault_dir: &Path) -> Result<(), VaultOpError> {
    if let Ok(meta) = fs::symlink_metadata(vault_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "vault directory must be a regular non-symlink directory".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    Ok(())
}

/// Advisory exclusive write lock guard for `<vault_dir>/vault.lock`.
pub(crate) struct VaultWriteLock {
    _file: File,
}

fn ensure_vault_dir_0700(vault_dir: &Path) -> Result<(), VaultOpError> {
    match fss_vault::fs_guard::ensure_secure_dir(vault_dir) {
        Ok(()) => Ok(()),
        Err(SecretError::StorageIo {
            operation: "create_vault_dir",
            ref kind,
        }) if kind == "AlreadyExists" => {
            fss_vault::fs_guard::validate_secure_dir(vault_dir).map_err(|err| VaultOpError {
                code: err.error_id(),
                message: err.to_string(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            })
        }
        Err(err) => Err(VaultOpError {
            code: err.error_id(),
            message: err.to_string(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }),
    }
}

/// Acquires an exclusive cross-process advisory lock on `<vault_dir>/vault.lock` using
/// `O_NOFOLLOW | O_NONBLOCK` and mode `0600` (creating `<vault_dir>` at mode `0700` when
/// `create_dir` is `true`), serializing concurrent vault `init`/`store`/`rotate`/`revoke` writers.
pub(crate) fn acquire_vault_write_lock(
    vault_dir: &Path,
    create_dir: bool,
) -> Result<VaultWriteLock, VaultOpError> {
    reject_symlinked_vault_dir(vault_dir)?;
    if create_dir {
        ensure_vault_dir_0700(vault_dir)?;
    } else {
        fss_vault::fs_guard::validate_secure_dir(vault_dir).map_err(|err| VaultOpError {
            code: err.error_id(),
            message: err.to_string(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        })?;
    }
    let lock_path = vault_dir.join(VAULT_LOCK_FILENAME);
    if let Ok(pre_meta) = fs::symlink_metadata(&lock_path)
        && (pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file())
    {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "vault lock file must be a regular non-symlink file".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts
            .mode(VAULT_FILE_MODE)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = open_opts.open(&lock_path).map_err(|err| {
        #[cfg(unix)]
        let is_symlink_loop = err.raw_os_error() == Some(nix::libc::ELOOP);
        #[cfg(not(unix))]
        let is_symlink_loop = false;
        VaultOpError {
            code: if is_symlink_loop {
                ERR_SECRET_PERMISSION_DENIED_001
            } else {
                ERR_SECRET_STORAGE_IO_001
            },
            message: format!("cannot open vault lock file: {err}"),
            exit: ExitIdentity::RUNTIME_FAILURE,
        }
    })?;
    let fd_meta = file.metadata().map_err(|err| VaultOpError {
        code: ERR_SECRET_STORAGE_IO_001,
        message: format!("cannot fstat vault lock file: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "vault lock file must be a regular non-symlink file".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.mode() & 0o077) != 0 {
            return Err(VaultOpError {
                code: ERR_SECRET_PERMISSION_DENIED_001,
                message: "vault lock file must have owner-only 0600 permissions".to_owned(),
                exit: ExitIdentity::RUNTIME_FAILURE,
            });
        }
    }
    file.lock().map_err(|err| VaultOpError {
        code: ERR_SECRET_STORAGE_IO_001,
        message: format!("cannot acquire exclusive vault lock: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    Ok(VaultWriteLock { _file: file })
}

fn exec_list(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_vault_opts("list", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let scope = match parse_required_scope(&opts) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let passphrase = match read_passphrase(&opts) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let cx = match build_secret_cx(
        &opts.principal,
        "op:vault:list",
        &[CAP_SECRET_READ_001],
        scope,
    ) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut vault = LocalEncryptedVault::open(&opts.vault_dir);
    if let Err(err) = vault.unlock(&passphrase) {
        return err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    let res = vault.list_handles(&cx);
    vault.lock();
    match res {
        Ok(handles) => {
            let rows: Vec<String> = handles.iter().map(render_handle_json).collect();
            (
                object(&[
                    ("schema", string(VAULT_CLI_RESPONSE_SCHEMA)),
                    ("action", string("list")),
                    ("count", rows.len().to_string()),
                    ("handles", array(&rows)),
                ]),
                ExitIdentity::SUCCESS,
            )
        }
        Err(err) => err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        ),
    }
}

fn exec_revoke(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_vault_opts("revoke", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let secret_id = match parse_required_secret_id(&opts) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let scope = match parse_required_scope(&opts) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let passphrase = match read_passphrase(&opts) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match revoke_secret(VaultRevokeRequest {
        vault_dir: &opts.vault_dir,
        passphrase: &passphrase,
        secret_id: &secret_id,
        scope,
        principal: &opts.principal,
        op_id: "op:vault:revoke",
        caps: &[CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001],
    }) {
        Ok(handle) => (
            object(&[
                ("schema", string(VAULT_CLI_RESPONSE_SCHEMA)),
                ("action", string("revoke")),
                ("status", string("revoked")),
                ("revoked", "true".to_owned()),
                ("handle", render_handle_json(&handle)),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Err(err) => err.into_json(),
    }
}

fn exec_doctor(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_vault_opts("doctor", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let vault_path = opts.vault_dir.join(VAULT_FILENAME);
    let mut findings: Vec<String> = Vec::new();
    let dir_ok = match fs::symlink_metadata(&opts.vault_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                findings.push(string("vault_dir_not_regular_directory"));
                false
            } else if !mode_is_owner_only(&meta, VAULT_DIR_MODE) {
                findings.push(string("vault_dir_permissions_too_permissive"));
                false
            } else {
                true
            }
        }
        Err(_) => {
            findings.push(string("vault_dir_missing"));
            false
        }
    };
    let mut header_valid = false;
    let file_ok = match fs::symlink_metadata(&vault_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                findings.push(string("vault_file_not_regular_file"));
                false
            } else if !mode_is_owner_only(&meta, VAULT_FILE_MODE) {
                findings.push(string("vault_file_permissions_too_permissive"));
                false
            } else {
                match read_bounded_header(&vault_path) {
                    Ok(hdr) if hdr.len() >= 6 && hdr[0..4] == VAULT_MAGIC => {
                        let ver = u16::from_be_bytes([hdr[4], hdr[5]]);
                        if ver == VAULT_FORMAT_VERSION {
                            header_valid = true;
                        } else {
                            findings.push(string("vault_unsupported_format_version"));
                        }
                    }
                    _ => findings.push(string("vault_header_corrupt_or_truncated")),
                }
                true
            }
        }
        Err(_) => {
            findings.push(string("vault_file_missing"));
            false
        }
    };
    let healthy = dir_ok && file_ok && header_valid && findings.is_empty();
    let os_backend = if cfg!(target_os = "macos") {
        "macos_keychain"
    } else if cfg!(target_os = "linux") {
        "linux_secret_service"
    } else {
        "local_encrypted_vault_only"
    };
    (
        object(&[
            ("schema", string(VAULT_CLI_RESPONSE_SCHEMA)),
            ("action", string("doctor")),
            (
                "verdict",
                string(if healthy {
                    "healthy"
                } else {
                    "attention_required"
                }),
            ),
            ("vault_dir", string(&opts.vault_dir.display().to_string())),
            ("vault_file_present", file_ok.to_string()),
            ("header_valid", header_valid.to_string()),
            ("platform_os_backend", string(os_backend)),
            ("findings", array(&findings)),
        ]),
        if healthy {
            ExitIdentity::SUCCESS
        } else {
            ExitIdentity::DOCTOR_ATTENTION_REQUIRED
        },
    )
}

fn parse_required_secret_id(opts: &VaultOpts) -> Result<SecretId, (String, ExitIdentity)> {
    let raw = opts.secret_id.as_deref().ok_or_else(|| {
        err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "`--secret-id <id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    SecretId::parse(raw).map_err(|err| {
        err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::MALFORMED_VALUE,
        )
    })
}

fn parse_required_scope(opts: &VaultOpts) -> Result<SecretScope, (String, ExitIdentity)> {
    let fam_raw = opts.family.as_deref().ok_or_else(|| {
        err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "`--family <rtsp|tutk|onvif|unifi_protect|alert_webhook|alert_relay|storage_kek|archive_s3|operator_session|semantic_observer>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let family = AdapterFamily::from_str(fam_raw).map_err(|err| {
        err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    let target = opts.target.as_deref().ok_or_else(|| {
        err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "`--target <sensor-or-target-id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let endpoint = opts.endpoint.as_deref().ok_or_else(|| {
        err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "`--endpoint <scope>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let canonical_endpoint;
    let endpoint_bound = if family == AdapterFamily::SemanticObserver {
        canonical_endpoint =
            fss_vault::canonicalize_observer_endpoint_scope(endpoint).map_err(|err| {
                err_json(
                    err.error_id(),
                    &err.to_string(),
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
        canonical_endpoint.as_str()
    } else {
        endpoint
    };
    SecretScope::new(family, target, endpoint_bound).map_err(|err| {
        err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::MALFORMED_VALUE,
        )
    })
}

fn read_passphrase(opts: &VaultOpts) -> Result<SecretBytes, (String, ExitIdentity)> {
    if let Some(path) = &opts.passphrase_file {
        read_secret_file_0600(path, opts.raw_bytes)
    } else if opts.passphrase_stdin {
        read_secret_stdin(opts.raw_bytes)
    } else {
        Err(err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "supply `--passphrase-file <0600-file>` or `--passphrase-stdin` (never pass passphrases on argv)",
            ExitIdentity::MISSING_VALUE,
        ))
    }
}

fn read_secret_payload(opts: &VaultOpts) -> Result<SecretBytes, (String, ExitIdentity)> {
    if let Some(path) = &opts.secret_file {
        read_secret_file_0600(path, opts.raw_bytes)
    } else if opts.secret_stdin {
        read_secret_stdin(opts.raw_bytes)
    } else {
        Err(err_json(
            ERR_SECRET_INVALID_INPUT_001,
            "supply `--secret-file <0600-file>` or `--secret-stdin` (never pass secrets on argv)",
            ExitIdentity::MISSING_VALUE,
        ))
    }
}

/// Fixed-capacity secret read buffer that avoids heap reallocation during bounded reads and wipes
/// its bytes on drop via [`SecretBytes::new`] (which runs `zeroize::Zeroize::zeroize`).
pub(crate) struct ZeroizingReadBuf(Vec<u8>);

impl ZeroizingReadBuf {
    pub(crate) fn zeroed(cap: usize) -> Self {
        Self(vec![0_u8; cap])
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    pub(crate) fn into_vec_truncated(mut self, len: usize) -> Vec<u8> {
        let mut vec = std::mem::take(&mut self.0);
        if len < vec.len() {
            vec[len..].fill(0);
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            vec.truncate(len);
        }
        vec
    }
}

impl Drop for ZeroizingReadBuf {
    fn drop(&mut self) {
        let taken = std::mem::take(&mut self.0);
        if !taken.is_empty() {
            let _ = SecretBytes::new(taken);
        }
    }
}

/// Reads at most `max_read + 1` bytes into a pre-allocated [`ZeroizingReadBuf`] without
/// reallocating, wiping partial bytes automatically on any I/O error.
pub(crate) fn read_bounded_into_zeroizing<R: Read>(
    reader: &mut R,
    max_read: usize,
) -> io::Result<(ZeroizingReadBuf, usize)> {
    let read_limit = max_read.saturating_add(1);
    let mut buf = ZeroizingReadBuf::zeroed(read_limit);
    let mut total = 0_usize;
    while total < read_limit {
        match reader.read(&mut buf.as_mut_slice()[total..]) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((buf, total))
}

/// Strips at most one trailing `\r\n` or `\n` from `buf[..len]`, zeroing the trimmed bytes.
pub(crate) fn trim_single_trailing_newline(buf: &mut ZeroizingReadBuf, len: usize) -> usize {
    let slice = buf.as_mut_slice();
    let mut len = len.min(slice.len());
    if len >= 2 && &slice[len - 2..len] == b"\r\n" {
        slice[len - 2..len].fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        len -= 2;
    } else if len >= 1 && slice[len - 1] == b'\n' {
        slice[len - 1] = 0;
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        len -= 1;
    }
    len
}

/// Reads secret or passphrase bytes from a regular non-symlink `0600` file into [`SecretBytes`],
/// enforcing an explicit byte ceiling `max_secret_bytes.min(MAX_SECRET_BYTES)`.
#[cfg(unix)]
pub(crate) fn read_secret_file_0600_checked(
    path: &Path,
    raw_bytes: bool,
    max_secret_bytes: usize,
) -> Result<SecretBytes, VaultOpError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let effective_max = max_secret_bytes.min(MAX_SECRET_BYTES);
    let max_read = if raw_bytes {
        effective_max
    } else {
        effective_max.saturating_add(2)
    };
    let meta = fs::symlink_metadata(path).map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("cannot stat secret file: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "secret/passphrase file must be a regular non-symlink file".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    if (meta.mode() & 0o7177) != 0 {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "secret/passphrase file must have owner-only 0600 permissions without execute or special bits (chmod 0600)".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    if meta.len() > max_read as u64 {
        return Err(VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: format!(
                "secret file exceeds maximum allowed secret size of {effective_max} bytes"
            ),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let mut file = open_opts.open(path).map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("cannot open secret file: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    let opened = file.metadata().map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("cannot fstat secret file: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    if !opened.file_type().is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "secret/passphrase file identity changed or is not a regular file during open"
                .to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    if (opened.mode() & 0o7177) != 0 {
        return Err(VaultOpError {
            code: ERR_SECRET_PERMISSION_DENIED_001,
            message: "secret/passphrase file must have owner-only 0600 permissions without execute or special bits (chmod 0600)".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        });
    }
    if opened.len() > max_read as u64 {
        return Err(VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: format!(
                "secret file exceeds maximum allowed secret size of {effective_max} bytes"
            ),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    let (buf, total) = read_bounded_into_zeroizing(&mut file, max_read).map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("cannot read secret file: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    finalize_secret_buf_checked(buf, total, raw_bytes, effective_max)
}

/// Fails closed on non-Unix targets where POSIX `0600`/`O_NOFOLLOW` enforcement is unavailable.
#[cfg(not(unix))]
pub(crate) fn read_secret_file_0600_checked(
    _path: &Path,
    _raw_bytes: bool,
    _max_secret_bytes: usize,
) -> Result<SecretBytes, VaultOpError> {
    Err(VaultOpError {
        code: ERR_SECRET_PERMISSION_DENIED_001,
        message: "secret/passphrase file permission enforcement requires a Unix target (fail-closed)"
            .to_owned(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })
}

/// Reads secret or passphrase bytes from a regular non-symlink `0600` file into [`SecretBytes`].
pub(crate) fn read_secret_file_0600(
    path: &Path,
    raw_bytes: bool,
) -> Result<SecretBytes, (String, ExitIdentity)> {
    read_secret_file_0600_checked(path, raw_bytes, MAX_SECRET_BYTES).map_err(VaultOpError::into_json)
}

fn read_secret_stdin(raw_bytes: bool) -> Result<SecretBytes, (String, ExitIdentity)> {
    let max_read = if raw_bytes {
        MAX_SECRET_BYTES
    } else {
        MAX_SECRET_BYTES.saturating_add(2)
    };
    let mut stdin = io::stdin();
    let (buf, total) = read_bounded_into_zeroizing(&mut stdin, max_read).map_err(|err| {
        err_json(
            ERR_SECRET_INVALID_INPUT_001,
            &format!("failed reading secret from stdin: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    finalize_secret_buf_checked(buf, total, raw_bytes, MAX_SECRET_BYTES)
        .map_err(VaultOpError::into_json)
}

fn finalize_secret_buf_checked(
    mut buf: ZeroizingReadBuf,
    total: usize,
    raw_bytes: bool,
    effective_max: usize,
) -> Result<SecretBytes, VaultOpError> {
    let len = if raw_bytes {
        total
    } else {
        trim_single_trailing_newline(&mut buf, total)
    };
    if len > effective_max {
        drop(buf);
        return Err(VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: format!("secret length {len} exceeds maximum of {effective_max} bytes"),
            exit: ExitIdentity::MALFORMED_VALUE,
        });
    }
    SecretBytes::new(buf.into_vec_truncated(len)).map_err(|err| VaultOpError {
        code: err.error_id(),
        message: err.to_string(),
        exit: ExitIdentity::MALFORMED_VALUE,
    })
}

fn build_secret_cx_checked(
    principal: &str,
    op_id_str: &str,
    caps: &[&str],
    scope: SecretScope,
) -> Result<SecretAccessCx, VaultOpError> {
    let op_id = OperationId::parse(op_id_str).map_err(|_| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: "invalid operation id for secret context".to_owned(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    let budgets = BudgetVector::builder()
        .bytes(65_536)
        .build()
        .map_err(|_| VaultOpError {
            code: ERR_SECRET_INVALID_INPUT_001,
            message: "failed building secret access budget".to_owned(),
            exit: ExitIdentity::RUNTIME_FAILURE,
        })?;
    let auth = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: format!("trace:cli:{op_id_str}"),
        operation_id: op_id,
        principal: principal.to_owned(),
        capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        deadline: None,
        priority: 1,
        budgets,
        privacy_scope: "privacy:operator-vault".to_owned(),
        retention_scope: "retention:operator-vault".to_owned(),
        anchor_universe: scope.scope_digest(),
        generation: 1,
    })
    .map_err(|err| VaultOpError {
        code: ERR_SECRET_INVALID_INPUT_001,
        message: format!("failed building ContextAuthority: {err}"),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })?;
    SecretAccessCx::new(auth, scope, current_timestamp_ns()).map_err(|err| VaultOpError {
        code: err.error_id(),
        message: err.to_string(),
        exit: ExitIdentity::RUNTIME_FAILURE,
    })
}

pub(crate) fn build_secret_cx(
    principal: &str,
    op_id_str: &str,
    caps: &[&str],
    scope: SecretScope,
) -> Result<SecretAccessCx, (String, ExitIdentity)> {
    build_secret_cx_checked(principal, op_id_str, caps, scope).map_err(VaultOpError::into_json)
}

pub(crate) fn render_handle_json(h: &SecretHandle) -> String {
    object(&[
        ("secret_id", string(h.secret_id.as_str())),
        ("adapter_family", string(h.scope.adapter_family().as_str())),
        ("target_id", string(h.scope.sensor_or_target_id())),
        ("endpoint_scope", string(h.scope.endpoint_scope())),
        ("generation", h.generation.to_string()),
        ("scope_digest", string(&h.scope_digest.to_text())),
        ("revoked", h.revoked.to_string()),
        ("backend", string(h.backend_kind.as_str())),
    ])
}

fn read_bounded_header(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(VAULT_HEADER_LEN);
    file.take(VAULT_HEADER_LEN as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(unix)]
fn mode_is_owner_only(meta: &fs::Metadata, _expected: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o077) == 0
}

#[cfg(not(unix))]
fn mode_is_owner_only(_meta: &fs::Metadata, _expected: u32) -> bool {
    true
}

pub(crate) fn current_timestamp_ns() -> TimestampNs {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000_000_000_000, |d| {
            i128::try_from(d.as_nanos()).unwrap_or(1_700_000_000_000_000_000)
        });
    TimestampNs(ns)
}

fn err_json(code: &str, message: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    (
        object(&[
            ("schema", string("fss.vault_error.v1")),
            ("error_id", string(code)),
            ("message", string(message)),
        ]),
        exit,
    )
}

#[cfg(all(test, unix))]
mod secret_file_tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn read_secret_file_0600_rejects_exec_and_symlink_and_allows_max_plus_crlf()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fss-vault-sec-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        // Executable 0700 must be rejected (`0o7177` mask).
        let exec_file = dir.join("exec.key");
        fs::write(&exec_file, b"secret-value\n")?;
        fs::set_permissions(&exec_file, fs::Permissions::from_mode(0o700))?;
        assert!(read_secret_file_0600(&exec_file, false).is_err());

        // Symlink must be refused fail-closed.
        let target_file = dir.join("real.key");
        let mut max_with_crlf = vec![b'k'; MAX_SECRET_BYTES];
        max_with_crlf.extend_from_slice(b"\r\n");
        fs::write(&target_file, &max_with_crlf)?;
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600))?;
        let link = dir.join("link.key");
        symlink(&target_file, &link)?;
        assert!(read_secret_file_0600(&link, false).is_err());

        // `MAX_SECRET_BYTES` + trailing `\r\n` succeeds when trimmed, fails in raw mode.
        let loaded = read_secret_file_0600(&target_file, false).map_err(|(m, _)| m)?;
        assert_eq!(loaded.len(), MAX_SECRET_BYTES);
        assert!(read_secret_file_0600(&target_file, true).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pass4_vault_lock_rejects_symlink_and_serializes_concurrent_auto_init()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::env::temp_dir().join(format!(
            "fss-vault-lock-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&base)?;

        // Symlinked vault.lock must be refused fail-closed.
        let sym_dir = base.join("sym-vault");
        fs::create_dir(&sym_dir)?;
        fs::set_permissions(&sym_dir, fs::Permissions::from_mode(VAULT_DIR_MODE))?;
        let decoy = base.join("decoy.lock");
        fs::write(&decoy, b"")?;
        fs::set_permissions(&decoy, fs::Permissions::from_mode(VAULT_FILE_MODE))?;
        symlink(&decoy, sym_dir.join(VAULT_LOCK_FILENAME))?;
        match acquire_vault_write_lock(&sym_dir, false) {
            Err(err) => assert_eq!(err.code, ERR_SECRET_PERMISSION_DENIED_001),
            Ok(_) => {
                let _ = fs::remove_dir_all(&base);
                return Err("symlinked vault.lock must be refused".into());
            }
        }

        // Concurrent `auto_init` writes on a fresh vault_dir must serialize cleanly and keep both
        // secrets without overwriting the first writer's KEK or snapshot.
        let race_dir = base.join("race-vault");
        let (r1, r2) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                let pass = SecretBytes::from_slice(b"test-vault-passphrase-concurrent-01")
                    .map_err(|e| e.to_string())?;
                let id = SecretId::parse("secret:observer:one").map_err(|e| e.to_string())?;
                let scope = SecretScope::new(
                    AdapterFamily::SemanticObserver,
                    "observer:one",
                    "https://api.example.invalid:443/v1",
                )
                .map_err(|e| e.to_string())?;
                let secret =
                    SecretBytes::from_slice(b"canary-val-one").map_err(|e| e.to_string())?;
                store_or_rotate_secret(VaultWriteRequest {
                    vault_dir: &race_dir,
                    passphrase: &pass,
                    secret_id: &id,
                    scope,
                    secret_bytes: secret,
                    rotate: false,
                    auto_init: true,
                    principal: "principal:test",
                    op_id: "op:vault:test:1",
                })
                .map_err(|e| e.message)
            });
            let h2 = s.spawn(|| {
                let pass = SecretBytes::from_slice(b"test-vault-passphrase-concurrent-01")
                    .map_err(|e| e.to_string())?;
                let id = SecretId::parse("secret:observer:two").map_err(|e| e.to_string())?;
                let scope = SecretScope::new(
                    AdapterFamily::SemanticObserver,
                    "observer:two",
                    "https://api.example.invalid:443/v1",
                )
                .map_err(|e| e.to_string())?;
                let secret =
                    SecretBytes::from_slice(b"canary-val-two").map_err(|e| e.to_string())?;
                store_or_rotate_secret(VaultWriteRequest {
                    vault_dir: &race_dir,
                    passphrase: &pass,
                    secret_id: &id,
                    scope,
                    secret_bytes: secret,
                    rotate: false,
                    auto_init: true,
                    principal: "principal:test",
                    op_id: "op:vault:test:2",
                })
                .map_err(|e| e.message)
            });
            (
                h1.join().map_err(|_| "thread 1 panicked".to_owned()),
                h2.join().map_err(|_| "thread 2 panicked".to_owned()),
            )
        });
        let (_, init1) = r1??;
        let (_, init2) = r2??;
        assert_ne!(init1, init2, "exactly one writer must initialize vault.fssv");

        let pass = SecretBytes::from_slice(b"test-vault-passphrase-concurrent-01")?;
        let mut vault = LocalEncryptedVault::open(&race_dir);
        vault.unlock(&pass)?;
        for (id_raw, target, expected) in [
            ("secret:observer:one", "observer:one", b"canary-val-one".as_slice()),
            ("secret:observer:two", "observer:two", b"canary-val-two".as_slice()),
        ] {
            let id = SecretId::parse(id_raw)?;
            let scope = SecretScope::new(
                AdapterFamily::SemanticObserver,
                target,
                "https://api.example.invalid:443/v1",
            )?;
            let cx = build_secret_cx_checked(
                "principal:test",
                "op:vault:test:read",
                &[CAP_SECRET_READ_001],
                scope,
            )
            .map_err(|e| e.message)?;
            let fetched = vault.fetch(&cx, &id)?;
            assert_eq!(fetched.secret().as_slice(), expected);
        }
        vault.lock();

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn pass5_vault_dir_allows_symlinked_parent_but_refuses_symlinked_vault_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::env::temp_dir().join(format!(
            "fss-vault-symparent-{}-{nanos}",
            std::process::id()
        ));
        let real_parent = base.join("real-parent");
        let link_parent = base.join("link-parent");
        fs::create_dir_all(&real_parent)?;
        symlink(&real_parent, &link_parent)?;

        // Like macOS `/tmp/<name>` where `/tmp -> private/tmp`, creating `<link-parent>/vault`
        // must succeed while keeping `vault` itself at mode 0700 and rejecting symlinked `vault`.
        let child_vault = link_parent.join("vault");
        {
            let _lock = acquire_vault_write_lock(&child_vault, true)
                .map_err(|err| format!("{}: {}", err.code, err.message))?;
        }
        let meta = fs::symlink_metadata(&child_vault)?;
        assert!(meta.file_type().is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o077, 0);

        let sym_vault = base.join("sym-vault");
        symlink(&child_vault, &sym_vault)?;
        match acquire_vault_write_lock(&sym_vault, true) {
            Err(err) => assert_eq!(err.code, ERR_SECRET_PERMISSION_DENIED_001),
            Ok(_) => {
                let _ = fs::remove_dir_all(&base);
                return Err("symlinked vault_dir must be refused".into());
            }
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

#[cfg(test)]
mod argv_redaction_tests {
    use super::*;

    fn toks(xs: &[&str]) -> Vec<ArgToken> {
        xs.iter()
            .enumerate()
            .map(|(index, raw)| ArgToken {
                raw: (*raw).to_owned(),
                index,
            })
            .collect()
    }

    #[test]
    fn pass4_vault_argv_never_echoes_secret_flags_or_unknown_tokens() {
        let control = crate::RequestControl::uncancelled();
        for forbidden in [
            "-kTEST_CANARY_999",
            "-KTEST_CANARY_999",
            "-pTEST_CANARY_999",
            "-sTEST_CANARY_999",
            "-tTEST_CANARY_999",
            "-k=TEST_CANARY_999",
            "--pass=TEST_CANARY_999",
            "--PASS=TEST_CANARY_999",
            "--bearer=TEST_CANARY_999",
            "--auth=TEST_CANARY_999",
            "--authorization=TEST_CANARY_999",
            "--hmac-key=TEST_CANARY_999",
        ] {
            let (out, exit) = execute_vault_command(
                "set",
                &toks(&["--vault-dir", "/tmp/v", forbidden]),
                &control,
            );
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{forbidden}: {out}");
            assert!(!out.contains("TEST_CANARY_999"), "{forbidden}: {out}");
        }

        for standalone in ["-k", "-t", "-p", "-s", "-K", "--BEARER", "--AUTH", "--PASS"] {
            let (out, exit) = execute_vault_command(
                "set",
                &toks(&["--vault-dir", "/tmp/v", standalone, "TEST_CANARY_999"]),
                &control,
            );
            assert_eq!(exit, ExitIdentity::MALFORMED_VALUE, "{standalone}: {out}");
            assert!(!out.contains("TEST_CANARY_999"), "{standalone}: {out}");
        }

        let (verb_out, verb_exit) = execute_vault_command("-kTEST_CANARY_999", &[], &control);
        assert_eq!(verb_exit, ExitIdentity::UNKNOWN_COMMAND);
        assert!(!verb_out.contains("TEST_CANARY_999"), "{verb_out}");

        let (opt_out, opt_exit) = execute_vault_command(
            "set",
            &toks(&["--vault-dir", "/tmp/v", "--x-rtsp://u:TEST_CANARY_999@host"]),
            &control,
        );
        assert_eq!(opt_exit, ExitIdentity::UNKNOWN_OPTION);
        assert!(!opt_out.contains("TEST_CANARY_999"), "{opt_out}");
    }
}
