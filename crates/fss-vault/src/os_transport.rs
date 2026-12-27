#![forbid(unsafe_code)]
//! Pure-Rust Linux D-Bus Secret-Service transport, gated macOS Keychain stdin IPC,
//! live bounded host OS vault probing, sealed OS envelopes, and [`OsKekCustodian`].
//!
//! Sensitive payloads are NEVER placed in `argv` or environment variables; Linux Secret-Service
//! speaks the D-Bus Unix-domain-socket wire protocol directly in safe Rust with zero external
//! binaries, and macOS Keychain streams strictly over piped `stdin` to `/usr/bin/security -i`.

use core::fmt;
use std::time::Duration;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN, EntropySource, VAULT_OS_ENVELOPE_AAD_DOMAIN,
    aead_decrypt_zeroizing, aead_encrypt, derive_record_key,
};
use crate::error::SecretError;
use crate::scope::{SecretBackendKind, SecretHandle};
use crate::secret::{REDACTED_SECRET_DISPLAY, SecretBytes, SecretId};

/// Sealed OS-backend envelope binary prefix (`b"FSSO"`).
pub const OS_ENVELOPE_MAGIC: [u8; 4] = *b"FSSO";

/// Sealed OS-backend envelope format version.
pub const OS_ENVELOPE_VERSION: u16 = 1;

/// Subprocess command invocation enforcing zero secrets in `args`.
#[derive(Clone, Eq, PartialEq)]
pub struct CommandInvocation {
    /// Executable program path or name.
    pub program: &'static str,
    /// Non-secret command-line arguments (NEVER carries secret bytes).
    pub args: Vec<String>,
    /// Optional sensitive payload written strictly to piped `stdin`.
    pub stdin: Option<SecretBytes>,
}

impl fmt::Debug for CommandInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandInvocation")
            .field("program", &self.program)
            .field("args", &self.args)
            .field(
                "stdin",
                &self.stdin.as_ref().map(|_| REDACTED_SECRET_DISPLAY),
            )
            .finish()
    }
}

/// Captured subprocess output with zeroizing `stdout`.
pub struct CommandOutput {
    /// Whether the subprocess exited with status 0.
    pub success: bool,
    /// Optional OS exit code.
    pub exit_code: Option<i32>,
    /// Standard output bytes, zeroized on drop.
    pub stdout: Zeroizing<Vec<u8>>,
    /// Non-secret standard error diagnostic text.
    pub stderr: String,
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandOutput")
            .field("success", &self.success)
            .field("exit_code", &self.exit_code)
            .field("stdout", &REDACTED_SECRET_DISPLAY)
            .field("stderr_len", &self.stderr.len())
            .finish()
    }
}

/// Pluggable transport for macOS Keychain operations.
pub trait KeychainTransport {
    /// Executes a safe stdin-piped keychain command invocation.
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError>;
}

/// Pluggable transport for Linux Secret-Service (`org.freedesktop.secrets`) operations.
pub trait KeyringTransport {
    /// Executes a typed keyring operation without passing secret bytes in `argv` or env vars.
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError>;
}

/// Custodian trait for storing and loading a 256-bit local-vault KEK in an OS keychain/keyring.
pub trait OsKekCustodian {
    /// Reports the underlying OS backend kind.
    fn os_backend_kind(&self) -> SecretBackendKind;

    /// Stores a 32-byte master KEK under `vault_id` via stdin-only IPC.
    fn store_kek(&self, vault_id: &str, kek: &[u8; AEAD_KEY_LEN]) -> Result<(), SecretError>;

    /// Loads an existing 32-byte master KEK for `vault_id`, or `Ok(None)` if absent.
    fn load_kek(
        &self,
        vault_id: &str,
    ) -> Result<Option<Zeroizing<[u8; AEAD_KEY_LEN]>>, SecretError>;

    /// Deletes a stored KEK for `vault_id`.
    fn delete_kek(&self, vault_id: &str) -> Result<(), SecretError>;
}

/// Production macOS Keychain transport invoking `/usr/bin/security -i` with cleared env
/// and stdin-only command dispatch.
#[derive(Clone, Copy, Debug, Default)]
pub struct SecurityCliKeychainTransport;

impl KeychainTransport for SecurityCliKeychainTransport {
    #[cfg(target_os = "macos")]
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        run_piped_command("macos_keychain", invocation, &[])
    }

    #[cfg(not(target_os = "macos"))]
    fn execute(&self, _invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        Err(SecretError::BackendUnavailable {
            backend: "macos_keychain",
            detail: "macOS Keychain is only available on target_os = \"macos\"".to_string(),
        })
    }
}

/// Default bounded timeout (`1_500 ms`) for live host OS vault backend probes and D-Bus RPCs.
pub const DEFAULT_OS_VAULT_PROBE_TIMEOUT_MS: u64 = 1_500;

/// Live probe verdict for the host OS keychain / Secret-Service backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsBackendProbeStatus {
    /// OS keychain or D-Bus Secret-Service responded healthy and unlocked.
    Available,
    /// Host is headless or has no active Secret-Service / Keychain daemon reachable.
    UnavailableHeadless,
    /// OS Secret-Service or Keychain exists but its default collection is locked.
    Locked,
    /// Platform has no configured OS keychain backend; local encrypted vault is used.
    NotConfigured,
    /// OS service refused authentication or permissions fail-closed.
    Refused,
}

impl OsBackendProbeStatus {
    /// Returns the canonical snake_case machine-readable status label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::UnavailableHeadless => "unavailable_headless",
            Self::Locked => "locked",
            Self::NotConfigured => "not_configured",
            Self::Refused => "refused",
        }
    }
}

/// Concrete transport mechanism backing the probed or active vault boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsVaultTransportKind {
    /// Pure-Rust Freedesktop D-Bus Secret-Service over `DBUS_SESSION_BUS_ADDRESS` Unix socket.
    PureRustDbusUds,
    /// Gated macOS `/usr/bin/security -i` stdin-only OS-service boundary (`env_clear()`).
    MacOsSecurityStdin,
    /// Local ChaCha20-Poly1305 + PBKDF2/Argon2id encrypted vault file (`vault.fssv`).
    LocalAeadArgon2id,
}

impl OsVaultTransportKind {
    /// Returns the canonical snake_case transport label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PureRustDbusUds => "pure_rust_dbus_uds",
            Self::MacOsSecurityStdin => "macos_security_stdin",
            Self::LocalAeadArgon2id => "local_aead_argon2id",
        }
    }
}

/// Secret-free diagnostic report returned by [`probe_host_os_vault`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OsVaultProbeReport {
    /// Platform OS backend identifier (`linux_secret_service`, `macos_keychain`, or
    /// `local_encrypted_vault_only`).
    pub platform_os_backend: &'static str,
    /// Live observed probe status (`available`, `unavailable_headless`, `locked`,
    /// `not_configured`, or `refused`).
    pub status: OsBackendProbeStatus,
    /// Concrete transport probed.
    pub transport_kind: OsVaultTransportKind,
    /// Secret-free human/machine diagnostic explanation.
    pub detail: String,
}

/// Pure-Rust Linux Freedesktop Secret-Service (`org.freedesktop.secrets`) client speaking the
/// D-Bus v1 binary wire protocol directly over a Unix domain socket (`#![forbid(unsafe_code)]`,
/// zero external binaries, zero subprocess shell-outs).
#[derive(Clone, Debug)]
pub struct LinuxDbusSecretServiceTransport {
    address_override: Option<String>,
    timeout: Duration,
}

impl Default for LinuxDbusSecretServiceTransport {
    fn default() -> Self {
        Self {
            address_override: None,
            timeout: Duration::from_millis(DEFAULT_OS_VAULT_PROBE_TIMEOUT_MS),
        }
    }
}

impl LinuxDbusSecretServiceTransport {
    /// Creates a transport reading `DBUS_SESSION_BUS_ADDRESS` from the process environment with a
    /// bounded socket timeout (`1 ms..=15_000 ms`).
    #[must_use]
    pub fn from_env(timeout: Duration) -> Self {
        Self {
            address_override: None,
            timeout: clamp_dbus_timeout(timeout),
        }
    }

    /// Creates a transport bound to an explicit D-Bus address (for example
    /// `"unix:path=/tmp/mock-dbus.sock"`), bypassing ambient environment lookup.
    #[must_use]
    pub fn with_address(address: impl Into<String>, timeout: Duration) -> Self {
        Self {
            address_override: Some(address.into()),
            timeout: clamp_dbus_timeout(timeout),
        }
    }

    /// Executes a bounded read-only probe checking D-Bus reachability, `org.freedesktop.secrets`
    /// ownership, and default collection lock state without mutating any keyring items.
    #[must_use]
    pub fn probe(&self) -> OsVaultProbeReport {
        #[cfg(unix)]
        {
            dbus_wire::probe_secret_service(self.address_override.as_deref(), self.timeout)
        }
        #[cfg(not(unix))]
        {
            OsVaultProbeReport {
                platform_os_backend: "local_encrypted_vault_only",
                status: OsBackendProbeStatus::NotConfigured,
                transport_kind: OsVaultTransportKind::LocalAeadArgon2id,
                detail: "Unix domain socket D-Bus transport is unavailable on non-Unix hosts"
                    .to_owned(),
            }
        }
    }

    /// Stores or replaces an item in `/org/freedesktop/secrets/aliases/default` over D-Bus UDS.
    pub fn store_item(
        &self,
        label: &str,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretError> {
        #[cfg(unix)]
        {
            dbus_wire::store_item(
                self.address_override.as_deref(),
                self.timeout,
                label,
                service,
                account,
                secret,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (label, service, account, secret);
            Err(SecretError::BackendUnavailable {
                backend: "linux_secret_service",
                detail: "Linux Secret-Service D-Bus UDS transport requires Unix".to_owned(),
            })
        }
    }

    /// Looks up the first matching item in `/org/freedesktop/secrets/aliases/default` over D-Bus UDS.
    pub fn lookup_item(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        #[cfg(unix)]
        {
            dbus_wire::lookup_item(
                self.address_override.as_deref(),
                self.timeout,
                service,
                account,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (service, account);
            Err(SecretError::BackendUnavailable {
                backend: "linux_secret_service",
                detail: "Linux Secret-Service D-Bus UDS transport requires Unix".to_owned(),
            })
        }
    }

    /// Deletes matching items in `/org/freedesktop/secrets/aliases/default` over D-Bus UDS.
    pub fn delete_item(&self, service: &str, account: &str) -> Result<bool, SecretError> {
        #[cfg(unix)]
        {
            dbus_wire::delete_item(
                self.address_override.as_deref(),
                self.timeout,
                service,
                account,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (service, account);
            Err(SecretError::BackendUnavailable {
                backend: "linux_secret_service",
                detail: "Linux Secret-Service D-Bus UDS transport requires Unix".to_owned(),
            })
        }
    }
}

impl KeyringTransport for LinuxDbusSecretServiceTransport {
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        let cmd = invocation.args.first().map(String::as_str).unwrap_or("");
        let mut label = String::new();
        let mut service = String::new();
        let mut account = String::new();
        let mut idx = 1_usize;
        while idx < invocation.args.len() {
            let arg = invocation.args[idx].as_str();
            if let Some(lbl) = arg.strip_prefix("--label=") {
                label = lbl.to_owned();
                idx += 1;
            } else if arg == "service" && idx + 1 < invocation.args.len() {
                service = invocation.args[idx + 1].clone();
                idx += 2;
            } else if arg == "account" && idx + 1 < invocation.args.len() {
                account = invocation.args[idx + 1].clone();
                idx += 2;
            } else {
                idx += 1;
            }
        }
        validate_os_label("service", &service)?;
        validate_os_label("account", &account)?;
        if label.is_empty() {
            label = format!("fss-vault:{account}");
        }
        match cmd {
            "store" => {
                let payload = invocation.stdin.ok_or_else(|| SecretError::InvalidInput {
                    detail: "D-Bus store operation requires stdin secret payload".to_owned(),
                })?;
                self.store_item(&label, &service, &account, payload.as_slice())?;
                Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            "lookup" => match self.lookup_item(&service, &account)? {
                Some(bytes) => Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: bytes,
                    stderr: String::new(),
                }),
                None => Ok(CommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                }),
            },
            "clear" => {
                let removed = self.delete_item(&service, &account)?;
                Ok(CommandOutput {
                    success: removed,
                    exit_code: Some(if removed { 0 } else { 1 }),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            _ => Err(SecretError::InvalidInput {
                detail: "unsupported Linux Secret-Service keyring operation".to_owned(),
            }),
        }
    }
}

/// Executes a bounded live probe of the current platform's OS vault backend.
///
/// Never fabricates availability from compile-time `cfg!`: on Linux, actively connects to
/// `DBUS_SESSION_BUS_ADDRESS` and verifies `org.freedesktop.secrets` ownership and lock status;
/// on macOS, probes `/usr/bin/security -i` with a cleared environment.
#[must_use]
pub fn probe_host_os_vault(timeout: Duration) -> OsVaultProbeReport {
    #[cfg(target_os = "linux")]
    {
        LinuxDbusSecretServiceTransport::from_env(timeout).probe()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = timeout;
        probe_macos_keychain()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = timeout;
        OsVaultProbeReport {
            platform_os_backend: "local_encrypted_vault_only",
            status: OsBackendProbeStatus::NotConfigured,
            transport_kind: OsVaultTransportKind::LocalAeadArgon2id,
            detail: "no native OS keychain backend configured for this target platform".to_owned(),
        }
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_keychain() -> OsVaultProbeReport {
    let stdin = match SecretBytes::from_slice(b"default-keychain\n") {
        Ok(s) => s,
        Err(_) => {
            return OsVaultProbeReport {
                platform_os_backend: "macos_keychain",
                status: OsBackendProbeStatus::Refused,
                transport_kind: OsVaultTransportKind::MacOsSecurityStdin,
                detail: "failed preparing macOS security probe command".to_owned(),
            };
        }
    };
    match SecurityCliKeychainTransport.execute(CommandInvocation {
        program: "/usr/bin/security",
        args: vec!["-i".to_owned()],
        stdin: Some(stdin),
    }) {
        Ok(out) if out.success => OsVaultProbeReport {
            platform_os_backend: "macos_keychain",
            status: OsBackendProbeStatus::Available,
            transport_kind: OsVaultTransportKind::MacOsSecurityStdin,
            detail: "macOS Keychain reachable via gated /usr/bin/security -i".to_owned(),
        },
        Ok(out) => OsVaultProbeReport {
            platform_os_backend: "macos_keychain",
            status: OsBackendProbeStatus::UnavailableHeadless,
            transport_kind: OsVaultTransportKind::MacOsSecurityStdin,
            detail: format!(
                "macOS Keychain probe returned non-zero status ({:?})",
                out.exit_code
            ),
        },
        Err(_) => OsVaultProbeReport {
            platform_os_backend: "macos_keychain",
            status: OsBackendProbeStatus::UnavailableHeadless,
            transport_kind: OsVaultTransportKind::MacOsSecurityStdin,
            detail: "macOS /usr/bin/security unavailable or non-interactive session".to_owned(),
        },
    }
}

fn clamp_dbus_timeout(timeout: Duration) -> Duration {
    timeout.clamp(Duration::from_millis(1), Duration::from_millis(15_000))
}

#[cfg(target_os = "macos")]
fn run_piped_command(
    backend: &'static str,
    invocation: CommandInvocation,
    preserved_env_keys: &[&str],
) -> Result<CommandOutput, SecretError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(invocation.program);
    cmd.args(&invocation.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for &key in preserved_env_keys {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    let mut child = cmd.spawn().map_err(|err| SecretError::BackendUnavailable {
        backend,
        detail: format!("failed to spawn '{}': {:?}", invocation.program, err.kind()),
    })?;

    if let Some(stdin_payload) = invocation.stdin
        && let Some(mut child_stdin) = child.stdin.take()
    {
        child_stdin
            .write_all(stdin_payload.as_slice())
            .map_err(|err| SecretError::BackendUnavailable {
                backend,
                detail: format!(
                    "failed writing stdin to '{}': {:?}",
                    invocation.program,
                    err.kind()
                ),
            })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|err| SecretError::BackendUnavailable {
            backend,
            detail: format!(
                "failed waiting on '{}': {:?}",
                invocation.program,
                err.kind()
            ),
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok(CommandOutput {
        success: output.status.success(),
        exit_code: output.status.code(),
        stdout: Zeroizing::new(output.stdout),
        stderr,
    })
}

#[cfg(unix)]
mod dbus_wire {
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use zeroize::Zeroizing;

    use super::{OsBackendProbeStatus, OsVaultProbeReport, OsVaultTransportKind};
    use crate::error::SecretError;

    const DBUS_SERVICE: &str = "org.freedesktop.DBus";
    const DBUS_PATH: &str = "/org/freedesktop/DBus";
    const SECRETS_SERVICE: &str = "org.freedesktop.secrets";
    const SECRETS_PATH: &str = "/org/freedesktop/secrets";
    const SECRETS_SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
    const SECRETS_COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
    const SECRETS_ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
    const SECRETS_SESSION_IFACE: &str = "org.freedesktop.Secret.Session";
    const DEFAULT_COLLECTION_PATH: &str = "/org/freedesktop/secrets/aliases/default";
    const DBUS_PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

    const MSG_TYPE_METHOD_CALL: u8 = 1;
    const MSG_TYPE_METHOD_RETURN: u8 = 2;
    const MSG_TYPE_ERROR: u8 = 3;

    const MAX_AUTH_LINE_BYTES: usize = 256;
    const MAX_HEADER_FIELDS_BYTES: usize = 64 * 1024;
    const MAX_BODY_BYTES: usize = 256 * 1024;
    const MAX_SKIPPED_MESSAGES: usize = 64;

    struct DbusReply {
        msg_type: u8,
        little_endian: bool,
        error_name: Option<String>,
        body: Zeroizing<Vec<u8>>,
    }

    struct DbusConn {
        stream: UnixStream,
        deadline: Instant,
        next_serial: u32,
    }

    impl DbusConn {
        fn connect(address_override: Option<&str>, timeout: Duration) -> Result<Self, ConnectErr> {
            let addr_raw = match address_override {
                Some(explicit) => explicit.to_owned(),
                None => std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| {
                    ConnectErr::Headless(
                        "DBUS_SESSION_BUS_ADDRESS is unset (headless or no session bus)".to_owned(),
                    )
                })?,
            };
            let socket_path = parse_unix_bus_path(&addr_raw)?;
            let deadline = Instant::now()
                .checked_add(timeout)
                .unwrap_or_else(Instant::now);
            let stream = UnixStream::connect(&socket_path).map_err(|err| {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    ConnectErr::Refused(format!(
                        "permission denied connecting to D-Bus session socket ({:?})",
                        err.kind()
                    ))
                } else {
                    ConnectErr::Headless(format!(
                        "D-Bus session socket unreachable ({:?})",
                        err.kind()
                    ))
                }
            })?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let mut conn = Self {
                stream,
                deadline,
                next_serial: 1,
            };
            conn.sasl_external_handshake()?;
            // Mandatory D-Bus Hello registration before calling any peer service.
            let reply =
                conn.call_method(DBUS_SERVICE, DBUS_PATH, DBUS_SERVICE, "Hello", "", &[])?;
            if reply.msg_type == MSG_TYPE_ERROR {
                return Err(ConnectErr::Refused(
                    "D-Bus Hello registration rejected by session bus".to_owned(),
                ));
            }
            Ok(conn)
        }

        fn remaining(&self) -> Result<Duration, ConnectErr> {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(ConnectErr::Timeout(
                    "D-Bus Secret-Service operation exceeded bounded timeout".to_owned(),
                ));
            }
            Ok(self
                .deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(1)))
        }

        fn refresh_timeouts(&self) -> Result<(), ConnectErr> {
            let rem = self.remaining()?;
            let _ = self.stream.set_read_timeout(Some(rem));
            let _ = self.stream.set_write_timeout(Some(rem));
            Ok(())
        }

        fn sasl_external_handshake(&mut self) -> Result<(), ConnectErr> {
            self.refresh_timeouts()?;
            let mut auth_cmd = Vec::with_capacity(48);
            auth_cmd.extend_from_slice(b"\0AUTH EXTERNAL");
            if let Some(uid) = current_process_uid() {
                auth_cmd.push(b' ');
                let digits = uid.to_string();
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for b in digits.bytes() {
                    auth_cmd.push(HEX[usize::from(b >> 4)]);
                    auth_cmd.push(HEX[usize::from(b & 0x0f)]);
                }
            }
            auth_cmd.extend_from_slice(b"\r\n");
            self.write_all_bounded(&auth_cmd)?;
            let mut line = self.read_crlf_line()?;
            if line.starts_with(b"DATA") {
                self.write_all_bounded(b"DATA\r\n")?;
                line = self.read_crlf_line()?;
            }
            if line.starts_with(b"REJECTED") || line.starts_with(b"ERROR") {
                return Err(ConnectErr::Refused(
                    "D-Bus SASL EXTERNAL authentication rejected".to_owned(),
                ));
            }
            if !line.starts_with(b"OK ") {
                return Err(ConnectErr::Refused(
                    "D-Bus SASL handshake returned unexpected response".to_owned(),
                ));
            }
            self.write_all_bounded(b"BEGIN\r\n")?;
            Ok(())
        }

        fn write_all_bounded(&mut self, bytes: &[u8]) -> Result<(), ConnectErr> {
            self.refresh_timeouts()?;
            self.stream.write_all(bytes).map_err(|err| {
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) {
                    ConnectErr::Timeout("D-Bus socket write timed out".to_owned())
                } else {
                    ConnectErr::Headless(format!("D-Bus socket write failed ({:?})", err.kind()))
                }
            })?;
            self.stream.flush().map_err(|err| {
                ConnectErr::Headless(format!("D-Bus socket flush failed ({:?})", err.kind()))
            })
        }

        fn read_exact_bounded(&mut self, buf: &mut [u8]) -> Result<(), ConnectErr> {
            let mut filled = 0_usize;
            while filled < buf.len() {
                self.refresh_timeouts()?;
                match self.stream.read(&mut buf[filled..]) {
                    Ok(0) => {
                        return Err(ConnectErr::Headless(
                            "D-Bus session socket closed unexpectedly".to_owned(),
                        ));
                    }
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Err(ConnectErr::Timeout(
                            "D-Bus socket read timed out".to_owned(),
                        ));
                    }
                    Err(err) => {
                        return Err(ConnectErr::Headless(format!(
                            "D-Bus socket read failed ({:?})",
                            err.kind()
                        )));
                    }
                }
            }
            Ok(())
        }

        fn read_crlf_line(&mut self) -> Result<Vec<u8>, ConnectErr> {
            let mut out = Vec::with_capacity(64);
            let mut byte = [0_u8; 1];
            while out.len() < MAX_AUTH_LINE_BYTES {
                self.read_exact_bounded(&mut byte)?;
                out.push(byte[0]);
                if out.ends_with(b"\r\n") {
                    out.truncate(out.len() - 2);
                    return Ok(out);
                }
            }
            Err(ConnectErr::Refused(
                "D-Bus SASL response line exceeded 256-byte limit".to_owned(),
            ))
        }

        fn call_method(
            &mut self,
            destination: &str,
            path: &str,
            interface: &str,
            member: &str,
            signature: &str,
            body: &[u8],
        ) -> Result<DbusReply, ConnectErr> {
            let serial = self.next_serial;
            self.next_serial = self.next_serial.wrapping_add(1).max(1);
            let wire = Zeroizing::new(encode_method_call(
                serial,
                destination,
                path,
                interface,
                member,
                signature,
                body,
            )?);
            self.write_all_bounded(&wire)?;
            drop(wire);

            for _ in 0..MAX_SKIPPED_MESSAGES {
                let (reply_serial, reply) = self.read_message()?;
                if reply_serial == Some(serial)
                    && matches!(reply.msg_type, MSG_TYPE_METHOD_RETURN | MSG_TYPE_ERROR)
                {
                    return Ok(reply);
                }
            }
            Err(ConnectErr::Refused(
                "D-Bus peer did not return reply within message bound".to_owned(),
            ))
        }

        fn read_message(&mut self) -> Result<(Option<u32>, DbusReply), ConnectErr> {
            let mut hdr = [0_u8; 16];
            self.read_exact_bounded(&mut hdr)?;
            let little_endian = match hdr[0] {
                b'l' => true,
                b'B' => false,
                _ => {
                    return Err(ConnectErr::Refused(
                        "D-Bus reply carried invalid endianness byte".to_owned(),
                    ));
                }
            };
            let msg_type = hdr[1];
            let version = hdr[3];
            if version != 1 {
                return Err(ConnectErr::Refused(
                    "D-Bus reply carried unsupported protocol version".to_owned(),
                ));
            }
            let body_len = read_u32_endian(&hdr[4..8], little_endian) as usize;
            let fields_len = read_u32_endian(&hdr[12..16], little_endian) as usize;
            if fields_len > MAX_HEADER_FIELDS_BYTES || body_len > MAX_BODY_BYTES {
                return Err(ConnectErr::Refused(
                    "D-Bus reply exceeded bounded header or body ceiling".to_owned(),
                ));
            }
            let padded_fields_len = align_up(fields_len, 8);
            let mut fields_buf = vec![0_u8; padded_fields_len];
            self.read_exact_bounded(&mut fields_buf)?;
            let mut body = Zeroizing::new(vec![0_u8; body_len]);
            if body_len > 0 {
                self.read_exact_bounded(&mut body)?;
            }
            let (reply_serial, error_name) =
                parse_header_fields(&fields_buf[..fields_len], little_endian)?;
            Ok((
                reply_serial,
                DbusReply {
                    msg_type,
                    little_endian,
                    error_name,
                    body,
                },
            ))
        }
    }

    enum ConnectErr {
        Headless(String),
        Refused(String),
        Timeout(String),
        Locked(String),
    }

    impl ConnectErr {
        fn into_secret_error(self) -> SecretError {
            match self {
                Self::Locked(_) => SecretError::VaultLocked,
                Self::Headless(detail) | Self::Refused(detail) | Self::Timeout(detail) => {
                    SecretError::BackendUnavailable {
                        backend: "linux_secret_service",
                        detail,
                    }
                }
            }
        }
    }

    pub(super) fn probe_secret_service(
        address_override: Option<&str>,
        timeout: Duration,
    ) -> OsVaultProbeReport {
        let mut conn = match DbusConn::connect(address_override, timeout) {
            Ok(c) => c,
            Err(ConnectErr::Headless(detail)) => {
                return OsVaultProbeReport {
                    platform_os_backend: "linux_secret_service",
                    status: OsBackendProbeStatus::UnavailableHeadless,
                    transport_kind: OsVaultTransportKind::PureRustDbusUds,
                    detail,
                };
            }
            Err(ConnectErr::Timeout(detail)) => {
                return OsVaultProbeReport {
                    platform_os_backend: "linux_secret_service",
                    status: OsBackendProbeStatus::UnavailableHeadless,
                    transport_kind: OsVaultTransportKind::PureRustDbusUds,
                    detail,
                };
            }
            Err(ConnectErr::Refused(detail)) => {
                return OsVaultProbeReport {
                    platform_os_backend: "linux_secret_service",
                    status: OsBackendProbeStatus::Refused,
                    transport_kind: OsVaultTransportKind::PureRustDbusUds,
                    detail,
                };
            }
            Err(ConnectErr::Locked(detail)) => {
                return OsVaultProbeReport {
                    platform_os_backend: "linux_secret_service",
                    status: OsBackendProbeStatus::Locked,
                    transport_kind: OsVaultTransportKind::PureRustDbusUds,
                    detail,
                };
            }
        };

        let mut owner_body = Vec::new();
        write_dbus_string(&mut owner_body, SECRETS_SERVICE);
        let owner_reply = match conn.call_method(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_SERVICE,
            "NameHasOwner",
            "s",
            &owner_body,
        ) {
            Ok(r) => r,
            Err(err) => return map_probe_connect_err(err),
        };
        if owner_reply.msg_type == MSG_TYPE_ERROR {
            return OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::UnavailableHeadless,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail: "session D-Bus NameHasOwner query failed".to_owned(),
            };
        }
        let mut cursor = DbusCursor::new(&owner_reply.body, owner_reply.little_endian);
        let has_owner = cursor.read_bool().unwrap_or(false);
        if !has_owner {
            return OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::UnavailableHeadless,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail: "org.freedesktop.secrets has no active owner on session D-Bus".to_owned(),
            };
        }

        match check_default_collection_locked(&mut conn) {
            Ok(true) => OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::Locked,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail: "org.freedesktop.secrets default collection is locked; unlock keyring first"
                    .to_owned(),
            },
            Ok(false) => OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::Available,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail: "org.freedesktop.secrets default collection reachable and unlocked via pure-Rust D-Bus UDS"
                    .to_owned(),
            },
            Err(err) => map_probe_connect_err(err),
        }
    }

    fn map_probe_connect_err(err: ConnectErr) -> OsVaultProbeReport {
        match err {
            ConnectErr::Headless(detail) | ConnectErr::Timeout(detail) => OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::UnavailableHeadless,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail,
            },
            ConnectErr::Refused(detail) => OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::Refused,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail,
            },
            ConnectErr::Locked(detail) => OsVaultProbeReport {
                platform_os_backend: "linux_secret_service",
                status: OsBackendProbeStatus::Locked,
                transport_kind: OsVaultTransportKind::PureRustDbusUds,
                detail,
            },
        }
    }

    fn check_default_collection_locked(conn: &mut DbusConn) -> Result<bool, ConnectErr> {
        let mut body = Vec::new();
        write_dbus_string(&mut body, SECRETS_COLLECTION_IFACE);
        write_dbus_string(&mut body, "Locked");
        let reply = conn.call_method(
            SECRETS_SERVICE,
            DEFAULT_COLLECTION_PATH,
            DBUS_PROPERTIES_IFACE,
            "Get",
            "ss",
            &body,
        )?;
        if reply.msg_type == MSG_TYPE_ERROR {
            if is_locked_error(reply.error_name.as_deref()) {
                return Ok(true);
            }
            return Err(ConnectErr::Headless(
                "org.freedesktop.secrets default collection unavailable".to_owned(),
            ));
        }
        let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
        let sig = cursor.read_signature()?;
        if sig != "b" {
            return Err(ConnectErr::Refused(
                "unexpected Locked property variant signature".to_owned(),
            ));
        }
        cursor.read_bool()
    }

    fn open_plain_session(conn: &mut DbusConn) -> Result<String, ConnectErr> {
        let mut body = Vec::new();
        write_dbus_string(&mut body, "plain");
        write_dbus_signature(&mut body, "s");
        write_dbus_string(&mut body, "");
        let reply = conn.call_method(
            SECRETS_SERVICE,
            SECRETS_PATH,
            SECRETS_SERVICE_IFACE,
            "OpenSession",
            "sv",
            &body,
        )?;
        if reply.msg_type == MSG_TYPE_ERROR {
            return Err(classify_dbus_error(
                reply.error_name.as_deref(),
                "OpenSession",
            ));
        }
        let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
        cursor.skip_variant()?;
        cursor.read_string()
    }

    fn close_session_best_effort(conn: &mut DbusConn, session_path: &str) {
        let _ = conn.call_method(
            SECRETS_SERVICE,
            session_path,
            SECRETS_SESSION_IFACE,
            "Close",
            "",
            &[],
        );
    }

    fn search_items(
        conn: &mut DbusConn,
        service: &str,
        account: &str,
    ) -> Result<Vec<String>, ConnectErr> {
        let mut body = Vec::new();
        write_string_dict(&mut body, &[("service", service), ("account", account)]);
        let reply = conn.call_method(
            SECRETS_SERVICE,
            DEFAULT_COLLECTION_PATH,
            SECRETS_COLLECTION_IFACE,
            "SearchItems",
            "a{ss}",
            &body,
        )?;
        if reply.msg_type == MSG_TYPE_ERROR {
            return Err(classify_dbus_error(
                reply.error_name.as_deref(),
                "SearchItems",
            ));
        }
        let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
        cursor.read_object_path_array()
    }

    pub(super) fn store_item(
        address_override: Option<&str>,
        timeout: Duration,
        label: &str,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretError> {
        let mut conn =
            DbusConn::connect(address_override, timeout).map_err(ConnectErr::into_secret_error)?;
        if check_default_collection_locked(&mut conn).map_err(ConnectErr::into_secret_error)? {
            return Err(SecretError::VaultLocked);
        }
        let session_path = open_plain_session(&mut conn).map_err(ConnectErr::into_secret_error)?;

        let mut body = Zeroizing::new(Vec::with_capacity(256 + secret.len()));
        // 1. properties: a{sv}
        pad_vec(&mut body, 4);
        let props_len_pos = body.len();
        body.extend_from_slice(&0_u32.to_le_bytes());
        pad_vec(&mut body, 8);
        let props_start = body.len();
        // Entry: org.freedesktop.Secret.Item.Label -> variant(s)
        pad_vec(&mut body, 8);
        write_dbus_string(&mut body, "org.freedesktop.Secret.Item.Label");
        write_dbus_signature(&mut body, "s");
        write_dbus_string(&mut body, label);
        // Entry: org.freedesktop.Secret.Item.Attributes -> variant(a{ss})
        pad_vec(&mut body, 8);
        write_dbus_string(&mut body, "org.freedesktop.Secret.Item.Attributes");
        write_dbus_signature(&mut body, "a{ss}");
        write_string_dict(&mut body, &[("service", service), ("account", account)]);
        let props_len =
            u32::try_from(body.len() - props_start).map_err(|_| SecretError::InvalidInput {
                detail: "D-Bus CreateItem properties exceeded u32 length".to_owned(),
            })?;
        body[props_len_pos..props_len_pos + 4].copy_from_slice(&props_len.to_le_bytes());

        // 2. secret struct: (oayays)
        pad_vec(&mut body, 8);
        write_dbus_string(&mut body, &session_path);
        write_byte_array(&mut body, &[]);
        write_byte_array(&mut body, secret);
        write_dbus_string(&mut body, "text/plain");

        // 3. replace: b (true)
        pad_vec(&mut body, 4);
        body.extend_from_slice(&1_u32.to_le_bytes());

        let reply_res = conn.call_method(
            SECRETS_SERVICE,
            DEFAULT_COLLECTION_PATH,
            SECRETS_COLLECTION_IFACE,
            "CreateItem",
            "a{sv}(oayays)b",
            &body,
        );
        drop(body);
        close_session_best_effort(&mut conn, &session_path);

        let reply = reply_res.map_err(ConnectErr::into_secret_error)?;
        if reply.msg_type == MSG_TYPE_ERROR {
            return Err(
                classify_dbus_error(reply.error_name.as_deref(), "CreateItem").into_secret_error(),
            );
        }
        let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
        let item_path = cursor
            .read_string()
            .map_err(ConnectErr::into_secret_error)?;
        let prompt_path = cursor
            .read_string()
            .map_err(ConnectErr::into_secret_error)?;
        if item_path == "/" && prompt_path != "/" {
            return Err(SecretError::VaultLocked);
        }
        Ok(())
    }

    pub(super) fn lookup_item(
        address_override: Option<&str>,
        timeout: Duration,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        let mut conn =
            DbusConn::connect(address_override, timeout).map_err(ConnectErr::into_secret_error)?;
        if check_default_collection_locked(&mut conn).map_err(ConnectErr::into_secret_error)? {
            return Err(SecretError::VaultLocked);
        }
        let items =
            search_items(&mut conn, service, account).map_err(ConnectErr::into_secret_error)?;
        let Some(item_path) = items.first() else {
            return Ok(None);
        };
        let session_path = open_plain_session(&mut conn).map_err(ConnectErr::into_secret_error)?;
        let mut body = Vec::new();
        write_dbus_string(&mut body, &session_path);
        let reply_res = conn.call_method(
            SECRETS_SERVICE,
            item_path,
            SECRETS_ITEM_IFACE,
            "GetSecret",
            "o",
            &body,
        );
        close_session_best_effort(&mut conn, &session_path);

        let reply = reply_res.map_err(ConnectErr::into_secret_error)?;
        if reply.msg_type == MSG_TYPE_ERROR {
            return Err(
                classify_dbus_error(reply.error_name.as_deref(), "GetSecret").into_secret_error(),
            );
        }
        let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
        cursor.align(8).map_err(ConnectErr::into_secret_error)?;
        let _session = cursor
            .read_string()
            .map_err(ConnectErr::into_secret_error)?;
        let _params = cursor
            .read_byte_array()
            .map_err(ConnectErr::into_secret_error)?;
        let value = cursor
            .read_byte_array_zeroizing()
            .map_err(ConnectErr::into_secret_error)?;
        Ok(Some(value))
    }

    pub(super) fn delete_item(
        address_override: Option<&str>,
        timeout: Duration,
        service: &str,
        account: &str,
    ) -> Result<bool, SecretError> {
        let mut conn =
            DbusConn::connect(address_override, timeout).map_err(ConnectErr::into_secret_error)?;
        if check_default_collection_locked(&mut conn).map_err(ConnectErr::into_secret_error)? {
            return Err(SecretError::VaultLocked);
        }
        let items =
            search_items(&mut conn, service, account).map_err(ConnectErr::into_secret_error)?;
        if items.is_empty() {
            return Ok(false);
        }
        for item_path in &items {
            let reply = conn
                .call_method(
                    SECRETS_SERVICE,
                    item_path,
                    SECRETS_ITEM_IFACE,
                    "Delete",
                    "",
                    &[],
                )
                .map_err(ConnectErr::into_secret_error)?;
            if reply.msg_type == MSG_TYPE_ERROR {
                return Err(
                    classify_dbus_error(reply.error_name.as_deref(), "Delete").into_secret_error()
                );
            }
            let mut cursor = DbusCursor::new(&reply.body, reply.little_endian);
            let prompt_path = cursor
                .read_string()
                .map_err(ConnectErr::into_secret_error)?;
            if prompt_path != "/" {
                return Err(SecretError::VaultLocked);
            }
        }
        Ok(true)
    }

    fn is_locked_error(name: Option<&str>) -> bool {
        name.is_some_and(|n| {
            n == "org.freedesktop.Secret.Error.IsLocked" || n.ends_with(".IsLocked")
        })
    }

    fn classify_dbus_error(error_name: Option<&str>, op: &str) -> ConnectErr {
        if is_locked_error(error_name) {
            return ConnectErr::Locked(format!("org.freedesktop.secrets locked during {op}"));
        }
        if error_name.is_some_and(|n| n.contains("AccessDenied") || n.contains("AuthFailed")) {
            return ConnectErr::Refused(format!(
                "D-Bus {op} refused ({})",
                error_name.unwrap_or("")
            ));
        }
        ConnectErr::Headless(format!(
            "D-Bus {op} returned error ({})",
            error_name.unwrap_or("unknown")
        ))
    }

    fn parse_unix_bus_path(raw: &str) -> Result<PathBuf, ConnectErr> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConnectErr::Headless(
                "DBUS_SESSION_BUS_ADDRESS is empty (headless session)".to_owned(),
            ));
        }
        for entry in trimmed.split(';') {
            let Some(rest) = entry.trim().strip_prefix("unix:") else {
                continue;
            };
            for kv in rest.split(',') {
                if let Some(encoded_path) = kv.strip_prefix("path=") {
                    let decoded = percent_unescape_dbus(encoded_path)?;
                    if decoded.is_empty() || decoded.contains('\0') {
                        return Err(ConnectErr::Headless(
                            "DBUS_SESSION_BUS_ADDRESS contains empty or NUL unix path".to_owned(),
                        ));
                    }
                    return Ok(PathBuf::from(decoded));
                }
            }
        }
        Err(ConnectErr::Headless(
            "DBUS_SESSION_BUS_ADDRESS has no supported unix:path= transport".to_owned(),
        ))
    }

    fn percent_unescape_dbus(input: &str) -> Result<String, ConnectErr> {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0_usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(ConnectErr::Headless(
                        "malformed percent-escape in DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    ));
                }
                let hi = super::decode_nibble(bytes[i + 1]).ok_or_else(|| {
                    ConnectErr::Headless(
                        "malformed percent-escape in DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    )
                })?;
                let lo = super::decode_nibble(bytes[i + 2]).ok_or_else(|| {
                    ConnectErr::Headless(
                        "malformed percent-escape in DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    )
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).map_err(|_| {
            ConnectErr::Headless("non-UTF-8 path in DBUS_SESSION_BUS_ADDRESS".to_owned())
        })
    }

    fn current_process_uid() -> Option<u32> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").ok().map(|m| m.uid())
    }

    const fn align_up(offset: usize, alignment: usize) -> usize {
        (offset + alignment - 1) & !(alignment - 1)
    }

    fn pad_vec(out: &mut Vec<u8>, alignment: usize) {
        let aligned = align_up(out.len(), alignment);
        out.resize(aligned, 0);
    }

    fn write_dbus_string(out: &mut Vec<u8>, s: &str) {
        pad_vec(out, 4);
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }

    fn write_dbus_signature(out: &mut Vec<u8>, sig: &str) {
        out.push(sig.len() as u8);
        out.extend_from_slice(sig.as_bytes());
        out.push(0);
    }

    fn write_byte_array(out: &mut Vec<u8>, bytes: &[u8]) {
        pad_vec(out, 4);
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }

    fn write_string_dict(out: &mut Vec<u8>, pairs: &[(&str, &str)]) {
        pad_vec(out, 4);
        let len_pos = out.len();
        out.extend_from_slice(&0_u32.to_le_bytes());
        pad_vec(out, 8);
        let start = out.len();
        for &(k, v) in pairs {
            pad_vec(out, 8);
            write_dbus_string(out, k);
            write_dbus_string(out, v);
        }
        let byte_len = (out.len() - start) as u32;
        out[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
    }

    fn write_header_string_field(out: &mut Vec<u8>, code: u8, kind: u8, value: &str) {
        pad_vec(out, 8);
        out.extend_from_slice(&[code, 1, kind, 0]);
        write_dbus_string(out, value);
    }

    fn encode_method_call(
        serial: u32,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, ConnectErr> {
        let body_len = u32::try_from(body.len())
            .map_err(|_| ConnectErr::Refused("D-Bus method body exceeds u32 length".to_owned()))?;
        let mut out = Vec::with_capacity(128 + body.len());
        out.extend_from_slice(&[b'l', MSG_TYPE_METHOD_CALL, 0, 1]);
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        write_header_string_field(&mut out, 1, b'o', path);
        write_header_string_field(&mut out, 2, b's', interface);
        write_header_string_field(&mut out, 3, b's', member);
        write_header_string_field(&mut out, 6, b's', destination);
        if !signature.is_empty() {
            pad_vec(&mut out, 8);
            out.extend_from_slice(&[8, 1, b'g', 0]);
            write_dbus_signature(&mut out, signature);
        }
        let fields_len = u32::try_from(out.len() - 16)
            .map_err(|_| ConnectErr::Refused("D-Bus header fields exceed u32 length".to_owned()))?;
        out[12..16].copy_from_slice(&fields_len.to_le_bytes());
        pad_vec(&mut out, 8);
        out.extend_from_slice(body);
        Ok(out)
    }

    fn read_u32_endian(slice: &[u8], little_endian: bool) -> u32 {
        let arr = [slice[0], slice[1], slice[2], slice[3]];
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    }

    fn parse_header_fields(
        bytes: &[u8],
        little_endian: bool,
    ) -> Result<(Option<u32>, Option<String>), ConnectErr> {
        let mut cursor = DbusCursor::new(bytes, little_endian);
        let mut reply_serial = None;
        let mut error_name = None;
        while cursor.pos < cursor.bytes.len() {
            cursor.align(8)?;
            if cursor.pos >= cursor.bytes.len() {
                break;
            }
            let code = cursor.read_u8()?;
            let sig = cursor.read_signature()?;
            match (code, sig.as_str()) {
                (5, "u") => reply_serial = Some(cursor.read_u32()?),
                (4, "s") => error_name = Some(cursor.read_string()?),
                (_, "s" | "o") => {
                    let _ = cursor.read_string()?;
                }
                (_, "g") => {
                    let _ = cursor.read_signature()?;
                }
                (_, "u" | "i" | "b") => {
                    let _ = cursor.read_u32()?;
                }
                _ => {
                    return Err(ConnectErr::Refused(
                        "unsupported header field variant in D-Bus reply".to_owned(),
                    ));
                }
            }
        }
        Ok((reply_serial, error_name))
    }

    struct DbusCursor<'a> {
        bytes: &'a [u8],
        pos: usize,
        little_endian: bool,
    }

    impl<'a> DbusCursor<'a> {
        const fn new(bytes: &'a [u8], little_endian: bool) -> Self {
            Self {
                bytes,
                pos: 0,
                little_endian,
            }
        }

        fn align(&mut self, alignment: usize) -> Result<(), ConnectErr> {
            let next = align_up(self.pos, alignment);
            if next > self.bytes.len() {
                return Err(ConnectErr::Refused(
                    "truncated D-Bus alignment padding".to_owned(),
                ));
            }
            self.pos = next;
            Ok(())
        }

        fn read_u8(&mut self) -> Result<u8, ConnectErr> {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus u8".to_owned()))?;
            self.pos += 1;
            Ok(b)
        }

        fn read_u32(&mut self) -> Result<u32, ConnectErr> {
            self.align(4)?;
            let end = self
                .pos
                .checked_add(4)
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus u32".to_owned()))?;
            let val = read_u32_endian(&self.bytes[self.pos..end], self.little_endian);
            self.pos = end;
            Ok(val)
        }

        fn read_bool(&mut self) -> Result<bool, ConnectErr> {
            Ok(self.read_u32()? != 0)
        }

        fn read_signature(&mut self) -> Result<String, ConnectErr> {
            let len = usize::from(self.read_u8()?);
            let end = self
                .pos
                .checked_add(len)
                .and_then(|e| e.checked_add(1))
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus signature".to_owned()))?;
            let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
                .map_err(|_| ConnectErr::Refused("invalid UTF-8 D-Bus signature".to_owned()))?
                .to_owned();
            self.pos = end;
            Ok(text)
        }

        fn read_string(&mut self) -> Result<String, ConnectErr> {
            let len = self.read_u32()? as usize;
            let end = self
                .pos
                .checked_add(len)
                .and_then(|e| e.checked_add(1))
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus string".to_owned()))?;
            let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
                .map_err(|_| ConnectErr::Refused("invalid UTF-8 D-Bus string".to_owned()))?
                .to_owned();
            self.pos = end;
            Ok(text)
        }

        fn read_byte_array(&mut self) -> Result<Vec<u8>, ConnectErr> {
            let len = self.read_u32()? as usize;
            let end = self
                .pos
                .checked_add(len)
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus byte array".to_owned()))?;
            let out = self.bytes[self.pos..end].to_vec();
            self.pos = end;
            Ok(out)
        }

        fn read_byte_array_zeroizing(&mut self) -> Result<Zeroizing<Vec<u8>>, ConnectErr> {
            let len = self.read_u32()? as usize;
            let end = self
                .pos
                .checked_add(len)
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| ConnectErr::Refused("truncated D-Bus secret array".to_owned()))?;
            let out = Zeroizing::new(self.bytes[self.pos..end].to_vec());
            self.pos = end;
            Ok(out)
        }

        fn read_object_path_array(&mut self) -> Result<Vec<String>, ConnectErr> {
            let byte_len = self.read_u32()? as usize;
            self.align(4)?;
            let end = self
                .pos
                .checked_add(byte_len)
                .filter(|&e| e <= self.bytes.len())
                .ok_or_else(|| {
                    ConnectErr::Refused("truncated D-Bus object-path array".to_owned())
                })?;
            let mut out = Vec::new();
            while self.pos < end {
                out.push(self.read_string()?);
            }
            Ok(out)
        }

        fn skip_variant(&mut self) -> Result<(), ConnectErr> {
            let sig = self.read_signature()?;
            match sig.as_str() {
                "s" | "o" => {
                    let _ = self.read_string()?;
                }
                "ay" => {
                    let _ = self.read_byte_array()?;
                }
                "u" | "i" | "b" => {
                    let _ = self.read_u32()?;
                }
                "y" => {
                    let _ = self.read_u8()?;
                }
                _ => {
                    return Err(ConnectErr::Refused(
                        "unsupported variant signature in OpenSession reply".to_owned(),
                    ));
                }
            }
            Ok(())
        }
    }
}

fn build_os_envelope_aad(
    secret_id: &SecretId,
    generation: u64,
    scope_digest: ContentDigest,
    backend_kind: SecretBackendKind,
) -> Vec<u8> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(VAULT_OS_ENVELOPE_AAD_DOMAIN);
    secret_id.encode_canonical(&mut encoder);
    encoder.u64(generation);
    encoder.digest(scope_digest);
    backend_kind.encode_canonical(&mut encoder);
    encoder.finish()
}

pub(crate) fn seal_os_envelope(
    wrapping_key: &[u8; AEAD_KEY_LEN],
    handle: &SecretHandle,
    secret: &SecretBytes,
    entropy: &mut dyn EntropySource,
) -> Result<Vec<u8>, SecretError> {
    let mut nonce = [0_u8; AEAD_NONCE_LEN];
    entropy.fill_bytes(&mut nonce)?;
    let key = derive_record_key(
        wrapping_key,
        &handle.secret_id,
        handle.generation,
        handle.scope_digest,
    );
    let aad = build_os_envelope_aad(
        &handle.secret_id,
        handle.generation,
        handle.scope_digest,
        handle.backend_kind,
    );
    let ciphertext = aead_encrypt(&key, &nonce, &aad, secret.as_slice())?;
    let mut encoder = CanonicalEncoder::new();
    encoder.bytes(&OS_ENVELOPE_MAGIC);
    encoder.u32(u32::from(OS_ENVELOPE_VERSION));
    handle.encode_canonical(&mut encoder);
    encoder.bytes(&nonce);
    encoder.bytes(&ciphertext);
    encoder.finish_checked().map_err(|_| SecretError::Tampered {
        detail: "failed to encode OS sealed envelope",
    })
}

pub(crate) fn open_os_envelope(
    wrapping_key: &[u8; AEAD_KEY_LEN],
    expected_handle: &SecretHandle,
    raw: &[u8],
) -> Result<SecretBytes, SecretError> {
    let mut decoder = CanonicalDecoder::new(raw);
    let magic = decoder.bytes().map_err(|_| SecretError::Tampered {
        detail: "invalid OS envelope magic",
    })?;
    if magic != OS_ENVELOPE_MAGIC {
        return Err(SecretError::Tampered {
            detail: "OS envelope magic mismatch",
        });
    }
    let version = decoder.u32().map_err(|_| SecretError::Tampered {
        detail: "invalid OS envelope version",
    })?;
    if version != u32::from(OS_ENVELOPE_VERSION) {
        return Err(SecretError::Tampered {
            detail: "unsupported OS envelope version",
        });
    }
    let stored_handle =
        SecretHandle::decode_canonical(&mut decoder).map_err(|_| SecretError::Tampered {
            detail: "invalid handle in OS envelope",
        })?;
    if stored_handle.secret_id != expected_handle.secret_id
        || stored_handle.generation != expected_handle.generation
        || stored_handle.scope_digest != expected_handle.scope_digest
        || stored_handle.backend_kind != expected_handle.backend_kind
    {
        return Err(SecretError::Tampered {
            detail: "OS envelope metadata does not match expected handle",
        });
    }
    let nonce_slice = decoder.bytes().map_err(|_| SecretError::Tampered {
        detail: "invalid nonce in OS envelope",
    })?;
    let nonce: [u8; AEAD_NONCE_LEN] =
        nonce_slice.try_into().map_err(|_| SecretError::Tampered {
            detail: "OS envelope nonce length mismatch",
        })?;
    let ciphertext = decoder.bytes().map_err(|_| SecretError::Tampered {
        detail: "invalid ciphertext in OS envelope",
    })?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(SecretError::Tampered {
            detail: "OS envelope ciphertext truncated",
        });
    }
    decoder
        .ensure_finished()
        .map_err(|_| SecretError::Tampered {
            detail: "trailing bytes in OS envelope",
        })?;

    let key = derive_record_key(
        wrapping_key,
        &expected_handle.secret_id,
        expected_handle.generation,
        expected_handle.scope_digest,
    );
    let aad = build_os_envelope_aad(
        &expected_handle.secret_id,
        expected_handle.generation,
        expected_handle.scope_digest,
        expected_handle.backend_kind,
    );
    let mut plain = aead_decrypt_zeroizing(
        &key,
        &nonce,
        &aad,
        ciphertext,
        "OS envelope AEAD authentication failed",
    )?;
    let bytes = core::mem::take(&mut *plain);
    let result = SecretBytes::new(bytes);
    plain.zeroize();
    result
}

pub(crate) fn validate_os_label(field: &str, value: &str) -> Result<(), SecretError> {
    if value.is_empty()
        || value.len() > 160
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(SecretError::InvalidInput {
            detail: format!(
                "{field} must be 1..=160 ASCII characters in [A-Za-z0-9._:-] with no whitespace"
            ),
        });
    }
    Ok(())
}

pub(crate) fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

pub(crate) fn encode_hex_zeroizing(bytes: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    Zeroizing::new(out)
}

pub(crate) fn decode_hex_zeroizing(hex: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    if !hex.len().is_multiple_of(2) {
        return Err(SecretError::Tampered {
            detail: "OS backend returned odd-length hex payload",
        });
    }
    let mut out = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    let (pairs, remainder) = hex.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(SecretError::Tampered {
            detail: "OS backend returned odd-length hex payload",
        });
    }
    for &[hi_byte, lo_byte] in pairs {
        let hi = decode_nibble(hi_byte).ok_or(SecretError::Tampered {
            detail: "OS backend returned non-hex byte",
        })?;
        let lo = decode_nibble(lo_byte).ok_or(SecretError::Tampered {
            detail: "OS backend returned non-hex byte",
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn bytes_to_kek(bytes: &[u8]) -> Result<Zeroizing<[u8; AEAD_KEY_LEN]>, SecretError> {
    let arr: [u8; AEAD_KEY_LEN] = bytes.try_into().map_err(|_| SecretError::Tampered {
        detail: "OS backend returned malformed KEK length",
    })?;
    Ok(Zeroizing::new(arr))
}
