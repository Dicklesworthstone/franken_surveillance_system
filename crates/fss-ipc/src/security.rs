#![forbid(unsafe_code)]
//! Owner-only Unix filesystem security, symlink refusal, and stale-socket recovery.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fss_core::{CanonicalEncoder, ContentDigest, validate_id};

use crate::error::IpcError;

/// Canonical runtime directory name beneath a deployment root.
pub const RUN_DIR_NAME: &str = "run";

/// Canonical local daemon Unix socket filename beneath `<deployment>/run`.
pub const DAEMON_SOCKET_NAME: &str = "daemon.sock";

/// Required POSIX mode for `<deployment>/run` (owner read/write/execute only).
pub const OWNER_ONLY_DIR_MODE: u32 = 0o700;

/// Required POSIX mode for `<deployment>/run/daemon.sock` (owner read/write only).
pub const OWNER_ONLY_SOCKET_MODE: u32 = 0o600;

/// Mask of group and world permission bits that must always be zero.
pub const FORBIDDEN_GROUP_WORLD_MASK: u32 = 0o077;

/// Canonical digest domain for pinning a deployment root identity across IPC handshakes.
pub const IPC_DEPLOYMENT_ROOT_DIGEST_DOMAIN: &str = "fss.ipc.deployment_root.v1";

/// Maximum number of opaque capability identifiers admitted in one handshake.
pub const MAX_HANDSHAKE_CAPABILITIES: usize = 64;

/// Maximum byte length of a single opaque capability identifier.
pub const MAX_CAPABILITY_ID_LEN: usize = 128;

/// Device and inode identity of a bound Unix socket for safe owner-verified unlink.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketInode {
    /// Filesystem device identifier.
    pub dev: u64,
    /// Filesystem inode number.
    pub ino: u64,
}

/// Kernel-verified Unix domain socket peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    /// Effective user ID of the peer process at socket connect time.
    pub uid: u32,
    /// Effective group ID of the peer process at socket connect time.
    pub gid: u32,
    /// Process ID of the peer process when provided by the kernel.
    pub pid: Option<i32>,
}

/// Liveness result returned by a bounded local socket connect probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketProbeState {
    /// A live daemon accepted or queued the probe connection.
    Live,
    /// A socket file exists on disk, but the kernel returned `ECONNREFUSED`.
    Stale,
    /// No socket file exists at the target path.
    Missing,
}

/// Returns the default runtime directory `<deployment_root>/run`.
#[must_use]
pub fn default_run_dir(deployment_root: &Path) -> PathBuf {
    deployment_root.join(RUN_DIR_NAME)
}

/// Returns the default daemon Unix socket path `<deployment_root>/run/daemon.sock`.
#[must_use]
pub fn default_socket_path(deployment_root: &Path) -> PathBuf {
    default_run_dir(deployment_root).join(DAEMON_SOCKET_NAME)
}

/// Computes the canonical domain-separated SHA-256 digest of a deployment root path.
///
/// Uses `fs::canonicalize` when the deployment root exists on disk so platform symlink
/// prefixes (such as `/var` vs `/private/var` on macOS) resolve identically for server
/// and client processes.
#[must_use]
pub fn deployment_root_digest(deployment_root: &Path) -> ContentDigest {
    let resolved =
        fs::canonicalize(deployment_root).unwrap_or_else(|_| deployment_root.to_path_buf());
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(IPC_DEPLOYMENT_ROOT_DIGEST_DOMAIN);
    encoder.bytes(resolved.as_os_str().as_encoded_bytes());
    ContentDigest::sha256(&encoder.finish())
}

/// Validates a single opaque capability identifier and refuses credential-like values.
pub fn validate_capability_id(capability: &str) -> Result<(), IpcError> {
    if capability.is_empty() || capability.len() > MAX_CAPABILITY_ID_LEN {
        return Err(IpcError::InvalidCapability {
            reason: format!(
                "capability length must be 1..={MAX_CAPABILITY_ID_LEN} bytes (got {})",
                capability.len()
            ),
        });
    }
    validate_id(capability).map_err(|_| IpcError::InvalidCapability {
        reason: "capability identifier must use portable opaque ID alphabet only".to_owned(),
    })?;
    let lower = capability.to_ascii_lowercase();
    const FORBIDDEN_SECRET_PREFIXES: &[&str] = &[
        "bearer:",
        "basic:",
        "password:",
        "secret:",
        "token:",
        "apikey:",
        "api_key:",
        "sk_live",
        "sk_test",
        "ghp_",
        "eyj",
    ];
    if FORBIDDEN_SECRET_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(IpcError::InvalidCapability {
            reason: "raw credentials or secret-like tokens may never cross the IPC wire".to_owned(),
        });
    }
    Ok(())
}

/// Validates a handshake capability list for count bounds, uniqueness, and opaque syntax.
pub fn validate_capabilities(capabilities: &[String]) -> Result<(), IpcError> {
    if capabilities.len() > MAX_HANDSHAKE_CAPABILITIES {
        return Err(IpcError::InvalidCapability {
            reason: format!(
                "capability list length {} exceeds max {MAX_HANDSHAKE_CAPABILITIES}",
                capabilities.len()
            ),
        });
    }
    let mut seen = BTreeSet::new();
    for cap in capabilities {
        validate_capability_id(cap)?;
        if !seen.insert(cap.as_str()) {
            return Err(IpcError::InvalidCapability {
                reason: format!("duplicate capability identifier: {cap}"),
            });
        }
    }
    Ok(())
}

/// Validates wire-carried diagnostic text (bounded length, no embedded NULs).
pub fn validate_wire_text(
    field: &'static str,
    text: &str,
    max_bytes: usize,
) -> Result<(), IpcError> {
    if text.len() > max_bytes {
        return Err(IpcError::InvalidFrame {
            reason: format!("{field} length {} exceeds limit {max_bytes}", text.len()),
        });
    }
    if text.bytes().any(|b| b == 0) {
        return Err(IpcError::InvalidFrame {
            reason: format!("{field} contains forbidden NUL byte"),
        });
    }
    Ok(())
}

/// Verifies `deployment_root` metadata without following symlinks: must be a directory owned by
/// `creds.uid`, not world-writable (`0o002`), and not writable by a non-primary group (`0o020`).
fn verify_deployment_root_metadata(
    deployment_root: &Path,
    root_meta: &fs::Metadata,
    creds: PeerCredentials,
) -> Result<(), IpcError> {
    let root_ft = root_meta.file_type();
    if root_ft.is_symlink() {
        return Err(IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: "deployment root must not be a symlink".to_owned(),
        });
    }
    if !root_ft.is_dir() {
        return Err(IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: "deployment root path exists and is not a directory".to_owned(),
        });
    }
    let root_mode = root_meta.permissions().mode() & 0o777;
    if root_meta.uid() != creds.uid {
        return Err(IpcError::InsecurePermissions {
            path: deployment_root.to_path_buf(),
            mode: root_mode,
            reason: "deployment root owner does not match current process effective uid".to_owned(),
        });
    }
    if (root_mode & 0o002) != 0 {
        return Err(IpcError::InsecurePermissions {
            path: deployment_root.to_path_buf(),
            mode: root_mode,
            reason: "deployment root must not be world-writable".to_owned(),
        });
    }
    // User Private Group (UPG) systems such as Ubuntu/Debian default to umask 0002, so newly
    // created owner directories carry mode 0o775 with gid == primary user gid. Reject group-write
    // whenever the directory belongs to any group other than the process's effective primary group;
    // `run/` beneath it remains strictly 0o700 and the kernel peer UID must still equal euid.
    if (root_mode & 0o020) != 0 && root_meta.gid() != creds.gid {
        return Err(IpcError::InsecurePermissions {
            path: deployment_root.to_path_buf(),
            mode: root_mode,
            reason: "deployment root must not be writable by a non-primary group".to_owned(),
        });
    }
    Ok(())
}

/// Validates or creates the owner-only `0700` runtime directory `<deployment>/run`.
///
/// Refuses symlinks, non-directories, owner UID mismatches against the calling process's effective
/// UID, and any group/world permission bits (`mode & 0o077 != 0`).
/// Returns the verified owner UID on success.
pub fn validate_or_create_run_dir(run_dir: &Path) -> Result<u32, IpcError> {
    let creds = current_process_credentials(run_dir)?;
    let (meta, uid) = match fs::symlink_metadata(run_dir) {
        Ok(meta) => {
            let uid = verify_run_dir_metadata(run_dir, &meta)?;
            (meta, uid)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(OWNER_ONLY_DIR_MODE);
            builder
                .create(run_dir)
                .map_err(|create_err| IpcError::io("create_run_dir", create_err))?;
            let pre_meta = fs::symlink_metadata(run_dir)
                .map_err(|stat_err| IpcError::io("stat_run_dir", stat_err))?;
            let pre_ft = pre_meta.file_type();
            if pre_ft.is_symlink() {
                return Err(IpcError::InsecurePath {
                    path: run_dir.to_path_buf(),
                    reason: "runtime directory must not be a symlink".to_owned(),
                });
            }
            if !pre_ft.is_dir() {
                return Err(IpcError::InsecurePath {
                    path: run_dir.to_path_buf(),
                    reason: "runtime path exists and is not a directory".to_owned(),
                });
            }
            if pre_meta.uid() != creds.uid {
                return Err(IpcError::InsecurePermissions {
                    path: run_dir.to_path_buf(),
                    mode: pre_meta.permissions().mode() & 0o777,
                    reason: "runtime directory owner does not match current process effective uid"
                        .to_owned(),
                });
            }
            fs::set_permissions(run_dir, Permissions::from_mode(OWNER_ONLY_DIR_MODE))
                .map_err(|perm_err| IpcError::io("chmod_run_dir", perm_err))?;
            let post_meta = fs::symlink_metadata(run_dir)
                .map_err(|stat_err| IpcError::io("stat_run_dir", stat_err))?;
            if (post_meta.dev(), post_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
                return Err(IpcError::InsecurePath {
                    path: run_dir.to_path_buf(),
                    reason: "runtime directory identity changed during chmod".to_owned(),
                });
            }
            let uid = verify_run_dir_metadata(run_dir, &post_meta)?;
            (post_meta, uid)
        }
        Err(err) => return Err(IpcError::io("stat_run_dir", err)),
    };
    if uid != creds.uid {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode: meta.permissions().mode() & 0o777,
            reason: "runtime directory owner does not match current process effective uid"
                .to_owned(),
        });
    }
    Ok(uid)
}

/// Verifies metadata for an existing runtime directory without following symlinks.
fn verify_run_dir_metadata(run_dir: &Path, meta: &fs::Metadata) -> Result<u32, IpcError> {
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(IpcError::InsecurePath {
            path: run_dir.to_path_buf(),
            reason: "runtime directory must not be a symlink".to_owned(),
        });
    }
    if !file_type.is_dir() {
        return Err(IpcError::InsecurePath {
            path: run_dir.to_path_buf(),
            reason: "runtime path exists and is not a directory".to_owned(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & FORBIDDEN_GROUP_WORLD_MASK) != 0 {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode,
            reason: "runtime directory grants group or world access (must be 0700)".to_owned(),
        });
    }
    if (mode & OWNER_ONLY_DIR_MODE) != OWNER_ONLY_DIR_MODE {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode,
            reason: "runtime directory must grant owner rwx (0700)".to_owned(),
        });
    }
    Ok(meta.uid())
}

/// Probes whether an existing Unix socket has a live listener or is a stale file.
pub fn probe_socket_liveness(
    socket_path: &Path,
    timeout: Duration,
) -> Result<SocketProbeState, IpcError> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(socket_path) {
            Ok(stream) => {
                drop(stream);
                return Ok(SocketProbeState::Live);
            }
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                return Ok(SocketProbeState::Stale);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(SocketProbeState::Missing);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Full listen backlog indicates an active daemon owns the socket.
                return Ok(SocketProbeState::Live);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if Instant::now() >= deadline {
                    return Err(IpcError::Timeout {
                        operation: "probe_socket_liveness",
                    });
                }
            }
            Err(err) => return Err(IpcError::io("probe_socket_liveness", err)),
        }
    }
}

/// Prepares `<deployment>/run/daemon.sock` for server bind with stale-socket recovery.
///
/// Refuses symlinks, non-sockets, group/world-accessible runtime directories, and live daemons.
/// Removes a stale socket file only after confirming `ECONNREFUSED` and re-verifying that the
/// path is still a non-symlink Unix socket.
pub fn prepare_socket_for_bind(
    run_dir: &Path,
    socket_path: &Path,
    probe_timeout: Duration,
) -> Result<u32, IpcError> {
    let Some(deployment_root) = run_dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(IpcError::InsecurePath {
            path: run_dir.to_path_buf(),
            reason: "runtime directory must reside beneath a validated deployment root".to_owned(),
        });
    };
    let root_meta = fs::symlink_metadata(deployment_root)
        .map_err(|err| IpcError::io("stat_deployment_root", err))?;
    let creds = current_process_credentials(socket_path)?;
    verify_deployment_root_metadata(deployment_root, &root_meta, creds)?;

    let owner_uid = validate_or_create_run_dir(run_dir)?;
    if owner_uid != creds.uid {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode: OWNER_ONLY_DIR_MODE,
            reason: "runtime directory owner does not match current process effective uid"
                .to_owned(),
        });
    }
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(owner_uid),
        Err(err) => return Err(IpcError::io("stat_existing_socket", err)),
    };
    verify_socket_entry_type(socket_path, &meta)?;
    if meta.uid() != owner_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: meta.permissions().mode() & 0o777,
            reason: "existing socket owner does not match runtime directory owner".to_owned(),
        });
    }
    match probe_socket_liveness(socket_path, probe_timeout)? {
        SocketProbeState::Live => Err(IpcError::DaemonAlreadyRunning {
            socket_path: socket_path.to_path_buf(),
        }),
        SocketProbeState::Missing => Ok(owner_uid),
        SocketProbeState::Stale => {
            // Re-verify immediately before unlink so we never remove a symlink, regular file,
            // or another user's socket.
            let recheck = fs::symlink_metadata(socket_path)
                .map_err(|err| IpcError::io("recheck_stale_socket", err))?;
            verify_socket_entry_type(socket_path, &recheck)?;
            if recheck.uid() != owner_uid {
                return Err(IpcError::InsecurePermissions {
                    path: socket_path.to_path_buf(),
                    mode: recheck.permissions().mode() & 0o777,
                    reason: "stale socket owner changed prior to unlink".to_owned(),
                });
            }
            fs::remove_file(socket_path).map_err(|err| IpcError::io("remove_stale_socket", err))?;
            Ok(owner_uid)
        }
    }
}

/// Hardens a freshly bound Unix socket to strictly `0600` and returns its inode identity.
pub fn harden_bound_socket(socket_path: &Path, expected_uid: u32) -> Result<SocketInode, IpcError> {
    let pre_meta = fs::symlink_metadata(socket_path)
        .map_err(|err| IpcError::io("stat_bound_socket_pre_chmod", err))?;
    verify_socket_entry_type(socket_path, &pre_meta)?;
    if pre_meta.uid() != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: pre_meta.permissions().mode() & 0o777,
            reason: "bound socket owner mismatch".to_owned(),
        });
    }
    fs::set_permissions(socket_path, Permissions::from_mode(OWNER_ONLY_SOCKET_MODE))
        .map_err(|err| IpcError::io("chmod_socket", err))?;
    let meta =
        fs::symlink_metadata(socket_path).map_err(|err| IpcError::io("stat_bound_socket", err))?;
    verify_socket_entry_type(socket_path, &meta)?;
    if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
        return Err(IpcError::InsecurePath {
            path: socket_path.to_path_buf(),
            reason: "bound socket identity changed during chmod".to_owned(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != OWNER_ONLY_SOCKET_MODE {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode,
            reason: "bound socket permissions must be strictly 0600".to_owned(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode,
            reason: "bound socket owner mismatch".to_owned(),
        });
    }
    Ok(SocketInode {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

/// Removes a socket file only if it is still a non-symlink socket with the exact bound inode.
pub fn remove_owned_socket(socket_path: &Path, expected: SocketInode) {
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        let ft = meta.file_type();
        if !ft.is_symlink()
            && ft.is_socket()
            && meta.dev() == expected.dev
            && meta.ino() == expected.ino
        {
            let _ = fs::remove_file(socket_path);
        }
    }
}

/// Pre-connect filesystem identity snapshot used to detect TOCTOU swaps across `connect()`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ValidatedClientSocket {
    pub(crate) owner_uid: u32,
    pub(crate) client_gid: u32,
    pub(crate) root_inode: SocketInode,
    pub(crate) run_inode: SocketInode,
    pub(crate) socket_inode: SocketInode,
}

/// Validates runtime directory and socket security before a client connects.
///
/// Missing `deployment_root`, `run` directory, or `daemon.sock` returns [`IpcError::DaemonOffline`].
/// Any symlink, non-socket, forbidden permission bit, or owner mismatch fails closed with
/// [`IpcError::InsecurePath`] or [`IpcError::InsecurePermissions`].
pub fn validate_socket_for_client(
    deployment_root: &Path,
    run_dir: &Path,
    socket_path: &Path,
) -> Result<(), IpcError> {
    validate_socket_for_client_owner(deployment_root, run_dir, socket_path).map(|_| ())
}

/// Validates deployment root, runtime directory, and socket security before a client connects
/// and returns the verified owner UID (matching the calling process's effective UID) for
/// subsequent kernel peer-credential verification ([`verify_peer_uid`]).
pub fn validate_socket_for_client_owner(
    deployment_root: &Path,
    run_dir: &Path,
    socket_path: &Path,
) -> Result<u32, IpcError> {
    validate_socket_for_client_snapshot(deployment_root, run_dir, socket_path)
        .map(|snapshot| snapshot.owner_uid)
}

pub(crate) fn validate_socket_for_client_snapshot(
    deployment_root: &Path,
    run_dir: &Path,
    socket_path: &Path,
) -> Result<ValidatedClientSocket, IpcError> {
    let root_meta = match fs::symlink_metadata(deployment_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(IpcError::daemon_offline(
                deployment_root,
                socket_path,
                "deployment root does not exist",
            ));
        }
        Err(err) => return Err(IpcError::io("stat_client_deployment_root", err)),
    };
    let root_ft = root_meta.file_type();
    if root_ft.is_symlink() {
        return Err(IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: "deployment root must not be a symlink".to_owned(),
        });
    }
    if !root_ft.is_dir() {
        return Err(IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: "deployment root path exists and is not a directory".to_owned(),
        });
    }
    let client_creds = current_process_credentials(socket_path)?;
    verify_deployment_root_metadata(deployment_root, &root_meta, client_creds)?;

    let run_meta = match fs::symlink_metadata(run_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(IpcError::daemon_offline(
                deployment_root,
                socket_path,
                "runtime directory does not exist",
            ));
        }
        Err(err) => return Err(IpcError::io("stat_client_run_dir", err)),
    };
    let run_uid = verify_run_dir_metadata(run_dir, &run_meta)?;
    if run_uid != client_creds.uid {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode: run_meta.permissions().mode() & 0o777,
            reason: "runtime directory owner does not match current client effective uid"
                .to_owned(),
        });
    }

    let sock_meta = match fs::symlink_metadata(socket_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(IpcError::daemon_offline(
                deployment_root,
                socket_path,
                "daemon socket file does not exist",
            ));
        }
        Err(err) => return Err(IpcError::io("stat_client_socket", err)),
    };
    verify_socket_entry_type(socket_path, &sock_meta)?;
    let sock_mode = sock_meta.permissions().mode() & 0o777;
    if (sock_mode & FORBIDDEN_GROUP_WORLD_MASK) != 0 || sock_mode != OWNER_ONLY_SOCKET_MODE {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: sock_mode,
            reason: "daemon socket permissions must be strictly 0600".to_owned(),
        });
    }
    if sock_meta.uid() != run_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: sock_mode,
            reason: "daemon socket owner does not match runtime directory owner".to_owned(),
        });
    }

    Ok(ValidatedClientSocket {
        owner_uid: run_uid,
        client_gid: client_creds.gid,
        root_inode: SocketInode {
            dev: root_meta.dev(),
            ino: root_meta.ino(),
        },
        run_inode: SocketInode {
            dev: run_meta.dev(),
            ino: run_meta.ino(),
        },
        socket_inode: SocketInode {
            dev: sock_meta.dev(),
            ino: sock_meta.ino(),
        },
    })
}

/// Re-stats `deployment_root`, `run_dir`, and `socket_path` post-connect without following
/// symlinks to ensure their `(dev, ino)` identities, owners, and modes did not change across
/// `UnixStream::connect` (closes pre-connect TOCTOU replacement).
pub(crate) fn verify_client_socket_unchanged(
    deployment_root: &Path,
    run_dir: &Path,
    socket_path: &Path,
    expected: &ValidatedClientSocket,
) -> Result<(), IpcError> {
    let root_meta =
        fs::symlink_metadata(deployment_root).map_err(|err| IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: format!("deployment root unavailable after connect: {}", err.kind()),
        })?;
    if root_meta.file_type().is_symlink()
        || !root_meta.file_type().is_dir()
        || root_meta.dev() != expected.root_inode.dev
        || root_meta.ino() != expected.root_inode.ino
    {
        return Err(IpcError::InsecurePath {
            path: deployment_root.to_path_buf(),
            reason: "deployment root identity changed during socket connect".to_owned(),
        });
    }
    let root_mode = root_meta.permissions().mode() & 0o777;
    if root_meta.uid() != expected.owner_uid
        || (root_mode & 0o002) != 0
        || ((root_mode & 0o020) != 0 && root_meta.gid() != expected.client_gid)
    {
        return Err(IpcError::InsecurePermissions {
            path: deployment_root.to_path_buf(),
            mode: root_mode,
            reason: "deployment root owner or permissions changed during socket connect".to_owned(),
        });
    }

    let run_meta = fs::symlink_metadata(run_dir).map_err(|err| IpcError::InsecurePath {
        path: run_dir.to_path_buf(),
        reason: format!(
            "runtime directory unavailable after connect: {}",
            err.kind()
        ),
    })?;
    let run_uid = verify_run_dir_metadata(run_dir, &run_meta)?;
    if run_meta.dev() != expected.run_inode.dev || run_meta.ino() != expected.run_inode.ino {
        return Err(IpcError::InsecurePath {
            path: run_dir.to_path_buf(),
            reason: "runtime directory identity changed during socket connect".to_owned(),
        });
    }
    if run_uid != expected.owner_uid {
        return Err(IpcError::InsecurePermissions {
            path: run_dir.to_path_buf(),
            mode: run_meta.permissions().mode() & 0o777,
            reason: "runtime directory owner changed during socket connect".to_owned(),
        });
    }

    let sock_meta = fs::symlink_metadata(socket_path).map_err(|err| IpcError::InsecurePath {
        path: socket_path.to_path_buf(),
        reason: format!("daemon socket unavailable after connect: {}", err.kind()),
    })?;
    verify_socket_entry_type(socket_path, &sock_meta)?;
    if sock_meta.dev() != expected.socket_inode.dev || sock_meta.ino() != expected.socket_inode.ino
    {
        return Err(IpcError::InsecurePath {
            path: socket_path.to_path_buf(),
            reason: "daemon socket identity changed during socket connect".to_owned(),
        });
    }
    let sock_mode = sock_meta.permissions().mode() & 0o777;
    if sock_mode != OWNER_ONLY_SOCKET_MODE || sock_meta.uid() != expected.owner_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: sock_mode,
            reason: "daemon socket owner or permissions changed during socket connect".to_owned(),
        });
    }
    Ok(())
}

/// Queries the calling process's effective UID/GID without `unsafe` via an ephemeral
/// connected `UnixStream::pair()` and kernel `peer_cred()`.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn current_process_credentials(socket_path: &Path) -> Result<PeerCredentials, IpcError> {
    let (a, _peer) = UnixStream::pair().map_err(|err| IpcError::InsecurePermissions {
        path: socket_path.to_path_buf(),
        mode: OWNER_ONLY_SOCKET_MODE,
        reason: format!(
            "failed creating local socket pair for process credential check: {}",
            err.kind()
        ),
    })?;
    let async_stream = asupersync::net::unix::stream::UnixStream::from_std(a).map_err(|err| {
        IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: OWNER_ONLY_SOCKET_MODE,
            reason: format!(
                "failed wrapping local socket pair for process credential check: {}",
                err.kind()
            ),
        }
    })?;
    let cred = async_stream
        .peer_cred()
        .map_err(|err| IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: OWNER_ONLY_SOCKET_MODE,
            reason: format!(
                "failed querying current process credentials: {}",
                err.kind()
            ),
        })?;
    if cred.uid == u32::MAX {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: OWNER_ONLY_SOCKET_MODE,
            reason: "kernel reported invalid sentinel effective uid".to_owned(),
        });
    }
    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
fn current_process_credentials(socket_path: &Path) -> Result<PeerCredentials, IpcError> {
    Err(IpcError::InsecurePermissions {
        path: socket_path.to_path_buf(),
        mode: OWNER_ONLY_SOCKET_MODE,
        reason: "kernel Unix peer credential verification is unavailable on this platform"
            .to_owned(),
    })
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
struct RestoreBlocking<'a> {
    stream: &'a UnixStream,
    armed: bool,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
impl<'a> RestoreBlocking<'a> {
    const fn new(stream: &'a UnixStream) -> Self {
        Self {
            stream,
            armed: true,
        }
    }

    fn restore_now(mut self) -> io::Result<()> {
        self.armed = false;
        self.stream.set_nonblocking(false)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
impl Drop for RestoreBlocking<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.stream.set_nonblocking(false);
        }
    }
}

/// Queries kernel peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` / `getpeereid` on
/// macOS/BSD) via safe `asupersync` wrappers and verifies that the peer's UID equals
/// `expected_uid`.
///
/// Fails closed with [`IpcError::InsecurePermissions`] (`ERR-IPC-SECURITY-VIOLATION-001`) on UID
/// mismatch, sentinel `u32::MAX` UID, wrapper error, or unsupported platforms. Always restores
/// blocking socket mode (`set_nonblocking(false)`) via an RAII drop guard because
/// `asupersync::net::unix::stream::UnixStream::from_std` toggles `O_NONBLOCK` on the shared open
/// file description.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub fn verify_peer_uid(
    stream: &UnixStream,
    socket_path: &Path,
    expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    let restore = RestoreBlocking::new(stream);
    let cloned = stream
        .try_clone()
        .map_err(|err| IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: OWNER_ONLY_SOCKET_MODE,
            reason: format!(
                "failed cloning socket for kernel peer credential check: {}",
                err.kind()
            ),
        })?;
    let async_stream =
        asupersync::net::unix::stream::UnixStream::from_std(cloned).map_err(|err| {
            IpcError::InsecurePermissions {
                path: socket_path.to_path_buf(),
                mode: OWNER_ONLY_SOCKET_MODE,
                reason: format!(
                    "failed wrapping socket for kernel peer credential check: {}",
                    err.kind()
                ),
            }
        })?;
    let cred_result = async_stream.peer_cred();
    drop(async_stream);
    let cred = cred_result.map_err(|err| IpcError::InsecurePermissions {
        path: socket_path.to_path_buf(),
        mode: OWNER_ONLY_SOCKET_MODE,
        reason: format!("failed querying kernel peer credentials: {}", err.kind()),
    })?;
    if cred.uid == u32::MAX || cred.uid != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: socket_path.to_path_buf(),
            mode: OWNER_ONLY_SOCKET_MODE,
            reason: format!(
                "peer credential uid {} does not match required owner uid {expected_uid}",
                cred.uid
            ),
        });
    }
    restore
        .restore_now()
        .map_err(|err| IpcError::io("restore_blocking_after_peer_cred", err))?;
    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

/// Fail-closed fallback on Unix targets without kernel peer-credential support.
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub fn verify_peer_uid(
    _stream: &UnixStream,
    socket_path: &Path,
    _expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    Err(IpcError::InsecurePermissions {
        path: socket_path.to_path_buf(),
        mode: OWNER_ONLY_SOCKET_MODE,
        reason: "kernel Unix peer credential verification is unavailable on this platform"
            .to_owned(),
    })
}

fn verify_socket_entry_type(socket_path: &Path, meta: &fs::Metadata) -> Result<(), IpcError> {
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(IpcError::InsecurePath {
            path: socket_path.to_path_buf(),
            reason: "daemon socket path must not be a symlink".to_owned(),
        });
    }
    if !file_type.is_socket() {
        return Err(IpcError::InsecurePath {
            path: socket_path.to_path_buf(),
            reason: "daemon socket path is not a Unix domain socket".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod peer_cred_tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::error::ERR_IPC_SECURITY_VIOLATION_001;

    fn current_process_uid() -> Result<u32, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let probe_dir =
            std::env::temp_dir().join(format!("fss-ipc-uid-probe-{}-{nanos}", std::process::id()));
        let uid = validate_or_create_run_dir(&probe_dir)?;
        let _ = fs::remove_dir(&probe_dir);
        Ok(uid)
    }

    #[test]
    fn verify_peer_uid_accepts_same_process_uid_and_restores_blocking_io()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected_uid = current_process_uid()?;
        let (mut a, mut b) = UnixStream::pair()?;
        let sock_path = Path::new("/tmp/daemon.sock");

        let creds = verify_peer_uid(&a, sock_path, expected_uid)?;
        assert_eq!(creds.uid, expected_uid);
        #[cfg(target_os = "linux")]
        assert_eq!(creds.pid, Some(i32::try_from(std::process::id())?));

        // Blocking writes/reads must keep working cleanly after peer_cred inspection.
        b.write_all(b"ping")?;
        let mut buf = [0_u8; 4];
        a.read_exact(&mut buf)?;
        assert_eq!(&buf, b"ping");
        Ok(())
    }

    #[test]
    fn verify_peer_uid_rejects_mismatched_uid_with_security_violation()
    -> Result<(), Box<dyn std::error::Error>> {
        let actual_uid = current_process_uid()?;
        let wrong_uid = actual_uid.wrapping_add(1);
        let (a, _b) = UnixStream::pair()?;
        let sock_path = Path::new("/tmp/daemon.sock");

        let result = verify_peer_uid(&a, sock_path, wrong_uid);
        assert!(matches!(result, Err(IpcError::InsecurePermissions { .. })));
        if let Err(err) = result {
            assert_eq!(err.error_id(), ERR_IPC_SECURITY_VIOLATION_001);
        }

        // Sentinel u32::MAX must also fail closed with ERR_IPC_SECURITY_VIOLATION_001.
        let sentinel = verify_peer_uid(&a, sock_path, u32::MAX);
        assert!(matches!(
            sentinel,
            Err(IpcError::InsecurePermissions { .. })
        ));
        if let Err(err) = sentinel {
            assert_eq!(err.error_id(), ERR_IPC_SECURITY_VIOLATION_001);
        }
        Ok(())
    }

    #[test]
    fn client_socket_snapshot_checks_euid_root_and_post_connect_inode()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        // Use `/tmp` directly because remote test harnesses may set a long `TMPDIR`
        // that pushes the Unix socket path past `SUN_LEN` (108 bytes on Linux).
        let base =
            std::path::PathBuf::from(format!("/tmp/fi-{}-{:x}", std::process::id(), nanos as u64));
        let root = base.join("d");
        let run_dir = default_run_dir(&root);
        let sock_path = default_socket_path(&root);
        fs::create_dir_all(&root)?;
        fs::set_permissions(&root, Permissions::from_mode(0o755))?;
        let _owner = validate_or_create_run_dir(&run_dir)?;
        let listener1 = UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;

        let self_creds = current_process_credentials(&sock_path)?;
        let snapshot = validate_socket_for_client_snapshot(&root, &run_dir, &sock_path)?;
        assert_eq!(snapshot.owner_uid, self_creds.uid);
        verify_client_socket_unchanged(&root, &run_dir, &sock_path, &snapshot)?;

        // World-writable deployment_root must be rejected.
        fs::set_permissions(&root, Permissions::from_mode(0o777))?;
        let world_err = validate_socket_for_client_snapshot(&root, &run_dir, &sock_path);
        assert!(matches!(
            world_err,
            Err(IpcError::InsecurePermissions { mode: 0o777, .. })
        ));
        fs::set_permissions(&root, Permissions::from_mode(0o755))?;

        // Symlink deployment_root must be rejected.
        let root_link = base.join("dep-link");
        symlink(&root, &root_link)?;
        let sym_err = validate_socket_for_client_snapshot(
            &root_link,
            &default_run_dir(&root_link),
            &default_socket_path(&root_link),
        );
        assert!(matches!(sym_err, Err(IpcError::InsecurePath { .. })));

        // Swapping daemon.sock to a new socket inode must fail post-connect re-stat.
        // Keep the old inode allocated at a sibling path so tmpfs/ext4 cannot reuse its inode number.
        let archived_sock = base.join("old.sock");
        fs::rename(&sock_path, &archived_sock)?;
        let _listener2 = UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;
        let swapped_err = verify_client_socket_unchanged(&root, &run_dir, &sock_path, &snapshot);
        assert!(matches!(swapped_err, Err(IpcError::InsecurePath { .. })));
        drop(listener1);

        // Swapping run_dir to a fresh directory inode must also fail post-connect re-stat.
        let run_dir_alt = base.join("dep-run-alt");
        let _ = validate_or_create_run_dir(&run_dir_alt)?;
        let err = verify_client_socket_unchanged(&root, &run_dir_alt, &sock_path, &snapshot);
        assert!(matches!(err, Err(IpcError::InsecurePath { .. })));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn world_writable_root_without_run_dir_fails_with_insecure_permissions_not_offline()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::path::PathBuf::from(format!(
            "/tmp/fi-perm-{}-{:x}",
            std::process::id(),
            nanos as u64
        ));
        let root = base.join("dep");
        let run_dir = default_run_dir(&root);
        let sock_path = default_socket_path(&root);
        fs::create_dir_all(&root)?;
        fs::set_permissions(&root, Permissions::from_mode(0o777))?;

        // `run/` does NOT exist yet; client validation MUST report InsecurePermissions (not DaemonOffline).
        let client_err = validate_socket_for_client_snapshot(&root, &run_dir, &sock_path);
        assert!(matches!(
            client_err,
            Err(IpcError::InsecurePermissions { mode: 0o777, .. })
        ));

        // Server bind prep must likewise reject `0o777` deployment_root without creating `run/`.
        let bind_err = prepare_socket_for_bind(&run_dir, &sock_path, Duration::from_millis(50));
        assert!(matches!(
            bind_err,
            Err(IpcError::InsecurePermissions { mode: 0o777, .. })
        ));
        assert!(fs::symlink_metadata(&run_dir).is_err());

        // Symlink deployment_root refused on bind prep.
        fs::set_permissions(&root, Permissions::from_mode(0o755))?;
        let root_link = base.join("dep-sym");
        symlink(&root, &root_link)?;
        let sym_bind_err = prepare_socket_for_bind(
            &default_run_dir(&root_link),
            &default_socket_path(&root_link),
            Duration::from_millis(50),
        );
        assert!(matches!(sym_bind_err, Err(IpcError::InsecurePath { .. })));

        // harden_bound_socket refuses symlinks without modifying target permissions.
        let target = base.join("target.txt");
        fs::write(&target, b"keep-mode")?;
        fs::set_permissions(&target, Permissions::from_mode(0o644))?;
        let sock_link = base.join("sock-link");
        symlink(&target, &sock_link)?;
        let self_uid = current_process_credentials(&sock_link)?.uid;
        assert!(matches!(
            harden_bound_socket(&sock_link, self_uid),
            Err(IpcError::InsecurePath { .. })
        ));
        assert_eq!(
            fs::symlink_metadata(&target)?.permissions().mode() & 0o777,
            0o644
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
