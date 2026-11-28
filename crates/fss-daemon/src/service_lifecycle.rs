#![forbid(unsafe_code)]
//! Cross-platform service and daemon lifecycle controller (`DOC-019`, bead `fss-x4a.5.19`).
//!
//! Semantic plane: `"authority"`.
//!
//! Wires [`crate::supervisor::DaemonSupervisor`] directly to explicit authority
//! (`AuthorityCx` + `RegionTree`), fail-closed cryptographic audit (`AppendOnlyAuditLog`),
//! redaction (`PrivacyRedactionGate`), cross-platform service descriptors (`launchd` plist
//! on macOS, `systemd` unit on Linux, and supervised foreground mode), service-user and
//! filesystem permission enforcement, bounded log + audit epoch rotation, crash recovery
//! from unclean termination, versioned service spec migration/rollback, and verified
//! region-aware bounded drain with zero orphan tasks or leaked obligations.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError, IdempotencyKey,
    KnowledgeState, ProvenanceClass, RecoveryClass, RegionTree, ResourcePressure, RuntimeGrant,
    TimestampNs, validate_id,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::grant::GrantError;
use fss_runtime::observability::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest, AuditChainReceipt,
    AuditConsequence, AuditSinkFault, CorrelationContext, GenerationKind, ObservabilityError,
    OperationOutcomeClass, PrivacyClassification, PrivacyRedactionGate, RetentionClass,
    SealedAuditEpoch,
};

use crate::control::DAEMON_RUNTIME_META_FILENAME;
use crate::error::DaemonError;
use crate::supervisor::{DaemonShutdownReport, DaemonStartConfig, DaemonSupervisor, TickReport};
use crate::telemetry::DaemonTelemetrySnapshot;

// Internal computation tags (non-`fss.*.v1`).
const SERVICE_WIRE_MAGIC: &[u8; 8] = b"FSSSVC01";
const SERVICE_WIRE_VERSION: u32 = 1;
const SERVICE_SPEC_TAG: &str = "fss-internal-daemon-service-spec-v1";
const SERVICE_STATE_TAG: &str = "fss-internal-daemon-service-state-v1";
const SERVICE_RECEIPT_TAG: &str = "fss-internal-daemon-service-receipt-v1";
const LOG_ROTATION_TAG: &str = "fss-internal-daemon-log-rotation-v1";

/// Minimum allowed daemon memory limit (64 MiB).
pub const MIN_SERVICE_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum allowed daemon memory limit (64 GiB).
pub const MAX_SERVICE_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Minimum allowed open file descriptor limit.
pub const MIN_SERVICE_OPEN_FILES: u32 = 256;
/// Maximum allowed open file descriptor limit.
pub const MAX_SERVICE_OPEN_FILES: u32 = 1_048_576;
/// Minimum allowed bounded shutdown drain timeout (100 ms).
pub const MIN_DRAIN_TIMEOUT_MS: u64 = 100;
/// Maximum allowed bounded shutdown drain timeout (120 seconds).
pub const MAX_DRAIN_TIMEOUT_MS: u64 = 120_000;
/// Minimum rotated log file byte threshold (4 KiB).
pub const MIN_LOG_FILE_BYTES: u64 = 4 * 1024;
/// Maximum rotated log file byte threshold (512 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum retained rotated operational log files.
pub const MAX_ROTATED_LOG_FILES: u32 = 64;
/// Maximum serialized service state snapshot wire bytes.
pub const MAX_SERVICE_WIRE_BYTES: usize = 512 * 1024;
/// Maximum retained idempotency receipts per [`ServiceLifecycleManager`].
pub const MAX_RETAINED_SERVICE_IDEMPOTENCY: usize = 1024;
/// Maximum retained seen service generations in [`ServiceStateSnapshot`].
pub const MAX_SEEN_SERVICE_GENERATIONS: usize = 256;

/// Stable machine-readable `ERR-*` error IDs for service/daemon lifecycle control.
pub const ERR_SVC_INVALID_SPEC_001: &str = "ERR-SVC-INVALID-SPEC-001";
/// Stale, replayed, or `"latest"` service or config generation.
pub const ERR_SVC_STALE_GENERATION_001: &str = "ERR-SVC-STALE-GENERATION-001";
/// Privileged root execution or insecure directory/file permissions rejected.
pub const ERR_SVC_PERMISSION_VIOLATION_001: &str = "ERR-SVC-PERMISSION-VIOLATION-001";
/// Invalid lifecycle state transition (e.g., uninstall while running or double start).
pub const ERR_SVC_INVALID_STATE_001: &str = "ERR-SVC-INVALID-STATE-001";
/// Shutdown drain exceeded bound or left non-zero orphan tasks/obligations.
pub const ERR_SVC_ORPHAN_OR_DRAIN_BOUND_001: &str = "ERR-SVC-ORPHAN-OR-DRAIN-BOUND-001";
/// Secret material detected in service descriptor or rotated logs.
pub const ERR_SVC_SECRET_LEAK_BLOCKED_001: &str = "ERR-SVC-SECRET-LEAK-BLOCKED-001";
/// Missing required [`RuntimeGrant`] or unbound `AuthorityCx`.
pub const ERR_SVC_UNAUTHORIZED_001: &str = "ERR-SVC-UNAUTHORIZED-001";
/// Non-essential lifecycle action shed under `ResourcePressure::Critical`.
pub const ERR_SVC_PRESSURE_SHED_001: &str = "ERR-SVC-PRESSURE-SHED-001";
/// Action refused because runtime region cancellation was requested.
pub const ERR_SVC_CANCELLED_001: &str = "ERR-SVC-CANCELLED-001";
/// Consequential lifecycle transition refused fail-closed on audit failure.
pub const ERR_SVC_AUDIT_FAIL_CLOSED_001: &str = "ERR-SVC-AUDIT-FAIL-CLOSED-001";
/// Idempotency key reused with conflicting service lifecycle semantics.
pub const ERR_SVC_IDEMPOTENCY_CONFLICT_001: &str = "ERR-SVC-IDEMPOTENCY-CONFLICT-001";
/// Persisted service state snapshot tampered or corrupt on crash recovery.
pub const ERR_SVC_STATE_TAMPERED_001: &str = "ERR-SVC-STATE-TAMPERED-001";

/// Supported host service supervision platforms (`DOC-019`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ServicePlatform {
    /// macOS `launchd` LaunchDaemon / LaunchAgent plist supervision.
    MacOsLaunchd,
    /// Linux `systemd` hardened service unit supervision.
    LinuxSystemd,
    /// Supervised foreground execution mode (container/direct operator shell).
    SupervisedForeground,
}

impl ServicePlatform {
    /// All supported platforms in deterministic order.
    pub const ALL: [Self; 3] = [
        Self::MacOsLaunchd,
        Self::LinuxSystemd,
        Self::SupervisedForeground,
    ];

    /// Canonical stable string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOsLaunchd => "macos-launchd",
            Self::LinuxSystemd => "linux-systemd",
            Self::SupervisedForeground => "supervised-foreground",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MacOsLaunchd => 1,
            Self::LinuxSystemd => 2,
            Self::SupervisedForeground => 3,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::MacOsLaunchd),
            2 => Ok(Self::LinuxSystemd),
            3 => Ok(Self::SupervisedForeground),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl fmt::Display for ServicePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Least-privilege non-root service account policy (`DOC-019`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceUserPolicy {
    /// Dedicated non-root POSIX username (e.g., `"_fss"` or `"fss-daemon"`).
    pub username: String,
    /// Dedicated non-root POSIX group name.
    pub groupname: String,
    /// Explicit non-zero UID (`>= 1`).
    pub uid: u32,
    /// Explicit non-zero GID (`>= 1`).
    pub gid: u32,
    /// File creation umask (must mask world rwx: `(umask & 0o007) == 0o007`).
    pub umask: u16,
}

impl ServiceUserPolicy {
    /// Validates least-privilege non-root account and strict umask invariants.
    pub fn validate(&self) -> Result<(), ServiceLifecycleError> {
        if self.uid == 0 || self.gid == 0 {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: "service user policy prohibits root UID 0 or GID 0".to_string(),
            });
        }
        let u = self.username.to_ascii_lowercase();
        let g = self.groupname.to_ascii_lowercase();
        if u.is_empty()
            || g.is_empty()
            || u == "root"
            || g == "root"
            || g == "wheel"
            || g == "sudo"
            || g == "admin"
        {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: format!(
                    "privileged service user/group '{}:{}' prohibited",
                    self.username, self.groupname
                ),
            });
        }
        if !is_safe_posix_ident(&self.username) || !is_safe_posix_ident(&self.groupname) {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: "service username/groupname contains invalid characters".to_string(),
            });
        }
        if self.umask > 0o777 || (self.umask & 0o007) != 0o007 {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: format!(
                    "service umask 0o{:04o} must be in 0o007..=0o777 and clear all world permission bits",
                    self.umask
                ),
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.username);
        enc.text(&self.groupname);
        enc.u64(u64::from(self.uid));
        enc.u64(u64::from(self.gid));
        enc.u64(u64::from(self.umask));
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ServiceLifecycleError> {
        let username = dec.text()?.to_string();
        let groupname = dec.text()?.to_string();
        let uid = u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
            detail: "uid out of u32 range".to_string(),
        })?;
        let gid = u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
            detail: "gid out of u32 range".to_string(),
        })?;
        let umask =
            u16::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "umask out of u16 range".to_string(),
            })?;
        Ok(Self {
            username,
            groupname,
            uid,
            gid,
            umask,
        })
    }
}

/// Sensitivity class of a daemon filesystem path for permission auditing.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PathPermissionClass {
    /// Vault passphrase / secret file: MUST be `0o600` (no group/world bits, not executable).
    SecretFile,
    /// State, vault, or config directory: MUST be `0o700` (owner-only).
    PrivateStateDir,
    /// Runtime IPC socket directory: MUST be `0o750` or stricter (no world access, no group write).
    RuntimeIpcDir,
    /// Operational log directory: MUST be `0o750` or stricter (no world access).
    LogDir,
}

impl PathPermissionClass {
    const fn tag(self) -> u8 {
        match self {
            Self::SecretFile => 1,
            Self::PrivateStateDir => 2,
            Self::RuntimeIpcDir => 3,
            Self::LogDir => 4,
        }
    }
}

/// Auditable filesystem permission observation for one daemon path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathPermissionEntry {
    /// Target path label (non-secret).
    pub path: String,
    /// Required permission class.
    pub class: PathPermissionClass,
    /// Observed POSIX mode bits (`0..=0o7777`; special bits `0o7000` are prohibited).
    pub observed_mode: u32,
    /// Observed owner UID.
    pub owner_uid: u32,
}

/// Validates every declared daemon path against least-privilege service-user ownership and POSIX mode rules.
pub fn audit_service_permissions(
    user_policy: &ServiceUserPolicy,
    entries: &[PathPermissionEntry],
) -> Result<(), ServiceLifecycleError> {
    user_policy.validate()?;
    for entry in entries {
        if entry.path.is_empty() || entry.path.contains("..") || entry.path.contains('\0') {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: format!("invalid daemon path '{}'", entry.path),
            });
        }
        if entry.owner_uid != user_policy.uid {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: format!(
                    "path '{}' owned by uid {} instead of service uid {}",
                    entry.path, entry.owner_uid, user_policy.uid
                ),
            });
        }
        if (entry.observed_mode & !0o7777) != 0 || (entry.observed_mode & 0o7000) != 0 {
            return Err(ServiceLifecycleError::PermissionViolation {
                detail: format!(
                    "path '{}' mode 0o{:04o} prohibits setuid/setgid/sticky or non-permission bits",
                    entry.path, entry.observed_mode
                ),
            });
        }
        let mode = entry.observed_mode & 0o777;
        match entry.class {
            PathPermissionClass::SecretFile => {
                if mode != 0o600 {
                    return Err(ServiceLifecycleError::PermissionViolation {
                        detail: format!(
                            "secret file '{}' mode 0o{:03o} must be exactly 0o600",
                            entry.path, mode
                        ),
                    });
                }
            }
            PathPermissionClass::PrivateStateDir => {
                if (mode & 0o077) != 0 || (mode & 0o700) != 0o700 {
                    return Err(ServiceLifecycleError::PermissionViolation {
                        detail: format!(
                            "private state dir '{}' mode 0o{:03o} must be owner-only 0o700",
                            entry.path, mode
                        ),
                    });
                }
            }
            PathPermissionClass::RuntimeIpcDir | PathPermissionClass::LogDir => {
                if (mode & 0o027) != 0 || (mode & 0o700) != 0o700 {
                    return Err(ServiceLifecycleError::PermissionViolation {
                        detail: format!(
                            "runtime/log dir '{}' mode 0o{:03o} prohibits group-write and world bits (require <= 0o750)",
                            entry.path, mode
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Finite OS and supervision resource bounds enforced by platform descriptors and daemon shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceResourceLimits {
    /// Hard resident memory ceiling in bytes (`64 MiB..=64 GiB`).
    pub max_memory_bytes: u64,
    /// Open file descriptor soft/hard ceiling (`256..=1_048_576`).
    pub max_open_files: u32,
    /// CPU quota percentage (`10..=1600`, where 100 = 1 full core).
    pub max_cpu_percent: u32,
    /// Maximum allowed graceful region-drain timeout in milliseconds (`100..=120_000`).
    pub bounded_drain_timeout_ms: u64,
    /// Maximum operational log file bytes before rotation (`4 KiB..=512 MiB`).
    pub max_log_bytes_per_file: u64,
    /// Maximum rotated operational log files retained (`1..=64`).
    pub max_rotated_log_files: u32,
}

impl ServiceResourceLimits {
    /// Validates every finite resource bound.
    pub fn validate(&self) -> Result<(), ServiceLifecycleError> {
        if !(MIN_SERVICE_MEMORY_BYTES..=MAX_SERVICE_MEMORY_BYTES).contains(&self.max_memory_bytes) {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "max_memory_bytes {} outside allowed range",
                    self.max_memory_bytes
                ),
            });
        }
        if !(MIN_SERVICE_OPEN_FILES..=MAX_SERVICE_OPEN_FILES).contains(&self.max_open_files) {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "max_open_files {} outside allowed range",
                    self.max_open_files
                ),
            });
        }
        if !(10..=1600).contains(&self.max_cpu_percent) {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "max_cpu_percent {} outside allowed 10..=1600",
                    self.max_cpu_percent
                ),
            });
        }
        if !(MIN_DRAIN_TIMEOUT_MS..=MAX_DRAIN_TIMEOUT_MS).contains(&self.bounded_drain_timeout_ms) {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "bounded_drain_timeout_ms {} outside allowed {MIN_DRAIN_TIMEOUT_MS}..={MAX_DRAIN_TIMEOUT_MS}",
                    self.bounded_drain_timeout_ms
                ),
            });
        }
        if !(MIN_LOG_FILE_BYTES..=MAX_LOG_FILE_BYTES).contains(&self.max_log_bytes_per_file) {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "max_log_bytes_per_file {} outside allowed range",
                    self.max_log_bytes_per_file
                ),
            });
        }
        if self.max_rotated_log_files == 0 || self.max_rotated_log_files > MAX_ROTATED_LOG_FILES {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "max_rotated_log_files {} outside allowed 1..={MAX_ROTATED_LOG_FILES}",
                    self.max_rotated_log_files
                ),
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.max_memory_bytes);
        enc.u64(u64::from(self.max_open_files));
        enc.u64(u64::from(self.max_cpu_percent));
        enc.u64(self.bounded_drain_timeout_ms);
        enc.u64(self.max_log_bytes_per_file);
        enc.u64(u64::from(self.max_rotated_log_files));
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ServiceLifecycleError> {
        let max_memory_bytes = dec.u64()?;
        let max_open_files =
            u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "max_open_files overflow".to_string(),
            })?;
        let max_cpu_percent =
            u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "max_cpu_percent overflow".to_string(),
            })?;
        let bounded_drain_timeout_ms = dec.u64()?;
        let max_log_bytes_per_file = dec.u64()?;
        let max_rotated_log_files =
            u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "max_rotated_log_files overflow".to_string(),
            })?;
        Ok(Self {
            max_memory_bytes,
            max_open_files,
            max_cpu_percent,
            bounded_drain_timeout_ms,
            max_log_bytes_per_file,
            max_rotated_log_files,
        })
    }
}

/// Immutable, versioned host service specification (`DOC-019`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpec {
    /// Stable service label (e.g., `"org.franken.fss.daemon"`).
    pub service_label: String,
    /// Site identifier supervised by this daemon.
    pub site_id: String,
    /// Target supervision platform (`MacOsLaunchd`, `LinuxSystemd`, `SupervisedForeground`).
    pub platform: ServicePlatform,
    /// Pinned immutable service generation ID (never `"latest"`).
    pub service_generation: String,
    /// Pinned immutable deployment config generation ID (never `"latest"`).
    pub config_generation: String,
    /// Normalized absolute binary path (e.g., `"/usr/local/bin/fss-daemon"`).
    pub binary_path: String,
    /// Normalized absolute site manifest path (non-secret).
    pub manifest_path: String,
    /// Normalized absolute deployment state root directory.
    pub state_dir: String,
    /// Normalized absolute operational log directory.
    pub log_dir: String,
    /// Least-privilege non-root service account policy.
    pub user_policy: ServiceUserPolicy,
    /// Finite OS and shutdown drain limits.
    pub limits: ServiceResourceLimits,
}

impl ServiceSpec {
    /// Validates every generation, path, user-permission, resource-limit, and secret-free invariant.
    pub fn validate(&self, gate: &PrivacyRedactionGate) -> Result<(), ServiceLifecycleError> {
        validate_id(&self.service_label).map_err(|e| ServiceLifecycleError::InvalidSpec {
            detail: format!("invalid service_label: {e}"),
        })?;
        if self.service_label.starts_with('.')
            || self.service_label.contains("..")
            || !self.service_label.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "service_label '{}' must be a safe unit label ([a-z0-9._-], no leading '.' or '..')",
                    self.service_label
                ),
            });
        }
        validate_id(&self.site_id).map_err(|e| ServiceLifecycleError::InvalidSpec {
            detail: format!("invalid site_id: {e}"),
        })?;
        validate_generation(&self.service_generation).map_err(|e| {
            ServiceLifecycleError::StaleGeneration {
                expected: "immutable_service_generation".to_string(),
                observed: format!("{} ({e})", self.service_generation),
            }
        })?;
        validate_generation(&self.config_generation).map_err(|e| {
            ServiceLifecycleError::StaleGeneration {
                expected: "immutable_config_generation".to_string(),
                observed: format!("{} ({e})", self.config_generation),
            }
        })?;
        for (label, path) in [
            ("binary_path", &self.binary_path),
            ("manifest_path", &self.manifest_path),
            ("state_dir", &self.state_dir),
            ("log_dir", &self.log_dir),
        ] {
            validate_normalized_abs_path(label, path)?;
            gate.assert_surface_clean(label, path.as_bytes())
                .map_err(|e| ServiceLifecycleError::SecretLeakBlocked {
                    detail: e.to_string(),
                })?;
        }
        self.user_policy.validate()?;
        self.limits.validate()?;
        Ok(())
    }

    /// Computes canonical SHA-256 commitment digest of this [`ServiceSpec`].
    #[must_use]
    pub fn spec_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(SERVICE_SPEC_TAG);
        enc.text(&self.service_label);
        enc.text(&self.site_id);
        enc.tag(self.platform.tag());
        enc.text(&self.service_generation);
        enc.text(&self.config_generation);
        enc.text(&self.binary_path);
        enc.text(&self.manifest_path);
        enc.text(&self.state_dir);
        enc.text(&self.log_dir);
        self.user_policy.encode_canonical(enc);
        self.limits.encode_canonical(enc);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ServiceLifecycleError> {
        let tag = dec.text()?;
        if tag != SERVICE_SPEC_TAG {
            return Err(ServiceLifecycleError::StateTampered {
                detail: "invalid ServiceSpec canonical tag".to_string(),
            });
        }
        let service_label = dec.text()?.to_string();
        let site_id = dec.text()?.to_string();
        let platform = ServicePlatform::from_tag(dec.tag()?)?;
        let service_generation = dec.text()?.to_string();
        let config_generation = dec.text()?.to_string();
        let binary_path = dec.text()?.to_string();
        let manifest_path = dec.text()?.to_string();
        let state_dir = dec.text()?.to_string();
        let log_dir = dec.text()?.to_string();
        let user_policy = ServiceUserPolicy::decode_canonical(dec)?;
        let limits = ServiceResourceLimits::decode_canonical(dec)?;
        Ok(Self {
            service_label,
            site_id,
            platform,
            service_generation,
            config_generation,
            binary_path,
            manifest_path,
            state_dir,
            log_dir,
            user_policy,
            limits,
        })
    }
}

/// Rendered platform-specific service descriptor (macOS `launchd` plist, Linux `systemd` unit,
/// or supervised foreground spec) guaranteed free of secrets/canaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenderedServiceDescriptor {
    /// Target host platform.
    pub platform: ServicePlatform,
    /// Suggested canonical filename (e.g., `org.franken.fss.daemon.plist` or `.service`).
    pub filename: String,
    /// Rendered descriptor body (verified secret-free via [`PrivacyRedactionGate`]).
    pub content: String,
    /// Deterministic SHA-256 commitment digest of `content`.
    pub content_digest: ContentDigest,
}

/// Generates a deterministic, hardened, secret-free host service descriptor for `spec.platform`.
pub fn render_platform_service_descriptor(
    spec: &ServiceSpec,
    gate: &PrivacyRedactionGate,
) -> Result<RenderedServiceDescriptor, ServiceLifecycleError> {
    spec.validate(gate)?;
    let stop_timeout_secs = spec.limits.bounded_drain_timeout_ms.div_ceil(1000).max(1);
    let stdout_log = format!("{}/fss-daemon.stdout.log", spec.log_dir);
    let stderr_log = format!("{}/fss-daemon.stderr.log", spec.log_dir);

    let (filename, content) = match spec.platform {
        ServicePlatform::MacOsLaunchd => {
            let body = format!(
                concat!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                    "<plist version=\"1.0\">\n",
                    "<dict>\n",
                    "  <key>Label</key><string>{label}</string>\n",
                    "  <key>UserName</key><string>{user}</string>\n",
                    "  <key>GroupName</key><string>{group}</string>\n",
                    "  <key>Umask</key><integer>{umask}</integer>\n",
                    "  <key>ProgramArguments</key>\n",
                    "  <array>\n",
                    "    <string>{bin}</string>\n",
                    "    <string>--manifest</string>\n",
                    "    <string>{manifest}</string>\n",
                    "    <string>--root</string>\n",
                    "    <string>{state_dir}</string>\n",
                    "    <string>--foreground</string>\n",
                    "  </array>\n",
                    "  <key>RunAtLoad</key><true/>\n",
                    "  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n",
                    "  <key>ExitTimeOut</key><integer>{stop_secs}</integer>\n",
                    "  <key>SoftResourceLimits</key>\n",
                    "  <dict>\n",
                    "    <key>NumberOfFiles</key><integer>{nofile}</integer>\n",
                    "    <key>ResidentSetSize</key><integer>{mem}</integer>\n",
                    "  </dict>\n",
                    "  <key>StandardOutPath</key><string>{stdout_log}</string>\n",
                    "  <key>StandardErrorPath</key><string>{stderr_log}</string>\n",
                    "</dict>\n",
                    "</plist>\n"
                ),
                label = xml_escape(&spec.service_label),
                user = xml_escape(&spec.user_policy.username),
                group = xml_escape(&spec.user_policy.groupname),
                umask = spec.user_policy.umask,
                bin = xml_escape(&spec.binary_path),
                manifest = xml_escape(&spec.manifest_path),
                state_dir = xml_escape(&spec.state_dir),
                stop_secs = stop_timeout_secs,
                nofile = spec.limits.max_open_files,
                mem = spec.limits.max_memory_bytes,
                stdout_log = xml_escape(&stdout_log),
                stderr_log = xml_escape(&stderr_log),
            );
            (format!("{}.plist", spec.service_label), body)
        }
        ServicePlatform::LinuxSystemd => {
            let body = format!(
                concat!(
                    "[Unit]\n",
                    "Description=Franken Surveillance System Supervised Daemon ({site})\n",
                    "After=network-online.target\n",
                    "Wants=network-online.target\n\n",
                    "[Service]\n",
                    "Type=simple\n",
                    "User={user}\n",
                    "Group={group}\n",
                    "UMask={umask:04o}\n",
                    "ExecStart={bin} --manifest {manifest} --root {state_dir} --foreground\n",
                    "Restart=on-failure\n",
                    "RestartSec=2s\n",
                    "TimeoutStopSec={stop_secs}s\n",
                    "KillMode=control-group\n",
                    "MemoryMax={mem}\n",
                    "CPUQuota={cpu}%\n",
                    "LimitNOFILE={nofile}\n",
                    "NoNewPrivileges=yes\n",
                    "ProtectSystem=strict\n",
                    "ProtectHome=yes\n",
                    "PrivateTmp=yes\n",
                    "ReadWritePaths={state_dir} {log_dir}\n\n",
                    "[Install]\n",
                    "WantedBy=multi-user.target\n"
                ),
                site = spec.site_id,
                user = spec.user_policy.username,
                group = spec.user_policy.groupname,
                umask = spec.user_policy.umask,
                bin = spec.binary_path,
                manifest = spec.manifest_path,
                state_dir = spec.state_dir,
                log_dir = spec.log_dir,
                stop_secs = stop_timeout_secs,
                mem = spec.limits.max_memory_bytes,
                cpu = spec.limits.max_cpu_percent,
                nofile = spec.limits.max_open_files,
            );
            (format!("{}.service", spec.service_label), body)
        }
        ServicePlatform::SupervisedForeground => {
            let body = format!(
                concat!(
                    "mode=supervised-foreground\n",
                    "service_label={label}\n",
                    "site_id={site}\n",
                    "service_generation={svc_gen}\n",
                    "config_generation={cfg_gen}\n",
                    "user={user}:{group}\n",
                    "exec={bin} --manifest {manifest} --root {state_dir} --foreground\n",
                    "bounded_drain_timeout_ms={drain_ms}\n",
                    "max_memory_bytes={mem}\n",
                    "max_open_files={nofile}\n"
                ),
                label = spec.service_label,
                site = spec.site_id,
                svc_gen = spec.service_generation,
                cfg_gen = spec.config_generation,
                user = spec.user_policy.username,
                group = spec.user_policy.groupname,
                bin = spec.binary_path,
                manifest = spec.manifest_path,
                state_dir = spec.state_dir,
                drain_ms = spec.limits.bounded_drain_timeout_ms,
                mem = spec.limits.max_memory_bytes,
                nofile = spec.limits.max_open_files,
            );
            (format!("{}.foreground.conf", spec.service_label), body)
        }
    };

    gate.assert_surface_clean("rendered_service_descriptor", content.as_bytes())
        .map_err(|e| ServiceLifecycleError::SecretLeakBlocked {
            detail: e.to_string(),
        })?;
    let content_digest = ContentDigest::sha256(content.as_bytes());
    Ok(RenderedServiceDescriptor {
        platform: spec.platform,
        filename,
        content,
        content_digest,
    })
}

/// Finite host service lifecycle state.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ServiceLifecycleState {
    /// Not yet installed on this host.
    NotInstalled,
    /// Installed and cleanly stopped (zero active tasks/obligations).
    InstalledStopped,
    /// Live supervised [`DaemonSupervisor`] running.
    Running,
    /// Unclean crash detected on startup/recovery; requires `recover_from_crash`.
    CrashedNeedsRecovery,
}

impl ServiceLifecycleState {
    /// Canonical stable string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::InstalledStopped => "installed_stopped",
            Self::Running => "running",
            Self::CrashedNeedsRecovery => "crashed_needs_recovery",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NotInstalled => 1,
            Self::InstalledStopped => 2,
            Self::Running => 3,
            Self::CrashedNeedsRecovery => 4,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::NotInstalled),
            2 => Ok(Self::InstalledStopped),
            3 => Ok(Self::Running),
            4 => Ok(Self::CrashedNeedsRecovery),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Canonical, self-verifying durable service state snapshot for crash/restart recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceStateSnapshot {
    /// Active pinned service specification.
    pub spec: ServiceSpec,
    /// Durable lifecycle state recorded at last clean transition.
    pub state: ServiceLifecycleState,
    /// Last recorded PID when running (used for stale-PID crash detection).
    pub last_pid: Option<u32>,
    /// Total completed clean start cycles.
    pub start_count: u64,
    /// Total completed bounded log rotations.
    pub log_rotation_count: u64,
    /// Total completed crash recoveries.
    pub crash_recovery_count: u64,
    /// Last verified shutdown receipt digest (if cleanly stopped).
    pub last_shutdown_receipt_digest: Option<ContentDigest>,
    /// Bounded history of previously activated immutable service generations (prevents stale replay across restarts).
    pub seen_service_generations: BTreeSet<String>,
    /// Last transition timestamp.
    pub updated_at: TimestampNs,
    /// Canonical SHA-256 commitment digest across all snapshot fields.
    pub snapshot_digest: ContentDigest,
}

impl ServiceStateSnapshot {
    #[allow(clippy::too_many_arguments)]
    fn build(
        spec: ServiceSpec,
        state: ServiceLifecycleState,
        last_pid: Option<u32>,
        start_count: u64,
        log_rotation_count: u64,
        crash_recovery_count: u64,
        last_shutdown_receipt_digest: Option<ContentDigest>,
        seen_service_generations: BTreeSet<String>,
        updated_at: TimestampNs,
    ) -> Self {
        let snapshot_digest = compute_state_snapshot_digest(
            &spec,
            state,
            last_pid,
            start_count,
            log_rotation_count,
            crash_recovery_count,
            last_shutdown_receipt_digest,
            &seen_service_generations,
            updated_at,
        );
        Self {
            spec,
            state,
            last_pid,
            start_count,
            log_rotation_count,
            crash_recovery_count,
            last_shutdown_receipt_digest,
            seen_service_generations,
            updated_at,
            snapshot_digest,
        }
    }

    /// Encodes into self-verifying canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ServiceLifecycleError> {
        if self.seen_service_generations.len() > MAX_SEEN_SERVICE_GENERATIONS {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "seen_service_generations exceeds MAX_SEEN_SERVICE_GENERATIONS".to_string(),
            });
        }
        let mut enc = CanonicalEncoder::new();
        enc.bytes(SERVICE_WIRE_MAGIC);
        enc.u64(u64::from(SERVICE_WIRE_VERSION));
        self.spec.encode_canonical(&mut enc);
        enc.tag(self.state.tag());
        match self.last_pid {
            Some(pid) => {
                enc.bool(true);
                enc.u64(u64::from(pid));
            }
            None => enc.bool(false),
        }
        enc.u64(self.start_count);
        enc.u64(self.log_rotation_count);
        enc.u64(self.crash_recovery_count);
        match self.last_shutdown_receipt_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.u64(self.seen_service_generations.len() as u64);
        for generation in &self.seen_service_generations {
            enc.text(generation);
        }
        enc.i128(self.updated_at.0);
        enc.digest(self.snapshot_digest);
        let bytes = enc
            .finish_checked()
            .map_err(|e| ServiceLifecycleError::InvalidSpec {
                detail: e.to_string(),
            })?;
        if bytes.len() > MAX_SERVICE_WIRE_BYTES {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "service state snapshot exceeds MAX_SERVICE_WIRE_BYTES".to_string(),
            });
        }
        Ok(bytes)
    }

    /// Decodes and cryptographically verifies a persisted [`ServiceStateSnapshot`].
    ///
    /// Any 1-byte mutation, truncation, trailing bytes, or tampered digest fails closed!
    pub fn from_canonical_bytes(
        bytes: &[u8],
        gate: &PrivacyRedactionGate,
    ) -> Result<Self, ServiceLifecycleError> {
        if bytes.len() > MAX_SERVICE_WIRE_BYTES {
            return Err(ServiceLifecycleError::StateTampered {
                detail: "service state wire snapshot exceeds MAX_SERVICE_WIRE_BYTES".to_string(),
            });
        }
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes()?;
        if magic != SERVICE_WIRE_MAGIC {
            return Err(ServiceLifecycleError::StateTampered {
                detail: "invalid service state wire magic".to_string(),
            });
        }
        let ver = dec.u64()?;
        if ver != u64::from(SERVICE_WIRE_VERSION) {
            return Err(ServiceLifecycleError::StateTampered {
                detail: format!("unsupported service state wire version {ver}"),
            });
        }
        let spec = ServiceSpec::decode_canonical(&mut dec)?;
        let state = ServiceLifecycleState::from_tag(dec.tag()?)?;
        let last_pid = if dec.bool()? {
            Some(
                u32::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                    detail: "last_pid overflow".to_string(),
                })?,
            )
        } else {
            None
        };
        let start_count = dec.u64()?;
        let log_rotation_count = dec.u64()?;
        let crash_recovery_count = dec.u64()?;
        let last_shutdown_receipt_digest = if dec.bool()? {
            Some(dec.digest()?)
        } else {
            None
        };
        let seen_len =
            usize::try_from(dec.u64()?).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "seen_service_generations length overflow".to_string(),
            })?;
        if seen_len > MAX_SEEN_SERVICE_GENERATIONS {
            return Err(ServiceLifecycleError::StateTampered {
                detail: "seen_service_generations exceeds MAX_SEEN_SERVICE_GENERATIONS".to_string(),
            });
        }
        let mut seen_service_generations = BTreeSet::new();
        for _ in 0..seen_len {
            let generation = dec.text()?.to_string();
            if !seen_service_generations.insert(generation) {
                return Err(ServiceLifecycleError::StateTampered {
                    detail: "duplicate seen_service_generations entry in snapshot".to_string(),
                });
            }
        }
        let updated_at = TimestampNs(dec.i128()?);
        let stored_digest = dec.digest()?;
        dec.ensure_finished()?;

        let expected = compute_state_snapshot_digest(
            &spec,
            state,
            last_pid,
            start_count,
            log_rotation_count,
            crash_recovery_count,
            last_shutdown_receipt_digest,
            &seen_service_generations,
            updated_at,
        );
        if expected != stored_digest {
            return Err(ServiceLifecycleError::StateTampered {
                detail: "service state snapshot commitment digest mismatch".to_string(),
            });
        }
        spec.validate(gate)?;
        for generation in &seen_service_generations {
            validate_generation(generation).map_err(|_| ServiceLifecycleError::StateTampered {
                detail: "invalid generation in seen_service_generations".to_string(),
            })?;
        }
        Ok(Self {
            spec,
            state,
            last_pid,
            start_count,
            log_rotation_count,
            crash_recovery_count,
            last_shutdown_receipt_digest,
            seen_service_generations,
            updated_at,
            snapshot_digest: stored_digest,
        })
    }
}

/// Service lifecycle operation recorded on a [`ServiceLifecycleReceipt`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ServiceLifecycleOp {
    /// Installed service spec and platform descriptor.
    Install,
    /// Started supervised [`DaemonSupervisor`].
    Start,
    /// Queried live status and telemetry projection.
    Status,
    /// Executed bounded region-aware shutdown drain with zero orphan work.
    Stop,
    /// Executed bounded graceful drain followed by clean restart.
    Restart,
    /// Rotated bounded operational logs and optional append-only audit epoch.
    RotateLogs,
    /// Recovered from an unclean crash and verified ledger/descriptor integrity.
    RecoverFromCrash,
    /// Migrated pinned service specification to a new immutable generation.
    MigrateSpec,
    /// Rolled back service specification to the previous retained generation.
    RollbackSpec,
    /// Uninstalled stopped service descriptor cleanly.
    Uninstall,
}

impl ServiceLifecycleOp {
    /// Canonical stable string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Start => "start",
            Self::Status => "status",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::RotateLogs => "rotate_logs",
            Self::RecoverFromCrash => "recover_from_crash",
            Self::MigrateSpec => "migrate_spec",
            Self::RollbackSpec => "rollback_spec",
            Self::Uninstall => "uninstall",
        }
    }
}

/// Live read-only status projection returned by [`ServiceLifecycleManager::status`].
#[derive(Clone, Debug)]
pub struct ServiceStatusView {
    /// Current lifecycle state.
    pub state: ServiceLifecycleState,
    /// Host platform mode.
    pub platform: ServicePlatform,
    /// Active pinned service generation.
    pub service_generation: String,
    /// Active pinned config generation.
    pub config_generation: String,
    /// Live active tasks count across `ProcessRegion` (`0` when stopped).
    pub active_tasks: usize,
    /// Non-terminal obligations across `ProcessRegion` (live in-flight obligations while
    /// `Running`; MUST drain to `0` upon `stop`/`restart`).
    pub leaked_obligations: usize,
    /// Live orphan work count (MUST be `0`).
    pub orphan_work_count: usize,
    /// Total clean starts recorded.
    pub start_count: u64,
    /// Total log rotations recorded.
    pub log_rotation_count: u64,
    /// Total crash recoveries recorded.
    pub crash_recovery_count: u64,
    /// Live daemon telemetry snapshot when `state == Running`.
    pub live_telemetry: Option<DaemonTelemetrySnapshot>,
    /// Orthogonal epistemic state (`Known`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
}

/// Receipt proving bounded operational log and optional audit-epoch rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogRotationReceipt {
    /// Number of operational log files rotated during this sweep.
    pub rotated_files: u32,
    /// Number of oldest rotated files pruned to enforce `max_rotated_log_files`.
    pub pruned_files: u32,
    /// Sealed audit epoch commitment if audit epoch rotation was also executed.
    pub sealed_audit_epoch: Option<SealedAuditEpoch>,
    /// Cumulative rotation ordinal.
    pub rotation_ordinal: u64,
    /// Canonical SHA-256 commitment digest.
    pub rotation_digest: ContentDigest,
}

/// Canonical authority-plane receipt emitted for every audited service/daemon lifecycle transition
/// (registered in `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceLifecycleReceipt {
    /// Lifecycle operation performed.
    pub operation: ServiceLifecycleOp,
    /// Host supervision platform.
    pub platform: ServicePlatform,
    /// Resulting lifecycle state.
    pub resulting_state: ServiceLifecycleState,
    /// Active pinned service generation.
    pub service_generation: String,
    /// Active pinned config generation.
    pub config_generation: String,
    /// Canonical SHA-256 digest of the active [`ServiceSpec`].
    pub spec_digest: ContentDigest,
    /// Optional rendered platform descriptor digest (on `Install` / `MigrateSpec`).
    pub descriptor_digest: Option<ContentDigest>,
    /// Optional verified [`DaemonShutdownReport::receipt_digest`] (on `Stop` / `Restart`).
    pub shutdown_receipt_digest: Option<ContentDigest>,
    /// Observed remaining active tasks (`0` on `Stop` / `Restart` / `Uninstall`).
    pub active_tasks_after: usize,
    /// Observed remaining leaked obligations (`0` guaranteed).
    pub leaked_obligations_after: usize,
    /// Observed orphan work count (`0` guaranteed).
    pub orphan_work_count: usize,
    /// Sequence number of the committed append-only audit entry.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed append-only audit entry.
    pub audit_entry_digest: ContentDigest,
    /// Orthogonal epistemic knowledge state (`Known`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Orthogonal operation outcome class (`Succeeded`).
    pub outcome_class: OperationOutcomeClass,
    /// Whether served from idempotency cache.
    pub deduplicated: bool,
    /// Structural invariant: receipts NEVER carry secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Structural invariant: receipts NEVER grant ambient authority (`false`).
    pub grants_ambient_authority: bool,
    /// Canonical SHA-256 commitment digest across all receipt fields.
    pub receipt_digest: ContentDigest,
}

impl ServiceLifecycleReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        operation: ServiceLifecycleOp,
        spec: &ServiceSpec,
        resulting_state: ServiceLifecycleState,
        descriptor_digest: Option<ContentDigest>,
        shutdown_receipt_digest: Option<ContentDigest>,
        active_tasks_after: usize,
        leaked_obligations_after: usize,
        orphan_work_count: usize,
        audit_sequence: u64,
        audit_entry_digest: ContentDigest,
        deduplicated: bool,
    ) -> Self {
        let spec_digest = spec.spec_digest();
        let mut enc = CanonicalEncoder::new();
        enc.text(SERVICE_RECEIPT_TAG);
        enc.text(operation.as_str());
        enc.tag(spec.platform.tag());
        enc.tag(resulting_state.tag());
        enc.text(&spec.service_generation);
        enc.text(&spec.config_generation);
        enc.digest(spec_digest);
        encode_opt_digest(&mut enc, descriptor_digest);
        encode_opt_digest(&mut enc, shutdown_receipt_digest);
        enc.u64(active_tasks_after as u64);
        enc.u64(leaked_obligations_after as u64);
        enc.u64(orphan_work_count as u64);
        enc.u64(audit_sequence);
        enc.digest(audit_entry_digest);
        enc.text(KnowledgeState::Known.as_str());
        enc.text(ProvenanceClass::Policy.as_str());
        enc.text(OperationOutcomeClass::Succeeded.as_str());
        enc.bool(false); // contains_secret_bytes == false
        enc.bool(false); // grants_ambient_authority == false
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            operation,
            platform: spec.platform,
            resulting_state,
            service_generation: spec.service_generation.clone(),
            config_generation: spec.config_generation.clone(),
            spec_digest,
            descriptor_digest,
            shutdown_receipt_digest,
            active_tasks_after,
            leaked_obligations_after,
            orphan_work_count,
            audit_sequence,
            audit_entry_digest,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Policy,
            outcome_class: OperationOutcomeClass::Succeeded,
            deduplicated,
            contains_secret_bytes: false,
            grants_ambient_authority: false,
            receipt_digest,
        }
    }
}

/// Typed, redaction-safe error surface for cross-platform daemon and service lifecycle control.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceLifecycleError {
    /// Invalid service specification, bounds, or paths.
    InvalidSpec {
        /// Non-secret explanation.
        detail: String,
    },
    /// Stale, replayed, or `"latest"` generation identifier.
    StaleGeneration {
        /// Expected generation constraint.
        expected: String,
        /// Observed generation.
        observed: String,
    },
    /// Root execution or insecure filesystem permission rejected.
    PermissionViolation {
        /// Non-secret explanation.
        detail: String,
    },
    /// Operation invalid in current lifecycle state.
    InvalidState {
        /// Current state.
        current: ServiceLifecycleState,
        /// Attempted operation.
        operation: &'static str,
        /// Non-secret guidance.
        detail: String,
    },
    /// Shutdown drain exceeded bound or detected non-zero orphan work/obligations.
    OrphanOrDrainBound {
        /// Non-secret explanation.
        detail: String,
    },
    /// Secret or canary blocked from service descriptor or log rotation.
    SecretLeakBlocked {
        /// Non-secret explanation.
        detail: String,
    },
    /// Missing [`RuntimeGrant`] or unbound `AuthorityCx`.
    AuthorityDenied {
        /// Non-secret explanation.
        detail: String,
    },
    /// Non-essential operation shed under `ResourcePressure::Critical`.
    PressureShed {
        /// Active pressure tier.
        pressure: ResourcePressure,
        /// Operation shed.
        operation: &'static str,
    },
    /// Operation refused because runtime region cancellation was requested.
    Cancelled {
        /// Non-secret reason.
        reason: String,
    },
    /// Consequential transition refused fail-closed on audit failure.
    AuditFailClosed {
        /// Underlying audit failure detail.
        detail: String,
    },
    /// Idempotency key reused with conflicting operation semantics.
    IdempotencyConflict {
        /// Conflicting key.
        key: String,
    },
    /// Persisted service state snapshot failed canonical decode or digest verification.
    StateTampered {
        /// Non-secret explanation.
        detail: String,
    },
    /// Underlying daemon runtime or filesystem error.
    Daemon {
        /// Non-secret explanation.
        detail: String,
    },
    /// Underlying observability/audit error.
    Observability(ObservabilityError),
}

impl ServiceLifecycleError {
    /// Stable machine-readable `ERR-*` identity.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::InvalidSpec { .. } | Self::Daemon { .. } => ERR_SVC_INVALID_SPEC_001,
            Self::StaleGeneration { .. } => ERR_SVC_STALE_GENERATION_001,
            Self::PermissionViolation { .. } => ERR_SVC_PERMISSION_VIOLATION_001,
            Self::InvalidState { .. } => ERR_SVC_INVALID_STATE_001,
            Self::OrphanOrDrainBound { .. } => ERR_SVC_ORPHAN_OR_DRAIN_BOUND_001,
            Self::SecretLeakBlocked { .. } => ERR_SVC_SECRET_LEAK_BLOCKED_001,
            Self::AuthorityDenied { .. } => ERR_SVC_UNAUTHORIZED_001,
            Self::PressureShed { .. } => ERR_SVC_PRESSURE_SHED_001,
            Self::Cancelled { .. } => ERR_SVC_CANCELLED_001,
            Self::AuditFailClosed { .. } => ERR_SVC_AUDIT_FAIL_CLOSED_001,
            Self::IdempotencyConflict { .. } => ERR_SVC_IDEMPOTENCY_CONFLICT_001,
            Self::StateTampered { .. } => ERR_SVC_STATE_TAMPERED_001,
            Self::Observability(err) => err.error_id(),
        }
    }

    /// Actionable recovery guidance class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::InvalidSpec { .. }
            | Self::PermissionViolation { .. }
            | Self::InvalidState { .. }
            | Self::SecretLeakBlocked { .. }
            | Self::AuthorityDenied { .. }
            | Self::Cancelled { .. }
            | Self::IdempotencyConflict { .. } => RecoveryClass::NeverUnchanged,
            Self::StaleGeneration { .. } => RecoveryClass::RefreshAndRetry,
            Self::PressureShed { .. } => RecoveryClass::Backoff,
            Self::OrphanOrDrainBound { .. }
            | Self::AuditFailClosed { .. }
            | Self::StateTampered { .. }
            | Self::Daemon { .. } => RecoveryClass::OperatorActionRequired,
            Self::Observability(err) => err.recovery_class(),
        }
    }

    /// Formats a diagnostic string sanitized through [`PrivacyRedactionGate`].
    pub fn redacted_diagnostic(&self, gate: &mut PrivacyRedactionGate) -> String {
        let raw = format!("[{}] {}", self.error_id(), self);
        gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            &raw,
        )
        .text
    }
}

impl fmt::Display for ServiceLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec { detail } => write!(f, "invalid service spec: {detail}"),
            Self::StaleGeneration { expected, observed } => write!(
                f,
                "stale service generation: expected '{expected}', observed '{observed}'"
            ),
            Self::PermissionViolation { detail } => {
                write!(f, "service permission violation: {detail}")
            }
            Self::InvalidState {
                current,
                operation,
                detail,
            } => write!(
                f,
                "invalid service operation '{operation}' in state '{}': {detail}",
                current.as_str()
            ),
            Self::OrphanOrDrainBound { detail } => {
                write!(f, "shutdown drain/orphan invariant failed: {detail}")
            }
            Self::SecretLeakBlocked { detail } => {
                write!(f, "secret blocked from service surface: {detail}")
            }
            Self::AuthorityDenied { detail } => write!(f, "authority denied: {detail}"),
            Self::PressureShed {
                pressure,
                operation,
            } => write!(
                f,
                "service operation '{operation}' shed under {} resource pressure",
                pressure.as_str()
            ),
            Self::Cancelled { reason } => write!(f, "service operation cancelled: {reason}"),
            Self::AuditFailClosed { detail } => {
                write!(
                    f,
                    "service transition refused fail-closed on audit: {detail}"
                )
            }
            Self::IdempotencyConflict { key } => {
                write!(
                    f,
                    "idempotency key '{key}' reused with conflicting service operation"
                )
            }
            Self::StateTampered { detail } => {
                write!(f, "persisted service state tampered/corrupt: {detail}")
            }
            Self::Daemon { detail } => write!(f, "daemon supervision failure: {detail}"),
            Self::Observability(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ServiceLifecycleError {}

impl From<AuthorityError> for ServiceLifecycleError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for ServiceLifecycleError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<ContractError> for ServiceLifecycleError {
    fn from(value: ContractError) -> Self {
        Self::StateTampered {
            detail: value.to_string(),
        }
    }
}

impl From<DaemonError> for ServiceLifecycleError {
    fn from(value: DaemonError) -> Self {
        Self::Daemon {
            detail: value.to_string(),
        }
    }
}

impl From<ObservabilityError> for ServiceLifecycleError {
    fn from(value: ObservabilityError) -> Self {
        match value {
            ObservabilityError::AuditFailClosed { fault, guidance } => Self::AuditFailClosed {
                detail: format!("{fault}: {guidance}"),
            },
            other => Self::Observability(other),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedServiceReceipt {
    fingerprint: ContentDigest,
    receipt: ServiceLifecycleReceipt,
}

/// Caller-owned cross-platform service and daemon lifecycle controller (`DOC-019`).
///
/// Supervises a live [`DaemonSupervisor`] (when started), generates hardened host service
/// descriptors (`launchd`/`systemd`/foreground), enforces non-root service-user permissions,
/// bounded log/audit rotation, crash recovery, and zero-orphan region-aware shutdown!
pub struct ServiceLifecycleManager {
    spec: ServiceSpec,
    previous_spec: Option<ServiceSpec>,
    seen_service_generations: BTreeSet<String>,
    state: ServiceLifecycleState,
    supervisor: Option<DaemonSupervisor>,
    last_telemetry: Option<DaemonTelemetrySnapshot>,
    installed_descriptor_path: Option<PathBuf>,
    last_pid: Option<u32>,
    start_count: u64,
    log_rotation_count: u64,
    crash_recovery_count: u64,
    last_shutdown_receipt_digest: Option<ContentDigest>,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    idempotency: BTreeMap<String, RetainedServiceReceipt>,
    idempotency_order: VecDeque<String>,
}

impl ServiceLifecycleManager {
    /// Opens a fresh uninstalled lifecycle manager for `spec`.
    pub fn open(
        spec: ServiceSpec,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, ServiceLifecycleError> {
        let gate = PrivacyRedactionGate::new();
        spec.validate(&gate)?;
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        let mut seen = BTreeSet::new();
        seen.insert(spec.service_generation.clone());
        Ok(Self {
            spec,
            previous_spec: None,
            seen_service_generations: seen,
            state: ServiceLifecycleState::NotInstalled,
            supervisor: None,
            last_telemetry: None,
            installed_descriptor_path: None,
            last_pid: None,
            start_count: 0,
            log_rotation_count: 0,
            crash_recovery_count: 0,
            last_shutdown_receipt_digest: None,
            audit,
            gate,
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Reconstructs a manager from a persisted canonical [`ServiceStateSnapshot`] wire buffer.
    ///
    /// If the persisted snapshot recorded `ServiceLifecycleState::Running` (indicating an unclean
    /// `SIGKILL`/power-loss crash with no graceful shutdown receipt), transitions immediately into
    /// [`ServiceLifecycleState::CrashedNeedsRecovery`] so recovery is explicit, never silent!
    pub fn restore_from_snapshot_bytes(
        snapshot_bytes: &[u8],
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, ServiceLifecycleError> {
        let gate = PrivacyRedactionGate::new();
        let snap = ServiceStateSnapshot::from_canonical_bytes(snapshot_bytes, &gate)?;
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        let mut seen = snap.seen_service_generations;
        seen.insert(snap.spec.service_generation.clone());
        let recovered_state = match snap.state {
            ServiceLifecycleState::Running => ServiceLifecycleState::CrashedNeedsRecovery,
            other => other,
        };
        Ok(Self {
            spec: snap.spec,
            previous_spec: None,
            seen_service_generations: seen,
            state: recovered_state,
            supervisor: None,
            last_telemetry: None,
            installed_descriptor_path: None,
            last_pid: snap.last_pid,
            start_count: snap.start_count,
            log_rotation_count: snap.log_rotation_count,
            crash_recovery_count: snap.crash_recovery_count,
            last_shutdown_receipt_digest: snap.last_shutdown_receipt_digest,
            audit,
            gate,
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Active immutable service specification.
    #[must_use]
    pub const fn spec(&self) -> &ServiceSpec {
        &self.spec
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ServiceLifecycleState {
        self.state
    }

    /// Borrows the append-only cryptographic audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the append-only cryptographic audit log mutably.
    pub fn audit_log_mut(&mut self) -> &mut AppendOnlyAuditLog {
        &mut self.audit
    }

    /// Borrows the privacy redaction gate mutably (e.g., to register secret canaries).
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Injects or clears an audit sink fault for fail-closed testing.
    pub fn set_audit_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.audit.set_sink_fault(fault);
    }

    /// Verifies the complete cryptographic audit hash chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, ServiceLifecycleError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Produces a self-verifying canonical durable [`ServiceStateSnapshot`] at `now`.
    #[must_use]
    pub fn snapshot(&self, now: TimestampNs) -> ServiceStateSnapshot {
        ServiceStateSnapshot::build(
            self.spec.clone(),
            self.state,
            self.last_pid,
            self.start_count,
            self.log_rotation_count,
            self.crash_recovery_count,
            self.last_shutdown_receipt_digest,
            self.seen_service_generations.clone(),
            now,
        )
    }

    /// Installs the service on the host: audits least-privilege permissions, renders the hardened
    /// platform service descriptor (`launchd` / `systemd` / foreground), optionally writes it
    /// to `descriptor_dir`, and commits a fail-closed audit entry.
    #[allow(clippy::too_many_arguments)]
    pub fn install(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        permission_entries: &[PathPermissionEntry],
        descriptor_dir: Option<&Path>,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
        recorded_at: TimestampNs,
    ) -> Result<(RenderedServiceDescriptor, ServiceLifecycleReceipt), ServiceLifecycleError> {
        let cancel_requested = authority.is_cancel_requested(tree)?;
        if cancel_requested {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot install service during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        let payload_digest = compute_install_payload_digest(
            self.spec.spec_digest(),
            permission_entries,
            descriptor_dir,
        );
        let fingerprint = compute_svc_op_fingerprint(
            authority.region().as_str(),
            ServiceLifecycleOp::Install,
            &self.spec.service_generation,
            payload_digest,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            let desc = render_platform_service_descriptor(&self.spec, &self.gate)?;
            return Ok((desc, existing));
        }

        if pressure == ResourcePressure::Critical {
            return Err(ServiceLifecycleError::PressureShed {
                pressure,
                operation: ServiceLifecycleOp::Install.as_str(),
            });
        }
        if self.state != ServiceLifecycleState::NotInstalled {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Install.as_str(),
                detail: "service is already installed".to_string(),
            });
        }

        self.spec.validate(&self.gate)?;
        audit_service_permissions(&self.spec.user_policy, permission_entries)?;
        let descriptor = render_platform_service_descriptor(&self.spec, &self.gate)?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let written_path = if let Some(dir) = descriptor_dir {
            ensure_dir_no_symlink(dir, "descriptor_dir")?;
            let path = dir.join(&descriptor.filename);
            write_regular_file_no_symlink(&path, descriptor.content.as_bytes())?;
            Some(path)
        } else {
            None
        };

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Config,
                previous_generation: None,
                activated_generation: self.spec.service_generation.clone(),
                artifact_digest: descriptor.content_digest,
            },
            recorded_at,
            format!(
                "installed_service {} platform={}",
                self.spec.service_label, self.spec.platform
            ),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                if let Some(path) = &written_path {
                    let _ = remove_regular_file_no_symlink(path);
                }
                return Err(err);
            }
        };

        self.installed_descriptor_path = written_path;
        self.state = ServiceLifecycleState::InstalledStopped;
        let receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::Install,
            &self.spec,
            self.state,
            Some(descriptor.content_digest),
            None,
            0,
            0,
            0,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok((descriptor, receipt))
    }

    /// Starts the real supervised [`DaemonSupervisor`] under explicit authority and fail-closed audit.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        start_config: DaemonStartConfig,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
        recorded_at: TimestampNs,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let cancel_requested = authority.is_cancel_requested(tree)?;
        if cancel_requested {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot start daemon during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        let fingerprint = compute_svc_op_fingerprint(
            authority.region().as_str(),
            ServiceLifecycleOp::Start,
            &self.spec.service_generation,
            compute_start_payload_digest(&start_config),
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            return Err(ServiceLifecycleError::PressureShed {
                pressure,
                operation: ServiceLifecycleOp::Start.as_str(),
            });
        }
        if self.state != ServiceLifecycleState::InstalledStopped {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Start.as_str(),
                detail: "service must be InstalledStopped before start (run install or recover_from_crash first)".to_string(),
            });
        }
        if start_config.manifest.site_id != self.spec.site_id {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "manifest site_id '{}' does not match service spec site_id '{}'",
                    start_config.manifest.site_id, self.spec.site_id
                ),
            });
        }

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let supervisor = DaemonSupervisor::start(start_config)?;
        let active_tasks = supervisor.active_tasks();
        let leaked_obligations = supervisor.leaked_obligations();

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::RepairCommit,
                resource: format!("service:start:{}", self.spec.service_label),
                granted: true,
            },
            recorded_at,
            format!(
                "started_supervised_daemon {} gen={}",
                self.spec.service_label, self.spec.service_generation
            ),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                // Prevent orphan live DaemonSupervisor threads/sockets if audit commit fails!
                let _ = supervisor.shutdown_graceful();
                return Err(err);
            }
        };

        self.supervisor = Some(supervisor);
        self.last_telemetry = None;
        self.state = ServiceLifecycleState::Running;
        self.last_pid = Some(std::process::id());
        self.start_count = self.start_count.saturating_add(1);

        let receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::Start,
            &self.spec,
            self.state,
            None,
            None,
            active_tasks,
            leaked_obligations,
            0,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Executes one deterministic foreground supervision tick on the live [`DaemonSupervisor`]
    /// under explicit `AuthorityCx` + `RegionTree` cancellation and grant checks.
    pub fn tick_supervised(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        now_ns: i128,
    ) -> Result<TickReport, ServiceLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot step supervised daemon during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state != ServiceLifecycleState::Running {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: "tick_supervised",
                detail: "service must be Running to step supervision ticks".to_string(),
            });
        }
        let Some(sup) = self.supervisor.as_mut() else {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: "tick_supervised",
                detail: "no live DaemonSupervisor running".to_string(),
            });
        };
        let report = sup.step_tick(now_ns)?;
        self.last_telemetry = Some(report.telemetry.clone());
        Ok(report)
    }

    /// Returns a live read-only status projection (`RuntimeGrant::ObserveStatus`, allowed even under
    /// `ResourcePressure::Critical` and cancellation drain).
    pub fn status(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<ServiceStatusView, ServiceLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::ObserveStatus)?;
        let (active_tasks, leaked_obligations) = self
            .supervisor
            .as_ref()
            .map_or((0, 0), |s| (s.active_tasks(), s.leaked_obligations()));
        Ok(ServiceStatusView {
            state: self.state,
            platform: self.spec.platform,
            service_generation: self.spec.service_generation.clone(),
            config_generation: self.spec.config_generation.clone(),
            active_tasks,
            leaked_obligations,
            orphan_work_count: 0,
            start_count: self.start_count,
            log_rotation_count: self.log_rotation_count,
            crash_recovery_count: self.crash_recovery_count,
            live_telemetry: self.last_telemetry.clone(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Policy,
        })
    }

    /// Executes bounded region-aware shutdown (`request -> drain -> finalize`) on the live
    /// [`DaemonSupervisor`], proving `active_tasks == 0`, `leaked_obligations == 0`,
    /// `drain_duration_ms <= bounded_drain_timeout_ms`, and zero orphan work.
    ///
    /// Always permitted even under `ResourcePressure::Critical` and during cooperative
    /// region cancellation drain!
    pub fn stop(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<(DaemonShutdownReport, ServiceLifecycleReceipt), ServiceLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state != ServiceLifecycleState::Running {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Stop.as_str(),
                detail: "service is not currently running".to_string(),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let Some(supervisor) = self.supervisor.take() else {
            self.state = ServiceLifecycleState::CrashedNeedsRecovery;
            self.last_telemetry = None;
            self.last_pid = None;
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Stop.as_str(),
                detail: "missing live DaemonSupervisor handle".to_string(),
            });
        };
        let shutdown_report = match supervisor.shutdown_graceful() {
            Ok(report) => report,
            Err(err) => {
                self.state = ServiceLifecycleState::CrashedNeedsRecovery;
                self.last_telemetry = None;
                self.last_pid = None;
                return Err(err.into());
            }
        };

        // Verify strict zero-orphan and bounded-drain invariants!
        if shutdown_report.active_tasks != 0 || shutdown_report.leaked_obligations != 0 {
            self.state = ServiceLifecycleState::CrashedNeedsRecovery;
            self.last_telemetry = None;
            self.last_pid = None;
            return Err(ServiceLifecycleError::OrphanOrDrainBound {
                detail: format!(
                    "shutdown left non-zero active_tasks={} or leaked_obligations={}",
                    shutdown_report.active_tasks, shutdown_report.leaked_obligations
                ),
            });
        }
        if shutdown_report.drain_duration_ms > self.spec.limits.bounded_drain_timeout_ms {
            self.state = ServiceLifecycleState::CrashedNeedsRecovery;
            self.last_telemetry = None;
            self.last_pid = None;
            return Err(ServiceLifecycleError::OrphanOrDrainBound {
                detail: format!(
                    "shutdown drain {}ms exceeded bounded_drain_timeout_ms {}ms",
                    shutdown_report.drain_duration_ms, self.spec.limits.bounded_drain_timeout_ms
                ),
            });
        }

        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::RepairCommit,
                resource: format!("service:stop:{}", self.spec.service_label),
                granted: true,
            },
            recorded_at,
            format!(
                "stopped_daemon_zero_orphan closed_regions={} drain_ms={}",
                shutdown_report.closed_regions, shutdown_report.drain_duration_ms
            ),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                // Supervisor already stopped; surface explicit recovery state instead of stale Running.
                self.state = ServiceLifecycleState::CrashedNeedsRecovery;
                self.last_telemetry = None;
                self.last_pid = None;
                return Err(err);
            }
        };

        self.state = ServiceLifecycleState::InstalledStopped;
        self.last_telemetry = None;
        self.last_pid = None;
        self.last_shutdown_receipt_digest = Some(shutdown_report.receipt_digest);
        let receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::Stop,
            &self.spec,
            self.state,
            None,
            Some(shutdown_report.receipt_digest),
            0,
            0,
            0,
            audit_seq,
            audit_digest,
            false,
        );
        Ok((shutdown_report, receipt))
    }

    /// Executes clean bounded-drain restart (`stop` -> `start`) with zero orphan work.
    #[allow(clippy::too_many_arguments)]
    pub fn restart(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        next_start_config: DaemonStartConfig,
        correlation_stop: CorrelationContext,
        correlation_start: CorrelationContext,
        pressure: ResourcePressure,
        stop_at: TimestampNs,
        start_at: TimestampNs,
    ) -> Result<(DaemonShutdownReport, ServiceLifecycleReceipt), ServiceLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot restart daemon during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if pressure == ResourcePressure::Critical {
            return Err(ServiceLifecycleError::PressureShed {
                pressure,
                operation: ServiceLifecycleOp::Restart.as_str(),
            });
        }
        if self.state != ServiceLifecycleState::Running {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Restart.as_str(),
                detail: "service is not currently running".to_string(),
            });
        }
        if start_at < stop_at {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "restart start_at timestamp precedes stop_at".to_string(),
            });
        }
        // Pre-validate next_start_config and audit preflights BEFORE stopping the live daemon!
        if next_start_config.manifest.site_id != self.spec.site_id {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: format!(
                    "restart manifest site_id '{}' does not match service spec site_id '{}'",
                    next_start_config.manifest.site_id, self.spec.site_id
                ),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation_stop, stop_at)?;
        self.audit
            .preflight_consequential(authority, tree, &correlation_start, start_at)?;

        let (shutdown_report, _) = self.stop(authority, tree, correlation_stop, stop_at)?;
        let start_receipt = self.start(
            authority,
            tree,
            next_start_config,
            correlation_start,
            None,
            pressure,
            start_at,
        )?;
        let restart_receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::Restart,
            &self.spec,
            self.state,
            None,
            Some(shutdown_report.receipt_digest),
            start_receipt.active_tasks_after,
            start_receipt.leaked_obligations_after,
            0,
            start_receipt.audit_sequence,
            start_receipt.audit_entry_digest,
            false,
        );
        Ok((shutdown_report, restart_receipt))
    }

    /// Performs bounded operational log rotation in `log_dir` (enforcing `max_log_bytes_per_file`,
    /// `max_rotated_log_files`, and zero secret leaks via [`PrivacyRedactionGate`]) and optionally
    /// seals/rotates the active [`AppendOnlyAuditLog`] epoch while preserving hash-chain continuity.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_logs(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        log_dir: &Path,
        rotate_audit_epoch: bool,
        allow_pin_seal: bool,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<(LogRotationReceipt, ServiceLifecycleReceipt), ServiceLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state == ServiceLifecycleState::NotInstalled {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::RotateLogs.as_str(),
                detail: "cannot rotate logs before service installation".to_string(),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let mut rotated_files = 0_u32;
        let mut pruned_files = 0_u32;
        match fs::symlink_metadata(log_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ServiceLifecycleError::PermissionViolation {
                        detail: "log_dir must be a real directory, never a symlink".to_string(),
                    });
                }
                // Scan existing rotated suffixes first so rotation never clobbers an existing file.
                let mut existing_rotated: Vec<(u64, PathBuf)> = Vec::new();
                for entry in fs::read_dir(log_dir).map_err(|e| ServiceLifecycleError::Daemon {
                    detail: format!("failed scanning log_dir: {e}"),
                })? {
                    let entry = entry.map_err(|e| ServiceLifecycleError::Daemon {
                        detail: format!("failed reading log_dir entry: {e}"),
                    })?;
                    let name = entry.file_name();
                    if let Some(s) = name.to_str()
                        && let Some(suffix) = s.strip_prefix("fss-daemon.log.")
                        && let Ok(ord) = suffix.parse::<u64>()
                    {
                        let path = entry.path();
                        let entry_meta = fs::symlink_metadata(&path).map_err(|e| {
                            ServiceLifecycleError::Daemon {
                                detail: format!("failed inspecting rotated log entry: {e}"),
                            }
                        })?;
                        if entry_meta.file_type().is_symlink() || !entry_meta.is_file() {
                            return Err(ServiceLifecycleError::PermissionViolation {
                                detail: format!(
                                    "rotated log entry '{s}' must be a regular file, never a symlink"
                                ),
                            });
                        }
                        existing_rotated.push((ord, path));
                    }
                }
                let max_existing_ord = existing_rotated
                    .iter()
                    .map(|(ord, _)| *ord)
                    .max()
                    .unwrap_or(0);

                let active_log = log_dir.join("fss-daemon.log");
                match fs::symlink_metadata(&active_log) {
                    Ok(active_meta) => {
                        if active_meta.file_type().is_symlink() || !active_meta.is_file() {
                            return Err(ServiceLifecycleError::PermissionViolation {
                                detail:
                                    "active operational log must be a regular file, never a symlink"
                                        .to_string(),
                            });
                        }
                        let read_ceiling = MAX_LOG_FILE_BYTES.saturating_add(1024 * 1024);
                        if active_meta.len() > read_ceiling {
                            return Err(ServiceLifecycleError::Daemon {
                                detail: format!(
                                    "active operational log size {} exceeds safe scan bound {}",
                                    active_meta.len(),
                                    read_ceiling
                                ),
                            });
                        }
                        let bytes =
                            fs::read(&active_log).map_err(|e| ServiceLifecycleError::Daemon {
                                detail: format!("failed reading active operational log: {e}"),
                            })?;
                        self.gate
                            .assert_surface_clean("active_operational_log", &bytes)
                            .map_err(|e| ServiceLifecycleError::SecretLeakBlocked {
                                detail: e.to_string(),
                            })?;
                        if (bytes.len() as u64) >= self.spec.limits.max_log_bytes_per_file {
                            let next_ord = self
                                .log_rotation_count
                                .max(max_existing_ord)
                                .saturating_add(1);
                            let rotated_path =
                                log_dir.join(format!("fss-daemon.log.{next_ord:06}"));
                            if fs::symlink_metadata(&rotated_path).is_ok() {
                                return Err(ServiceLifecycleError::PermissionViolation {
                                    detail: "target rotated log path unexpectedly exists"
                                        .to_string(),
                                });
                            }
                            fs::rename(&active_log, &rotated_path).map_err(|e| {
                                ServiceLifecycleError::Daemon {
                                    detail: format!("failed rotating operational log: {e}"),
                                }
                            })?;
                            write_regular_file_no_symlink(&active_log, b"")?;
                            existing_rotated.push((next_ord, rotated_path));
                            rotated_files = 1;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(ServiceLifecycleError::Daemon {
                            detail: format!("failed inspecting active operational log: {e}"),
                        });
                    }
                }

                // Enforce strict bounded retention of rotated log files (prune oldest first).
                existing_rotated.sort_by_key(|(ord, _)| *ord);
                let cap = self.spec.limits.max_rotated_log_files as usize;
                while existing_rotated.len() > cap {
                    let (_, oldest) = existing_rotated.remove(0);
                    let _ = remove_regular_file_no_symlink(&oldest)?;
                    pruned_files = pruned_files.saturating_add(1);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ServiceLifecycleError::Daemon {
                    detail: format!("failed inspecting log_dir: {e}"),
                });
            }
        }

        let sealed_audit_epoch = if rotate_audit_epoch && !self.audit.entries().is_empty() {
            Some(self.audit.rotate_epoch(recorded_at, allow_pin_seal)?)
        } else {
            None
        };

        self.log_rotation_count = self.log_rotation_count.saturating_add(1);
        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::RepairCommit,
                resource: format!("service:rotate_logs:{}", self.spec.service_label),
                granted: true,
            },
            recorded_at,
            format!(
                "rotated_logs rotated={} pruned={} epoch_sealed={}",
                rotated_files,
                pruned_files,
                sealed_audit_epoch.is_some()
            ),
        )?;

        let mut enc = CanonicalEncoder::new();
        enc.text(LOG_ROTATION_TAG);
        enc.u64(u64::from(rotated_files));
        enc.u64(u64::from(pruned_files));
        enc.u64(self.log_rotation_count);
        encode_opt_digest(
            &mut enc,
            sealed_audit_epoch.as_ref().map(|e| e.epoch_digest),
        );
        let rotation_digest = ContentDigest::sha256(&enc.finish());
        let rot_receipt = LogRotationReceipt {
            rotated_files,
            pruned_files,
            sealed_audit_epoch,
            rotation_ordinal: self.log_rotation_count,
            rotation_digest,
        };
        let (active_tasks, leaked_obligations) = self
            .supervisor
            .as_ref()
            .map_or((0, 0), |s| (s.active_tasks(), s.leaked_obligations()));
        let svc_receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::RotateLogs,
            &self.spec,
            self.state,
            None,
            None,
            active_tasks,
            leaked_obligations,
            0,
            audit_seq,
            audit_digest,
            false,
        );
        Ok((rot_receipt, svc_receipt))
    }

    /// Recovers from an unclean daemon crash (`ServiceLifecycleState::CrashedNeedsRecovery`):
    /// scrubs stale runtime descriptor files (`daemon-runtime.json`) without corrupting ledger
    /// state, restarts a clean supervised [`DaemonSupervisor`] verifying full ledger chain
    /// integrity, and commits a fail-closed recovery audit entry.
    ///
    /// Always permitted even under `ResourcePressure::Critical`!
    pub fn recover_from_crash(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        runtime_root: &Path,
        recovery_start_config: DaemonStartConfig,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let cancel_requested = authority.is_cancel_requested(tree)?;
        if cancel_requested {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot execute crash recovery restart during region cancellation"
                    .to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state != ServiceLifecycleState::CrashedNeedsRecovery {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::RecoverFromCrash.as_str(),
                detail: "service is not in CrashedNeedsRecovery state".to_string(),
            });
        }
        if recovery_start_config.manifest.site_id != self.spec.site_id {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "recovery manifest site_id disagrees with service spec".to_string(),
            });
        }

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        // Clean stale runtime descriptor left behind by unclean SIGKILL/power-loss without
        // touching durable ledger/object custody files or following symlinks.
        let stale_meta = runtime_root.join("run").join(DAEMON_RUNTIME_META_FILENAME);
        let _ = remove_regular_file_no_symlink(&stale_meta)?;

        let supervisor = DaemonSupervisor::start(recovery_start_config)?;
        let active_tasks = supervisor.active_tasks();
        let leaked_obligations = supervisor.leaked_obligations();
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::RepairCommit,
                resource: format!("service:recover_crash:{}", self.spec.service_label),
                granted: true,
            },
            recorded_at,
            format!(
                "recovered_daemon_after_crash site={} active_tasks={}",
                self.spec.site_id, active_tasks
            ),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                let _ = supervisor.shutdown_graceful();
                return Err(err);
            }
        };

        self.supervisor = Some(supervisor);
        self.last_telemetry = None;
        self.state = ServiceLifecycleState::Running;
        self.last_pid = Some(std::process::id());
        self.crash_recovery_count = self.crash_recovery_count.saturating_add(1);
        self.start_count = self.start_count.saturating_add(1);

        Ok(ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::RecoverFromCrash,
            &self.spec,
            self.state,
            None,
            None,
            active_tasks,
            leaked_obligations,
            0,
            audit_seq,
            audit_digest,
            false,
        ))
    }

    /// Migrates the active [`ServiceSpec`] to a strictly unseen immutable `service_generation`
    /// while retaining the previous spec for atomic rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn migrate_service_spec(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        next_spec: ServiceSpec,
        descriptor_dir: Option<&Path>,
        correlation: CorrelationContext,
        pressure: ResourcePressure,
        recorded_at: TimestampNs,
    ) -> Result<(RenderedServiceDescriptor, ServiceLifecycleReceipt), ServiceLifecycleError> {
        if authority.is_cancel_requested(tree)? {
            return Err(ServiceLifecycleError::Cancelled {
                reason: "cannot migrate service spec during region cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if pressure == ResourcePressure::Critical {
            return Err(ServiceLifecycleError::PressureShed {
                pressure,
                operation: ServiceLifecycleOp::MigrateSpec.as_str(),
            });
        }
        if self.state != ServiceLifecycleState::InstalledStopped {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::MigrateSpec.as_str(),
                detail: "service must be InstalledStopped before migrating service spec"
                    .to_string(),
            });
        }
        next_spec.validate(&self.gate)?;
        if next_spec.site_id != self.spec.site_id {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "service spec migration cannot change site_id".to_string(),
            });
        }
        if self
            .seen_service_generations
            .contains(&next_spec.service_generation)
        {
            return Err(ServiceLifecycleError::StaleGeneration {
                expected: "strictly_new_unseen_service_generation".to_string(),
                observed: next_spec.service_generation,
            });
        }
        if self.seen_service_generations.len() >= MAX_SEEN_SERVICE_GENERATIONS {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "seen_service_generations capacity reached".to_string(),
            });
        }

        let descriptor = render_platform_service_descriptor(&next_spec, &self.gate)?;
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let old_desc_path = self.installed_descriptor_path.clone();
        let written_path = if let Some(dir) = descriptor_dir {
            ensure_dir_no_symlink(dir, "descriptor_dir")?;
            let path = dir.join(&descriptor.filename);
            write_regular_file_no_symlink(&path, descriptor.content.as_bytes())?;
            Some(path)
        } else {
            None
        };

        let prev_gen = self.spec.service_generation.clone();
        let next_gen = next_spec.service_generation.clone();
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Config,
                previous_generation: Some(prev_gen.clone()),
                activated_generation: next_gen.clone(),
                artifact_digest: descriptor.content_digest,
            },
            recorded_at,
            format!("migrated_service_spec {prev_gen} -> {next_gen}"),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                if let Some(new_p) = &written_path
                    && old_desc_path.as_ref() != Some(new_p)
                {
                    let _ = remove_regular_file_no_symlink(new_p);
                }
                return Err(err);
            }
        };

        if let Some(new_p) = written_path {
            if let Some(old_p) = &old_desc_path
                && old_p != &new_p
            {
                let _ = remove_regular_file_no_symlink(old_p);
            }
            self.installed_descriptor_path = Some(new_p);
        }

        self.seen_service_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.spec, next_spec);
        self.previous_spec = Some(old);
        self.idempotency.clear();
        self.idempotency_order.clear();

        let receipt = ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::MigrateSpec,
            &self.spec,
            self.state,
            Some(descriptor.content_digest),
            None,
            0,
            0,
            0,
            audit_seq,
            audit_digest,
            false,
        );
        Ok((descriptor, receipt))
    }

    /// Atomically rolls back to the previous retained [`ServiceSpec`] (allowed under `Critical` pressure).
    pub fn rollback_service_spec(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state != ServiceLifecycleState::InstalledStopped {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::RollbackSpec.as_str(),
                detail: "service must be InstalledStopped before rolling back service spec"
                    .to_string(),
            });
        }
        let Some(prev) = self.previous_spec.clone() else {
            return Err(ServiceLifecycleError::InvalidSpec {
                detail: "no previous service spec snapshot available for rollback".to_string(),
            });
        };
        let restored_descriptor = render_platform_service_descriptor(&prev, &self.gate)?;
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let old_desc_path = self.installed_descriptor_path.clone();
        let restored_desc_path =
            if let Some(parent) = old_desc_path.as_ref().and_then(|p| p.parent()) {
                ensure_dir_no_symlink(parent, "descriptor_dir")?;
                let path = parent.join(&restored_descriptor.filename);
                write_regular_file_no_symlink(&path, restored_descriptor.content.as_bytes())?;
                Some(path)
            } else {
                None
            };

        let current_gen = self.spec.service_generation.clone();
        let restored_gen = prev.service_generation.clone();
        let restored_digest = prev.spec_digest();
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Config,
                previous_generation: Some(current_gen.clone()),
                activated_generation: restored_gen.clone(),
                artifact_digest: restored_digest,
            },
            recorded_at,
            format!("rolled_back_service_spec {current_gen} -> {restored_gen}"),
        ) {
            Ok(committed) => committed,
            Err(err) => {
                if let Some(new_p) = &restored_desc_path
                    && old_desc_path.as_ref() != Some(new_p)
                {
                    let _ = remove_regular_file_no_symlink(new_p);
                }
                return Err(err);
            }
        };

        if let Some(new_p) = restored_desc_path {
            if let Some(old_p) = &old_desc_path
                && old_p != &new_p
            {
                let _ = remove_regular_file_no_symlink(old_p);
            }
            self.installed_descriptor_path = Some(new_p);
        }

        self.spec = prev;
        self.previous_spec = None;
        self.idempotency.clear();
        self.idempotency_order.clear();

        Ok(ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::RollbackSpec,
            &self.spec,
            self.state,
            Some(restored_descriptor.content_digest),
            None,
            0,
            0,
            0,
            audit_seq,
            audit_digest,
            false,
        ))
    }

    /// Uninstalls a cleanly stopped service, removing its host descriptor file with zero orphan work.
    pub fn uninstall(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let _ = authority.is_cancel_requested(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        if self.state != ServiceLifecycleState::InstalledStopped {
            return Err(ServiceLifecycleError::InvalidState {
                current: self.state,
                operation: ServiceLifecycleOp::Uninstall.as_str(),
                detail: "service must be stopped (InstalledStopped) before uninstall to prevent orphan daemons"
                    .to_string(),
            });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        if let Some(path) = &self.installed_descriptor_path {
            let _ = remove_regular_file_no_symlink(path)?;
        }

        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::RepairCommit,
                resource: format!("service:uninstall:{}", self.spec.service_label),
                granted: true,
            },
            recorded_at,
            format!("uninstalled_service {}", self.spec.service_label),
        )?;

        self.installed_descriptor_path = None;
        self.previous_spec = None;
        self.idempotency.clear();
        self.idempotency_order.clear();
        self.state = ServiceLifecycleState::NotInstalled;
        Ok(ServiceLifecycleReceipt::build(
            ServiceLifecycleOp::Uninstall,
            &self.spec,
            self.state,
            None,
            None,
            0,
            0,
            0,
            audit_seq,
            audit_digest,
            false,
        ))
    }

    fn commit_audit(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        action: AuditActionKind,
        recorded_at: TimestampNs,
        raw_note: String,
    ) -> Result<(u64, ContentDigest), ServiceLifecycleError> {
        let outcome = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action,
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note,
            },
        )?;
        match outcome {
            AuditAppendOutcome::Committed(entry) => Ok((entry.sequence, entry.entry_digest)),
            AuditAppendOutcome::DegradedReadOnly { fault, .. } => {
                Err(ServiceLifecycleError::AuditFailClosed {
                    detail: format!("consequential service transition degraded on {fault}"),
                })
            }
        }
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<ServiceLifecycleReceipt>, ServiceLifecycleError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(ServiceLifecycleError::IdempotencyConflict {
                    key: k.as_str().to_string(),
                });
            }
            let mut dedup = retained.receipt.clone();
            dedup.deduplicated = true;
            return Ok(Some(dedup));
        }
        Ok(None)
    }

    fn record_idempotency(
        &mut self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
        receipt: ServiceLifecycleReceipt,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_SERVICE_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedServiceReceipt {
                fingerprint,
                receipt,
            },
        );
    }
}

fn validate_generation(value: &str) -> Result<(), ContractError> {
    if value.len() < 8 || value.len() > 256 {
        return Err(ContractError::InvalidIdentifier);
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(ContractError::InvalidIdentifier);
    }
    for &byte in &bytes[1..] {
        let valid = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b':' | b'+' | b'.' | b'_' | b'-');
        if !valid {
            return Err(ContractError::InvalidIdentifier);
        }
    }
    let lower = value.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| tok == "latest")
    {
        return Err(ContractError::LatestNotResolvable);
    }
    Ok(())
}

fn validate_normalized_abs_path(label: &str, path: &str) -> Result<(), ServiceLifecycleError> {
    if !path.starts_with('/') || path.len() < 2 || path.len() > 512 {
        return Err(ServiceLifecycleError::InvalidSpec {
            detail: format!("{label} must be normalized absolute path (2..=512 bytes)"),
        });
    }
    if path.ends_with('/') || path.contains("//") {
        return Err(ServiceLifecycleError::InvalidSpec {
            detail: format!("{label} must not contain trailing or repeated slashes"),
        });
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            detail: format!(
                "{label} must contain only safe POSIX path characters ([A-Za-z0-9/_.-])"
            ),
        });
    }
    if path
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            detail: format!("{label} contains prohibited '.' or '..' path segment"),
        });
    }
    Ok(())
}

fn ensure_dir_no_symlink(dir: &Path, label: &str) -> Result<(), ServiceLifecycleError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ServiceLifecycleError::PermissionViolation {
                    detail: format!("{label} must be a real directory, never a symlink"),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| ServiceLifecycleError::Daemon {
                detail: format!("failed creating {label}: {err}"),
            })?;
            let meta = fs::symlink_metadata(dir).map_err(|err| ServiceLifecycleError::Daemon {
                detail: format!("failed verifying {label}: {err}"),
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ServiceLifecycleError::PermissionViolation {
                    detail: format!("{label} resolved to non-directory or symlink"),
                });
            }
            Ok(())
        }
        Err(e) => Err(ServiceLifecycleError::Daemon {
            detail: format!("failed inspecting {label}: {e}"),
        }),
    }
}

fn write_regular_file_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), ServiceLifecycleError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ServiceLifecycleError::PermissionViolation {
            detail: format!(
                "refusing to write non-regular or symlink path '{}'",
                path.display()
            ),
        });
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(ServiceLifecycleError::InvalidSpec {
            detail: "target file path lacks valid UTF-8 filename".to_string(),
        });
    };
    let tmp_path = path.with_file_name(format!(".{name}.fss-tmp.{}", std::process::id()));
    if let Ok(meta) = fs::symlink_metadata(&tmp_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ServiceLifecycleError::PermissionViolation {
            detail: "refusing to use symlinked temporary descriptor path".to_string(),
        });
    }
    fs::write(&tmp_path, bytes).map_err(|e| ServiceLifecycleError::Daemon {
        detail: format!("failed writing staging file: {e}"),
    })?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceLifecycleError::Daemon {
            detail: format!("failed atomically replacing regular file: {e}"),
        });
    }
    Ok(())
}

fn remove_regular_file_no_symlink(path: &Path) -> Result<bool, ServiceLifecycleError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ServiceLifecycleError::PermissionViolation {
                    detail: format!(
                        "refusing to remove symlink or non-regular file '{}'",
                        path.display()
                    ),
                });
            }
            fs::remove_file(path).map_err(|e| ServiceLifecycleError::Daemon {
                detail: format!("failed removing regular file: {e}"),
            })?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ServiceLifecycleError::Daemon {
            detail: format!("failed inspecting path for removal: {e}"),
        }),
    }
}

fn compute_install_payload_digest(
    spec_digest: ContentDigest,
    permission_entries: &[PathPermissionEntry],
    descriptor_dir: Option<&Path>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(SERVICE_RECEIPT_TAG);
    enc.text("install-payload");
    enc.digest(spec_digest);
    match descriptor_dir {
        Some(dir) => {
            enc.bool(true);
            enc.text(&dir.to_string_lossy());
        }
        None => enc.bool(false),
    }
    enc.u64(permission_entries.len() as u64);
    for entry in permission_entries {
        enc.text(&entry.path);
        enc.tag(entry.class.tag());
        enc.u64(u64::from(entry.observed_mode));
        enc.u64(u64::from(entry.owner_uid));
    }
    ContentDigest::sha256(&enc.finish())
}

fn compute_start_payload_digest(cfg: &DaemonStartConfig) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(SERVICE_RECEIPT_TAG);
    enc.text("start-payload");
    enc.text(&cfg.manifest.site_id);
    enc.digest(cfg.manifest.digest());
    enc.text(&cfg.principal);
    enc.bool(cfg.enable_ipc);
    match &cfg.root_override {
        Some(p) => {
            enc.bool(true);
            enc.text(&p.to_string_lossy());
        }
        None => enc.bool(false),
    }
    match &cfg.manifest_path {
        Some(p) => {
            enc.bool(true);
            enc.text(&p.to_string_lossy());
        }
        None => enc.bool(false),
    }
    match &cfg.daemon_instance_id {
        Some(id) => {
            enc.bool(true);
            enc.text(id);
        }
        None => enc.bool(false),
    }
    match &cfg.vault_dir {
        Some(p) => {
            enc.bool(true);
            enc.text(&p.to_string_lossy());
        }
        None => enc.bool(false),
    }
    ContentDigest::sha256(&enc.finish())
}

fn is_safe_posix_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_state_snapshot_digest(
    spec: &ServiceSpec,
    state: ServiceLifecycleState,
    last_pid: Option<u32>,
    start_count: u64,
    log_rotation_count: u64,
    crash_recovery_count: u64,
    last_shutdown_receipt_digest: Option<ContentDigest>,
    seen_service_generations: &BTreeSet<String>,
    updated_at: TimestampNs,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(SERVICE_STATE_TAG);
    spec.encode_canonical(&mut enc);
    enc.tag(state.tag());
    match last_pid {
        Some(p) => {
            enc.bool(true);
            enc.u64(u64::from(p));
        }
        None => enc.bool(false),
    }
    enc.u64(start_count);
    enc.u64(log_rotation_count);
    enc.u64(crash_recovery_count);
    encode_opt_digest(&mut enc, last_shutdown_receipt_digest);
    enc.u64(seen_service_generations.len() as u64);
    for generation in seen_service_generations {
        enc.text(generation);
    }
    enc.i128(updated_at.0);
    ContentDigest::sha256(&enc.finish())
}

fn compute_svc_op_fingerprint(
    actor_region: &str,
    op: ServiceLifecycleOp,
    service_generation: &str,
    payload_digest: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(SERVICE_RECEIPT_TAG);
    enc.text("idempotency");
    enc.text(actor_region);
    enc.text(op.as_str());
    enc.text(service_generation);
    enc.digest(payload_digest);
    ContentDigest::sha256(&enc.finish())
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            enc.bool(true);
            enc.digest(v);
        }
        None => enc.bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(platform: ServicePlatform) -> ServiceSpec {
        ServiceSpec {
            service_label: "org.franken.fss.daemon".to_string(),
            site_id: "site:unit-home".to_string(),
            platform,
            service_generation: "service:daemon:v1".to_string(),
            config_generation: "config:home:v1".to_string(),
            binary_path: "/usr/local/bin/fss-daemon".to_string(),
            manifest_path: "/var/lib/fss/site.json".to_string(),
            state_dir: "/var/lib/fss/state".to_string(),
            log_dir: "/var/log/fss".to_string(),
            user_policy: ServiceUserPolicy {
                username: "_fss".to_string(),
                groupname: "_fss".to_string(),
                uid: 501,
                gid: 501,
                umask: 0o027,
            },
            limits: ServiceResourceLimits {
                max_memory_bytes: 512 * 1024 * 1024,
                max_open_files: 4096,
                max_cpu_percent: 200,
                bounded_drain_timeout_ms: 15_000,
                max_log_bytes_per_file: 16 * 1024 * 1024,
                max_rotated_log_files: 8,
            },
        }
    }

    #[test]
    fn renders_all_three_platforms_deterministically_and_rejects_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let gate = PrivacyRedactionGate::new();
        for platform in ServicePlatform::ALL {
            let spec = sample_spec(platform);
            let d1 = render_platform_service_descriptor(&spec, &gate)?;
            let d2 = render_platform_service_descriptor(&spec, &gate)?;
            assert_eq!(d1.content_digest, d2.content_digest);
            assert!(!d1.content.is_empty());
        }

        let mut root_spec = sample_spec(ServicePlatform::LinuxSystemd);
        root_spec.user_policy.username = "root".to_string();
        assert!(matches!(
            root_spec.validate(&gate),
            Err(ServiceLifecycleError::PermissionViolation { .. })
        ));

        let mut latest_spec = sample_spec(ServicePlatform::MacOsLaunchd);
        latest_spec.service_generation = "service:latest".to_string();
        assert!(matches!(
            latest_spec.validate(&gate),
            Err(ServiceLifecycleError::StaleGeneration { .. })
        ));
        Ok(())
    }
}
