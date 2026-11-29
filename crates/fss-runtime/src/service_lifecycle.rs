#![forbid(unsafe_code)]
//! Deterministic pure-Rust service and daemon lifecycle controller (`DOC-019`, `fss-x4a.5.19`).
//!
//! Provides cross-platform service installation, start, stop, status, restart,
//! supervised foreground execution, region-aware shutdown with bounded drain,
//! crash recovery preserving root-last publication, bounded secret-free log
//! rotation, resource-limit enforcement, non-root service-user permission
//! hardening, forward config-generation migration, and canonical binary
//! checkpointing (`SVLC` v1) — composing the real `fss-runtime` and `fss-core`
//! primitives without inventing any parallel authority or obligation vocabulary:
//!
//! - [`AuthorityCx`] + [`RegionTree`] (`ProcessRegion` -> `PropertyRegion` -> `OperationsRegion`)
//!   for explicit capability scoping, cancellation propagation, and `QuiescenceProof` closure.
//! - [`LeaseRegistry`] for exclusive daemon-instance leases and strictly monotone
//!   fencing tokens preventing split-brain dual-daemon execution.
//! - [`CancellationLifecycle`] for deterministic `request -> begin_drain -> worker_done -> drive`
//!   with honest four-valued outcomes (`Completed | Cancelled | Failed | Indeterminate`).
//! - [`crate::obligation::new_obligation`] + [`crate::obligation::tree_report`] for
//!   zero-orphan-work verification and INV-006 indeterminate reconciliation notes.
//! - [`BudgetLedger`] + [`ResourcePressure`] for metered operational cost and pressure
//!   propagation.
//!
//! # Honest Claim Boundary
//!
//! This module proves deterministic pure-Rust service-lifecycle state transitions,
//! hardened platform descriptor generation (`systemd`, `launchd`, Windows SCM,
//! supervised foreground, container init), region-aware bounded drain, lease
//! fencing, root-last crash-tail quarantine, log-rotation disk capping, secret
//! leak refusal, and zero-orphan-work invariants. It does **not** invoke live host
//! `systemctl`, `launchctl`, or Windows SCM daemons directly; host-OS activation
//! remains an operator-executed deployment step over the validated descriptors.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use fss_core::effect::ObligationState;
use fss_core::json_input::{self, Value};
use fss_core::{
    BudgetDimension, BudgetVector, ContentDigest, DigestAlgorithm, EffectState, IdempotencyKey,
    KnowledgeState, OperationId, ProvenanceClass, RegionId, RegionKind, RegionTree,
    ResourcePressure, RootAuthoritySpec, RuntimeGrant, TimestampNs, sha256,
};

use crate::authority::AuthorityCx;
use crate::budget::BudgetLedger;
use crate::cancellation::{CancelOutcome, CancellationLifecycle, DrainStep};
use crate::lease::LeaseRegistry;
use crate::obligation::{ObligationTerminal, new_obligation, tree_report};

/// Registered digest domain for [`ServiceInstallSpec`] (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-SPEC-001`).
pub const SERVICE_LIFECYCLE_SPEC_DOMAIN: &str = "fss.service_lifecycle_spec.v1";
/// Registered digest domain for [`ServiceLifecycleReceipt`] (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-RECEIPT-001`).
pub const SERVICE_LIFECYCLE_RECEIPT_DOMAIN: &str = "fss.service_lifecycle_receipt.v1";
/// Registered digest domain for [`ServiceLifecycleAudit`] (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-AUDIT-001`).
pub const SERVICE_LIFECYCLE_AUDIT_DOMAIN: &str = "fss.service_lifecycle_audit.v1";

/// Canonical binary checkpoint magic (`SVLC`).
pub const SERVICE_CHECKPOINT_MAGIC: [u8; 4] = *b"SVLC";
/// Canonical binary checkpoint format version.
pub const SERVICE_CHECKPOINT_VERSION_V1: u16 = 1;
/// Hard ceiling on checkpoint bytes decoded in one call.
pub const MAX_SERVICE_CHECKPOINT_BYTES: usize = 256 * 1024;
/// Hard ceiling on JSON `ServiceInstallSpec` bytes parsed in one call.
pub const MAX_SERVICE_SPEC_INPUT_BYTES: usize = 256 * 1024;

/// Minimum allowed memory cap (64 MiB).
pub const MIN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum allowed memory cap (64 GiB).
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Minimum allowed open file descriptor cap.
pub const MIN_OPEN_FDS: u32 = 64;
/// Maximum allowed open file descriptor cap.
pub const MAX_OPEN_FDS: u32 = 65_536;
/// Minimum allowed task/PID cap.
pub const MIN_TASKS_CAP: u32 = 8;
/// Maximum allowed task/PID cap.
pub const MAX_TASKS_CAP: u32 = 4_096;
/// Minimum allowed CPU quota percentage (10% of one core).
pub const MIN_CPU_QUOTA_PERCENT: u16 = 10;
/// Maximum allowed CPU quota percentage (16 cores).
pub const MAX_CPU_QUOTA_PERCENT: u16 = 1_600;
/// Minimum allowed bounded drain timeout (100 ms).
pub const MIN_DRAIN_TIMEOUT_NS: u64 = 100_000_000;
/// Maximum allowed bounded drain timeout (300 s).
pub const MAX_DRAIN_TIMEOUT_NS: u64 = 300_000_000_000;
/// Minimum allowed restart burst ceiling.
pub const MIN_RESTART_BURST: u32 = 1;
/// Maximum allowed restart burst ceiling.
pub const MAX_RESTART_BURST: u32 = 20;
/// Minimum rotated log file size (1 MiB).
pub const MIN_LOG_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum single rotated log file size (256 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum rotated log generation count.
pub const MAX_ROTATED_LOG_FILES: u32 = 64;
/// Maximum total disk ceiling for rotated logs (16 GiB).
pub const MAX_TOTAL_LOG_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum retained idempotency receipts before explicit rejection.
pub const MAX_RETAINED_LIFECYCLE_RECEIPTS: usize = 512;
/// Maximum workers registered in one service instance.
pub const MAX_SERVICE_WORKERS: usize = 32;
/// Maximum staged uncommitted spool objects tracked at crash boundary.
pub const MAX_STAGED_SPOOL_OBJECTS: usize = 128;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_digest(bytes: &[u8]) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes))
}

struct HashBuf(Vec<u8>);

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self(Vec::with_capacity(256));
        h.push_str(domain);
        h
    }

    fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(&(s.len() as u64).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }

    fn finish_digest(self) -> ContentDigest {
        sha256_digest(&self.0)
    }

    fn finish_hex(self) -> String {
        format_digest_hex(self.finish_digest())
    }
}

/// Supported host service / daemon management platforms.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ServicePlatform {
    /// Linux `systemd` service unit with hardened sandboxing directives.
    LinuxSystemd,
    /// macOS `launchd` property list (`LaunchDaemon` / `LaunchAgent`).
    MacOsLaunchd,
    /// Windows Service Control Manager (SCM) + Job Object manifest.
    WindowsService,
    /// Direct supervised foreground mode (`fss site run --foreground-supervised`).
    SupervisedForeground,
    /// Non-root PID-1 container init supervisor profile.
    ContainerInit,
    /// Explicitly unsupported host platform (fails closed with repair guidance).
    Unsupported {
        /// Normalized host platform identifier.
        platform_label: String,
    },
}

impl ServicePlatform {
    /// Canonical stable string spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::LinuxSystemd => "linux_systemd",
            Self::MacOsLaunchd => "macos_launchd",
            Self::WindowsService => "windows_service",
            Self::SupervisedForeground => "supervised_foreground",
            Self::ContainerInit => "container_init",
            Self::Unsupported { platform_label } => platform_label.as_str(),
        }
    }

    /// Parse a canonical platform label (unknown labels map to [`Self::Unsupported`]).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw {
            "linux_systemd" => Self::LinuxSystemd,
            "macos_launchd" => Self::MacOsLaunchd,
            "windows_service" => Self::WindowsService,
            "supervised_foreground" => Self::SupervisedForeground,
            "container_init" => Self::ContainerInit,
            other => Self::Unsupported {
                platform_label: other.to_owned(),
            },
        }
    }

    /// Numeric discriminant for canonical binary checkpointing.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::LinuxSystemd => 1,
            Self::MacOsLaunchd => 2,
            Self::WindowsService => 3,
            Self::SupervisedForeground => 4,
            Self::ContainerInit => 5,
            Self::Unsupported { .. } => 255,
        }
    }

    /// Decode a supported platform discriminant from an `SVLC` v1 checkpoint header.
    pub fn from_tag(tag: u8) -> Result<Self, ServiceLifecycleError> {
        match tag {
            1 => Ok(Self::LinuxSystemd),
            2 => Ok(Self::MacOsLaunchd),
            3 => Ok(Self::WindowsService),
            4 => Ok(Self::SupervisedForeground),
            5 => Ok(Self::ContainerInit),
            other => Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: format!("unknown or unsupported service platform tag {other}"),
            }),
        }
    }

    /// Whether this platform is supported for installation and execution.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Unsupported { .. })
    }
}

/// Service user, group, and filesystem permission hardening contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceUserPolicy {
    /// Dedicated non-root service account name (or `NT SERVICE\<name>` on Windows).
    pub service_user: String,
    /// Dedicated non-root service group name.
    pub service_group: String,
    /// Non-zero numeric UID (for Unix/Container platforms; ignored only for Windows virtual accounts).
    pub uid: u32,
    /// Non-zero numeric GID.
    pub gid: u32,
    /// Restrictive umask (world bits `0o007` MUST be masked).
    pub umask_octal: u16,
    /// Directory permission mode for state/spool dirs (`0o700` or `0o750`).
    pub state_dir_mode: u16,
    /// File permission mode for config/metadata files (`0o600` or `0o640`).
    pub config_file_mode: u16,
    /// Kernel privilege escalation lock (`NoNewPrivileges=yes`).
    pub no_new_privileges: bool,
    /// Whether the service expects read-only root filesystem outside explicit state/log paths.
    pub read_only_root_fs: bool,
    /// MUST remain `false`: secrets travel exclusively via `SecretHandle` leases, never unit env.
    pub allow_ambient_secrets_in_env: bool,
}

impl ServiceUserPolicy {
    /// Reference hardened non-root POSIX service user policy.
    #[must_use]
    pub fn hardened_posix_default() -> Self {
        Self {
            service_user: "fss-daemon".to_owned(),
            service_group: "fss-daemon".to_owned(),
            uid: 984,
            gid: 984,
            umask_octal: 0o077,
            state_dir_mode: 0o700,
            config_file_mode: 0o600,
            no_new_privileges: true,
            read_only_root_fs: true,
            allow_ambient_secrets_in_env: false,
        }
    }

    /// Reference hardened Windows virtual service account policy (`NT SERVICE\fss-daemon`).
    #[must_use]
    pub fn hardened_windows_default() -> Self {
        Self {
            service_user: "NT SERVICE\\fss-daemon".to_owned(),
            service_group: "NT SERVICE\\fss-daemon".to_owned(),
            uid: 1001,
            gid: 1001,
            umask_octal: 0o077,
            state_dir_mode: 0o700,
            config_file_mode: 0o600,
            no_new_privileges: true,
            read_only_root_fs: true,
            allow_ambient_secrets_in_env: false,
        }
    }
}

/// Bounded resource and shutdown/restart limits for a supervised daemon.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceResourceLimits {
    /// Hard resident memory ceiling in bytes (`64 MiB..=64 GiB`).
    pub max_memory_bytes: u64,
    /// Open file descriptor ceiling (`64..=65536`).
    pub max_open_fds: u32,
    /// Task/thread/PID ceiling (`8..=4096`).
    pub max_tasks_or_pids: u32,
    /// CPU quota percentage (`10..=1600`).
    pub cpu_quota_percent: u16,
    /// Bounded cooperative shutdown drain timeout in nanoseconds (`100ms..=300s`).
    pub drain_timeout_ns: u64,
    /// Bounded startup readiness timeout in nanoseconds (`100ms..=300s`).
    pub startup_timeout_ns: u64,
    /// Maximum restarts permitted inside `restart_window_ns` (`1..=20`).
    pub max_restart_burst: u32,
    /// Sliding window for restart burst throttling (nanoseconds, `>= 1s`).
    pub restart_window_ns: u64,
    /// Hard staging-spool disk cap in bytes (`>= 16 MiB`).
    pub storage_spool_cap_bytes: u64,
}

impl ServiceResourceLimits {
    /// Reference hardened resource limits.
    #[must_use]
    pub const fn reference_default() -> Self {
        Self {
            max_memory_bytes: 2 * 1024 * 1024 * 1024,
            max_open_fds: 4_096,
            max_tasks_or_pids: 256,
            cpu_quota_percent: 200,
            drain_timeout_ns: 15_000_000_000,
            startup_timeout_ns: 10_000_000_000,
            max_restart_burst: 5,
            restart_window_ns: 60_000_000_000,
            storage_spool_cap_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

/// Bounded, secret-redacted log rotation policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogRotationPolicy {
    /// Absolute dedicated log directory path (no `..` or shell metacharacters).
    pub log_dir: String,
    /// Maximum single log file size before rotation (`1 MiB..=256 MiB`).
    pub max_file_bytes: u64,
    /// Maximum retained rotated archive files (`1..=64`).
    pub max_rotated_files: u32,
    /// Hard cumulative disk cap across active + rotated files (`<= 16 GiB`).
    pub max_total_disk_bytes: u64,
    /// Whether rotated archives are compressed.
    pub compress_rotated: bool,
    /// Mandatory secret-redaction invariant before any log write/rotation (`true`).
    pub redact_secrets_required: bool,
}

impl LogRotationPolicy {
    /// Reference hardened log rotation policy.
    #[must_use]
    pub fn reference_default() -> Self {
        Self {
            log_dir: "/var/log/fss".to_owned(),
            max_file_bytes: 16 * 1024 * 1024,
            max_rotated_files: 8,
            max_total_disk_bytes: 160 * 1024 * 1024,
            compress_rotated: true,
            redact_secrets_required: true,
        }
    }
}

/// Immutable installation specification for one FSS site daemon instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceInstallSpec {
    /// Stable service instance identity (e.g. `"fss-site-home-01"`).
    pub instance_id: String,
    /// Target host supervision platform.
    pub platform: ServicePlatform,
    /// Absolute path to immutable signed FSS binary.
    pub binary_path: String,
    /// Canonical `"sha256:<64-hex>"` digest of the installed binary.
    pub binary_digest: String,
    /// Absolute path to immutable state root directory.
    pub state_dir: String,
    /// Absolute path to immutable config manifest.
    pub config_path: String,
    /// Canonical `"sha256:<64-hex>"` digest of the pinned config file.
    pub config_digest: String,
    /// Pinned non-`"latest"` application generation label.
    pub app_generation: String,
    /// Pinned policy generation number (`>= 1`).
    pub policy_generation: u64,
    /// Pinned configuration generation number (`>= 1`).
    pub config_generation: u64,
    /// Pinned `ContractBasis` digest (`"sha256:<64-hex>"`).
    pub contract_basis_digest: String,
    /// Pinned canonical initial root-last ledger anchor digest (`"sha256:<64-hex>"`).
    pub initial_published_root_digest: String,
    /// Non-root service account & filesystem permission policy.
    pub user_policy: ServiceUserPolicy,
    /// Hardened resource, timeout, and restart-burst bounds.
    pub resource_limits: ServiceResourceLimits,
    /// Bounded, secret-redacted log rotation policy.
    pub log_rotation: LogRotationPolicy,
    /// Registered worker subsystem names owned by this daemon's region tree.
    pub workers: Vec<String>,
    /// Explicit lease TTL for exclusive daemon ownership (nanoseconds, `>= 1s`).
    pub lease_ttl_ns: u64,
    /// Explicitly rejects laboratory-tainted digests (`INV-032`) when `false` (mandatory for prod).
    pub allow_lab_tainted_artifacts: bool,
}

impl ServiceInstallSpec {
    /// Canonical domain-separated SHA-256 digest (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-SPEC-001`).
    #[must_use]
    pub fn canonical_digest(&self) -> String {
        let mut h = HashBuf::new(SERVICE_LIFECYCLE_SPEC_DOMAIN);
        h.push_str(&self.instance_id);
        h.push_str(self.platform.as_str());
        h.push_str(&self.binary_path);
        h.push_str(&self.binary_digest);
        h.push_str(&self.state_dir);
        h.push_str(&self.config_path);
        h.push_str(&self.config_digest);
        h.push_str(&self.app_generation);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_str(&self.contract_basis_digest);
        h.push_str(&self.initial_published_root_digest);
        h.push_str(&self.user_policy.service_user);
        h.push_str(&self.user_policy.service_group);
        h.push_u32(self.user_policy.uid);
        h.push_u32(self.user_policy.gid);
        h.push_u16(self.user_policy.umask_octal);
        h.push_u16(self.user_policy.state_dir_mode);
        h.push_u16(self.user_policy.config_file_mode);
        h.push_bool(self.user_policy.no_new_privileges);
        h.push_bool(self.user_policy.read_only_root_fs);
        h.push_bool(self.user_policy.allow_ambient_secrets_in_env);
        h.push_u64(self.resource_limits.max_memory_bytes);
        h.push_u32(self.resource_limits.max_open_fds);
        h.push_u32(self.resource_limits.max_tasks_or_pids);
        h.push_u16(self.resource_limits.cpu_quota_percent);
        h.push_u64(self.resource_limits.drain_timeout_ns);
        h.push_u64(self.resource_limits.startup_timeout_ns);
        h.push_u32(self.resource_limits.max_restart_burst);
        h.push_u64(self.resource_limits.restart_window_ns);
        h.push_u64(self.resource_limits.storage_spool_cap_bytes);
        h.push_str(&self.log_rotation.log_dir);
        h.push_u64(self.log_rotation.max_file_bytes);
        h.push_u32(self.log_rotation.max_rotated_files);
        h.push_u64(self.log_rotation.max_total_disk_bytes);
        h.push_bool(self.log_rotation.compress_rotated);
        h.push_bool(self.log_rotation.redact_secrets_required);
        let mut sorted_workers = self.workers.clone();
        sorted_workers.sort();
        h.push_u64(sorted_workers.len() as u64);
        for w in &sorted_workers {
            h.push_str(w);
        }
        h.push_u64(self.lease_ttl_ns);
        h.push_bool(self.allow_lab_tainted_artifacts);
        h.finish_hex()
    }
}

/// Deterministic platform unit / plist / service manifest produced on install.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenderedPlatformUnit {
    /// Target platform that owns this descriptor.
    pub platform: ServicePlatform,
    /// Recommended installation path on the target OS.
    pub descriptor_path: String,
    /// Rendered deterministic, hardened descriptor body (proven free of secrets and injection).
    pub content: String,
    /// Canonical `"sha256:<64-hex>"` digest of `content`.
    pub content_digest: String,
    /// Explicit non-authority reminder: rendering does not mutate the host OS.
    pub host_activation_performed: bool,
}

/// Lifecycle state of one managed FSS service instance.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ServiceState {
    /// No validated unit/config is currently installed.
    NotInstalled,
    /// Installed and quiescent with zero active workers and zero leaked obligations.
    InstalledStopped,
    /// Active background daemon holding exclusive lease and open region tree.
    Running,
    /// Active supervised foreground daemon (`fss site run --foreground-supervised`).
    SupervisedForegroundRunning,
    /// Shutdown drain requested and actively awaiting cooperative worker closure.
    Draining,
    /// Host crashed mid-execution; uncommitted staged tail & stale lease require `crash_recover`.
    CrashRecoveryPending,
    /// Bounded drain timed out with non-cooperative worker(s); explicit reconciliation required.
    IndeterminateReconciliationRequired,
    /// Cleanly uninstalled after full quiescence.
    Uninstalled,
}

impl ServiceState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::InstalledStopped => "installed_stopped",
            Self::Running => "running",
            Self::SupervisedForegroundRunning => "supervised_foreground_running",
            Self::Draining => "draining",
            Self::CrashRecoveryPending => "crash_recovery_pending",
            Self::IndeterminateReconciliationRequired => "indeterminate_reconciliation_required",
            Self::Uninstalled => "uninstalled",
        }
    }

    /// Numeric discriminant for canonical binary checkpointing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NotInstalled => 0,
            Self::InstalledStopped => 1,
            Self::Running => 2,
            Self::SupervisedForegroundRunning => 3,
            Self::Draining => 4,
            Self::CrashRecoveryPending => 5,
            Self::IndeterminateReconciliationRequired => 6,
            Self::Uninstalled => 7,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ServiceLifecycleError> {
        match tag {
            0 => Ok(Self::NotInstalled),
            1 => Ok(Self::InstalledStopped),
            2 => Ok(Self::Running),
            3 => Ok(Self::SupervisedForegroundRunning),
            4 => Ok(Self::Draining),
            5 => Ok(Self::CrashRecoveryPending),
            6 => Ok(Self::IndeterminateReconciliationRequired),
            7 => Ok(Self::Uninstalled),
            other => Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: format!("unknown service state tag {other}"),
            }),
        }
    }
}

/// Lifecycle command kind recorded in every transition receipt.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ServiceCommandKind {
    /// Validate spec, render hardened platform unit, and register stopped instance.
    Install,
    /// Acquire exclusive lease, construct region tree, and start background daemon.
    Start,
    /// Acquire exclusive lease, construct region tree, and run supervised foreground mode.
    SupervisedForegroundStart,
    /// Read-only status inspection.
    Status,
    /// Region-aware shutdown with bounded cooperative worker drain.
    Stop,
    /// Bounded stop followed by generation-revalidated start with strictly higher fence.
    Restart,
    /// Reconcile dirty crash state: quarantine uncommitted staging tail and revoke stale lease.
    CrashRecover,
    /// Enforce bounded, secret-free log rotation and disk cap pruning.
    RotateLogs,
    /// Forward config-generation migration (strictly increasing generation).
    MigrateConfig,
    /// Cleanly uninstall a stopped, quiescent service instance.
    Uninstall,
}

impl ServiceCommandKind {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Start => "start",
            Self::SupervisedForegroundStart => "supervised_foreground_start",
            Self::Status => "status",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::CrashRecover => "crash_recover",
            Self::RotateLogs => "rotate_logs",
            Self::MigrateConfig => "migrate_config",
            Self::Uninstall => "uninstall",
        }
    }
}

/// Explicit caller authority envelope required by every lifecycle operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCommandAuthority {
    /// Operator or agent principal identity.
    pub principal: String,
    /// Trace identity for end-to-end audit linkage.
    pub trace_id: String,
    /// Stable operation identity.
    pub operation_id: OperationId,
    /// Idempotency key for safe retries and duplicate detection.
    pub idempotency_key: IdempotencyKey,
    /// Explicit set of granted `RuntimeGrant` capabilities held by the caller.
    pub grants: BTreeSet<RuntimeGrant>,
    /// Expected `ContractBasis` digest (`"sha256:<64-hex>"`).
    pub expected_contract_basis_digest: String,
    /// Expected configuration generation (`>= 1`).
    pub expected_config_generation: u64,
    /// Explicit caller-supplied timestamp (nanoseconds; no ambient clock).
    pub now_ns: u64,
}

/// One uncommitted staged spool object present when a dirty host crash occurs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedSpoolObject {
    /// Stable object identifier in staging spool.
    pub object_id: String,
    /// Canonical digest of staged bytes.
    pub object_digest: String,
    /// Size in bytes.
    pub byte_len: u64,
}

/// Explicit log batch submitted to [`ServiceDaemonController::rotate_logs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogWriteBatch {
    /// Size of newly appended sanitized log bytes.
    pub appended_bytes: u64,
    /// Representative log lines verified by the secret-redaction guard.
    pub sample_lines: Vec<String>,
}

/// Snapshot of bounded log rotation storage state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogRotationState {
    /// Current active log file byte size.
    pub active_file_bytes: u64,
    /// Sizes of rotated archive files from newest (`.1`) to oldest (`.N`).
    pub rotated_file_sizes: Vec<u64>,
    /// Total cumulative bytes across active and rotated files.
    pub total_disk_bytes: u64,
    /// Number of rotation cycles completed.
    pub rotations_completed: u64,
    /// Number of oldest rotated files pruned to enforce count or total-disk bounds.
    pub files_pruned_total: u64,
}

/// Detailed simulation inputs for one shutdown/restart drain schedule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrainSchedule {
    /// Workers that cooperatively exit before `drain_timeout_ns` (sorted/validated).
    pub cooperative_workers: Vec<String>,
    /// Elapsed time (ns) from drain start to final drain poll.
    pub elapsed_drain_ns: u64,
    /// Optional durable reconciliation note required if any worker strands (`INV-006`).
    pub indeterminate_reconciliation_note: Option<String>,
}

/// Orthogonal, sealed receipt returned by every mutating lifecycle transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceLifecycleReceipt {
    /// Managed instance identity.
    pub instance_id: String,
    /// Command executed.
    pub command: ServiceCommandKind,
    /// Idempotency key bound to this receipt.
    pub idempotency_key: String,
    /// State prior to transition.
    pub previous_state: ServiceState,
    /// State after transition.
    pub new_state: ServiceState,
    /// Orthogonal knowledge state (`Known`, `Indeterminate`, `Stale`, etc.).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Observed`, `Policy`, `Derived`, etc.).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal effect state (`Verified`, `Failed`, `Indeterminate`, `Cancelled`).
    pub effect_state: EffectState,
    /// Orthogonal obligation terminal state (`Verified`, `Cancelled`, `Indeterminate`, `Failed`).
    pub obligation_state: ObligationState,
    /// Active or newly issued monotone lease fence token (`None` when stopped/uninstalled).
    pub lease_fence: Option<u64>,
    /// Canonical `QuiescenceProof` digest when a region tree cleanly finalized.
    pub quiescence_proof_digest: Option<String>,
    /// Canonical published root-last anchor preserved across this transition.
    pub published_root_digest: String,
    /// Count of uncommitted staged objects quarantined during crash recovery.
    pub quarantined_staged_objects: u64,
    /// Count of leaked pending obligations reported by `tree_report` (MUST be 0 on clean transitions).
    pub leaked_obligations_count: u64,
    /// Workers that failed to drain within `drain_timeout_ns` (empty on clean drain).
    pub stranded_workers: Vec<String>,
    /// Current resource pressure derived from real [`BudgetLedger`].
    pub resource_pressure: ResourcePressure,
    /// Pinned configuration generation active at this receipt.
    pub config_generation: u64,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: String,
    /// Whether this response was served idempotently from an identical prior request.
    pub replayed_idempotently: bool,
    /// Whether explicit reconciliation is required before starting/uninstalling.
    pub reconciliation_required: bool,
    /// Actionable, secret-free operator/agent repair or next-step guidance.
    pub repair_guidance: String,
    /// Explicit timestamp (nanoseconds).
    pub timestamp_ns: u64,
    /// Canonical SHA-256 receipt digest (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-RECEIPT-001`).
    pub receipt_digest: String,
}

/// Read-only status projection returned by [`ServiceDaemonController::status`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceStatusSnapshot {
    /// Managed instance identity.
    pub instance_id: String,
    /// Target host platform.
    pub platform: ServicePlatform,
    /// Current lifecycle state.
    pub state: ServiceState,
    /// Orthogonal epistemic knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance_class: ProvenanceClass,
    /// Current pinned spec digest.
    pub spec_digest: String,
    /// Current pinned config generation.
    pub config_generation: u64,
    /// Active monotone lease fence token, if held.
    pub active_lease_fence: Option<u64>,
    /// Active worker IDs inside the live region tree.
    pub active_workers: Vec<String>,
    /// Count of pending leaked obligations from `tree_report`.
    pub leaked_obligations_count: u64,
    /// Count of indeterminate obligations backed by INV-006 reconciliation notes.
    pub indeterminate_with_note_count: u64,
    /// Count of staged uncommitted spool objects awaiting crash quarantine.
    pub staged_uncommitted_count: u64,
    /// Root-last canonical published anchor digest.
    pub published_root_digest: String,
    /// Bounded log rotation state.
    pub log_rotation_state: LogRotationState,
    /// Current metered resource pressure.
    pub resource_pressure: ResourcePressure,
    /// Valid next lifecycle affordances from this state.
    pub valid_next_commands: Vec<ServiceCommandKind>,
    /// Explicit, secret-free guidance.
    pub guidance: String,
}

/// Terminal or post-recovery lifecycle audit summary (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-AUDIT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceLifecycleAudit {
    /// Managed instance identity.
    pub instance_id: String,
    /// Target platform.
    pub platform: ServicePlatform,
    /// Pinned configuration generation.
    pub config_generation: u64,
    /// Current lifecycle state.
    pub state: ServiceState,
    /// Total leaked pending obligations observed across the region tree.
    pub leaked_obligations_count: u64,
    /// Total indeterminate obligations without reconciliation note (MUST be `0`).
    pub indeterminate_without_note_count: u64,
    /// Preserved root-last published anchor digest.
    pub published_root_digest: String,
    /// Total quarantined uncommitted staging objects across recoveries.
    pub total_quarantined_staged_objects: u64,
    /// Current total disk bytes consumed by logs (`<= max_total_disk_bytes`).
    pub total_log_disk_bytes: u64,
    /// Proof lock confirming rendered units and diagnostics passed zero-secret inspection.
    pub zero_secret_leak_verified: bool,
    /// Proof lock confirming zero host OS side effects occurred inside pure-Rust control plane.
    pub host_activation_performed: bool,
    /// Canonical SHA-256 audit digest (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-AUDIT-001`).
    pub audit_digest: String,
}

/// Typed, actionable service lifecycle refusal (never null or silent fallback).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceLifecycleError {
    /// Platform is unsupported; caller receives explicit supported alternatives.
    UnsupportedPlatform {
        /// Rejected platform label.
        platform: String,
        /// Safe repair guidance.
        guidance: String,
    },
    /// Required capability grant is missing from caller authority.
    Unauthorized {
        /// Missing registered capability.
        required_grant: RuntimeGrant,
        /// Actionable guidance.
        guidance: String,
    },
    /// Specification violated security, permission, resource, or path invariants.
    InvalidSpec {
        /// Violated field or rule.
        field: String,
        /// Actionable repair detail.
        detail: String,
    },
    /// Forbidden `"latest"` generation label or stale/downgraded generation rejected.
    GenerationMismatch {
        /// Expected generation or rule.
        expected: u64,
        /// Presented generation.
        presented: u64,
        /// Actionable rebase guidance.
        guidance: String,
    },
    /// Caller `ContractBasis` digest drifted from the installed service basis.
    StaleContractBasis {
        /// Installed canonical basis digest.
        expected: String,
        /// Presented basis digest.
        presented: String,
    },
    /// Secret or credential material detected in config, descriptor, or log payload.
    SecretLeakRefused {
        /// Location where the secret pattern was caught.
        surface: String,
        /// Redacted rule label (never echoes the secret!).
        rule: String,
    },
    /// Same idempotency key reused with a conflicting request payload.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: String,
    },
    /// Operation not permitted in current lifecycle state (includes repair guidance).
    IllegalStateTransition {
        /// Current state.
        from: ServiceState,
        /// Attempted command.
        command: ServiceCommandKind,
        /// Actionable repair guidance.
        guidance: String,
    },
    /// Exclusive daemon lease already held (split-brain dual-daemon prevention) or stale fence.
    LeaseConflict {
        /// Typed detail from [`LeaseRegistry`].
        detail: String,
    },
    /// Restart burst ceiling reached within the configured window.
    RestartBurstExceeded {
        /// Restarts recorded in the current window.
        recent_restarts: u32,
        /// Configured ceiling.
        max_restart_burst: u32,
        /// Window duration in nanoseconds.
        restart_window_ns: u64,
    },
    /// Operational budget exhausted in a named dimension.
    BudgetExhausted {
        /// Exhausted dimension.
        dimension: BudgetDimension,
        /// Detail.
        detail: String,
    },
    /// Caller timestamp regressed behind the controller's last recorded event time.
    ClockRegression {
        /// Last recorded timestamp (ns).
        last_ns: u64,
        /// Rejected earlier timestamp (ns).
        presented_ns: u64,
    },
    /// Underlying `RegionTree` / `AuthorityCx` refused a transition.
    RuntimeRegionFailure {
        /// Non-secret diagnostic detail.
        detail: String,
    },
    /// Binary checkpoint failed magic, version, bounds, or SHA-256 integrity validation.
    CheckpointCorrupt {
        /// Exact failure reason.
        detail: String,
    },
}

impl ServiceLifecycleError {
    /// Stable, secret-free machine error identifier for CLI and audit diagnostics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform { .. } => "ERR-SERVICE-PLATFORM-001",
            Self::Unauthorized { .. } => "ERR-SERVICE-AUTH-001",
            Self::InvalidSpec { .. } => "ERR-SERVICE-SPEC-001",
            Self::GenerationMismatch { .. } => "ERR-SERVICE-GENERATION-001",
            Self::StaleContractBasis { .. } => "ERR-SERVICE-BASIS-001",
            Self::SecretLeakRefused { .. } => "ERR-SERVICE-SECRET-001",
            Self::IdempotencyConflict { .. } => "ERR-SERVICE-IDEMPOTENCY-001",
            Self::IllegalStateTransition { .. } => "ERR-SERVICE-STATE-001",
            Self::LeaseConflict { .. } => "ERR-SERVICE-LEASE-001",
            Self::RestartBurstExceeded { .. } => "ERR-SERVICE-BURST-001",
            Self::BudgetExhausted { .. } => "ERR-SERVICE-BUDGET-001",
            Self::ClockRegression { .. } => "ERR-SERVICE-CLOCK-001",
            Self::RuntimeRegionFailure { .. } => "ERR-SERVICE-REGION-001",
            Self::CheckpointCorrupt { .. } => "ERR-SERVICE-CHECKPOINT-001",
        }
    }
}

impl fmt::Display for ServiceLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform { platform, guidance } => {
                write!(f, "unsupported service platform '{platform}': {guidance}")
            }
            Self::Unauthorized {
                required_grant,
                guidance,
            } => write!(
                f,
                "unauthorized service command (missing {}): {guidance}",
                required_grant.as_str()
            ),
            Self::InvalidSpec { field, detail } => {
                write!(f, "invalid service spec field '{field}': {detail}")
            }
            Self::GenerationMismatch {
                expected,
                presented,
                guidance,
            } => write!(
                f,
                "generation mismatch (expected {expected}, presented {presented}): {guidance}"
            ),
            Self::StaleContractBasis {
                expected,
                presented,
            } => write!(
                f,
                "stale ContractBasis digest (expected {expected}, presented {presented}); resnapshot and rebase"
            ),
            Self::SecretLeakRefused { surface, rule } => {
                write!(
                    f,
                    "secret material refused on surface '{surface}' (rule: {rule})"
                )
            }
            Self::IdempotencyConflict { idempotency_key } => {
                write!(
                    f,
                    "idempotency conflict for key '{idempotency_key}': payload differs from original command"
                )
            }
            Self::IllegalStateTransition {
                from,
                command,
                guidance,
            } => write!(
                f,
                "illegal transition from {} via {}: {guidance}",
                from.as_str(),
                command.as_str()
            ),
            Self::LeaseConflict { detail } => write!(f, "service lease conflict: {detail}"),
            Self::RestartBurstExceeded {
                recent_restarts,
                max_restart_burst,
                restart_window_ns,
            } => write!(
                f,
                "restart burst limit reached ({recent_restarts}/{max_restart_burst} within {restart_window_ns}ns); inspect diagnostics before restarting"
            ),
            Self::BudgetExhausted { dimension, detail } => {
                write!(
                    f,
                    "service budget exhausted in {}: {detail}",
                    dimension.as_str()
                )
            }
            Self::ClockRegression {
                last_ns,
                presented_ns,
            } => write!(
                f,
                "caller clock regression: presented {presented_ns}ns < last {last_ns}ns"
            ),
            Self::RuntimeRegionFailure { detail } => {
                write!(f, "runtime region failure: {detail}")
            }
            Self::CheckpointCorrupt { detail } => {
                write!(f, "corrupt SVLC service checkpoint: {detail}")
            }
        }
    }
}

impl std::error::Error for ServiceLifecycleError {}

/// Serializable snapshot of controller state for `SVLC` binary checkpointing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceLifecycleCheckpoint {
    /// Managed instance identity.
    pub instance_id: String,
    /// Platform discriminant.
    pub platform_tag: u8,
    /// Lifecycle state.
    pub state: ServiceState,
    /// Pinned spec digest.
    pub spec_digest: String,
    /// Pinned config generation.
    pub config_generation: u64,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: String,
    /// Preserved root-last published anchor digest.
    pub published_root_digest: String,
    /// Last active or issued monotone lease fence.
    pub last_lease_fence: u64,
    /// Last observed caller timestamp (ns).
    pub last_timestamp_ns: u64,
    /// Cumulative quarantined staged objects across crash recoveries.
    pub total_quarantined_staged_objects: u64,
    /// Total log disk bytes.
    pub total_log_disk_bytes: u64,
    /// Total completed log rotations.
    pub rotations_completed: u64,
    /// Pending staged uncommitted object count.
    pub staged_uncommitted_count: u64,
}

#[derive(Clone, Debug)]
struct RetainedIdempotencyEntry {
    request_fingerprint: String,
    receipt: ServiceLifecycleReceipt,
}

struct ActiveRuntimeInstance {
    tree: RegionTree,
    process_cx: AuthorityCx,
    property_cx: AuthorityCx,
    ops_cx: AuthorityCx,
    lease_id: String,
    lease_fence: u64,
    lifecycle_obligation_id: fss_core::ObligationId,
    active_workers: Vec<String>,
}

/// Deterministic, explicit-authority service and daemon lifecycle controller (`DOC-019`).
pub struct ServiceDaemonController {
    spec: Option<ServiceInstallSpec>,
    rendered_unit: Option<RenderedPlatformUnit>,
    state: ServiceState,
    leases: LeaseRegistry,
    budget: BudgetLedger,
    active: Option<ActiveRuntimeInstance>,
    published_root_digest: String,
    staged_uncommitted: Vec<StagedSpoolObject>,
    crashed_lease_id: Option<String>,
    crashed_fence: Option<u64>,
    total_quarantined_staged_objects: u64,
    last_lease_fence: u64,
    last_timestamp_ns: u64,
    restart_timestamps_ns: VecDeque<u64>,
    log_state: LogRotationState,
    idempotency_ledger: BTreeMap<String, RetainedIdempotencyEntry>,
    indeterminate_note: Option<String>,
    stranded_workers: Vec<String>,
}

impl ServiceDaemonController {
    /// Create a fresh, uninstalled lifecycle controller with an explicit operational budget.
    #[must_use]
    pub fn new(operational_budget: BudgetVector) -> Self {
        Self {
            spec: None,
            rendered_unit: None,
            state: ServiceState::NotInstalled,
            leases: LeaseRegistry::new(),
            budget: BudgetLedger::new(operational_budget),
            active: None,
            published_root_digest: String::new(),
            staged_uncommitted: Vec::new(),
            crashed_lease_id: None,
            crashed_fence: None,
            total_quarantined_staged_objects: 0,
            last_lease_fence: 0,
            last_timestamp_ns: 0,
            restart_timestamps_ns: VecDeque::new(),
            log_state: LogRotationState {
                active_file_bytes: 0,
                rotated_file_sizes: Vec::new(),
                total_disk_bytes: 0,
                rotations_completed: 0,
                files_pruned_total: 0,
            },
            idempotency_ledger: BTreeMap::new(),
            indeterminate_note: None,
            stranded_workers: Vec::new(),
        }
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ServiceState {
        self.state
    }

    /// Rendered platform unit descriptor, if installed.
    #[must_use]
    pub fn rendered_unit(&self) -> Option<&RenderedPlatformUnit> {
        self.rendered_unit.as_ref()
    }

    /// Read-only view of the underlying `LeaseRegistry` for independent fence verification.
    #[must_use]
    pub const fn lease_registry(&self) -> &LeaseRegistry {
        &self.leases
    }

    /// Check whether a presented fence token is currently valid for this service's exclusive resource.
    pub fn verify_active_fence(
        &mut self,
        fence: u64,
        now_ns: u64,
    ) -> Result<(), ServiceLifecycleError> {
        let resource = self.lease_resource_name()?;
        self.leases
            .check_fence(&resource, fence, TimestampNs(i128::from(now_ns)))
            .map_err(|e| ServiceLifecycleError::LeaseConflict {
                detail: e.to_string(),
            })
    }

    /// Install a validated, hardened cross-platform service specification.
    pub fn install(
        &mut self,
        auth: &ServiceCommandAuthority,
        spec: ServiceInstallSpec,
    ) -> Result<(ServiceLifecycleReceipt, RenderedPlatformUnit), ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::RepairPrepare,
            "grant CAP-REPAIR-PREPARE-001 to stage service installation",
        )?;
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to commit service installation",
        )?;
        validate_install_spec(&spec)?;
        if auth.expected_contract_basis_digest != spec.contract_basis_digest {
            return Err(ServiceLifecycleError::StaleContractBasis {
                expected: spec.contract_basis_digest.clone(),
                presented: auth.expected_contract_basis_digest.clone(),
            });
        }
        if auth.expected_config_generation != spec.config_generation {
            return Err(ServiceLifecycleError::GenerationMismatch {
                expected: spec.config_generation,
                presented: auth.expected_config_generation,
                guidance:
                    "align command expected_config_generation with the pinned ServiceInstallSpec"
                        .to_owned(),
            });
        }

        let spec_digest = spec.canonical_digest();
        let req_fp = fingerprint_request(
            ServiceCommandKind::Install,
            &spec.instance_id,
            &spec_digest,
            auth.expected_config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            if self.rendered_unit.is_none() {
                return Err(ServiceLifecycleError::IllegalStateTransition {
                    from: self.state,
                    command: ServiceCommandKind::Install,
                    guidance: "service descriptor absent after prior uninstall; install with a new idempotency key".to_owned(),
                });
            }
            let unit = render_platform_unit(&spec)?;
            return Ok((replayed, unit));
        }
        self.check_clock(auth.now_ns)?;

        if !matches!(
            self.state,
            ServiceState::NotInstalled | ServiceState::Uninstalled
        ) {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::Install,
                guidance: "stop and uninstall existing instance or use migrate_config for generation upgrades".to_owned(),
            });
        }

        let unit = render_platform_unit(&spec)?;
        validate_no_secret_leak("rendered_platform_unit", &unit.content)?;
        self.ensure_receipt_capacity(1)?;
        self.debit_budget(25, 16_384, 2)?;

        let prev = self.state;
        self.published_root_digest = spec.initial_published_root_digest.clone();
        self.spec = Some(spec.clone());
        self.rendered_unit = Some(unit.clone());
        self.state = ServiceState::InstalledStopped;
        self.last_timestamp_ns = auth.now_ns;

        let receipt = self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::Install,
                previous_state: prev,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Policy,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: None,
                quiescence_proof_digest: None,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "descriptor validated at '{}' (host_activation_performed=false); run start or start_supervised_foreground",
                    unit.descriptor_path
                ),
            },
        )?;
        Ok((receipt, unit))
    }

    /// Start the installed daemon in background mode under an exclusive lease and region tree.
    pub fn start(
        &mut self,
        auth: &ServiceCommandAuthority,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        self.start_internal(auth, false)
    }

    /// Start the installed daemon in direct supervised foreground mode (`fss site run --foreground-supervised`).
    pub fn start_supervised_foreground(
        &mut self,
        auth: &ServiceCommandAuthority,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        self.start_internal(auth, true)
    }

    fn start_internal(
        &mut self,
        auth: &ServiceCommandAuthority,
        foreground: bool,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let cmd = if foreground {
            ServiceCommandKind::SupervisedForegroundStart
        } else {
            ServiceCommandKind::Start
        };
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to start service",
        )?;
        require_grant(
            auth,
            RuntimeGrant::LedgerAppend,
            "grant CAP-LEDGER-APPEND-001 to open service lifecycle ledger anchor",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        let req_fp = fingerprint_request(
            cmd,
            &spec.instance_id,
            &self.published_root_digest,
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok(replayed);
        }
        self.check_clock(auth.now_ns)?;

        match self.state {
            ServiceState::InstalledStopped => {}
            ServiceState::CrashRecoveryPending => {
                return Err(ServiceLifecycleError::IllegalStateTransition {
                    from: self.state,
                    command: cmd,
                    guidance: "dirty crash tail detected; invoke crash_recover to quarantine uncommitted staged objects and revoke stale fence before starting".to_owned(),
                });
            }
            ServiceState::IndeterminateReconciliationRequired => {
                return Err(ServiceLifecycleError::IllegalStateTransition {
                    from: self.state,
                    command: cmd,
                    guidance: "prior drain timed out with stranded worker(s); invoke crash_recover to reconcile indeterminate obligations before starting".to_owned(),
                });
            }
            ServiceState::Running | ServiceState::SupervisedForegroundRunning => {
                return Err(ServiceLifecycleError::LeaseConflict {
                    detail: format!(
                        "service '{}' already active under exclusive lease fence {}",
                        spec.instance_id, self.last_lease_fence
                    ),
                });
            }
            other => {
                return Err(ServiceLifecycleError::IllegalStateTransition {
                    from: other,
                    command: cmd,
                    guidance: "service must be installed_stopped before starting".to_owned(),
                });
            }
        }

        self.ensure_receipt_capacity(1)?;
        self.debit_budget(40, 32_768, 3)?;
        let now = TimestampNs(i128::from(auth.now_ns));
        let resource = format!("service:{}", spec.instance_id);
        let holder = format!("region:process:{}", spec.instance_id);
        let lease = match self
            .leases
            .acquire(&resource, &holder, Some(spec.lease_ttl_ns), now)
        {
            Ok(lease) => lease,
            Err(e) => {
                self.refund_budget(40, 32_768, 3);
                return Err(ServiceLifecycleError::LeaseConflict {
                    detail: e.to_string(),
                });
            }
        };

        let active_instance = match build_active_runtime_instance(
            &spec,
            auth,
            &lease.id,
            lease.fence,
            now,
            self.budget.remaining(),
        ) {
            Ok(instance) => instance,
            Err(err) => {
                let _ = self.leases.release(&lease.id);
                self.refund_budget(40, 32_768, 3);
                return Err(err);
            }
        };

        let prev = self.state;
        self.last_lease_fence = lease.fence;
        self.active = Some(active_instance);
        self.state = if foreground {
            ServiceState::SupervisedForegroundRunning
        } else {
            ServiceState::Running
        };
        self.last_timestamp_ns = auth.now_ns;

        self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: cmd,
                previous_state: prev,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Observed,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Pending,
                lease_fence: Some(lease.fence),
                quiescence_proof_digest: None,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "daemon active under exclusive lease fence {} ({} workers owned in ProcessRegion)",
                    lease.fence,
                    spec.workers.len()
                ),
            },
        )
    }

    /// Region-aware shutdown with bounded cooperative worker drain and `QuiescenceProof` closure.
    ///
    /// Non-cooperative workers that fail to exit within `resource_limits.drain_timeout_ns`
    /// never manufacture a fake clean stop: the controller transitions to
    /// [`ServiceState::IndeterminateReconciliationRequired`], records an INV-006 durable
    /// reconciliation note, and revokes the active lease fence immediately.
    pub fn stop(
        &mut self,
        auth: &ServiceCommandAuthority,
        schedule: &DrainSchedule,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::AgentCancel,
            "grant CAP-AGENT-CANCEL-001 to initiate region-aware drain",
        )?;
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to finalize service shutdown",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        let req_fp = fingerprint_request(
            ServiceCommandKind::Stop,
            &spec.instance_id,
            &fingerprint_drain_schedule(schedule),
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok(replayed);
        }
        self.check_clock(auth.now_ns)?;

        if !matches!(
            self.state,
            ServiceState::Running | ServiceState::SupervisedForegroundRunning
        ) {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::Stop,
                guidance: "service is not currently running; inspect status before stopping"
                    .to_owned(),
            });
        }

        self.ensure_receipt_capacity(1)?;
        let active_workers = &self
            .active
            .as_ref()
            .ok_or_else(|| ServiceLifecycleError::RuntimeRegionFailure {
                detail: "active runtime instance missing during stop".to_owned(),
            })?
            .active_workers;
        validate_drain_schedule(active_workers, schedule)?;

        self.debit_budget(35, 16_384, 2)?;
        let prev = self.state;
        self.state = ServiceState::Draining;

        let mut active =
            self.active
                .take()
                .ok_or_else(|| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: "active runtime instance missing during stop".to_owned(),
                })?;

        let drain_start_ns = auth.now_ns;
        let drain_end_ns = drain_start_ns.saturating_add(schedule.elapsed_drain_ns);
        let start_ts = TimestampNs(i128::from(drain_start_ns));
        let end_ts = TimestampNs(i128::from(drain_end_ns));

        // 1. Propagate cancellation down the real canonical RegionTree (request -> drain).
        active
            .process_cx
            .request_cancellation(&mut active.tree, start_ts)
            .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                detail: e.to_string(),
            })?;
        active
            .ops_cx
            .begin_drain(&mut active.tree, start_ts)
            .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                detail: e.to_string(),
            })?;
        active
            .property_cx
            .begin_drain(&mut active.tree, start_ts)
            .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                detail: e.to_string(),
            })?;
        active
            .process_cx
            .begin_drain(&mut active.tree, start_ts)
            .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                detail: e.to_string(),
            })?;

        // 2. Drive the real deterministic CancellationLifecycle over registered workers.
        let mut cancel_sm = CancellationLifecycle::new(
            active.active_workers.clone(),
            spec.resource_limits.drain_timeout_ns,
        );
        cancel_sm.request(drain_start_ns);
        cancel_sm.begin_drain(drain_start_ns);

        for worker in &schedule.cooperative_workers {
            cancel_sm
                .worker_done(worker)
                .map_err(|e| ServiceLifecycleError::InvalidSpec {
                    field: "drain_schedule.cooperative_workers".to_owned(),
                    detail: e.to_string(),
                })?;
        }

        let step = cancel_sm.drive(drain_end_ns);
        let outcome = match step {
            DrainStep::Finalized(outcome) => outcome,
            DrainStep::Pending(pending) => CancelOutcome::Indeterminate {
                reason: format!(
                    "{} worker(s) still pending after {}ns drain poll: {}",
                    pending.len(),
                    schedule.elapsed_drain_ns,
                    pending.join(",")
                ),
            },
            DrainStep::NotDraining => CancelOutcome::Indeterminate {
                reason: "drain state machine did not enter draining phase".to_owned(),
            },
        };

        self.last_timestamp_ns = drain_end_ns;

        if outcome.is_terminal_clean() {
            // Cooperative drain succeeded within bound -> resolve obligation, finalize regions bottom-up!
            let proof_digest = sha256_digest(
                format!(
                    "service-drain:{}:{}:{}",
                    spec.instance_id, active.lease_fence, drain_end_ns
                )
                .as_bytes(),
            );
            active
                .ops_cx
                .resolve_obligation(
                    &mut active.tree,
                    &active.lifecycle_obligation_id,
                    ObligationTerminal::Drained,
                    Some(proof_digest),
                    None,
                )
                .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: e.to_string(),
                })?;

            // Bottom-up canonical finalize: OperationsRegion -> PropertyRegion -> ProcessRegion.
            let _ops_proof = active
                .ops_cx
                .finalize(&mut active.tree, end_ts)
                .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: e.to_string(),
                })?;
            let _prop_proof = active
                .property_cx
                .finalize(&mut active.tree, end_ts)
                .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: e.to_string(),
                })?;
            let root_proof = active
                .process_cx
                .finalize(&mut active.tree, end_ts)
                .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: e.to_string(),
                })?;

            // Independent leak oracle audit over the real finalized RegionTree!
            let reports = tree_report(&active.tree);
            let leaked_count: u64 = reports.iter().map(|r| r.leaked.len() as u64).sum();
            let indet_no_note: u64 = reports
                .iter()
                .map(|r| r.indeterminate_without_note.len() as u64)
                .sum();
            if leaked_count != 0 || indet_no_note != 0 {
                return Err(ServiceLifecycleError::RuntimeRegionFailure {
                    detail: format!(
                        "quiescence oracle violation: leaked={leaked_count}, indeterminate_without_note={indet_no_note}"
                    ),
                });
            }

            match self.leases.get(&active.lease_id) {
                Some(lease) if lease.state == crate::lease::LeaseState::Active => {
                    self.leases.release(&active.lease_id).map_err(|e| {
                        ServiceLifecycleError::LeaseConflict {
                            detail: e.to_string(),
                        }
                    })?;
                }
                Some(_) => {}
                None => {
                    return Err(ServiceLifecycleError::LeaseConflict {
                        detail: format!("unknown active lease '{}'", active.lease_id),
                    });
                }
            }

            let qp_hex = format_digest_hex(root_proof.proof_digest);
            self.state = ServiceState::InstalledStopped;
            self.stranded_workers.clear();
            self.indeterminate_note = None;

            self.build_and_store_receipt(
                auth,
                &req_fp,
                ReceiptParams {
                    command: ServiceCommandKind::Stop,
                    previous_state: prev,
                    new_state: self.state,
                    knowledge_state: KnowledgeState::Known,
                    provenance_class: ProvenanceClass::Observed,
                    effect_state: EffectState::Verified,
                    obligation_state: ObligationState::Cancelled,
                    lease_fence: None,
                    quiescence_proof_digest: Some(qp_hex),
                    quarantined_staged_objects: 0,
                    leaked_obligations_count: 0,
                    stranded_workers: Vec::new(),
                    reconciliation_required: false,
                    repair_guidance: "clean region-aware shutdown verified with QuiescenceProof and zero orphan work".to_owned(),
                },
            )
        } else {
            // Non-cooperative timeout -> HONEST Indeterminate + INV-006 durable reconciliation note + lease revocation!
            let stranded: Vec<String> = active
                .active_workers
                .iter()
                .filter(|w| !schedule.cooperative_workers.contains(w))
                .cloned()
                .collect();
            let note = schedule.indeterminate_reconciliation_note.clone().unwrap_or_else(|| {
                format!(
                    "INV-006 reconciliation required: drain window ({}ns) expired with stranded workers [{}]; lease fence {} revoked",
                    spec.resource_limits.drain_timeout_ns,
                    stranded.join(","),
                    active.lease_fence
                )
            });
            validate_no_secret_leak("indeterminate_reconciliation_note", &note)?;

            active
                .ops_cx
                .resolve_obligation(
                    &mut active.tree,
                    &active.lifecycle_obligation_id,
                    ObligationTerminal::Indeterminate,
                    None,
                    Some(&note),
                )
                .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: e.to_string(),
                })?;

            // Immediately revoke the lease fence if still active so any zombie worker is permanently fenced out!
            match self.leases.get(&active.lease_id) {
                Some(lease) if lease.state == crate::lease::LeaseState::Active => {
                    self.leases.revoke(&active.lease_id).map_err(|e| {
                        ServiceLifecycleError::LeaseConflict {
                            detail: e.to_string(),
                        }
                    })?;
                }
                Some(_) => {}
                None => {
                    return Err(ServiceLifecycleError::LeaseConflict {
                        detail: format!("unknown active lease '{}'", active.lease_id),
                    });
                }
            }

            self.crashed_lease_id = Some(active.lease_id.clone());
            self.crashed_fence = Some(active.lease_fence);
            self.indeterminate_note = Some(note.clone());
            self.stranded_workers = stranded.clone();
            self.state = ServiceState::IndeterminateReconciliationRequired;

            self.build_and_store_receipt(
                auth,
                &req_fp,
                ReceiptParams {
                    command: ServiceCommandKind::Stop,
                    previous_state: prev,
                    new_state: self.state,
                    knowledge_state: KnowledgeState::Indeterminate,
                    provenance_class: ProvenanceClass::Observed,
                    effect_state: EffectState::Indeterminate,
                    obligation_state: ObligationState::Indeterminate,
                    lease_fence: None,
                    quiescence_proof_digest: None,
                    quarantined_staged_objects: 0,
                    leaked_obligations_count: 0,
                    stranded_workers: stranded,
                    reconciliation_required: true,
                    repair_guidance: note,
                },
            )
        }
    }

    /// Bounded restart: drains cleanly first, enforces restart-burst limit, and acquires a strictly
    /// higher monotone lease fence before resuming. Never launches a second daemon if drain ends
    /// `Indeterminate`.
    pub fn restart(
        &mut self,
        auth: &ServiceCommandAuthority,
        schedule: &DrainSchedule,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::AgentCancel,
            "grant CAP-AGENT-CANCEL-001 to drain before restart",
        )?;
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to restart service",
        )?;
        require_grant(
            auth,
            RuntimeGrant::LedgerAppend,
            "grant CAP-LEDGER-APPEND-001 to re-open service lifecycle anchor",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        let req_fp = fingerprint_request(
            ServiceCommandKind::Restart,
            &spec.instance_id,
            &fingerprint_drain_schedule(schedule),
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok(replayed);
        }
        self.check_clock(auth.now_ns)?;

        if !matches!(
            self.state,
            ServiceState::Running | ServiceState::SupervisedForegroundRunning
        ) {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::Restart,
                guidance: "service is not currently running; inspect status before restarting"
                    .to_owned(),
            });
        }
        let active_workers = &self
            .active
            .as_ref()
            .ok_or_else(|| ServiceLifecycleError::RuntimeRegionFailure {
                detail: "active runtime instance missing during restart".to_owned(),
            })?
            .active_workers;
        validate_drain_schedule(active_workers, schedule)?;

        let stop_key = IdempotencyKey::parse(format!("{}:drain", auth.idempotency_key.as_str()))
            .map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: "idempotency_key".to_owned(),
                detail: "derived restart drain idempotency key exceeds bounds".to_owned(),
            })?;
        let start_key = IdempotencyKey::parse(format!("{}:start", auth.idempotency_key.as_str()))
            .map_err(|_| ServiceLifecycleError::InvalidSpec {
            field: "idempotency_key".to_owned(),
            detail: "derived restart start idempotency key exceeds bounds".to_owned(),
        })?;
        for derived in [&stop_key, &start_key] {
            if self.idempotency_ledger.contains_key(derived.as_str()) {
                return Err(ServiceLifecycleError::IdempotencyConflict {
                    idempotency_key: derived.as_str().to_owned(),
                });
            }
        }
        self.ensure_receipt_capacity(3)?;

        // Enforce sliding-window restart burst ceiling (prevents unbounded restart storms)
        // without mutating controller history before preflight completes.
        let window_start = auth
            .now_ns
            .saturating_sub(spec.resource_limits.restart_window_ns);
        let recent_restarts = self
            .restart_timestamps_ns
            .iter()
            .filter(|&&ts| ts >= window_start)
            .count() as u32;
        if recent_restarts >= spec.resource_limits.max_restart_burst {
            return Err(ServiceLifecycleError::RestartBurstExceeded {
                recent_restarts,
                max_restart_burst: spec.resource_limits.max_restart_burst,
                restart_window_ns: spec.resource_limits.restart_window_ns,
            });
        }
        // Preflight combined stop (35, 16_384, 2) + start (40, 32_768, 3) budget and runtime
        // authority construction so restart never tears down a running daemon only to fail
        // mid-flight during re-start.
        self.check_budget_available(75, 49_152, 5)?;
        let _ = build_active_runtime_instance(
            &spec,
            auth,
            "preflight",
            self.last_lease_fence.saturating_add(1).max(1),
            TimestampNs(i128::from(auth.now_ns)),
            self.budget.remaining(),
        )?;

        let was_foreground = matches!(self.state, ServiceState::SupervisedForegroundRunning);
        let prev = self.state;
        let stop_auth = ServiceCommandAuthority {
            idempotency_key: stop_key,
            ..auth.clone()
        };
        let stop_receipt = self.stop(&stop_auth, schedule)?;
        if stop_receipt.reconciliation_required {
            // Drain ended Indeterminate: refuse to spawn a duplicate daemon!
            return self.build_and_store_receipt(
                auth,
                &req_fp,
                ReceiptParams {
                    command: ServiceCommandKind::Restart,
                    previous_state: prev,
                    new_state: self.state,
                    knowledge_state: KnowledgeState::Indeterminate,
                    provenance_class: ProvenanceClass::Observed,
                    effect_state: EffectState::Indeterminate,
                    obligation_state: ObligationState::Indeterminate,
                    lease_fence: None,
                    quiescence_proof_digest: None,
                    quarantined_staged_objects: 0,
                    leaked_obligations_count: 0,
                    stranded_workers: stop_receipt.stranded_workers,
                    reconciliation_required: true,
                    repair_guidance: format!(
                        "restart aborted before spawn because bounded drain timed out; {}",
                        stop_receipt.repair_guidance
                    ),
                },
            );
        }

        let start_ts = self.last_timestamp_ns.saturating_add(1);
        let start_auth = ServiceCommandAuthority {
            idempotency_key: start_key,
            now_ns: start_ts,
            ..auth.clone()
        };
        let start_receipt = self.start_internal(&start_auth, was_foreground)?;
        while let Some(&oldest) = self.restart_timestamps_ns.front() {
            if oldest < window_start {
                self.restart_timestamps_ns.pop_front();
            } else {
                break;
            }
        }
        self.restart_timestamps_ns.push_back(start_ts);

        self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::Restart,
                previous_state: prev,
                new_state: start_receipt.new_state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Observed,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: start_receipt.lease_fence,
                quiescence_proof_digest: stop_receipt.quiescence_proof_digest,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "restart completed cleanly with new monotone fence {}",
                    start_receipt.lease_fence.unwrap_or(0)
                ),
            },
        )
    }

    /// Model an abrupt host power-cut / SIGKILL mid-publication leaving uncommitted staged
    /// objects in the spool and a stale active lease, while preserving the canonical root-last
    /// published anchor intact.
    pub fn record_dirty_crash(
        &mut self,
        uncommitted_staged: Vec<StagedSpoolObject>,
        crash_time_ns: u64,
    ) -> Result<(), ServiceLifecycleError> {
        self.check_clock(crash_time_ns)?;
        if !matches!(
            self.state,
            ServiceState::Running | ServiceState::SupervisedForegroundRunning
        ) {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::CrashRecover,
                guidance: "dirty crash can only be recorded while service is active".to_owned(),
            });
        }
        if uncommitted_staged.len() > MAX_STAGED_SPOOL_OBJECTS {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "uncommitted_staged".to_owned(),
                detail: format!("exceeds MAX_STAGED_SPOOL_OBJECTS ({MAX_STAGED_SPOOL_OBJECTS})"),
            });
        }
        let active =
            self.active
                .take()
                .ok_or_else(|| ServiceLifecycleError::RuntimeRegionFailure {
                    detail: "active runtime instance missing on crash".to_owned(),
                })?;
        self.crashed_lease_id = Some(active.lease_id);
        self.crashed_fence = Some(active.lease_fence);
        self.staged_uncommitted = uncommitted_staged;
        self.state = ServiceState::CrashRecoveryPending;
        self.last_timestamp_ns = crash_time_ns;
        Ok(())
    }

    /// Reconcile a dirty host crash or indeterminate drain timeout without silent corruption:
    /// - quarantines and discards uncommitted staged spool tail;
    /// - preserves the last root-last published canonical anchor verbatim;
    /// - revokes the dead instance's lease (fencing out any zombie holder);
    /// - transitions cleanly back to [`ServiceState::InstalledStopped`].
    pub fn crash_recover(
        &mut self,
        auth: &ServiceCommandAuthority,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::RepairPrepare,
            "grant CAP-REPAIR-PREPARE-001 to inspect crash tail",
        )?;
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to finalize crash recovery",
        )?;
        require_grant(
            auth,
            RuntimeGrant::ObjectPublish,
            "grant CAP-OBJECT-PUBLISH-001 to verify root-last publication anchor",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        let req_fp = fingerprint_request(
            ServiceCommandKind::CrashRecover,
            &spec.instance_id,
            &self.published_root_digest,
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok(replayed);
        }
        self.check_clock(auth.now_ns)?;

        if !matches!(
            self.state,
            ServiceState::CrashRecoveryPending | ServiceState::IndeterminateReconciliationRequired
        ) {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::CrashRecover,
                guidance: "crash_recover is only applicable from crash_recovery_pending or indeterminate_reconciliation_required".to_owned(),
            });
        }

        self.ensure_receipt_capacity(1)?;
        self.debit_budget(50, 32_768, 4)?;
        let prev = self.state;

        // Revoke stale crashed lease if still active (idempotent if already revoked on drain timeout).
        if let Some(lease_id) = self.crashed_lease_id.take()
            && let Some(lease) = self.leases.get(&lease_id)
            && lease.state == crate::lease::LeaseState::Active
        {
            self.leases
                .revoke(&lease_id)
                .map_err(|e| ServiceLifecycleError::LeaseConflict {
                    detail: e.to_string(),
                })?;
        }
        let fenced = self.crashed_fence.take().unwrap_or(self.last_lease_fence);

        let quarantined = self.staged_uncommitted.len() as u64;
        self.staged_uncommitted.clear();
        self.total_quarantined_staged_objects = self
            .total_quarantined_staged_objects
            .saturating_add(quarantined);
        self.stranded_workers.clear();
        self.indeterminate_note = None;
        self.state = ServiceState::InstalledStopped;
        self.last_timestamp_ns = auth.now_ns;

        self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::CrashRecover,
                previous_state: prev,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Observed,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: None,
                quiescence_proof_digest: None,
                quarantined_staged_objects: quarantined,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "reconciled crash/indeterminate state: revoked stale fence {fenced}, quarantined {quarantined} uncommitted staged object(s), preserved root-last anchor {}; ready to start",
                    self.published_root_digest
                ),
            },
        )
    }

    /// Enforce bounded, secret-free log rotation and cumulative disk-cap pruning.
    pub fn rotate_logs(
        &mut self,
        auth: &ServiceCommandAuthority,
        batch: &LogWriteBatch,
    ) -> Result<(ServiceLifecycleReceipt, LogRotationState), ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to rotate daemon logs",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        for line in &batch.sample_lines {
            validate_no_secret_leak("service_log_batch", line)?;
        }

        let mut lines_hash = HashBuf::new("doc019-log-batch");
        lines_hash.push_u64(batch.appended_bytes);
        lines_hash.push_u64(batch.sample_lines.len() as u64);
        for line in &batch.sample_lines {
            lines_hash.push_str(line);
        }
        let req_fp = fingerprint_request(
            ServiceCommandKind::RotateLogs,
            &spec.instance_id,
            &lines_hash.finish_hex(),
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok((replayed, self.log_state.clone()));
        }
        self.check_clock(auth.now_ns)?;

        self.ensure_receipt_capacity(1)?;
        self.debit_budget(15, 8_192, 2)?;
        let policy = &spec.log_rotation;
        let mut remaining = batch.appended_bytes;

        if remaining > 0 {
            let room = policy
                .max_file_bytes
                .saturating_sub(self.log_state.active_file_bytes);
            if room == 0 {
                // Active file already at/above cap (e.g. after config migration): rotate once first.
                self.log_state
                    .rotated_file_sizes
                    .insert(0, self.log_state.active_file_bytes);
                self.log_state.active_file_bytes = 0;
                self.log_state.rotations_completed =
                    self.log_state.rotations_completed.saturating_add(1);
                self.prune_rotated_logs(policy);
            } else if remaining < room {
                self.log_state.active_file_bytes =
                    self.log_state.active_file_bytes.saturating_add(remaining);
                remaining = 0;
            } else {
                self.log_state.active_file_bytes =
                    self.log_state.active_file_bytes.saturating_add(room);
                remaining -= room;
                self.log_state
                    .rotated_file_sizes
                    .insert(0, self.log_state.active_file_bytes);
                self.log_state.active_file_bytes = 0;
                self.log_state.rotations_completed =
                    self.log_state.rotations_completed.saturating_add(1);
                self.prune_rotated_logs(policy);
            }

            if remaining > 0 {
                let full_rotations = remaining / policy.max_file_bytes;
                let tail = remaining % policy.max_file_bytes;
                let steady_steps = full_rotations.min(u64::from(policy.max_rotated_files) + 1);
                for _ in 0..steady_steps {
                    self.log_state
                        .rotated_file_sizes
                        .insert(0, policy.max_file_bytes);
                    self.log_state.rotations_completed =
                        self.log_state.rotations_completed.saturating_add(1);
                    self.prune_rotated_logs(policy);
                }
                let extra = full_rotations - steady_steps;
                if extra > 0 {
                    // After `max_rotated_files + 1` rotations every retained entry has size
                    // `max_file_bytes` at fixed-point count S >= 1, so each extra full rotation
                    // rotates one file and prunes exactly one oldest file in O(1).
                    self.log_state.rotations_completed =
                        self.log_state.rotations_completed.saturating_add(extra);
                    self.log_state.files_pruned_total =
                        self.log_state.files_pruned_total.saturating_add(extra);
                }
                self.log_state.active_file_bytes = tail;
            }
        }
        self.prune_rotated_logs(policy);
        self.last_timestamp_ns = auth.now_ns;

        let receipt = self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::RotateLogs,
                previous_state: self.state,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Observed,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: self.active.as_ref().map(|a| a.lease_fence),
                quiescence_proof_digest: None,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "log rotation bounded at {} / {} bytes ({} rotations, {} pruned)",
                    self.log_state.total_disk_bytes,
                    policy.max_total_disk_bytes,
                    self.log_state.rotations_completed,
                    self.log_state.files_pruned_total
                ),
            },
        )?;
        Ok((receipt, self.log_state.clone()))
    }

    fn prune_rotated_logs(&mut self, policy: &LogRotationPolicy) {
        while self.log_state.rotated_file_sizes.len() > policy.max_rotated_files as usize {
            self.log_state.rotated_file_sizes.pop();
            self.log_state.files_pruned_total = self.log_state.files_pruned_total.saturating_add(1);
        }
        loop {
            let total: u64 = self.log_state.active_file_bytes.saturating_add(
                self.log_state
                    .rotated_file_sizes
                    .iter()
                    .copied()
                    .fold(0u64, u64::saturating_add),
            );
            self.log_state.total_disk_bytes = total;
            if total <= policy.max_total_disk_bytes || self.log_state.rotated_file_sizes.is_empty()
            {
                break;
            }
            self.log_state.rotated_file_sizes.pop();
            self.log_state.files_pruned_total = self.log_state.files_pruned_total.saturating_add(1);
        }
    }

    /// Perform a strictly forward, immutable configuration-generation migration while stopped.
    /// Downgrades and `"latest"` generations are refused fail-closed.
    pub fn migrate_config_generation(
        &mut self,
        auth: &ServiceCommandAuthority,
        new_spec: ServiceInstallSpec,
    ) -> Result<(ServiceLifecycleReceipt, RenderedPlatformUnit), ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::RepairPrepare,
            "grant CAP-REPAIR-PREPARE-001 to stage config migration",
        )?;
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to commit config migration",
        )?;
        let current = self.require_installed_spec()?.clone();
        validate_install_spec(&new_spec)?;

        if new_spec.instance_id != current.instance_id {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "instance_id".to_owned(),
                detail: format!(
                    "migration cannot rename stable instance_id '{}' to '{}'",
                    current.instance_id, new_spec.instance_id
                ),
            });
        }
        if auth.expected_config_generation != new_spec.config_generation {
            return Err(ServiceLifecycleError::GenerationMismatch {
                expected: new_spec.config_generation,
                presented: auth.expected_config_generation,
                guidance:
                    "command expected_config_generation must match target migration generation"
                        .to_owned(),
            });
        }
        if auth.expected_contract_basis_digest != new_spec.contract_basis_digest {
            return Err(ServiceLifecycleError::StaleContractBasis {
                expected: new_spec.contract_basis_digest.clone(),
                presented: auth.expected_contract_basis_digest.clone(),
            });
        }

        let new_digest = new_spec.canonical_digest();
        let req_fp = fingerprint_request(
            ServiceCommandKind::MigrateConfig,
            &new_spec.instance_id,
            &new_digest,
            new_spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            if self.rendered_unit.is_none() {
                return Err(ServiceLifecycleError::IllegalStateTransition {
                    from: self.state,
                    command: ServiceCommandKind::MigrateConfig,
                    guidance: "rendered unit unavailable".to_owned(),
                });
            }
            let unit = render_platform_unit(&new_spec)?;
            return Ok((replayed, unit));
        }
        self.check_clock(auth.now_ns)?;

        if new_spec.config_generation <= current.config_generation {
            return Err(ServiceLifecycleError::GenerationMismatch {
                expected: current.config_generation.saturating_add(1),
                presented: new_spec.config_generation,
                guidance: "config migration requires strictly increasing immutable config_generation; rollbacks must mint a new forward generation".to_owned(),
            });
        }

        if self.state != ServiceState::InstalledStopped {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::MigrateConfig,
                guidance: "stop the running daemon (or complete crash_recover) before migrating config generation".to_owned(),
            });
        }

        let unit = render_platform_unit(&new_spec)?;
        validate_no_secret_leak("migrated_platform_unit", &unit.content)?;
        self.ensure_receipt_capacity(1)?;
        self.debit_budget(25, 16_384, 2)?;

        self.spec = Some(new_spec.clone());
        self.rendered_unit = Some(unit.clone());
        self.last_timestamp_ns = auth.now_ns;

        let receipt = self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::MigrateConfig,
                previous_state: self.state,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Policy,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: None,
                quiescence_proof_digest: None,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: format!(
                    "migrated config generation {} -> {} while preserving root-last anchor {}",
                    current.config_generation,
                    new_spec.config_generation,
                    self.published_root_digest
                ),
            },
        )?;
        Ok((receipt, unit))
    }

    /// Cleanly uninstall a stopped, quiescent service instance. Refuses while running or
    /// awaiting crash/indeterminate reconciliation so no orphan work is ever abandoned.
    pub fn uninstall(
        &mut self,
        auth: &ServiceCommandAuthority,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::RepairCommit,
            "grant CAP-REPAIR-COMMIT-001 to uninstall service",
        )?;
        let spec = self.require_installed_spec()?.clone();
        self.validate_authority_basis(auth, &spec)?;

        let req_fp = fingerprint_request(
            ServiceCommandKind::Uninstall,
            &spec.instance_id,
            &spec.canonical_digest(),
            spec.config_generation,
        );
        if let Some(replayed) = self.check_idempotency(&auth.idempotency_key, &req_fp)? {
            return Ok(replayed);
        }
        self.check_clock(auth.now_ns)?;

        if self.state != ServiceState::InstalledStopped {
            return Err(ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::Uninstall,
                guidance: "cannot uninstall active or unreconciled service; run stop or crash_recover first to prevent orphan work".to_owned(),
            });
        }

        self.ensure_receipt_capacity(1)?;
        self.debit_budget(20, 8_192, 2)?;
        let prev = self.state;
        self.state = ServiceState::Uninstalled;
        self.rendered_unit = None;
        self.last_timestamp_ns = auth.now_ns;

        self.build_and_store_receipt(
            auth,
            &req_fp,
            ReceiptParams {
                command: ServiceCommandKind::Uninstall,
                previous_state: prev,
                new_state: self.state,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Observed,
                effect_state: EffectState::Verified,
                obligation_state: ObligationState::Verified,
                lease_fence: None,
                quiescence_proof_digest: None,
                quarantined_staged_objects: 0,
                leaked_obligations_count: 0,
                stranded_workers: Vec::new(),
                reconciliation_required: false,
                repair_guidance: "service cleanly uninstalled with zero orphan work; canonical ledger anchor remains preserved on disk".to_owned(),
            },
        )
    }

    /// Read-only status inspection requiring explicit `CAP-OBSERVE-STATUS-001`.
    pub fn status(
        &self,
        auth: &ServiceCommandAuthority,
    ) -> Result<ServiceStatusSnapshot, ServiceLifecycleError> {
        require_grant(
            auth,
            RuntimeGrant::ObserveStatus,
            "grant CAP-OBSERVE-STATUS-001 to read service status",
        )?;
        let spec = self.require_installed_spec()?;

        let (leaked_count, indet_with_note, active_workers, active_fence) = if let Some(active) =
            &self.active
        {
            let reports = tree_report(&active.tree);
            // Only pending obligations in already-closed regions constitute leaks;
            // active running regions hold live in-flight lifecycle obligations.
            let leaked: u64 = active
                .tree
                .iter()
                .filter(|n| n.state.is_closed())
                .map(|n| crate::obligation::leaked_in(n.obligations.values().cloned()).len() as u64)
                .sum();
            let indet_note: u64 = reports
                .iter()
                .map(|r| r.indeterminate_with_note.len() as u64)
                .sum();
            (
                leaked,
                indet_note,
                active.active_workers.clone(),
                Some(active.lease_fence),
            )
        } else {
            (
                0,
                u64::from(self.indeterminate_note.is_some()),
                Vec::new(),
                None,
            )
        };

        let stale_gen = auth.expected_config_generation != spec.config_generation
            || auth.expected_contract_basis_digest != spec.contract_basis_digest;

        let knowledge_state = if stale_gen {
            KnowledgeState::Stale
        } else {
            match self.state {
                ServiceState::IndeterminateReconciliationRequired
                | ServiceState::CrashRecoveryPending => KnowledgeState::Indeterminate,
                _ => KnowledgeState::Known,
            }
        };

        let (valid_next, guidance) = match self.state {
            ServiceState::NotInstalled | ServiceState::Uninstalled => (
                vec![ServiceCommandKind::Install],
                "service not installed; call install with a validated ServiceInstallSpec"
                    .to_owned(),
            ),
            ServiceState::InstalledStopped => (
                vec![
                    ServiceCommandKind::Start,
                    ServiceCommandKind::SupervisedForegroundStart,
                    ServiceCommandKind::MigrateConfig,
                    ServiceCommandKind::RotateLogs,
                    ServiceCommandKind::Uninstall,
                ],
                "service installed and quiescent; ready to start, migrate, or uninstall".to_owned(),
            ),
            ServiceState::Running | ServiceState::SupervisedForegroundRunning => (
                vec![
                    ServiceCommandKind::Status,
                    ServiceCommandKind::Stop,
                    ServiceCommandKind::Restart,
                    ServiceCommandKind::RotateLogs,
                ],
                format!(
                    "service active under exclusive fence {}",
                    active_fence.unwrap_or(0)
                ),
            ),
            ServiceState::Draining => (
                vec![ServiceCommandKind::Status],
                "region-aware drain in progress".to_owned(),
            ),
            ServiceState::CrashRecoveryPending => (
                vec![ServiceCommandKind::CrashRecover, ServiceCommandKind::Status],
                format!(
                    "dirty crash pending recovery ({} uncommitted staged objects); call crash_recover",
                    self.staged_uncommitted.len()
                ),
            ),
            ServiceState::IndeterminateReconciliationRequired => (
                vec![ServiceCommandKind::CrashRecover, ServiceCommandKind::Status],
                self.indeterminate_note.clone().unwrap_or_else(|| {
                    "drain timed out; call crash_recover to reconcile indeterminate obligations"
                        .to_owned()
                }),
            ),
        };

        Ok(ServiceStatusSnapshot {
            instance_id: spec.instance_id.clone(),
            platform: spec.platform.clone(),
            state: self.state,
            knowledge_state,
            provenance_class: ProvenanceClass::Observed,
            spec_digest: spec.canonical_digest(),
            config_generation: spec.config_generation,
            active_lease_fence: active_fence,
            active_workers,
            leaked_obligations_count: leaked_count,
            indeterminate_with_note_count: indet_with_note,
            staged_uncommitted_count: self.staged_uncommitted.len() as u64,
            published_root_digest: self.published_root_digest.clone(),
            log_rotation_state: self.log_state.clone(),
            resource_pressure: self.budget.pressure(),
            valid_next_commands: valid_next,
            guidance,
        })
    }

    /// Emit a sealed [`ServiceLifecycleAudit`] (`SCHEMA-DOMAIN-SERVICE-LIFECYCLE-AUDIT-001`).
    pub fn audit(&self) -> Result<ServiceLifecycleAudit, ServiceLifecycleError> {
        let spec = self.require_installed_spec()?;
        let (leaked_count, indet_without_note) = if let Some(active) = &self.active {
            let reports = tree_report(&active.tree);
            let leaked: u64 = active
                .tree
                .iter()
                .filter(|n| n.state.is_closed())
                .map(|n| crate::obligation::leaked_in(n.obligations.values().cloned()).len() as u64)
                .sum();
            (
                leaked,
                reports
                    .iter()
                    .map(|r| r.indeterminate_without_note.len() as u64)
                    .sum(),
            )
        } else {
            (0, 0)
        };

        let zero_secret_ok = match &self.rendered_unit {
            Some(unit) => validate_no_secret_leak("audit_unit", &unit.content).is_ok(),
            None => true,
        };

        let mut h = HashBuf::new(SERVICE_LIFECYCLE_AUDIT_DOMAIN);
        h.push_str(&spec.instance_id);
        h.push_str(spec.platform.as_str());
        h.push_u64(spec.config_generation);
        h.push_str(self.state.as_str());
        h.push_u64(leaked_count);
        h.push_u64(indet_without_note);
        h.push_str(&self.published_root_digest);
        h.push_u64(self.total_quarantined_staged_objects);
        h.push_u64(self.log_state.total_disk_bytes);
        h.push_bool(zero_secret_ok);
        h.push_bool(false);
        let audit_digest = h.finish_hex();

        Ok(ServiceLifecycleAudit {
            instance_id: spec.instance_id.clone(),
            platform: spec.platform.clone(),
            config_generation: spec.config_generation,
            state: self.state,
            leaked_obligations_count: leaked_count,
            indeterminate_without_note_count: indet_without_note,
            published_root_digest: self.published_root_digest.clone(),
            total_quarantined_staged_objects: self.total_quarantined_staged_objects,
            total_log_disk_bytes: self.log_state.total_disk_bytes,
            zero_secret_leak_verified: zero_secret_ok,
            host_activation_performed: false,
            audit_digest,
        })
    }

    /// Encode deterministic `SVLC` v1 binary checkpoint with trailing SHA-256 integrity tag.
    pub fn encode_checkpoint(&self) -> Result<Vec<u8>, ServiceLifecycleError> {
        let spec = self.require_installed_spec()?;
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&SERVICE_CHECKPOINT_MAGIC);
        buf.extend_from_slice(&SERVICE_CHECKPOINT_VERSION_V1.to_be_bytes());
        buf.push(spec.platform.tag());
        buf.push(self.state.tag());
        write_len_str(&mut buf, &spec.instance_id);
        write_len_str(&mut buf, &spec.canonical_digest());
        buf.extend_from_slice(&spec.config_generation.to_be_bytes());
        write_len_str(&mut buf, &spec.contract_basis_digest);
        write_len_str(&mut buf, &self.published_root_digest);
        buf.extend_from_slice(&self.last_lease_fence.to_be_bytes());
        buf.extend_from_slice(&self.last_timestamp_ns.to_be_bytes());
        buf.extend_from_slice(&self.total_quarantined_staged_objects.to_be_bytes());
        buf.extend_from_slice(&self.log_state.total_disk_bytes.to_be_bytes());
        buf.extend_from_slice(&self.log_state.rotations_completed.to_be_bytes());
        buf.extend_from_slice(&(self.staged_uncommitted.len() as u64).to_be_bytes());

        let tag = sha256(&buf);
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    /// Decode and cryptographically verify an `SVLC` v1 binary checkpoint.
    pub fn decode_checkpoint(
        bytes: &[u8],
    ) -> Result<ServiceLifecycleCheckpoint, ServiceLifecycleError> {
        if bytes.len() > MAX_SERVICE_CHECKPOINT_BYTES {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: format!(
                    "checkpoint size {} exceeds MAX_SERVICE_CHECKPOINT_BYTES ({MAX_SERVICE_CHECKPOINT_BYTES})",
                    bytes.len()
                ),
            });
        }
        // Minimum: 4 magic + 2 version + 1 platform + 1 state + 32 sha256 = 40 bytes.
        if bytes.len() < 40 {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: "checkpoint truncated before header and checksum".to_owned(),
            });
        }
        if bytes[0..4] != SERVICE_CHECKPOINT_MAGIC {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: "invalid checkpoint magic (expected SVLC)".to_owned(),
            });
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != SERVICE_CHECKPOINT_VERSION_V1 {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: format!(
                    "unsupported SVLC checkpoint version {version} (expected {SERVICE_CHECKPOINT_VERSION_V1})"
                ),
            });
        }
        let payload_len = bytes.len() - 32;
        let expected_tag = sha256(&bytes[..payload_len]);
        if expected_tag.as_slice() != &bytes[payload_len..] {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: "SVLC checkpoint SHA-256 integrity mismatch (tampered or corrupt bytes)"
                    .to_owned(),
            });
        }

        let platform_tag = bytes[6];
        let _ = ServicePlatform::from_tag(platform_tag)?;
        let state = ServiceState::from_tag(bytes[7])?;
        let mut cursor = 8usize;
        let payload = &bytes[..payload_len];

        let instance_id = read_len_str(payload, &mut cursor)?;
        let spec_digest = read_len_str(payload, &mut cursor)?;
        let config_generation = read_u64(payload, &mut cursor)?;
        let contract_basis_digest = read_len_str(payload, &mut cursor)?;
        let published_root_digest = read_len_str(payload, &mut cursor)?;
        let last_lease_fence = read_u64(payload, &mut cursor)?;
        let last_timestamp_ns = read_u64(payload, &mut cursor)?;
        let total_quarantined_staged_objects = read_u64(payload, &mut cursor)?;
        let total_log_disk_bytes = read_u64(payload, &mut cursor)?;
        let rotations_completed = read_u64(payload, &mut cursor)?;
        let staged_uncommitted_count = read_u64(payload, &mut cursor)?;

        if cursor != payload.len() {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: format!(
                    "trailing unconsumed bytes in SVLC checkpoint ({} remaining)",
                    payload.len() - cursor
                ),
            });
        }

        validate_no_secret_leak("checkpoint.instance_id", &instance_id).map_err(|_| {
            ServiceLifecycleError::CheckpointCorrupt {
                detail: "checkpoint instance_id rejected by secret guard".to_owned(),
            }
        })?;
        validate_safe_identifier("checkpoint.instance_id", &instance_id, 64).map_err(|_| {
            ServiceLifecycleError::CheckpointCorrupt {
                detail: "invalid instance_id in SVLC checkpoint".to_owned(),
            }
        })?;
        validate_sha256_prefixed("checkpoint.spec_digest", &spec_digest).map_err(|_| {
            ServiceLifecycleError::CheckpointCorrupt {
                detail: "invalid spec_digest in SVLC checkpoint".to_owned(),
            }
        })?;
        if config_generation == 0 {
            return Err(ServiceLifecycleError::CheckpointCorrupt {
                detail: "config_generation in SVLC checkpoint must be >= 1".to_owned(),
            });
        }
        validate_sha256_prefixed("checkpoint.contract_basis_digest", &contract_basis_digest)
            .map_err(|_| ServiceLifecycleError::CheckpointCorrupt {
                detail: "invalid contract_basis_digest in SVLC checkpoint".to_owned(),
            })?;
        validate_sha256_prefixed("checkpoint.published_root_digest", &published_root_digest)
            .map_err(|_| ServiceLifecycleError::CheckpointCorrupt {
                detail: "invalid published_root_digest in SVLC checkpoint".to_owned(),
            })?;

        Ok(ServiceLifecycleCheckpoint {
            instance_id,
            platform_tag,
            state,
            spec_digest,
            config_generation,
            contract_basis_digest,
            published_root_digest,
            last_lease_fence,
            last_timestamp_ns,
            total_quarantined_staged_objects,
            total_log_disk_bytes,
            rotations_completed,
            staged_uncommitted_count,
        })
    }

    fn require_installed_spec(&self) -> Result<&ServiceInstallSpec, ServiceLifecycleError> {
        self.spec
            .as_ref()
            .ok_or_else(|| ServiceLifecycleError::IllegalStateTransition {
                from: self.state,
                command: ServiceCommandKind::Status,
                guidance: "no service installed yet; call install first".to_owned(),
            })
    }

    fn lease_resource_name(&self) -> Result<String, ServiceLifecycleError> {
        let spec = self.require_installed_spec()?;
        Ok(format!("service:{}", spec.instance_id))
    }

    fn check_clock(&self, now_ns: u64) -> Result<(), ServiceLifecycleError> {
        if now_ns < self.last_timestamp_ns {
            return Err(ServiceLifecycleError::ClockRegression {
                last_ns: self.last_timestamp_ns,
                presented_ns: now_ns,
            });
        }
        Ok(())
    }

    fn validate_authority_basis(
        &self,
        auth: &ServiceCommandAuthority,
        spec: &ServiceInstallSpec,
    ) -> Result<(), ServiceLifecycleError> {
        if auth.expected_contract_basis_digest != spec.contract_basis_digest {
            return Err(ServiceLifecycleError::StaleContractBasis {
                expected: spec.contract_basis_digest.clone(),
                presented: auth.expected_contract_basis_digest.clone(),
            });
        }
        if auth.expected_config_generation != spec.config_generation {
            return Err(ServiceLifecycleError::GenerationMismatch {
                expected: spec.config_generation,
                presented: auth.expected_config_generation,
                guidance:
                    "resnapshot current service status and rebase onto active config_generation"
                        .to_owned(),
            });
        }
        Ok(())
    }

    fn check_idempotency(
        &self,
        key: &IdempotencyKey,
        request_fingerprint: &str,
    ) -> Result<Option<ServiceLifecycleReceipt>, ServiceLifecycleError> {
        if let Some(existing) = self.idempotency_ledger.get(key.as_str()) {
            if existing.request_fingerprint != request_fingerprint {
                return Err(ServiceLifecycleError::IdempotencyConflict {
                    idempotency_key: key.as_str().to_owned(),
                });
            }
            let mut replayed = existing.receipt.clone();
            replayed.replayed_idempotently = true;
            return Ok(Some(replayed));
        }
        Ok(None)
    }

    fn ensure_receipt_capacity(&self, required_slots: usize) -> Result<(), ServiceLifecycleError> {
        if self.idempotency_ledger.len().saturating_add(required_slots)
            > MAX_RETAINED_LIFECYCLE_RECEIPTS
        {
            return Err(ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::StorageOperations,
                detail: format!(
                    "retained lifecycle idempotency ledger reached limit ({MAX_RETAINED_LIFECYCLE_RECEIPTS})"
                ),
            });
        }
        Ok(())
    }

    fn check_budget_available(
        &self,
        cpu_millis: u64,
        bytes: u64,
        storage_ops: u64,
    ) -> Result<(), ServiceLifecycleError> {
        let remaining = self.budget.remaining();
        let checks = [
            (BudgetDimension::CpuMillis, cpu_millis, remaining.cpu_millis),
            (BudgetDimension::Bytes, bytes, remaining.bytes),
            (
                BudgetDimension::StorageOperations,
                storage_ops,
                remaining.storage_operations,
            ),
        ];
        for (dimension, requested, available) in checks {
            if requested > available {
                return Err(ServiceLifecycleError::BudgetExhausted {
                    dimension,
                    detail: format!(
                        "budget overdraft in {}: requested {requested}, remaining {available}",
                        dimension.as_str()
                    ),
                });
            }
        }
        Ok(())
    }

    fn debit_budget(
        &mut self,
        cpu_millis: u64,
        bytes: u64,
        storage_ops: u64,
    ) -> Result<(), ServiceLifecycleError> {
        // Verify all three dimensions before spending so an overdraft in Bytes or
        // StorageOperations never leaves CpuMillis/Bytes partially consumed.
        self.check_budget_available(cpu_millis, bytes, storage_ops)?;
        self.budget
            .spend(BudgetDimension::CpuMillis, cpu_millis)
            .map_err(|e| ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::CpuMillis,
                detail: e.to_string(),
            })?;
        self.budget
            .spend(BudgetDimension::Bytes, bytes)
            .map_err(|e| ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::Bytes,
                detail: e.to_string(),
            })?;
        self.budget
            .spend(BudgetDimension::StorageOperations, storage_ops)
            .map_err(|e| ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::StorageOperations,
                detail: e.to_string(),
            })?;
        Ok(())
    }

    fn refund_budget(&mut self, cpu_millis: u64, bytes: u64, storage_ops: u64) {
        self.budget.refund(BudgetDimension::CpuMillis, cpu_millis);
        self.budget.refund(BudgetDimension::Bytes, bytes);
        self.budget
            .refund(BudgetDimension::StorageOperations, storage_ops);
    }

    fn build_and_store_receipt(
        &mut self,
        auth: &ServiceCommandAuthority,
        request_fingerprint: &str,
        params: ReceiptParams,
    ) -> Result<ServiceLifecycleReceipt, ServiceLifecycleError> {
        let spec = self.require_installed_spec()?;
        if self.idempotency_ledger.len() >= MAX_RETAINED_LIFECYCLE_RECEIPTS {
            return Err(ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::StorageOperations,
                detail: format!(
                    "retained lifecycle idempotency ledger reached limit ({MAX_RETAINED_LIFECYCLE_RECEIPTS})"
                ),
            });
        }
        validate_no_secret_leak("receipt_repair_guidance", &params.repair_guidance)?;

        let pressure = self.budget.pressure();
        let mut h = HashBuf::new(SERVICE_LIFECYCLE_RECEIPT_DOMAIN);
        h.push_str(&spec.instance_id);
        h.push_str(params.command.as_str());
        h.push_str(auth.idempotency_key.as_str());
        h.push_str(params.previous_state.as_str());
        h.push_str(params.new_state.as_str());
        h.push_str(params.knowledge_state.as_str());
        h.push_str(params.provenance_class.as_str());
        h.push_str(params.effect_state.as_str());
        h.push_str(match params.obligation_state {
            ObligationState::Pending => "pending",
            ObligationState::Verified => "verified",
            ObligationState::Failed => "failed",
            ObligationState::Indeterminate => "indeterminate",
            ObligationState::Cancelled => "cancelled",
        });
        h.push_u64(params.lease_fence.unwrap_or(0));
        h.push_str(params.quiescence_proof_digest.as_deref().unwrap_or("none"));
        h.push_str(&self.published_root_digest);
        h.push_u64(params.quarantined_staged_objects);
        h.push_u64(params.leaked_obligations_count);
        h.push_u64(params.stranded_workers.len() as u64);
        for w in &params.stranded_workers {
            h.push_str(w);
        }
        h.push_str(pressure.as_str());
        h.push_u64(spec.config_generation);
        h.push_str(&spec.contract_basis_digest);
        h.push_bool(params.reconciliation_required);
        h.push_str(&params.repair_guidance);
        h.push_u64(self.last_timestamp_ns);
        let receipt_digest = h.finish_hex();

        let receipt = ServiceLifecycleReceipt {
            instance_id: spec.instance_id.clone(),
            command: params.command,
            idempotency_key: auth.idempotency_key.as_str().to_owned(),
            previous_state: params.previous_state,
            new_state: params.new_state,
            knowledge_state: params.knowledge_state,
            provenance_class: params.provenance_class,
            effect_state: params.effect_state,
            obligation_state: params.obligation_state,
            lease_fence: params.lease_fence,
            quiescence_proof_digest: params.quiescence_proof_digest,
            published_root_digest: self.published_root_digest.clone(),
            quarantined_staged_objects: params.quarantined_staged_objects,
            leaked_obligations_count: params.leaked_obligations_count,
            stranded_workers: params.stranded_workers,
            resource_pressure: pressure,
            config_generation: spec.config_generation,
            contract_basis_digest: spec.contract_basis_digest.clone(),
            replayed_idempotently: false,
            reconciliation_required: params.reconciliation_required,
            repair_guidance: params.repair_guidance,
            timestamp_ns: self.last_timestamp_ns,
            receipt_digest,
        };

        self.idempotency_ledger.insert(
            auth.idempotency_key.as_str().to_owned(),
            RetainedIdempotencyEntry {
                request_fingerprint: request_fingerprint.to_owned(),
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }
}

struct ReceiptParams {
    command: ServiceCommandKind,
    previous_state: ServiceState,
    new_state: ServiceState,
    knowledge_state: KnowledgeState,
    provenance_class: ProvenanceClass,
    effect_state: EffectState,
    obligation_state: ObligationState,
    lease_fence: Option<u64>,
    quiescence_proof_digest: Option<String>,
    quarantined_staged_objects: u64,
    leaked_obligations_count: u64,
    stranded_workers: Vec<String>,
    reconciliation_required: bool,
    repair_guidance: String,
}

fn require_grant(
    auth: &ServiceCommandAuthority,
    required_grant: RuntimeGrant,
    guidance: &str,
) -> Result<(), ServiceLifecycleError> {
    if !auth.grants.contains(&required_grant) {
        return Err(ServiceLifecycleError::Unauthorized {
            required_grant,
            guidance: guidance.to_owned(),
        });
    }
    Ok(())
}

fn fingerprint_drain_schedule(schedule: &DrainSchedule) -> String {
    let mut h = HashBuf::new("doc019-drain-schedule");
    h.push_u64(schedule.elapsed_drain_ns);
    h.push_u64(schedule.cooperative_workers.len() as u64);
    for worker in &schedule.cooperative_workers {
        h.push_str(worker);
    }
    h.push_bool(schedule.indeterminate_reconciliation_note.is_some());
    if let Some(note) = &schedule.indeterminate_reconciliation_note {
        h.push_str(note);
    }
    h.finish_hex()
}

fn validate_drain_schedule(
    active_workers: &[String],
    schedule: &DrainSchedule,
) -> Result<(), ServiceLifecycleError> {
    let mut seen = BTreeSet::new();
    for worker in &schedule.cooperative_workers {
        if !active_workers.iter().any(|registered| registered == worker) {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "drain_schedule.cooperative_workers".to_owned(),
                detail: format!("unknown worker '{worker}'"),
            });
        }
        if !seen.insert(worker.as_str()) {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "drain_schedule.cooperative_workers".to_owned(),
                detail: format!("duplicate worker '{worker}'"),
            });
        }
    }
    if let Some(note) = &schedule.indeterminate_reconciliation_note {
        if note.trim().is_empty() {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "drain_schedule.indeterminate_reconciliation_note".to_owned(),
                detail: "reconciliation note must be non-empty when provided".to_owned(),
            });
        }
        validate_no_secret_leak("indeterminate_reconciliation_note", note)?;
    }
    Ok(())
}

fn fingerprint_request(
    command: ServiceCommandKind,
    instance_id: &str,
    detail: &str,
    config_generation: u64,
) -> String {
    let mut h = HashBuf::new("doc019-req-fp");
    h.push_str(command.as_str());
    h.push_str(instance_id);
    h.push_str(detail);
    h.push_u64(config_generation);
    h.finish_hex()
}

fn build_active_runtime_instance(
    spec: &ServiceInstallSpec,
    auth: &ServiceCommandAuthority,
    lease_id: &str,
    lease_fence: u64,
    now: TimestampNs,
    remaining_budget: BudgetVector,
) -> Result<ActiveRuntimeInstance, ServiceLifecycleError> {
    let anchor = sha256_digest(spec.initial_published_root_digest.as_bytes());
    let cap_strings: Vec<String> = [
        RuntimeGrant::ObserveStatus.as_str().to_owned(),
        RuntimeGrant::AgentCancel.as_str().to_owned(),
        RuntimeGrant::RepairPrepare.as_str().to_owned(),
        RuntimeGrant::RepairCommit.as_str().to_owned(),
        RuntimeGrant::LedgerAppend.as_str().to_owned(),
        RuntimeGrant::ObjectStage.as_str().to_owned(),
        RuntimeGrant::ObjectPublish.as_str().to_owned(),
    ]
    .into_iter()
    .collect();

    let process_id =
        RegionId::new(format!("region:process:{}", spec.instance_id)).map_err(|e| {
            ServiceLifecycleError::RuntimeRegionFailure {
                detail: e.to_string(),
            }
        })?;
    let root_spec = RootAuthoritySpec {
        trace_id: auth.trace_id.clone(),
        operation_id: auth.operation_id.clone(),
        principal: auth.principal.clone(),
        capabilities: cap_strings.clone(),
        deadline: None,
        priority: 10,
        budgets: remaining_budget,
        privacy_scope: "service-control-plane".to_owned(),
        retention_scope: "service-lifecycle-audit".to_owned(),
        anchor_universe: anchor,
        generation: spec.config_generation,
    };

    let (mut process_cx, mut tree) = AuthorityCx::root(
        root_spec.clone(),
        process_id,
        RegionKind::Process,
        remaining_budget,
        now,
    )
    .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
        detail: e.to_string(),
    })?;

    let prop_id = RegionId::new(format!("region:property:{}", spec.instance_id)).map_err(|e| {
        ServiceLifecycleError::RuntimeRegionFailure {
            detail: e.to_string(),
        }
    })?;
    let mut property_cx = process_cx
        .scope_down(
            &mut tree,
            prop_id,
            RegionKind::Property,
            remaining_budget,
            root_spec.clone(),
            now,
        )
        .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
            detail: e.to_string(),
        })?;

    let ops_id = RegionId::new(format!("region:ops:{}", spec.instance_id)).map_err(|e| {
        ServiceLifecycleError::RuntimeRegionFailure {
            detail: e.to_string(),
        }
    })?;
    let ops_cx = property_cx
        .scope_down(
            &mut tree,
            ops_id,
            RegionKind::Operations,
            remaining_budget,
            root_spec,
            now,
        )
        .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
            detail: e.to_string(),
        })?;

    let ob_id_str = format!(
        "obligation:service:{}:fence-{}",
        spec.instance_id, lease_fence
    );
    let obligation = new_obligation(
        ob_id_str,
        auth.operation_id.clone(),
        format!(
            "service '{}' fence {} drains cooperatively or records INV-006 reconciliation note",
            spec.instance_id, lease_fence
        ),
    )
    .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
        detail: e.to_string(),
    })?;
    let lifecycle_obligation_id = obligation.obligation_id.clone();
    ops_cx
        .register_obligation(&mut tree, obligation)
        .map_err(|e| ServiceLifecycleError::RuntimeRegionFailure {
            detail: e.to_string(),
        })?;

    Ok(ActiveRuntimeInstance {
        tree,
        process_cx,
        property_cx,
        ops_cx,
        lease_id: lease_id.to_owned(),
        lease_fence,
        lifecycle_obligation_id,
        active_workers: spec.workers.clone(),
    })
}

/// Validate a [`ServiceInstallSpec`] against every security, permission, generation, path,
/// resource-limit, log-rotation, and zero-secret invariant.
pub fn validate_install_spec(spec: &ServiceInstallSpec) -> Result<(), ServiceLifecycleError> {
    if !spec.platform.is_supported() {
        let label = spec.platform.as_str();
        validate_no_secret_leak("platform", label)?;
        let safe_label =
            if label.len() > 64 || validate_no_control_or_shell("platform", label).is_err() {
                "<redacted-platform-label>".to_owned()
            } else {
                label.to_owned()
            };
        return Err(ServiceLifecycleError::UnsupportedPlatform {
            platform: safe_label,
            guidance: "choose one of linux_systemd, macos_launchd, windows_service, supervised_foreground, or container_init".to_owned(),
        });
    }
    if spec.allow_lab_tainted_artifacts {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "allow_lab_tainted_artifacts".to_owned(),
            detail: "INV-032 prohibits laboratory-tainted artifacts in production service lifecycle specs".to_owned(),
        });
    }
    validate_no_secret_leak("instance_id", &spec.instance_id)?;
    validate_safe_identifier("instance_id", &spec.instance_id, 64)?;
    validate_safe_path("binary_path", &spec.binary_path, &spec.platform)?;
    validate_safe_path("state_dir", &spec.state_dir, &spec.platform)?;
    validate_safe_path("config_path", &spec.config_path, &spec.platform)?;
    validate_safe_path(
        "log_rotation.log_dir",
        &spec.log_rotation.log_dir,
        &spec.platform,
    )?;
    validate_sha256_prefixed("binary_digest", &spec.binary_digest)?;
    validate_sha256_prefixed("config_digest", &spec.config_digest)?;
    validate_sha256_prefixed("contract_basis_digest", &spec.contract_basis_digest)?;
    validate_sha256_prefixed(
        "initial_published_root_digest",
        &spec.initial_published_root_digest,
    )?;

    validate_no_secret_leak("app_generation", &spec.app_generation)?;
    if spec.app_generation.trim().is_empty()
        || spec.app_generation.eq_ignore_ascii_case("latest")
        || spec.app_generation.to_ascii_lowercase().contains("latest")
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "app_generation".to_owned(),
            detail:
                "mutable 'latest' or empty app_generation is forbidden; pin an immutable generation"
                    .to_owned(),
        });
    }
    validate_no_control_or_shell("app_generation", &spec.app_generation)?;
    if spec.policy_generation == 0 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "policy_generation".to_owned(),
            detail: "policy_generation must be >= 1".to_owned(),
        });
    }
    if spec.config_generation == 0 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "config_generation".to_owned(),
            detail: "config_generation must be >= 1".to_owned(),
        });
    }

    validate_user_policy(&spec.user_policy, &spec.platform)?;
    validate_resource_limits(&spec.resource_limits)?;
    validate_log_rotation_policy(&spec.log_rotation)?;

    if spec.workers.is_empty() || spec.workers.len() > MAX_SERVICE_WORKERS {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "workers".to_owned(),
            detail: format!("must register 1..={MAX_SERVICE_WORKERS} named workers"),
        });
    }
    let mut seen = BTreeSet::new();
    for worker in &spec.workers {
        validate_no_secret_leak("workers[]", worker)?;
        validate_safe_identifier("workers[]", worker, 64)?;
        if !seen.insert(worker.as_str()) {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "workers".to_owned(),
                detail: format!("duplicate worker id '{worker}'"),
            });
        }
    }
    if spec.lease_ttl_ns < 1_000_000_000 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "lease_ttl_ns".to_owned(),
            detail: "lease_ttl_ns must be >= 1s (1_000_000_000ns)".to_owned(),
        });
    }
    Ok(())
}

fn validate_user_policy(
    policy: &ServiceUserPolicy,
    platform: &ServicePlatform,
) -> Result<(), ServiceLifecycleError> {
    if policy.allow_ambient_secrets_in_env {
        return Err(ServiceLifecycleError::SecretLeakRefused {
            surface: "user_policy.allow_ambient_secrets_in_env".to_owned(),
            rule: "ambient_env_secrets_forbidden_use_secret_handle".to_owned(),
        });
    }
    if !policy.no_new_privileges {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy.no_new_privileges".to_owned(),
            detail: "no_new_privileges must be true".to_owned(),
        });
    }
    let user_lower = policy.service_user.trim().to_ascii_lowercase();
    let group_lower = policy.service_group.trim().to_ascii_lowercase();
    let forbidden_accounts = [
        "",
        "root",
        "0",
        "uid0",
        "wheel",
        "system",
        "localsystem",
        "nt authority\\system",
        "administrator",
    ];
    if forbidden_accounts.contains(&user_lower.as_str())
        || forbidden_accounts.contains(&group_lower.as_str())
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy.service_user".to_owned(),
            detail: "privileged root/SYSTEM service account is forbidden; dedicate a non-privileged service account".to_owned(),
        });
    }
    validate_no_secret_leak("user_policy.service_user", &policy.service_user)?;
    validate_no_secret_leak("user_policy.service_group", &policy.service_group)?;
    validate_no_control_or_shell("user_policy.service_user", &policy.service_user)?;
    validate_no_control_or_shell("user_policy.service_group", &policy.service_group)?;
    if matches!(platform, ServicePlatform::WindowsService) {
        let Some(account) = policy.service_user.strip_prefix("NT SERVICE\\") else {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "user_policy.service_user".to_owned(),
                detail: "Windows service must use a scoped virtual service account ('NT SERVICE\\<name>')".to_owned(),
            });
        };
        validate_safe_identifier("user_policy.service_user", account, 64)?;
        let group_account = policy
            .service_group
            .strip_prefix("NT SERVICE\\")
            .unwrap_or(&policy.service_group);
        validate_safe_identifier("user_policy.service_group", group_account, 64)?;
    } else {
        validate_safe_identifier("user_policy.service_user", &policy.service_user, 64)?;
        validate_safe_identifier("user_policy.service_group", &policy.service_group, 64)?;
        if policy.uid == 0 || policy.gid == 0 {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "user_policy.uid".to_owned(),
                detail: "UID 0 and GID 0 are strictly forbidden on POSIX/container platforms"
                    .to_owned(),
            });
        }
    }
    // World bits MUST be masked off by umask (0o007).
    if (policy.umask_octal & 0o007) != 0o007 || policy.umask_octal > 0o777 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy.umask_octal".to_owned(),
            detail: format!(
                "umask 0o{:03o} permits world access; mask at least 0o007 (e.g. 0o077 or 0o027)",
                policy.umask_octal
            ),
        });
    }
    if !matches!(policy.state_dir_mode, 0o700 | 0o750) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy.state_dir_mode".to_owned(),
            detail: format!(
                "state_dir_mode 0o{:03o} must be 0o700 or 0o750 (never world-accessible)",
                policy.state_dir_mode
            ),
        });
    }
    if !matches!(policy.config_file_mode, 0o600 | 0o640) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy.config_file_mode".to_owned(),
            detail: format!(
                "config_file_mode 0o{:03o} must be 0o600 or 0o640 (never world-readable)",
                policy.config_file_mode
            ),
        });
    }
    Ok(())
}

fn validate_resource_limits(limits: &ServiceResourceLimits) -> Result<(), ServiceLifecycleError> {
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&limits.max_memory_bytes) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.max_memory_bytes".to_owned(),
            detail: format!("must be in {MIN_MEMORY_BYTES}..={MAX_MEMORY_BYTES}"),
        });
    }
    if !(MIN_OPEN_FDS..=MAX_OPEN_FDS).contains(&limits.max_open_fds) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.max_open_fds".to_owned(),
            detail: format!("must be in {MIN_OPEN_FDS}..={MAX_OPEN_FDS}"),
        });
    }
    if !(MIN_TASKS_CAP..=MAX_TASKS_CAP).contains(&limits.max_tasks_or_pids) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.max_tasks_or_pids".to_owned(),
            detail: format!("must be in {MIN_TASKS_CAP}..={MAX_TASKS_CAP}"),
        });
    }
    if !(MIN_CPU_QUOTA_PERCENT..=MAX_CPU_QUOTA_PERCENT).contains(&limits.cpu_quota_percent) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.cpu_quota_percent".to_owned(),
            detail: format!("must be in {MIN_CPU_QUOTA_PERCENT}..={MAX_CPU_QUOTA_PERCENT}"),
        });
    }
    if !(MIN_DRAIN_TIMEOUT_NS..=MAX_DRAIN_TIMEOUT_NS).contains(&limits.drain_timeout_ns) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.drain_timeout_ns".to_owned(),
            detail: format!("must be in {MIN_DRAIN_TIMEOUT_NS}..={MAX_DRAIN_TIMEOUT_NS}"),
        });
    }
    if !(MIN_DRAIN_TIMEOUT_NS..=MAX_DRAIN_TIMEOUT_NS).contains(&limits.startup_timeout_ns) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.startup_timeout_ns".to_owned(),
            detail: format!("must be in {MIN_DRAIN_TIMEOUT_NS}..={MAX_DRAIN_TIMEOUT_NS}"),
        });
    }
    if !(MIN_RESTART_BURST..=MAX_RESTART_BURST).contains(&limits.max_restart_burst) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.max_restart_burst".to_owned(),
            detail: format!("must be in {MIN_RESTART_BURST}..={MAX_RESTART_BURST}"),
        });
    }
    if limits.restart_window_ns < 1_000_000_000 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.restart_window_ns".to_owned(),
            detail: "restart_window_ns must be >= 1s".to_owned(),
        });
    }
    if limits.storage_spool_cap_bytes < 16 * 1024 * 1024 {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.storage_spool_cap_bytes".to_owned(),
            detail: "storage_spool_cap_bytes must be >= 16 MiB".to_owned(),
        });
    }
    Ok(())
}

fn validate_log_rotation_policy(policy: &LogRotationPolicy) -> Result<(), ServiceLifecycleError> {
    if !policy.redact_secrets_required {
        return Err(ServiceLifecycleError::SecretLeakRefused {
            surface: "log_rotation.redact_secrets_required".to_owned(),
            rule: "log_secret_redaction_must_be_enabled".to_owned(),
        });
    }
    if !(MIN_LOG_FILE_BYTES..=MAX_LOG_FILE_BYTES).contains(&policy.max_file_bytes) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "log_rotation.max_file_bytes".to_owned(),
            detail: format!("must be in {MIN_LOG_FILE_BYTES}..={MAX_LOG_FILE_BYTES}"),
        });
    }
    if policy.max_rotated_files == 0 || policy.max_rotated_files > MAX_ROTATED_LOG_FILES {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "log_rotation.max_rotated_files".to_owned(),
            detail: format!("must be in 1..={MAX_ROTATED_LOG_FILES}"),
        });
    }
    if policy.max_total_disk_bytes < policy.max_file_bytes
        || policy.max_total_disk_bytes > MAX_TOTAL_LOG_DISK_BYTES
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "log_rotation.max_total_disk_bytes".to_owned(),
            detail: format!(
                "must be >= max_file_bytes ({}) and <= {MAX_TOTAL_LOG_DISK_BYTES}",
                policy.max_file_bytes
            ),
        });
    }
    Ok(())
}

fn validate_safe_identifier(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), ServiceLifecycleError> {
    if value.is_empty()
        || value.len() > max_len
        || value.starts_with('.')
        || value.contains("..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: format!(
                "must be 1..={max_len} ASCII [A-Za-z0-9._-] without leading '.' or '..'"
            ),
        });
    }
    Ok(())
}

fn validate_safe_path(
    field: &str,
    path: &str,
    platform: &ServicePlatform,
) -> Result<(), ServiceLifecycleError> {
    validate_no_control_or_shell(field, path)?;
    validate_no_secret_leak(field, path)?;
    if path.is_empty() || path.len() > 256 || path.contains("..") {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "path must be non-empty, <= 256 bytes, and contain no '..' traversal"
                .to_owned(),
        });
    }
    if !matches!(platform, ServicePlatform::WindowsService)
        && path.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "POSIX/container service paths may not contain whitespace (prevents ExecStart/ReadWritePaths argument splitting)".to_owned(),
        });
    }
    let is_abs = if matches!(platform, ServicePlatform::WindowsService) {
        path.len() >= 3
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':'
            && matches!(path.as_bytes()[2], b'\\' | b'/')
    } else {
        path.starts_with('/')
    };
    if !is_abs {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "must be an absolute path for the target platform".to_owned(),
        });
    }
    Ok(())
}

fn validate_no_control_or_shell(field: &str, value: &str) -> Result<(), ServiceLifecycleError> {
    if value.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<' | b'"' | b'\''
            )
    }) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "contains forbidden control character or shell metacharacter".to_owned(),
        });
    }
    Ok(())
}

fn validate_sha256_prefixed(field: &str, value: &str) -> Result<(), ServiceLifecycleError> {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "must be canonical 'sha256:<64 lowercase hex>'".to_owned(),
        });
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "must be canonical 'sha256:<64 lowercase hex>'".to_owned(),
        });
    }
    Ok(())
}

/// Fail-closed secret-material detector applied to rendered units, logs, and diagnostics.
pub fn validate_no_secret_leak(surface: &str, text: &str) -> Result<(), ServiceLifecycleError> {
    let lower = text.to_ascii_lowercase();
    let patterns: &[(&str, &str)] = &[
        ("-----begin", "pem_private_key_block"),
        ("bearer ", "bearer_credential"),
        ("password=", "inline_password_assignment"),
        ("passwd=", "inline_password_assignment"),
        ("api_key=", "inline_api_key_assignment"),
        ("secret=", "inline_secret_assignment"),
        ("token=", "inline_token_assignment"),
        ("cookie=", "inline_cookie_assignment"),
        ("authorization:", "http_authorization_header"),
        ("rtsp://", "raw_rtsp_uri_credentials_risk"),
        ("rtsps://", "raw_rtsps_uri_credentials_risk"),
    ];
    for (needle, rule) in patterns {
        if lower.contains(needle) {
            return Err(ServiceLifecycleError::SecretLeakRefused {
                surface: surface.to_owned(),
                rule: (*rule).to_owned(),
            });
        }
    }
    Ok(())
}

/// Deterministically render a hardened platform descriptor for any supported [`ServicePlatform`].
pub fn render_platform_unit(
    spec: &ServiceInstallSpec,
) -> Result<RenderedPlatformUnit, ServiceLifecycleError> {
    validate_install_spec(spec)?;
    let drain_secs = (spec.resource_limits.drain_timeout_ns / 1_000_000_000).max(1);
    let startup_secs = (spec.resource_limits.startup_timeout_ns / 1_000_000_000).max(1);
    let restart_window_secs = (spec.resource_limits.restart_window_ns / 1_000_000_000).max(1);

    let (descriptor_path, content) = match &spec.platform {
        ServicePlatform::LinuxSystemd => {
            let path = format!("/etc/systemd/system/{}.service", spec.instance_id);
            let unit = format!(
                "[Unit]\n\
Description=Franken Surveillance System Site Daemon ({instance})\n\
After=network-online.target local-fs.target\n\
Wants=network-online.target\n\
StartLimitIntervalSec={restart_window_secs}\n\
StartLimitBurst={burst}\n\
\n\
[Service]\n\
Type=simple\n\
User={user}\n\
Group={group}\n\
UMask={umask:04o}\n\
ExecStart={bin} site run --foreground-supervised --instance {instance} --config {cfg} --config-generation {cgen} --state-dir {state} --log-dir {logs}\n\
Restart=on-failure\n\
RestartSec=2\n\
TimeoutStartSec={startup_secs}\n\
TimeoutStopSec={drain_secs}\n\
KillMode=mixed\n\
KillSignal=SIGTERM\n\
NoNewPrivileges=yes\n\
PrivateTmp=yes\n\
ProtectSystem={protect_sys}\n\
ProtectHome=yes\n\
ReadWritePaths={state} {logs}\n\
MemoryMax={mem}\n\
TasksMax={tasks}\n\
LimitNOFILE={fds}\n\
CPUQuota={cpu}%\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
                instance = spec.instance_id,
                burst = spec.resource_limits.max_restart_burst,
                user = spec.user_policy.service_user,
                group = spec.user_policy.service_group,
                umask = spec.user_policy.umask_octal,
                bin = spec.binary_path,
                cfg = spec.config_path,
                cgen = spec.config_generation,
                state = spec.state_dir,
                logs = spec.log_rotation.log_dir,
                protect_sys = if spec.user_policy.read_only_root_fs {
                    "strict"
                } else {
                    "full"
                },
                mem = spec.resource_limits.max_memory_bytes,
                tasks = spec.resource_limits.max_tasks_or_pids,
                fds = spec.resource_limits.max_open_fds,
                cpu = spec.resource_limits.cpu_quota_percent,
            );
            (path, unit)
        }
        ServicePlatform::MacOsLaunchd => {
            let label = format!("com.frankensurveillance.{}", spec.instance_id);
            let path = format!("/Library/LaunchDaemons/{label}.plist");
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key><string>{label}</string>\n\
  <key>UserName</key><string>{user}</string>\n\
  <key>GroupName</key><string>{group}</string>\n\
  <key>Umask</key><integer>{umask}</integer>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin}</string>\n\
    <string>site</string>\n\
    <string>run</string>\n\
    <string>--foreground-supervised</string>\n\
    <string>--instance</string><string>{instance}</string>\n\
    <string>--config</string><string>{cfg}</string>\n\
    <string>--config-generation</string><string>{cgen}</string>\n\
    <string>--state-dir</string><string>{state}</string>\n\
  </array>\n\
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n\
  <key>ExitTimeOut</key><integer>{drain_secs}</integer>\n\
  <key>ThrottleInterval</key><integer>{restart_window_secs}</integer>\n\
  <key>HardResourceLimits</key>\n\
  <dict>\n\
    <key>NumberOfFiles</key><integer>{fds}</integer>\n\
    <key>ResidentSetSize</key><integer>{mem}</integer>\n\
    <key>NumberOfProcesses</key><integer>{tasks}</integer>\n\
  </dict>\n\
  <key>StandardOutPath</key><string>{logs}/{instance}.stdout.log</string>\n\
  <key>StandardErrorPath</key><string>{logs}/{instance}.stderr.log</string>\n\
</dict>\n\
</plist>\n",
                user = spec.user_policy.service_user,
                group = spec.user_policy.service_group,
                umask = spec.user_policy.umask_octal,
                bin = spec.binary_path,
                instance = spec.instance_id,
                cfg = spec.config_path,
                cgen = spec.config_generation,
                state = spec.state_dir,
                fds = spec.resource_limits.max_open_fds,
                mem = spec.resource_limits.max_memory_bytes,
                tasks = spec.resource_limits.max_tasks_or_pids,
                logs = spec.log_rotation.log_dir,
            );
            (path, plist)
        }
        ServicePlatform::WindowsService => {
            let path = format!(
                "C:\\ProgramData\\FSS\\services\\{}.scm.toml",
                spec.instance_id
            );
            let manifest = format!(
                "service_name = \"{}\"\n\
account = \"{}\"\n\
binary_path = \"{}\"\n\
arguments = [\"site\", \"run\", \"--foreground-supervised\", \"--instance\", \"{}\", \"--config\", \"{}\", \"--config-generation\", \"{}\", \"--state-dir\", \"{}\"]\n\
shutdown_timeout_ms = {}\n\
startup_timeout_ms = {}\n\
restart_burst_limit = {}\n\
restart_window_secs = {}\n\
job_object_memory_limit_bytes = {}\n\
job_object_process_limit = {}\n\
handle_limit = {}\n\
cpu_quota_percent = {}\n\
log_dir = \"{}\"\n\
log_max_file_bytes = {}\n\
log_max_rotated_files = {}\n\
log_max_total_disk_bytes = {}\n\
ambient_env_secrets_allowed = false\n",
                spec.instance_id,
                spec.user_policy.service_user.replace('\\', "\\\\"),
                spec.binary_path.replace('\\', "\\\\"),
                spec.instance_id,
                spec.config_path.replace('\\', "\\\\"),
                spec.config_generation,
                spec.state_dir.replace('\\', "\\\\"),
                spec.resource_limits.drain_timeout_ns / 1_000_000,
                spec.resource_limits.startup_timeout_ns / 1_000_000,
                spec.resource_limits.max_restart_burst,
                restart_window_secs,
                spec.resource_limits.max_memory_bytes,
                spec.resource_limits.max_tasks_or_pids,
                spec.resource_limits.max_open_fds,
                spec.resource_limits.cpu_quota_percent,
                spec.log_rotation.log_dir.replace('\\', "\\\\"),
                spec.log_rotation.max_file_bytes,
                spec.log_rotation.max_rotated_files,
                spec.log_rotation.max_total_disk_bytes,
            );
            (path, manifest)
        }
        ServicePlatform::SupervisedForeground => {
            let path = format!("{}/{}.foreground.profile", spec.state_dir, spec.instance_id);
            let profile = format!(
                "mode=supervised_foreground\n\
instance={}\n\
uid={}\n\
gid={}\n\
umask={:04o}\n\
exec={} site run --foreground-supervised --instance {} --config {} --config-generation {} --state-dir {} --log-dir {}\n\
drain_timeout_secs={drain_secs}\n\
memory_limit_bytes={}\n\
open_fds_limit={}\n\
tasks_limit={}\n\
log_total_cap_bytes={}\n",
                spec.instance_id,
                spec.user_policy.uid,
                spec.user_policy.gid,
                spec.user_policy.umask_octal,
                spec.binary_path,
                spec.instance_id,
                spec.config_path,
                spec.config_generation,
                spec.state_dir,
                spec.log_rotation.log_dir,
                spec.resource_limits.max_memory_bytes,
                spec.resource_limits.max_open_fds,
                spec.resource_limits.max_tasks_or_pids,
                spec.log_rotation.max_total_disk_bytes,
            );
            (path, profile)
        }
        ServicePlatform::ContainerInit => {
            let path = format!("/etc/fss/container/{}.init.profile", spec.instance_id);
            let profile = format!(
                "mode=container_init\n\
instance={}\n\
run_as_uid={}\n\
run_as_gid={}\n\
read_only_root_fs={}\n\
no_new_privileges=true\n\
stop_signal=SIGTERM\n\
stop_grace_period_secs={drain_secs}\n\
memory_limit_bytes={}\n\
pids_limit={}\n\
nofile_limit={}\n\
cpu_quota_percent={}\n\
exec={} site run --foreground-supervised --instance {} --config {} --config-generation {} --state-dir {} --log-dir {}\n",
                spec.instance_id,
                spec.user_policy.uid,
                spec.user_policy.gid,
                spec.user_policy.read_only_root_fs,
                spec.resource_limits.max_memory_bytes,
                spec.resource_limits.max_tasks_or_pids,
                spec.resource_limits.max_open_fds,
                spec.resource_limits.cpu_quota_percent,
                spec.binary_path,
                spec.instance_id,
                spec.config_path,
                spec.config_generation,
                spec.state_dir,
                spec.log_rotation.log_dir,
            );
            (path, profile)
        }
        ServicePlatform::Unsupported { platform_label } => {
            validate_no_secret_leak("platform", platform_label)?;
            let safe_label = if platform_label.len() > 64
                || validate_no_control_or_shell("platform", platform_label).is_err()
            {
                "<redacted-platform-label>".to_owned()
            } else {
                platform_label.clone()
            };
            return Err(ServiceLifecycleError::UnsupportedPlatform {
                platform: safe_label,
                guidance: "use a supported platform profile".to_owned(),
            });
        }
    };

    validate_no_secret_leak("rendered_platform_unit", &content)?;
    let content_digest = format_digest_hex(sha256_digest(content.as_bytes()));
    Ok(RenderedPlatformUnit {
        platform: spec.platform.clone(),
        descriptor_path,
        content,
        content_digest,
        host_activation_performed: false,
    })
}

fn write_len_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn read_u64(data: &[u8], cursor: &mut usize) -> Result<u64, ServiceLifecycleError> {
    if data.len().saturating_sub(*cursor) < 8 {
        return Err(ServiceLifecycleError::CheckpointCorrupt {
            detail: "truncated u64 field in SVLC checkpoint".to_owned(),
        });
    }
    let val = u64::from_be_bytes([
        data[*cursor],
        data[*cursor + 1],
        data[*cursor + 2],
        data[*cursor + 3],
        data[*cursor + 4],
        data[*cursor + 5],
        data[*cursor + 6],
        data[*cursor + 7],
    ]);
    *cursor += 8;
    Ok(val)
}

fn read_len_str(data: &[u8], cursor: &mut usize) -> Result<String, ServiceLifecycleError> {
    if data.len().saturating_sub(*cursor) < 4 {
        return Err(ServiceLifecycleError::CheckpointCorrupt {
            detail: "truncated string length prefix in SVLC checkpoint".to_owned(),
        });
    }
    let len = u32::from_be_bytes([
        data[*cursor],
        data[*cursor + 1],
        data[*cursor + 2],
        data[*cursor + 3],
    ]) as usize;
    *cursor += 4;
    if len > 4096 || data.len().saturating_sub(*cursor) < len {
        return Err(ServiceLifecycleError::CheckpointCorrupt {
            detail: format!("invalid or truncated string length {len} in SVLC checkpoint"),
        });
    }
    let s = std::str::from_utf8(&data[*cursor..*cursor + len])
        .map_err(|_| ServiceLifecycleError::CheckpointCorrupt {
            detail: "non-UTF-8 string in SVLC checkpoint".to_owned(),
        })?
        .to_owned();
    *cursor += len;
    Ok(s)
}

/// Strictly parse and validate a bounded JSON [`ServiceInstallSpec`] without ambient I/O.
///
/// Rejects unknown fields at every nesting level, non-canonical integers, embedded secrets
/// (without echoing untrusted text), root/UID-0 accounts, permissive umasks, path traversal,
/// POSIX path whitespace injection, `"latest"` generations, and `INV-032` lab taint.
pub fn parse_service_install_spec_json(
    bytes: &[u8],
) -> Result<ServiceInstallSpec, ServiceLifecycleError> {
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_SPEC_INPUT_BYTES {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "spec".to_owned(),
            detail: format!("spec JSON must be 1..={MAX_SERVICE_SPEC_INPUT_BYTES} bytes"),
        });
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| ServiceLifecycleError::InvalidSpec {
        field: "spec".to_owned(),
        detail: "spec input must be valid UTF-8".to_owned(),
    })?;
    let value = json_input::parse(raw).map_err(|_| ServiceLifecycleError::InvalidSpec {
        field: "spec".to_owned(),
        detail: "malformed JSON document".to_owned(),
    })?;
    let fields = value
        .object()
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "spec".to_owned(),
            detail: "top-level spec must be a JSON object".to_owned(),
        })?;
    let root_allowed = [
        "schema",
        "instance_id",
        "platform",
        "binary_path",
        "binary_digest",
        "state_dir",
        "config_path",
        "config_digest",
        "app_generation",
        "policy_generation",
        "config_generation",
        "contract_basis_digest",
        "initial_published_root_digest",
        "user_policy",
        "resource_limits",
        "log_rotation",
        "workers",
        "lease_ttl_ns",
        "allow_lab_tainted_artifacts",
    ];
    if fields.keys().any(|k| !root_allowed.contains(&k.as_str())) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "spec".to_owned(),
            detail: "unknown field in ServiceInstallSpec JSON".to_owned(),
        });
    }
    if let Some(schema_val) = fields.get("schema") {
        let schema_str = schema_val
            .text()
            .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                field: "schema".to_owned(),
                detail: "schema must be a JSON string".to_owned(),
            })?;
        validate_no_secret_leak("schema", schema_str)?;
        if schema_str != SERVICE_LIFECYCLE_SPEC_DOMAIN {
            return Err(ServiceLifecycleError::InvalidSpec {
                field: "schema".to_owned(),
                detail: format!("expected schema '{SERVICE_LIFECYCLE_SPEC_DOMAIN}'"),
            });
        }
    }

    let platform_raw = req_json_str(fields, "platform")?;
    validate_no_secret_leak("platform", platform_raw)?;
    validate_no_control_or_shell("platform", platform_raw)?;
    let platform = ServicePlatform::parse(platform_raw);
    if !platform.is_supported() {
        return Err(ServiceLifecycleError::UnsupportedPlatform {
            platform: if platform_raw.len() > 64 {
                "<redacted-platform-label>".to_owned()
            } else {
                platform_raw.to_owned()
            },
            guidance: "choose one of linux_systemd, macos_launchd, windows_service, supervised_foreground, or container_init".to_owned(),
        });
    }

    let is_win = matches!(platform, ServicePlatform::WindowsService);
    let mut user_policy = if is_win {
        ServiceUserPolicy::hardened_windows_default()
    } else {
        ServiceUserPolicy::hardened_posix_default()
    };
    if let Some(up_val) = fields.get("user_policy") {
        apply_user_policy_json(up_val, &mut user_policy)?;
    }

    let mut resource_limits = ServiceResourceLimits::reference_default();
    if let Some(rl_val) = fields.get("resource_limits") {
        apply_resource_limits_json(rl_val, &mut resource_limits)?;
    }

    let mut log_rotation = LogRotationPolicy::reference_default();
    if is_win {
        log_rotation.log_dir = "C:\\ProgramData\\FSS\\logs".to_owned();
    }
    if let Some(lr_val) = fields.get("log_rotation") {
        apply_log_rotation_json(lr_val, &mut log_rotation)?;
    }

    let workers_val = fields
        .get("workers")
        .and_then(Value::array)
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "workers".to_owned(),
            detail: "workers must be a non-empty JSON array of strings".to_owned(),
        })?;
    if workers_val.len() > MAX_SERVICE_WORKERS {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "workers".to_owned(),
            detail: format!("must register 1..={MAX_SERVICE_WORKERS} named workers"),
        });
    }
    let mut workers = Vec::with_capacity(workers_val.len());
    for item in workers_val {
        let w = item
            .text()
            .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                field: "workers[]".to_owned(),
                detail: "worker entries must be strings".to_owned(),
            })?;
        validate_no_secret_leak("workers[]", w)?;
        workers.push(w.to_owned());
    }

    let allow_lab_tainted_artifacts = match fields.get("allow_lab_tainted_artifacts") {
        None => false,
        Some(v) => v
            .boolean()
            .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                field: "allow_lab_tainted_artifacts".to_owned(),
                detail: "must be a JSON boolean".to_owned(),
            })?,
    };

    let spec = ServiceInstallSpec {
        instance_id: req_json_str(fields, "instance_id")?.to_owned(),
        platform,
        binary_path: req_json_str(fields, "binary_path")?.to_owned(),
        binary_digest: req_json_str(fields, "binary_digest")?.to_owned(),
        state_dir: req_json_str(fields, "state_dir")?.to_owned(),
        config_path: req_json_str(fields, "config_path")?.to_owned(),
        config_digest: req_json_str(fields, "config_digest")?.to_owned(),
        app_generation: req_json_str(fields, "app_generation")?.to_owned(),
        policy_generation: req_json_u64(fields, "policy_generation")?,
        config_generation: req_json_u64(fields, "config_generation")?,
        contract_basis_digest: req_json_str(fields, "contract_basis_digest")?.to_owned(),
        initial_published_root_digest: req_json_str(fields, "initial_published_root_digest")?
            .to_owned(),
        user_policy,
        resource_limits,
        log_rotation,
        workers,
        lease_ttl_ns: match fields.get("lease_ttl_ns") {
            None => 60_000_000_000,
            Some(_) => req_json_u64(fields, "lease_ttl_ns")?,
        },
        allow_lab_tainted_artifacts,
    };
    validate_install_spec(&spec)?;
    Ok(spec)
}

fn req_json_str<'a>(
    fields: &'a BTreeMap<String, Value>,
    name: &'static str,
) -> Result<&'a str, ServiceLifecycleError> {
    let val = fields.get(name).and_then(Value::text).ok_or_else(|| {
        ServiceLifecycleError::InvalidSpec {
            field: name.to_owned(),
            detail: "required JSON string field missing or wrong type".to_owned(),
        }
    })?;
    validate_no_secret_leak(name, val)?;
    Ok(val)
}

fn parse_canonical_u64_val(val: &Value, field: &str) -> Result<u64, ServiceLifecycleError> {
    let Value::Number(raw) = val else {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "expected canonical unsigned decimal integer".to_owned(),
        });
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "expected canonical unsigned decimal integer".to_owned(),
        });
    }
    let parsed: u64 = raw
        .parse()
        .map_err(|_| ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "integer out of u64 range".to_owned(),
        })?;
    if parsed.to_string() != *raw {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "non-canonical decimal integer encoding".to_owned(),
        });
    }
    Ok(parsed)
}

fn req_json_u64(
    fields: &BTreeMap<String, Value>,
    name: &'static str,
) -> Result<u64, ServiceLifecycleError> {
    let val = fields
        .get(name)
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: name.to_owned(),
            detail: "required integer field missing".to_owned(),
        })?;
    parse_canonical_u64_val(val, name)
}

fn parse_mode_u16_val(val: &Value, field: &str) -> Result<u16, ServiceLifecycleError> {
    match val {
        Value::Number(_) => {
            let n = parse_canonical_u64_val(val, field)?;
            u16::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: field.to_owned(),
                detail: "mode integer out of u16 range".to_owned(),
            })
        }
        Value::Text(s) => {
            validate_no_secret_leak(field, s)?;
            let octal = s
                .strip_prefix("0o")
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: field.to_owned(),
                    detail: "mode string must use explicit '0o<octal>' format".to_owned(),
                })?;
            if octal.is_empty()
                || octal.len() > 4
                || !octal.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                return Err(ServiceLifecycleError::InvalidSpec {
                    field: field.to_owned(),
                    detail: "mode string must be canonical '0o<octal>'".to_owned(),
                });
            }
            u16::from_str_radix(octal, 8).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: field.to_owned(),
                detail: "invalid octal mode".to_owned(),
            })
        }
        _ => Err(ServiceLifecycleError::InvalidSpec {
            field: field.to_owned(),
            detail: "expected integer or '0o<octal>' string".to_owned(),
        }),
    }
}

fn apply_user_policy_json(
    value: &Value,
    policy: &mut ServiceUserPolicy,
) -> Result<(), ServiceLifecycleError> {
    let fields = value
        .object()
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "user_policy".to_owned(),
            detail: "user_policy must be a JSON object".to_owned(),
        })?;
    let allowed = [
        "service_user",
        "service_group",
        "uid",
        "gid",
        "umask_octal",
        "state_dir_mode",
        "config_file_mode",
        "no_new_privileges",
        "read_only_root_fs",
        "allow_ambient_secrets_in_env",
    ];
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "user_policy".to_owned(),
            detail: "unknown field in user_policy".to_owned(),
        });
    }
    if let Some(v) = fields.get("service_user") {
        let s = v.text().ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "user_policy.service_user".to_owned(),
            detail: "must be a string".to_owned(),
        })?;
        validate_no_secret_leak("user_policy.service_user", s)?;
        policy.service_user = s.to_owned();
    }
    if let Some(v) = fields.get("service_group") {
        let s = v.text().ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "user_policy.service_group".to_owned(),
            detail: "must be a string".to_owned(),
        })?;
        validate_no_secret_leak("user_policy.service_group", s)?;
        policy.service_group = s.to_owned();
    }
    if let Some(v) = fields.get("uid") {
        let n = parse_canonical_u64_val(v, "user_policy.uid")?;
        policy.uid = u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
            field: "user_policy.uid".to_owned(),
            detail: "uid out of u32 range".to_owned(),
        })?;
    }
    if let Some(v) = fields.get("gid") {
        let n = parse_canonical_u64_val(v, "user_policy.gid")?;
        policy.gid = u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
            field: "user_policy.gid".to_owned(),
            detail: "gid out of u32 range".to_owned(),
        })?;
    }
    if let Some(v) = fields.get("umask_octal") {
        policy.umask_octal = parse_mode_u16_val(v, "user_policy.umask_octal")?;
    }
    if let Some(v) = fields.get("state_dir_mode") {
        policy.state_dir_mode = parse_mode_u16_val(v, "user_policy.state_dir_mode")?;
    }
    if let Some(v) = fields.get("config_file_mode") {
        policy.config_file_mode = parse_mode_u16_val(v, "user_policy.config_file_mode")?;
    }
    if let Some(v) = fields.get("no_new_privileges") {
        policy.no_new_privileges =
            v.boolean()
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: "user_policy.no_new_privileges".to_owned(),
                    detail: "must be a boolean".to_owned(),
                })?;
    }
    if let Some(v) = fields.get("read_only_root_fs") {
        policy.read_only_root_fs =
            v.boolean()
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: "user_policy.read_only_root_fs".to_owned(),
                    detail: "must be a boolean".to_owned(),
                })?;
    }
    if let Some(v) = fields.get("allow_ambient_secrets_in_env") {
        policy.allow_ambient_secrets_in_env =
            v.boolean()
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: "user_policy.allow_ambient_secrets_in_env".to_owned(),
                    detail: "must be a boolean".to_owned(),
                })?;
    }
    Ok(())
}

fn apply_resource_limits_json(
    value: &Value,
    limits: &mut ServiceResourceLimits,
) -> Result<(), ServiceLifecycleError> {
    let fields = value
        .object()
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "resource_limits".to_owned(),
            detail: "resource_limits must be a JSON object".to_owned(),
        })?;
    let allowed = [
        "max_memory_bytes",
        "max_open_fds",
        "max_tasks_or_pids",
        "cpu_quota_percent",
        "drain_timeout_ns",
        "startup_timeout_ns",
        "max_restart_burst",
        "restart_window_ns",
        "storage_spool_cap_bytes",
    ];
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "resource_limits".to_owned(),
            detail: "unknown field in resource_limits".to_owned(),
        });
    }
    if let Some(v) = fields.get("max_memory_bytes") {
        limits.max_memory_bytes = parse_canonical_u64_val(v, "resource_limits.max_memory_bytes")?;
    }
    if let Some(v) = fields.get("max_open_fds") {
        let n = parse_canonical_u64_val(v, "resource_limits.max_open_fds")?;
        limits.max_open_fds = u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
            field: "resource_limits.max_open_fds".to_owned(),
            detail: "out of u32 range".to_owned(),
        })?;
    }
    if let Some(v) = fields.get("max_tasks_or_pids") {
        let n = parse_canonical_u64_val(v, "resource_limits.max_tasks_or_pids")?;
        limits.max_tasks_or_pids =
            u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: "resource_limits.max_tasks_or_pids".to_owned(),
                detail: "out of u32 range".to_owned(),
            })?;
    }
    if let Some(v) = fields.get("cpu_quota_percent") {
        let n = parse_canonical_u64_val(v, "resource_limits.cpu_quota_percent")?;
        limits.cpu_quota_percent =
            u16::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: "resource_limits.cpu_quota_percent".to_owned(),
                detail: "out of u16 range".to_owned(),
            })?;
    }
    if let Some(v) = fields.get("drain_timeout_ns") {
        limits.drain_timeout_ns = parse_canonical_u64_val(v, "resource_limits.drain_timeout_ns")?;
    }
    if let Some(v) = fields.get("startup_timeout_ns") {
        limits.startup_timeout_ns =
            parse_canonical_u64_val(v, "resource_limits.startup_timeout_ns")?;
    }
    if let Some(v) = fields.get("max_restart_burst") {
        let n = parse_canonical_u64_val(v, "resource_limits.max_restart_burst")?;
        limits.max_restart_burst =
            u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: "resource_limits.max_restart_burst".to_owned(),
                detail: "out of u32 range".to_owned(),
            })?;
    }
    if let Some(v) = fields.get("restart_window_ns") {
        limits.restart_window_ns = parse_canonical_u64_val(v, "resource_limits.restart_window_ns")?;
    }
    if let Some(v) = fields.get("storage_spool_cap_bytes") {
        limits.storage_spool_cap_bytes =
            parse_canonical_u64_val(v, "resource_limits.storage_spool_cap_bytes")?;
    }
    Ok(())
}

fn apply_log_rotation_json(
    value: &Value,
    policy: &mut LogRotationPolicy,
) -> Result<(), ServiceLifecycleError> {
    let fields = value
        .object()
        .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "log_rotation".to_owned(),
            detail: "log_rotation must be a JSON object".to_owned(),
        })?;
    let allowed = [
        "log_dir",
        "max_file_bytes",
        "max_rotated_files",
        "max_total_disk_bytes",
        "compress_rotated",
        "redact_secrets_required",
    ];
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ServiceLifecycleError::InvalidSpec {
            field: "log_rotation".to_owned(),
            detail: "unknown field in log_rotation".to_owned(),
        });
    }
    if let Some(v) = fields.get("log_dir") {
        let s = v.text().ok_or_else(|| ServiceLifecycleError::InvalidSpec {
            field: "log_rotation.log_dir".to_owned(),
            detail: "must be a string".to_owned(),
        })?;
        validate_no_secret_leak("log_rotation.log_dir", s)?;
        policy.log_dir = s.to_owned();
    }
    if let Some(v) = fields.get("max_file_bytes") {
        policy.max_file_bytes = parse_canonical_u64_val(v, "log_rotation.max_file_bytes")?;
    }
    if let Some(v) = fields.get("max_rotated_files") {
        let n = parse_canonical_u64_val(v, "log_rotation.max_rotated_files")?;
        policy.max_rotated_files =
            u32::try_from(n).map_err(|_| ServiceLifecycleError::InvalidSpec {
                field: "log_rotation.max_rotated_files".to_owned(),
                detail: "out of u32 range".to_owned(),
            })?;
    }
    if let Some(v) = fields.get("max_total_disk_bytes") {
        policy.max_total_disk_bytes =
            parse_canonical_u64_val(v, "log_rotation.max_total_disk_bytes")?;
    }
    if let Some(v) = fields.get("compress_rotated") {
        policy.compress_rotated =
            v.boolean()
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: "log_rotation.compress_rotated".to_owned(),
                    detail: "must be a boolean".to_owned(),
                })?;
    }
    if let Some(v) = fields.get("redact_secrets_required") {
        policy.redact_secrets_required =
            v.boolean()
                .ok_or_else(|| ServiceLifecycleError::InvalidSpec {
                    field: "log_rotation.redact_secrets_required".to_owned(),
                    detail: "must be a boolean".to_owned(),
                })?;
    }
    Ok(())
}
