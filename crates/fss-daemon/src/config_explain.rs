#![forbid(unsafe_code)]
//! Typed 5-layer configuration resolution, startup equivalence, principal-scoped explanation,
//! pre-format redaction, and `FSCF` v1/v2 receipt persistence (`RC-28` / `RC-T21`, Plan §26.7,
//! `GOAL-019`).
//!
//! Precedence (highest to lowest, Plan §26.7):
//! 1. `cli_override` — command-line overrides (`--root`, `--set <key=value>`)
//! 2. `deployment_config` — deployment site manifest (`site.json` / `--manifest`)
//! 3. `user_config` — operator user configuration file (`--user-config`)
//! 4. `env_override` — explicitly admitted environment secret handles / limited overrides
//! 5. `builtin_default` — built-in safe defaults from [`SiteManifest`]
//!
//! Security & privacy invariants:
//! - Strictly read-only: NEVER initializes, creates, writes, or repairs a site root.
//! - Unknown security-relevant keys, inline secrets, duplicate/alias conflicts, stale
//!   generations, malformed paths, missing roots, and unauthorized principals fail closed.
//! - Redaction occurs BEFORE formatting on BOTH success and error paths: raw file paths,
//!   secret handle values, override values for sensitive fields, and raw diagnostic values are
//!   never emitted to stdout or stderr.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use fss_core::config_lifecycle::CONFIG_GENERATION_DOMAIN;
use fss_core::json_input::{self, Value};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
};
use fss_pack::{DEFAULT_TARGET_PACK_BYTES, DEFAULT_WATERMARK_HARD_PCT, DEFAULT_WATERMARK_SOFT_PCT};

use crate::manifest::{
    DEFAULT_RETAIN_HOT_NS, DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK, DEFAULT_SITE_RING_CAP_BYTES,
    MAX_SITE_MANIFEST_BYTES, SiteManifest,
};
use crate::manifest_parse::reject_forbidden_secret_keys;
use crate::standing_alerts::open_regular_nofollow;

/// Internal machine format identifier for `fss config explain --json`.
pub const CONFIG_EXPLAIN_FORMAT_TAG: &str = "fss-internal-config-explain-v1";
/// Binary magic for persisted `FSCF` config-explain snapshot receipts.
pub const FSCF_MAGIC: [u8; 4] = *b"FSCF";
/// Persisted `FSCF` wire format v1.
pub const FSCF_VERSION_V1: u16 = 1;
/// Persisted `FSCF` wire format v2 (adds principal scope, rejected count, alias count).
pub const FSCF_VERSION_V2: u16 = 2;

/// Maximum byte size of a bounded regular user-config JSON file (256 KiB).
pub const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;

/// Stable error identity: unauthorized principal attempting config inspection.
pub const ERR_CONFIG_UNAUTHORIZED: &str = "ERR-CONFIG-UNAUTHORIZED-001";
/// Stable error identity: malformed or unknown configuration query path.
pub const ERR_CONFIG_MALFORMED_PATH: &str = "ERR-CONFIG-MALFORMED-PATH-001";
/// Stable error identity: missing or unreadable deployment root / manifest / user config.
pub const ERR_CONFIG_MISSING_ROOT: &str = "ERR-CONFIG-MISSING-ROOT-001";
/// Stable error identity: unknown or disallowed security-relevant configuration key.
pub const ERR_CONFIG_UNKNOWN_SECURITY_KEY: &str = "ERR-CONFIG-UNKNOWN-SECURITY-KEY-001";
/// Stable error identity: plaintext secret detected in configuration input.
pub const ERR_CONFIG_SECRET_LEAK: &str = "ERR-CONFIG-SECRET-LEAK-001";
/// Stable error identity: conflicting or ambiguous overrides targeting the same canonical key.
pub const ERR_CONFIG_CONFLICT: &str = "ERR-CONFIG-CONFLICT-001";
/// Stable error identity: resolved effective generation disagrees with `--expected-generation`.
pub const ERR_CONFIG_STALE_GENERATION: &str = "ERR-CONFIG-STALE-GENERATION-001";
/// Stable error identity: effective merged configuration failed startup validation.
pub const ERR_CONFIG_VALIDATION: &str = "ERR-CONFIG-VALIDATION-001";
/// Stable error identity: cooperative cancellation or bounded work budget exhaustion.
pub const ERR_CONFIG_CANCELLED: &str = "ERR-CONFIG-CANCELLED-001";
/// Stable error identity: `FSCF` wire format parse/integrity failure.
pub const ERR_CONFIG_WIRE: &str = "ERR-CONFIG-WIRE-001";

/// Ordered Plan §26.7 configuration precedence source classes (1 = highest, 5 = lowest).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConfigSourceClass {
    /// Rank 1: explicit command-line override (`--root`, `--set`).
    CliOverride = 1,
    /// Rank 2: deployment site configuration (`site.json` / `--manifest`).
    DeploymentConfig = 2,
    /// Rank 3: bounded user configuration file (`--user-config`).
    UserConfig = 3,
    /// Rank 4: explicitly admitted environment secret handles / limited overrides.
    EnvOverride = 4,
    /// Rank 5: built-in safe startup defaults.
    BuiltinDefault = 5,
}

impl ConfigSourceClass {
    /// All five allowed source classes in exact Plan §26.7 winning order.
    pub const ORDERED_ALL: [Self; 5] = [
        Self::CliOverride,
        Self::DeploymentConfig,
        Self::UserConfig,
        Self::EnvOverride,
        Self::BuiltinDefault,
    ];

    /// Canonical snake_case machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliOverride => "cli_override",
            Self::DeploymentConfig => "deployment_config",
            Self::UserConfig => "user_config",
            Self::EnvOverride => "env_override",
            Self::BuiltinDefault => "builtin_default",
        }
    }

    /// 1-based precedence rank (1 wins over 5).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// Canonical site configuration keys admitted by the typed resolver.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CanonicalConfigKey {
    /// Deployment root directory (`site.deployment_root`, alias `deployment_root`). Sensitive path.
    DeploymentRoot,
    /// Total site ring storage byte ceiling (`site.ring_cap_bytes`, alias `storage.ring_cap_bytes`).
    RingCapBytes,
    /// Soft storage watermark percent (`site.soft_watermark_pct`, alias `storage.soft_watermark_pct`).
    SoftWatermarkPct,
    /// Hard storage watermark percent (`site.hard_watermark_pct`, alias `storage.hard_watermark_pct`).
    HardWatermarkPct,
    /// Pack target size in bytes (`site.pack_target_bytes`, alias `storage.pack_target_bytes`).
    PackTargetBytes,
    /// Incremental scrub budget per tick (`site.scrub_budget_bytes_per_tick`, alias `storage.scrub_budget_bytes_per_tick`).
    ScrubBudgetBytesPerTick,
    /// Hot retention window in nanoseconds (`site.retain_hot_ns`, alias `retention.retain_hot_ns`).
    RetainHotNs,
    /// Local IPC Unix socket path override (`site.ipc_socket_override`, alias `egress.ipc_socket_override`). Sensitive path.
    IpcSocketOverride,
    /// Pinned detector model package path (`site.detector_package_path`, alias `models.detector_package_path`). Sensitive path.
    DetectorPackagePath,
    /// Pinned detector model package SHA-256 digest (`site.detector_package_digest`, alias `models.detector_package_digest`).
    DetectorPackageDigest,
    /// Minimum detector score threshold in parts per million (`site.detector_min_score_ppm`, alias `observability.detector_min_score_ppm`).
    DetectorMinScorePpm,
    /// Opaque vault secret handle reference (`site.vault_secret_handle`, alias `secrets.vault_handle`). Secret handle.
    VaultSecretHandle,
}

impl CanonicalConfigKey {
    /// Complete ordered list of all 12 canonical site configuration keys.
    pub const ALL: [Self; 12] = [
        Self::DeploymentRoot,
        Self::RingCapBytes,
        Self::SoftWatermarkPct,
        Self::HardWatermarkPct,
        Self::PackTargetBytes,
        Self::ScrubBudgetBytesPerTick,
        Self::RetainHotNs,
        Self::IpcSocketOverride,
        Self::DetectorPackagePath,
        Self::DetectorPackageDigest,
        Self::DetectorMinScorePpm,
        Self::VaultSecretHandle,
    ];

    /// Canonical dotted path spelling.
    #[must_use]
    pub const fn canonical_path(self) -> &'static str {
        match self {
            Self::DeploymentRoot => "site.deployment_root",
            Self::RingCapBytes => "site.ring_cap_bytes",
            Self::SoftWatermarkPct => "site.soft_watermark_pct",
            Self::HardWatermarkPct => "site.hard_watermark_pct",
            Self::PackTargetBytes => "site.pack_target_bytes",
            Self::ScrubBudgetBytesPerTick => "site.scrub_budget_bytes_per_tick",
            Self::RetainHotNs => "site.retain_hot_ns",
            Self::IpcSocketOverride => "site.ipc_socket_override",
            Self::DetectorPackagePath => "site.detector_package_path",
            Self::DetectorPackageDigest => "site.detector_package_digest",
            Self::DetectorMinScorePpm => "site.detector_min_score_ppm",
            Self::VaultSecretHandle => "site.vault_secret_handle",
        }
    }

    /// Concern category from Plan §26.7 (`deployment`, `storage`, `retention`, `egress`, `models`,
    /// `observability`, `privacy`).
    #[must_use]
    pub const fn concern(self) -> &'static str {
        match self {
            Self::DeploymentRoot => "deployment",
            Self::RingCapBytes
            | Self::SoftWatermarkPct
            | Self::HardWatermarkPct
            | Self::PackTargetBytes
            | Self::ScrubBudgetBytesPerTick => "storage",
            Self::RetainHotNs => "retention",
            Self::IpcSocketOverride => "egress",
            Self::DetectorPackagePath | Self::DetectorPackageDigest => "models",
            Self::DetectorMinScorePpm => "observability",
            Self::VaultSecretHandle => "privacy",
        }
    }

    /// Recorded alias spelling (always resolved to `canonical_path` and reported explicitly).
    #[must_use]
    pub const fn alias(self) -> &'static str {
        match self {
            Self::DeploymentRoot => "deployment_root",
            Self::RingCapBytes => "storage.ring_cap_bytes",
            Self::SoftWatermarkPct => "storage.soft_watermark_pct",
            Self::HardWatermarkPct => "storage.hard_watermark_pct",
            Self::PackTargetBytes => "storage.pack_target_bytes",
            Self::ScrubBudgetBytesPerTick => "storage.scrub_budget_bytes_per_tick",
            Self::RetainHotNs => "retention.retain_hot_ns",
            Self::IpcSocketOverride => "egress.ipc_socket_override",
            Self::DetectorPackagePath => "models.detector_package_path",
            Self::DetectorPackageDigest => "models.detector_package_digest",
            Self::DetectorMinScorePpm => "observability.detector_min_score_ppm",
            Self::VaultSecretHandle => "secrets.vault_handle",
        }
    }

    /// JSON field name inside `site.json` / user config (if backed by JSON).
    #[must_use]
    pub const fn json_field_name(self) -> Option<&'static str> {
        match self {
            Self::DeploymentRoot => Some("deployment_root"),
            Self::RingCapBytes => Some("ring_cap_bytes"),
            Self::SoftWatermarkPct => Some("soft_watermark_pct"),
            Self::HardWatermarkPct => Some("hard_watermark_pct"),
            Self::PackTargetBytes => Some("pack_target_bytes"),
            Self::ScrubBudgetBytesPerTick => Some("scrub_budget_bytes_per_tick"),
            Self::RetainHotNs => Some("retain_hot_ns"),
            Self::IpcSocketOverride => Some("ipc_socket_override"),
            Self::DetectorPackagePath => Some("detector_package_path"),
            Self::DetectorPackageDigest => Some("detector_package_digest"),
            Self::DetectorMinScorePpm => Some("detector_min_score_ppm"),
            Self::VaultSecretHandle => Some("vault_secret_handle"),
        }
    }

    /// Whether this key holds a sensitive filesystem path or secret handle that MUST be redacted
    /// before formatting in ALL outputs and diagnostics.
    #[must_use]
    pub const fn is_sensitive(self) -> bool {
        matches!(
            self,
            Self::DeploymentRoot
                | Self::IpcSocketOverride
                | Self::DetectorPackagePath
                | Self::VaultSecretHandle
        )
    }

    /// Source classes admitted to supply this key.
    #[must_use]
    pub const fn allowed_sources(self) -> &'static [ConfigSourceClass] {
        match self {
            Self::DeploymentRoot => &[
                ConfigSourceClass::CliOverride,
                ConfigSourceClass::DeploymentConfig,
                ConfigSourceClass::BuiltinDefault,
            ],
            Self::RingCapBytes
            | Self::ScrubBudgetBytesPerTick
            | Self::RetainHotNs
            | Self::DetectorMinScorePpm => &ConfigSourceClass::ORDERED_ALL,
            Self::SoftWatermarkPct
            | Self::HardWatermarkPct
            | Self::PackTargetBytes
            | Self::IpcSocketOverride
            | Self::DetectorPackagePath
            | Self::DetectorPackageDigest => &[
                ConfigSourceClass::CliOverride,
                ConfigSourceClass::DeploymentConfig,
                ConfigSourceClass::UserConfig,
                ConfigSourceClass::BuiltinDefault,
            ],
            Self::VaultSecretHandle => &[
                ConfigSourceClass::CliOverride,
                ConfigSourceClass::EnvOverride,
                ConfigSourceClass::BuiltinDefault,
            ],
        }
    }

    /// Built-in safe default rendered as a redacted display string.
    #[must_use]
    pub fn default_redacted_display(self) -> String {
        match self {
            Self::DeploymentRoot => redact_path_fingerprint("builtin_default", Path::new(".")),
            Self::RingCapBytes => DEFAULT_SITE_RING_CAP_BYTES.to_string(),
            Self::SoftWatermarkPct => DEFAULT_WATERMARK_SOFT_PCT.to_string(),
            Self::HardWatermarkPct => DEFAULT_WATERMARK_HARD_PCT.to_string(),
            Self::PackTargetBytes => DEFAULT_TARGET_PACK_BYTES.to_string(),
            Self::ScrubBudgetBytesPerTick => DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK.to_string(),
            Self::RetainHotNs => DEFAULT_RETAIN_HOT_NS.to_string(),
            Self::IpcSocketOverride
            | Self::DetectorPackagePath
            | Self::DetectorPackageDigest
            | Self::DetectorMinScorePpm
            | Self::VaultSecretHandle => "unset".to_owned(),
        }
    }

    /// Parse a canonical key path OR recorded alias (returns `(key, alias_used)`).
    #[must_use]
    pub fn parse_key_or_alias(raw: &str) -> Option<(Self, Option<&'static str>)> {
        for key in Self::ALL {
            if raw == key.canonical_path() {
                return Some((key, None));
            }
            if raw == key.alias() {
                return Some((key, Some(key.alias())));
            }
        }
        None
    }
}

/// Validated target of `fss config explain <path>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigQueryTarget {
    /// Whole site configuration summary (`"site"`).
    WholeSite,
    /// One specific canonical setting (optionally resolved through a recorded alias).
    SingleKey {
        /// Resolved canonical key.
        key: CanonicalConfigKey,
        /// Recorded alias name if the caller used an alias.
        alias_resolved_from: Option<&'static str>,
    },
}

impl ConfigQueryTarget {
    /// Parse and strictly validate `<path>`, failing closed on empty, traversal, whitespace,
    /// non-ASCII, or unknown paths without echoing arbitrary untrusted text.
    pub fn parse(raw: &str) -> Result<Self, ConfigExplainError> {
        if raw.is_empty()
            || raw.len() > 96
            || raw.starts_with('.')
            || raw.ends_with('.')
            || raw.contains("..")
            || raw.contains('/')
            || raw.contains('\\')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
        {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_MALFORMED_PATH,
                "malformed configuration path syntax",
                "supply `site` or a registered dotted path such as `site.retain_hot_ns` (run `fss config explain --help` for the full list)",
            ));
        }
        if raw == "site" {
            return Ok(Self::WholeSite);
        }
        if let Some((key, alias)) = CanonicalConfigKey::parse_key_or_alias(raw) {
            return Ok(Self::SingleKey {
                key,
                alias_resolved_from: alias,
            });
        }
        // Distinguish unknown security-looking paths so security queries fail with explicit code.
        if looks_security_relevant(raw) {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_UNKNOWN_SECURITY_KEY,
                "unknown security-relevant configuration path refused fail-closed",
                "remove unsupported security overrides and consult `fss config explain --help`",
            ));
        }
        Err(ConfigExplainError::new(
            ERR_CONFIG_MALFORMED_PATH,
            "unknown configuration path refused fail-closed",
            "use `site` or one of the 12 registered site configuration paths",
        ))
    }

    /// Canonical string name of this query target.
    #[must_use]
    pub const fn canonical_target_name(self) -> &'static str {
        match self {
            Self::WholeSite => "site",
            Self::SingleKey { key, .. } => key.canonical_path(),
        }
    }
}

/// Typed request for `resolve_effective_site_config` (shared by startup and `fss config explain`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainRequest {
    /// Target path (`"site"` or one key/alias).
    pub query_path: String,
    /// Optional explicit CLI `--root` override (also locates `<root>/site.json` when `--manifest` absent).
    pub cli_root: Option<PathBuf>,
    /// Optional explicit `--manifest <file>` deployment config path.
    pub manifest_path: Option<PathBuf>,
    /// Optional explicit `--user-config <file>` user config path.
    pub user_config_path: Option<PathBuf>,
    /// Explicit CLI `--set key=value` overrides (validated strictly; duplicates/aliases conflict!).
    pub cli_overrides: Vec<(String, String)>,
    /// Environment map snapshot (ONLY admitted `FSS_*` keys or disallowed security keys inspected).
    pub env_vars: BTreeMap<String, String>,
    /// Requesting principal identity (default `"principal:owner"` on local CLI).
    pub principal: String,
    /// Optional pinned generation digest guard (`--expected-generation sha256:...`).
    pub expected_generation: Option<ContentDigest>,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

impl ConfigExplainRequest {
    /// Construct a minimal request for a given query path and principal.
    #[must_use]
    pub fn new(query_path: impl Into<String>, principal: impl Into<String>) -> Self {
        Self {
            query_path: query_path.into(),
            cli_root: None,
            manifest_path: None,
            user_config_path: None,
            cli_overrides: Vec::new(),
            env_vars: BTreeMap::new(),
            principal: principal.into(),
            expected_generation: None,
            cancelled: false,
        }
    }
}

/// One lower-precedence valid candidate that was overridden by the winning source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverriddenCandidate {
    /// Source class of this candidate.
    pub source_class: ConfigSourceClass,
    /// Redacted value summary (never raw secret or raw filesystem path).
    pub redacted_value: String,
    /// Redacted origin label (fingerprint only, never raw file path).
    pub redacted_origin: String,
}

/// Record of an override rejected during precedence evaluation (without disclosing raw value).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejectedOverrideRecord {
    /// Canonical key targeted (or `"unknown"`).
    pub canonical_key: String,
    /// Source class that attempted the rejected override.
    pub source_class: ConfigSourceClass,
    /// Stable error identity explaining why the override was rejected.
    pub error_code: &'static str,
    /// Redacted remediation guidance.
    pub remediation: String,
}

/// Complete redacted explanation for one effective site configuration setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExplainedSetting {
    /// Canonical dotted path (`site.*`).
    pub canonical_path: String,
    /// Recorded alias if the user queried via an alias.
    pub alias_resolved_from: Option<String>,
    /// Plan §26.7 concern category.
    pub concern: String,
    /// Whether the effective value was redacted before formatting.
    pub redacted: bool,
    /// Winning source class from Plan §26.7.
    pub winning_source: ConfigSourceClass,
    /// Winning source precedence rank (1..=5).
    pub winning_rank: u8,
    /// Redacted origin label for the winning source (no raw paths!).
    pub winning_origin: String,
    /// Redacted effective value (identical to startup effective value for non-sensitive fields).
    pub effective_value: String,
    /// Built-in safe default (redacted for sensitive fields).
    pub default_value: String,
    /// Allowed source classes for this setting in exact winning order.
    pub allowed_source_classes: Vec<ConfigSourceClass>,
    /// Lower-precedence valid candidates superseded by `winning_source`.
    pub overridden_candidates: Vec<OverriddenCandidate>,
}

/// Complete redacted configuration explanation report returned by `resolve_effective_site_config`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainReport {
    /// Requested canonical target (`"site"` or `site.<key>`).
    pub target: String,
    /// Recorded alias resolved for the query path, if any.
    pub query_alias_resolved_from: Option<String>,
    /// Authorized requesting principal (scoped before evaluation).
    pub principal: String,
    /// Site identifier from the validated deployment manifest.
    pub site_id: String,
    /// Canonical digest domain (`fss.config.generation.v1`).
    pub generation_domain: String,
    /// Exact base deployment manifest digest (`SiteManifest::digest()` before overrides).
    pub base_manifest_digest: ContentDigest,
    /// Exact effective startup configuration generation digest (post-override validated manifest +
    /// vault handle binding).
    pub effective_generation_digest: ContentDigest,
    /// Whether the effective configuration passed all startup validation invariants.
    pub validation_passed: bool,
    /// Count of cameras declared in the validated manifest (values/endpoints never leaked here).
    pub camera_count: usize,
    /// Ordered list of the 5 allowed Plan §26.7 source classes.
    pub allowed_source_classes: Vec<ConfigSourceClass>,
    /// Redacted origins inspected during this read-only pass.
    pub inspected_sources: Vec<String>,
    /// Explained effective settings matching `target`.
    pub settings: Vec<ExplainedSetting>,
    /// Any non-fatal rejected overrides recorded (empty on clean valid input).
    pub rejected_overrides: Vec<RejectedOverrideRecord>,
    /// Safe actionable remediation guidance (strictly redacted).
    pub safe_remediation: String,
    /// Read-only confirmation: always `false` (never initializes or repairs a site).
    pub site_mutated: bool,
}

/// Fail-closed, pre-redacted configuration resolution error (ZERO raw paths or secret values).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainError {
    /// Stable registered error identity (`ERR-CONFIG-*-001`).
    pub code: &'static str,
    /// Strictly redacted summary (never contains user paths, raw values, or secret canaries).
    pub message: String,
    /// Safe remediation guidance.
    pub remediation: String,
}

impl ConfigExplainError {
    /// Construct a pre-redacted configuration error.
    #[must_use]
    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            remediation: remediation.into(),
        }
    }
}

impl fmt::Display for ConfigExplainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} ({})", self.code, self.message, self.remediation)
    }
}

impl std::error::Error for ConfigExplainError {}

/// Resolve and validate the effective startup [`SiteManifest`] AND produce its principal-scoped,
/// pre-redacted [`ConfigExplainReport`] using the exact Plan §26.7 5-layer precedence chain.
///
/// Both daemon startup and `fss config explain <path>` call this exact function so startup
/// effective settings and explained settings can never drift.
pub fn resolve_effective_site_config(
    req: &ConfigExplainRequest,
) -> Result<(SiteManifest, ConfigExplainReport), ConfigExplainError> {
    if req.cancelled {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_CANCELLED,
            "configuration explanation cancelled before read",
            "retry without cancellation",
        ));
    }

    // 1. Principal scoping BEFORE reading any config files or echoing anything!
    if !is_authorized_config_principal(&req.principal) {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_UNAUTHORIZED,
            "principal is not authorized to inspect site configuration",
            "authenticate as an authorized owner or operator principal (`principal:owner` or `principal:operator`)",
        ));
    }

    // 2. Strict query path validation BEFORE touching disk!
    let target = ConfigQueryTarget::parse(&req.query_path)?;

    // 3. Strictly scan environment overrides BEFORE positive resolution (fail closed on unknown
    //    security env vars or plaintext secrets; NEVER echo raw values!).
    let env_candidates = parse_env_overrides(&req.env_vars)?;

    // 4. Strictly parse CLI `--set` overrides (detect duplicate/alias conflicts & unknown keys!).
    let mut cli_candidates = parse_cli_overrides(&req.cli_overrides)?;
    if let Some(root_override) = &req.cli_root {
        if cli_candidates.contains_key(&CanonicalConfigKey::DeploymentRoot) {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_CONFLICT,
                "conflicting CLI overrides for `site.deployment_root` (`--root` and `--set`)",
                "pass either `--root <dir>` or `--set site.deployment_root=<dir>`, not both",
            ));
        }
        cli_candidates.insert(
            CanonicalConfigKey::DeploymentRoot,
            TypedSettingValue::Path(root_override.clone()),
        );
    }

    // 5. Locate & read deployment manifest strictly read-only (no init, no repair, no raw path in errors!).
    let manifest_path = match (&req.manifest_path, &req.cli_root) {
        (Some(path), _) => path.clone(),
        (None, Some(root)) => {
            if !root.is_dir() {
                return Err(ConfigExplainError::new(
                    ERR_CONFIG_MISSING_ROOT,
                    "deployment root directory does not exist or is unreadable",
                    "pass an existing `--root <dir>` containing `site.json` or pass `--manifest <file>` (never auto-initialized on explain)",
                ));
            }
            root.join("site.json")
        }
        (None, None) => {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_MISSING_ROOT,
                "no deployment root or manifest supplied",
                "pass `--root <dir>` (with existing `site.json`) or `--manifest <file>`",
            ));
        }
    };

    let manifest_text =
        read_bounded_regular_utf8(&manifest_path, MAX_SITE_MANIFEST_BYTES, "deployment_config")?;
    let (deployment_candidates, base_manifest) =
        parse_and_validate_deployment_manifest(&manifest_text)?;
    let base_manifest_digest = base_manifest.digest();

    let mut inspected_sources = vec![redact_path_fingerprint("deployment_config", &manifest_path)];

    // 6. Optional bounded regular user config file (strict allowlist; zero unknown security keys!).
    let user_candidates = if let Some(user_path) = &req.user_config_path {
        inspected_sources.push(redact_path_fingerprint("user_config", user_path));
        let user_text = read_bounded_regular_utf8(user_path, MAX_USER_CONFIG_BYTES, "user_config")?;
        parse_user_config(&user_text)?
    } else {
        BTreeMap::new()
    };

    if !cli_candidates.is_empty() {
        inspected_sources.push("cli_override:explicit_flags".to_owned());
    }
    if !env_candidates.is_empty() {
        inspected_sources.push("env_override:admitted_fss_env".to_owned());
    }
    inspected_sources.push("builtin_default:startup_safe_defaults".to_owned());

    // 7. Merge all 5 layers in exact Plan §26.7 winning order and build effective SiteManifest!
    let mut effective_manifest = base_manifest;
    let mut effective_vault_handle: Option<String> = None;
    let mut all_explained: BTreeMap<CanonicalConfigKey, ExplainedSetting> = BTreeMap::new();
    let rejected_overrides: Vec<RejectedOverrideRecord> = Vec::new();

    for key in CanonicalConfigKey::ALL {
        let mut ordered_candidates: Vec<(ConfigSourceClass, TypedSettingValue, String)> =
            Vec::new();

        if let Some(val) = cli_candidates.get(&key) {
            ordered_candidates.push((
                ConfigSourceClass::CliOverride,
                val.clone(),
                "cli_override:args".to_owned(),
            ));
        }
        if let Some(val) = deployment_candidates.get(&key) {
            ordered_candidates.push((
                ConfigSourceClass::DeploymentConfig,
                val.clone(),
                redact_path_fingerprint("deployment_config", &manifest_path),
            ));
        }
        if let Some(val) = user_candidates.get(&key) {
            let origin = req.user_config_path.as_deref().map_or_else(
                || "user_config:inline".to_owned(),
                |p| redact_path_fingerprint("user_config", p),
            );
            ordered_candidates.push((ConfigSourceClass::UserConfig, val.clone(), origin));
        }
        if let Some(val) = env_candidates.get(&key) {
            ordered_candidates.push((
                ConfigSourceClass::EnvOverride,
                val.clone(),
                format!(
                    "env_override:{}",
                    env_name_for_key(key).unwrap_or("FSS_ENV")
                ),
            ));
        }

        // Always append built-in safe default as rank 5 baseline.
        let default_val = builtin_default_value(key);
        ordered_candidates.push((
            ConfigSourceClass::BuiltinDefault,
            default_val,
            "builtin_default:startup_safe_defaults".to_owned(),
        ));

        let (winning_source, winning_val, winning_origin) = ordered_candidates[0].clone();
        apply_setting_to_manifest(
            &mut effective_manifest,
            &mut effective_vault_handle,
            key,
            &winning_val,
        )?;

        let overridden_candidates = ordered_candidates[1..]
            .iter()
            .map(|(src, val, origin)| OverriddenCandidate {
                source_class: *src,
                redacted_value: val.redacted_display(key, src.as_str()),
                redacted_origin: origin.clone(),
            })
            .collect();

        let alias_resolved_from = match target {
            ConfigQueryTarget::SingleKey {
                key: target_key,
                alias_resolved_from,
            } if target_key == key => alias_resolved_from.map(ToOwned::to_owned),
            _ => None,
        };

        all_explained.insert(
            key,
            ExplainedSetting {
                canonical_path: key.canonical_path().to_owned(),
                alias_resolved_from,
                concern: key.concern().to_owned(),
                redacted: key.is_sensitive(),
                winning_source,
                winning_rank: winning_source.rank(),
                winning_origin,
                effective_value: winning_val.redacted_display(key, winning_source.as_str()),
                default_value: key.default_redacted_display(),
                allowed_source_classes: key.allowed_sources().to_vec(),
                overridden_candidates,
            },
        );
    }

    // 8. Validate the MERGED effective manifest using the EXACT startup validator!
    effective_manifest.validate().map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            "effective merged site configuration failed startup validation invariants",
            "verify watermark ordering (1 <= soft < hard <= 100), ring_cap_bytes >= 4096, pack_target_bytes, scrub budget >= 1, and paired detector path+digest",
        )
    })?;

    // 9. Compute exact deterministic effective generation digest bound to CONFIG_GENERATION_DOMAIN.
    let effective_generation_digest =
        compute_effective_generation_digest(&effective_manifest, effective_vault_handle.as_deref());

    // 10. Enforce optional `--expected-generation` pin (stale generation guard).
    if let Some(expected) = req.expected_generation
        && expected != effective_generation_digest
        && expected != base_manifest_digest
    {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_STALE_GENERATION,
            format!(
                "configuration generation mismatch: expected {}, resolved effective generation {}",
                expected.to_text(),
                effective_generation_digest.to_text()
            ),
            "re-orient to the current configuration generation digest before proceeding",
        ));
    }

    let settings = match target {
        ConfigQueryTarget::WholeSite => CanonicalConfigKey::ALL
            .iter()
            .filter_map(|k| all_explained.get(k).cloned())
            .collect(),
        ConfigQueryTarget::SingleKey { key, .. } => {
            all_explained.get(&key).cloned().into_iter().collect()
        }
    };

    let query_alias_resolved_from = match target {
        ConfigQueryTarget::WholeSite => None,
        ConfigQueryTarget::SingleKey {
            alias_resolved_from,
            ..
        } => alias_resolved_from.map(ToOwned::to_owned),
    };

    let report = ConfigExplainReport {
        target: target.canonical_target_name().to_owned(),
        query_alias_resolved_from,
        principal: req.principal.clone(),
        site_id: effective_manifest.site_id.clone(),
        generation_domain: CONFIG_GENERATION_DOMAIN.to_owned(),
        base_manifest_digest,
        effective_generation_digest,
        validation_passed: true,
        camera_count: effective_manifest.cameras.len(),
        allowed_source_classes: ConfigSourceClass::ORDERED_ALL.to_vec(),
        inspected_sources,
        settings,
        rejected_overrides,
        safe_remediation: "Configuration validated cleanly; pass --expected-generation <digest> to pin this exact generation at startup.".to_owned(),
        site_mutated: false,
    };

    Ok((effective_manifest, report))
}

/// Typed internal value for one resolved setting (pre-redacted on display).
#[derive(Clone, Debug, Eq, PartialEq)]
enum TypedSettingValue {
    U64(u64),
    U8(u8),
    U32Opt(Option<u32>),
    Path(PathBuf),
    PathOpt(Option<PathBuf>),
    DigestOpt(Option<ContentDigest>),
    SecretHandleOpt(Option<String>),
}

impl TypedSettingValue {
    /// Pre-format redaction: sensitive paths and secret handles are NEVER rendered raw.
    fn redacted_display(&self, key: CanonicalConfigKey, source_label: &str) -> String {
        match self {
            Self::U64(v) => v.to_string(),
            Self::U8(v) => v.to_string(),
            Self::U32Opt(Some(v)) => v.to_string(),
            Self::U32Opt(None) => "unset".to_owned(),
            Self::Path(p) => redact_path_fingerprint(source_label, p),
            Self::PathOpt(Some(p)) => redact_path_fingerprint(source_label, p),
            Self::PathOpt(None) => "unset".to_owned(),
            Self::DigestOpt(Some(d)) => d.to_text(),
            Self::DigestOpt(None) => "unset".to_owned(),
            Self::SecretHandleOpt(Some(h)) => {
                debug_assert!(key.is_sensitive());
                redact_secret_handle_fingerprint(h)
            }
            Self::SecretHandleOpt(None) => "unset".to_owned(),
        }
    }
}

fn builtin_default_value(key: CanonicalConfigKey) -> TypedSettingValue {
    match key {
        CanonicalConfigKey::DeploymentRoot => TypedSettingValue::Path(PathBuf::from(".")),
        CanonicalConfigKey::RingCapBytes => TypedSettingValue::U64(DEFAULT_SITE_RING_CAP_BYTES),
        CanonicalConfigKey::SoftWatermarkPct => TypedSettingValue::U8(DEFAULT_WATERMARK_SOFT_PCT),
        CanonicalConfigKey::HardWatermarkPct => TypedSettingValue::U8(DEFAULT_WATERMARK_HARD_PCT),
        CanonicalConfigKey::PackTargetBytes => TypedSettingValue::U64(DEFAULT_TARGET_PACK_BYTES),
        CanonicalConfigKey::ScrubBudgetBytesPerTick => {
            TypedSettingValue::U64(DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK)
        }
        CanonicalConfigKey::RetainHotNs => TypedSettingValue::U64(DEFAULT_RETAIN_HOT_NS),
        CanonicalConfigKey::IpcSocketOverride | CanonicalConfigKey::DetectorPackagePath => {
            TypedSettingValue::PathOpt(None)
        }
        CanonicalConfigKey::DetectorPackageDigest => TypedSettingValue::DigestOpt(None),
        CanonicalConfigKey::DetectorMinScorePpm => TypedSettingValue::U32Opt(None),
        CanonicalConfigKey::VaultSecretHandle => TypedSettingValue::SecretHandleOpt(None),
    }
}

fn apply_setting_to_manifest(
    manifest: &mut SiteManifest,
    vault_handle: &mut Option<String>,
    key: CanonicalConfigKey,
    value: &TypedSettingValue,
) -> Result<(), ConfigExplainError> {
    match (key, value) {
        (CanonicalConfigKey::DeploymentRoot, TypedSettingValue::Path(p)) => {
            manifest.deployment_root = p.clone();
        }
        (CanonicalConfigKey::RingCapBytes, TypedSettingValue::U64(v)) => {
            manifest.ring_cap_bytes = *v;
        }
        (CanonicalConfigKey::SoftWatermarkPct, TypedSettingValue::U8(v)) => {
            manifest.soft_watermark_pct = *v;
        }
        (CanonicalConfigKey::HardWatermarkPct, TypedSettingValue::U8(v)) => {
            manifest.hard_watermark_pct = *v;
        }
        (CanonicalConfigKey::PackTargetBytes, TypedSettingValue::U64(v)) => {
            manifest.pack_target_bytes = *v;
        }
        (CanonicalConfigKey::ScrubBudgetBytesPerTick, TypedSettingValue::U64(v)) => {
            manifest.scrub_budget_bytes_per_tick = *v;
        }
        (CanonicalConfigKey::RetainHotNs, TypedSettingValue::U64(v)) => {
            manifest.retain_hot_ns = *v;
        }
        (CanonicalConfigKey::IpcSocketOverride, TypedSettingValue::PathOpt(p)) => {
            manifest.ipc_socket_override = p.clone();
        }
        (CanonicalConfigKey::DetectorPackagePath, TypedSettingValue::PathOpt(p)) => {
            manifest.detector_package_path = p.clone();
        }
        (CanonicalConfigKey::DetectorPackageDigest, TypedSettingValue::DigestOpt(d)) => {
            manifest.detector_package_digest = *d;
        }
        (CanonicalConfigKey::DetectorMinScorePpm, TypedSettingValue::U32Opt(v)) => {
            manifest.detector_min_score_ppm = *v;
        }
        (CanonicalConfigKey::VaultSecretHandle, TypedSettingValue::SecretHandleOpt(h)) => {
            *vault_handle = h.clone();
        }
        _ => {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_VALIDATION,
                "internal type mismatch while applying resolved setting",
                "ensure every override conforms to the key's typed schema",
            ));
        }
    }
    Ok(())
}

/// Compute exact effective startup generation digest bound to `CONFIG_GENERATION_DOMAIN`.
#[must_use]
pub fn compute_effective_generation_digest(
    manifest: &SiteManifest,
    vault_handle: Option<&str>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CONFIG_GENERATION_DOMAIN);
    manifest.digest().encode_canonical(&mut enc);
    match vault_handle {
        Some(handle) => {
            enc.bool(true);
            ContentDigest::sha256(handle.as_bytes()).encode_canonical(&mut enc);
        }
        None => enc.bool(false),
    }
    ContentDigest::sha256(&enc.finish())
}

/// Deterministic redacted path fingerprint (`<redacted-path:<tag> sha256:<16hex>>`).
#[must_use]
pub fn redact_path_fingerprint(tag: &str, path: &Path) -> String {
    let digest = ContentDigest::sha256(path.to_string_lossy().as_bytes()).to_text();
    let short = digest.get(..23).unwrap_or(&digest);
    format!("<redacted-path:{tag} {short}>")
}

/// Deterministic redacted secret handle fingerprint (`<redacted-secret-handle sha256:<16hex>>`).
#[must_use]
pub fn redact_secret_handle_fingerprint(handle: &str) -> String {
    let digest = ContentDigest::sha256(handle.as_bytes()).to_text();
    let short = digest.get(..23).unwrap_or(&digest);
    format!("<redacted-secret-handle {short}>")
}

/// Strictly check whether `principal` is permitted to inspect effective site configuration.
#[must_use]
pub fn is_authorized_config_principal(principal: &str) -> bool {
    matches!(
        principal,
        "principal:owner" | "principal:operator" | "principal:admin" | "principal:local-operator"
    ) || principal.starts_with("principal:owner:")
        || principal.starts_with("principal:operator:")
        || principal.starts_with("principal:admin:")
}

fn looks_security_relevant(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "secret",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "passphrase",
        "private_key",
        "bearer",
        "credential",
        "tls",
        "auth",
        "bypass",
        "disable",
        "allow_plaintext",
        "unsafe",
        "insecure",
        "privacy",
        "egress",
        "retention",
        "security",
        "encrypt",
        "verify",
        "audit",
        "sandbox",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn looks_like_plaintext_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const SECRET_KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "passphrase",
        "private_key",
        "bearer",
        "credential",
    ];
    SECRET_KEYS.iter().any(|p| lower.contains(p))
        && !lower.ends_with("_handle")
        && lower != "secret_id"
}

fn read_bounded_regular_utf8(
    path: &Path,
    max_bytes: u64,
    source_tag: &'static str,
) -> Result<String, ConfigExplainError> {
    let file = open_regular_nofollow(path).map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_MISSING_ROOT,
            format!("unable to open regular non-symlink {source_tag} file"),
            "ensure the target exists as a regular non-symlink file and is readable; `fss config explain` never initializes missing roots",
        )
    })?;
    let meta = file.metadata().map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_MISSING_ROOT,
            format!("unable to stat {source_tag} file"),
            "verify file permissions and try again",
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_MISSING_ROOT,
            format!("{source_tag} must be a regular non-symlink file"),
            "replace symlinks or directories with a regular UTF-8 JSON file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            format!("{source_tag} exceeds maximum byte ceiling ({max_bytes} bytes)"),
            "reduce configuration file size within the configured bound",
        ));
    }
    let mut buf = Vec::new();
    (&file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| {
            ConfigExplainError::new(
                ERR_CONFIG_MISSING_ROOT,
                format!("failed reading {source_tag} file"),
                "verify file readability and retry",
            )
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            format!("{source_tag} exceeded maximum byte ceiling while reading"),
            "ensure file is bounded and not concurrently growing",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            format!("{source_tag} must be valid UTF-8"),
            "encode the JSON configuration file as strict UTF-8",
        )
    })
}

/// Top-level JSON keys admitted by `SiteManifest` (`fss.site_manifest.v1` / `v2` / onboarding).
const ADMITTED_MANIFEST_TOP_KEYS: &[&str] = &[
    "schema",
    "site_id",
    "site",
    "deployment_root",
    "ring_cap_bytes",
    "soft_watermark_pct",
    "hard_watermark_pct",
    "pack_target_bytes",
    "scrub_budget_bytes_per_tick",
    "retain_hot_ns",
    "ipc_socket_override",
    "detector_package_path",
    "detector_package_digest",
    "detector_min_score_ppm",
    "detector_calibration",
    "cameras",
    "sources",
    "topology",
    "alert_rules",
    "semantic_observer",
    "generation",
    "network_route",
];

fn parse_and_validate_deployment_manifest(
    text: &str,
) -> Result<
    (
        BTreeMap<CanonicalConfigKey, TypedSettingValue>,
        SiteManifest,
    ),
    ConfigExplainError,
> {
    let val = json_input::parse(text).map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            "deployment_config contains invalid JSON syntax",
            "fix JSON syntax in site manifest without embedding plaintext secrets",
        )
    })?;
    let root = val.object().ok_or_else(|| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            "deployment_config root must be a JSON object",
            "provide a valid site manifest JSON object",
        )
    })?;

    // Check forbidden secret keys first (fail closed, zero secret value echo!).
    reject_forbidden_secret_keys(root, "root").map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_SECRET_LEAK,
            "deployment_config contains a forbidden plaintext secret key",
            "remove plaintext credentials and reference an opaque vault secret_id instead",
        )
    })?;

    // Reject unknown top-level keys (strict fail-closed on unknown security-relevant fields!).
    for key in root.keys() {
        if !ADMITTED_MANIFEST_TOP_KEYS.contains(&key.as_str()) {
            let code = if looks_like_plaintext_secret_key(key) {
                ERR_CONFIG_SECRET_LEAK
            } else {
                ERR_CONFIG_UNKNOWN_SECURITY_KEY
            };
            return Err(ConfigExplainError::new(
                code,
                "deployment_config contains an unsupported or unknown security-relevant field",
                "remove unknown fields from site.json so startup and config explain agree fail-closed",
            ));
        }
    }

    // Parse & validate with the EXACT startup SiteManifest parser!
    let manifest = SiteManifest::parse_json(text).map_err(|err| {
        let code = match err {
            crate::DaemonError::SecretInManifest { .. } => ERR_CONFIG_SECRET_LEAK,
            _ => ERR_CONFIG_VALIDATION,
        };
        ConfigExplainError::new(
            code,
            "deployment_config failed startup SiteManifest validation",
            "verify schema version, required fields, bounds, and zero inline credentials in site.json",
        )
    })?;

    // Extract explicitly set fields (so omitted fields fall through to lower precedence layers!).
    let mut map = BTreeMap::new();
    if root.contains_key("deployment_root") {
        map.insert(
            CanonicalConfigKey::DeploymentRoot,
            TypedSettingValue::Path(manifest.deployment_root.clone()),
        );
    }
    if root.contains_key("ring_cap_bytes") {
        map.insert(
            CanonicalConfigKey::RingCapBytes,
            TypedSettingValue::U64(manifest.ring_cap_bytes),
        );
    }
    if root.contains_key("soft_watermark_pct") {
        map.insert(
            CanonicalConfigKey::SoftWatermarkPct,
            TypedSettingValue::U8(manifest.soft_watermark_pct),
        );
    }
    if root.contains_key("hard_watermark_pct") {
        map.insert(
            CanonicalConfigKey::HardWatermarkPct,
            TypedSettingValue::U8(manifest.hard_watermark_pct),
        );
    }
    if root.contains_key("pack_target_bytes") {
        map.insert(
            CanonicalConfigKey::PackTargetBytes,
            TypedSettingValue::U64(manifest.pack_target_bytes),
        );
    }
    if root.contains_key("scrub_budget_bytes_per_tick") {
        map.insert(
            CanonicalConfigKey::ScrubBudgetBytesPerTick,
            TypedSettingValue::U64(manifest.scrub_budget_bytes_per_tick),
        );
    }
    if root.contains_key("retain_hot_ns") {
        map.insert(
            CanonicalConfigKey::RetainHotNs,
            TypedSettingValue::U64(manifest.retain_hot_ns),
        );
    }
    if root.contains_key("ipc_socket_override") {
        map.insert(
            CanonicalConfigKey::IpcSocketOverride,
            TypedSettingValue::PathOpt(manifest.ipc_socket_override.clone()),
        );
    }
    if root.contains_key("detector_package_path") {
        map.insert(
            CanonicalConfigKey::DetectorPackagePath,
            TypedSettingValue::PathOpt(manifest.detector_package_path.clone()),
        );
    }
    if root.contains_key("detector_package_digest") {
        map.insert(
            CanonicalConfigKey::DetectorPackageDigest,
            TypedSettingValue::DigestOpt(manifest.detector_package_digest),
        );
    }
    if root.contains_key("detector_min_score_ppm") {
        map.insert(
            CanonicalConfigKey::DetectorMinScorePpm,
            TypedSettingValue::U32Opt(manifest.detector_min_score_ppm),
        );
    }

    Ok((map, manifest))
}

fn parse_user_config(
    text: &str,
) -> Result<BTreeMap<CanonicalConfigKey, TypedSettingValue>, ConfigExplainError> {
    let val = json_input::parse(text).map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            "user_config contains invalid JSON syntax",
            "provide a valid UTF-8 JSON object for --user-config",
        )
    })?;
    let root = val.object().ok_or_else(|| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            "user_config root must be a JSON object",
            "provide a valid JSON object for --user-config",
        )
    })?;

    reject_forbidden_secret_keys(root, "user_config").map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_SECRET_LEAK,
            "user_config contains a forbidden plaintext secret key",
            "remove secret material from user_config and use an opaque vault handle instead",
        )
    })?;

    let mut out = BTreeMap::new();
    for (raw_key, raw_val) in root {
        if raw_key == "format" {
            let tag = raw_val.text().ok_or_else(|| {
                ConfigExplainError::new(
                    ERR_CONFIG_VALIDATION,
                    "user_config format field must be a string",
                    "omit format or set `fss-internal-user-config-v1`",
                )
            })?;
            if tag != "fss-internal-user-config-v1" {
                return Err(ConfigExplainError::new(
                    ERR_CONFIG_VALIDATION,
                    "unsupported user_config format version",
                    "use `fss-internal-user-config-v1` or omit the format field",
                ));
            }
            continue;
        }
        let Some(canonical_key) = parse_user_config_key(raw_key) else {
            let code = if looks_like_plaintext_secret_key(raw_key) {
                ERR_CONFIG_SECRET_LEAK
            } else {
                ERR_CONFIG_UNKNOWN_SECURITY_KEY
            };
            return Err(ConfigExplainError::new(
                code,
                "user_config contains an unknown or disallowed configuration key",
                "restrict user_config to admitted non-secret operational settings",
            ));
        };
        if !canonical_key
            .allowed_sources()
            .contains(&ConfigSourceClass::UserConfig)
        {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_UNKNOWN_SECURITY_KEY,
                "user_config attempted to override a key restricted from user scope",
                "configure this setting in deployment_config or CLI override instead",
            ));
        }
        if out.contains_key(&canonical_key) {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_CONFLICT,
                "user_config specifies conflicting canonical and alias entries for the same setting",
                "specify each setting at most once in user_config",
            ));
        }
        let parsed = parse_json_typed_value(canonical_key, raw_val)?;
        out.insert(canonical_key, parsed);
    }
    Ok(out)
}

fn parse_user_config_key(raw: &str) -> Option<CanonicalConfigKey> {
    if let Some((k, _)) = CanonicalConfigKey::parse_key_or_alias(raw) {
        return Some(k);
    }
    CanonicalConfigKey::ALL
        .into_iter()
        .find(|&k| k.json_field_name() == Some(raw))
}

fn parse_json_typed_value(
    key: CanonicalConfigKey,
    val: &Value,
) -> Result<TypedSettingValue, ConfigExplainError> {
    match key {
        CanonicalConfigKey::RingCapBytes
        | CanonicalConfigKey::PackTargetBytes
        | CanonicalConfigKey::ScrubBudgetBytesPerTick
        | CanonicalConfigKey::RetainHotNs => {
            let n = val
                .integer()
                .and_then(|v| u64::try_from(v).ok())
                .ok_or_else(|| {
                    ConfigExplainError::new(
                        ERR_CONFIG_VALIDATION,
                        format!(
                            "invalid unsigned integer value for `{}`",
                            key.canonical_path()
                        ),
                        "supply a non-negative integer within the setting's valid range",
                    )
                })?;
            Ok(TypedSettingValue::U64(n))
        }
        CanonicalConfigKey::SoftWatermarkPct | CanonicalConfigKey::HardWatermarkPct => {
            let n = val
                .integer()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| {
                    ConfigExplainError::new(
                        ERR_CONFIG_VALIDATION,
                        format!("invalid percentage value for `{}`", key.canonical_path()),
                        "supply an integer between 1 and 100",
                    )
                })?;
            Ok(TypedSettingValue::U8(n))
        }
        CanonicalConfigKey::DetectorMinScorePpm => match val {
            Value::Null => Ok(TypedSettingValue::U32Opt(None)),
            _ => {
                let n = val
                    .integer()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        ConfigExplainError::new(
                            ERR_CONFIG_VALIDATION,
                            "invalid integer value for `site.detector_min_score_ppm`",
                            "supply an integer in 1..=1_000_000 or null",
                        )
                    })?;
                Ok(TypedSettingValue::U32Opt(Some(n)))
            }
        },
        CanonicalConfigKey::IpcSocketOverride | CanonicalConfigKey::DetectorPackagePath => {
            match val {
                Value::Null => Ok(TypedSettingValue::PathOpt(None)),
                _ => {
                    let text = val.text().ok_or_else(|| {
                        ConfigExplainError::new(
                            ERR_CONFIG_VALIDATION,
                            format!("invalid path text for `{}`", key.canonical_path()),
                            "supply a non-empty UTF-8 path string or null",
                        )
                    })?;
                    if text.trim().is_empty() {
                        return Err(ConfigExplainError::new(
                            ERR_CONFIG_VALIDATION,
                            format!("empty path for `{}`", key.canonical_path()),
                            "supply a non-empty path or null",
                        ));
                    }
                    Ok(TypedSettingValue::PathOpt(Some(PathBuf::from(text))))
                }
            }
        }
        CanonicalConfigKey::DetectorPackageDigest => match val {
            Value::Null => Ok(TypedSettingValue::DigestOpt(None)),
            _ => {
                let text = val.text().ok_or_else(|| {
                    ConfigExplainError::new(
                        ERR_CONFIG_VALIDATION,
                        "invalid digest string for `site.detector_package_digest`",
                        "supply a canonical `sha256:<64hex>` digest or null",
                    )
                })?;
                let digest = ContentDigest::parse(text).map_err(|_| {
                    ConfigExplainError::new(
                        ERR_CONFIG_VALIDATION,
                        "malformed SHA-256 digest for `site.detector_package_digest`",
                        "supply a canonical `sha256:<64hex>` digest",
                    )
                })?;
                Ok(TypedSettingValue::DigestOpt(Some(digest)))
            }
        },
        CanonicalConfigKey::DeploymentRoot | CanonicalConfigKey::VaultSecretHandle => {
            Err(ConfigExplainError::new(
                ERR_CONFIG_UNKNOWN_SECURITY_KEY,
                "setting is not permitted in user_config",
                "supply this key via an admitted source class",
            ))
        }
    }
}

fn env_name_for_key(key: CanonicalConfigKey) -> Option<&'static str> {
    match key {
        CanonicalConfigKey::VaultSecretHandle => Some("FSS_VAULT_SECRET_HANDLE"),
        CanonicalConfigKey::RetainHotNs => Some("FSS_RETAIN_HOT_NS"),
        CanonicalConfigKey::RingCapBytes => Some("FSS_RING_CAP_BYTES"),
        CanonicalConfigKey::ScrubBudgetBytesPerTick => Some("FSS_SCRUB_BUDGET_BYTES_PER_TICK"),
        CanonicalConfigKey::DetectorMinScorePpm => Some("FSS_DETECTOR_MIN_SCORE_PPM"),
        _ => None,
    }
}

/// Strictly parse admitted `FSS_*` environment variables and fail closed on disallowed security
/// override env vars (NEVER echoing raw env values!).
fn parse_env_overrides(
    env_vars: &BTreeMap<String, String>,
) -> Result<BTreeMap<CanonicalConfigKey, TypedSettingValue>, ConfigExplainError> {
    let mut out = BTreeMap::new();
    for (k, v) in env_vars {
        match k.as_str() {
            "FSS_VAULT_SECRET_HANDLE" => {
                validate_opaque_secret_handle(v)?;
                out.insert(
                    CanonicalConfigKey::VaultSecretHandle,
                    TypedSettingValue::SecretHandleOpt(Some(v.clone())),
                );
            }
            "FSS_RETAIN_HOT_NS" => {
                let n = parse_str_u64(v, CanonicalConfigKey::RetainHotNs)?;
                out.insert(CanonicalConfigKey::RetainHotNs, TypedSettingValue::U64(n));
            }
            "FSS_RING_CAP_BYTES" => {
                let n = parse_str_u64(v, CanonicalConfigKey::RingCapBytes)?;
                out.insert(CanonicalConfigKey::RingCapBytes, TypedSettingValue::U64(n));
            }
            "FSS_SCRUB_BUDGET_BYTES_PER_TICK" => {
                let n = parse_str_u64(v, CanonicalConfigKey::ScrubBudgetBytesPerTick)?;
                out.insert(
                    CanonicalConfigKey::ScrubBudgetBytesPerTick,
                    TypedSettingValue::U64(n),
                );
            }
            "FSS_DETECTOR_MIN_SCORE_PPM" => {
                let n = parse_str_u32(v, CanonicalConfigKey::DetectorMinScorePpm)?;
                out.insert(
                    CanonicalConfigKey::DetectorMinScorePpm,
                    TypedSettingValue::U32Opt(Some(n)),
                );
            }
            other if is_disallowed_config_env_var(other) => {
                let code = if looks_like_plaintext_secret_key(other) {
                    ERR_CONFIG_SECRET_LEAK
                } else {
                    ERR_CONFIG_UNKNOWN_SECURITY_KEY
                };
                return Err(ConfigExplainError::new(
                    code,
                    "unsupported or security-sensitive `FSS_*` environment override refused fail-closed",
                    "remove unsupported environment variables; only the 5 documented `FSS_*` overrides are admitted",
                ));
            }
            _ => {}
        }
    }
    Ok(out)
}

fn is_disallowed_config_env_var(name: &str) -> bool {
    if !name.starts_with("FSS_") {
        return false;
    }
    // Exclude non-config harness/test/build env vars.
    const IGNORED_HARNESS_PREFIXES: &[&str] = &[
        "FSS_RC_",
        "FSS_E2E_",
        "FSS_TEST_",
        "FSS_REHEARSAL_",
        "FSS_QUALIFY_",
        "FSS_CARGO_",
        "FSS_KEEP_",
    ];
    if IGNORED_HARNESS_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return false;
    }
    name.starts_with("FSS_CONFIG_") || looks_security_relevant(name)
}

/// Strictly parse repeatable `--set key=value` CLI overrides; detects conflicts across aliases
/// and refuses unknown/security keys without leaking raw values!
fn parse_cli_overrides(
    pairs: &[(String, String)],
) -> Result<BTreeMap<CanonicalConfigKey, TypedSettingValue>, ConfigExplainError> {
    let mut out = BTreeMap::new();
    let mut seen_keys: BTreeSet<CanonicalConfigKey> = BTreeSet::new();
    for (raw_key, raw_val) in pairs {
        let Some((canonical_key, _alias)) = CanonicalConfigKey::parse_key_or_alias(raw_key) else {
            let code = if looks_like_plaintext_secret_key(raw_key) {
                ERR_CONFIG_SECRET_LEAK
            } else if looks_security_relevant(raw_key) {
                ERR_CONFIG_UNKNOWN_SECURITY_KEY
            } else {
                ERR_CONFIG_MALFORMED_PATH
            };
            return Err(ConfigExplainError::new(
                code,
                "unsupported CLI override key refused fail-closed",
                "pass only registered `site.*` keys or documented aliases to `--set`",
            ));
        };
        if !seen_keys.insert(canonical_key) {
            return Err(ConfigExplainError::new(
                ERR_CONFIG_CONFLICT,
                format!(
                    "conflicting duplicate CLI override for `{}` (including alias collision)",
                    canonical_key.canonical_path()
                ),
                "supply each canonical setting at most once via `--set`",
            ));
        }
        let typed = parse_cli_typed_value(canonical_key, raw_val)?;
        out.insert(canonical_key, typed);
    }
    Ok(out)
}

fn parse_cli_typed_value(
    key: CanonicalConfigKey,
    raw: &str,
) -> Result<TypedSettingValue, ConfigExplainError> {
    match key {
        CanonicalConfigKey::DeploymentRoot => {
            if raw.trim().is_empty() {
                return Err(ConfigExplainError::new(
                    ERR_CONFIG_VALIDATION,
                    "empty path override for `site.deployment_root`",
                    "supply a valid directory path",
                ));
            }
            Ok(TypedSettingValue::Path(PathBuf::from(raw)))
        }
        CanonicalConfigKey::RingCapBytes
        | CanonicalConfigKey::PackTargetBytes
        | CanonicalConfigKey::ScrubBudgetBytesPerTick
        | CanonicalConfigKey::RetainHotNs => Ok(TypedSettingValue::U64(parse_str_u64(raw, key)?)),
        CanonicalConfigKey::SoftWatermarkPct | CanonicalConfigKey::HardWatermarkPct => {
            let n = raw.parse::<u8>().map_err(|_| {
                ConfigExplainError::new(
                    ERR_CONFIG_VALIDATION,
                    format!("invalid percentage override for `{}`", key.canonical_path()),
                    "supply an integer between 1 and 100",
                )
            })?;
            Ok(TypedSettingValue::U8(n))
        }
        CanonicalConfigKey::IpcSocketOverride | CanonicalConfigKey::DetectorPackagePath => {
            if raw == "unset" || raw.is_empty() {
                Ok(TypedSettingValue::PathOpt(None))
            } else {
                Ok(TypedSettingValue::PathOpt(Some(PathBuf::from(raw))))
            }
        }
        CanonicalConfigKey::DetectorPackageDigest => {
            if raw == "unset" || raw.is_empty() {
                Ok(TypedSettingValue::DigestOpt(None))
            } else {
                let d = ContentDigest::parse(raw).map_err(|_| {
                    ConfigExplainError::new(
                        ERR_CONFIG_VALIDATION,
                        "malformed SHA-256 digest override for `site.detector_package_digest`",
                        "supply a canonical `sha256:<64hex>` digest or `unset`",
                    )
                })?;
                Ok(TypedSettingValue::DigestOpt(Some(d)))
            }
        }
        CanonicalConfigKey::DetectorMinScorePpm => {
            if raw == "unset" || raw.is_empty() {
                Ok(TypedSettingValue::U32Opt(None))
            } else {
                Ok(TypedSettingValue::U32Opt(Some(parse_str_u32(raw, key)?)))
            }
        }
        CanonicalConfigKey::VaultSecretHandle => {
            if raw == "unset" || raw.is_empty() {
                Ok(TypedSettingValue::SecretHandleOpt(None))
            } else {
                validate_opaque_secret_handle(raw)?;
                Ok(TypedSettingValue::SecretHandleOpt(Some(raw.to_owned())))
            }
        }
    }
}

fn validate_opaque_secret_handle(raw: &str) -> Result<(), ConfigExplainError> {
    // Opaque handles MUST follow `sec:<scope>:<id>` or `vault:<id>` and MUST NOT contain inline
    // URLs, whitespace, or raw secret material.
    let valid_prefix = raw.starts_with("sec:") || raw.starts_with("vault:");
    let valid_chars = raw.len() >= 6
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'));
    if !valid_prefix || !valid_chars {
        return Err(ConfigExplainError::new(
            ERR_CONFIG_SECRET_LEAK,
            "invalid vault secret handle syntax (plaintext secrets are strictly refused)",
            "supply an opaque handle matching `sec:<scope>:<id>` or `vault:<id>`, never raw secret material",
        ));
    }
    Ok(())
}

fn parse_str_u64(raw: &str, key: CanonicalConfigKey) -> Result<u64, ConfigExplainError> {
    raw.parse::<u64>().map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            format!(
                "invalid unsigned integer value for `{}`",
                key.canonical_path()
            ),
            "supply a non-negative integer",
        )
    })
}

fn parse_str_u32(raw: &str, key: CanonicalConfigKey) -> Result<u32, ConfigExplainError> {
    raw.parse::<u32>().map_err(|_| {
        ConfigExplainError::new(
            ERR_CONFIG_VALIDATION,
            format!("invalid integer value for `{}`", key.canonical_path()),
            "supply a valid positive integer in range",
        )
    })
}

// ============================================================================
// Versioned Persisted Receipt (`FSCF` v1 / v2) + Upgrade & Checked Rollback
// ============================================================================

/// Persisted `FSCF` v1 redacted config-explain receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainReceiptV1 {
    /// Target path explained (`"site"` or `site.*`).
    pub target: String,
    /// Validated site identifier.
    pub site_id: String,
    /// Base deployment manifest digest.
    pub base_manifest_digest: ContentDigest,
    /// Effective post-override startup generation digest.
    pub effective_generation_digest: ContentDigest,
    /// Number of settings explained.
    pub settings_count: u32,
    /// Whether validation passed.
    pub validation_passed: bool,
}

/// Persisted `FSCF` v2 redacted config-explain receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigExplainReceiptV2 {
    /// Embedded v1 core receipt fields.
    pub v1: ConfigExplainReceiptV1,
    /// Authorized principal that ran the read-only explanation.
    pub principal: String,
    /// Number of rejected overrides recorded.
    pub rejected_overrides_count: u32,
    /// Number of aliases resolved.
    pub aliases_resolved_count: u32,
}

/// Explicit report of non-default v2 fields omitted during rollback to v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FscfRollbackOmissionReport {
    /// Non-default v2 field names dropped on downgrade.
    pub omitted_fields: Vec<String>,
    /// Digest of original v2 receipt bytes.
    pub source_v2_digest: ContentDigest,
}

/// Decoded versioned `FSCF` receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodedFscfReceipt {
    /// Version 1 receipt.
    V1(ConfigExplainReceiptV1),
    /// Version 2 receipt.
    V2(ConfigExplainReceiptV2),
}

impl ConfigExplainReceiptV1 {
    /// Encode as `FSCF` v1 wire bytes with trailing SHA-256 checksum.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        encode_fscf_v1_body(self, &mut enc);
        wrap_fscf_frame(FSCF_VERSION_V1, &enc.finish())
    }
}

impl ConfigExplainReceiptV2 {
    /// Construct a redacted v2 receipt directly from a [`ConfigExplainReport`].
    #[must_use]
    pub fn from_report(report: &ConfigExplainReport) -> Self {
        let aliases_resolved_count = u32::from(report.query_alias_resolved_from.is_some());
        Self {
            v1: ConfigExplainReceiptV1 {
                target: report.target.clone(),
                site_id: report.site_id.clone(),
                base_manifest_digest: report.base_manifest_digest,
                effective_generation_digest: report.effective_generation_digest,
                settings_count: report.settings.len() as u32,
                validation_passed: report.validation_passed,
            },
            principal: report.principal.clone(),
            rejected_overrides_count: report.rejected_overrides.len() as u32,
            aliases_resolved_count,
        }
    }

    /// Encode as `FSCF` v2 wire bytes with trailing SHA-256 checksum.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        encode_fscf_v1_body(&self.v1, &mut enc);
        enc.text(&self.principal);
        enc.u64(u64::from(self.rejected_overrides_count));
        enc.u64(u64::from(self.aliases_resolved_count));
        wrap_fscf_frame(FSCF_VERSION_V2, &enc.finish())
    }
}

fn encode_fscf_v1_body(v1: &ConfigExplainReceiptV1, enc: &mut CanonicalEncoder) {
    enc.text(&v1.target);
    enc.text(&v1.site_id);
    v1.base_manifest_digest.encode_canonical(enc);
    v1.effective_generation_digest.encode_canonical(enc);
    enc.u64(u64::from(v1.settings_count));
    enc.bool(v1.validation_passed);
}

fn decode_fscf_v1_body(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<ConfigExplainReceiptV1, ConfigExplainError> {
    let wire_err = || {
        ConfigExplainError::new(
            ERR_CONFIG_WIRE,
            "corrupt FSCF receipt body",
            "regenerate config explain receipt from canonical site config",
        )
    };
    Ok(ConfigExplainReceiptV1 {
        target: dec.text().map_err(|_| wire_err())?.to_owned(),
        site_id: dec.text().map_err(|_| wire_err())?.to_owned(),
        base_manifest_digest: ContentDigest::decode_canonical(dec).map_err(|_| wire_err())?,
        effective_generation_digest: ContentDigest::decode_canonical(dec)
            .map_err(|_| wire_err())?,
        settings_count: u32::try_from(dec.u64().map_err(|_| wire_err())?)
            .map_err(|_| wire_err())?,
        validation_passed: dec.bool().map_err(|_| wire_err())?,
    })
}

fn wrap_fscf_frame(version: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + 4 + body.len() + 32);
    out.extend_from_slice(&FSCF_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    let sum = ContentDigest::sha256(&out);
    out.extend_from_slice(&sum.bytes());
    out
}

/// Fail-closed versioned reader for `FSCF` v1 and v2 receipts.
pub fn decode_fscf_receipt(bytes: &[u8]) -> Result<DecodedFscfReceipt, ConfigExplainError> {
    let wire_err = |msg: &'static str| {
        ConfigExplainError::new(
            ERR_CONFIG_WIRE,
            msg,
            "verify FSCF file integrity or re-run `fss config explain`",
        )
    };
    if bytes.len() < 4 + 2 + 4 + 32 {
        return Err(wire_err("FSCF frame truncated"));
    }
    if bytes[..4] != FSCF_MAGIC {
        return Err(wire_err("FSCF invalid magic"));
    }
    let payload_end = bytes.len() - 32;
    let expected = ContentDigest::sha256(&bytes[..payload_end]);
    if bytes[payload_end..] != expected.bytes() {
        return Err(wire_err("FSCF trailer SHA-256 mismatch"));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let declared_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let body = &bytes[10..payload_end];
    if body.len() != declared_len {
        return Err(wire_err("FSCF body length mismatch"));
    }
    let mut dec = CanonicalDecoder::new(body);
    match version {
        FSCF_VERSION_V1 => {
            let v1 = decode_fscf_v1_body(&mut dec)?;
            dec.ensure_finished()
                .map_err(|_| wire_err("FSCF v1 trailing bytes"))?;
            Ok(DecodedFscfReceipt::V1(v1))
        }
        FSCF_VERSION_V2 => {
            let v1 = decode_fscf_v1_body(&mut dec)?;
            let principal = dec
                .text()
                .map_err(|_| wire_err("FSCF v2 principal"))?
                .to_owned();
            let rejected_overrides_count =
                u32::try_from(dec.u64().map_err(|_| wire_err("FSCF v2 rejected count"))?)
                    .map_err(|_| wire_err("FSCF v2 rejected overflow"))?;
            let aliases_resolved_count =
                u32::try_from(dec.u64().map_err(|_| wire_err("FSCF v2 alias count"))?)
                    .map_err(|_| wire_err("FSCF v2 alias overflow"))?;
            dec.ensure_finished()
                .map_err(|_| wire_err("FSCF v2 trailing bytes"))?;
            Ok(DecodedFscfReceipt::V2(ConfigExplainReceiptV2 {
                v1,
                principal,
                rejected_overrides_count,
                aliases_resolved_count,
            }))
        }
        _ => Err(wire_err("FSCF unsupported format version")),
    }
}

/// Upgrade an `FSCF` v1 receipt to v2 cleanly.
#[must_use]
pub fn upgrade_fscf_v1_to_v2(
    v1: ConfigExplainReceiptV1,
    principal: impl Into<String>,
) -> ConfigExplainReceiptV2 {
    ConfigExplainReceiptV2 {
        v1,
        principal: principal.into(),
        rejected_overrides_count: 0,
        aliases_resolved_count: 0,
    }
}

/// Checked rollback from `FSCF` v2 to v1 explicitly listing every non-default omitted field.
#[must_use]
pub fn downgrade_fscf_v2_to_v1_checked(
    v2: &ConfigExplainReceiptV2,
) -> (ConfigExplainReceiptV1, FscfRollbackOmissionReport) {
    let mut omitted = Vec::new();
    if !v2.principal.is_empty() {
        omitted.push("principal".to_owned());
    }
    if v2.rejected_overrides_count != 0 {
        omitted.push("rejected_overrides_count".to_owned());
    }
    if v2.aliases_resolved_count != 0 {
        omitted.push("aliases_resolved_count".to_owned());
    }
    let source_v2_digest = ContentDigest::sha256(&v2.to_wire_bytes());
    (
        v2.v1.clone(),
        FscfRollbackOmissionReport {
            omitted_fields: omitted,
            source_v2_digest,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    const CANARY: &str = "RC_28_UNIT_SECRET_CANARY_9911";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("fss-rc28-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn minimal_site_json(extra_fields: &str) -> String {
        format!(
            "{{\"schema\":\"fss.site_manifest.v1\",\"site_id\":\"site:rc28-test\",{extra_fields}\"cameras\":[{{\"sensor_id\":\"cam:front\",\"adapter\":\"synthetic\",\"endpoint\":\"synthetic://front\"}}]}}"
        )
    }

    #[test]
    fn refuses_unauthorized_malformed_missing_unknown_security_conflict_and_stale_generation_with_zero_canary_leak()
     {
        let tmp = TempDir::new(&format!("dir-{CANARY}"));
        let site_path = tmp.0.join("site.json");
        std::fs::write(&site_path, minimal_site_json("")).expect("write site.json");

        // 1. Denied principal
        let mut req = ConfigExplainRequest::new("site", "principal:untrusted-guest");
        req.manifest_path = Some(site_path.clone());
        let err = resolve_effective_site_config(&req).expect_err("denied principal");
        assert_eq!(err.code, ERR_CONFIG_UNAUTHORIZED);
        assert!(!err.to_string().contains(CANARY));

        // 2. Malformed path containing secret canary
        let mut req = ConfigExplainRequest::new(format!("../{CANARY}"), "principal:owner");
        req.manifest_path = Some(site_path.clone());
        let err = resolve_effective_site_config(&req).expect_err("malformed path");
        assert_eq!(err.code, ERR_CONFIG_MALFORMED_PATH);
        assert!(!err.to_string().contains(CANARY));

        // 3. Missing root containing secret canary (must NOT create dir!)
        let missing = tmp.0.join(format!("missing-{CANARY}"));
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.cli_root = Some(missing.clone());
        let err = resolve_effective_site_config(&req).expect_err("missing root");
        assert_eq!(err.code, ERR_CONFIG_MISSING_ROOT);
        assert!(!missing.exists(), "explain must never create missing root");
        assert!(!err.to_string().contains(CANARY));

        // 4. Unknown security key in deployment config with secret canary value
        let bad_manifest = tmp.0.join("bad_site.json");
        std::fs::write(
            &bad_manifest,
            minimal_site_json(&format!("\"disable_tls_verify\":\"{CANARY}\",")),
        )
        .expect("write bad manifest");
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.manifest_path = Some(bad_manifest);
        let err = resolve_effective_site_config(&req).expect_err("unknown security key");
        assert_eq!(err.code, ERR_CONFIG_UNKNOWN_SECURITY_KEY);
        assert!(!err.to_string().contains(CANARY));

        // 5. Conflict between canonical key and alias via CLI --set
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.manifest_path = Some(site_path.clone());
        req.cli_overrides = vec![
            ("site.retain_hot_ns".to_owned(), "3600000000000".to_owned()),
            (
                "retention.retain_hot_ns".to_owned(),
                "7200000000000".to_owned(),
            ),
        ];
        let err = resolve_effective_site_config(&req).expect_err("alias conflict");
        assert_eq!(err.code, ERR_CONFIG_CONFLICT);

        // 6. Plaintext secret canary in env secret handle
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.manifest_path = Some(site_path.clone());
        req.env_vars
            .insert("FSS_VAULT_SECRET_HANDLE".to_owned(), CANARY.to_owned());
        let err = resolve_effective_site_config(&req).expect_err("raw secret in handle");
        assert_eq!(err.code, ERR_CONFIG_SECRET_LEAK);
        assert!(!err.to_string().contains(CANARY));

        // 7. Stale generation pin
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.manifest_path = Some(site_path);
        req.expected_generation = Some(ContentDigest::sha256(b"stale-gen"));
        let err = resolve_effective_site_config(&req).expect_err("stale generation");
        assert_eq!(err.code, ERR_CONFIG_STALE_GENERATION);
    }

    #[test]
    fn enforces_all_5_precedence_layers_alias_resolution_and_fscf_v1_v2_rollback() {
        let tmp = TempDir::new(&format!("precedence-{CANARY}"));
        let site_path = tmp.0.join("site.json");
        let user_path = tmp.0.join("user.json");
        std::fs::write(
            &site_path,
            minimal_site_json("\"retain_hot_ns\": 2000000000000, \"ring_cap_bytes\": 2097152,"),
        )
        .expect("write site.json");
        std::fs::write(
            &user_path,
            "{\"format\":\"fss-internal-user-config-v1\",\"retain_hot_ns\":3000000000000,\"scrub_budget_bytes_per_tick\":4096,\"ring_cap_bytes\":4194304}",
        )
        .expect("write user.json");

        // All 5 layers present simultaneously:
        // - retain_hot_ns: cli(1) > deployment(2) > user(3) > env(4) > default(5) -> cli wins!
        // - ring_cap_bytes: deployment(2) > user(3) > env(4) > default(5) -> deployment wins!
        // - scrub_budget_bytes_per_tick: user(3) > env(4) > default(5) -> user wins!
        // - detector_min_score_ppm: env(4) > default(5) -> env wins!
        // - pack_target_bytes: default(5) -> default wins!
        let mut req = ConfigExplainRequest::new("site", "principal:owner");
        req.manifest_path = Some(site_path.clone());
        req.user_config_path = Some(user_path.clone());
        req.cli_overrides = vec![(
            "retention.retain_hot_ns".to_owned(),
            "1000000000000".to_owned(),
        )];
        req.env_vars
            .insert("FSS_RETAIN_HOT_NS".to_owned(), "4000000000000".to_owned());
        req.env_vars
            .insert("FSS_RING_CAP_BYTES".to_owned(), "8388608".to_owned());
        req.env_vars.insert(
            "FSS_SCRUB_BUDGET_BYTES_PER_TICK".to_owned(),
            "8192".to_owned(),
        );
        req.env_vars
            .insert("FSS_DETECTOR_MIN_SCORE_PPM".to_owned(), "650000".to_owned());
        req.env_vars.insert(
            "FSS_VAULT_SECRET_HANDLE".to_owned(),
            "sec:site:vault-main".to_owned(),
        );

        let (eff_manifest, report) =
            resolve_effective_site_config(&req).expect("5-layer resolution succeeds");
        assert!(report.validation_passed);
        assert!(!report.site_mutated);
        assert_eq!(eff_manifest.retain_hot_ns, 1_000_000_000_000);
        assert_eq!(eff_manifest.ring_cap_bytes, 2_097_152);
        assert_eq!(eff_manifest.scrub_budget_bytes_per_tick, 4_096);
        assert_eq!(eff_manifest.detector_min_score_ppm, Some(650_000));

        let by_path: BTreeMap<&str, &ExplainedSetting> = report
            .settings
            .iter()
            .map(|s| (s.canonical_path.as_str(), s))
            .collect();
        assert_eq!(
            by_path["site.retain_hot_ns"].winning_source,
            ConfigSourceClass::CliOverride
        );
        assert_eq!(by_path["site.retain_hot_ns"].overridden_candidates.len(), 4);
        assert_eq!(
            by_path["site.ring_cap_bytes"].winning_source,
            ConfigSourceClass::DeploymentConfig
        );
        assert_eq!(
            by_path["site.scrub_budget_bytes_per_tick"].winning_source,
            ConfigSourceClass::UserConfig
        );
        assert_eq!(
            by_path["site.detector_min_score_ppm"].winning_source,
            ConfigSourceClass::EnvOverride
        );
        assert_eq!(
            by_path["site.pack_target_bytes"].winning_source,
            ConfigSourceClass::BuiltinDefault
        );
        // Secret handle value & canary path MUST be redacted before formatting!
        assert!(
            by_path["site.vault_secret_handle"]
                .effective_value
                .starts_with("<redacted-secret-handle sha256:")
        );
        assert!(
            !by_path["site.vault_secret_handle"]
                .effective_value
                .contains("vault-main")
        );
        for origin in &report.inspected_sources {
            assert!(!origin.contains(CANARY));
        }

        // Alias query + FSCF v1/v2 round-trip + rollback
        let mut alias_req = req;
        alias_req.query_path = "retention.retain_hot_ns".to_owned();
        alias_req.expected_generation = Some(report.effective_generation_digest);
        let (_m2, alias_rep) =
            resolve_effective_site_config(&alias_req).expect("alias query succeeds");
        assert_eq!(alias_rep.target, "site.retain_hot_ns");
        assert_eq!(
            alias_rep.query_alias_resolved_from.as_deref(),
            Some("retention.retain_hot_ns")
        );

        let v2 = ConfigExplainReceiptV2::from_report(&alias_rep);
        let v2_bytes = v2.to_wire_bytes();
        assert_eq!(
            decode_fscf_receipt(&v2_bytes).expect("decode v2"),
            DecodedFscfReceipt::V2(v2.clone())
        );
        let (v1, omissions) = downgrade_fscf_v2_to_v1_checked(&v2);
        assert!(omissions.omitted_fields.contains(&"principal".to_owned()));
        assert!(
            omissions
                .omitted_fields
                .contains(&"aliases_resolved_count".to_owned())
        );
        let v1_bytes = v1.to_wire_bytes();
        assert_eq!(
            decode_fscf_receipt(&v1_bytes).expect("decode v1"),
            DecodedFscfReceipt::V1(v1.clone())
        );
        let upgraded = upgrade_fscf_v1_to_v2(v1, "principal:owner");
        assert_eq!(upgraded.v1.site_id, "site:rc28-test");
    }
}
