#![forbid(unsafe_code)]
//! Canonical, strictly bounded inventory and irreversible restore provenance.

use super::{
    DAEMON_BACKUP_MANIFEST_DOMAIN, DaemonHistory, NATIVE_V2_DAEMON_AGENT_PROFILE,
    NATIVE_V2_DAEMON_PROFILE,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    DigestAlgorithm, LedgerAnchor,
};
use fss_publication::SlotName;

use super::{
    AGENT_BACKUP_MANIFEST_DOMAIN, AGENT_BACKUP_PROFILE, AgentBackupSummary, BACKUP_MANIFEST_DOMAIN,
    BACKUP_PROFILE, BackupError, BackupLimits, DeploymentLimits, NATIVE_V2_AGENT_BACKUP_PROFILE,
    NATIVE_V2_BACKUP_MANIFEST_DOMAIN, NATIVE_V2_BACKUP_PROFILE, RESTORE_FENCE_DOMAIN, Result,
};

const VERSION: u32 = 1;
const NATIVE_V2_VERSION: u32 = 3;
const MAX_SCOPE_ITEMS: usize = 128;
const MAX_SCOPE_ITEM_BYTES: usize = 256;
const FENCE_POLICY: &str = "all-alert-preparation-and-dispatch-disabled:no-unfence:v1";
const AGENT_FENCE_POLICY: &str =
    "all-alert-preparation-and-dispatch-disabled:agent-state-historical-read-only:no-unfence:v1";

/// Exact recovery profile identity distinguishing legacy v1 and native v2 formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BackupProfile {
    CoreV1,
    AgentV1,
    NativeV2,
    NativeV2WithAgent,
    NativeV2WithDaemon,
    NativeV2WithDaemonAndAgent,
}

impl BackupProfile {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::CoreV1 => BACKUP_PROFILE,
            Self::AgentV1 => AGENT_BACKUP_PROFILE,
            Self::NativeV2 => NATIVE_V2_BACKUP_PROFILE,
            Self::NativeV2WithAgent => NATIVE_V2_AGENT_BACKUP_PROFILE,
            Self::NativeV2WithDaemon => NATIVE_V2_DAEMON_PROFILE,
            Self::NativeV2WithDaemonAndAgent => NATIVE_V2_DAEMON_AGENT_PROFILE,
        }
    }

    pub(super) const fn is_v2(self) -> bool {
        matches!(self, Self::NativeV2 | Self::NativeV2WithAgent) || self.has_daemon()
    }

    pub(super) const fn has_agent(self) -> bool {
        matches!(
            self,
            Self::AgentV1 | Self::NativeV2WithAgent | Self::NativeV2WithDaemonAndAgent
        )
    }

    const fn has_daemon(self) -> bool {
        matches!(
            self,
            Self::NativeV2WithDaemon | Self::NativeV2WithDaemonAndAgent
        )
    }

    const fn fence_policy(self) -> &'static str {
        match self {
            Self::NativeV2WithDaemon => {
                "all-alert-preparation-and-dispatch-disabled:daemon-history-inert:no-unfence:v1"
            }
            Self::NativeV2WithDaemonAndAgent => {
                "all-alert-preparation-and-dispatch-disabled:daemon-history-inert:agent-state-historical-read-only:no-unfence:v1"
            }
            Self::NativeV2WithAgent | Self::AgentV1 => AGENT_FENCE_POLICY,
            Self::NativeV2 | Self::CoreV1 => FENCE_POLICY,
        }
    }
}

/// Explicit secret-free declaration of supported roots, excluded roots, rebuilt derived stores,
/// external dependencies, and key-recovery requirements reported before any copy.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BackupScopeSummary {
    /// Canonical roots verified and included in the bundle.
    pub supported_roots: Vec<String>,
    /// Roots intentionally excluded from the bundle (secrets, derived caches, runtime sockets).
    pub excluded_roots: Vec<String>,
    /// Certified derived stores rebuilt deterministically from canonical history during restore.
    pub rebuilt_derived_roots: Vec<String>,
    /// External dependencies named in configuration that are unavailable inside the local bundle.
    pub external_dependencies: Vec<String>,
    /// Secret-free key/vault recovery obligations required outside the local bundle.
    pub key_recovery_requirements: Vec<String>,
}

fn encode_string_list(e: &mut CanonicalEncoder, values: &[String]) {
    e.u64(values.len() as u64);
    for value in values {
        e.text(value);
    }
}

fn decode_string_list(d: &mut CanonicalDecoder<'_>) -> Result<Vec<String>> {
    let count = size(d.u64()?)?;
    if count > MAX_SCOPE_ITEMS {
        return Err(BackupError::Limit("scope_items"));
    }
    let mut out: Vec<String> = Vec::with_capacity(count.min(d.remaining() / 8));
    for _ in 0..count {
        let item = d.text()?;
        if item.is_empty() || item.len() > MAX_SCOPE_ITEM_BYTES {
            return Err(BackupError::Corrupt("scope_item"));
        }
        if out.last().is_some_and(|prev| prev.as_str() >= item) {
            return Err(BackupError::Corrupt("scope_order"));
        }
        out.push(item.to_owned());
    }
    Ok(out)
}

impl BackupScopeSummary {
    pub(super) fn v1_default(with_agent: bool) -> Self {
        let mut supported_roots = vec![
            "LAYOUT".to_owned(),
            "effects/journal.fssj".to_owned(),
            "ledger/journal.fssj".to_owned(),
            "objects".to_owned(),
        ];
        if with_agent {
            supported_roots.push("agent".to_owned());
        }
        supported_roots.sort();
        Self {
            supported_roots,
            excluded_roots: vec!["external_archives".to_owned(), "secret_stores".to_owned()],
            rebuilt_derived_roots: Vec::new(),
            external_dependencies: Vec::new(),
            key_recovery_requirements: Vec::new(),
        }
    }

    pub(super) fn encode(&self, e: &mut CanonicalEncoder) {
        encode_string_list(e, &self.supported_roots);
        encode_string_list(e, &self.excluded_roots);
        encode_string_list(e, &self.rebuilt_derived_roots);
        encode_string_list(e, &self.external_dependencies);
        encode_string_list(e, &self.key_recovery_requirements);
    }

    pub(super) fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self> {
        Ok(Self {
            supported_roots: decode_string_list(d)?,
            excluded_roots: decode_string_list(d)?,
            rebuilt_derived_roots: decode_string_list(d)?,
            external_dependencies: decode_string_list(d)?,
            key_recovery_requirements: decode_string_list(d)?,
        })
    }
}

/// One exact, whitelisted core-deployment file. Locks and transient staging files are excluded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupFile {
    pub(super) path: String,
    pub(super) bytes: u64,
    pub(super) digest: ContentDigest,
}
impl BackupFile {
    /// Safe relative path determined by the current-format profile, never arbitrary archive input.
    pub fn relative_path(&self) -> &str {
        &self.path
    }
    /// Exact raw file length; a spool file includes its envelope.
    pub const fn byte_len(&self) -> u64 {
        self.bytes
    }
    /// Digest of all raw file bytes, in addition to an object's native payload digest.
    pub const fn digest(&self) -> ContentDigest {
        self.digest
    }
}

pub(super) fn named_digest(name: &str) -> Result<ContentDigest> {
    if name.len() != 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BackupError::Unsupported("object_filename"));
    }
    ContentDigest::parse(format!("sha256:{name}")).map_err(BackupError::from)
}

/// Whitelist maps untrusted names into already-owned file roles before any filesystem access.
pub(super) fn valid_path(path: &str) -> Result<()> {
    if let Some(relative) = path.strip_prefix("agent/publications/") {
        return valid_path(&format!("objects/{relative}"));
    }
    if matches!(path, "agent/sessions/journal.fssj" | "agent/sessions/ROOT") {
        return Ok(());
    }
    if matches!(
        path,
        "LAYOUT" | "ledger/journal.fssj" | "effects/journal.fssj"
    ) {
        return Ok(());
    }
    for prefix in ["objects/spool/objects/", "objects/spool/verified/"] {
        if let Some(name) = path.strip_prefix(prefix) {
            named_digest(name)?;
            return Ok(());
        }
    }
    if let Some(name) = path
        .strip_prefix("objects/roots/")
        .and_then(|name| name.strip_suffix(".root"))
    {
        SlotName::parse(name).map_err(|_| BackupError::Unsupported("root_filename"))?;
        return Ok(());
    }
    if let Some(name) = path
        .strip_prefix("objects/tombstones/")
        .and_then(|name| name.strip_suffix(".tomb"))
    {
        // The publication owner uses an algorithm-qualified stem here, whereas the spool
        // object and verification directories use bare SHA-256 hex names.
        named_digest(
            name.strip_prefix("sha256-")
                .ok_or(BackupError::Unsupported("tombstone_filename"))?,
        )?;
        return Ok(());
    }
    Err(BackupError::Unsupported("file_role"))
}

pub(super) fn encode_limits(e: &mut CanonicalEncoder, limits: &DeploymentLimits) {
    e.u64(limits.spool_object_max_bytes);
    e.u64(limits.spool_total_max_bytes);
    e.u64(limits.manifest_children_max as u64);
    e.u64(limits.batch_entries_max as u64);
    e.u32(limits.journal_record_max_bytes);
    e.u64(limits.max_roots as u64);
    e.u64(limits.max_tombstones as u64);
    e.u64(limits.spool_max_objects as u64);
    e.u64(limits.scan_max_objects as u64);
}
fn size(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| BackupError::Limit("integer_size"))
}
fn decode_limits(d: &mut CanonicalDecoder<'_>) -> Result<DeploymentLimits> {
    Ok(DeploymentLimits {
        spool_object_max_bytes: d.u64()?,
        spool_total_max_bytes: d.u64()?,
        manifest_children_max: size(d.u64()?)?,
        batch_entries_max: size(d.u64()?)?,
        journal_record_max_bytes: d.u32()?,
        max_roots: size(d.u64()?)?,
        max_tombstones: size(d.u64()?)?,
        spool_max_objects: size(d.u64()?)?,
        scan_max_objects: size(d.u64()?)?,
    })
}
pub(super) fn validate_deployment_limits(
    limits: &DeploymentLimits,
    ceilings: BackupLimits,
) -> Result<()> {
    if limits.spool_object_max_bytes > 256 * 1024 * 1024
        || limits.spool_total_max_bytes > 4 * 1024 * 1024 * 1024
        || limits.spool_max_objects > 65_536
        || limits.scan_max_objects > 262_144
        || limits.max_roots > 65_536
        || limits.max_tombstones > 65_536
        || limits.manifest_children_max > 16_384
        || limits.batch_entries_max > 16_384
        || limits.journal_record_max_bytes as usize > fss_ledger::MAX_RECORD_PAYLOAD_BYTES
        || limits.spool_object_max_bytes.checked_add(52).is_none()
    {
        return Err(BackupError::Unsupported("deployment_limits"));
    }
    // Capacity policy is retained exactly. Caller ceilings limit observed bytes, not the
    // deployment's unused capacity, so a small bundle from a larger capacity remains inspectable.
    limits
        .to_publication_limits()
        .validate()
        .map_err(|_| BackupError::Unsupported("deployment_limits"))?;
    ceilings.validate()
}

/// Exact complete snapshot of the supported core-deployment files.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupManifest {
    pub(super) profile: BackupProfile,
    pub(super) site: String,
    pub(super) deployment_limits: DeploymentLimits,
    pub(super) source_anchor: LedgerAnchor,
    pub(super) ledger_root: ContentDigest,
    pub(super) ledger_bytes: u64,
    pub(super) effects_root: ContentDigest,
    pub(super) effects_bytes: u64,
    pub(super) standing_effects: Option<(ContentDigest, u64)>,
    pub(super) daemon: Option<DaemonHistory>,
    pub(super) agent: Option<AgentBackupSummary>,
    pub(super) scope: BackupScopeSummary,
    pub(super) total_bytes: u64,
    pub(super) files: Vec<BackupFile>,
}
impl BackupManifest {
    /// Exact current-format recovery profile.
    pub const fn profile(&self) -> &'static str {
        self.profile.as_str()
    }
    /// True when this manifest describes a native v2 deployment profile.
    pub const fn is_v2(&self) -> bool {
        self.profile.is_v2()
    }
    /// Exact standing notification effect journal commitment when present on a native v2 site.
    pub const fn standing_effects(&self) -> Option<(ContentDigest, u64)> {
        self.standing_effects
    }
    /// Supported, excluded, rebuilt derived, external dependency, and key recovery scope.
    pub const fn scope(&self) -> &BackupScopeSummary {
        &self.scope
    }
    /// Exact native agent recovery metadata, absent for the unchanged core-only profile.
    pub const fn agent_state(&self) -> Option<&AgentBackupSummary> {
        self.agent.as_ref()
    }
    /// Inert original daemon evidence. A manifest pin never grants permission
    /// to append a new control or send a delivery.
    pub const fn daemon_history(&self) -> Option<&DaemonHistory> {
        self.daemon.as_ref()
    }
    /// Original site lineage; restoration does not rename historical authority.
    pub fn site(&self) -> &str {
        &self.site
    }
    /// All capacity values, independently bound to the original LAYOUT digest.
    pub const fn deployment_limits(&self) -> &DeploymentLimits {
        &self.deployment_limits
    }
    /// Committed source authority anchor before restoration appends a fence.
    pub fn source_anchor(&self) -> &LedgerAnchor {
        &self.source_anchor
    }
    /// Exact committed authority-journal root.
    pub const fn ledger_root(&self) -> ContentDigest {
        self.ledger_root
    }
    /// Exact committed effect-journal root; no replay or reconciliation has changed it.
    pub const fn effects_root(&self) -> ContentDigest {
        self.effects_root
    }
    /// Source authority journal length, used to prove prefix preservation after the fence.
    pub const fn ledger_bytes(&self) -> u64 {
        self.ledger_bytes
    }
    /// Source effect journal length, preserved exactly at restoration.
    pub const fn effects_bytes(&self) -> u64 {
        self.effects_bytes
    }
    /// Complete count including verification markers and metadata.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }
    /// Total copied file bytes, excluding bundle manifest and fresh lock files.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    /// Canonically ordered complete inventory.
    pub fn files(&self) -> &[BackupFile] {
        &self.files
    }
    /// Independent checksum to retain before a bundle is used to restore.
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }
    /// Hand-audited canonical format, independent of JSON or filesystem metadata.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        match self.profile {
            BackupProfile::CoreV1 => {
                e.text(BACKUP_MANIFEST_DOMAIN);
                e.u32(VERSION);
            }
            BackupProfile::AgentV1 => {
                e.text(AGENT_BACKUP_MANIFEST_DOMAIN);
                e.u32(2);
            }
            BackupProfile::NativeV2 | BackupProfile::NativeV2WithAgent => {
                e.text(NATIVE_V2_BACKUP_MANIFEST_DOMAIN);
                e.u32(NATIVE_V2_VERSION);
            }
            BackupProfile::NativeV2WithDaemon | BackupProfile::NativeV2WithDaemonAndAgent => {
                e.text(DAEMON_BACKUP_MANIFEST_DOMAIN);
                e.u32(4);
            }
        }
        e.text(self.profile());
        e.text(&self.site);
        encode_limits(&mut e, &self.deployment_limits);
        self.source_anchor.encode_canonical(&mut e);
        e.digest(self.ledger_root);
        e.u64(self.ledger_bytes);
        e.digest(self.effects_root);
        e.u64(self.effects_bytes);
        if self.profile.is_v2() {
            match self.standing_effects {
                Some((digest, bytes)) => {
                    e.bool(true);
                    e.digest(digest);
                    e.u64(bytes);
                }
                None => e.bool(false),
            }
        }
        if let Some(agent) = &self.agent {
            agent.encode(&mut e);
        }
        if let Some(daemon) = &self.daemon {
            daemon.encode(&mut e);
        }
        if self.profile.is_v2() {
            self.scope.encode(&mut e);
        }
        e.u64(self.total_bytes);
        e.u64(self.files.len() as u64);
        for file in &self.files {
            e.text(&file.path);
            e.u64(file.bytes);
            e.digest(file.digest);
        }
        e.finish()
    }
    /// Decode only an independently pinned current-format manifest under caller ceilings.
    pub fn from_bytes(bytes: &[u8], expected: ContentDigest, limits: BackupLimits) -> Result<Self> {
        limits.validate()?;
        if bytes.len() > limits.max_manifest_bytes {
            return Err(BackupError::Limit("manifest_bytes"));
        }
        if ContentDigest::sha256(bytes) != expected {
            return Err(BackupError::Changed);
        }
        let mut d = CanonicalDecoder::new(bytes);
        let profile = match (d.text()?, d.u32()?, d.text()?) {
            (BACKUP_MANIFEST_DOMAIN, VERSION, BACKUP_PROFILE) => BackupProfile::CoreV1,
            (AGENT_BACKUP_MANIFEST_DOMAIN, 2, AGENT_BACKUP_PROFILE) => BackupProfile::AgentV1,
            (NATIVE_V2_BACKUP_MANIFEST_DOMAIN, NATIVE_V2_VERSION, NATIVE_V2_BACKUP_PROFILE) => {
                BackupProfile::NativeV2
            }
            (
                NATIVE_V2_BACKUP_MANIFEST_DOMAIN,
                NATIVE_V2_VERSION,
                NATIVE_V2_AGENT_BACKUP_PROFILE,
            ) => BackupProfile::NativeV2WithAgent,
            (DAEMON_BACKUP_MANIFEST_DOMAIN, 4, NATIVE_V2_DAEMON_PROFILE) => {
                BackupProfile::NativeV2WithDaemon
            }
            (DAEMON_BACKUP_MANIFEST_DOMAIN, 4, NATIVE_V2_DAEMON_AGENT_PROFILE) => {
                BackupProfile::NativeV2WithDaemonAndAgent
            }
            _ => return Err(BackupError::Unsupported("manifest_version")),
        };
        let with_agent = profile.has_agent();
        let is_v2 = profile.is_v2();
        let site = d.text()?;
        if site.len() > 256 {
            return Err(BackupError::Limit("site_bytes"));
        }
        crate::reference_deployment::validate_site_lineage(site)
            .map_err(|_| BackupError::Corrupt("site_lineage"))?;
        let site = site.to_owned();
        let deployment_limits = decode_limits(&mut d)?;
        validate_deployment_limits(&deployment_limits, limits)?;
        let source_anchor = LedgerAnchor::decode_canonical(&mut d)?;
        if source_anchor.site_lineage != site {
            return Err(BackupError::Corrupt("anchor_lineage"));
        }
        let ledger_root = d.digest()?;
        let ledger_bytes = d.u64()?;
        let effects_root = d.digest()?;
        let effects_bytes = d.u64()?;
        if (!is_v2 && ledger_bytes > limits.max_journal_bytes as u64)
            || (is_v2 && ledger_bytes > limits.max_total_bytes)
            || effects_bytes > limits.max_journal_bytes as u64
        {
            return Err(BackupError::Limit("journal_bytes"));
        }
        let standing_effects = if is_v2 {
            if d.bool()? {
                let digest = d.digest()?;
                let sbytes = d.u64()?;
                if digest.algorithm() != DigestAlgorithm::Sha256 {
                    return Err(BackupError::Corrupt("digest_algorithm"));
                }
                if sbytes > limits.max_journal_bytes as u64 {
                    return Err(BackupError::Limit("journal_bytes"));
                }
                Some((digest, sbytes))
            } else {
                None
            }
        } else {
            None
        };
        let agent = if with_agent {
            Some(AgentBackupSummary::decode(&mut d, limits)?)
        } else {
            None
        };
        let daemon = if profile.has_daemon() {
            Some(DaemonHistory::decode(&mut d, limits)?)
        } else {
            None
        };
        let scope = if is_v2 {
            BackupScopeSummary::decode(&mut d)?
        } else {
            BackupScopeSummary::v1_default(with_agent)
        };
        let total_bytes = d.u64()?;
        if total_bytes > limits.max_total_bytes {
            return Err(BackupError::Limit("inventory_bytes"));
        }
        let count = size(d.u64()?)?;
        if count > limits.max_files {
            return Err(BackupError::Limit("inventory_files"));
        }
        for name in super::daemon::ROOTS {
            if scope.supported_roots.iter().any(|root| root == name) != profile.has_daemon()
                || scope
                    .excluded_roots
                    .iter()
                    .chain(&scope.rebuilt_derived_roots)
                    .any(|root| root == name)
            {
                return Err(BackupError::Corrupt("daemon_history_scope"));
            }
        }
        if let Some(history) = &daemon {
            history.check_inventory(count, total_bytes, limits)?;
        }
        // Each BackupFile encodes text (>=8) + u64 (8) + digest (33) = at least 49 bytes.
        let mut files: Vec<BackupFile> = Vec::with_capacity(count.min(d.remaining() / 49));
        let mut total = 0_u64;
        for _ in 0..count {
            let path = d.text()?;
            if is_v2 {
                super::native_v2::valid_v2_path(path, with_agent)?;
            } else {
                valid_path(path)?;
                if !with_agent && path.starts_with("agent/") {
                    return Err(BackupError::Unsupported("profile_file_role"));
                }
            }
            if files.last().is_some_and(|last| last.path.as_str() >= path) {
                return Err(BackupError::Corrupt("inventory_order"));
            }
            let bytes = d.u64()?;
            if bytes > limits.max_file_bytes {
                return Err(BackupError::Limit("file_bytes"));
            }
            if (path.starts_with("objects/spool/verified/")
                || path.starts_with("agent/publications/spool/verified/"))
                && bytes != 0
            {
                return Err(BackupError::Corrupt("verification_marker"));
            }
            let digest = d.digest()?;
            if digest.algorithm() != DigestAlgorithm::Sha256 {
                return Err(BackupError::Corrupt("digest_algorithm"));
            }
            total = total
                .checked_add(bytes)
                .ok_or(BackupError::Limit("inventory_bytes"))?;
            files.push(BackupFile {
                path: path.to_owned(),
                bytes,
                digest,
            });
        }
        d.ensure_finished()?;
        if total != total_bytes {
            return Err(BackupError::Corrupt("inventory_total"));
        }
        if is_v2 {
            for (required, size) in [
                ("LAYOUT", None),
                ("effects/journal.fssj", Some(effects_bytes)),
                ("ledger/epochs/0000000000000000.fssj", None),
                ("objects/roots/catalog.fssr", None),
                ("objects/roots/object-tombstones.fssr", None),
            ] {
                let file = files
                    .iter()
                    .find(|file| file.path == required)
                    .ok_or(BackupError::Corrupt("required_file"))?;
                if size.is_some_and(|size| file.bytes != size) {
                    return Err(BackupError::Corrupt("journal_length"));
                }
            }
            let epoch_bytes = files
                .iter()
                .filter(|file| file.path.starts_with("ledger/epochs/"))
                .try_fold(0_u64, |acc, file| acc.checked_add(file.bytes))
                .ok_or(BackupError::Limit("inventory_bytes"))?;
            if epoch_bytes != ledger_bytes {
                return Err(BackupError::Corrupt("journal_length"));
            }
            if let Some((expected_digest, expected_bytes)) = standing_effects {
                let file = files
                    .iter()
                    .find(|file| file.path == "effects/standing_alerts.fssj")
                    .ok_or(BackupError::Corrupt("required_file"))?;
                if file.bytes != expected_bytes || file.digest != expected_digest {
                    return Err(BackupError::Corrupt("standing_journal_binding"));
                }
            } else if files
                .iter()
                .any(|file| file.path == "effects/standing_alerts.fssj")
            {
                return Err(BackupError::Corrupt("standing_journal_binding"));
            }
        } else {
            for (required, size) in [
                ("LAYOUT", None),
                ("ledger/journal.fssj", Some(ledger_bytes)),
                ("effects/journal.fssj", Some(effects_bytes)),
            ] {
                let file = files
                    .iter()
                    .find(|file| file.path == required)
                    .ok_or(BackupError::Corrupt("required_file"))?;
                if size.is_some_and(|size| file.bytes != size) {
                    return Err(BackupError::Corrupt("journal_length"));
                }
            }
        }
        if let Some(agent) = &agent {
            for (path, expected) in [
                ("agent/sessions/journal.fssj", Some(agent.journal_bytes)),
                ("agent/sessions/ROOT", None),
            ] {
                let file = files
                    .iter()
                    .find(|file| file.path == path)
                    .ok_or(BackupError::Corrupt("agent_required_file"))?;
                if expected.is_some_and(|bytes| file.bytes != bytes) {
                    return Err(BackupError::Corrupt("agent_journal_length"));
                }
            }
        }
        let manifest = Self {
            profile,
            site,
            deployment_limits,
            source_anchor,
            ledger_root,
            ledger_bytes,
            effects_root,
            effects_bytes,
            standing_effects,
            daemon,
            agent,
            scope,
            total_bytes,
            files,
        };
        if manifest.to_bytes() != bytes {
            return Err(BackupError::Corrupt("noncanonical_manifest"));
        }
        Ok(manifest)
    }
}

/// Irreversible authority record: all alert preparation and dispatch are disabled on restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreFence {
    profile: BackupProfile,
    source_manifest: ContentDigest,
    source_anchor: LedgerAnchor,
    source_ledger_root: ContentDigest,
    source_effects_root: ContentDigest,
}
impl RestoreFence {
    pub(super) fn new(manifest: &BackupManifest) -> Self {
        Self {
            profile: manifest.profile,
            source_manifest: manifest.digest(),
            source_anchor: manifest.source_anchor.clone(),
            source_ledger_root: manifest.ledger_root,
            source_effects_root: manifest.effects_root,
        }
    }
    /// Whether this profile copied historical agent authority that may never be resumed.
    pub const fn agent_state_read_only(&self) -> bool {
        self.profile.has_agent()
    }
    /// Pinned snapshot whose historical authority prefix was copied.
    pub const fn source_manifest(&self) -> ContentDigest {
        self.source_manifest
    }
    /// Exact historical source head; this record grants no old capability a new lifetime.
    pub fn source_anchor(&self) -> &LedgerAnchor {
        &self.source_anchor
    }
    /// Historical authority-journal root before the destination fence append.
    pub const fn source_ledger_root(&self) -> ContentDigest {
        self.source_ledger_root
    }
    /// Historical effect-journal root, preserved without dispatch or guessed reconciliation.
    pub const fn source_effects_root(&self) -> ContentDigest {
        self.source_effects_root
    }
    /// Canonical retained fence encoding and fixed no-unfence policy.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        e.text(RESTORE_FENCE_DOMAIN);
        e.text(self.profile.as_str());
        e.digest(self.source_manifest);
        self.source_anchor.encode_canonical(&mut e);
        e.digest(self.source_ledger_root);
        e.digest(self.source_effects_root);
        e.text(self.profile.fence_policy());
        e.finish()
    }
    /// Exact content identity of the fence record.
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }
    /// Verify the exact retained fence. Unknown policy or encoding is an error.
    pub fn from_bytes(bytes: &[u8], expected: ContentDigest) -> Result<Self> {
        if bytes.len() > 4096 || ContentDigest::sha256(bytes) != expected {
            return Err(BackupError::Corrupt("restore_fence"));
        }
        let mut d = CanonicalDecoder::new(bytes);
        if d.text()? != RESTORE_FENCE_DOMAIN {
            return Err(BackupError::Unsupported("restore_fence_version"));
        }
        let profile = match d.text()? {
            BACKUP_PROFILE => BackupProfile::CoreV1,
            AGENT_BACKUP_PROFILE => BackupProfile::AgentV1,
            NATIVE_V2_BACKUP_PROFILE => BackupProfile::NativeV2,
            NATIVE_V2_AGENT_BACKUP_PROFILE => BackupProfile::NativeV2WithAgent,
            NATIVE_V2_DAEMON_PROFILE => BackupProfile::NativeV2WithDaemon,
            NATIVE_V2_DAEMON_AGENT_PROFILE => BackupProfile::NativeV2WithDaemonAndAgent,
            _ => return Err(BackupError::Unsupported("restore_fence_version")),
        };
        let value = Self {
            profile,
            source_manifest: d.digest()?,
            source_anchor: LedgerAnchor::decode_canonical(&mut d)?,
            source_ledger_root: d.digest()?,
            source_effects_root: d.digest()?,
        };
        let policy = profile.fence_policy();
        if value.source_anchor.site_lineage.len() > 256 || d.text()? != policy {
            return Err(BackupError::Corrupt("restore_fence_policy"));
        }
        d.ensure_finished()?;
        if value.to_bytes() != bytes {
            return Err(BackupError::Corrupt("restore_fence_canonical"));
        }
        Ok(value)
    }
}
