#![forbid(unsafe_code)]
//! Native v2 local deployment backup, offline verification, and fenced restoration.
//!
//! Dispatches on authenticated `LAYOUT` before acquiring any writer locks. Legacy v1
//! deployments stay on the unchanged v1 path; unknown, missing, or mixed roots refuse
//! fail-closed. Native v2 bundles verify segmented epochs, packfiles, virtual root
//! catalogs, deletions, holds, primary and standing effects, observer state, and optional
//! historical agent state. The source append boundary is checked separately from
//! the rebuildable index. Derived caches and secret vaults are excluded explicitly;
//! restore rebuilds only certified derived stores from verified canonical history and
//! appends an irreversible dispatch fence before activating `LAYOUT` last.

mod holds;
mod search;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::Path;
use std::sync::Arc;

use fss_core::json_input::{self, Value};
use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, LedgerAnchor, LedgerSnapshot, ObjectId,
    ObjectRevision, Plane, TimestampNs,
};
use fss_ledger::{
    DurableLedgerLimits, EpochLedgerConfig, EpochLedgerInspection, IncompleteTailPolicy,
    MerkleEpochLedger, inspect_epochs_readonly,
};
use fss_object::SpoolIo;
use fss_pack::{
    PACK_BOUNDARY_RECORD_LEN, PACK_FOOTER_ENTRY_LEN, PACK_FOOTER_PREFIX_LEN, PACK_FOOTER_TAIL_LEN,
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, PackBoundaryRecord,
    PackBoundaryState, PackConfig, PackId, PackLocation, PackObjectInput, PackObjectState,
    PackStore, ReadonlyCatalogSnapshot, decode_footer_tail, decode_record_header,
    decode_sealed_footer, verify_record_slice,
};
use fss_projection_store::{
    CanonicalBatchSource, MvccProjectionStore, PackStorePayloadResolver, ProjectionError,
    ProjectionStore,
};
use fss_search::dbsp_provenance::LIVE_SEARCH_SUBDIR;

use crate::deletion::{
    DeletionError, DeletionIndex, DeletionPublicationLimits, MAX_DELETION_RECORD_BYTES,
    ReferenceDeletionAuthority, ReferenceDeletionPayloadResolver,
};
use crate::deployment_status::verified_standing_journal;
use crate::doctor::QUICKSTART_PENDING_FILENAME;
use crate::migration::{
    DeploymentLayoutV2, MIGRATE_INCOMPLETE_FILENAME, MIGRATION_RECEIPT_FILENAME,
    MigrationEquivalenceReceipt, VerifiedMigrationBasis, VerifiedMigrationPayloadResolver,
};
use crate::{DeploymentLayout, DeploymentLimits, DurableEffectJournal, ReplayCx};

use super::agent::AgentRecoveryState;
use super::daemon::{DaemonHistory, ROOTS as DAEMON_ROOTS};
use super::io::{
    ReadIo, WriteTree, agent_present, checked_path, directory, open_file, regular, same_file,
};
use super::manifest::{
    BackupFile, BackupManifest, BackupProfile, BackupScopeSummary, RestoreFence, named_digest,
    valid_path, validate_deployment_limits,
};
use super::snapshot::{PAYLOAD_GUARD, SnapshotKind};
use super::{
    BackupAuthority, BackupError, BackupLimits, FAMILY_RESTORE_FENCE, RESTORE_FENCE_OBJECT_ID,
    RESTORE_INCOMPLETE_FILENAME, Result,
};

pub(super) const V2_REQUIRED_DIRECTORIES: &[&str] = &[
    "ledger",
    "ledger/epochs",
    "ledger/checkpoints",
    "objects",
    "objects/packs",
    "objects/index",
    "objects/roots",
    "effects",
    "projections",
    "projections/mvcc",
];

pub(super) const V2_BUNDLE_REQUIRED_DIRECTORIES: &[&str] = &[
    "ledger",
    "ledger/epochs",
    "objects",
    "objects/packs",
    "objects/roots",
    "effects",
];

const MAX_PACKS: usize = 65_536;
const MAX_SITE_JSON_BYTES: u64 = 1024 * 1024;
const MAX_MIGRATION_RECEIPT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(super) enum SourceLayout {
    V1,
    V2,
}

fn path_exists_raw(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Authenticate on-disk `LAYOUT` before taking any locks or creating/opening any storage owner.
pub(super) fn detect_source_layout(
    root: &Path,
    cx: &ReplayCx,
    gate: &dyn Fn() -> Result<()>,
) -> Result<SourceLayout> {
    gate()?;
    for marker in [
        RESTORE_INCOMPLETE_FILENAME,
        MIGRATE_INCOMPLETE_FILENAME,
        QUICKSTART_PENDING_FILENAME,
    ] {
        if path_exists_raw(&root.join(marker))? {
            return Err(BackupError::RecoveryRequired("incomplete_deployment"));
        }
    }
    let layout_path = root.join("LAYOUT");
    let meta = match fs::symlink_metadata(&layout_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(BackupError::Unsupported("missing_layout"));
        }
        Err(error) => return Err(error.into()),
    };
    regular(&meta)?;
    if meta.len() > 4096 {
        return Err(BackupError::Unsupported("layout_size"));
    }
    let mut file = open_file(&layout_path, cx)?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    io::Read::read_to_end(&mut file, &mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(BackupError::Changed);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| BackupError::Corrupt("layout_encoding"))?;
    if DeploymentLayout::parse_canonical_text(text).is_ok() {
        for v2_only in ["ledger/epochs", "objects/packs", "projections/mvcc"] {
            if path_exists_raw(&root.join(v2_only))? {
                return Err(BackupError::Unsupported("mixed_layout"));
            }
        }
        return Ok(SourceLayout::V1);
    }
    if DeploymentLayoutV2::parse_canonical_text(text).is_ok() {
        for v1_only in ["ledger/journal.fssj", "objects/spool"] {
            if path_exists_raw(&root.join(v1_only))? {
                return Err(BackupError::Unsupported("mixed_layout"));
            }
        }
        return Ok(SourceLayout::V2);
    }
    Err(BackupError::Unsupported("unknown_layout"))
}

fn lock_existing_file(path: &Path, require_empty: bool, cx: &ReplayCx) -> Result<File> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(BackupError::RecoveryRequired("missing_required_file"));
        }
        Err(error) => return Err(error.into()),
    };
    regular(&meta)?;
    let file = open_file(path, cx)?;
    if require_empty && file.metadata()?.len() != 0 {
        return Err(BackupError::Unsupported("lock_contents"));
    }
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(BackupError::Locked),
        Err(TryLockError::Error(error)) => return Err(error.into()),
    }
    if !same_file(&file.metadata()?, &fs::symlink_metadata(path)?) {
        return Err(BackupError::Changed);
    }
    Ok(file)
}

type V2SourceLocks = (Vec<File>, bool, Option<[File; 4]>);

/// The source can prove physical custody. Only the approved manifest can
/// supply the inert history of a bundle without those physical directories.
#[derive(Clone, Copy)]
pub(super) enum V2Input<'a> {
    Source {
        agent: bool,
        locks: Option<&'a [File; 4]>,
    },
    Bundle(&'a BackupManifest),
}

/// Exclusively lock all quiescent native v2 writer fences without mutating or creating files.
pub(super) fn v2_source_locks(
    root: &Path,
    cx: &ReplayCx,
    gate: &dyn Fn() -> Result<()>,
) -> Result<V2SourceLocks> {
    gate()?;
    let run_dir = root.join("run");
    match fs::symlink_metadata(&run_dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(meta) => {
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(BackupError::Unsupported("run_directory"));
            }
            if fs::read_dir(&run_dir)?.next().transpose()?.is_some() {
                return Err(BackupError::RecoveryRequired("daemon_runtime_active"));
            }
        }
    }
    let with_agent = agent_present(root, gate)?;
    let mut locks = Vec::new();
    for (relative, require_empty) in [
        ("LOCK", true),
        ("ledger/LOCK", true),
        ("effects/journal.fssj", false),
    ] {
        gate()?;
        locks.push(lock_existing_file(&root.join(relative), require_empty, cx)?);
    }
    let standing_path = root.join("effects/standing_alerts.fssj");
    if path_exists_raw(&standing_path)? {
        gate()?;
        locks.push(lock_existing_file(&standing_path, false, cx)?);
    }
    if with_agent {
        let agent_locks = if path_exists_raw(&root.join(super::HISTORY_LOCK))? {
            if path_exists_raw(&root.join("agent/sessions/LOCK"))? {
                return Err(BackupError::RecoveryRequired("mixed_session_owners"));
            }
            super::HISTORY_LOCKS
        } else {
            super::agent::LOCKS
        };
        for relative in agent_locks
            .iter()
            .copied()
            .chain(std::iter::once("agent/sessions/journal.fssj"))
        {
            gate()?;
            let require_empty = relative.ends_with("LOCK");
            locks.push(lock_existing_file(&root.join(relative), require_empty, cx)?);
        }
    }
    let mut daemon = Vec::new();
    for name in DAEMON_ROOTS {
        gate()?;
        let dir = root.join(name);
        if path_exists_raw(&dir)? {
            directory(&dir)?;
            daemon.push(lock_existing_file(&dir.join("LOCK"), true, cx)?);
        }
    }
    let daemon = if daemon.is_empty() {
        None
    } else {
        Some(
            daemon
                .try_into()
                .map_err(|_| BackupError::RecoveryRequired("incomplete_daemon_history"))?,
        )
    };
    if agent_present(root, gate)? != with_agent {
        return Err(BackupError::Changed);
    }
    Ok((locks, with_agent, daemon))
}

fn is_lower_hex(value: &str, exact_len: usize) -> bool {
    value.len() == exact_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict canonical whitelist for native v2 backup inventory entries.
pub(super) fn valid_v2_path(path: &str, with_agent: bool) -> Result<()> {
    if path.starts_with("agent/") {
        if !with_agent {
            return Err(BackupError::Unsupported("profile_file_role"));
        }
        return valid_path(path);
    }
    if matches!(
        path,
        "LAYOUT"
            | "site.json"
            | "migration_receipt.json"
            | "effects/journal.fssj"
            | "effects/standing_alerts.fssj"
            | "objects/roots/catalog.fssr"
            | "objects/roots/object-tombstones.fssr"
            | "objects/roots/catalog.snap"
            | "state/observer_budget.bin"
            | "state/observer_egress_audit.bin"
            | "state/observer_outcomes.bin"
    ) {
        return Ok(());
    }
    if let Some(name) = path
        .strip_prefix("ledger/epochs/")
        .and_then(|rest| rest.strip_suffix(".fssj"))
        && is_lower_hex(name, 16)
    {
        return Ok(());
    }
    if let Some(name) = path.strip_prefix("objects/packs/")
        && PackId::parse_file_name(name).is_some()
    {
        return Ok(());
    }
    if let Some(name) = path
        .strip_prefix("objects/tombstones/")
        .and_then(|rest| rest.strip_suffix(".tomb"))
        && let Some(hex) = name.strip_prefix("sha256-")
    {
        named_digest(hex)?;
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("forwarded-requests/")
        && let Some((shard, file)) = rest.split_once('/')
        && is_lower_hex(shard, 2)
        && let Some(after_prefix) = file.strip_prefix("sha256_")
        && let Some((hex, ext)) = after_prefix.split_once('.')
        && is_lower_hex(hex, 64)
        && (matches!(ext, "reserved" | "committed")
            || ext
                .strip_prefix("rejected.")
                .and_then(|n| n.parse::<u8>().ok())
                .is_some())
    {
        return Ok(());
    }
    Err(BackupError::Unsupported("file_role"))
}

struct V2Inventory {
    files: Vec<BackupFile>,
    search: Option<search::Source>,
    // Source-only commit evidence. A bundle has its own independently pinned
    // inventory and must never need a local writer's transient index directory.
    boundary: Option<PackBoundaryRecord>,
    with_agent: bool,
    migrated_history: bool,
    // A verified V1 migration can have ledger denials and an inspected,
    // empty local tombstone directory. Its presence is part of custody.
    tombstone_directory: bool,
    excluded_roots: BTreeSet<String>,
    rebuilt_derived_roots: BTreeSet<String>,
    key_recovery_requirements: BTreeSet<String>,
}

fn check_clean_excluded_dir(path: &Path, io: &ReadIo<'_>) -> Result<()> {
    let meta = SpoolIo::symlink_metadata(io, path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(BackupError::Unsupported("nonregular_file"));
    }
    checked_path(path)?;
    Ok(())
}

fn scan_v2_inventory(
    root: &Path,
    limits: BackupLimits,
    io: &ReadIo<'_>,
    kind: SnapshotKind,
    locked_daemon: bool,
) -> Result<V2Inventory> {
    directory(root)?;
    let with_agent = agent_present(root, &|| io.check())?;
    if let SnapshotKind::Source { agent } = kind
        && with_agent != agent
    {
        return Err(BackupError::Changed);
    }

    let mut excluded_roots = BTreeSet::new();
    let mut rebuilt_derived_roots = BTreeSet::new();
    let mut key_recovery_requirements = BTreeSet::new();
    let mut files = Vec::new();
    let mut total = 0_u64;
    let mut seen_locks = BTreeSet::new();
    let mut daemon_roots = BTreeSet::new();
    let mut search = None;
    let mut guard_seen = false;

    let mut dirs_to_scan: Vec<String> = vec![String::new()];
    let required_dirs: &[&str] = match kind {
        SnapshotKind::Source { .. } => V2_REQUIRED_DIRECTORIES,
        SnapshotKind::BundlePayload => V2_BUNDLE_REQUIRED_DIRECTORIES,
    };
    for &rel in required_dirs {
        let dir_path = root.join(rel);
        directory(&dir_path).map_err(|_| BackupError::RecoveryRequired("missing_directory"))?;
        if matches!(
            rel,
            "projections/mvcc" | "objects/index" | "ledger/checkpoints"
        ) {
            excluded_roots.insert(rel.to_owned());
            rebuilt_derived_roots.insert(rel.to_owned());
            continue;
        }
        dirs_to_scan.push(rel.to_owned());
    }
    if with_agent {
        for &rel in super::agent::DIRECTORIES {
            directory(&root.join(rel))
                .map_err(|_| BackupError::RecoveryRequired("missing_directory"))?;
            dirs_to_scan.push(rel.to_owned());
        }
    }

    let mut idx = 0_usize;
    while idx < dirs_to_scan.len() {
        let relative = dirs_to_scan[idx].clone();
        idx += 1;
        let path = if relative.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&relative)
        };
        let mut listing = SpoolIo::read_dir(io, &path)?;
        let mut entries = 0_usize;
        while let Some(entry) = SpoolIo::next_dir_entry(io, &mut listing) {
            io.check()?;
            entries = entries
                .checked_add(1)
                .ok_or(BackupError::Limit("directory_entries"))?;
            if entries > limits.max_files.saturating_add(32) {
                return Err(BackupError::Limit("directory_entries"));
            }
            let entry = entry?;
            let raw_name = entry
                .file_name()
                .into_string()
                .map_err(|_| BackupError::Unsupported("filename_encoding"))?;
            let name = if relative.is_empty() {
                raw_name
            } else {
                format!("{relative}/{raw_name}")
            };
            let metadata = SpoolIo::symlink_metadata(io, &entry.path())?;
            if metadata.is_dir() {
                if name == LIVE_SEARCH_SUBDIR && matches!(kind, SnapshotKind::Source { .. }) {
                    search = Some(search::Source::read(&entry.path(), limits, io)?);
                    excluded_roots.insert(name.clone());
                    rebuilt_derived_roots.insert(name);
                    continue;
                }
                if DAEMON_ROOTS.contains(&name.as_str()) {
                    if !locked_daemon || !matches!(kind, SnapshotKind::Source { .. }) {
                        return Err(BackupError::Unsupported("unexpected_daemon_history"));
                    }
                    // Read by the physical journal owner in both passes.
                    // No spool or lock is copied into a bundle or destination.
                    daemon_roots.insert(name);
                    continue;
                }
                if V2_REQUIRED_DIRECTORIES.contains(&name.as_str())
                    || (with_agent && super::agent::DIRECTORIES.contains(&name.as_str()))
                {
                    if matches!(
                        name.as_str(),
                        "projections/mvcc" | "objects/index" | "ledger/checkpoints"
                    ) {
                        check_clean_excluded_dir(&entry.path(), io)?;
                        excluded_roots.insert(name.clone());
                        rebuilt_derived_roots.insert(name);
                    }
                    continue;
                }
                if name == "vault" && matches!(kind, SnapshotKind::Source { .. }) {
                    check_clean_excluded_dir(&entry.path(), io)?;
                    excluded_roots.insert("vault".to_owned());
                    key_recovery_requirements.insert(
                        "local_vault_excluded:reprovision_secret_store_separately".to_owned(),
                    );
                    continue;
                }
                if name == "run" && matches!(kind, SnapshotKind::Source { .. }) {
                    check_clean_excluded_dir(&entry.path(), io)?;
                    let mut run_iter = SpoolIo::read_dir(io, &entry.path())?;
                    if SpoolIo::next_dir_entry(io, &mut run_iter).is_some() {
                        return Err(BackupError::RecoveryRequired("daemon_runtime_active"));
                    }
                    excluded_roots.insert("run".to_owned());
                    continue;
                }
                if name == "agent" && !with_agent {
                    let mut agent_iter = SpoolIo::read_dir(io, &entry.path())?;
                    if SpoolIo::next_dir_entry(io, &mut agent_iter).is_none() {
                        continue;
                    }
                    return Err(BackupError::Changed);
                }
                if matches!(
                    name.as_str(),
                    "objects/tombstones" | "state" | "forwarded-requests"
                ) {
                    if !dirs_to_scan.contains(&name) {
                        dirs_to_scan.push(name);
                    }
                    continue;
                }
                if let Some(shard) = name.strip_prefix("forwarded-requests/")
                    && is_lower_hex(shard, 2)
                {
                    if !dirs_to_scan.contains(&name) {
                        dirs_to_scan.push(name);
                    }
                    continue;
                }
                return Err(BackupError::Unsupported("populated_subtree"));
            }

            regular(&metadata)?;
            if matches!(name.as_str(), "LOCK" | "ledger/LOCK")
                || (with_agent
                    && (super::agent::LOCKS.contains(&name.as_str())
                        || name == super::HISTORY_LOCK))
            {
                if !matches!(kind, SnapshotKind::Source { .. }) || metadata.len() != 0 {
                    return Err(BackupError::Unsupported("lock_record"));
                }
                seen_locks.insert(name);
                continue;
            }
            if name == RESTORE_INCOMPLETE_FILENAME {
                if matches!(kind, SnapshotKind::Source { .. }) {
                    return Err(BackupError::RecoveryRequired("incomplete_restore"));
                }
                if io.read_exact(&entry.path(), PAYLOAD_GUARD.len() as u64)? != PAYLOAD_GUARD {
                    return Err(BackupError::Corrupt("inert_payload_guard"));
                }
                guard_seen = true;
                continue;
            }
            if name == MIGRATE_INCOMPLETE_FILENAME || name == QUICKSTART_PENDING_FILENAME {
                return Err(BackupError::RecoveryRequired("incomplete_deployment"));
            }
            if name == "state/observer_outcomes.staging.bin"
                || name.starts_with("agent/publications/spool/staging/")
                || name.ends_with(".tmp")
                || name.ends_with(".staging")
            {
                return Err(BackupError::RecoveryRequired("staging_not_empty"));
            }
            valid_v2_path(&name, with_agent)?;
            if files.len() >= limits.max_files {
                return Err(BackupError::Limit("inventory_files"));
            }
            if metadata.len() > limits.max_file_bytes {
                return Err(BackupError::Limit("file_bytes"));
            }
            total = total
                .checked_add(metadata.len())
                .ok_or(BackupError::Limit("inventory_bytes"))?;
            if total > limits.max_total_bytes {
                return Err(BackupError::Limit("inventory_bytes"));
            }
            let digest = io.digest_listed(&entry.path(), &metadata)?;
            if name.starts_with("agent/publications/spool/verified/") && metadata.len() != 0 {
                return Err(BackupError::Corrupt("verification_marker"));
            }
            files.push(BackupFile {
                path: name,
                bytes: metadata.len(),
                digest,
            });
        }
    }

    let migrated_history = seen_locks.contains(super::HISTORY_LOCK);
    if matches!(kind, SnapshotKind::Source { .. }) {
        let expected_locks = 2 + if with_agent {
            super::agent::LOCKS.len()
        } else {
            0
        };
        let owners = if migrated_history {
            super::HISTORY_LOCKS
        } else {
            super::agent::LOCKS
        };
        if seen_locks.len() != expected_locks
            || !seen_locks.contains("LOCK")
            || !seen_locks.contains("ledger/LOCK")
            || (with_agent && owners.iter().any(|path| !seen_locks.contains(*path)))
        {
            return Err(BackupError::RecoveryRequired("missing_lock"));
        }
        // Always declare derived and secret exclusions even if vault/ hasn't been created yet.
        excluded_roots.insert("vault".to_owned());
        excluded_roots.insert("projections/mvcc".to_owned());
        excluded_roots.insert("objects/index".to_owned());
        excluded_roots.insert("ledger/checkpoints".to_owned());
        rebuilt_derived_roots.insert("objects/index".to_owned());
        rebuilt_derived_roots.insert("projections/mvcc".to_owned());
        rebuilt_derived_roots.insert("ledger/checkpoints".to_owned());
    } else if !guard_seen {
        return Err(BackupError::Corrupt("missing_inert_payload_guard"));
    }

    if locked_daemon && daemon_roots.len() != DAEMON_ROOTS.len() {
        return Err(BackupError::Changed);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    for required in [
        "LAYOUT",
        "effects/journal.fssj",
        "ledger/epochs/0000000000000000.fssj",
        "objects/roots/catalog.fssr",
        "objects/roots/object-tombstones.fssr",
    ] {
        if !files.iter().any(|f| f.path == required) {
            return Err(BackupError::RecoveryRequired("required_file"));
        }
    }
    let boundary = if matches!(kind, SnapshotKind::Source { .. }) {
        let path = PackBoundaryRecord::file_path(&root.join("objects/index"));
        io.check()?;
        match SpoolIo::symlink_metadata(io, &path) {
            Ok(_) => {
                let bytes = io.read_exact(&path, PACK_BOUNDARY_RECORD_LEN as u64)?;
                Some(
                    PackBoundaryRecord::decode(&bytes)
                        .map_err(|_| BackupError::Corrupt("pack_boundary"))?,
                )
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                io.check()?;
                return Err(error.into());
            }
        }
    } else {
        None
    };
    io.check()?;
    Ok(V2Inventory {
        files,
        search,
        boundary,
        with_agent,
        migrated_history,
        tombstone_directory: dirs_to_scan.iter().any(|name| name == "objects/tombstones"),
        excluded_roots,
        rebuilt_derived_roots,
        key_recovery_requirements,
    })
}

fn collect_site_json_scope(
    value: &Value,
    expected_site: &str,
    external_dependencies: &mut BTreeSet<String>,
    key_recovery_requirements: &mut BTreeSet<String>,
) -> Result<()> {
    let obj = value
        .object()
        .ok_or(BackupError::Corrupt("site_manifest_json"))?;
    let site_id = obj
        .get("site_id")
        .and_then(Value::text)
        .ok_or(BackupError::Corrupt("site_manifest_site_id"))?;
    if site_id != expected_site {
        return Err(BackupError::Corrupt("site_manifest_lineage_mismatch"));
    }
    fn walk_scope(
        node: &Value,
        depth: usize,
        external_dependencies: &mut BTreeSet<String>,
        key_recovery_requirements: &mut BTreeSet<String>,
    ) {
        if depth > 16 {
            return;
        }
        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    if let Some(text) = v.text() {
                        if text.is_empty() || text.len() > 200 {
                            continue;
                        }
                        if matches!(
                            k.as_str(),
                            "secret_id"
                                | "webhook_secret_id"
                                | "api_key_secret_id"
                                | "credential_secret_id"
                                | "archive_secret_id"
                                | "kek_id"
                                | "key_ref"
                        ) {
                            key_recovery_requirements.insert(format!("secret_ref:{text}"));
                        } else if matches!(
                            k.as_str(),
                            "webhook_url"
                                | "endpoint_url"
                                | "archive_endpoint"
                                | "observer_endpoint"
                        ) {
                            let scheme_host = text
                                .split("://")
                                .nth(1)
                                .and_then(|rest| rest.split('/').next())
                                .unwrap_or("configured");
                            external_dependencies.insert(format!("{k}:{scheme_host}"));
                        } else if (k == "rtsp_url" || k == "url")
                            && let Some(rest) = text.split("://").nth(1)
                        {
                            let host_only = rest
                                .rsplit('@')
                                .next()
                                .and_then(|h| h.split('/').next())
                                .unwrap_or("configured");
                            external_dependencies.insert(format!("endpoint:{host_only}"));
                        }
                    } else {
                        walk_scope(
                            v,
                            depth + 1,
                            external_dependencies,
                            key_recovery_requirements,
                        );
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk_scope(
                        item,
                        depth + 1,
                        external_dependencies,
                        key_recovery_requirements,
                    );
                }
            }
            _ => {}
        }
    }
    walk_scope(value, 0, external_dependencies, key_recovery_requirements);
    Ok(())
}

struct OfflinePackInventory {
    locations: BTreeMap<ContentDigest, PackLocation>,
    pack_bytes: BTreeMap<PackId, Vec<u8>>,
}

impl OfflinePackInventory {
    fn verify_all(
        root: &Path,
        inventory: &V2Inventory,
        limits: BackupLimits,
        io: &ReadIo<'_>,
    ) -> Result<Self> {
        let mut pack_ids: Vec<(PackId, &BackupFile)> = Vec::new();
        for file in &inventory.files {
            if let Some(name) = file.path.strip_prefix("objects/packs/") {
                let id = PackId::parse_file_name(name)
                    .ok_or(BackupError::Unsupported("pack_filename"))?;
                if pack_ids.len() >= MAX_PACKS {
                    return Err(BackupError::Limit("pack_count"));
                }
                pack_ids.push((id, file));
            }
        }
        pack_ids.sort_by_key(|(id, _)| *id);
        let last_id = pack_ids.last().map(|(id, _)| *id);
        let inputs = pack_ids.into_iter().map(|(id, file_entry)| {
            io.check()?;
            let raw = io.read_exact(
                &root.join(&file_entry.path),
                limits.max_file_bytes.min(file_entry.bytes),
            )?;
            if raw.len() as u64 != file_entry.bytes
                || ContentDigest::sha256(&raw) != file_entry.digest
            {
                return Err(BackupError::Changed);
            }
            Ok((id, raw))
        });
        Self::verify_packs(inputs, last_id, inventory.boundary, &|| io.check())
    }

    // A source boundary must prove the committed end including any footer.
    // Inert bundle payloads authenticate the exact files against the manifest.
    fn verify_packs(
        inputs: impl Iterator<Item = Result<(PackId, Vec<u8>)>>,
        last_id: Option<PackId>,
        boundary: Option<PackBoundaryRecord>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        if let Some(proof) = boundary
            && (Some(proof.pack_id) != last_id || proof.state == PackBoundaryState::IntentInFlight)
        {
            return Err(BackupError::RecoveryRequired("pack_boundary"));
        }
        let mut locations: BTreeMap<ContentDigest, PackLocation> = BTreeMap::new();
        let mut pack_bytes: BTreeMap<PackId, Vec<u8>> = BTreeMap::new();
        for input in inputs {
            let (id, raw) = input?;
            let len = raw.len() as u64;
            let mut sealed = false;
            let mut entries = 0_u64;
            if len >= PACK_FOOTER_TAIL_LEN as u64 {
                let tail_start = (len - PACK_FOOTER_TAIL_LEN as u64) as usize;
                let mut tail = [0_u8; PACK_FOOTER_TAIL_LEN];
                tail.copy_from_slice(&raw[tail_start..]);
                if let Some(footer_tail) = decode_footer_tail(&tail) {
                    let footer_offset = usize::try_from(footer_tail.footer_offset)
                        .map_err(|_| BackupError::Corrupt("pack_footer"))?;
                    let fixed = PACK_FOOTER_PREFIX_LEN + PACK_FOOTER_TAIL_LEN;
                    let footer_slice = raw
                        .get(footer_offset..)
                        .ok_or(BackupError::Corrupt("pack_footer"))?;
                    let table_len = footer_slice
                        .len()
                        .checked_sub(fixed)
                        .ok_or(BackupError::Corrupt("pack_footer"))?;
                    if !table_len.is_multiple_of(PACK_FOOTER_ENTRY_LEN) {
                        return Err(BackupError::Corrupt("pack_footer"));
                    }
                    let footer = decode_sealed_footer(id, footer_tail.footer_offset, footer_slice)
                        .map_err(|_| BackupError::Corrupt("pack_footer"))?;
                    let mut covered_end = 0_u64;
                    for entry in &footer.entries {
                        check()?;
                        entries += 1;
                        let loc = entry.to_sealed_location(id);
                        let rec_len = loc
                            .record_len()
                            .map_err(|_| BackupError::Corrupt("pack_record"))?;
                        let start = usize::try_from(loc.offset)
                            .map_err(|_| BackupError::Corrupt("pack_record"))?;
                        let end = loc
                            .offset
                            .checked_add(rec_len)
                            .ok_or(BackupError::Corrupt("pack_record"))?;
                        if end > footer_tail.footer_offset {
                            return Err(BackupError::Corrupt("pack_truncated"));
                        }
                        let end_usize = usize::try_from(end)
                            .map_err(|_| BackupError::Corrupt("pack_record"))?;
                        verify_record_slice(
                            id,
                            loc.offset,
                            &raw[start..end_usize],
                            Some(entry.digest()),
                        )
                        .map_err(|_| BackupError::Corrupt("pack_record_digest"))?;
                        covered_end = covered_end.max(end);
                        if let Some(prev) = locations.insert(entry.digest(), loc)
                            && (prev.object_kind, prev.flags, prev.len)
                                != (loc.object_kind, loc.flags, loc.len)
                        {
                            return Err(BackupError::Corrupt("pack_duplicate_conflict"));
                        }
                    }
                    if covered_end > footer_tail.footer_offset {
                        return Err(BackupError::Corrupt("pack_truncated"));
                    }
                    sealed = true;
                }
            }
            if !sealed {
                if Some(id) != last_id {
                    return Err(BackupError::Corrupt("unsealed_non_final_pack"));
                }
                let mut offset = 0_u64;
                while offset < len {
                    check()?;
                    entries += 1;
                    let start =
                        usize::try_from(offset).map_err(|_| BackupError::Corrupt("pack_record"))?;
                    let hdr_end = start
                        .checked_add(PACK_RECORD_HEADER_LEN)
                        .ok_or(BackupError::Corrupt("pack_truncated"))?;
                    let hdr_slice = raw
                        .get(start..hdr_end)
                        .ok_or(BackupError::Corrupt("pack_truncated"))?;
                    let mut hdr_arr = [0_u8; PACK_RECORD_HEADER_LEN];
                    hdr_arr.copy_from_slice(hdr_slice);
                    let header = decode_record_header(id, offset, &hdr_arr)
                        .map_err(|_| BackupError::Corrupt("pack_record_header"))?;
                    let loc = PackLocation {
                        pack_id: id,
                        offset,
                        len: header.payload_len,
                        object_kind: header.object_kind,
                        flags: header.flags,
                        state: PackObjectState::Active,
                    };
                    let rec_len = loc
                        .record_len()
                        .map_err(|_| BackupError::Corrupt("pack_record"))?;
                    let end = offset
                        .checked_add(rec_len)
                        .ok_or(BackupError::Corrupt("pack_truncated"))?;
                    if end > len {
                        return Err(BackupError::Corrupt("pack_truncated"));
                    }
                    let end_usize =
                        usize::try_from(end).map_err(|_| BackupError::Corrupt("pack_record"))?;
                    verify_record_slice(id, offset, &raw[start..end_usize], Some(header.digest()))
                        .map_err(|_| BackupError::Corrupt("pack_record_digest"))?;
                    if let Some(prev) = locations.insert(header.digest(), loc)
                        && (prev.object_kind, prev.flags, prev.len)
                            != (loc.object_kind, loc.flags, loc.len)
                    {
                        return Err(BackupError::Corrupt("pack_duplicate_conflict"));
                    }
                    offset = end;
                }
            }
            if let Some(proof) = boundary.filter(|b| b.pack_id == id)
                && (proof.committed_offset != len
                    || proof.committed_entry_count != entries
                    || (proof.state == PackBoundaryState::Sealed) != sealed
                    || ContentDigest::sha256(&raw).bytes() != proof.committed_prefix_sha256)
            {
                return Err(BackupError::Corrupt("pack_boundary"));
            }
            pack_bytes.insert(id, raw);
        }
        Ok(Self {
            locations,
            pack_bytes,
        })
    }

    fn read_verified_object(
        &self,
        digest: ContentDigest,
        max_bytes: usize,
        catalog: &ReadonlyCatalogSnapshot,
        require_metadata_or_migrated: Option<&VerifiedMigrationBasis>,
    ) -> std::result::Result<Vec<u8>, BackupError> {
        if catalog.deletion_reason(digest).is_some() {
            return Err(BackupError::Corrupt("deleted_metadata_referenced"));
        }
        let loc = self
            .locations
            .get(&digest)
            .copied()
            .ok_or(BackupError::Corrupt("missing_pack_object"))?;
        if loc.len > max_bytes as u64 {
            return Err(BackupError::Limit("metadata_object_bytes"));
        }
        if let Some(migration) = require_metadata_or_migrated
            && loc.object_kind != PACK_KIND_METADATA
            && !(loc.object_kind == PACK_KIND_RAW_PAYLOAD && migration.admits_metadata(digest))
        {
            return Err(BackupError::Corrupt("metadata_kind_mismatch"));
        }
        let raw = self
            .pack_bytes
            .get(&loc.pack_id)
            .ok_or(BackupError::Corrupt("missing_pack"))?;
        let start = usize::try_from(loc.offset).map_err(|_| BackupError::Corrupt("pack_record"))?;
        let rec_len = loc
            .record_len()
            .map_err(|_| BackupError::Corrupt("pack_record"))?;
        let end = start
            .checked_add(usize::try_from(rec_len).map_err(|_| BackupError::Corrupt("pack_record"))?)
            .ok_or(BackupError::Corrupt("pack_record"))?;
        let slice = raw
            .get(start..end)
            .ok_or(BackupError::Corrupt("pack_truncated"))?;
        let (_, payload) = verify_record_slice(loc.pack_id, loc.offset, slice, Some(digest))
            .map_err(|_| BackupError::Corrupt("pack_record_digest"))?;
        Ok(payload.to_vec())
    }
}

/// Admit each input against a shared allowance before allocation. Session
/// admission pins the pack and epoch locks. Doctor makes only an advisory
/// observation and must never acquire either lock or open a writer.
struct FenceObservation<'a> {
    budget: &'a crate::agent_orient::MetadataReadBudget,
    cancelled: &'a dyn Fn() -> bool,
}

impl FenceObservation<'_> {
    fn check(&self) -> Result<()> {
        if self.budget.observe_cancellation((self.cancelled)()) {
            return Err(BackupError::Cancelled);
        }
        self.budget.ensure_valid()?;
        Ok(())
    }

    fn read(&self, path: &Path, maximum: u64) -> Result<Vec<u8>> {
        use std::io::Read;
        self.check()?;
        checked_path(path)?;
        let admitted = fs::symlink_metadata(path)?;
        regular(&admitted)?;
        if admitted.len() > maximum {
            return Err(BackupError::Limit("fence_input"));
        }
        let length =
            usize::try_from(admitted.len()).map_err(|_| BackupError::Limit("fence_input"))?;
        self.budget.reserve_read(length)?;
        let mut file = crate::ingest::file_adapter::existing_read_options().open(path)?;
        if !same_file(&admitted, &file.metadata()?) {
            return Err(BackupError::Changed);
        }
        let mut bytes = vec![0; length];
        for chunk in bytes.chunks_mut(64 * 1024) {
            self.check()?;
            file.read_exact(chunk)?;
        }
        self.check()?;
        if !same_file(&admitted, &file.metadata()?)
            || !same_file(&admitted, &fs::symlink_metadata(path)?)
        {
            return Err(BackupError::Changed);
        }
        Ok(bytes)
    }
}

// Both readers retain their own cancellation, authority and byte accounting.
// The source proof is identical once the catalog and pack bytes are pinned.
struct RestoreReader<'a> {
    root: &'a Path,
    read: &'a dyn Fn(&Path, u64) -> Result<Vec<u8>>,
    check: &'a dyn Fn() -> Result<()>,
}

impl RestoreReader<'_> {
    fn migration(
        &self,
        history: &fss_ledger::EpochLedgerInspection,
        manifest: &BackupManifest,
    ) -> Result<Option<VerifiedMigrationBasis>> {
        (self.check)()?;
        let path = self.root.join(MIGRATION_RECEIPT_FILENAME);
        let Some(expected) = manifest
            .files()
            .iter()
            .find(|file| file.relative_path() == MIGRATION_RECEIPT_FILENAME)
        else {
            if path_exists_raw(&path)? {
                return Err(BackupError::Corrupt("unlisted_migration"));
            }
            return Ok(None);
        };
        let bytes = (self.read)(&path, MAX_MIGRATION_RECEIPT_BYTES as u64)?;
        if bytes.len() as u64 != expected.byte_len()
            || ContentDigest::sha256(&bytes) != expected.digest()
        {
            return Err(BackupError::Corrupt("migration_receipt_changed"));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| BackupError::Corrupt("migration_receipt_encoding"))?;
        let receipt =
            MigrationEquivalenceReceipt::from_canonical_json(text, MAX_MIGRATION_RECEIPT_BYTES)
                .map_err(|_| BackupError::Corrupt("migration_receipt"))?;
        if receipt.site_lineage != manifest.site()
            || receipt.dest_v2_anchor.commit_sequence > manifest.source_anchor().commit_sequence
        {
            return Err(BackupError::Corrupt("migration_receipt_basis"));
        }
        if receipt.tombstones_migrated != 0
            && (!manifest
                .scope()
                .supported_roots
                .iter()
                .any(|name| name == "objects/tombstones")
                || !fs::symlink_metadata(self.root.join("objects/tombstones"))
                    .is_ok_and(|meta| meta.is_dir()))
        {
            return Err(BackupError::RecoveryRequired("migration_tombstones"));
        }
        let basis = VerifiedMigrationBasis::verify_batches(
            &history.genesis_anchor,
            &history.batches,
            &receipt,
            &|| (self.check)().is_err(),
        );
        (self.check)()?;
        basis
            .map(Some)
            .map_err(|_| BackupError::Corrupt("migration_basis"))
    }
}

impl FenceObservation<'_> {
    fn inventory(&self, root: &Path, limit: u64) -> Result<OfflinePackInventory> {
        let proof = self.read(
            &root.join("objects/index/pack-boundary.fssb"),
            PACK_BOUNDARY_RECORD_LEN as u64,
        )?;
        let boundary = PackBoundaryRecord::decode(&proof)
            .map_err(|_| BackupError::Corrupt("pack_boundary"))?;
        let packs = directory(&root.join("objects/packs"))?;
        let mut ids = BTreeSet::new();
        for item in fs::read_dir(&packs)? {
            self.check()?;
            self.budget.reserve_read(0)?;
            let name = item?.file_name();
            let id = name
                .to_str()
                .filter(|s| s.is_ascii())
                .and_then(PackId::parse_file_name)
                .ok_or(BackupError::Corrupt("pack_filename"))?;
            if ids.len() >= MAX_PACKS || !ids.insert(id) {
                return Err(BackupError::Limit("pack_count"));
            }
        }
        let last = ids.last().copied();
        let inputs = ids.into_iter().map(|id| {
            let bytes = self.read(&packs.join(id.file_name()), limit)?;
            Ok((id, bytes))
        });
        OfflinePackInventory::verify_packs(inputs, last, Some(boundary), &|| {
            self.check()?;
            self.budget.reserve_read(0)?;
            Ok(())
        })
    }
}

struct RestorePoint<'a> {
    anchor: &'a LedgerAnchor,
    prior_root: ContentDigest,
    witness: ContentDigest,
    payload: ContentDigest,
}

fn restore_point(
    history: &fss_ledger::EpochLedgerInspection,
    position: usize,
) -> Result<RestorePoint<'_>> {
    let batch = history.batches.get(position).ok_or(BackupError::Changed)?;
    let [delta] = batch.deltas.as_slice() else {
        return Err(BackupError::Corrupt("restore_fence_batch"));
    };
    let witness = delta
        .witness_digest
        .ok_or(BackupError::Corrupt("restore_manifest"))?;
    if delta.object_id != ObjectId::parse(RESTORE_FENCE_OBJECT_ID)?
        || delta.family != FAMILY_RESTORE_FENCE
        || delta.plane != Plane::Authority
        || delta.operation_id.is_some()
        || delta.validity != CaptureInterval::new(TimestampNs(0), TimestampNs(0))?
        || delta.delta_id != format!("delta:deployment-restore:{witness}")
        || batch.batch_id != BatchId::parse(format!("batch:deployment-restore:{witness}"))?
        || batch.children.len() != 2
        || !batch.children.contains(&witness)
        || !batch.children.contains(&delta.payload_digest)
    {
        return Err(BackupError::Corrupt("restore_fence_batch"));
    }
    let prior_root = if position == 0 {
        fss_ledger::genesis_history_root_v2(&history.genesis_anchor)
            .map_err(|_| BackupError::Corrupt("restore_genesis"))?
    } else {
        history
            .positions
            .get(position - 1)
            .ok_or(BackupError::Changed)?
            .record_root
    };
    Ok(RestorePoint {
        anchor: &batch.basis_anchor,
        prior_root,
        witness,
        payload: delta.payload_digest,
    })
}

/// Verify the last restoration at its own historical position. Neither the
/// derived FSSI nor a loose object can establish native authority. This read
/// alone grants no authority. A session caller must additionally hold and
/// revalidate both storage owners.
pub(crate) fn verify_restore_fence(
    root: &Path,
    layout: &DeploymentLayoutV2,
    history: &fss_ledger::EpochLedgerInspection,
    position: usize,
    budget: &crate::agent_orient::MetadataReadBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<RestoreFence> {
    let reader = FenceObservation { budget, cancelled };
    reader.check()?;
    let limits = BackupLimits::default();
    let point = restore_point(history, position)?;
    let roots = directory(&root.join("objects/roots"))?;
    let load = |name: &str| reader.read(&roots.join(name), limits.max_file_bytes);
    let snapshot = path_exists_raw(&roots.join("catalog.snap"))?
        .then(|| load("catalog.snap"))
        .transpose()?;
    let catalog = ReadonlyCatalogSnapshot::decode(
        snapshot.as_deref(),
        &load("catalog.fssr")?,
        &load("object-tombstones.fssr")?,
    )
    .map_err(|_| BackupError::Corrupt("object_catalog"))?;
    let packs = reader.inventory(root, limits.max_file_bytes)?;
    let inputs = RestoreReader {
        root,
        read: &|path, size| reader.read(path, size),
        check: &|| reader.check(),
    };
    verify_packed_restore(&inputs, layout, history, point, limits, &packs, &catalog)
        .map(|proof| proof.fence)
}

struct VerifiedRestore {
    fence: RestoreFence,
    deletion: DeletionIndex,
    daemon: Option<DaemonHistory>,
    migration: Option<VerifiedMigrationBasis>,
}

fn verify_packed_restore(
    reader: &RestoreReader<'_>,
    layout: &DeploymentLayoutV2,
    history: &fss_ledger::EpochLedgerInspection,
    point: RestorePoint<'_>,
    limits: BackupLimits,
    packs: &OfflinePackInventory,
    catalog: &ReadonlyCatalogSnapshot,
) -> Result<VerifiedRestore> {
    let metadata = |digest, maximum| {
        (reader.check)()?;
        if !packs
            .locations
            .get(&digest)
            .is_some_and(|loc| loc.object_kind == PACK_KIND_METADATA && loc.flags == 0)
        {
            return Err(BackupError::Corrupt("restore_metadata"));
        }
        packs.read_verified_object(digest, maximum, catalog, None)
    };
    let fence = RestoreFence::from_bytes(&metadata(point.payload, 4096)?, point.payload)?;
    let manifest = BackupManifest::from_bytes(
        &metadata(point.witness, limits.max_manifest_bytes)?,
        point.witness,
        limits,
    )?;
    if !manifest.is_v2()
        || manifest.site() != layout.site_lineage
        || manifest.deployment_limits().canonical_digest()? != layout.limits_digest
        || manifest.source_anchor() != point.anchor
        || manifest.ledger_root() != point.prior_root
        || RestoreFence::new(&manifest) != fence
    {
        return Err(BackupError::Corrupt("restore_fence_basis"));
    }
    let migration = reader.migration(history, &manifest)?;
    let maximum =
        MAX_DELETION_RECORD_BYTES.min(manifest.deployment_limits().spool_object_max_bytes as usize);
    let read = |digest| {
        (reader.check)()?;
        if let Some(basis) = &migration {
            packs.read_verified_object(digest, maximum, catalog, Some(basis))
        } else {
            metadata(digest, maximum)
        }
    };
    let deletion = match &migration {
        Some(basis) => DeletionIndex::from_native_batches_with_migration(
            &history.batches,
            basis,
            read,
            reader.check,
        )?,
        None => DeletionIndex::from_native_batches(&history.batches, read)?,
    };
    let deleted = deletion.deleted_objects();
    if deletion.entries().iter().any(|entry| !entry.is_complete())
        || deleted.contains(&point.witness)
        || deleted.contains(&point.payload)
    {
        return Err(BackupError::RecoveryRequired("restore_deletion"));
    }
    (reader.check)()?;
    Ok(VerifiedRestore {
        fence,
        deletion,
        daemon: manifest.daemon,
        migration,
    })
}

fn build_snapshot(
    anchor: LedgerAnchor,
    batches: &[fss_core::EvidenceDeltaBatch],
) -> LedgerSnapshot {
    let mut objects = BTreeMap::new();
    for batch in batches {
        for delta in &batch.deltas {
            objects.insert(delta.object_id.clone(), ObjectRevision::from(delta));
        }
    }
    LedgerSnapshot { anchor, objects }
}

struct NativeReplay<'a> {
    ledger: &'a EpochLedgerInspection,
    packs: &'a OfflinePackInventory,
    catalog: &'a ReadonlyCatalogSnapshot,
    deleted: &'a BTreeSet<ContentDigest>,
    limits: BackupLimits,
}

impl NativeReplay<'_> {
    fn metadata(
        &self,
        digest: ContentDigest,
        bound: usize,
        remaining: &mut usize,
        io: &ReadIo<'_>,
    ) -> Result<Vec<u8>> {
        io.check()?;
        if self
            .packs
            .locations
            .get(&digest)
            .is_none_or(|l| l.object_kind != PACK_KIND_METADATA)
        {
            return Err(BackupError::Corrupt("native_metadata_kind"));
        }
        let raw =
            self.packs
                .read_verified_object(digest, bound.min(*remaining), self.catalog, None)?;
        *remaining -= raw.len();
        Ok(raw)
    }

    fn event_body(
        summary: &fss_projection_store::EventRevisionPayload,
        bytes: &[u8],
    ) -> Result<fss_core::EventHypothesis> {
        let event = fss_core::EventHypothesis::from_revision_bytes(bytes)
            .map_err(|_| BackupError::Corrupt("event_body"))?;
        if event.event_id != summary.event_id
            || event.revision != summary.revision
            || event.state != summary.state
            || event.kind != summary.kind
            || event.interval != summary.interval
            || event.zone_ids != summary.zones
            || event.supersedes != summary.supersedes
            || summary.corroborated != (event.state == fss_core::EventState::Corroborated)
        {
            return Err(BackupError::Corrupt("event_binding"));
        }
        Ok(event)
    }
}

pub(super) struct VerifiedSnapshot {
    pub(super) manifest: BackupManifest,
    pub(super) agent: Option<AgentRecoveryState>,
    pub(super) search: Option<search::Rebuilt>,
}

/// Complete, read-only verification and canonical manifest construction for a native v2 root.
pub(super) fn v2_snapshot_with_agent(
    root: &Path,
    deployment_limits: DeploymentLimits,
    limits: BackupLimits,
    io: &ReadIo<'_>,
    input: V2Input<'_>,
    authority: &dyn BackupAuthority,
) -> Result<VerifiedSnapshot> {
    limits.validate()?;
    validate_deployment_limits(&deployment_limits, limits)?;
    let (kind, locks) = match input {
        V2Input::Source { agent, locks } => (SnapshotKind::Source { agent }, locks),
        V2Input::Bundle(_) => (SnapshotKind::BundlePayload, None),
    };
    let first = scan_v2_inventory(root, limits, io, kind, locks.is_some())?;

    let layout_bytes = io.read_exact(&root.join("LAYOUT"), 4096)?;
    let layout = DeploymentLayoutV2::parse_canonical_text(
        std::str::from_utf8(&layout_bytes).map_err(|_| BackupError::Corrupt("layout_encoding"))?,
    )
    .map_err(|_| BackupError::Unsupported("layout_version"))?;
    if layout.limits_digest != deployment_limits.canonical_digest()? {
        return Err(BackupError::Unsupported("deployment_limits_mismatch"));
    }
    if layout.site_lineage.len() > 256 {
        return Err(BackupError::Limit("site_bytes"));
    }
    let capture_histories = || {
        locks
            .map(|files| {
                DaemonHistory::capture(root, &layout.site_lineage, files, limits, authority, io)
            })
            .transpose()
    };
    let physical = capture_histories()?;

    let mut external_dependencies = BTreeSet::new();
    let mut key_recovery_requirements = first.key_recovery_requirements.clone();
    if first.files.iter().any(|f| f.path == "site.json") {
        let site_bytes = io.read_exact(&root.join("site.json"), MAX_SITE_JSON_BYTES)?;
        let site_text = std::str::from_utf8(&site_bytes)
            .map_err(|_| BackupError::Corrupt("site_manifest_encoding"))?;
        let parsed =
            json_input::parse(site_text).map_err(|_| BackupError::Corrupt("site_manifest_json"))?;
        collect_site_json_scope(
            &parsed,
            &layout.site_lineage,
            &mut external_dependencies,
            &mut key_recovery_requirements,
        )?;
    }

    io.check()?;
    let inspected = inspect_epochs_readonly(&root.join("ledger"), &layout.site_lineage)
        .map_err(|_| BackupError::Corrupt("authority_journal"))?;
    if inspected.incomplete_tail {
        return Err(BackupError::RecoveryRequired("authority_journal_tail"));
    }
    let snapshot = build_snapshot(inspected.head_anchor.clone(), &inspected.batches);

    let journal_limits = DurableLedgerLimits {
        max_journal_bytes: limits.max_journal_bytes,
    };
    let effects = DurableEffectJournal::inspect_with_io(
        io,
        root.join("effects/journal.fssj"),
        journal_limits,
    );
    io.check()?;
    let effects = effects.map_err(|_| BackupError::Corrupt("effect_journal"))?;
    if !effects.is_clean() {
        return Err(BackupError::RecoveryRequired("effect_journal_tail"));
    }
    let effect_bytes = io.read_exact(
        &root.join("effects/journal.fssj"),
        limits.max_journal_bytes as u64,
    )?;
    let effect_report = fss_ledger::recover_bytes(&effect_bytes)
        .map_err(|_| BackupError::Corrupt("effect_journal"))?;

    let standing_effects = if first
        .files
        .iter()
        .any(|f| f.path == "effects/standing_alerts.fssj")
    {
        let standing_bytes = io.read_exact(
            &root.join("effects/standing_alerts.fssj"),
            limits.max_journal_bytes as u64,
        )?;
        verified_standing_journal(&standing_bytes, limits.max_journal_bytes, 4096)
            .map_err(|_| BackupError::RecoveryRequired("standing_journal_tail"))?;
        Some((
            ContentDigest::sha256(&standing_bytes),
            standing_bytes.len() as u64,
        ))
    } else {
        None
    };

    let catalog_snap = if first
        .files
        .iter()
        .any(|f| f.path == "objects/roots/catalog.snap")
    {
        Some(io.read_exact(
            &root.join("objects/roots/catalog.snap"),
            limits.max_file_bytes,
        )?)
    } else {
        None
    };
    let catalog_bytes = io.read_exact(
        &root.join("objects/roots/catalog.fssr"),
        limits.max_file_bytes,
    )?;
    let tombstone_bytes = io.read_exact(
        &root.join("objects/roots/object-tombstones.fssr"),
        limits.max_file_bytes,
    )?;
    let catalog =
        ReadonlyCatalogSnapshot::decode(catalog_snap.as_deref(), &catalog_bytes, &tombstone_bytes)
            .map_err(|_| BackupError::Corrupt("object_catalog"))?;

    let restore_position = inspected.batches.iter().rposition(|batch| {
        batch.deltas.iter().any(|delta| {
            delta.object_id.as_str() == RESTORE_FENCE_OBJECT_ID
                || delta.family == FAMILY_RESTORE_FENCE
        })
    });
    if restore_position.is_some()
        && matches!(kind, SnapshotKind::Source { .. })
        && first.boundary.is_none()
    {
        return Err(BackupError::RecoveryRequired("pack_boundary"));
    }
    let packs = OfflinePackInventory::verify_all(root, &first, limits, io)?;

    // A restore additionally pins the exact presence and bytes of the receipt.
    let has_receipt = first
        .files
        .iter()
        .any(|f| f.path == MIGRATION_RECEIPT_FILENAME);
    if first.migrated_history && (!has_receipt || restore_position.is_some()) {
        return Err(BackupError::RecoveryRequired("agent_migration_basis"));
    }
    let migration = if restore_position.is_none() && has_receipt {
        let receipt_bytes = io.read_exact(
            &root.join(MIGRATION_RECEIPT_FILENAME),
            MAX_MIGRATION_RECEIPT_BYTES as u64,
        )?;
        let receipt_text = std::str::from_utf8(&receipt_bytes)
            .map_err(|_| BackupError::Corrupt("migration_receipt_encoding"))?;
        let receipt = MigrationEquivalenceReceipt::from_canonical_json(
            receipt_text,
            MAX_MIGRATION_RECEIPT_BYTES,
        )
        .map_err(|_| BackupError::Corrupt("migration_receipt"))?;
        if receipt.site_lineage != layout.site_lineage {
            return Err(BackupError::Corrupt("migration_receipt_lineage"));
        }
        if receipt.dest_v2_anchor.commit_sequence > inspected.head_anchor.commit_sequence {
            return Err(BackupError::Corrupt("migration_receipt_ahead_of_ledger"));
        }
        if first.migrated_history || receipt.agent_files_verified != 0 {
            let count = first
                .files
                .iter()
                .filter(|f| f.relative_path().starts_with("agent/"))
                .count();
            if !first.with_agent
                || receipt.agent_files_verified != count as u64
                || (matches!(kind, SnapshotKind::Source { .. }) && !first.migrated_history)
            {
                return Err(BackupError::RecoveryRequired("agent_migration_owner"));
            }
        }
        // A deletion plan names its original V1 basis, even if the site never
        // had an agent session. Authenticate that prefix before using it.
        let verified = VerifiedMigrationBasis::verify_batches(
            &inspected.genesis_anchor,
            &inspected.batches,
            &receipt,
            &|| io.check().is_err(),
        );
        io.check()?;
        let basis = verified.map_err(|_| {
            BackupError::Corrupt(
                if first.migrated_history || receipt.agent_files_verified != 0 {
                    "agent_migration_basis"
                } else {
                    "migration_basis"
                },
            )
        })?;
        if receipt.tombstones_migrated != 0 && !first.tombstone_directory {
            return Err(BackupError::RecoveryRequired("migration_tombstones"));
        }
        Some(basis)
    } else {
        None
    };

    // Verify canonical deletion history and guard against rollback through deletion.
    let (deletion, inherited, migration) = if let Some(position) = restore_position {
        let reader = RestoreReader {
            root,
            read: &|path, size| io.read_exact(path, size),
            check: &|| io.check(),
        };
        let verified = verify_packed_restore(
            &reader,
            &layout,
            &inspected,
            restore_point(&inspected, position)?,
            limits,
            &packs,
            &catalog,
        )?;
        (verified.deletion, verified.daemon, verified.migration)
    } else if let Some(basis) = &migration {
        let maximum =
            MAX_DELETION_RECORD_BYTES.min(deployment_limits.spool_object_max_bytes as usize);
        let deletion = DeletionIndex::from_native_batches_with_migration(
            &inspected.batches,
            basis,
            |digest| packs.read_verified_object(digest, maximum, &catalog, Some(basis)),
            || io.check(),
        )?;
        (deletion, None, migration)
    } else {
        let deletion = DeletionIndex::from_batches::<BackupError>(&inspected.batches, |digest| {
            packs.read_verified_object(
                digest,
                MAX_DELETION_RECORD_BYTES.min(deployment_limits.spool_object_max_bytes as usize),
                &catalog,
                None,
            )
        })?;
        (deletion, None, None)
    };
    // A restore carries earlier history as evidence only. A daemon run in
    // the destination establishes a separate physical writer generation.
    // Older live evidence cannot stand in for that generation or require
    // a new bootstrap on a never-launched restored site.
    let ran_here = first.excluded_roots.contains("run")
        || inspected
            .batches
            .iter()
            .skip(restore_position.map_or(0, |position| position + 1))
            .flat_map(|batch| &batch.deltas)
            .any(|delta| {
                delta.family == fss_projection_store::FAMILY_SENSOR_LIVENESS
                    && delta.delta_id.starts_with("delta:live:")
            });
    let daemon = match input {
        V2Input::Source { .. } => {
            if ran_here && physical.is_none() {
                return Err(BackupError::RecoveryRequired("missing_daemon_history"));
            }
            if let Some(history) = &inherited {
                history.replay(&layout.site_lineage, authority, io)?;
            }
            match physical.clone() {
                Some(current) => Some(current.append_to(inherited)?),
                None => inherited,
            }
        }
        V2Input::Bundle(manifest) => {
            if manifest.daemon == inherited {
                if ran_here {
                    return Err(BackupError::RecoveryRequired("missing_daemon_history"));
                }
            } else if !manifest
                .daemon
                .as_ref()
                .is_some_and(|h| h.follows(inherited.as_ref()))
            {
                return Err(BackupError::Corrupt("replaced_daemon_history"));
            }
            if let Some(history) = &manifest.daemon {
                history.replay(&layout.site_lineage, authority, io)?;
            }
            manifest.daemon.clone()
        }
    };
    if deletion.entries().iter().any(|entry| !entry.is_complete()) {
        return Err(BackupError::RecoveryRequired("deletion_incomplete"));
    }
    let deleted = deletion.deleted_objects();
    for digest in &deleted {
        if catalog.deletion_reason(*digest).is_none() && packs.locations.contains_key(digest) {
            return Err(BackupError::RecoveryRequired("deleted_bytes_remain"));
        }
    }

    // A daemon event commit must not lose its only derived search projection by
    // omitting the directory or striking a declaration from a bundle. Legacy
    // deployments without the stopped-daemon profile retain their original scope.
    let indexed = daemon.is_some()
        && inspected
            .batches
            .iter()
            .flat_map(|batch| &batch.deltas)
            .any(|delta| {
                delta.family == fss_projection_store::FAMILY_EVENT_REVISION
                    && delta.delta_id.starts_with("delta:event:")
            });
    let declared = match input {
        V2Input::Source { .. } => first.search.is_some(),
        V2Input::Bundle(manifest) => {
            let names_search =
                |roots: &[String]| roots.iter().any(|name| name == LIVE_SEARCH_SUBDIR);
            let scope = manifest.scope();
            let rebuild = names_search(&scope.rebuilt_derived_roots);
            if rebuild != names_search(&scope.excluded_roots)
                || names_search(&scope.supported_roots)
            {
                return Err(BackupError::Corrupt("search_scope"));
            }
            rebuild
        }
    };
    if indexed && !declared {
        return Err(BackupError::RecoveryRequired("missing_search_checkpoint"));
    }
    let replay = NativeReplay {
        ledger: &inspected,
        packs: &packs,
        catalog: &catalog,
        deleted: &deleted,
        limits,
    };
    let search = if declared {
        if daemon.is_none() {
            return Err(BackupError::Unsupported("search_profile"));
        }
        Some(replay.rebuild(first.search.as_ref(), io)?)
    } else {
        None
    };

    replay.verify_holds(
        &snapshot,
        migration.as_ref(),
        deployment_limits.spool_object_max_bytes as usize,
        io,
    )?;

    let agent = if first.with_agent {
        Some(super::agent::inspect(
            root,
            &snapshot,
            BackupProfile::NativeV2WithAgent,
            &first.files,
            &deleted,
            limits,
            io,
        )?)
    } else {
        None
    };

    let second = scan_v2_inventory(root, limits, io, kind, locks.is_some())?;
    if first.files != second.files
        || first.search != second.search
        || first.boundary != second.boundary
        || first.migrated_history != second.migrated_history
        || first.tombstone_directory != second.tombstone_directory
        || first.excluded_roots != second.excluded_roots
        || capture_histories()? != physical
    {
        return Err(BackupError::Changed);
    }

    let ledger_bytes = first
        .files
        .iter()
        .filter(|f| f.path.starts_with("ledger/epochs/"))
        .try_fold(0_u64, |acc, f| acc.checked_add(f.bytes))
        .ok_or(BackupError::Limit("inventory_bytes"))?;
    let total_bytes = first
        .files
        .iter()
        .try_fold(0_u64, |acc, f| acc.checked_add(f.bytes))
        .ok_or(BackupError::Limit("inventory_bytes"))?;

    let mut supported_roots = BTreeSet::from([
        "LAYOUT".to_owned(),
        "effects/journal.fssj".to_owned(),
        "ledger/epochs".to_owned(),
        "objects/packs".to_owned(),
        "objects/roots".to_owned(),
    ]);
    if first.files.iter().any(|f| f.path == "site.json") {
        supported_roots.insert("site.json".to_owned());
    }
    if standing_effects.is_some() {
        supported_roots.insert("effects/standing_alerts.fssj".to_owned());
    }
    if first.tombstone_directory {
        supported_roots.insert("objects/tombstones".to_owned());
    }
    if first.files.iter().any(|f| f.path.starts_with("state/")) {
        supported_roots.insert("state".to_owned());
    }
    if first
        .files
        .iter()
        .any(|f| f.path.starts_with("forwarded-requests/"))
    {
        supported_roots.insert("forwarded-requests".to_owned());
    }
    if first
        .files
        .iter()
        .any(|f| f.path == MIGRATION_RECEIPT_FILENAME)
    {
        supported_roots.insert(MIGRATION_RECEIPT_FILENAME.to_owned());
    }
    if agent.is_some() {
        supported_roots.insert("agent".to_owned());
    }
    if let Some(history) = &daemon {
        let (extra_files, extra_bytes) = first.search.as_ref().map_or((0, 0), search::Source::cost);
        history.check_inventory(
            first.files.len() + extra_files,
            total_bytes + extra_bytes,
            limits,
        )?;
        supported_roots.extend(DAEMON_ROOTS.map(str::to_owned));
    }

    let scope = BackupScopeSummary {
        supported_roots: supported_roots.into_iter().collect(),
        excluded_roots: first.excluded_roots.into_iter().collect(),
        rebuilt_derived_roots: first.rebuilt_derived_roots.into_iter().collect(),
        external_dependencies: external_dependencies.into_iter().collect(),
        key_recovery_requirements: key_recovery_requirements.into_iter().collect(),
    };

    let manifest = BackupManifest {
        profile: match (daemon.is_some(), agent.is_some()) {
            (true, true) => BackupProfile::NativeV2WithDaemonAndAgent,
            (true, false) => BackupProfile::NativeV2WithDaemon,
            (false, true) => BackupProfile::NativeV2WithAgent,
            (false, false) => BackupProfile::NativeV2,
        },
        site: layout.site_lineage,
        deployment_limits,
        source_anchor: inspected.head_anchor,
        ledger_root: inspected.history_root,
        ledger_bytes,
        effects_root: effect_report.last_root(),
        effects_bytes: effect_bytes.len() as u64,
        standing_effects,
        daemon,
        agent: agent.as_ref().map(|state| state.summary.clone()),
        scope,
        total_bytes,
        files: first.files,
    };
    let encoded = manifest.to_bytes();
    BackupManifest::from_bytes(&encoded, ContentDigest::sha256(&encoded), limits)?;
    io.check()?;
    Ok(VerifiedSnapshot {
        manifest,
        agent,
        search,
    })
}

/// Create the exact native v2 directory layout under a bundle payload or fresh restore root.
pub(super) fn create_v2_tree(
    writer: &mut WriteTree,
    root: &Path,
    manifest: &BackupManifest,
    for_restore: bool,
    gate: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let base_dirs: &[&str] = if for_restore {
        V2_REQUIRED_DIRECTORIES
    } else {
        V2_BUNDLE_REQUIRED_DIRECTORIES
    };
    for &rel in base_dirs {
        writer.ensure_directory(&root.join(rel), gate)?;
    }
    if manifest
        .scope()
        .supported_roots
        .iter()
        .any(|name| name == "objects/tombstones")
    {
        writer.ensure_directory(&root.join("objects/tombstones"), gate)?;
    }
    if for_restore
        && manifest
            .scope()
            .rebuilt_derived_roots
            .iter()
            .any(|name| name == LIVE_SEARCH_SUBDIR)
    {
        writer.ensure_directory(&root.join(LIVE_SEARCH_SUBDIR), gate)?;
    }
    if manifest.agent_state().is_some() {
        for &rel in super::agent::DIRECTORIES {
            writer.ensure_directory(&root.join(rel), gate)?;
        }
    }
    for file in manifest.files() {
        if let Some(parent) = Path::new(file.relative_path()).parent()
            && !parent.as_os_str().is_empty()
        {
            writer.ensure_directory(&root.join(parent), gate)?;
        }
    }
    Ok(())
}

/// Stage the canonical manifest and irreversible restore fence into the restored v2 PackStore,
/// commit the fence delta into `MerkleEpochLedger`, and deterministically rebuild derived
/// `objects/index` and `projections/mvcc` from verified canonical history.
pub(super) fn append_v2_fence_and_rebuild(
    destination: &Path,
    manifest: &BackupManifest,
    fence: &RestoreFence,
    gate: &dyn Fn() -> Result<()>,
) -> Result<(LedgerAnchor, ContentDigest)> {
    gate()?;
    let pack_store = Arc::new(
        PackStore::open(destination, PackConfig::default())
            .map_err(|_| BackupError::Corrupt("restore_pack_store"))?,
    );
    let manifest_bytes = manifest.to_bytes();
    let fence_bytes = fence.to_bytes();
    let inputs = [
        PackObjectInput {
            expected_digest: Some(manifest.digest()),
            object_kind: PACK_KIND_METADATA,
            flags: 0,
            payload: &manifest_bytes,
        },
        PackObjectInput {
            expected_digest: Some(fence.digest()),
            object_kind: PACK_KIND_METADATA,
            flags: 0,
            payload: &fence_bytes,
        },
    ];
    gate()?;
    pack_store
        .append_batch(&inputs)
        .map_err(|_| BackupError::RecoveryRequired("restore_metadata_staging"))?;
    // Opening the store rebuilt the index for the copied packs. Publish the
    // two new records as well, before the restore can become visible.
    gate()?;
    pack_store
        .save_index_snapshot()
        .map_err(|_| BackupError::RecoveryRequired("restore_pack_index"))?;

    let mut ledger = MerkleEpochLedger::open(
        destination.join("ledger"),
        manifest.site(),
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )
    .map_err(|_| BackupError::Corrupt("restore_authority"))?;

    if ledger.head_anchor() != manifest.source_anchor()
        || ledger.history_root() != manifest.ledger_root()
    {
        return Err(BackupError::Changed);
    }

    let fence_id = ObjectId::parse(RESTORE_FENCE_OBJECT_ID)?;
    let existing = ledger.snapshot_objects();
    let prior = existing.get(&fence_id);
    if prior.is_some_and(|p| p.family != FAMILY_RESTORE_FENCE || p.plane != Plane::Authority) {
        return Err(BackupError::Corrupt("restore_fence_namespace"));
    }
    let prior_generation = prior.map(|p| p.generation);
    let new_generation = prior_generation
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(BackupError::Limit("restore_fence_generation"))?;

    let delta = EvidenceDelta {
        delta_id: format!("delta:deployment-restore:{}", manifest.digest().to_text()),
        family: FAMILY_RESTORE_FENCE.into(),
        object_id: fence_id,
        prior_generation,
        new_generation,
        validity: CaptureInterval::new(TimestampNs(0), TimestampNs(0))?,
        plane: Plane::Authority,
        payload_digest: fence.digest(),
        witness_digest: Some(manifest.digest()),
        operation_id: None,
    };
    let batch = ledger
        .prepare_batch(
            BatchId::parse(format!(
                "batch:deployment-restore:{}",
                manifest.digest().to_text()
            ))?,
            vec![delta],
            [manifest.digest(), fence.digest()],
        )
        .map_err(|_| BackupError::Corrupt("restore_fence_prepare"))?;
    gate()?;
    let _receipt = ledger
        .append_batch(batch)
        .map_err(|_| BackupError::RecoveryRequired("restore_fence_append"))?;

    let destination_anchor = ledger.head_anchor().clone();
    let destination_ledger_root = ledger.history_root();

    // Rebuild certified derived MVCC projections solely from verified canonical epochs + packs.
    let migration_basis = match fs::symlink_metadata(destination.join(MIGRATION_RECEIPT_FILENAME)) {
        Ok(_) => {
            let receipt = MigrationEquivalenceReceipt::read_from_root(
                destination,
                MAX_MIGRATION_RECEIPT_BYTES,
            )
            .map_err(|_| BackupError::Corrupt("restore_migration_receipt"))?;
            let basis = VerifiedMigrationBasis::verify(&ledger, &receipt, &|| gate().is_err());
            gate()?;
            let basis = basis.map_err(|_| BackupError::Corrupt("restore_migration_basis"))?;
            Some(Arc::new(basis))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };

    let mut deletion_authority = match &migration_basis {
        Some(basis) => ReferenceDeletionAuthority::with_migration_basis(
            DeletionPublicationLimits::default(),
            Arc::clone(basis),
        ),
        None => ReferenceDeletionAuthority::new(DeletionPublicationLimits::default()),
    };
    if ledger.head_anchor().commit_sequence > 0 {
        let budget = fss_pack::PackReadBudget::new(64 * 1024 * 1024);
        let mut failure = None;
        ledger
            .visit_batches_range(1, ledger.head_anchor().commit_sequence, &mut |b| {
                let mig = deletion_authority.migration_basis().cloned();
                let result: Result<()> = deletion_authority.observe_verified_batch(
                    b,
                    |digest, max_len| {
                        if pack_store
                            .object_tombstone(&digest)
                            .map_err(|_| DeletionError::RecordMismatch)?
                            .is_some()
                        {
                            return Err(DeletionError::RecordMismatch.into());
                        }
                        let loc = pack_store
                            .lookup(&digest)
                            .map_err(|_| DeletionError::RecordMismatch)?
                            .ok_or(DeletionError::RecordMismatch)?;
                        if (loc.object_kind != PACK_KIND_METADATA
                            && !(loc.object_kind == PACK_KIND_RAW_PAYLOAD
                                && mig.as_ref().is_some_and(|m| m.admits_metadata(digest))))
                            || loc.len > max_len.min(MAX_DELETION_RECORD_BYTES) as u64
                        {
                            return Err(DeletionError::RecordMismatch.into());
                        }
                        pack_store
                            .read_verified_with_budget(&digest, &budget)
                            .map_err(|_| DeletionError::RecordMismatch.into())
                    },
                    gate,
                );
                if let Err(error) = result {
                    failure = Some(error);
                    return Err(ProjectionError::InvalidRequest(
                        "restore deletion replay refused",
                    ));
                }
                Ok(())
            })
            .map_err(|_| failure.unwrap_or(BackupError::Corrupt("restore_deletion_replay")))?;
    }

    let native_resolver = PackStorePayloadResolver::new(&pack_store);
    let migration_resolver = VerifiedMigrationPayloadResolver::new(
        &native_resolver,
        migration_basis.as_deref(),
        deletion_authority.deleted_objects().clone(),
    );
    let resolver =
        ReferenceDeletionPayloadResolver::from_authority(&migration_resolver, &deletion_authority);
    let projection = MvccProjectionStore::open_or_rebuild(
        destination.join("projections/mvcc"),
        &ledger,
        &resolver,
    )
    .map_err(|_| BackupError::Corrupt("restore_projection_rebuild"))?;
    let proj_anchor = projection.head_anchor();
    if proj_anchor.commit_sequence != destination_anchor.commit_sequence
        || proj_anchor.authority_root != destination_anchor.state_root
        || proj_anchor.history_root != destination_ledger_root
    {
        return Err(BackupError::Corrupt("restore_projection_anchor"));
    }
    drop(projection);
    drop(ledger);
    drop(pack_store);

    // Confirm exact historical prefix preservation on disk after closing writers.
    let verified = inspect_epochs_readonly(&destination.join("ledger"), manifest.site())
        .map_err(|_| BackupError::Corrupt("restore_prefix"))?;
    if verified.incomplete_tail
        || verified.head_anchor != destination_anchor
        || verified.history_root != destination_ledger_root
    {
        return Err(BackupError::Corrupt("restore_prefix"));
    }
    if verified.batches.len() as u64 != manifest.source_anchor().commit_sequence + 1 {
        return Err(BackupError::Corrupt("restore_prefix"));
    }
    Ok((destination_anchor, destination_ledger_root))
}
