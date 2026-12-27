#![forbid(unsafe_code)]
//! Capability-bound copy and root-last, permanently effect-fenced restoration.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, ObjectId, Plane, TimestampNs,
};
use fss_ledger::{DurableLedgerError, DurableReferenceLedger, JournalError};
use fss_object::SpoolIo;
use fss_publication::{AuthorityPublisher, LocalRootPublisher};

use super::io::{
    BLOCK_BYTES, PinnedSpoolIo, ReadIo, WriteTree, admit_root_directory, fresh_path, source_locks,
};
use super::manifest::{BackupFile, BackupManifest, RestoreFence};
use super::native_v2::{
    SourceLayout, V2Input, VerifiedSnapshot, append_v2_fence_and_rebuild, create_v2_tree,
    detect_source_layout, v2_snapshot_with_agent, v2_source_locks,
};
use super::snapshot::{DIRECTORIES, PAYLOAD_GUARD, SnapshotKind, snapshot, snapshot_with_agent};
use super::{
    BACKUP_MANIFEST_FILENAME, BACKUP_PAYLOAD_DIRECTORY, BackupAccess, BackupAuthority, BackupError,
    BackupLimits, BackupReceipt, DeploymentLimits, FAMILY_RESTORE_FENCE, RESTORE_FENCE_OBJECT_ID,
    RESTORE_INCOMPLETE_FILENAME, ReplayCx, RestoreReceipt, Result, STAGE_BACKUP_COPY,
    STAGE_BACKUP_PUBLISH, STAGE_RESTORE_ACTIVATE, STAGE_RESTORE_FENCED, STAGE_RESTORE_RESERVED,
    authorize,
};

fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<()> {
    cx.checkpoint(stage).map_err(|_| BackupError::Cancelled)
}

/// Only an explicitly pinned V1 transfer may hold these locks across conversion.
/// The ordinary out-of-place migrator never obtains a writer set. Keep this
/// reader and its budget alive through the final source comparison.
pub(crate) struct PinnedAgentSource<'a> {
    root: std::path::PathBuf,
    directory: fs::Metadata,
    locks: Vec<(fs::File, fs::Metadata)>,
    manifest: BackupManifest,
    io: ReadIo<'a>,
}

impl<'a> PinnedAgentSource<'a> {
    pub(crate) fn acquire(
        source: &Path,
        deployment: DeploymentLimits,
        approved: ContentDigest,
        cx: &'a ReplayCx,
        gate: &'a (dyn Fn() -> Result<()> + Sync),
    ) -> Result<Self> {
        gate()?;
        let root = admit_root_directory(source)?;
        let directory = fs::symlink_metadata(&root)?;
        let limits = BackupLimits::default();
        if !matches!(detect_source_layout(&root, cx, gate)?, SourceLayout::V1) {
            return Err(BackupError::Unsupported("agent_history_source_layout"));
        }
        let (files, with_agent) = source_locks(&root, cx, gate)?;
        if !with_agent {
            return Err(BackupError::Unsupported("agent_state_absent"));
        }
        let locks = files
            .into_iter()
            .map(|file| {
                let admitted = file.metadata()?;
                Ok((file, admitted))
            })
            .collect::<Result<Vec<_>>>()?;
        let io = ReadIo::new(cx, gate, limits);
        let manifest = snapshot(
            &root,
            deployment,
            limits,
            &io,
            SnapshotKind::Source { agent: true },
        )?;
        if manifest.agent_state().is_none() || manifest.digest() != approved {
            return Err(BackupError::Changed);
        }
        let pinned = Self {
            root,
            directory,
            locks,
            manifest,
            io,
        };
        pinned.verify_writers()?;
        Ok(pinned)
    }

    pub(crate) fn verify_writers(&self) -> Result<()> {
        self.io.check()?;
        if !super::io::same_file(&self.directory, &fs::symlink_metadata(&self.root)?) {
            return Err(BackupError::Changed);
        }
        let paths = super::io::v1_writer_paths(true);
        if self.locks.len() != paths.clone().count() {
            return Err(BackupError::Changed);
        }
        for ((file, original), relative) in self.locks.iter().zip(paths) {
            let path = super::io::checked_path(&self.root.join(relative))?;
            if !super::io::same_file(original, &file.metadata()?)
                || !super::io::same_file(original, &fs::symlink_metadata(path)?)
            {
                return Err(BackupError::Changed);
            }
        }
        self.io.check()
    }

    pub(crate) fn verify_source(&self, source: &Path) -> Result<()> {
        if self.root != source {
            return Err(BackupError::Changed);
        }
        self.verify_writers()
    }

    pub(crate) fn agent_files(&self) -> impl Iterator<Item = &BackupFile> {
        self.manifest
            .files()
            .iter()
            .filter(|f| f.path.starts_with("agent/"))
    }

    pub(crate) fn read_approved(&self, file: &BackupFile) -> Result<Vec<u8>> {
        self.verify_writers()?;
        let bytes = self
            .io
            .read_exact(&self.root.join(&file.path), file.bytes)?;
        if bytes.len() as u64 != file.bytes || ContentDigest::sha256(&bytes) != file.digest {
            return Err(BackupError::Changed);
        }
        Ok(bytes)
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.verify_writers()?;
        let current = snapshot(
            &self.root,
            *self.manifest.deployment_limits(),
            BackupLimits::default(),
            &self.io,
            SnapshotKind::Source { agent: true },
        )?;
        if self.manifest != current {
            return Err(BackupError::Changed);
        }
        self.verify_writers()
    }
}

/// Preview an exact source snapshot under existing deployment/publisher locks. No source open,
/// repair, effect reconciliation, clock read or destination creation occurs.
pub fn prepare_backup(
    source: &Path,
    deployment_limits: DeploymentLimits,
    limits: BackupLimits,
    authority: &dyn BackupAuthority,
    cx: &ReplayCx,
) -> Result<BackupManifest> {
    limits.validate()?;
    let gate = || authorize(authority, BackupAccess::ReadDeployment { source }, cx);
    gate()?;
    let root = admit_root_directory(source)?;
    match detect_source_layout(&root, cx, &gate)? {
        SourceLayout::V1 => {
            let (_locks, with_agent) = source_locks(&root, cx, &gate)?;
            let io = ReadIo::new(cx, &gate, limits);
            snapshot(
                &root,
                deployment_limits,
                limits,
                &io,
                SnapshotKind::Source { agent: with_agent },
            )
        }
        SourceLayout::V2 => {
            let (_locks, with_agent, daemon) = v2_source_locks(&root, cx, &gate)?;
            let io = ReadIo::new(cx, &gate, limits);
            v2_snapshot_with_agent(
                &root,
                deployment_limits,
                limits,
                &io,
                V2Input::Source {
                    agent: with_agent,
                    locks: daemon.as_ref(),
                },
                authority,
            )
            .map(|snapshot| snapshot.manifest)
        }
    }
}

/// Inspect complete private cognition through native pure replay; no mutable session opener,
/// claim admission, pin repair or effect reconciliation runs. Original-read authority is required.
pub fn inspect_agent_state(
    source: &Path,
    deployment_limits: DeploymentLimits,
    limits: BackupLimits,
    authority: &dyn BackupAuthority,
    cx: &ReplayCx,
) -> Result<super::AgentRecoveryState> {
    limits.validate()?;
    let gate = || authorize(authority, BackupAccess::ReadDeployment { source }, cx);
    gate()?;
    let root = admit_root_directory(source)?;
    let agent = match detect_source_layout(&root, cx, &gate)? {
        SourceLayout::V1 => {
            let (_locks, with_agent) = source_locks(&root, cx, &gate)?;
            let io = ReadIo::new(cx, &gate, limits);
            snapshot_with_agent(
                &root,
                deployment_limits,
                limits,
                &io,
                SnapshotKind::Source { agent: with_agent },
            )?
            .1
        }
        SourceLayout::V2 => {
            let (_locks, with_agent, daemon) = v2_source_locks(&root, cx, &gate)?;
            let io = ReadIo::new(cx, &gate, limits);
            v2_snapshot_with_agent(
                &root,
                deployment_limits,
                limits,
                &io,
                V2Input::Source {
                    agent: with_agent,
                    locks: daemon.as_ref(),
                },
                authority,
            )?
            .agent
        }
    };
    agent.ok_or(BackupError::Unsupported("agent_state_absent"))
}

fn create_tree(
    writer: &mut WriteTree,
    root: &Path,
    manifest: &BackupManifest,
    gate: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let agent_directories = if manifest.agent_state().is_some() {
        super::agent::DIRECTORIES
    } else {
        &[]
    };
    for relative in DIRECTORIES.iter().chain(agent_directories) {
        writer.create_directory(&root.join(relative), gate)?;
    }
    Ok(())
}

/// Verify each large file before disclosing any original bytes. The second pass reads the
/// same descriptor and checks each block against the first pass before writing it. These
/// transient block digests do not change the canonical manifest or either on-disk layout.
fn copy_approved(
    source: &Path,
    destination: &Path,
    file: &BackupFile,
    io: &ReadIo<'_>,
    writer: &WriteTree,
    gate: &dyn Fn() -> Result<()>,
) -> Result<fs::File> {
    if file.byte_len() <= BLOCK_BYTES as u64 {
        let bytes = io.read_exact(source, file.byte_len())?;
        if bytes.len() as u64 != file.byte_len() || ContentDigest::sha256(&bytes) != file.digest() {
            return Err(BackupError::Changed);
        }
        return writer.write_new(destination, &bytes, gate);
    }

    let opened = SpoolIo::open_read(io, source);
    io.check()?;
    let mut source_file = opened?;
    let mut blocks = Vec::new();
    let digest = io.digest_blocks(&mut source_file, file.byte_len(), |block| {
        blocks.push(ContentDigest::sha256(block).bytes());
        Ok(())
    })?;
    if digest != file.digest() {
        return Err(BackupError::Changed);
    }
    let mut expected = blocks.into_iter();
    writer.write_stream(destination, gate, |write| {
        io.visit_exact(&mut source_file, file.byte_len(), |block| {
            if expected.next() != Some(ContentDigest::sha256(block).bytes()) {
                return Err(BackupError::Changed);
            }
            write(block)
        })?;
        if expected.next().is_some() {
            return Err(BackupError::Changed);
        }
        Ok(())
    })
}

struct CopyOptions<'a> {
    source: &'a Path,
    destination: &'a Path,
    manifest: &'a BackupManifest,
    omit_layout: bool,
}

fn copy_files(
    options: CopyOptions<'_>,
    io: &ReadIo<'_>,
    writer: &WriteTree,
    gate: &dyn Fn() -> Result<()>,
    cx: &ReplayCx,
) -> Result<()> {
    let CopyOptions {
        source,
        destination,
        manifest,
        omit_layout,
    } = options;
    for file in manifest.files() {
        if omit_layout && file.relative_path() == "LAYOUT" {
            continue;
        }
        checkpoint(cx, STAGE_BACKUP_COPY)?;
        gate()?;
        writer.check()?;
        let mut opened = copy_approved(
            &source.join(file.relative_path()),
            &destination.join(file.relative_path()),
            file,
            io,
            writer,
            gate,
        )?;
        let copied = io.digest_owned(&mut opened, file.byte_len())?;
        writer.check()?;
        if copied != file.digest() {
            return Err(BackupError::Changed);
        }
    }
    Ok(())
}

/// Copy exactly an independently approved preview into a fresh private directory bundle.
/// A changed source or revoked original-read/destination grant fails closed. MANIFEST is last.
pub fn create_backup(
    source: &Path,
    bundle: &Path,
    expected_manifest: ContentDigest,
    deployment_limits: DeploymentLimits,
    limits: BackupLimits,
    authority: &dyn BackupAuthority,
    cx: &ReplayCx,
) -> Result<BackupReceipt> {
    limits.validate()?;
    let gate = || {
        authorize(authority, BackupAccess::ReadDeployment { source }, cx)?;
        authorize(
            authority,
            BackupAccess::WriteBundle {
                source,
                bundle,
                manifest: expected_manifest,
            },
            cx,
        )
    };
    gate()?;
    let source_root = admit_root_directory(source)?;
    let bundle_root = fresh_path(bundle, &[&source_root])?;
    let layout_kind = detect_source_layout(&source_root, cx, &gate)?;
    let (_locks, with_agent, daemon) = match layout_kind {
        SourceLayout::V1 => {
            let (files, agent) = source_locks(&source_root, cx, &gate)?;
            (files, agent, None)
        }
        SourceLayout::V2 => v2_source_locks(&source_root, cx, &gate)?,
    };
    let io = ReadIo::new(cx, &gate, limits);
    let manifest = match layout_kind {
        SourceLayout::V1 => snapshot(
            &source_root,
            deployment_limits,
            limits,
            &io,
            SnapshotKind::Source { agent: with_agent },
        )?,
        SourceLayout::V2 => {
            v2_snapshot_with_agent(
                &source_root,
                deployment_limits,
                limits,
                &io,
                V2Input::Source {
                    agent: with_agent,
                    locks: daemon.as_ref(),
                },
                authority,
            )?
            .manifest
        }
    };
    if manifest.digest() != expected_manifest {
        return Err(BackupError::Changed);
    }
    let manifest_bytes = manifest.to_bytes();
    if manifest_bytes.len() > limits.max_manifest_bytes {
        return Err(BackupError::Limit("manifest_bytes"));
    }
    gate()?;
    let mut writer = WriteTree::reserve(&bundle_root, &gate)?;
    let payload = bundle_root.join(BACKUP_PAYLOAD_DIRECTORY);
    writer.create_directory(&payload, &gate)?;
    // Permanent profile-owned guard: a bundle's historical effect journal can never be opened
    // as a live deployment, even though its exact source LAYOUT is retained for restoration.
    writer.write_new(
        &payload.join(RESTORE_INCOMPLETE_FILENAME),
        PAYLOAD_GUARD,
        &gate,
    )?;
    if manifest.is_v2() {
        create_v2_tree(&mut writer, &payload, &manifest, false, &gate)?;
    } else {
        create_tree(&mut writer, &payload, &manifest, &gate)?;
    }
    copy_files(
        CopyOptions {
            source: &source_root,
            destination: &payload,
            manifest: &manifest,
            omit_layout: false,
        },
        &io,
        &writer,
        &gate,
        cx,
    )?;
    let (source_recheck, payload_recheck) = if manifest.is_v2() {
        (
            v2_snapshot_with_agent(
                &source_root,
                deployment_limits,
                limits,
                &io,
                V2Input::Source {
                    agent: with_agent,
                    locks: daemon.as_ref(),
                },
                authority,
            )?
            .manifest,
            v2_snapshot_with_agent(
                &payload,
                deployment_limits,
                limits,
                &io,
                V2Input::Bundle(&manifest),
                authority,
            )?
            .manifest,
        )
    } else {
        (
            snapshot(
                &source_root,
                deployment_limits,
                limits,
                &io,
                SnapshotKind::Source { agent: with_agent },
            )?,
            snapshot(
                &payload,
                deployment_limits,
                limits,
                &io,
                SnapshotKind::BundlePayload,
            )?,
        )
    };
    if source_recheck != manifest
        || payload_recheck.files() != manifest.files()
        || payload_recheck.source_anchor() != manifest.source_anchor()
        || payload_recheck.ledger_root() != manifest.ledger_root()
        || payload_recheck.effects_root() != manifest.effects_root()
        || payload_recheck.standing_effects() != manifest.standing_effects()
        || payload_recheck.daemon_history() != manifest.daemon_history()
        || payload_recheck.agent_state() != manifest.agent_state()
    {
        return Err(BackupError::Changed);
    }
    checkpoint(cx, STAGE_BACKUP_PUBLISH)?;
    gate()?;
    writer.check()?;
    // Once publication begins, any write/fsync failure may have left the complete pinned
    // manifest visible. Report that ambiguity explicitly instead of claiming cancellation.
    writer
        .write_new(
            &bundle_root.join(BACKUP_MANIFEST_FILENAME),
            &manifest_bytes,
            &gate,
        )
        .map_err(|_| BackupError::Indeterminate)?;
    writer
        .sync_directory(bundle_root.parent().ok_or(BackupError::InvalidPath)?, &gate)
        .map_err(|_| BackupError::Indeterminate)?;
    cx.checkpoint_post_commit(STAGE_BACKUP_PUBLISH);
    Ok(BackupReceipt { manifest })
}

fn read_bundle(
    bundle: &Path,
    expected_manifest: ContentDigest,
    limits: BackupLimits,
    io: &ReadIo<'_>,
    authority: &dyn BackupAuthority,
) -> Result<VerifiedSnapshot> {
    let result = read_bundle_inner(bundle, expected_manifest, limits, io, authority);
    io.check()?;
    result
}

fn read_bundle_inner(
    bundle: &Path,
    expected_manifest: ContentDigest,
    limits: BackupLimits,
    io: &ReadIo<'_>,
    authority: &dyn BackupAuthority,
) -> Result<VerifiedSnapshot> {
    let bundle = admit_root_directory(bundle)?;
    let mut entries = SpoolIo::read_dir(io, &bundle)?;
    let mut count = 0;
    while let Some(entry) = SpoolIo::next_dir_entry(io, &mut entries) {
        io.check()?;
        let entry = entry?;
        count += 1;
        if count > 2 {
            return Err(BackupError::Unsupported("bundle_entry"));
        }
        let name = entry.file_name();
        let meta = SpoolIo::symlink_metadata(io, &entry.path())?;
        if (name == BACKUP_MANIFEST_FILENAME && meta.is_file())
            || (name == BACKUP_PAYLOAD_DIRECTORY && meta.is_dir())
        {
            continue;
        }
        return Err(BackupError::Unsupported("bundle_entry"));
    }
    if count != 2 {
        return Err(BackupError::RecoveryRequired("bundle_incomplete"));
    }
    let bytes = io.read_exact(
        &bundle.join(BACKUP_MANIFEST_FILENAME),
        limits.max_manifest_bytes as u64,
    )?;
    let manifest = BackupManifest::from_bytes(&bytes, expected_manifest, limits)?;
    let (observed, search) = if manifest.is_v2() {
        let snapshot = v2_snapshot_with_agent(
            &bundle.join(BACKUP_PAYLOAD_DIRECTORY),
            *manifest.deployment_limits(),
            limits,
            io,
            V2Input::Bundle(&manifest),
            authority,
        )?;
        (snapshot.manifest, snapshot.search)
    } else {
        (
            snapshot(
                &bundle.join(BACKUP_PAYLOAD_DIRECTORY),
                *manifest.deployment_limits(),
                limits,
                io,
                SnapshotKind::BundlePayload,
            )?,
            None,
        )
    };
    if observed.profile() != manifest.profile()
        || observed.site() != manifest.site()
        || observed.source_anchor() != manifest.source_anchor()
        || observed.ledger_root() != manifest.ledger_root()
        || observed.ledger_bytes() != manifest.ledger_bytes()
        || observed.effects_root() != manifest.effects_root()
        || observed.effects_bytes() != manifest.effects_bytes()
        || observed.standing_effects() != manifest.standing_effects()
        || observed.daemon_history() != manifest.daemon_history()
        || observed.agent_state() != manifest.agent_state()
        || observed.total_bytes() != manifest.total_bytes()
        || observed.files() != manifest.files()
    {
        return Err(BackupError::Changed);
    }
    Ok(VerifiedSnapshot {
        manifest,
        search,
        agent: None,
    })
}

/// Verify a pinned bundle without creating files, probing a writer or reconciling effects.
pub fn inspect_backup(
    bundle: &Path,
    expected_manifest: ContentDigest,
    limits: BackupLimits,
    authority: &dyn BackupAuthority,
    cx: &ReplayCx,
) -> Result<BackupManifest> {
    limits.validate()?;
    let gate = || {
        authorize(
            authority,
            BackupAccess::ReadBundle {
                bundle,
                manifest: expected_manifest,
            },
            cx,
        )
    };
    gate()?;
    let io = ReadIo::new(cx, &gate, limits);
    read_bundle(bundle, expected_manifest, limits, &io, authority).map(|verified| verified.manifest)
}

fn fence_capacity(
    manifest: &BackupManifest,
    fence: &RestoreFence,
    limits: BackupLimits,
) -> Result<()> {
    let deployment = manifest.deployment_limits();
    let mut count = 0_usize;
    let mut bytes = 0_u64;
    for file in manifest.files() {
        if file.relative_path().starts_with("objects/spool/objects/") {
            count += 1;
            bytes = bytes
                .checked_add(
                    file.byte_len()
                        .checked_sub(fss_object::SPOOL_OBJECT_HEADER_LEN as u64)
                        .ok_or(BackupError::Corrupt("spool_envelope"))?,
                )
                .ok_or(BackupError::Limit("spool_bytes"))?;
        }
    }
    for extra in [manifest.to_bytes(), fence.to_bytes()] {
        if extra.len() as u64 > deployment.spool_object_max_bytes {
            return Err(BackupError::Limit("restore_metadata_object"));
        }
        bytes = bytes
            .checked_add(extra.len() as u64)
            .ok_or(BackupError::Limit("spool_bytes"))?;
        count = count
            .checked_add(1)
            .ok_or(BackupError::Limit("spool_objects"))?;
    }
    if count > deployment.spool_max_objects
        || bytes > deployment.spool_total_max_bytes
        || deployment.batch_entries_max < 2
    {
        return Err(BackupError::Limit("restore_fence_capacity"));
    }
    if manifest.ledger_bytes() >= limits.max_journal_bytes as u64 {
        return Err(BackupError::Limit("restore_journal_capacity"));
    }
    Ok(())
}

fn append_fence(
    destination: &Path,
    writer: &Arc<WriteTree>,
    manifest: &BackupManifest,
    fence: &RestoreFence,
    limits: BackupLimits,
    gate: &dyn Fn() -> Result<()>,
) -> Result<(
    LocalRootPublisher,
    DurableReferenceLedger,
    fss_core::LedgerAnchor,
    ContentDigest,
    fs::File,
)> {
    gate()?;
    writer.check()?;
    let mut publisher = LocalRootPublisher::open_with_io(
        destination.join("objects"),
        manifest.deployment_limits().to_publication_limits(),
        Arc::new(PinnedSpoolIo::new(Arc::clone(writer))),
    )
    .map_err(|_| BackupError::Corrupt("restore_publication"))?;
    gate()?;
    // Keep the original identity alive through activation. The native writer
    // takes the exclusive lock itself, before reading any recovery bytes.
    let path = destination.join("ledger/journal.fssj");
    let journal_pin = writer.open_read(&path)?;
    let expected_pin = fss_ledger::store_pin_of(
        fss_ledger::STORE_ROLE_AUTHORITY_LEDGER,
        &journal_pin.metadata()?,
    )
    .ok_or(BackupError::Unsupported("journal_identity"))?;
    let mut ledger = DurableReferenceLedger::open_existing_exclusive_bounded(
        writer.held_file_path_for(&journal_pin, &path)?,
        manifest.site(),
        limits.max_journal_bytes,
    )
    .map_err(|error| match error {
        DurableLedgerError::Journal(JournalError::Io(error))
            if error.kind() == std::io::ErrorKind::WouldBlock =>
        {
            BackupError::Locked
        }
        _ => BackupError::Corrupt("restore_authority"),
    })?;
    if ledger.store_pin() != Some(expected_pin)
        || !ledger.store_pin_is_current()
        || &ledger.current().anchor != manifest.source_anchor()
        || ledger.journal_root() != manifest.ledger_root()
    {
        return Err(BackupError::Changed);
    }
    for bytes in [manifest.to_bytes(), fence.to_bytes()] {
        gate()?;
        writer.check()?;
        let expected = ContentDigest::sha256(&bytes);
        let staged = publisher
            .stage_object(&bytes)
            .map_err(|_| BackupError::RecoveryRequired("restore_metadata_staging"))?;
        if staged != expected {
            return Err(BackupError::Corrupt("restore_metadata_digest"));
        }
        gate()?;
        publisher
            .verify_object(staged)
            .map_err(|_| BackupError::Corrupt("restore_metadata_custody"))?;
    }
    let object = ObjectId::parse(RESTORE_FENCE_OBJECT_ID)?;
    let prior = ledger.current().objects.get(&object);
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
        object_id: object,
        prior_generation,
        new_generation,
        validity: CaptureInterval::new(TimestampNs(0), TimestampNs(0))?,
        plane: Plane::Authority,
        payload_digest: fence.digest(),
        witness_digest: Some(manifest.digest()),
        operation_id: None,
    };
    gate()?;
    let mut owner = AuthorityPublisher::new(&publisher, &mut ledger);
    let batch = owner
        .prepare_batch(
            BatchId::parse(format!(
                "batch:deployment-restore:{}",
                manifest.digest().to_text()
            ))?,
            vec![delta],
            [manifest.digest(), fence.digest()],
        )
        .map_err(|_| BackupError::Corrupt("restore_fence_prepare"))?;
    let encoded_len = fss_ledger::encode_batch(&batch)
        .map_err(|_| BackupError::Corrupt("restore_fence_encoding"))?
        .len();
    if encoded_len > manifest.deployment_limits().journal_record_max_bytes as usize
        || manifest
            .ledger_bytes()
            .saturating_add(encoded_len as u64)
            .saturating_add(256)
            > limits.max_journal_bytes as u64
    {
        return Err(BackupError::Limit("restore_fence_journal"));
    }
    gate()?;
    writer.held_file_path_for(&journal_pin, &path)?;
    let anchor = owner
        .append(batch)
        .map_err(|_| BackupError::RecoveryRequired("restore_fence_append"))?;
    let _ = owner;
    writer.check()?;
    let root = ledger.journal_root();
    Ok((publisher, ledger, anchor, root, journal_pin))
}

/// Restore only to a fresh destination. All bundle validation precedes destination creation;
/// every original byte is copied exactly, then a retained irreversible alert fence advances the
/// copied authority head. LAYOUT and the incomplete marker are the final activation boundary.
pub fn restore_backup(
    bundle: &Path,
    destination: &Path,
    expected_manifest: ContentDigest,
    limits: BackupLimits,
    authority: &dyn BackupAuthority,
    cx: &ReplayCx,
) -> Result<RestoreReceipt> {
    limits.validate()?;
    let gate = || {
        authorize(
            authority,
            BackupAccess::ReadBundle {
                bundle,
                manifest: expected_manifest,
            },
            cx,
        )?;
        authorize(
            authority,
            BackupAccess::RestoreDeployment {
                bundle,
                destination,
                manifest: expected_manifest,
            },
            cx,
        )
    };
    gate()?;
    let bundle_root = admit_root_directory(bundle)?;
    let destination_root = fresh_path(destination, &[&bundle_root])?;
    let io = ReadIo::new(cx, &gate, limits);
    let manifest = read_bundle(&bundle_root, expected_manifest, limits, &io, authority)?.manifest;
    let fence = RestoreFence::new(&manifest);
    if !manifest.is_v2() {
        fence_capacity(&manifest, &fence, limits)?;
    }
    let payload = bundle_root.join(BACKUP_PAYLOAD_DIRECTORY);
    let layout = io.read_exact(&payload.join("LAYOUT"), 4096)?;
    let marker = format!(
        "fss.deployment_restore.incomplete.v1\nmanifest={}\n",
        expected_manifest.to_text()
    );
    gate()?;
    let mut writer = WriteTree::reserve(&destination_root, &gate)?;
    // Reserve first, so neither an interrupted copy nor an empty-looking journal tree can be
    // initialized by another deployment opener.
    writer.write_new(
        &destination_root.join(RESTORE_INCOMPLETE_FILENAME),
        marker.as_bytes(),
        &gate,
    )?;
    checkpoint(cx, STAGE_RESTORE_RESERVED)?;
    if manifest.is_v2() {
        create_v2_tree(&mut writer, &destination_root, &manifest, true, &gate)?;
    } else {
        create_tree(&mut writer, &destination_root, &manifest, &gate)?;
    }
    if manifest.agent_state().is_some() {
        for lock in super::agent::LOCKS {
            writer.write_new(&destination_root.join(lock), &[], &gate)?;
        }
    }
    let writer = Arc::new(writer);
    copy_files(
        CopyOptions {
            source: &payload,
            destination: &destination_root,
            manifest: &manifest,
            omit_layout: true,
        },
        &io,
        &writer,
        &gate,
        cx,
    )?;
    // Revalidate all source custody and authority after copying, before extending destination
    // history. A bundle changed during transfer never acquires an active restored LAYOUT.
    let checked = read_bundle(&bundle_root, expected_manifest, limits, &io, authority)?;
    if checked.manifest != manifest {
        return Err(BackupError::Changed);
    }
    if manifest.is_v2() {
        let (destination_anchor, destination_ledger_root) =
            append_v2_fence_and_rebuild(&destination_root, &manifest, &fence, &gate)?;
        if let Some(search) = checked.search {
            search.publish(
                &destination_anchor,
                &destination_root,
                &writer,
                &io,
                limits,
                &gate,
            )?;
        }
        checkpoint(cx, STAGE_RESTORE_FENCED)?;
        for file in manifest.files().iter().filter(|file| {
            file.relative_path() != "LAYOUT"
                && !file.relative_path().starts_with("ledger/epochs/")
                && !file.relative_path().starts_with("objects/packs/")
        }) {
            let digest = io.digest_owned(
                &mut writer.open_read(&destination_root.join(file.relative_path()))?,
                file.byte_len(),
            )?;
            if digest != file.digest() {
                return Err(BackupError::Changed);
            }
        }
        if io.read_owned(
            &mut writer.open_read(&destination_root.join(RESTORE_INCOMPLETE_FILENAME))?,
            marker.len() as u64,
        )? != marker.as_bytes()
        {
            return Err(BackupError::Changed);
        }
        checkpoint(cx, STAGE_RESTORE_ACTIVATE)?;
        gate()?;
        writer.write_new(&destination_root.join("LAYOUT"), &layout, &gate)?;
        gate()?;
        writer.remove_marker(&destination_root.join(RESTORE_INCOMPLETE_FILENAME), &gate)?;
        cx.checkpoint_post_commit(STAGE_RESTORE_ACTIVATE);
        return Ok(RestoreReceipt {
            manifest,
            destination_anchor,
            destination_ledger_root,
            fence_digest: fence.digest(),
        });
    }
    // Keep both owners, including the publisher/spool locks, through the activation point.
    let (_publisher, ledger, destination_anchor, destination_ledger_root, journal_pin) =
        append_fence(&destination_root, &writer, &manifest, &fence, limits, &gate)?;
    checkpoint(cx, STAGE_RESTORE_FENCED)?;
    let mut actual_journal = writer.open_read(&destination_root.join("ledger/journal.fssj"))?;
    if fss_ledger::store_pin_of(
        fss_ledger::STORE_ROLE_AUTHORITY_LEDGER,
        &actual_journal.metadata()?,
    ) != ledger.store_pin()
    {
        return Err(BackupError::Changed);
    }
    let ledger_bytes = io.read_owned(&mut actual_journal, limits.max_journal_bytes as u64)?;
    let prefix = ledger_bytes
        .get(..manifest.ledger_bytes() as usize)
        .ok_or(BackupError::Corrupt("restore_prefix"))?;
    let original_ledger = manifest
        .files()
        .iter()
        .find(|f| f.relative_path() == "ledger/journal.fssj")
        .ok_or(BackupError::Corrupt("restore_prefix"))?;
    if ContentDigest::sha256(prefix) != original_ledger.digest() {
        return Err(BackupError::Corrupt("restore_prefix"));
    }
    for file in manifest.files().iter().filter(|file| {
        file.relative_path() != "LAYOUT" && file.relative_path() != "ledger/journal.fssj"
    }) {
        let digest = io.digest_owned(
            &mut writer.open_read(&destination_root.join(file.relative_path()))?,
            file.byte_len(),
        )?;
        if digest != file.digest() {
            return Err(BackupError::Changed);
        }
    }
    if io.read_owned(
        &mut writer.open_read(&destination_root.join(RESTORE_INCOMPLETE_FILENAME))?,
        marker.len() as u64,
    )? != marker.as_bytes()
    {
        return Err(BackupError::Changed);
    }
    checkpoint(cx, STAGE_RESTORE_ACTIVATE)?;
    gate()?;
    writer.held_file_path_for(&journal_pin, &destination_root.join("ledger/journal.fssj"))?;
    writer.write_new(&destination_root.join("LAYOUT"), &layout, &gate)?;
    gate()?;
    writer.held_file_path_for(&journal_pin, &destination_root.join("ledger/journal.fssj"))?;
    writer.remove_marker(&destination_root.join(RESTORE_INCOMPLETE_FILENAME), &gate)?;
    cx.checkpoint_post_commit(STAGE_RESTORE_ACTIVATE);
    Ok(RestoreReceipt {
        manifest,
        destination_anchor,
        destination_ledger_root,
        fence_digest: fence.digest(),
    })
}
