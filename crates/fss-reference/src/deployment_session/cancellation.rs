#![forbid(unsafe_code)]
//! AOP-010 owner-approved revocation of one retained session. The existing session lock drains
//! cooperating work before a tombstone is committed. Claims become explicitly reclaimable;
//! plans, follow progress, pending deliveries and external obligations remain in custody.

use fss_core::ContextAuthority;

use super::*;
pub use crate::agent_session::checkpoint::journal::cancellation::{
    SessionCancellationPlan, SessionCancellationReceipt,
};
use crate::agent_session::checkpoint::journal::{
    cancellation::retained_receipt, inspect_session_bytes,
};

/// Existing AOP-010 capability, supplied by the current local owner, never by session history.
pub const CAP_SESSION_CANCEL: &str = "CAP-AGENT-CANCEL-001";

/// Typed refusal before revocation, or an uncertain append requiring exact cold recovery.
#[derive(Debug)]
pub enum SessionCancellationError {
    /// Missing, cancelled, expired or foreign fresh authority.
    Unauthorized,
    /// The entire preview has changed; no partial or automatically refreshed approval is used.
    ApprovalMismatch,
    /// Session admission, retained custody or bounded read failed before the cancellation append.
    Session(DeploymentSessionError),
    /// The append may have committed. Reopen and retry the same exact approved request.
    CommitUncertain,
}
impl fmt::Display for SessionCancellationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unauthorized => "current session cancellation authority denied",
            Self::ApprovalMismatch => {
                "session cancellation approval no longer matches the exact request"
            }
            Self::Session(_) => "session cancellation custody or admission refused",
            Self::CommitUncertain => "session cancellation commit requires exact recovery",
        })
    }
}
impl std::error::Error for SessionCancellationError {}
impl From<DeploymentSessionError> for SessionCancellationError {
    fn from(value: DeploymentSessionError) -> Self {
        Self::Session(value)
    }
}
impl From<DurableSessionError> for SessionCancellationError {
    fn from(value: DurableSessionError) -> Self {
        Self::Session(value.into())
    }
}

/// What this invocation established about session authority, never an external effect status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionCancellationOutcome {
    /// The complete request was previewed without revocation. Runtime clock admission may
    /// persist a new watermark; deterministic path callers perform no writes.
    Proposed,
    /// This invocation appended the request and revocation tombstone atomically.
    Cancelled,
    /// The exact original request and tombstone were already committed.
    AlreadyCancelled,
}

/// Native result. Historical inventories remain anchored to the original approval on retry.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionCancellation {
    /// Retained identity; its past grants never authorize this command.
    pub session: AgentSession,
    /// Exact retained workspace, preserved by revocation.
    pub workspace: WorkspaceRevision,
    /// Complete immutable approval scope.
    pub plan: SessionCancellationPlan,
    /// What this call established.
    pub outcome: SessionCancellationOutcome,
    /// The original durable cancellation receipt, absent only for a live preview.
    pub receipt: Option<SessionCancellationReceipt>,
    /// A committed cancellation survives pin replacement failure. Exact approved retry repairs
    /// only the verified journal extension and never appends another tombstone.
    pub pin_repair_pending: bool,
}

fn authorize(authority: &ContextAuthority) -> Result<PrincipalId, SessionCancellationError> {
    if authority.validate().is_err()
        || !authority.has_capability(CAP_SESSION_CANCEL)
        || authority.cancellation_reason.is_some()
        // There is no independent deadline sampler at this synchronous local boundary.
        || authority.deadline.is_some()
    {
        return Err(SessionCancellationError::Unauthorized);
    }
    PrincipalId::parse(&authority.principal).map_err(|_| SessionCancellationError::Unauthorized)
}

// Never initialize storage to take a lock. A v2 pack writer, epoch writer and
// notification writer can each operate independently, so exclude all three.
pub(super) struct DeploymentLocks<T = SpoolLock> {
    layout: Vec<u8>,
    budget: Option<MetadataReadBudget>,
    held: Vec<(PathBuf, fs::Metadata, T)>,
}

fn deployment_layout(
    root: &Path,
    budget: Option<&MetadataReadBudget>,
) -> Result<Vec<u8>, DeploymentSessionError> {
    let path = root.join("LAYOUT");
    match budget {
        Some(allowance) => allowance.read_file(&path, 4096, &|| false),
        None => read_bounded(&path, 4096),
    }
    .map_err(|error| io_failure("deployment layout", &error))?
    .ok_or_else(|| DeploymentSessionError::StoreInvalid("deployment layout missing".into()))
}

fn lock_error(error: io::Error) -> DeploymentSessionError {
    io_failure("deployment writer lock", &error)
}

fn check_owner(
    path: &Path,
    admitted: &fs::Metadata,
    current: &fs::Metadata,
) -> Result<(), DeploymentSessionError> {
    let invalid = || {
        DeploymentSessionError::StoreInvalid(
            "deployment writer file changed or is not an ordinary file".into(),
        )
    };
    if !current.is_file() || (path.ends_with("LOCK") && current.len() != 0) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if current.nlink() != 1
            || (admitted.dev(), admitted.ino()) != (current.dev(), current.ino())
        {
            return Err(invalid());
        }
    }
    #[cfg(not(unix))]
    let _ = admitted;
    Ok(())
}

impl<T> DeploymentLocks<T> {
    pub(super) fn verify(&self, root: &Path) -> Result<(), DeploymentSessionError> {
        if deployment_layout(root, self.budget.as_ref())? != self.layout {
            return Err(DeploymentSessionError::StoreInvalid(
                "deployment layout changed while locked".into(),
            ));
        }
        for (path, admitted, _) in &self.held {
            admit_agent_directory(path.parent().unwrap_or(root), false)?;
            check_owner(
                path,
                admitted,
                &fs::symlink_metadata(path).map_err(lock_error)?,
            )?;
        }
        Ok(())
    }
}

/// Share existing lock files with other historical readers. Cancellation
/// instead lends its existing exclusive guard to the same fence check.
pub(super) fn lock_native_fence(
    root: &Path,
    layout: Vec<u8>,
    budget: &MetadataReadBudget,
) -> Result<DeploymentLocks<File>, DeploymentSessionError> {
    lock_files(
        root,
        layout,
        Some(budget.clone()),
        &["LOCK", "ledger/LOCK"],
        shared,
    )
}

fn shared(file: File) -> Result<File, DeploymentSessionError> {
    match file.try_lock_shared() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(DeploymentSessionError::StoreLocked),
        Err(TryLockError::Error(error)) => Err(lock_error(error)),
    }
}

/// Exclude each independent writer in backup order. A plan reads the deployment and
/// writes only the separately locked session and publications. Shared reads allow the
/// native restore-fence verifier to take its own read locks during session admission.
pub(super) fn lock_plan(
    root: &Path,
    budget: &MetadataReadBudget,
) -> Result<DeploymentLocks<File>, DeploymentSessionError> {
    use crate::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};
    let layout = deployment_layout(root, Some(budget))?;
    let invalid = || DeploymentSessionError::StoreInvalid("invalid plan deployment layout".into());
    let text = std::str::from_utf8(&layout).map_err(|_| invalid())?;
    let mut paths = if crate::DeploymentLayout::parse_canonical_text(text).is_ok() {
        vec![
            "objects/LOCK",
            "objects/spool/LOCK",
            RELATIVE_PATH_LEDGER,
            RELATIVE_PATH_EFFECTS,
        ]
    } else {
        crate::migration::DeploymentLayoutV2::parse_canonical_text(text).map_err(|_| invalid())?;
        if !cfg!(unix) {
            return Err(DeploymentSessionError::StoreInvalid(
                "native plan admission requires physical writer identity".into(),
            ));
        }
        let mut paths = vec!["LOCK", "ledger/LOCK", RELATIVE_PATH_EFFECTS];
        let standing = "effects/standing_alerts.fssj";
        if present(&root.join(standing))? {
            paths.push(standing);
        }
        paths
    };
    // Bind the physical descriptor too. A replacement with identical bytes
    // must not inherit the owner's admission.
    paths.push("LAYOUT");
    lock_files(root, layout, Some(budget.clone()), &paths, shared)
}

impl DeploymentLocks<File> {
    pub(super) fn native_plan(&self, root: &Path) -> bool {
        self.held
            .iter()
            .any(|(path, _, _)| path == &root.join("ledger/LOCK"))
    }

    pub(super) fn verify_plan(&self, root: &Path) -> Result<(), DeploymentSessionError> {
        self.verify(root)?;
        let held = |relative: &str| {
            self.held
                .iter()
                .any(|(path, _, _)| path == &root.join(relative))
        };
        let incompatible: &[&str] = if self.native_plan(root) {
            let standing = "effects/standing_alerts.fssj";
            if present(&root.join(standing))? != held(standing) {
                return Err(DeploymentSessionError::StoreInvalid(
                    "standing history changed while locked".into(),
                ));
            }
            &[
                crate::reference_deployment::RELATIVE_PATH_LEDGER,
                "objects/spool",
            ]
        } else {
            &["ledger/epochs", "objects/packs", "projections/mvcc"]
        };
        for path in incompatible {
            if present(&root.join(path))? {
                return Err(DeploymentSessionError::StoreInvalid(
                    "mixed deployment layouts".into(),
                ));
            }
        }
        Ok(())
    }
}

fn present(path: &Path) -> Result<bool, DeploymentSessionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(lock_error(error)),
    }
}

fn lock_deployment(root: &Path) -> Result<DeploymentLocks, DeploymentSessionError> {
    let layout = deployment_layout(root, None)?;
    let invalid = || DeploymentSessionError::StoreInvalid("invalid cancellation layout".into());
    let text = std::str::from_utf8(&layout).map_err(|_| invalid())?;
    let paths: &[&str] = if crate::DeploymentLayout::parse_canonical_text(text).is_ok() {
        &["objects/LOCK"]
    } else {
        crate::migration::DeploymentLayoutV2::parse_canonical_text(text).map_err(|_| invalid())?;
        if !cfg!(unix) {
            return Err(DeploymentSessionError::StoreInvalid(
                "v2 cancellation requires writer file identity".into(),
            ));
        }
        &[
            "LOCK",
            "ledger/LOCK",
            crate::reference_deployment::RELATIVE_PATH_EFFECTS,
        ]
    };
    lock_files(root, layout, None, paths, |file| {
        SpoolLock::try_acquire(file, Arc::new(HostSpoolIo)).map_err(|err| match err {
            TryLockError::WouldBlock => DeploymentSessionError::StoreLocked,
            TryLockError::Error(error) => lock_error(error),
        })
    })
}

fn lock_files<T>(
    root: &Path,
    layout: Vec<u8>,
    budget: Option<MetadataReadBudget>,
    paths: &[&str],
    acquire: impl Fn(File) -> Result<T, DeploymentSessionError>,
) -> Result<DeploymentLocks<T>, DeploymentSessionError> {
    let invalid = || DeploymentSessionError::StoreInvalid("invalid deployment lock path".into());
    let mut locks = DeploymentLocks {
        layout,
        budget,
        held: Vec::with_capacity(paths.len()),
    };
    for relative in paths {
        let path = root.join(relative);
        admit_agent_directory(path.parent().ok_or_else(invalid)?, false)?;
        let admitted = fs::symlink_metadata(&path).map_err(lock_error)?;
        check_owner(&path, &admitted, &admitted)?;
        let file = crate::ingest::file_adapter::existing_read_options()
            .open(&path)
            .map_err(lock_error)?;
        check_owner(&path, &admitted, &file.metadata().map_err(lock_error)?)?;
        let guard = acquire(file)?;
        locks.held.push((path, admitted, guard));
    }
    locks.verify(root)?;
    Ok(locks)
}

/// Preview, commit with exact approval, or recover an already committed session revocation.
/// The exclusive session and existing deployment locks are held across admission and append.
/// Both acquisitions are nonblocking, so a competing owner is refused rather than labelled
/// drained. No network I/O, deployment recovery or new effect authority is performed here.
pub fn cancel_session(
    root: impl super::SessionRoot,
    session_id: &SessionId,
    authority: &ContextAuthority,
    approval: Option<ContentDigest>,
) -> Result<SessionCancellation, SessionCancellationError> {
    cancel_session_in(root, session_id, authority, approval, false)
}

fn cancel_session_in(
    root: impl super::SessionRoot,
    session_id: &SessionId,
    authority: &ContextAuthority,
    approval: Option<ContentDigest>,
    clock_admitted: bool,
) -> Result<SessionCancellation, SessionCancellationError> {
    let context = root.session_context();
    let principal = authorize(authority)?;
    let root = ensure_agent_writable(context.root())?;
    let directory = root.join(SESSIONS_RELPATH);
    let lock_file = File::open(directory.join(SESSION_LOCK_FILE)).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            DeploymentSessionError::SessionUnknown
        } else {
            io_failure("session cancellation lock", &error)
        }
    })?;
    let lock = match SpoolLock::try_acquire(lock_file, Arc::new(HostSpoolIo)) {
        Ok(lock) => lock,
        Err(TryLockError::WouldBlock) => return Err(DeploymentSessionError::StoreLocked.into()),
        Err(TryLockError::Error(error)) => {
            return Err(io_failure("session cancellation lock", &error).into());
        }
    };
    // This guard remains alive through the final ROOT pin write. Native external effects cannot
    // change the approval's complete authority/effect prefix while session revocation commits.
    let deployment_locks = lock_deployment(&root)?;
    check_agent_access(&root, None, &|| false, Some(&deployment_locks))?;
    let pin_path = directory.join(SESSION_ROOT_PIN_FILE);
    let pin_bytes = read_bounded(&pin_path, MAX_PIN_BYTES)
        .map_err(|error| io_failure("session cancellation pin", &error))?
        .ok_or_else(|| DeploymentSessionError::StoreInvalid("session root pin missing".into()))?;
    let pin = std::str::from_utf8(&pin_bytes)
        .ok()
        .and_then(|text| ContentDigest::parse(text.trim_end()).ok())
        .ok_or_else(|| DeploymentSessionError::StoreInvalid("session root pin malformed".into()))?;
    let journal_path = directory.join(SESSION_JOURNAL_FILE);
    let bytes = read_bounded(&journal_path, MAX_SESSION_JOURNAL_BYTES)
        .map_err(|error| io_failure("session cancellation journal", &error))?
        .ok_or_else(|| DeploymentSessionError::StoreInvalid("session journal missing".into()))?;
    let limits = DurableSessionLimits::default();
    let recovered = inspect_session_bytes(&bytes, limits, WorkClaimLimits::default())?;
    let report = fss_ledger::recover_bytes(&bytes).map_err(DurableSessionError::from)?;
    if recovered.inspection.incomplete_tail.is_some()
        || (pin != report.last_root()
            && !report.records().iter().any(|record| record.root() == pin))
    {
        return Err(DurableSessionError::RootMismatch.into());
    }
    // Bind the actor before revealing any workspace, plan or prior cancellation metadata.
    let retained = recovered
        .sessions
        .iter()
        .find(|retained| {
            retained.session.session_id == *session_id && retained.session.principal_id == principal
        })
        .ok_or(DeploymentSessionError::SessionUnknown)?;
    if retained.basis != fss_core::reference_contract_basis() {
        return Err(
            DeploymentSessionError::SessionStale("session contract basis differs".into()).into(),
        );
    }
    let session = retained.session.clone();
    if authority.anchor_universe
        != ContentDigest::sha256(session.current_anchor.site_lineage.as_bytes())
    {
        return Err(SessionCancellationError::Unauthorized);
    }
    let history = DeploymentHistory::read(&root, &OrientLimits::default())
        .map_err(DeploymentSessionError::from)?;
    if history.site_lineage() != session.current_anchor.site_lineage {
        return Err(SessionCancellationError::Unauthorized);
    }
    let previous = retained_receipt(&report, &principal, session_id)?;
    if retained.closed && previous.is_none() {
        return Err(DeploymentSessionError::SessionUnknown.into());
    }
    let runtime_now = if context.is_runtime() {
        let head = history
            .snapshot_at(history.head())
            .map_err(DeploymentSessionError::from)?;
        Some(context.now(&head, &principal)?)
    } else {
        None
    };
    if let Some(now) = runtime_now {
        if previous.is_none()
            && !retained.closed
            && ((!clock_admitted && approval.is_none())
                || now < retained.last_observed_at
                || now.0 >= session.expires_at_ns)
        {
            // A live preview first retains its clock observation. Re-read the exact admitted
            // prefix before computing approval, so a later commit can approve that stable
            // checkpoint while independently checking fresh runtime expiry. Expiry/refusal
            // transitions are pinned even when no approval is supplied.
            let store = DurableSessionStore::open_existing_with_coordination(
                &journal_path,
                report.last_root(),
                limits,
                WorkClaimLimits::default(),
            )
            .map_err(DeploymentSessionError::clock_writer_open)?;
            let mut journal = SessionJournal {
                root: root.clone(),
                directory: directory.clone(),
                store,
                _lock: lock,
            };
            deployment_locks.verify(&root)?;
            let admitted = journal.admit(&principal, session_id, now);
            drop(journal);
            drop(deployment_locks);
            admitted?;
            return cancel_session_in(context, session_id, authority, approval, true);
        }
        if now < retained.last_observed_at {
            return Err(DeploymentSessionError::SessionStale(
                "runtime session clock regressed below the durable watermark".into(),
            )
            .into());
        }
    }
    let workspace = recovered
        .workspace_revisions
        .iter()
        .filter(|revision| revision.capsule().session_id == *session_id)
        .max_by_key(|revision| revision.capsule().revision)
        .cloned()
        .ok_or_else(|| DeploymentSessionError::StoreInvalid("session workspace missing".into()))?;
    let (plan, previous) = if let Some(receipt) = previous {
        // ubs:ignore[rust.security.constant-time-compare] Both sides are public canonical record digests.
        if !retained.closed || receipt.plan.session_digest != session.session_digest() {
            return Err(DurableSessionError::InvalidHistory.into());
        }
        (receipt.plan.clone(), Some(receipt))
    } else {
        if retained.closed {
            return Err(DeploymentSessionError::SessionUnknown.into());
        }
        let head = history
            .snapshot_at(history.head())
            .map_err(DeploymentSessionError::from)?;
        let now = runtime_now.unwrap_or_else(|| evidence_now(&head));
        if session.current_anchor.site_lineage != head.site_lineage
            || now.0 < retained.last_observed_at.0
            || now.0 >= session.expires_at_ns
        {
            return Err(DeploymentSessionError::SessionUnknown.into());
        }
        let (basis_anchor, authority_root, effect_root) =
            history.roots_at(history.head()).ok_or_else(|| {
                DeploymentSessionError::StoreInvalid("deployment prefix missing".into())
            })?;
        let briefs = plan::plan_briefs(&root, &head, &session.mission_id, &principal)?;
        let operations: BTreeSet<_> = briefs
            .iter()
            .map(|brief| brief.operation_id.as_str())
            .collect();
        let carried: BTreeSet<_> = workspace
            .capsule()
            .open_obligations
            .iter()
            .cloned()
            .collect();
        // A carried workspace entry is historical cognition, not proof that an obligation is
        // still pending. Keep missing entries explicitly unresolved; exclude those whose
        // terminal state is already proved by the complete current effect prefix.
        let mut unresolved: BTreeSet<_> = carried
            .iter()
            .filter(|id| {
                !head
                    .obligations
                    .iter()
                    .any(|obligation| obligation.obligation_id.as_str() == id.as_str())
            })
            .cloned()
            .collect();
        for obligation in head.open_obligations() {
            if operations.contains(obligation.operation_id.as_str())
                || carried.contains(obligation.obligation_id.as_str())
            {
                unresolved.insert(obligation.obligation_id.as_str().to_owned());
            }
        }
        let plan = SessionCancellationPlan {
            session_id: session_id.clone(),
            principal: principal.clone(),
            session_digest: session.session_digest(),
            checkpoint_digest: recovered.inspection.checkpoint_digest,
            journal_root: report.last_root(),
            basis_anchor,
            authority_root,
            effect_root,
            // The approval binds the retained clock checkpoint, not the next host sample.
            // Fresh `now` above still gates the commit; a changing wall clock cannot make
            // every otherwise exact approval stale, and no approval can extend the lease.
            observed_at: if context.is_runtime() {
                retained.last_observed_at
            } else {
                now
            },
            unresolved_obligations: unresolved.into_iter().collect(),
            retained_plans: briefs.into_iter().map(|brief| brief.plan_id).collect(),
        };
        (plan, None)
    };
    let exact = plan.approval_digest()?;
    // ubs:ignore[rust.security.constant-time-compare] The preview publishes this digest. authorize checks the live grant.
    if approval.is_some_and(|approved| approved != exact) {
        return Err(SessionCancellationError::ApprovalMismatch);
    }
    authorize(authority)?;
    check_agent_access(&root, None, &|| false, Some(&deployment_locks))?;
    if read_bounded(&journal_path, MAX_SESSION_JOURNAL_BYTES)
        .map_err(|error| io_failure("session cancellation verification", &error))?
        .as_deref()
        != Some(bytes.as_slice())
        || read_bounded(&pin_path, MAX_PIN_BYTES)
            .map_err(|error| io_failure("session cancellation pin verification", &error))?
            .as_deref()
            != Some(pin_bytes.as_slice())
    {
        return Err(DurableSessionError::RootMismatch.into());
    }
    deployment_locks.verify(&root)?;
    if approval.is_none() {
        return Ok(SessionCancellation {
            session,
            workspace,
            plan,
            outcome: if previous.is_some() {
                SessionCancellationOutcome::AlreadyCancelled
            } else {
                SessionCancellationOutcome::Proposed
            },
            receipt: previous,
            pin_repair_pending: pin != report.last_root(),
        });
    }
    // Open an existing verified prefix only. No initialization, expiry or implicit pin repair.
    let store = DurableSessionStore::open_existing_with_coordination(
        &journal_path,
        report.last_root(),
        limits,
        WorkClaimLimits::default(),
    )?;
    deployment_locks.verify(&root)?;
    let mut journal = SessionJournal {
        root,
        directory,
        store,
        _lock: lock,
    };
    let (receipt, outcome) = match previous {
        Some(receipt) => (receipt, SessionCancellationOutcome::AlreadyCancelled),
        None => (
            journal
                .store
                .cancel_session_authority(&plan)
                .map_err(|_| SessionCancellationError::CommitUncertain)?,
            SessionCancellationOutcome::Cancelled,
        ),
    };
    let pin_repair_pending = journal.pin(Some(pin)).is_err();
    Ok(SessionCancellation {
        session,
        workspace,
        plan,
        outcome,
        receipt: Some(receipt),
        pin_repair_pending,
    })
}
