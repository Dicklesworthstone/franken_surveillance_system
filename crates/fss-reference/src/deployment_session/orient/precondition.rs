#![forbid(unsafe_code)]
//! A workspace expectation can refuse a request. It grants no current
//! authority and cannot renew a lease, settle time or repair the journal.
use super::{
    Arc, ContentDigest, DeploymentSessionError, DurableSessionLimits, File, HostSpoolIo,
    MAX_PIN_BYTES, MAX_SESSION_JOURNAL_BYTES, MetadataReadBudget, Path, PathBuf, PrincipalId,
    SESSION_JOURNAL_FILE, SESSION_LOCK_FILE, SESSION_ROOT_PIN_FILE, SESSIONS_RELPATH, SessionId,
    SessionProjectionSnapshot, SessionTimeAuthority, SessionTimeError, SpoolLock, TryLockError,
    WorkClaimLimits, check_agent_access, io, io_failure, read_bounded,
};

/// Optional coordinates of the owner's last recorded workspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspacePrecondition {
    /// Exact current revision when supplied.
    pub revision: Option<u64>,
    /// Workspace decision required before a mutation. A read's expected
    /// output fingerprint is compared with its verified response instead.
    pub decision: Option<ContentDigest>,
}

/// The caller supplies time independently of any requested precondition.
#[derive(Clone, Copy)]
pub struct OperationalAdmission<'a> {
    /// Trusted runtime clock, absent only for deterministic replay.
    pub clock: Option<&'a dyn SessionTimeAuthority>,
    /// Checked under the same lock as the live operational session.
    pub workspace: Option<WorkspacePrecondition>,
}

impl WorkspacePrecondition {
    pub(super) fn verify(
        self,
        store: &SessionProjectionSnapshot,
        principal: &PrincipalId,
        id: &SessionId,
    ) -> Result<(), DeploymentSessionError> {
        let current = store.recorded_workspace(principal, id)?;
        let capsule = current.capsule();
        if self
            .revision
            .is_some_and(|expected| expected != capsule.revision)
            || self
                .decision
                .is_some_and(|expected| expected.to_text() != capsule.decision_digest)
        {
            return Err(DeploymentSessionError::SessionStale(
                "workspace precondition changed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Bounded preliminary comparison for a command with its own independent
    /// native admission. Operational requests check inside the owner instead.
    pub fn check_recorded(
        self,
        root: &Path,
        principal: &PrincipalId,
        id: &SessionId,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), DeploymentSessionError> {
        let budget = MetadataReadBudget::default();
        let prefix = LockedPrefix::read(root, &budget, Some(&budget), cancelled)?;
        self.verify(&prefix.store, principal, id)?;
        checkpoint(cancelled)
    }
}

fn checkpoint(cancelled: &dyn Fn() -> bool) -> Result<(), DeploymentSessionError> {
    if cancelled() {
        Err(SessionTimeError::Cancelled.into())
    } else {
        Ok(())
    }
}

/// The lock moves into the native clock writer only after admission.
pub(super) struct LockedPrefix {
    pub root: PathBuf,
    pub directory: PathBuf,
    pub lock: Option<SpoolLock>,
    pub guard_bytes: u64,
    pub guard_reads: u64,
    pub pin_path: PathBuf,
    pub pin_bytes: Vec<u8>,
    pub pin: ContentDigest,
    pub journal_path: PathBuf,
    pub bytes: Vec<u8>,
    pub store: SessionProjectionSnapshot,
}
pub(super) fn session_file(
    path: &Path,
    maximum: usize,
    budget: Option<&MetadataReadBudget>,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<Option<Vec<u8>>> {
    match budget {
        Some(budget) => budget.read_file(path, maximum, cancelled),
        None => read_bounded(path, maximum),
    }
}

impl LockedPrefix {
    pub fn read(
        path: &Path,
        allowance: &MetadataReadBudget,
        session_budget: Option<&MetadataReadBudget>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, DeploymentSessionError> {
        let checkpoint = || checkpoint(cancelled);
        let read_session_file =
            |path: &Path, maximum| session_file(path, maximum, session_budget, cancelled);
        let admission = |root: &Path| check_agent_access(root, Some(allowance), cancelled, None);
        checkpoint()?;
        let root = admission(path)?;
        checkpoint()?;
        let directory = root.join(SESSIONS_RELPATH);
        let lock_file = match File::open(directory.join(SESSION_LOCK_FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(DeploymentSessionError::SessionUnknown);
            }
            Err(error) => return Err(io_failure("read-only session lock", &error)),
        };
        checkpoint()?;
        let lock = Some(
            match SpoolLock::try_acquire(lock_file, Arc::new(HostSpoolIo)) {
                Ok(lock) => lock,
                Err(TryLockError::WouldBlock) => return Err(DeploymentSessionError::StoreLocked),
                Err(TryLockError::Error(error)) => {
                    return Err(io_failure("read-only session lock", &error));
                }
            },
        );
        checkpoint()?;
        let before = allowance.consumed();
        admission(&root)?;
        let after = allowance.consumed();
        let guard_bytes = after.0 - before.0;
        let guard_reads = after.1 - before.1;
        checkpoint()?;
        let pin_path = directory.join(SESSION_ROOT_PIN_FILE);
        let pin_bytes = read_session_file(&pin_path, MAX_PIN_BYTES)
            .map_err(|error| io_failure("session root pin", &error))?
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid(
                    "the existing session root pin is missing; explicit recovery is required"
                        .to_owned(),
                )
            })?;
        checkpoint()?;
        let pin = std::str::from_utf8(&pin_bytes)
            .ok()
            .and_then(|text| ContentDigest::parse(text.trim_end()).ok())
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid(
                    "the pinned session root is malformed".to_owned(),
                )
            })?;
        let journal_path = directory.join(SESSION_JOURNAL_FILE);
        let bytes = read_session_file(&journal_path, MAX_SESSION_JOURNAL_BYTES)
            .map_err(|error| io_failure("session journal", &error))?
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid(
                    "the pinned session journal is missing".to_owned(),
                )
            })?;
        checkpoint()?;
        let store = SessionProjectionSnapshot::from_bytes(
            &bytes,
            pin,
            DurableSessionLimits::default(),
            WorkClaimLimits::default(),
        )?;
        checkpoint()?;

        Ok(Self {
            root,
            directory,
            lock,
            guard_bytes,
            guard_reads,
            pin_path,
            pin_bytes,
            pin,
            journal_path,
            bytes,
            store,
        })
    }
}
