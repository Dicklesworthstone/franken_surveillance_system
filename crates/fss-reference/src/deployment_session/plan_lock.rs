#![forbid(unsafe_code)]
//! Read the authority and effect heads under their existing writers for AOP-007.

use super::cancellation::{DeploymentLocks, lock_plan};
use super::episode::{CloseRequest, ClosedPlan};
use super::mission::{MissionAnswer, MissionError, MissionRequest};
use super::*;
use fss_core::ExecutionEpisode;

/// One local plan command. No deployment initialization, effect recovery or dispatch.
/// The session journal and immutable publications retain their own exclusive writers.
pub struct PlanDeployment<'a> {
    pub(super) context: SessionContext<'a>,
    pub(super) root: PathBuf,
    locks: Option<PlanLocks>,
}

struct PlanLocks {
    owners: DeploymentLocks<File>,
    budget: MetadataReadBudget,
    epochs: Option<fs::Metadata>,
}

fn epoch_directory(root: &Path) -> Result<fs::Metadata, DeploymentSessionError> {
    fs::symlink_metadata(root.join("ledger/epochs"))
        .ok()
        .filter(fs::Metadata::is_dir)
        .ok_or_else(|| {
            DeploymentSessionError::StoreInvalid("missing native epoch directory".into())
        })
}

impl PlanLocks {
    fn verify(&self, root: &Path) -> Result<(), DeploymentSessionError> {
        self.owners.verify_plan(root).map_err(|error| {
            if self.budget.exhausted() {
                DeploymentSessionError::PlanVerificationBudget
            } else {
                error
            }
        })?;
        // The epoch ledger already excludes writers with ledger/LOCK. Also reject
        // replacement of a directory entry, including exchange for identical bytes.
        if let Some(admitted) = &self.epochs {
            let current = epoch_directory(root)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
                if identity(admitted) != identity(&current) {
                    return Err(DeploymentSessionError::StoreInvalid(
                        "native epoch directory changed while locked".into(),
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = (admitted, current);
        }
        Ok(())
    }
}

impl<'a> PlanDeployment<'a> {
    /// Pin an existing deployment for one closure or mission command. Refuse contention
    /// immediately, including when only a separate effects writer is active.
    pub fn lock(context: SessionContext<'a>) -> Result<Self, DeploymentSessionError> {
        let root = admit_agent_writer_paths(context.root())?;
        check_markers(&root)?;
        let budget = MetadataReadBudget::default();
        let owners = lock_plan(&root, &budget)?;
        let epochs = owners
            .native_plan(&root)
            .then(|| epoch_directory(&root))
            .transpose()?;
        check_agent_access(&root, Some(&budget), &|| false, None).map_err(|error| {
            if budget.exhausted() {
                DeploymentSessionError::PlanVerificationBudget
            } else {
                error
            }
        })?;
        let locks = PlanLocks {
            owners,
            budget,
            epochs,
        };
        locks.verify(&root)?;
        Ok(Self {
            context,
            root,
            locks: Some(locks),
        })
    }

    // The original direct library entry points require an existing outer writer.
    // Reacquiring its own file would make an admitted writer contend with itself.
    pub(super) fn caller_held(context: SessionContext<'a>) -> Self {
        Self {
            context,
            root: context.root().to_owned(),
            locks: None,
        }
    }

    /// Record or recover one terminal episode, retaining the locks through the session pin.
    pub fn close(
        self,
        request: &CloseRequest,
        render: &dyn Fn(&ExecutionEpisode) -> String,
    ) -> Result<ClosedPlan, DeploymentSessionError> {
        episode::close_held(&self, request, render)
    }

    /// Bind or assess the selected plan at this deployment's verified head.
    pub fn mission(self, request: &MissionRequest) -> Result<MissionAnswer, MissionError> {
        mission::execute_held(&self, request)
    }

    pub(super) fn verify(&self) -> Result<(), DeploymentSessionError> {
        if let Some(locks) = &self.locks {
            check_markers(&self.root)?;
            locks.verify(&self.root)?;
        }
        Ok(())
    }

    /// A long lookup or an episode renderer may outlive the admitted lease.
    /// Recheck the owner's time and persist any expiry before a new publication.
    pub(super) fn checkpoint(
        &self,
        history: &DeploymentHistory,
        head: &DeploymentSnapshot,
        journal: &mut SessionJournal,
        session: &AgentSession,
        admitted: TimestampNs,
    ) -> Result<TimestampNs, DeploymentSessionError> {
        let now = self.context.now(head, &session.principal_id)?;
        self.revalidate(history)?;
        if now < admitted {
            return Err(SessionTimeError::Uncertain.into());
        }
        if now != admitted {
            let live = journal.admit(&session.principal_id, &session.session_id, now)?;
            if &live != session {
                return Err(DeploymentSessionError::SessionStale(
                    "the planning session changed before publication".into(),
                ));
            }
            self.verify()?;
        }
        Ok(now)
    }

    /// A clock or renderer is supplied by the caller. Recheck the full committed
    /// prefix after it returns, before accepting a clock transition or publishing.
    pub(super) fn revalidate(
        &self,
        history: &DeploymentHistory,
    ) -> Result<(), DeploymentSessionError> {
        self.verify()?;
        let Some(locks) = &self.locks else {
            return Ok(());
        };
        let changed = || {
            DeploymentSessionError::StoreInvalid(
                "deployment authority or effect history changed or requires recovery".into(),
            )
        };
        let current = DeploymentHistory::read_metadata(&self.root, history.limits(), &locks.budget)
            .map_err(|_| {
                if locks.budget.exhausted() {
                    DeploymentSessionError::PlanVerificationBudget
                } else {
                    changed()
                }
            })?;
        let head = history.head();
        if head.effect_records.is_none()
            || history.has_uncommitted_tail()
            || current.has_uncommitted_tail()
            || history.roots_at(head).is_none()
            || !history.same_committed_basis(&current)
        {
            return Err(changed());
        }
        self.verify()
    }
}

fn check_markers(root: &Path) -> Result<(), DeploymentSessionError> {
    for marker in [
        crate::deployment_backup::RESTORE_INCOMPLETE_FILENAME,
        crate::migration::MIGRATE_INCOMPLETE_FILENAME,
        crate::doctor::QUICKSTART_PENDING_FILENAME,
    ] {
        match fs::symlink_metadata(root.join(marker)) {
            Ok(_) => {
                return Err(DeploymentSessionError::StoreInvalid(
                    INCOMPLETE_RECOVERY.into(),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_failure("deployment admission marker", &error)),
        }
    }
    Ok(())
}
