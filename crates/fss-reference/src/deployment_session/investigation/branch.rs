#![forbid(unsafe_code)]
//! A one-change private branch over an exact, authorized case revision (FSS-225).
//!
//! The owner retains the opaque branch in memory. Draft and review perform ordinary admitted
//! case reads, so runtime clock and expiry records remain durable. The proposed change is never
//! part of those reads. Dropping the branch discards the speculation. Only an explicit publish
//! may submit it to the existing AOP-006 journal, which remains the sole shared case history.

use super::super::SessionRoot;
use super::{
    AgentSession, CaseAction, CaseAnswer, ContentDigest, DeploymentSessionError,
    InvestigateRequest, InvestigationChange, InvestigationError, InvestigationRevision,
    PrincipalId, SessionId, TimestampNs, digest_of, encode_action, investigate, investigate_bound,
};
use crate::agent_session::checkpoint::journal::coordination::investigations::CAPABILITY_INVESTIGATE;
use fss_core::CaseId;

/// Observable reasons an owner must reconsider a proposed edit before publishing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BranchConflict {
    /// The authorized shared head has changed since the branch was created.
    RevisionChanged,
    /// The committed workspace has advanced, including at an unchanged evidence anchor.
    WorkspaceChanged,
    /// The live session projection, generation or budget changed.
    SessionChanged,
    /// Evidence advanced or the case no longer matches the current contract and anchor.
    StaleBasis,
    /// The typed change is no longer admissible, for example at the decision deadline.
    Transition(InvestigationError),
}

impl BranchConflict {
    fn refusal(self) -> InvestigationError {
        match self {
            Self::RevisionChanged => InvestigationError::StaleRevision,
            Self::SessionChanged | Self::WorkspaceChanged | Self::StaleBasis => {
                InvestigationError::StaleBasis
            }
            Self::Transition(error) => error,
        }
    }
}

/// Immutable, session-local speculative change. There is deliberately no shared enumeration,
/// raw serialization or diagnostic dump of draft content.
pub struct PrivateCaseBranch {
    request: InvestigateRequest,
    session_digest: ContentDigest,
    workspace_digest: ContentDigest,
    digest: ContentDigest,
}

/// A proposal with its authorized board snapshot and all observed conflicts.
/// The owner must name the exact proposal again to opt in to publication.
pub struct CaseBranchReview<'a> {
    branch: &'a PrivateCaseBranch,
    board: CaseAnswer,
    conflicts: Vec<BranchConflict>,
}

fn inspect(
    root: impl SessionRoot,
    request: &InvestigateRequest,
) -> Result<CaseAnswer, DeploymentSessionError> {
    let CaseAction::Change { case_id, .. } = &request.action else {
        return Err(DeploymentSessionError::CaseRefused(
            InvestigationError::InvalidTransition,
        ));
    };
    CaseId::parse(case_id)
        .map_err(|_| DeploymentSessionError::CaseRefused(InvestigationError::InvalidRecord))?;
    investigate(
        root,
        &InvestigateRequest {
            principal: request.principal.clone(),
            session_id: request.session_id.clone(),
            action: CaseAction::Inspect {
                case_id: case_id.clone(),
                revision: None,
            },
        },
    )
}

impl PrivateCaseBranch {
    /// Validate one proposed `CaseAction::Change` without appending a shared case revision.
    /// As with direct changes, the evidence owner must have authorized any cited digest.
    pub fn draft(
        root: impl SessionRoot,
        request: &InvestigateRequest,
    ) -> Result<Self, DeploymentSessionError> {
        let board = inspect(root, request)?;
        let session_digest = board.session.session_digest();
        let workspace_digest = board.workspace_digest;
        // Apply the same bounded field and transition checks before retaining caller input.
        let conflicts = conflicts(
            request,
            &board.session,
            board.head_moved,
            &board.cases,
            board.now,
        )
        .map_err(DeploymentSessionError::CaseRefused)?;
        if let Some(conflict) = conflicts.first() {
            return Err(DeploymentSessionError::CaseRefused(conflict.refusal()));
        }
        let digest = digest_of("fss.reference_private_case_branch.v1", |encoder| {
            encoder.digest(session_digest);
            encoder.digest(workspace_digest);
            // Includes the complete predecessor, which commits to the contract, privacy
            // class, mission and evidence anchor, and the exact typed edit.
            encode_action(encoder, &request.action);
        });
        Ok(Self {
            request: request.clone(),
            session_digest,
            workspace_digest,
            digest,
        })
    }

    fn owner(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<(), DeploymentSessionError> {
        if principal != &self.request.principal || session != &self.request.session_id {
            return Err(DeploymentSessionError::CaseRefused(
                InvestigationError::Unavailable,
            ));
        }
        Ok(())
    }

    /// Reopen the shared case as the caller. A peer's permission to inspect the board
    /// does not entitle that peer to inspect this session's draft.
    pub fn review(
        &self,
        root: impl SessionRoot,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<CaseBranchReview<'_>, DeploymentSessionError> {
        self.owner(principal, session)?;
        let board = inspect(root, &self.request)?;
        let conflicts = self
            .check(
                &board.session,
                board.workspace_digest,
                board.head_moved,
                &board.cases,
                board.now,
            )
            .map_err(DeploymentSessionError::CaseRefused)?;
        Ok(CaseBranchReview {
            branch: self,
            board,
            conflicts,
        })
    }

    fn check(
        &self,
        session: &AgentSession,
        workspace: ContentDigest,
        head_moved: bool,
        cases: &[InvestigationRevision],
        now: TimestampNs,
    ) -> Result<Vec<BranchConflict>, InvestigationError> {
        let mut reasons = conflicts(&self.request, session, head_moved, cases, now)?;
        if workspace != self.workspace_digest {
            reasons.push(BranchConflict::WorkspaceChanged);
        }
        if session.session_digest() != self.session_digest {
            reasons.push(BranchConflict::SessionChanged);
        }
        Ok(reasons)
    }

    pub(super) fn admit(
        &self,
        session: &AgentSession,
        workspace: ContentDigest,
        head_moved: bool,
        cases: &[InvestigationRevision],
        now: TimestampNs,
    ) -> Result<(), InvestigationError> {
        let reasons = self.check(session, workspace, head_moved, cases, now)?;
        match reasons.first() {
            Some(reason) => Err(reason.refusal()),
            None => Ok(()),
        }
    }
}

fn conflicts(
    request: &InvestigateRequest,
    session: &AgentSession,
    head_moved: bool,
    cases: &[InvestigationRevision],
    now: TimestampNs,
) -> Result<Vec<BranchConflict>, InvestigationError> {
    let CaseAction::Change {
        case_id,
        expected,
        change,
    } = &request.action
    else {
        return Err(InvestigationError::InvalidTransition);
    };
    if session.session_id != request.session_id || session.principal_id != request.principal {
        return Err(InvestigationError::Unavailable);
    }
    if !session.capabilities.contains(CAPABILITY_INVESTIGATE) {
        return Err(InvestigationError::Denied);
    }
    let head = cases
        .iter()
        .find(|case| case.record().investigation_id == *case_id)
        .ok_or(InvestigationError::Unavailable)?;
    let mut reasons = Vec::new();
    if head.digest() != *expected {
        reasons.push(BranchConflict::RevisionChanged);
    }
    if head_moved
        || head.record().basis_anchor != session.current_anchor
        || head.record().contract_basis != fss_core::reference_contract_basis()
    {
        reasons.push(BranchConflict::StaleBasis);
    }
    // Never try an old edit against a different revision, even for a preview.
    if reasons.is_empty()
        && let Err(error) = head.check_private_change(change, now)
    {
        reasons.push(BranchConflict::Transition(error));
    }
    Ok(reasons)
}

impl CaseBranchReview<'_> {
    /// Identity of the immutable edit and its original basis, stable across review retries.
    #[must_use]
    pub const fn digest(&self) -> ContentDigest {
        self.branch.digest
    }

    /// Current admitted board, including its situation, decision basis and root.
    #[must_use]
    pub const fn board(&self) -> &CaseAnswer {
        &self.board
    }

    /// Ordered conflict report. A changed basis requires a new branch.
    #[must_use]
    pub fn conflicts(&self) -> &[BranchConflict] {
        &self.conflicts
    }

    /// Only a current, conflict-free review exposes the private proposal.
    #[must_use]
    pub fn change(&self) -> Option<&InvestigationChange> {
        match &self.branch.request.action {
            CaseAction::Change { change, .. } if self.conflicts.is_empty() => Some(change),
            _ => None,
        }
    }

    /// Explicitly submit this reviewed change. Recheck the session, workspace, deadline,
    /// evidence and predecessor under journal ownership. Never rebase a losing writer.
    pub fn publish(
        &self,
        root: impl SessionRoot,
        principal: &PrincipalId,
        session: &SessionId,
        expected_proposal: ContentDigest,
    ) -> Result<CaseAnswer, DeploymentSessionError> {
        self.branch.owner(principal, session)?;
        if self.digest() != expected_proposal {
            return Err(DeploymentSessionError::CaseRefused(
                InvestigationError::Conflict,
            ));
        }
        if let Some(reason) = self.conflicts.first() {
            return Err(DeploymentSessionError::CaseRefused(reason.refusal()));
        }
        investigate_bound(root, &self.branch.request, Some(self.branch))
    }
}
