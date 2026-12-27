#![forbid(unsafe_code)]
//! Graph-complete deletion closure of one retained file, RTP or ONVIF metadata import, or of
//! every retained import of one
//! sensor or one event (FSS-037, `CAP-DELETE-PREPARE-001`, `CAP-DELETE-COMMIT-001`,
//! `PUB-DELETE-001`).
//!
//! [`plan_deletion`] (one import) and [`plan_scope_deletion`] (a [`DeletionScope`]) are
//! read-only: each walks every retained reference of the deployment (the `walk` module documents
//! the rule) and returns a sealed, canonical, digest-bound
//! [`DeletionPlan`]: the closure units and why each was reached, the spool objects removed and
//! their bytes, the closure objects retained (shared with retained authority, or authority
//! history), the ledger tombstones and root retractions of the deletion record, the events whose
//! history is kept, the blockers, and the copies this deployment cannot delete or enumerate.
//!
//! [`commit_deletion`] revalidates the plan against the current head (any change is a stale plan),
//! appends the deletion record first, then unlinks, verifies and appends the completion record;
//! it resumes idempotently after an interruption at any point.
//!
//! What it proves and what it does not:
//!
//! - Bytes are unlinked from the local filesystem (`filesystem_unlink`). The spool is not
//!   encrypted, so nothing here is cryptographic erasure; filesystem-level recovery, snapshots,
//!   backups and device remanence are out of scope and stated so in every record.
//! - The ledger is append-only: batches that named deleted content stay; their objects get a
//!   `deletion_tombstone` successor and deleted digests resolve to the `deleted` availability.
//! - Events keep every committed revision. No new event revision is minted: a revision is a
//!   decision about the world under a decision path, while deletion changes custody, not the
//!   decision; availability stays orthogonal to knowledge state. Their evidence handles resolve
//!   to `deleted`, and `fss orient` / `fss explain` say so.
//! - Unknown copies are named, never ignored: the original input file, unrecorded operator
//!   exports, and any alert that may have been transmitted.
//! - A sensor or event scope ([`scope`]) is one plan over the union of its member imports'
//!   closures, bounded tombstone batches and one completion record, under the same commit, approval,
//!   stale-plan, tombstone-first and exactly-once guarantees. Evidence holds ([`holds`]) stay
//!   import-scoped: an active hold on any member import (or on an import whose held closure the
//!   scoped plan would touch) blocks the whole scoped plan.
//! - [`retention`] selects an exact age-eligible cohort under an explicit owner duration and
//!   current-time interval. Its v3 scope retains selection and timing provenance. It is one
//!   union deletion, never a chain of stale per-import approvals, and never releases holds.
//! - [`review_expiry`] applies the same explicit approval and hold rules to expired review
//!   derivatives, with a v4 scope that preserves original imports and immutable review metadata.

/// Deletion-owner adapter for durable belief verification.
pub mod belief;
mod commit;
/// Approval-gated preservation of retained imports and their shared derivative closures.
pub mod holds;
mod index;
/// Immutable policy and hold inspection that coexists with an active deployment writer.
pub mod inspection;
mod onvif;
mod plan;
/// Conservative age selection and exact, crash-resumable cleanup of completed recordings.
pub mod retention;
mod retry;
/// Owner-approved local expiry cleanup of retained review derivatives, preserving sources.
pub mod review_expiry;
mod rtp;
pub mod scope;
mod walk;

use std::fmt;

use fss_core::{ContentDigest, ContractError};
use fss_object::SpoolError;
use fss_publication::LocalPublicationError;

pub use commit::{CommitOutcome, CommitReceipt};
pub use index::{
    DeletionEntry, DeletionIndex, DeletionPublicationFailure, DeletionPublicationLimits,
    DeletionPublicationUsage, PreparedReferenceDeletion, ReferenceDeletionAuthority,
    ReferenceDeletionPayloadResolver, has_records,
};
pub use plan::{
    ClosureUnit, DELETION_APPROVAL_DOMAIN, DELETION_COMPLETION_DOMAIN, DELETION_MECHANISM,
    DELETION_OUT_OF_SCOPE, DELETION_PLAN_DOMAIN, DELETION_RETENTION_COMPLETION_DOMAIN,
    DELETION_RETENTION_PLAN_DOMAIN, DELETION_REVIEW_EXPIRY_COMPLETION_DOMAIN,
    DELETION_REVIEW_EXPIRY_PLAN_DOMAIN, DELETION_SCOPE_COMPLETION_DOMAIN,
    DELETION_SCOPE_PLAN_DOMAIN, DeletableObject, DeletionCompletion, DeletionPlan, EventReference,
    Finding, MAX_DELETION_RECORD_BYTES, ObjectTombstone, RetainedObject, RootRetraction,
    Unattributed, approval_digest,
};
pub use scope::DeletionScope;

use crate::{ReferenceDeployment, ReferenceError, ReplayCx};

const JOURNAL_KIND: &str = "observer_outcome_journal";

impl DeletionIndex {
    /// Exact outcome digests sealed by the committed deletion plans. This is
    /// disclosure evidence only, never authority to rewrite the sidecar.
    pub(crate) fn observer_residuals(&self) -> impl Iterator<Item = &str> {
        self.entries()
            .iter()
            .flat_map(|entry| &entry.plan.unknown_copies)
            .filter(|finding| finding.kind == JOURNAL_KIND)
            .map(|finding| finding.subject.as_str())
    }
}

/// Cooperative checkpoint of the read-only reference scan.
pub const STAGE_DELETION_SCAN: &str = "deletion:scan";
/// Bounded read and verification of the separately retained observer journal.
pub const STAGE_DELETION_OBSERVER: &str = "deletion:observer";
/// Cut point: plan revalidated and approved; nothing written yet.
pub const STAGE_DELETION_REVALIDATED: &str = "deletion:revalidated";
/// Cut point: sealed plan staged in custody; no authority yet.
pub const STAGE_DELETION_PLAN_STAGED: &str = "deletion:plan_staged";
/// Cut point: deletion plan is authoritative for the whole closure; no byte removed yet.
pub const STAGE_DELETION_RECORD_APPENDED: &str = "deletion:record_appended";
/// Cut point: after each verified authority batch, including reuse; unlinking has not begun.
pub const STAGE_DELETION_AUTHORITY_BATCH_APPENDED: &str = "deletion:authority_batch_appended";
/// Cut point: after each root record is unlinked.
pub const STAGE_DELETION_ROOT_RETRACTED: &str = "deletion:root_retracted";
/// Cut point: after each object is unlinked.
pub const STAGE_DELETION_OBJECT_REMOVED: &str = "deletion:object_removed";
/// Cut point: completion record staged; not yet appended.
pub const STAGE_DELETION_COMPLETION_STAGED: &str = "deletion:completion_staged";
/// Post-commit checkpoint after the completion record (never reported as a failure).
pub const STAGE_DELETION_COMPLETE: &str = "deletion:complete";
/// Every cut point of [`commit_deletion`], in execution order.
pub const DELETION_CUT_POINTS: &[&str] = &[
    STAGE_DELETION_REVALIDATED,
    STAGE_DELETION_PLAN_STAGED,
    STAGE_DELETION_RECORD_APPENDED,
    STAGE_DELETION_AUTHORITY_BATCH_APPENDED,
    STAGE_DELETION_ROOT_RETRACTED,
    STAGE_DELETION_OBJECT_REMOVED,
    STAGE_DELETION_COMPLETION_STAGED,
];

/// A refusal can leave a staged plan. Only the deletion record authorizes withdrawal.
#[derive(Debug)]
pub enum DeletionError {
    /// The import was already deleted; its evidence is `deleted`.
    EvidenceDeleted {
        /// Deleted import.
        import: ContentDigest,
        /// Plan that deleted it.
        plan: ContentDigest,
    },
    /// No completed, retained import has this identity.
    UnknownImport(ContentDigest),
    /// The scope reaches no completed, retained import; nothing was written.
    ScopeEmpty(String),
    /// No plan recomputed against the current head has this digest (stale or unknown).
    StalePlan(ContentDigest),
    /// The approval is not the exact approval of this plan for this principal.
    ApprovalMismatch(ContentDigest),
    /// The plan has blockers; nothing was written.
    Blocked(Vec<Finding>),
    /// A hard bound was exceeded.
    Bound {
        /// Bound name.
        limit: &'static str,
    },
    /// A retained record or source binding does not match its authoritative metadata.
    RecordMismatch,
    /// Cooperative cancellation at a cut point; rerun the commit to resume.
    Cancelled {
        /// Cut point reached.
        stage: &'static str,
    },
    /// Removal could not be verified; nothing claims completion. Rerun to resume.
    Incomplete {
        /// What is still present.
        detail: String,
    },
    /// Shared contract failure.
    Contract(ContractError),
    /// Deployment authority failure.
    Reference(ReferenceError),
    /// Local publication failure.
    Publication(LocalPublicationError),
    /// Spool custody failure.
    Spool(SpoolError),
    /// Hold state cannot be verified; no deletion may assume it is absent.
    Hold(Box<holds::HoldError>),
    /// A pinned retention policy is stale, disabled, missing or inconsistent.
    RetentionPolicy(Box<retention::policy::PolicyError>),
}

impl DeletionError {
    /// Registered stable identity (registries/ERRORS.md).
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::EvidenceDeleted { .. } => "ERR-EVIDENCE-DELETED-001",
            Self::UnknownImport(_) => "ERR-DELETION-IMPORT-UNKNOWN-001",
            Self::ScopeEmpty(_) => "ERR-DELETION-SCOPE-EMPTY-001",
            Self::StalePlan(_) => "ERR-DELETION-PLAN-STALE-001",
            Self::ApprovalMismatch(_) => "ERR-DELETION-APPROVAL-001",
            Self::Blocked(_) => "ERR-DELETION-BLOCKED-001",
            Self::Bound { .. } => "ERR-DELETION-BOUND-001",
            Self::Cancelled { .. } | Self::Incomplete { .. } => "ERR-DELETION-INCOMPLETE-001",
            Self::Hold(error) => error.stable_id(),
            Self::RetentionPolicy(error) => error.stable_id(),
            Self::RecordMismatch
            | Self::Contract(_)
            | Self::Reference(_)
            | Self::Publication(_)
            | Self::Spool(_) => "ERR-DELETION-STORAGE-001",
        }
    }
}

impl fmt::Display for DeletionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EvidenceDeleted { import, plan } => write!(
                f,
                "import {import} was deleted under deletion plan {plan}; its evidence is deleted"
            ),
            Self::UnknownImport(import) => {
                write!(f, "no completed retained import has identity {import}")
            }
            Self::ScopeEmpty(scope) => write!(
                f,
                "deletion scope {scope} reaches no completed retained import (unknown, or every \
                 member import is already deleted)"
            ),
            Self::StalePlan(plan) => write!(
                f,
                "no deletion plan recomputed against the current head has digest {plan}; the \
                 deployment changed since planning (or the plan is unknown): plan again"
            ),
            Self::ApprovalMismatch(approval) => write!(
                f,
                "approval {approval} is not the exact approval of this plan for this principal"
            ),
            Self::Blocked(blockers) => {
                write!(f, "deletion blocked by {} blocker(s):", blockers.len())?;
                for blocker in blockers {
                    write!(
                        f,
                        " [{} {}: {}]",
                        blocker.kind, blocker.subject, blocker.detail
                    )?;
                }
                Ok(())
            }
            Self::Bound { limit } => write!(f, "deletion bound exceeded: {limit}"),
            Self::RecordMismatch => f.write_str(
                "a retained record or source binding does not match its authoritative metadata",
            ),
            Self::Cancelled { stage } => write!(
                f,
                "deletion interrupted at {stage}; rerun the same commit to resume"
            ),
            Self::Incomplete { detail } => write!(
                f,
                "deletion not verified complete ({detail}); rerun the same commit to resume"
            ),
            Self::Contract(error) => write!(f, "contract error: {error}"),
            Self::Reference(error) => write!(f, "deployment error: {error}"),
            Self::Publication(error) => write!(f, "publication error: {error}"),
            Self::Spool(error) => write!(f, "spool error: {error}"),
            Self::Hold(error) => write!(f, "evidence hold: {error}"),
            Self::RetentionPolicy(error) => write!(f, "retention policy: {error}"),
        }
    }
}

impl std::error::Error for DeletionError {}
impl From<ContractError> for DeletionError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}
impl From<ReferenceError> for DeletionError {
    fn from(value: ReferenceError) -> Self {
        Self::Reference(value)
    }
}
impl From<LocalPublicationError> for DeletionError {
    fn from(value: LocalPublicationError) -> Self {
        Self::Publication(value)
    }
}
impl From<SpoolError> for DeletionError {
    fn from(value: SpoolError) -> Self {
        Self::Spool(value)
    }
}
impl From<holds::HoldError> for DeletionError {
    fn from(value: holds::HoldError) -> Self {
        Self::Hold(Box::new(value))
    }
}
impl From<retention::policy::PolicyError> for DeletionError {
    fn from(value: retention::policy::PolicyError) -> Self {
        Self::RetentionPolicy(Box::new(value))
    }
}

/// Computes the sealed deletion plan of `import` (`CAP-DELETE-PREPARE-001`). Writes nothing.
pub fn plan_deletion(
    deployment: &ReferenceDeployment,
    import: ContentDigest,
    cx: &ReplayCx,
) -> Result<DeletionPlan, DeletionError> {
    plan_scope_deletion(deployment, &DeletionScope::Import(import), cx)
}

/// Computes one union-closure plan. A retention scope is always recomputed against retained
/// metadata first: decoded or caller-supplied selections cannot grant authority by themselves.
pub fn plan_scope_deletion(
    deployment: &ReferenceDeployment,
    scope: &DeletionScope,
    cx: &ReplayCx,
) -> Result<DeletionPlan, DeletionError> {
    if let DeletionScope::Retention(selection) = scope
        && let Some(plan) = retention::revalidate_plan(deployment, selection, cx)?
    {
        return Ok(plan);
    }
    if let DeletionScope::ReviewExpiry(selection) = scope {
        return review_expiry::revalidate_plan(deployment, selection, cx);
    }
    let index = DeletionIndex::read(deployment)?;
    if let DeletionScope::Import(import) = scope
        && let Some(entry) = index.import(*import)
    {
        return Err(DeletionError::EvidenceDeleted {
            import: *import,
            plan: entry.plan_digest,
        });
    }
    let holds = holds::HoldIndex::read(deployment, cx)?;
    let mut universe = walk::Universe::scan(deployment, &index, cx)?;
    retry::derive(
        &mut universe,
        cx,
        |_, plan| &plan.scope == scope,
        |universe| {
            let plan = universe.plan(deployment, scope)?;
            let plan = holds.protect(universe, deployment, plan, cx)?;
            commit::admit_plan(deployment, plan, cx)
        },
    )
}

/// Executes a sealed plan under its exact approval (`CAP-DELETE-COMMIT-001`); resumes an
/// interrupted commit of the same plan. Fresh retention commits additionally supply their
/// explicit request through [`retention::commit_retention`]; durable retries need no source.
pub fn commit_deletion(
    deployment: &mut ReferenceDeployment,
    plan_digest: ContentDigest,
    approval: ContentDigest,
    principal: &str,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    commit::commit(deployment, plan_digest, approval, principal, cx)
}

#[cfg(test)]
mod tests;
