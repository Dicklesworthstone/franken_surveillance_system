#![forbid(unsafe_code)]
//! A read-only quote is also the first check on a submitted approval.
//! Only a matching, explicit commit can acquire the existing V1 writer.
//! Neither branch initializes storage or reconciles unrelated effects.

use super::InspectionFailure;
use crate::agent_orient::{CAPABILITY_PLAN_COMMIT, CAPABILITY_PLAN_PREPARE};
use crate::deletion::{
    holds::{self, CAP_HOLD_COMMIT, CAP_HOLD_PREPARE, HoldError, HoldReceipt, HoldRequest},
    retention::policy::{self, PolicyChangeRequest, PolicyError, PolicyReceipt},
};
use crate::retained_source::ImmutableRetainedSource;
pub(in crate::deletion) use crate::retained_source::RetainedSite as Preparation;
use crate::{ReferenceDeployment, ReferenceError, ReplayCx, RetainedSource};
use fss_core::{ContentDigest, ContextAuthority, LedgerAnchor};

/// The action must come from the explicitly selected operation.
#[derive(Clone, Copy, Debug)]
pub enum RetentionIntent {
    /// Return the exact prospective record without granting write access.
    Preview,
    /// Submit one approval for revalidation. A mismatch grants no preview.
    Commit(ContentDigest),
}

/// Bound request inputs for the installed operational interfaces.
pub struct RetentionRequestOwner<'a, 'io> {
    /// Existing, independently verified custody and nonrenewing budget.
    pub source: &'a ImmutableRetainedSource<'io>,
    /// Explicit principal, site and capabilities for this operation.
    pub authority: &'a ContextAuthority,
    /// Replay I/O scope of the request.
    pub cx: &'a ReplayCx,
    /// Determines whether a writer can be admitted at all.
    pub intent: RetentionIntent,
}

impl RetentionRequestOwner<'_, '_> {
    /// Prepare or submit an evidence hold. No evidence is removed.
    pub fn hold(&self, request: &HoldRequest) -> Result<(HoldReceipt, LedgerAnchor), HoldError> {
        self.apply(
            |owner| holds::prepare_hold(owner, request, self.authority, self.cx),
            |receipt| receipt.record.approval(),
            |writer, approved, cx| {
                holds::commit_checked_hold(writer, request, approved, self.authority, cx)
            },
            HoldError::StaleApproval,
        )
    }

    /// Prepare or submit a policy change. Adopting the policy never
    /// grants or performs a subsequent deletion.
    pub fn policy(
        &self,
        request: &PolicyChangeRequest,
    ) -> Result<(PolicyReceipt, LedgerAnchor), PolicyError> {
        self.apply(
            |owner| policy::prepare_policy(owner, request, self.authority, self.cx),
            |receipt| receipt.record.approval(),
            |writer, approved, cx| {
                policy::commit_checked_policy(writer, request, approved, self.authority, cx)
            },
            PolicyError::StaleApproval,
        )
    }

    fn apply<R, E: InspectionFailure + From<ReferenceError>>(
        &self,
        prepare: impl FnOnce(Preparation<'_, '_>) -> Result<R, E>,
        digest: impl FnOnce(&R) -> ContentDigest,
        commit: impl FnOnce(&mut ReferenceDeployment, ContentDigest, &ReplayCx) -> Result<R, E>,
        stale: E,
    ) -> Result<(R, LedgerAnchor), E> {
        let source = self.source;
        let authority = self.authority;
        let (operation, cap) = match self.intent {
            RetentionIntent::Preview => (CAPABILITY_PLAN_PREPARE, CAP_HOLD_PREPARE),
            RetentionIntent::Commit(_) => (CAPABILITY_PLAN_COMMIT, CAP_HOLD_COMMIT),
        };
        if authority.validate().is_err()
            || authority.cancellation_reason.is_some()
            || !authority.has_capability(operation)
            || !authority.has_capability(cap)
            || authority.principal != self.cx.io_authority().principal()
            || authority.principal != source.principal()
            || authority.principal.len() > 256
            || source.site_lineage().len() > 256
            || source.root() != self.cx.root_dir()
            || authority.anchor_universe != ContentDigest::sha256(source.site_lineage().as_bytes())
        {
            return Err(E::unauthorized());
        }
        if source.admission_cancelled() {
            return Err(E::cancelled());
        }
        let receipt = prepare(Preparation::Retained(source))?;
        source.revalidate_snapshot_metadata()?;
        source.revalidate()?;
        let RetentionIntent::Commit(approved) = self.intent else {
            return Ok((receipt, source.current_anchor().clone()));
        };
        if digest(&receipt) != approved {
            return Err(stale);
        }
        if source.recorded_publication_refusal().is_some() {
            return Err(E::unauthorized());
        }
        if source.admission_cancelled() {
            return Err(E::cancelled());
        }
        let write_cx = ReplayCx::from_context_authority_existing(authority, source.root())
            .map_err(|_| E::unauthorized())?;
        let result = (|| {
            let mut writer = ReferenceDeployment::open_existing_without_effect_reconciliation(
                source.root(),
                source.site_lineage(),
                &write_cx,
            )?;
            if writer.current_anchor() != source.current_anchor() {
                return Err(stale);
            }
            source.revalidate_snapshot_metadata()?;
            source.revalidate()?;
            let committed = commit(&mut writer, approved, &write_cx)?;
            Ok((committed, writer.current_anchor().clone()))
        })();
        write_cx.drain_and_finalize();
        result
    }
}
