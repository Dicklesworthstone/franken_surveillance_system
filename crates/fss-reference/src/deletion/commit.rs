#![forbid(unsafe_code)]
//! `CAP-DELETE-COMMIT-001`: revalidate, record, retract, unlink, verify, complete.
//!
//! Order (root-last, reversed for removal):
//!
//! 1. Revalidate: the plan digest must equal the plan recomputed against the current head, and
//!    the approval must be its exact approval. Any change is a stale plan; any blocker refuses.
//!    Nothing is written before this point.
//! 2. Stage the sealed plan and append its deletion record. This denies reads of the entire
//!    closure immediately. Publish every tombstone and root retraction in deterministic bounded
//!    batches before unlinking anything; small plans retain their original single batch.
//!    A partial authority prefix is resumable deletion, never completion.
//! 3. Unlink each retracted root record (roots directory fsynced), then each deletable object
//!    and its verification hold (spool directories fsynced).
//! 4. Verify that no removed name is still present, then stage and append the completion record.
//!
//! Every step is idempotent: a rerun after an interruption at any point finds the durable record,
//! skips what is already gone and appends byte-identical completion bytes exactly once.
//! Retention supplies its exact scope for fresh lookup, but uses this same write/recovery path.

mod batches;

use std::collections::BTreeSet;

use fss_core::{BatchId, ContentDigest, EvidenceDelta, ObjectId, Plane};
use fss_publication::{ROOT_RETRACTION_FAMILY, SlotName, root_reachability_object_id};

use super::index::DeletionIndex;
use super::plan::{DeletionCompletion, DeletionPlan, MAX_DELETION_RECORD_BYTES, approval_digest};
use super::walk::Universe;
use super::{
    DeletionError, DeletionScope, STAGE_DELETION_COMPLETE, STAGE_DELETION_COMPLETION_STAGED,
    STAGE_DELETION_OBJECT_REMOVED, STAGE_DELETION_PLAN_STAGED, STAGE_DELETION_RECORD_APPENDED,
    STAGE_DELETION_REVALIDATED, STAGE_DELETION_ROOT_RETRACTED,
};
use crate::reference_deployment::{
    FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD, FAMILY_DELETION_TOMBSTONE,
};
use crate::{ReferenceDeployment, ReplayCx};

/// How a commit call ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    /// This call recorded, applied and completed the plan.
    Completed,
    /// A durable deletion record existed; this call finished it.
    Resumed,
    /// The completion record was already durable; nothing was written.
    AlreadyComplete,
}

impl CommitOutcome {
    /// Stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Resumed => "resumed",
            Self::AlreadyComplete => "already_complete",
        }
    }
}

/// Result of [`super::commit_deletion`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
    /// How this call ended.
    pub outcome: CommitOutcome,
    /// Sealed plan identity.
    pub plan_digest: ContentDigest,
    /// The applied plan.
    pub plan: DeletionPlan,
    /// Completion record identity.
    pub completion_digest: ContentDigest,
    /// The completion record.
    pub completion: DeletionCompletion,
    /// Authority sequence after the call.
    pub authority_sequence: u64,
}

fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<(), DeletionError> {
    cx.checkpoint(stage)
        .map_err(|_| DeletionError::Cancelled { stage })
}

fn batch_id(text: String) -> Result<BatchId, DeletionError> {
    Ok(BatchId::parse(text)?)
}

/// The deletion record batch: record, tombstones and retractions, deterministic from the plan.
pub(super) fn record_deltas(
    plan: &DeletionPlan,
    plan_digest: ContentDigest,
) -> Result<Vec<EvidenceDelta>, DeletionError> {
    let mut deltas = Vec::with_capacity(plan.tombstones.len() + plan.retractions.len() + 1);
    deltas.push(EvidenceDelta {
        delta_id: format!("delta:deletion:{}", plan_digest.to_text()),
        family: FAMILY_DELETION_RECORD.to_owned(),
        object_id: ObjectId::parse(plan.record_object_id_of(plan_digest))?,
        prior_generation: None,
        new_generation: 1,
        validity: plan.validity,
        plane: Plane::Authority,
        payload_digest: plan_digest,
        witness_digest: None,
        operation_id: None,
    });
    for tombstone in &plan.tombstones {
        let next = tombstone
            .prior_generation
            .checked_add(1)
            .ok_or(DeletionError::Bound {
                limit: "object_generation",
            })?;
        deltas.push(EvidenceDelta {
            delta_id: format!("delta:deletion-tombstone:{}", tombstone.object_id),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id: ObjectId::parse(tombstone.object_id.clone())?,
            prior_generation: Some(tombstone.prior_generation),
            new_generation: next,
            validity: tombstone.validity,
            plane: tombstone.plane,
            payload_digest: plan_digest,
            witness_digest: None,
            operation_id: None,
        });
    }
    for retraction in &plan.retractions {
        let slot = SlotName::parse(&retraction.slot).map_err(|_| DeletionError::RecordMismatch)?;
        let object_id =
            root_reachability_object_id(&slot).map_err(|_| DeletionError::RecordMismatch)?;
        let new_generation = match retraction.prior_generation {
            Some(generation) => generation.checked_add(1).ok_or(DeletionError::Bound {
                limit: "object_generation",
            })?,
            None => 1,
        };
        deltas.push(EvidenceDelta {
            delta_id: format!("delta:local-root-retraction:{}", retraction.slot),
            family: ROOT_RETRACTION_FAMILY.to_owned(),
            object_id,
            prior_generation: retraction.prior_generation,
            new_generation,
            validity: retraction.validity,
            plane: Plane::Authority,
            payload_digest: plan_digest,
            witness_digest: Some(retraction.root),
            operation_id: None,
        });
    }
    Ok(deltas)
}

/// Reconcile the closure walker's single-batch diagnostic with this writer's bounded protocol.
/// Only that capacity diagnostic can be discharged, and only after every planned batch fits.
/// Holds, open effects, unknown members and all other blockers are preserved verbatim. This is
/// used by both public planning and fresh digest-only lookup, so they seal identical plans.
pub(super) fn admit_plan(
    deployment: &ReferenceDeployment,
    plan: DeletionPlan,
    cx: &ReplayCx,
) -> Result<DeletionPlan, DeletionError> {
    admit_plan_at(super::inspection::Preparation::Writer(deployment), plan, cx)
}

pub(super) fn admit_plan_at(
    owner: super::inspection::Preparation<'_, '_>,
    plan: DeletionPlan,
    cx: &ReplayCx,
) -> Result<DeletionPlan, DeletionError> {
    if !plan
        .blockers
        .iter()
        .any(|finding| finding.kind == "tombstone_batch_bound")
    {
        return Ok(plan);
    }
    let mut candidate = plan.clone();
    candidate
        .blockers
        .retain(|finding| finding.kind != "tombstone_batch_bound");
    let digest = candidate.digest()?;
    match batches::build_at(owner, &candidate, digest, cx) {
        Ok(_) => Ok(candidate),
        // Keep the conservative, original diagnostic when even partitioning cannot fit.
        Err(DeletionError::Bound { .. }) => Ok(plan),
        Err(error) => Err(error),
    }
}

fn completion_delta(
    plan: &DeletionPlan,
    plan_digest: ContentDigest,
    completion_digest: ContentDigest,
) -> Result<EvidenceDelta, DeletionError> {
    Ok(EvidenceDelta {
        delta_id: format!("delta:deletion-complete:{}", plan_digest.to_text()),
        family: FAMILY_DELETION_COMPLETION.to_owned(),
        object_id: ObjectId::parse(plan.record_object_id_of(plan_digest))?,
        prior_generation: Some(1),
        new_generation: 2,
        validity: plan.validity,
        plane: Plane::Authority,
        payload_digest: completion_digest,
        witness_digest: Some(plan_digest),
        operation_id: None,
    })
}

/// Legacy digest-only lookup. Parameterized retention requests are supplied to commit_retention;
/// they cannot be inferred by enumerating all possible durations and current-time assertions.
fn current_plan(
    deployment: &ReferenceDeployment,
    index: &DeletionIndex,
    plan_digest: ContentDigest,
    cx: &ReplayCx,
) -> Result<DeletionPlan, DeletionError> {
    let holds = super::holds::HoldIndex::read(deployment, cx)?;
    let mut universe = Universe::scan(deployment, index, cx)?;
    for scope in universe.scopes(deployment) {
        let plan = super::retry::derive(
            &mut universe,
            cx,
            |digest, plan| plan.scope == scope && digest == plan_digest,
            |universe| {
                let plan = universe.plan(deployment, &scope)?;
                let plan = holds.protect(universe, deployment, plan, cx)?;
                admit_plan(deployment, plan, cx)
            },
        );
        let plan = match plan {
            Ok(plan) => plan,
            Err(DeletionError::ScopeEmpty(_)) => continue,
            Err(error) => return Err(error),
        };
        if plan.digest()? == plan_digest {
            return Ok(plan);
        }
    }
    Err(DeletionError::StalePlan(plan_digest))
}

pub(super) fn commit(
    deployment: &mut ReferenceDeployment,
    plan_digest: ContentDigest,
    approval: ContentDigest,
    principal: &str,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    commit_request(
        deployment,
        PlanRequest::Digest,
        plan_digest,
        approval,
        principal,
        cx,
    )
}

/// Explicit retention request, recomputed once before a fresh commit. Durable retries bind
/// the request already inside the retained plan and do not require deleted source bytes.
pub(super) fn commit_retention(
    deployment: &mut ReferenceDeployment,
    request: &super::retention::RetentionRequest,
    plan_digest: ContentDigest,
    approval: ContentDigest,
    principal: &str,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    commit_request(
        deployment,
        PlanRequest::Retention(request),
        plan_digest,
        approval,
        principal,
        cx,
    )
}

/// An explicit derivative-expiry request, with the same durable resume protocol as imports.
pub(super) fn commit_review_expiry(
    deployment: &mut ReferenceDeployment,
    request: &super::review_expiry::ReviewExpiryRequest,
    plan_digest: ContentDigest,
    approval: ContentDigest,
    principal: &str,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    commit_request(
        deployment,
        PlanRequest::ReviewExpiry(request),
        plan_digest,
        approval,
        principal,
        cx,
    )
}

enum PlanRequest<'a> {
    Digest,
    Retention(&'a super::retention::RetentionRequest),
    ReviewExpiry(&'a super::review_expiry::ReviewExpiryRequest),
}

impl PlanRequest<'_> {
    fn matches(&self, scope: &DeletionScope) -> bool {
        match self {
            Self::Digest => true,
            Self::Retention(request) => {
                matches!(scope, DeletionScope::Retention(selection) if selection.request() == *request)
            }
            Self::ReviewExpiry(request) => {
                matches!(scope, DeletionScope::ReviewExpiry(selection) if selection.request() == *request)
            }
        }
    }
}

fn commit_request(
    deployment: &mut ReferenceDeployment,
    requested: PlanRequest<'_>,
    plan_digest: ContentDigest,
    approval: ContentDigest,
    principal: &str,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    // A corrupt or shadowed hold is never interpreted as released, including on resume.
    super::holds::HoldIndex::read(deployment, cx)?;
    let index = DeletionIndex::read(deployment)?;
    if let Some(entry) = index.plan(plan_digest) {
        let plan = entry.plan.clone();
        if !requested.matches(&plan.scope) {
            return Err(DeletionError::StalePlan(plan_digest));
        }
        if approval_digest(plan_digest, &plan.site_lineage, principal)? != approval {
            return Err(DeletionError::ApprovalMismatch(approval));
        }
        if let Some(completion_digest) = entry.completion_digest {
            let bytes = deployment
                .publisher()
                .spool()
                .read_bounded(completion_digest, MAX_DELETION_RECORD_BYTES)?;
            let completion = DeletionCompletion::decode(&bytes, completion_digest)?;
            verify_completed_removal(deployment, &plan, cx)?;
            return Ok(CommitReceipt {
                outcome: CommitOutcome::AlreadyComplete,
                plan_digest,
                plan,
                completion_digest,
                completion,
                authority_sequence: deployment.current_anchor().commit_sequence,
            });
        }
        return apply(deployment, plan, plan_digest, CommitOutcome::Resumed, cx);
    }
    let plan = match requested {
        PlanRequest::Digest => current_plan(deployment, &index, plan_digest, cx)?,
        PlanRequest::Retention(request) => {
            super::retention::plan_retention(deployment, request, cx)?
                .deletion
                .ok_or(DeletionError::StalePlan(plan_digest))?
        }
        PlanRequest::ReviewExpiry(request) => {
            super::review_expiry::assess_review_expiry(deployment, request, cx)?
                .deletion
                .ok_or(DeletionError::StalePlan(plan_digest))?
        }
    };
    if plan.digest()? != plan_digest {
        return Err(DeletionError::StalePlan(plan_digest));
    }
    if plan.site_lineage != deployment.site_lineage()
        || approval_digest(plan_digest, &plan.site_lineage, principal)? != approval
    {
        return Err(DeletionError::ApprovalMismatch(approval));
    }
    if !plan.blockers.is_empty() {
        return Err(DeletionError::Blocked(plan.blockers));
    }
    checkpoint(cx, STAGE_DELETION_REVALIDATED)?;
    // Validate the whole authority publication, including completion, before the first write.
    let planned = batches::build(deployment, &plan, plan_digest, cx)?;
    let first = planned
        .into_iter()
        .next()
        .ok_or(DeletionError::RecordMismatch)?;
    for retraction in &plan.retractions {
        checkpoint(cx, STAGE_DELETION_REVALIDATED)?;
        deployment.publisher().spool().read(retraction.root)?;
    }
    let bytes = plan.canonical_bytes()?;
    let staged = deployment.stage_payload(&bytes)?;
    if staged != plan_digest {
        return Err(DeletionError::RecordMismatch);
    }
    checkpoint(cx, STAGE_DELETION_PLAN_STAGED)?;
    super::walk::revalidate_journal(deployment, &plan, plan_digest, false, cx)?;
    deployment.append_deletion_batch(first.id, first.deltas, vec![plan_digest], cx)?;
    checkpoint(cx, STAGE_DELETION_RECORD_APPENDED)?;
    apply(deployment, plan, plan_digest, CommitOutcome::Completed, cx)
}

/// Steps 3 and 4 against a durable deletion record. All scope kinds use the identical protocol.
fn apply(
    deployment: &mut ReferenceDeployment,
    plan: DeletionPlan,
    plan_digest: ContentDigest,
    outcome: CommitOutcome,
    cx: &ReplayCx,
) -> Result<CommitReceipt, DeletionError> {
    deployment.publisher_mut().verify_object(plan_digest)?;
    batches::finish(deployment, &plan, plan_digest, cx)?;
    super::walk::revalidate_journal(deployment, &plan, plan_digest, true, cx)?;
    for retraction in &plan.retractions {
        let slot = SlotName::parse(&retraction.slot).map_err(|_| DeletionError::RecordMismatch)?;
        if let Some(visible) = deployment.publisher().root(&slot)
            && visible.root != retraction.root
        {
            return Err(DeletionError::Incomplete {
                detail: format!(
                    "slot {} holds a root the deletion record does not name",
                    retraction.slot
                ),
            });
        }
        deployment
            .publisher_mut()
            .retract_root(&slot, plan_digest)?;
        checkpoint(cx, STAGE_DELETION_ROOT_RETRACTED)?;
    }
    for object in &plan.deletable {
        deployment
            .publisher_mut()
            .remove_deleted_object(object.digest, plan_digest)?;
        checkpoint(cx, STAGE_DELETION_OBJECT_REMOVED)?;
    }
    verify_removal(deployment, &plan, cx)?;
    let completion = DeletionCompletion::of(&plan)?;
    let completion_bytes = completion.canonical_bytes()?;
    let completion_digest = deployment.stage_payload(&completion_bytes)?;
    checkpoint(cx, STAGE_DELETION_COMPLETION_STAGED)?;
    deployment.append_deletion_batch(
        batch_id(DeletionPlan::completion_batch_id(plan_digest))?,
        vec![completion_delta(&plan, plan_digest, completion_digest)?],
        vec![completion_digest, plan_digest],
        cx,
    )?;
    // No fallible work after the completion record: cancellation cannot erase success.
    cx.checkpoint_post_commit(STAGE_DELETION_COMPLETE);
    Ok(CommitReceipt {
        outcome,
        plan_digest,
        plan,
        completion_digest,
        completion,
        authority_sequence: deployment.current_anchor().commit_sequence,
    })
}

/// The completion record attests to an earlier removal. A current claim of absence
/// also requires inspecting each name, including on an otherwise idempotent retry.
fn verify_removal(
    deployment: &ReferenceDeployment,
    plan: &DeletionPlan,
    cx: &ReplayCx,
) -> Result<(), DeletionError> {
    verify_removal_except(deployment, plan, &BTreeSet::new(), cx)
}

/// A later, separately approved review can regenerate the same screened bytes after expiry.
/// The old completion remains historical proof; it never authorizes unlinking the new owner's
/// payloads. Only exact payloads with a verified current issuance and custody get this exception.
/// New and resumed deletions still use the strict absence check above.
fn verify_completed_removal(
    deployment: &ReferenceDeployment,
    plan: &DeletionPlan,
    cx: &ReplayCx,
) -> Result<(), DeletionError> {
    let DeletionScope::ReviewExpiry(selection) = &plan.scope else {
        return verify_removal(deployment, plan, cx);
    };
    let publisher = deployment.publisher();
    publisher.verify_deletion_directories()?;
    let mut present = BTreeSet::new();
    for object in &plan.deletable {
        checkpoint(cx, super::STAGE_DELETION_SCAN)?;
        if publisher.spool().state(object.digest).is_some()
            || publisher.object_name_present(object.digest)
        {
            present.insert(object.digest);
        }
    }
    let mut reissued = super::review_expiry::verify_reissued_payloads(deployment, &present, cx)?;
    // A payload identity can never excuse the old publication or grant metadata, even if
    // some later object names the same content digest in a different role.
    for candidate in selection.candidates() {
        reissued.remove(&candidate.root());
        reissued.remove(&candidate.record_digest());
    }
    for retraction in &plan.retractions {
        reissued.remove(&retraction.root);
    }
    verify_removal_except(deployment, plan, &reissued, cx)
}

fn verify_removal_except(
    deployment: &ReferenceDeployment,
    plan: &DeletionPlan,
    reissued: &BTreeSet<ContentDigest>,
    cx: &ReplayCx,
) -> Result<(), DeletionError> {
    let publisher = deployment.publisher();
    publisher.verify_deletion_directories()?;
    for object in &plan.deletable {
        checkpoint(cx, super::STAGE_DELETION_SCAN)?;
        if !reissued.contains(&object.digest)
            && (publisher.spool().state(object.digest).is_some()
                || publisher.object_name_present(object.digest))
        {
            return Err(DeletionError::Incomplete {
                detail: format!("cannot verify absence of {} from the spool", object.digest),
            });
        }
    }
    for retraction in &plan.retractions {
        checkpoint(cx, super::STAGE_DELETION_SCAN)?;
        let slot = SlotName::parse(&retraction.slot).map_err(|_| DeletionError::RecordMismatch)?;
        if publisher.root(&slot).is_some() || publisher.root_record_name_present(&slot)? {
            return Err(DeletionError::Incomplete {
                detail: format!("root record for {} is still present", retraction.slot),
            });
        }
    }
    Ok(())
}
