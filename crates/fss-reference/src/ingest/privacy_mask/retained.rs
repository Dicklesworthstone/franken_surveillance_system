#![forbid(unsafe_code)]
//! Quote the semantic policy, including native V2 records whose ledger
//! payload is a publication record rather than the policy itself.

use super::{
    MaskDeclaration, MaskDeclarationStatus, PrivacyMaskError, PrivacyMaskPolicy, approval_digest,
    current_mask_policies, declaration_over, declare_mask, mask_object_id, policy_read_error,
};
use crate::agent_orient::CAPABILITY_PLAN_COMMIT;
use crate::retained_source::ImmutableRetainedSource;
use crate::{ReferenceDeployment, ReplayCx, RetainedSource};
use fss_core::{ContentDigest, ContextAuthority, LedgerAnchor};

/// A checked, anchored request. The borrowed owner has no writer or
/// reconciliation handle. A preview without approval cannot commit.
pub struct RetainedMaskQuote<'a, 'owner> {
    source: &'a ImmutableRetainedSource<'owner>,
    declaration: MaskDeclaration,
    approved: Option<ContentDigest>,
}

/// Derive the exact V1 declaration over a verified V1, migrated or native
/// policy head. A retry can use the approval over the immediate predecessor.
/// No staging, writer lock, repair or effect reconciliation occurs here.
pub fn quote_retained_mask<'a, 'owner>(
    source: &'a ImmutableRetainedSource<'owner>,
    policy: &PrivacyMaskPolicy,
    approved: Option<ContentDigest>,
    cancelled: &dyn Fn() -> bool,
) -> Result<RetainedMaskQuote<'a, 'owner>, PrivacyMaskError> {
    if cancelled() {
        return Err(PrivacyMaskError::Cancelled);
    }
    let previous = current_mask_policies(source, Some(policy.sensor_id()), cancelled)?
        .next()
        .transpose()?;
    let mut declaration = declaration_over(policy, previous.as_ref());
    if let Some(approval) = approved
        && approval != declaration.approval
    {
        if declaration.status != MaskDeclarationStatus::AlreadyCurrent {
            return Err(PrivacyMaskError::StaleApproval(approval));
        }
        // current_mask_policies already verified the complete generation
        // chain. Only inspect the preceding policy for a genuine retry.
        let object = mask_object_id(policy.sensor_id())?;
        let head = declaration
            .generation
            .ok_or(PrivacyMaskError::InvalidRecord)?;
        let mut predecessor = None;
        if head > 1 {
            for delta in source
                .ledger()
                .batches()
                .iter()
                .rev()
                .flat_map(|b| b.deltas.iter().rev())
            {
                if cancelled() {
                    return Err(PrivacyMaskError::Cancelled);
                }
                if delta.object_id == object && delta.new_generation == head - 1 {
                    let retained: &dyn RetainedSource = source;
                    predecessor = Some((
                        delta.new_generation,
                        retained
                            .mask_policy_digest(delta)
                            .map_err(policy_read_error)?,
                    ));
                    break;
                }
            }
            if predecessor.is_none() {
                return Err(PrivacyMaskError::InvalidRecord);
            }
        }
        if approval_digest(declaration.policy_digest, predecessor) != approval {
            return Err(PrivacyMaskError::StaleApproval(approval));
        }
        declaration.approval = approval;
    }
    source.revalidate().map_err(policy_read_error)?;
    if cancelled() {
        return Err(PrivacyMaskError::Cancelled);
    }
    Ok(RetainedMaskQuote {
        source,
        declaration,
        approved,
    })
}

impl RetainedMaskQuote<'_, '_> {
    /// Take the preview and discard any pending commit request.
    #[must_use]
    pub fn into_preview(self) -> MaskDeclaration {
        self.declaration
    }

    /// Publish only a previously approved quote under the existing V1
    /// writer. Recheck the source after obtaining the lock and delegate
    /// the final approval check and publication to the original owner.
    pub fn commit(
        self,
        authority: &ContextAuthority,
        cx: &ReplayCx,
    ) -> Result<(MaskDeclaration, LedgerAnchor), PrivacyMaskError> {
        let source = self.source;
        let approved = self.approved.ok_or(PrivacyMaskError::InvalidRecord)?;
        authority.validate()?;
        if authority.cancellation_reason.is_some()
            || !authority.has_capability(CAPABILITY_PLAN_COMMIT)
            || authority.principal != source.principal()
            || authority.principal != cx.io_authority().principal()
            || cx.root_dir() != source.root()
            || authority.anchor_universe != ContentDigest::sha256(source.site_lineage().as_bytes())
            || source.recorded_publication_refusal().is_some()
        {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        if source.admission_cancelled() || cx.is_cancelled() {
            return Err(PrivacyMaskError::Cancelled);
        }
        let mut writer = ReferenceDeployment::open_existing_without_effect_reconciliation(
            source.root(),
            source.site_lineage(),
            cx,
        )?;
        if writer.current_anchor() != source.current_anchor() {
            return Err(PrivacyMaskError::StaleApproval(approved));
        }
        source.revalidate().map_err(policy_read_error)?;
        let mut result = declare_mask(&mut writer, &self.declaration.policy, approved, cx)?;
        // The next prospective quote may differ once a policy is current.
        // A replay receipt still identifies the original approved request.
        result.approval = approved;
        Ok((result, writer.current_anchor().clone()))
    }
}
