#![forbid(unsafe_code)]
//! Canonical status joins the immutable attestation with the exact retained effect lifecycle.

use fss_core::{EffectState, ObligationState, OperationId};

use super::{
    FAILED_REASON_PREFIX, NativeNotificationReconciliationEvidence,
    NativeNotificationReconciliationSlot, Progress, progress,
};
use crate::notification_delivery::{
    NativeNotificationDelivery, NativeNotificationError, NativeNotificationStatus, observation,
};
use crate::storage::StorageEngine;

impl NativeNotificationDelivery<'_> {
    /// Reads delivery and acknowledgement proofs against one complete canonical snapshot.
    /// This does not require current event eligibility, original principal, or dispatch location.
    /// A moved copy can explain its history, without acquiring permission to mutate or resend.
    pub fn status_with_storage(
        &self,
        storage: &StorageEngine,
        operation: &OperationId,
    ) -> Result<Option<NativeNotificationStatus>, NativeNotificationError> {
        self.require_same_storage(storage)?;
        let (delivery, acknowledgement, cancellation) =
            storage.read_notification_reconciliations(operation, self.authority, self.regions)?;
        let Some(mut status) = self.status_journal(operation, false, true)? else {
            if delivery.is_some() || acknowledgement.is_some() || cancellation.is_some() {
                return Err(NativeNotificationError::Custody(
                    "native canonical attestation has no matching retained effect history",
                ));
            }
            return Ok(None);
        };
        let prepared = self.prepared_for_reconciliation(operation)?;
        if let Some(publication) = delivery {
            let record = publication.record();
            if record.prepared() != &prepared
                || record.basis().deployment_id() != storage.site_id()
                || record.slot() != NativeNotificationReconciliationSlot::Delivery
            {
                return Err(NativeNotificationError::Custody(
                    "native delivery attestation has a different immutable preparation",
                ));
            }
            let stage = progress(record, &status.operation, true)?;
            if stage == Progress::Terminal {
                let expected = if status.operation.state == EffectState::Verified {
                    ObligationState::Verified
                } else {
                    ObligationState::Failed
                };
                if status.obligation.state != expected
                    || status.obligation.proof_digest != Some(record.record_digest())
                {
                    return Err(NativeNotificationError::Custody(
                        "native terminal obligation does not bind its canonical attestation",
                    ));
                }
            }
            // A terminal result replaces result_digest, but does not erase the earlier relay
            // acceptance. Verify it from the exact original receipt retained by the record.
            if status.observation.is_none()
                && record.observed_operation().state == EffectState::AdapterAccepted
            {
                let original = record.observed_operation();
                let digest = original
                    .result_digest
                    .ok_or(NativeNotificationError::Custody(
                        "native original acceptance has no observation reference",
                    ))?;
                status.observation = Some(observation::read(&self.root, digest, original, || {
                    self.require_custody()
                })?);
            }
            status.reconciliation = Some(NativeNotificationReconciliationEvidence {
                record: record.clone(),
                head: publication.head(),
            });
        } else if matches!(
            status.operation.state,
            EffectState::Observed | EffectState::Verified
        ) || status
            .operation
            .error_code
            .as_deref()
            .is_some_and(|reason| reason.starts_with(FAILED_REASON_PREFIX))
        {
            return Err(NativeNotificationError::Custody(
                "native reconciliation claims require their retained canonical operator attestation",
            ));
        }
        if let Some(publication) = acknowledgement {
            let record = publication.record();
            if record.prepared() != &prepared
                || record.basis().deployment_id() != storage.site_id()
                || record.slot() != NativeNotificationReconciliationSlot::Acknowledgement
            {
                return Err(NativeNotificationError::Custody(
                    "native acknowledgement has a different immutable preparation",
                ));
            }
            progress(record, &status.operation, true)?;
            status.acknowledgement = Some(NativeNotificationReconciliationEvidence {
                record: record.clone(),
                head: publication.head(),
            });
        }
        if let Some(request) = cancellation {
            if request.prepared() != &prepared
                || request.owner().deployment_id != storage.site_id()
                || (status.operation.state == EffectState::Cancelled
                    && self
                        .journal
                        .effect_journal()
                        .cancellation_record_version(operation)
                        != Some(fss_core::effect::EffectRecordVersion::V3))
            {
                return Err(NativeNotificationError::Custody(
                    "native cancellation request differs from its immutable preparation or proof version",
                ));
            }
            request.check_status(&status)?;
            status.cancellation = Some(request);
        } else if status.operation.state == EffectState::Cancelled {
            return Err(NativeNotificationError::Custody(
                "native cancelled operation requires its retained canonical owner request",
            ));
        }
        // Both absence and presence came from one verified complete history, not a missing
        // file, an incomplete cache, or the absence of a journal terminal digest.
        status.canonical_status_checked = true;
        self.require_custody()?;
        Ok(Some(status))
    }
}
