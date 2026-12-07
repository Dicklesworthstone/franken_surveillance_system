#![forbid(unsafe_code)]
//! Native owner-attested reconciliation. Publication precedes journal transitions; no transport
//! or secret capability is accepted here, and acknowledgement never changes the obligation.

mod record;
mod status;
#[cfg(all(test, unix))]
mod tests;
mod types;

use std::time::Instant;

use fss_core::effect::IndeterminateEffectReason;
use fss_core::{
    ContentDigest, EffectState, OperationId, OperationReceipt, PreparedEffect, RuntimeGrant,
    TimestampNs,
};
use fss_reference::alert_reconcile::AlertReconciliationOutcome;

use super::{
    JOURNAL_APPEND_RESERVE, MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES, NativeNotificationDelivery,
    NativeNotificationError, custody, elapsed_now,
};
use crate::error::DaemonError;
use crate::storage::{NativeNotificationReconciliationBasis, StorageEngine};

pub(crate) use record::NativeNotificationReconciliationRecord;
pub use types::{
    NativeNotificationAttestation, NativeNotificationReconcileDisposition,
    NativeNotificationReconcileReport, NativeNotificationReconciliationEvidence,
    NativeNotificationReconciliationPlan,
};

/// Conflicting delivery outcomes share one immutable slot. Acknowledgement is orthogonal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeNotificationReconciliationSlot {
    Delivery,
    Acknowledgement,
}

const PENDING_REASON_PREFIX: &str = "native_operator_reconciliation_pending:";
pub(super) const FAILED_REASON_PREFIX: &str = "native_operator_reconciled_not_delivered:";

impl NativeNotificationDelivery<'_> {
    /// Builds a reproducible exact approval from historical custody, not current event policy.
    /// If publication already happened, an exact retry retains its original basis and receipt.
    pub fn preview_reconciliation(
        &self,
        storage: &StorageEngine,
        operation: &OperationId,
        attestation: &NativeNotificationAttestation,
        now: TimestampNs,
    ) -> Result<NativeNotificationReconciliationPlan, NativeNotificationError> {
        let began = Instant::now();
        self.require_reconciliation_authority(operation, false, now)?;
        attestation.validate()?;
        self.require_same_storage(storage)?;
        let status = self.status_with_storage(storage, operation)?.ok_or(
            NativeNotificationError::Invalid("native reconciliation operation is absent"),
        )?;
        let basis =
            storage.notification_reconciliation_basis(operation, self.authority, self.regions)?;
        if basis.deployment_root_digest() != self.root_digest {
            return Err(NativeNotificationError::Custody(
                "native reconciliation basis does not name the canonical effect-owner root",
            ));
        }
        let prepared = self.prepared_for_reconciliation(operation)?;
        let retained = match attestation.slot() {
            NativeNotificationReconciliationSlot::Delivery => status.reconciliation,
            NativeNotificationReconciliationSlot::Acknowledgement => status.acknowledgement,
        };
        let record = if let Some(retained) = retained {
            let record = retained.record;
            if record.attestation() != attestation
                || !same_basis_authority(&basis, record.basis())
                || record.effect_store_pin() != status.store_pin
                || record.prepared() != &prepared
            {
                return Err(NativeNotificationError::Invalid(
                    "native reconciliation slot retains a different statement, principal or physical owner",
                ));
            }
            record
        } else {
            NativeNotificationReconciliationRecord::new(
                basis,
                prepared,
                status.operation,
                status.store_pin,
                attestation.clone(),
            )?
        };
        let current = elapsed_now(now, began).ok_or(NativeNotificationError::Invalid(
            "native reconciliation preview clock exceeded its bound",
        ))?;
        self.require_reconciliation_authority(operation, false, current)?;
        Ok(NativeNotificationReconciliationPlan { record })
    }

    /// Publishes the approved operator statement root-last, then completes only its exact
    /// durable journal continuation. No network request or resend can occur on this path.
    pub fn reconcile(
        &mut self,
        storage: &mut StorageEngine,
        plan: &NativeNotificationReconciliationPlan,
        approval: ContentDigest,
        now: TimestampNs,
    ) -> Result<NativeNotificationReconcileReport, NativeNotificationError> {
        let began = Instant::now();
        self.require_reconciliation_authority(plan.operation_id(), true, now)?;
        if approval != plan.approval_digest() {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        let preview_now = elapsed_now(now, began).ok_or(NativeNotificationError::Invalid(
            "native reconciliation clock exceeded its bound before preview",
        ))?;
        let fresh = self.preview_reconciliation(
            storage,
            plan.operation_id(),
            plan.attestation(),
            preview_now,
        )?;
        if &fresh != plan {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        let current = self.current_reconciliation_receipt(&plan.record)?;
        let progress = progress(&plan.record, &current, true)?;
        if matches!(
            plan.attestation(),
            NativeNotificationAttestation::Delivery(_)
        ) && progress != Progress::Terminal
            && self
                .journal
                .committed_len()
                .saturating_add(JOURNAL_APPEND_RESERVE)
                > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
        {
            return Err(NativeNotificationError::Custody(
                "native reconciliation lacks bounded journal append capacity",
            ));
        }
        let authority = self.authority;
        let regions = self.regions;
        let disposition = storage.with_notification_reconciliation(
            &plan.record,
            authority,
            regions,
            now,
            began,
            |publication| {
                if publication.record().canonical_bytes() != plan.record.canonical_bytes() {
                    return Err(NativeNotificationError::Custody(
                        "native canonical attestation differs from exact approval",
                    ));
                }
                self.complete_reconciliation(
                    &plan.record,
                    publication.already_published(),
                    now,
                    began,
                )
            },
        )?;
        // The storage retention gate has been released. A storage-aware read rechecks the
        // canonical proof before any verified/acknowledged statement is returned to the caller.
        let status = self
            .status_with_storage(storage, plan.operation_id())?
            .ok_or(NativeNotificationError::Custody(
                "native reconciliation result disappeared",
            ))?;
        Ok(NativeNotificationReconcileReport {
            status,
            plan: plan.clone(),
            disposition,
        })
    }

    fn complete_reconciliation(
        &mut self,
        record: &NativeNotificationReconciliationRecord,
        already_published: bool,
        started_at: TimestampNs,
        began: Instant,
    ) -> Result<NativeNotificationReconcileDisposition, NativeNotificationError> {
        self.reconciliation_checkpoint(record, started_at, began)?;
        let current = self.current_reconciliation_receipt(record)?;
        let current_progress = progress(record, &current, already_published)?;
        match record.attestation() {
            NativeNotificationAttestation::Acknowledged { .. } => {
                return Ok(if already_published {
                    NativeNotificationReconcileDisposition::AlreadyAcknowledged
                } else {
                    NativeNotificationReconcileDisposition::Acknowledged
                });
            }
            NativeNotificationAttestation::Delivery(_)
                if current_progress == Progress::Terminal =>
            {
                return Ok(NativeNotificationReconcileDisposition::AlreadyReconciled);
            }
            NativeNotificationAttestation::Delivery(_) => {}
        }
        let operation = record.operation_id();
        let proof = record.record_digest();
        match record.attestation() {
            NativeNotificationAttestation::Delivery(attestation)
                if attestation.outcome == AlertReconciliationOutcome::Delivered =>
            {
                if current.state == EffectState::Committed {
                    // Committed could mean a crash before or after the sole dispatch. This
                    // marker describes reconciliation uncertainty, not inferred transmission.
                    // Its binding permits only this already-published assertion to resume.
                    let now = self.reconciliation_checkpoint(record, started_at, began)?;
                    self.journal
                        .mark_indeterminate(operation, now, pending_reason(record))
                        .map(|_| ())
                        .map_err(|error| self.poison_journal(error))?;
                }
                let current = self.current_reconciliation_receipt(record)?;
                progress(record, &current, true)?;
                if current.state != EffectState::Observed {
                    let now = self.reconciliation_checkpoint(record, started_at, began)?;
                    self.journal
                        .transition(operation, EffectState::Observed, now, Some(proof), None)
                        .map(|_| ())
                        .map_err(|error| self.poison_journal(error))?;
                }
                let current = self.current_reconciliation_receipt(record)?;
                progress(record, &current, true)?;
                let now = self.reconciliation_checkpoint(record, started_at, began)?;
                self.journal
                    .reconcile_verified(operation, proof, now)
                    .map(|_| ())
                    .map_err(|error| self.poison_journal(error))?;
            }
            NativeNotificationAttestation::Delivery(_) => {
                let now = self.reconciliation_checkpoint(record, started_at, began)?;
                self.journal
                    .reconcile_failed(operation, proof, now, failed_reason(record))
                    .map(|_| ())
                    .map_err(|error| self.poison_journal(error))?;
            }
            NativeNotificationAttestation::Acknowledged { .. } => {
                return Err(NativeNotificationError::Invalid(
                    "acknowledgement cannot enter the delivery transition path",
                ));
            }
        }
        Ok(NativeNotificationReconcileDisposition::Reconciled)
    }

    fn reconciliation_checkpoint(
        &self,
        record: &NativeNotificationReconciliationRecord,
        started_at: TimestampNs,
        began: Instant,
    ) -> Result<TimestampNs, NativeNotificationError> {
        let now = elapsed_now(started_at, began).ok_or(NativeNotificationError::Invalid(
            "native reconciliation clock exceeded its bound",
        ))?;
        self.require_reconciliation_authority(record.operation_id(), true, now)?;
        if self.journal.store_pin() != Some(record.effect_store_pin()) {
            return Err(NativeNotificationError::Custody(
                "native reconciliation effect owner changed",
            ));
        }
        let current = self.current_reconciliation_receipt(record)?;
        progress(record, &current, true)?;
        let next = current.updated_at.0.checked_add(1).map(TimestampNs).ok_or(
            NativeNotificationError::Invalid("native reconciliation timestamp cannot advance"),
        )?;
        let next = now.max(next);
        self.require_reconciliation_authority(record.operation_id(), true, next)?;
        Ok(next)
    }

    fn require_reconciliation_authority(
        &self,
        operation: &OperationId,
        commit: bool,
        now: TimestampNs,
    ) -> Result<(), NativeNotificationError> {
        self.require_custody()?;
        custody::require_active(self.authority, self.regions)?;
        let node = self
            .regions
            .get(self.authority.region())
            .map_err(DaemonError::from)?;
        if now.0 < 0
            || now.0 > i128::MAX - 60_000_000_000
            || node
                .authority
                .deadline
                .is_some_and(|deadline| now >= deadline)
        {
            return Err(NativeNotificationError::Invalid(
                "native reconciliation authority deadline is invalid",
            ));
        }
        for grant in [RuntimeGrant::ObserveStatus, RuntimeGrant::AgentPlanPrepare] {
            self.authority
                .require_grant_for(grant, operation.as_str())
                .map_err(|_| {
                    NativeNotificationError::Invalid(
                        "missing scoped native reconciliation preview authority",
                    )
                })?;
        }
        if commit {
            for grant in [
                RuntimeGrant::AgentPlanCommit,
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ] {
                self.authority
                    .require_grant_for(grant, operation.as_str())
                    .map_err(|_| {
                        NativeNotificationError::Invalid(
                            "missing scoped native reconciliation commit authority",
                        )
                    })?;
            }
        }
        Ok(())
    }

    fn require_same_storage(&self, storage: &StorageEngine) -> Result<(), NativeNotificationError> {
        self.require_custody()?;
        let root = std::fs::canonicalize(storage.root_dir()).map_err(|_| {
            NativeNotificationError::Custody("cannot identify native reconciliation storage root")
        })?;
        if root != self.root {
            return Err(NativeNotificationError::Custody(
                "native reconciliation storage differs from effect owner",
            ));
        }
        Ok(())
    }

    fn prepared_for_reconciliation(
        &self,
        operation: &OperationId,
    ) -> Result<PreparedEffect, NativeNotificationError> {
        self.journal
            .effect_journal()
            .prepared_record(operation)
            .map_err(|_| {
                NativeNotificationError::Custody(
                    "native reconciliation lacks its immutable preparation",
                )
            })
    }

    fn current_reconciliation_receipt(
        &self,
        record: &NativeNotificationReconciliationRecord,
    ) -> Result<OperationReceipt, NativeNotificationError> {
        let prepared = self.prepared_for_reconciliation(record.operation_id())?;
        if &prepared != record.prepared() {
            return Err(NativeNotificationError::Custody(
                "native reconciliation preparation changed",
            ));
        }
        self.journal
            .operation(record.operation_id())
            .cloned()
            .ok_or(NativeNotificationError::Custody(
                "native reconciliation operation disappeared",
            ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Progress {
    Original,
    Pending,
    Observed,
    Terminal,
    AcknowledgementOnly,
}

fn progress(
    record: &NativeNotificationReconciliationRecord,
    current: &OperationReceipt,
    published: bool,
) -> Result<Progress, NativeNotificationError> {
    record::validate_preparation(record.prepared(), current)?;
    let original = record.observed_operation();
    if current == original {
        return Ok(Progress::Original);
    }
    if !published
        || current.intent != original.intent
        || current.authority != original.authority
        || current.prepared_at != original.prepared_at
        || current.committed_at != original.committed_at
        || current.record_version() != original.record_version()
        || current.updated_at <= original.updated_at
    {
        return Err(NativeNotificationError::Custody(
            "native attestation no longer matches its exact historical attempt",
        ));
    }
    let mut expected = original.clone();
    expected.state = current.state;
    expected.updated_at = current.updated_at;
    let disposition = match record.attestation() {
        NativeNotificationAttestation::Delivery(attestation)
            if attestation.outcome == AlertReconciliationOutcome::Delivered =>
        {
            if original.state == EffectState::Committed {
                let reason = pending_reason(record);
                expected.error_code = Some(reason.clone());
                expected.indeterminate_reason = Some(IndeterminateEffectReason::Recorded(reason));
            }
            match current.state {
                EffectState::Indeterminate if original.state == EffectState::Committed => {
                    Progress::Pending
                }
                EffectState::Observed => {
                    expected.result_digest = Some(record.record_digest());
                    Progress::Observed
                }
                EffectState::Verified => {
                    expected.result_digest = Some(record.record_digest());
                    Progress::Terminal
                }
                _ => {
                    return Err(NativeNotificationError::Custody(
                        "native delivered assertion has a different continuation",
                    ));
                }
            }
        }
        NativeNotificationAttestation::Delivery(_) if current.state == EffectState::Failed => {
            expected.result_digest = Some(record.record_digest());
            expected.error_code = Some(failed_reason(record));
            Progress::Terminal
        }
        NativeNotificationAttestation::Acknowledged { .. }
            if acknowledgement_successor(original.state, current.state) =>
        {
            // Acknowledgement does not freeze the operation's later delivery lifecycle. All
            // immutable attempt bindings above still match; canonical delivery is checked
            // independently when reporting current status.
            return Ok(Progress::AcknowledgementOnly);
        }
        _ => {
            return Err(NativeNotificationError::Custody(
                "native attestation conflicts with retained effect state",
            ));
        }
    };
    if &expected != current {
        return Err(NativeNotificationError::Custody(
            "native reconciliation continuation is not bound to this exact record",
        ));
    }
    Ok(disposition)
}

fn acknowledgement_successor(original: EffectState, current: EffectState) -> bool {
    match original {
        EffectState::Committed => matches!(
            current,
            EffectState::AdapterAccepted
                | EffectState::Indeterminate
                | EffectState::Observed
                | EffectState::Verified
                | EffectState::Failed
        ),
        EffectState::AdapterAccepted => matches!(
            current,
            EffectState::Indeterminate
                | EffectState::Observed
                | EffectState::Verified
                | EffectState::Failed
        ),
        EffectState::Indeterminate => matches!(
            current,
            EffectState::Observed | EffectState::Verified | EffectState::Failed
        ),
        EffectState::Observed => matches!(
            current,
            EffectState::Indeterminate | EffectState::Verified | EffectState::Failed
        ),
        _ => false,
    }
}

fn pending_reason(record: &NativeNotificationReconciliationRecord) -> String {
    format!(
        "{PENDING_REASON_PREFIX}{}",
        record.record_digest().to_text()
    )
}

fn failed_reason(record: &NativeNotificationReconciliationRecord) -> String {
    format!("{FAILED_REASON_PREFIX}{}", record.record_digest().to_text())
}

fn same_basis_authority(
    current: &NativeNotificationReconciliationBasis,
    original: &NativeNotificationReconciliationBasis,
) -> bool {
    current.deployment_id() == original.deployment_id()
        && current.deployment_root_digest() == original.deployment_root_digest()
        && current.contract_basis_digest() == original.contract_basis_digest()
        && current.principal_id() == original.principal_id()
        && current.operation_id() == original.operation_id()
        && current.publication_store_pin() == original.publication_store_pin()
}
