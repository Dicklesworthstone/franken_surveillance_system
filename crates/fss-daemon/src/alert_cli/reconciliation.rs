#![forbid(unsafe_code)]
//! Owner-attested reconciliation and canonical status; no credentials or network grants.

use std::path::Path;

use fss_core::OperationId;
use fss_daemon::notification_delivery::{
    NativeNotificationAttestation, NativeNotificationDelivery, NativeNotificationError,
};
use fss_daemon::{SiteManifest, StorageEngine};
use fss_reference::alert_reconcile::{AlertAttestation, AlertReconciliationOutcome};

use super::Outcome;
use super::args::{AttestedOutcome, Command, ReconciliationOptions};
use super::context::{self, OperatorScope};

pub(super) fn execute(
    command: &Command,
    manifest: &SiteManifest,
    root: &Path,
    scope: &OperatorScope,
) -> Result<(Outcome, Option<String>), NativeNotificationError> {
    let attestation = command.reconciliation().map(read_attestation).transpose()?;
    let mut storage = match StorageEngine::open_for_native_notification(manifest, Some(root)) {
        Ok(storage) => storage,
        Err(error) => {
            // Source custody failure must not hide the journal's unresolved operation. The
            // fallback is explicitly incomplete, with unknown canonical attestation presence.
            if let Command::Status(operation) = command {
                let delivery =
                    NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
                return Ok((journal_status(&delivery, operation, error.error_id()), None));
            }
            return Err(error.into());
        }
    };
    let outcome = (|| {
        let mut delivery = NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
        if let Command::Status(operation) = command {
            return match delivery.status_with_storage(&storage, operation) {
                Ok(status) => Ok(Outcome::Status {
                    operation_id: operation.clone(),
                    status,
                    canonical_refusal: None,
                }),
                Err(error) => Ok(journal_status(&delivery, operation, error.error_id())),
            };
        }
        let request = command
            .reconciliation()
            .ok_or(NativeNotificationError::Invalid(
                "reconciliation requires an operation and attestation",
            ))?;
        let attestation = attestation
            .as_ref()
            .ok_or(NativeNotificationError::Invalid(
                "reconciliation attestation is absent",
            ))?;
        let attempted = (|| {
            let plan = delivery.preview_reconciliation(
                &storage,
                &request.operation_id,
                attestation,
                context::now()?,
            )?;
            match command {
                Command::ReconcilePreview(_) => Ok(Outcome::ReconciliationPreview(plan)),
                Command::Reconcile { approval, .. } => delivery
                    .reconcile(&mut storage, &plan, *approval, context::now()?)
                    .map(Outcome::Reconciled),
                _ => Err(NativeNotificationError::Invalid(
                    "invalid reconciliation action",
                )),
            }
        })();
        match attempted {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                // Publication can already be durable even if a following journal transition
                // refuses. Preserve operation identity and any verifiable current evidence.
                let (retained, status_refusal) =
                    match delivery.status_with_storage(&storage, &request.operation_id) {
                        Ok(status) => (status, None),
                        Err(status_error) => (None, Some(status_error.error_id().to_owned())),
                    };
                Ok(Outcome::Refused {
                    operation_id: request.operation_id.clone(),
                    error,
                    retained,
                    status_checked: true,
                    status_refusal,
                })
            }
        }
    })();
    let cleanup = storage
        .shutdown_and_flush()
        .err()
        .map(|error| error.error_id().to_owned());
    outcome.map(|outcome| (outcome, cleanup))
}

fn read_attestation(
    request: &ReconciliationOptions,
) -> Result<NativeNotificationAttestation, NativeNotificationError> {
    let statement = context::read_statement(&request.statement_file)?;
    Ok(match request.outcome {
        AttestedOutcome::Acknowledged => NativeNotificationAttestation::Acknowledged {
            evidence: request.evidence,
            statement,
        },
        AttestedOutcome::Delivered | AttestedOutcome::NotDelivered => {
            NativeNotificationAttestation::Delivery(AlertAttestation {
                outcome: if request.outcome == AttestedOutcome::Delivered {
                    AlertReconciliationOutcome::Delivered
                } else {
                    AlertReconciliationOutcome::NotDelivered
                },
                evidence: request.evidence,
                statement,
            })
        }
    })
}

fn journal_status(
    delivery: &NativeNotificationDelivery<'_>,
    operation: &OperationId,
    canonical_refusal: &str,
) -> Outcome {
    match delivery.status(operation) {
        Ok(status) => Outcome::Status {
            operation_id: operation.clone(),
            status,
            canonical_refusal: Some(canonical_refusal.to_owned()),
        },
        Err(error) => Outcome::Refused {
            operation_id: operation.clone(),
            error,
            retained: None,
            status_checked: true,
            status_refusal: Some(canonical_refusal.to_owned()),
        },
    }
}
