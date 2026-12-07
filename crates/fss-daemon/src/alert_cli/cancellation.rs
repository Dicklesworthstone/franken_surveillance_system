#![forbid(unsafe_code)]
//! Explicit cancellation of an unsent native alert; no vault or network authority.

use std::path::Path;

use fss_daemon::notification_delivery::{NativeNotificationDelivery, NativeNotificationError};
use fss_daemon::{SiteManifest, StorageEngine};

use super::Outcome;
use super::args::Command;
use super::context::{self, OperatorScope};

pub(super) fn execute(
    command: &Command,
    manifest: &SiteManifest,
    root: &Path,
    scope: &OperatorScope,
) -> Result<(Outcome, Option<String>), NativeNotificationError> {
    let operation = command
        .cancellation()
        .ok_or(NativeNotificationError::Invalid(
            "cancellation requires an exact retained operation",
        ))?;
    let mut storage = StorageEngine::open_for_native_notification(manifest, Some(root))?;
    let outcome = (|| {
        let mut delivery = NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
        let attempted = (|| {
            let plan = delivery.preview_cancellation(&storage, operation, context::now()?)?;
            match command {
                Command::CancelPreview(_) => Ok(Outcome::CancellationPreview(plan)),
                Command::Cancel { approval, .. } => delivery
                    .cancel(&mut storage, &plan, *approval, context::now()?)
                    .map(Outcome::Cancelled),
                _ => Err(NativeNotificationError::Invalid(
                    "invalid native cancellation action",
                )),
            }
        })();
        match attempted {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                // A root-last request may already be durable when the journal transition
                // fails. Keep the operation and retained state visible for exact retry.
                let (retained, status_refusal) =
                    match delivery.status_with_storage(&storage, operation) {
                        Ok(status) => (status, None),
                        Err(status_error) => (None, Some(status_error.error_id().to_owned())),
                    };
                Ok(Outcome::Refused {
                    operation_id: operation.clone(),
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
