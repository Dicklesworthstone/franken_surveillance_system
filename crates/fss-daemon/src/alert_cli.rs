#![forbid(unsafe_code)]
//! Offline, explicitly approved notification of a current native event.

mod args;
mod cancellation;
mod context;
mod outbox;
mod reconciliation;

use std::path::Path;
use std::process::ExitCode;

use fss_core::{EffectState, OperationId};
use fss_daemon::notification_delivery::{
    NativeNotificationCancellationPlan, NativeNotificationCancellationReport,
    NativeNotificationDelivery, NativeNotificationDispatch, NativeNotificationDispatchCx,
    NativeNotificationError, NativeNotificationPlan, NativeNotificationReconcileReport,
    NativeNotificationReconciliationPlan, NativeNotificationStatus, NativeWebhookRoute,
};
use fss_daemon::{SiteManifest, StorageEngine, escape_json};
use fss_vault::{LocalEncryptedVault, OsEntropy};

use args::{Command, Options};
use context::OperatorScope;

#[allow(clippy::large_enum_variant)]
enum Outcome {
    Preview(NativeNotificationPlan),
    Dispatch(NativeNotificationDispatch),
    CancellationPreview(NativeNotificationCancellationPlan),
    Cancelled(NativeNotificationCancellationReport),
    ReconciliationPreview(NativeNotificationReconciliationPlan),
    Reconciled(NativeNotificationReconcileReport),
    Outbox(outbox::OutboxOutcome),
    Refused {
        operation_id: OperationId,
        error: NativeNotificationError,
        retained: Option<NativeNotificationStatus>,
        status_checked: bool,
        status_refusal: Option<String>,
    },
    Status {
        operation_id: OperationId,
        status: Option<NativeNotificationStatus>,
        canonical_refusal: Option<String>,
    },
}

impl Outcome {
    fn command_succeeded(&self) -> bool {
        match self {
            Self::Preview(_)
            | Self::CancellationPreview(_)
            | Self::Cancelled(_)
            | Self::ReconciliationPreview(_)
            | Self::Reconciled(_) => true,
            Self::Outbox(report) => report.command_succeeded(),
            Self::Dispatch(report) => {
                report.transport_error.is_none()
                    && report.status.operation.state == EffectState::AdapterAccepted
            }
            Self::Refused { .. } => false,
            Self::Status {
                status,
                canonical_refusal,
                ..
            } => status.is_some() && canonical_refusal.is_none(),
        }
    }

    fn to_json(&self) -> String {
        match self {
            Self::Preview(plan) => plan.to_json(),
            Self::Dispatch(report) => report.to_json(),
            Self::CancellationPreview(plan) => plan.to_json(),
            Self::Cancelled(report) => report.to_json(),
            Self::ReconciliationPreview(plan) => plan.to_json(),
            Self::Reconciled(report) => report.to_json(),
            Self::Outbox(report) => report.to_json(),
            Self::Refused {
                operation_id,
                error,
                retained,
                status_checked,
                status_refusal,
            } => format!(
                concat!(
                    "{{\"schema\":\"fss.daemon_native_notification_refusal.v1\",",
                    "\"operation_id\":\"{}\",\"error_id\":\"{}\",\"detail\":\"{}\",",
                    "\"retained_status_checked\":{},\"retained_status\":{},",
                    "\"status_refusal\":{},\"automatic_retry\":false,\"verified_delivery\":{}}}"
                ),
                escape_json(operation_id.as_str()),
                escape_json(error.error_id()),
                escape_json(&error.to_string()),
                status_checked,
                retained
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), NativeNotificationStatus::to_json),
                optional_text(status_refusal.as_deref()),
                retained
                    .as_ref()
                    .filter(|status| status.canonical_status_checked)
                    .map_or_else(
                        || "null".to_owned(),
                        |status| status.verified_delivery().to_string()
                    ),
            ),
            Self::Status {
                operation_id,
                status,
                canonical_refusal,
            } => format!(
                "{{\"operation_id\":\"{}\",\"found\":{},\"status\":{},\"canonical_refusal\":{}}}",
                escape_json(operation_id.as_str()),
                status.is_some(),
                status
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), NativeNotificationStatus::to_json),
                optional_text(canonical_refusal.as_deref()),
            ),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Outbox(report) => report.text(),
            Self::Preview(plan) => format!(
                concat!(
                    "Native alert preview\nEvent: {} revision {}\nDestination: {}\n",
                    "Target: {}\nSecret handle: {}\nTLS SPKI pin: {}\nTimeout: {} ms\n",
                    "Operation: {}\nObligation: {}\nApproval: {}\n",
                    "Disclosure: references-v1\n",
                    "Dispatch requires this exact approval and fresh canonical authority.\n"
                ),
                plan.authority().event_id().as_str(),
                plan.authority().event_revision(),
                plan.route().endpoint_url(),
                plan.route().target().target_id,
                plan.route().secret_id().as_str(),
                plan.route().pin_spki().to_text(),
                plan.route().timeout().as_millis(),
                plan.operation_id().as_str(),
                plan.obligation_id().as_str(),
                plan.approval_digest().to_text(),
            ),
            Self::Dispatch(report) => {
                let mut output = status_text(&report.status);
                if let Some(error) = report.transport_error {
                    output.push_str(&format!("Transport result: {error}\n"));
                }
                output
            }
            Self::CancellationPreview(plan) => format!(
                concat!(
                    "Native alert cancellation preview\nOperation: {}\nPrincipal: {}\n",
                    "Evidence: {}\nCancellation proof: {}\nApproval: {}\n",
                    "Only an unsent Prepared operation can be cancelled.\n",
                    "Cancellation retains the request and settles its obligation without sending.\n"
                ),
                plan.operation_id().as_str(),
                plan.principal_id(),
                plan.evidence_digest().to_text(),
                plan.proof_digest().to_text(),
                plan.approval_digest().to_text(),
            ),
            Self::Cancelled(report) => format!(
                "Native cancellation: {}\n{}",
                report.disposition.as_str(),
                status_text(&report.status),
            ),
            Self::ReconciliationPreview(plan) => format!(
                concat!(
                    "Native alert reconciliation preview\nOperation: {}\nAttestation: {}\n",
                    "Principal: {}\nEvidence: {}\nStatement: {}\n",
                    "Record: {}\nApproval: {}\nProvenance: operator_asserted\n",
                    "Reconciliation records this assertion without sending a notification.\n"
                ),
                plan.operation_id().as_str(),
                plan.attestation().as_str(),
                plan.principal_id(),
                plan.attestation().evidence_digest().to_text(),
                plan.attestation().statement(),
                plan.record_digest().to_text(),
                plan.approval_digest().to_text(),
            ),
            Self::Reconciled(report) => format!(
                "Native reconciliation: {}\nAttestation: {}\nProvenance: operator_asserted\n{}",
                report.disposition.as_str(),
                report.plan.attestation().as_str(),
                status_text(&report.status),
            ),
            Self::Refused {
                operation_id,
                error,
                retained,
                status_refusal,
                ..
            } => {
                let mut output = format!(
                    "{}: {}\nOperation: {}\nAutomatic retry is disabled. Inspect retained status before continuation.\n",
                    error.error_id(),
                    error,
                    operation_id.as_str(),
                );
                if let Some(status) = retained {
                    output.push_str(&status_text(status));
                }
                if let Some(refusal) = status_refusal {
                    output.push_str(&format!("Status custody requires inspection: {refusal}\n"));
                }
                output
            }
            Self::Status {
                operation_id,
                status,
                canonical_refusal,
            } => {
                let mut output = status.as_ref().map_or_else(
                    || {
                        format!(
                            "No retained native alert operation: {}\n",
                            operation_id.as_str()
                        )
                    },
                    status_text,
                );
                if let Some(refusal) = canonical_refusal {
                    output.push_str(&format!(
                        "Canonical attestation verification unavailable: {refusal}\n"
                    ));
                }
                output
            }
        }
    }
}

pub(crate) fn run(arguments: &[String]) -> ExitCode {
    let json = arguments.iter().any(|arg| arg == "--json");
    let options = match Options::parse(arguments) {
        Ok(options) => options,
        Err(reason) => return crate::fail_json(json, "ERR-NATIVE-NOTIFICATION-001", reason),
    };
    match execute(&options) {
        Ok((outcome, cleanup_refusal)) => {
            let command_succeeded = outcome.command_succeeded() && cleanup_refusal.is_none();
            if options.json {
                println!(
                    concat!(
                        "{{\"schema\":\"fss.daemon_alert_response.v1\",\"action\":\"{}\",",
                        "\"command_succeeded\":{},\"result\":{},\"cleanup_refusal\":{}}}"
                    ),
                    options.command.action(),
                    command_succeeded,
                    outcome.to_json(),
                    optional_text(cleanup_refusal.as_deref()),
                );
            } else {
                print!("{}", outcome.text());
                if let Some(refusal) = &cleanup_refusal {
                    println!("Retained outcome requires cleanup inspection: {refusal}");
                }
            }
            if command_succeeded {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            let reason = match &error {
                NativeNotificationError::Authority(cause) => {
                    return crate::fail_daemon(
                        options.json,
                        cause,
                        "Notification authority failed. Inspect the selected site and reconcile its outbox before retrying.",
                    );
                }
                NativeNotificationError::Invalid(reason)
                | NativeNotificationError::Custody(reason) => *reason,
                NativeNotificationError::ApprovalMismatch => {
                    "Approval does not match the exact current native alert plan."
                }
                NativeNotificationError::Journal(_) => {
                    "Native notification journal failed. Reopen status and reconcile, never resend."
                }
                NativeNotificationError::RedispatchRefused(state) => {
                    // The registered state is public. Keep it even when redispatch is refused.
                    let guidance = format!(
                        "Native notification is {}. Redispatch is refused. Inspect its retained obligation.",
                        state.as_str()
                    );
                    crate::emit_failure(options.json, error.error_id(), &guidance, None);
                    return ExitCode::FAILURE;
                }
            };
            crate::fail_json(options.json, error.error_id(), reason)
        }
    }
}

fn execute(options: &Options) -> Result<(Outcome, Option<String>), NativeNotificationError> {
    let manifest = SiteManifest::from_file(&options.manifest)?;
    let root = options.root.as_deref().unwrap_or(&manifest.deployment_root);
    if options.command.outbox().is_some() {
        return outbox::execute(&options.command, &manifest, root);
    }
    let route = options
        .command
        .route()
        .map(|options| {
            NativeWebhookRoute::new(
                &options.target_id,
                &options.url,
                options.secret_id.clone(),
                options.pin_spki,
                options.timeout,
            )
        })
        .transpose()?;
    let dispatch_scope = if matches!(&options.command, Command::Dispatch { .. }) {
        route.as_ref().map(NativeWebhookRoute::scope_resource)
    } else {
        None
    };
    let started = context::now()?;
    let scope = if let Some(operation) = options.command.cancellation() {
        OperatorScope::for_cancellation(
            manifest.digest(),
            operation,
            fss_ipc::deployment_root_digest(root),
            matches!(&options.command, Command::Cancel { .. }),
            started,
        )?
    } else if let Some(request) = options.command.reconciliation() {
        OperatorScope::for_reconciliation(
            manifest.digest(),
            &request.operation_id,
            fss_ipc::deployment_root_digest(root),
            matches!(&options.command, Command::Reconcile { .. }),
            started,
        )?
    } else {
        OperatorScope::new(
            manifest.digest(),
            options.command.route().map(|route| &route.event_id),
            dispatch_scope,
            started,
        )?
    };
    let result = (|| {
        // This must precede every StorageEngine opener: ordinary daemon initialization may
        // create its effect journal, whereas an operator command must refuse erased custody.
        NativeNotificationDelivery::preflight(root, &scope.authority, &scope.tree)?;
        if options.command.cancellation().is_some() {
            return cancellation::execute(&options.command, &manifest, root, &scope);
        }
        if matches!(
            &options.command,
            Command::Status(_) | Command::ReconcilePreview(_) | Command::Reconcile { .. }
        ) {
            return reconciliation::execute(&options.command, &manifest, root, &scope);
        }
        let route = route.ok_or(NativeNotificationError::Invalid(
            "native alert route is absent",
        ))?;
        let storage = StorageEngine::open_for_native_notification(&manifest, Some(root))?;
        let outcome = (|| {
            let event = &options
                .command
                .route()
                .ok_or(NativeNotificationError::Invalid(
                    "native alert event is absent",
                ))?
                .event_id;
            let authority = storage.notification_authority(event, &scope.authority, &scope.tree)?;
            let plan = NativeNotificationPlan::new(authority, route)?;
            match &options.command {
                Command::Preview(_) => Ok(Outcome::Preview(plan)),
                Command::Dispatch {
                    approval,
                    vault_dir,
                    passphrase_file,
                    ..
                } => dispatch(
                    &storage,
                    root,
                    &scope,
                    plan,
                    *approval,
                    vault_dir,
                    passphrase_file,
                ),
                Command::Status(_)
                | Command::CancelPreview(_)
                | Command::Cancel { .. }
                | Command::ReconcilePreview(_)
                | Command::Reconcile { .. }
                | Command::OutboxPreview(_)
                | Command::OutboxDispatch { .. } => Err(NativeNotificationError::Invalid(
                    "invalid native alert action",
                )),
            }
        })();
        // Keep a retained dispatch outcome visible even if closing storage later fails.
        let cleanup = storage
            .shutdown_and_flush()
            .err()
            .map(|error| error.error_id().to_owned());
        outcome.map(|outcome| (outcome, cleanup))
    })();
    let cleanup = scope
        .finish(context::now().unwrap_or(started))
        .err()
        .map(|error| error.error_id().to_owned());
    result.map(|(outcome, storage_cleanup)| (outcome, storage_cleanup.or(cleanup)))
}

fn dispatch(
    storage: &StorageEngine,
    root: &Path,
    scope: &OperatorScope,
    plan: NativeNotificationPlan,
    approval: fss_core::ContentDigest,
    vault_dir: &Path,
    passphrase_file: &Path,
) -> Result<Outcome, NativeNotificationError> {
    let operation_id = plan.operation_id().clone();
    if approval != plan.approval_digest() {
        // Refuse before opening the effect journal or reading/unlocking any credential.
        return Ok(Outcome::Refused {
            operation_id,
            error: NativeNotificationError::ApprovalMismatch,
            retained: None,
            status_checked: false,
            status_refusal: None,
        });
    }
    let mut delivery = NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
    let attempted = (|| {
        // A repeated committed operation must not even unlock the vault. The delivery owner
        // repeats this check and validates the full Prepared intent under the storage gate.
        if let Some(existing) = delivery.status(&operation_id)?
            && existing.operation.state != EffectState::Prepared
        {
            return Err(NativeNotificationError::RedispatchRefused(
                existing.operation.state,
            ));
        }
        delivery.require_dispatch_custody()?;
        let passphrase = context::read_passphrase(passphrase_file)?;
        let mut vault = LocalEncryptedVault::open(vault_dir);
        vault
            .unlock(&passphrase)
            .map_err(fss_daemon::DaemonError::from)?;
        drop(passphrase);
        let now = context::now()?;
        let secret_cx = context::secret_context(
            plan.operation_id(),
            plan.route().target().secret_scope.clone(),
            now,
        )?;
        let mut entropy = OsEntropy::new();
        let result = delivery.dispatch(
            storage,
            &plan,
            approval,
            NativeNotificationDispatchCx {
                authority: &scope.authority,
                regions: &scope.tree,
                vault: &vault,
                secret_cx: &secret_cx,
                now,
                entropy: &mut entropy,
            },
        );
        vault.lock();
        result
    })();
    match attempted {
        Ok(report) => Ok(Outcome::Dispatch(report)),
        Err(error) => {
            let (retained, status_refusal) = match delivery.status(&operation_id) {
                Ok(status) => (status, None),
                Err(error) => (None, Some(error.error_id().to_owned())),
            };
            Ok(Outcome::Refused {
                operation_id,
                error,
                retained,
                status_checked: true,
                status_refusal,
            })
        }
    }
}

fn optional_text(value: Option<&str>) -> String {
    value.map_or_else(
        || "null".to_owned(),
        |text| format!("\"{}\"", escape_json(text)),
    )
}

fn status_text(status: &NativeNotificationStatus) -> String {
    let delivered = if !status.canonical_status_checked {
        "unknown (canonical proof not checked)"
    } else if status.verified_delivery() {
        "yes (operator_asserted)"
    } else {
        "not established"
    };
    let acknowledged = if !status.canonical_status_checked {
        "unknown (canonical proof not checked)"
    } else if status.operator_acknowledged() {
        "yes (operator_asserted)"
    } else {
        "not recorded"
    };
    let mut output = format!(
        concat!(
            "Operation: {}\nState: {}\nObligation: {} ({:?})\n",
            "Reconciliation required: {}\nAutomatic retry: disabled\n",
            "Owner-attested delivery: {}\nOperator acknowledgement: {}\n",
            "Adapter acceptance alone does not establish delivery or human acknowledgement.\n"
        ),
        status.operation.intent.operation_id.as_str(),
        status.operation.state.as_str(),
        status.obligation.obligation_id.as_str(),
        status.obligation.state,
        status.reconciliation_required,
        delivered,
        acknowledged,
    );
    if let Some(plan) = &status.cancellation {
        output.push_str(&format!(
            "Retained cancellation request: {}\nCancellation approval: {}\n",
            plan.evidence_digest().to_text(),
            plan.approval_digest().to_text(),
        ));
        if status.operation.state == EffectState::Prepared {
            output.push_str(
                "Cancellation is pending. Retry alert cancel with this exact approval to settle the unsent operation.\n",
            );
        } else if status.operation.state == EffectState::Cancelled {
            output.push_str(&format!(
                "Verified cancellation proof: {}\n",
                plan.proof_digest().to_text(),
            ));
        }
    }
    output
}
