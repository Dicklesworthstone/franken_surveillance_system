#![forbid(unsafe_code)]
//! Offline, explicitly approved notification of a current native event.

mod args;
mod context;

use std::path::Path;
use std::process::ExitCode;

use fss_core::{EffectState, OperationId};
use fss_daemon::notification_delivery::{
    NativeNotificationDelivery, NativeNotificationDispatch, NativeNotificationDispatchCx,
    NativeNotificationError, NativeNotificationPlan, NativeNotificationStatus, NativeWebhookRoute,
};
use fss_daemon::{SiteManifest, StorageEngine, escape_json};
use fss_vault::{LocalEncryptedVault, OsEntropy};

use args::{Command, Options};
use context::OperatorScope;

enum Outcome {
    Preview(NativeNotificationPlan),
    Dispatch(NativeNotificationDispatch),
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
    },
}

impl Outcome {
    fn command_succeeded(&self) -> bool {
        match self {
            Self::Preview(_) => true,
            Self::Dispatch(report) => {
                report.transport_error.is_none()
                    && report.status.operation.state == EffectState::AdapterAccepted
            }
            Self::Refused { .. } => false,
            Self::Status { status, .. } => status.is_some(),
        }
    }

    fn to_json(&self) -> String {
        match self {
            Self::Preview(plan) => plan.to_json(),
            Self::Dispatch(report) => report.to_json(),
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
                    "\"status_refusal\":{},\"automatic_retry\":false,\"verified_delivery\":false}}"
                ),
                escape_json(operation_id.as_str()),
                escape_json(error.error_id()),
                escape_json(&error.to_string()),
                status_checked,
                retained
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), NativeNotificationStatus::to_json),
                optional_text(status_refusal.as_deref()),
            ),
            Self::Status {
                operation_id,
                status,
            } => format!(
                "{{\"operation_id\":\"{}\",\"found\":{},\"status\":{}}}",
                escape_json(operation_id.as_str()),
                status.is_some(),
                status
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), NativeNotificationStatus::to_json),
            ),
        }
    }

    fn text(&self) -> String {
        match self {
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
            } => status.as_ref().map_or_else(
                || {
                    format!(
                        "No retained native alert operation: {}\n",
                        operation_id.as_str()
                    )
                },
                status_text,
            ),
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
        Err(error) => crate::fail_json(options.json, error.error_id(), &error.to_string()),
    }
}

fn execute(options: &Options) -> Result<(Outcome, Option<String>), NativeNotificationError> {
    let manifest = SiteManifest::from_file(&options.manifest)?;
    let root = options.root.as_deref().unwrap_or(&manifest.deployment_root);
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
    let scope = OperatorScope::new(
        manifest.digest(),
        options.command.route().map(|route| &route.event_id),
        dispatch_scope,
        started,
    )?;
    let result = (|| {
        // This must precede every StorageEngine opener: ordinary daemon initialization may
        // create its effect journal, whereas an operator command must refuse erased custody.
        NativeNotificationDelivery::preflight(root, &scope.authority, &scope.tree)?;
        if let Command::Status(operation_id) = &options.command {
            let delivery = NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
            let status = delivery.status(operation_id)?;
            return Ok((
                Outcome::Status {
                    operation_id: operation_id.clone(),
                    status,
                },
                None,
            ));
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
                Command::Status(_) => Err(NativeNotificationError::Invalid(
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
    format!(
        concat!(
            "Operation: {}\nState: {}\nObligation: {} ({:?})\n",
            "Reconciliation required: {}\nAutomatic retry: disabled\n",
            "Verified delivery: {}\n",
            "Adapter acceptance alone does not establish delivery or human acknowledgement.\n"
        ),
        status.operation.intent.operation_id.as_str(),
        status.operation.state.as_str(),
        status.obligation.obligation_id.as_str(),
        status.obligation.state,
        status.reconciliation_required,
        status.operation.state == EffectState::Verified,
    )
}
