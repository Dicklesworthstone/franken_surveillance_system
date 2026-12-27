#![forbid(unsafe_code)]
//! Public operator diagnostics shared by the site CLI and standalone daemon.
//!
//! Keep these projections separate from internal Display text, which may
//! identify a path, private route or manifest field supplied by the operator.
//! Semantic plane: "support".

use crate::error::DaemonError;
use crate::supervisor_types::operation_ids_json;
use crate::telemetry::escape_json;

impl DaemonError {
    /// Guidance for a failed live status read. The IPC error can contain
    /// private paths. The operator binds the root locally after checking it.
    #[must_use]
    pub const fn status_guidance(&self) -> &'static str {
        match self {
            Self::Ipc(fss_ipc::IpcError::DaemonOffline { .. }) => {
                "Cannot confirm live status. Retained evidence may be stale. See fss site run --help and check the reviewed --manifest before any restart. Replace <DEPLOYMENT_ROOT> with the selected absolute deployment path. Read retained status with fss status --root '<DEPLOYMENT_ROOT>' --json"
            }
            _ => "Cannot confirm status. Check the selected site, camera and local daemon.",
        }
    }

    /// Static operator guidance for a failed manifest read, independent of private input.
    #[must_use]
    pub const fn manifest_guidance(&self) -> &'static str {
        match self {
            Self::SecretInManifest { .. } => {
                "Remove inline credentials and use a scoped vault reference."
            }
            Self::InvalidManifest { .. } => {
                "Check the manifest schema, routes and source permissions. Recording requires retain_originals for every source."
            }
            _ => "Check the named manifest and its read permissions before starting.",
        }
    }

    /// A failed run and its cleanup can carry independent evidence. Return the
    /// bounded, public projection for both operator commands, without copying
    /// free-form errors or converting a failed cleanup into a receipt.
    #[must_use]
    pub fn control_evidence_json(&self) -> Option<String> {
        let mut evidence = Vec::new();
        let (primary, cleanup) = match self {
            Self::RunWithControlDisposition { run, shutdown } => {
                evidence.push(format!(
                    "\"verified_disposition\":{}",
                    shutdown.control_disposition.to_json()
                ));
                (run.as_ref(), None)
            }
            Self::RunAndShutdown { run, shutdown } => (run.as_ref(), Some(shutdown.as_ref())),
            Self::ShutdownWithControlDisposition { .. } => (self, Some(self)),
            _ => (self, None),
        };
        if let Self::ControlExecutionIndeterminate {
            operation_id,
            cause,
        } = primary
        {
            evidence.push(format!(
                "\"indeterminate_operation\":\"{}\",\"cause_id\":\"{}\"",
                escape_json(operation_id.as_str()),
                escape_json(cause.error_id()),
            ));
        }
        if let Some(failure) = cleanup {
            evidence.push(format!(
                "\"shutdown_error_id\":\"{}\"",
                escape_json(failure.error_id())
            ));
            if let Self::ShutdownWithControlDisposition {
                cancelled_before_execution,
                indeterminate,
                ..
            } = failure
            {
                evidence.push(format!(
                    concat!(
                        "\"unverified_disposition\":{{\"durable\":false,",
                        "\"cancelled_before_execution\":{},\"indeterminate\":{}}}"
                    ),
                    operation_ids_json(cancelled_before_execution),
                    operation_ids_json(indeterminate),
                ));
            }
        }
        (!evidence.is_empty()).then(|| format!("{{{}}}", evidence.join(",")))
    }
}
