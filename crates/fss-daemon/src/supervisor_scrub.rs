#![forbid(unsafe_code)]
//! Ownership of requested integrity sweeps across bounded maintenance ticks.

use std::sync::Arc;

use fss_ipc::{
    BoundedControlOp, ControlOutcomeReceipt, ControlPostcondition, ScrubObservationVerdict,
};
use fss_pack::{PackScrubReport, ScrubVerdict};

use super::DaemonSupervisor;
use crate::control::control_op_approval_digest;
use crate::control::journal::ControlProgress;
use crate::error::DaemonError;

impl DaemonSupervisor {
    pub(super) fn start_requested_sweep(&mut self) -> Result<(), DaemonError> {
        if !self.active_scrub_operations.is_empty() || self.pending_scrub_operations.is_empty() {
            return Ok(());
        }
        let shared = self
            .control_shared
            .as_ref()
            .ok_or_else(|| DaemonError::InvalidConfig {
                detail: "requested scrub lost its control owner".into(),
            })?;
        // Fence the original requests once. A later admission must not inherit work
        // performed before its dispatch. Keep unattempted requests owned on error.
        self.pending_scrub_operations.reverse();
        while let Some(operation) = self.pending_scrub_operations.pop() {
            if let Err(cause) =
                shared.record_control_progress(&operation, ControlProgress::DispatchStarted)
            {
                self.indeterminate_control_operations
                    .push(operation.clone());
                self.request_shutdown();
                return Err(DaemonError::ControlExecutionIndeterminate {
                    operation_id: operation,
                    cause: Box::new(cause),
                });
            }
            self.active_scrub_operations.push(operation);
        }
        self.storage.start_requested_scrub();
        Ok(())
    }

    pub(super) fn observe_requested_sweep(
        &mut self,
        report: Option<&PackScrubReport>,
    ) -> Result<(), DaemonError> {
        if self.active_scrub_operations.is_empty() {
            return Ok(());
        }
        let report = report.ok_or_else(|| DaemonError::InvalidConfig {
            detail: "forced scrub returned without a native report".into(),
        })?;
        report.verify_digest()?;
        if !report.cycle_completed && report.total_sealed_packs != 0 {
            return Ok(());
        }

        let shared = self
            .control_shared
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| DaemonError::InvalidConfig {
                detail: "requested scrub lost its control owner".into(),
            })?;
        let anchor = self.storage.projection().try_snapshot_latest()?.anchor();
        let approval_digest = control_op_approval_digest(
            &self.manifest.site_id,
            BoundedControlOp::TriggerScrub,
            None,
        );
        let verdict = match report.verdict {
            ScrubVerdict::Clean => ScrubObservationVerdict::Clean,
            ScrubVerdict::Degraded => ScrubObservationVerdict::Degraded,
            ScrubVerdict::Failed => ScrubObservationVerdict::Failed,
        };
        let postcondition = ControlPostcondition::ScrubPassObserved {
            report_digest: report.report_digest,
            cycle_number: report.cycle_number,
            cycle_completed: report.cycle_completed,
            verified_fraction_ppm: report.verified_fraction_ppm,
            verdict,
            verified_objects: report.verified_objects,
            findings: report.findings.len() as u64,
        };
        // Release each ID only after both durable writes. On error shutdown retains
        // this operation and the unfinished tail for reconciliation.
        while let Some(operation) = self.active_scrub_operations.last() {
            let result = shared
                .record_control_outcome(ControlOutcomeReceipt {
                    operation_id: operation.clone(),
                    approval_digest,
                    target_camera_id: None,
                    observed_commit_sequence: anchor.commit_sequence,
                    observed_history_root: anchor.history_root,
                    observed_state_root: anchor.authority_root,
                    postcondition: postcondition.clone(),
                })
                .and_then(|()| {
                    shared.record_control_progress(operation, ControlProgress::SubsystemReturned)
                });
            if let Err(cause) = result {
                return Err(DaemonError::ControlExecutionIndeterminate {
                    operation_id: operation.clone(),
                    cause: Box::new(cause),
                });
            }
            let _ = self.active_scrub_operations.pop();
        }
        Ok(())
    }
}
