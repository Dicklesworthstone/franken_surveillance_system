#![forbid(unsafe_code)]
//! A supplied session is a constraint. Only an explicitly session-free
//! invocation can proceed without a verifiable workspace and journal.
use fss_core::{AgentOperation, PrincipalId, SessionId};
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
use fss_reference::deployment_session::orient::with_operational_session;
use fss_reference::deployment_session::{DeploymentSessionError, SessionTimeError};
use fss_reference::retained_source::RetainedSource;
use std::collections::BTreeSet;
use std::path::Path;

use super::{
    OpsEnvelopeParams, OpsError, build_readonly_context, ensure_deployment_root,
    open_source_with_budget, readonly_source_limits, render_ok_envelope, render_refusal_envelope,
    require_capabilities,
};
use crate::error::ExitIdentity;
pub(super) use fss_reference::deployment_session::orient::OperationalAdmission;

pub(super) struct Request<'a> {
    pub root: &'a Path,
    pub principal: &'a PrincipalId,
    pub session: Option<&'a SessionId>,
    pub grants: &'a BTreeSet<String>,
    pub operation: AgentOperation,
    pub schema: &'static str,
}

impl<'a> Request<'a> {
    pub(super) fn execute(
        self,
        required: &[&str],
        label: &str,
        admission: OperationalAdmission<'_>,
        cancelled: &(dyn Fn() -> bool + Sync),
        run: impl FnOnce() -> Result<OpsEnvelopeParams<'a>, OpsError>,
    ) -> (String, ExitIdentity) {
        let result = if cancelled() {
            Err(OpsError::Cancelled)
        } else {
            require_capabilities(self.grants, required, label).and_then(|()| match self.session {
                None if admission.workspace.is_some() => Err(unavailable(false)),
                None => run(),
                Some(session) => self.bound(session, admission, cancelled, run),
            })
        };
        match result {
            Ok(params) => render_ok_envelope(self.root, params),
            Err(error) => render_refusal_envelope(
                self.root,
                self.operation.name(),
                self.principal,
                self.session,
                self.schema,
                &error,
            ),
        }
    }

    fn bound(
        &self,
        session: &SessionId,
        admission: OperationalAdmission<'_>,
        cancelled: &(dyn Fn() -> bool + Sync),
        run: impl FnOnce() -> Result<OpsEnvelopeParams<'a>, OpsError>,
    ) -> Result<OpsEnvelopeParams<'a>, OpsError> {
        ensure_deployment_root(self.root)?;
        // The first metadata read, all journal and pin passes, both clock
        // checks and final custody verification draw from the same allowance.
        let budget = readonly_source_limits().metadata_budget();
        let history = DeploymentHistory::read_metadata_cancellable(
            self.root,
            &OrientLimits::default(),
            &budget,
            cancelled,
        )
        .map_err(|_| unavailable(cancelled()))?;
        let (_, cx) =
            build_readonly_context(self.root, history.site_lineage(), self.principal, &[])?;
        let result = (|| {
            let source = open_source_with_budget(self.root, &cx, cancelled, budget)?;
            let snapshot = source.snapshot();
            if history.site_lineage() != snapshot.site_lineage
                || history.head() != snapshot.position
                || history.roots_at(history.head()).is_none()
                || history.roots_at(history.head()) != source.history().roots_at(snapshot.position)
            {
                return Err(unavailable(false));
            }
            let answer = if self.operation == AgentOperation::Commit {
                // Never publish while projecting or on a failed session check.
                // The native owner still revalidates its own approval, anchor
                // and explicit commit authority. No callback runs afterwards.
                with_operational_session(
                    &source,
                    self.principal,
                    session,
                    admission,
                    self.operation,
                    || (),
                    |()| {
                        if cancelled() {
                            Err(OpsError::Cancelled)
                        } else {
                            run()
                        }
                    },
                )
            } else {
                with_operational_session(
                    &source,
                    self.principal,
                    session,
                    admission,
                    self.operation,
                    || {
                        let answer = run()?;
                        if &answer.anchor != source.current_anchor() {
                            return Err(unavailable(false));
                        }
                        Ok(answer)
                    },
                    std::convert::identity,
                )
            };
            let mut answer =
                answer.map_err(|err| map_session(err, admission.workspace.is_some()))??;
            answer.boundary.preserved_truth.push(if admission.clock.is_some(){
                "The existing session passed current clock, grant and workspace checks. Only its clock watermark can advance on a successful read."
            }else{
                "The existing session passed grant and workspace checks at the retained evidence time."
            }.to_owned());
            Ok(answer)
        })();
        cx.drain_and_finalize();
        result
    }
}

fn unavailable(stopped: bool) -> OpsError {
    if stopped {
        OpsError::Cancelled
    } else {
        OpsError::CapabilityDenied("The supplied session must belong to this principal and admit this operation at the current verified workspace.".into())
    }
}

fn map_session(error: DeploymentSessionError, preconditioned: bool) -> OpsError {
    match error {
        DeploymentSessionError::Time(SessionTimeError::Cancelled) => OpsError::Cancelled,
        DeploymentSessionError::SessionStale(_) if preconditioned => {
            OpsError::session_admission(error)
        }
        DeploymentSessionError::SessionUnknown | DeploymentSessionError::SessionStale(_) => {
            unavailable(false)
        }
        other => OpsError::session_admission(other),
    }
}
