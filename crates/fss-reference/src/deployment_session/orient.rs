#![forbid(unsafe_code)]
//! Read-only current orientation for an existing durable session (AOP-003).
//!
//! Plain-path callers replay captured session bytes without constructing a journal writer.
//! Runtime contexts first persist clock admission/expiry under the same lock, then project the
//! captured journal. Neither path rebases a workspace, spends tokens or executes an effect.

use super::*;
use crate::agent_orient::{orient_deployment_for_probe, orient_deployment_for_workspace};
use crate::agent_session::checkpoint::journal::projection::SessionProjectionSnapshot;
use crate::retained_source::{ImmutableRetainedSource, RetainedSource};

mod precondition;
pub use precondition::{OperationalAdmission, WorkspacePrecondition};

/// One explicitly scoped read. View and budget affect this response, never the retained session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrientSessionRequest {
    /// Exact retained session identity.
    pub session_id: SessionId,
    /// Caller whose existing session grants must admit the read.
    pub principal: PrincipalId,
    /// Registered response view; does not change the retained session view.
    pub view: AgentView,
    /// Optional response allowance within both the view and remaining session grant.
    pub budget_tokens: Option<u64>,
}

/// Current evidence and live agent metadata, with the unchanged retained workspace alongside it.
#[derive(Clone, Debug, PartialEq)]
pub struct OrientedSession {
    /// Whether this projection first admitted current runtime time in the session journal.
    pub runtime_time: bool,
    /// Unchanged admitted session authority and anchor.
    pub session: AgentSession,
    /// Unchanged current workspace revision.
    pub revision: WorkspaceRevision,
    /// Situation compiled at the current deployment head.
    pub orientation: DeploymentOrientation,
    /// Exact captured and replayed session journal root.
    pub journal_root: ContentDigest,
    /// Canonical identity binding request, captured workspace and full read position.
    pub request_digest: ContentDigest,
    /// Exact historical position retained by the workspace.
    pub workspace_anchor_token: String,
    /// Whether the current full position differs from the workspace's position.
    pub anchor_moved: bool,
    /// Retained assumptions/actions that require explicit revalidation, not claims of falsity.
    pub invalidated: Vec<String>,
}

/// Inspect an existing session at the current deployment head without performing a rebase.
/// The caller supplies its ordinary local operator scope; possession of a session ID grants none.
pub fn orient_session(
    root: impl SessionRoot,
    request: &OrientSessionRequest,
) -> Result<OrientedSession, DeploymentSessionError> {
    orient_session_observed(root, request, |_, _| {})
}

/// Like [`orient_session`], retaining the deployment position for a payload-free refusal.
/// The observer runs under the session lock before grant validation. It must only copy the
/// historical anchor and evidence time. Neither is evidence of session authorization.
pub fn orient_session_observed(
    root: impl SessionRoot,
    request: &OrientSessionRequest,
    observed: impl FnOnce(&LedgerAnchor, TimestampNs),
) -> Result<OrientedSession, DeploymentSessionError> {
    if !matches!(
        request.view,
        AgentView::Pulse | AgentView::Brief | AgentView::EpistemicMap
    ) {
        return Err(OrientError::UnsupportedView(request.view).into());
    }
    let maximum = u64::from(request.view.maximum_tokens());
    if request
        .budget_tokens
        .is_some_and(|tokens| tokens == 0 || tokens > maximum)
    {
        return Err(OrientError::ContextBudgetExceeded {
            view: request.view,
            budget_tokens: request.budget_tokens.unwrap_or(0),
        }
        .into());
    }

    let (oriented, _, _) = with_admitted_session_history(
        root,
        &request.principal,
        &request.session_id,
        |path, limits| DeploymentHistory::read_orientation_cancellable(path, limits, &|| false),
        None,
        None,
        &|| false,
        |snapshot, _| {
            observed(&snapshot.anchor, snapshot.latest_evidence_time);
            Ok(())
        },
        |read| project_session_read(read, request),
        std::convert::identity,
    )?;
    Ok(oriented)
}

/// Compile the ordinary protected session projection from an already held immutable admission.
/// No extra reader, session writer or authority projection is opened here.
pub(super) fn project_session_read(
    read: &AdmittedSessionRead<'_>,
    request: &OrientSessionRequest,
) -> Result<OrientedSession, DeploymentSessionError> {
    project_session_read_for(read, request, ReadProjection::CurrentWorkspace)
}

/// Only the admitted retained-probe owner chooses the additive selected-view presentation basis.
pub(super) fn project_probe_session_read(
    read: &AdmittedSessionRead<'_>,
    request: &OrientSessionRequest,
) -> Result<OrientedSession, DeploymentSessionError> {
    project_session_read_for(read, request, ReadProjection::AdmittedProbe)
}

#[derive(Clone, Copy)]
enum ReadProjection {
    CurrentWorkspace,
    AdmittedProbe,
}

fn project_session_read_for(
    read: &AdmittedSessionRead<'_>,
    request: &OrientSessionRequest,
    purpose: ReadProjection,
) -> Result<OrientedSession, DeploymentSessionError> {
    let maximum = u64::from(request.view.maximum_tokens());

    let root = read.root;
    let store = read.store;
    let session = read.session;
    let revision = read.revision;
    let head = read.head;
    let now = read.admission_now;
    let workspace_anchor_token = read.workspace_anchor_token;
    let invalidated = read.invalidated;
    let remaining_tokens = read.remaining_tokens;
    let limits = OrientLimits::default();
    let mission = mission_for_workspace(root, session, revision)?;
    let briefs = session_briefs(root, store, session, head, now)?;
    let ledger = briefs
        .session_ledger
        .filter(|ledger| ledger.available() == remaining_tokens)
        .ok_or_else(|| {
            DeploymentSessionError::StoreInvalid(
                "session projection and admitted balance disagree".to_owned(),
            )
        })?;
    let binding = OrientSessionBinding {
        mission_id: session.mission_id.clone(),
        session_id: session.session_id.clone(),
        mission: Some(mission.orientation_brief()),
        mission_progress: briefs.mission_progress,
        cases: briefs.cases,
        claims: briefs.claims,
        findings: briefs.findings,
        supervisions: briefs.supervisions,
        captured_learning: briefs.captured_learning.map(|inventory| inventory.briefs),
        trauma_warnings: if briefs.advisory_memory_allowed {
            // Keep derived advisory decay anchor-pinned to committed evidence time so live
            // runtime clock ticks match stateless `orient`, `follow`, and session handoff/resume.
            Some(trauma_guard::derive_trauma_guard_warnings(
                root,
                &request.principal,
                evidence_now(head).0,
            )?)
        } else {
            None
        },
        plans: plan::plan_briefs(root, head, &session.mission_id, &session.principal_id)?,
        available_tokens: Some(remaining_tokens),
        spent_tokens: Some(ledger.settled()),
        capabilities: Some(session.capabilities.clone()),
    };
    let allowance = read
        .view_allowance(request.budget_tokens, maximum)
        .map_err(|error| match purpose {
            ReadProjection::CurrentWorkspace => error,
            ReadProjection::AdmittedProbe => {
                DurableSessionError::Session(ReferenceSessionError::BudgetExceeded).into()
            }
        })?;
    let oriented_request = OrientRequest {
        view: request.view,
        principal: request.principal.clone(),
        budget_tokens: Some(allowance),
    };
    let mut orientation = match purpose {
        ReadProjection::CurrentWorkspace => orient_deployment_for_workspace(
            head,
            &oriented_request,
            &limits,
            &binding,
            invalidated,
            remaining_tokens,
        )?,
        ReadProjection::AdmittedProbe => {
            orient_deployment_for_probe(head, &oriented_request, &limits, &binding, invalidated)?
        }
    };
    let journal_root = store.root();
    let request_digest = digest_of("fss.reference_session_orient_request.v1", |encoder| {
        request.principal.encode_canonical(encoder);
        request.session_id.encode_canonical(encoder);
        encoder.text(request.view.id());
        encoder.u64(request.budget_tokens.unwrap_or(0));
        encoder.text(&orientation.anchor_token);
        encoder.digest(revision.digest());
        encoder.digest(journal_root);
    });
    orientation.request_digest = request_digest;
    super::describe_session_balance(&mut orientation, ledger);
    orientation.degradation.push(if read.runtime_time {
        "Current session projection after durable runtime clock admission; retained workspace, assumptions, grants and budgets are unchanged. No rebase or historical semantic delta is claimed.".to_owned()
    } else {
        "Current read-only session projection; retained workspace, assumptions, grants, clocks and budgets are unchanged. No rebase or historical semantic delta is claimed.".to_owned()
    });
    orientation.degradation.push(
        "Session-journal replay, root-pin and publication-custody checks, and repeat verification reads are additional bounded work outside the snapshot and context estimate.".to_owned()
    );
    if read.pinned_root != journal_root {
        orientation.degradation.push(
            "The session journal extends its retained ROOT pin; this read verified the extension and did not repair the pin.".to_owned()
        );
    }

    Ok(OrientedSession {
        runtime_time: read.runtime_time,
        session: session.clone(),
        revision: revision.clone(),
        orientation,
        journal_root,
        request_digest,
        workspace_anchor_token: workspace_anchor_token.to_owned(),
        anchor_moved: read.anchor_moved,
        invalidated: invalidated.to_vec(),
    })
}

/// Common immutable admission for a current session read. The borrowed projection and selected
/// files may only be used while the caller owns the existing session lock.
pub(super) struct AdmittedSessionRead<'a> {
    pub root: &'a Path,
    pub store: &'a SessionProjectionSnapshot,
    pub head: &'a DeploymentSnapshot,
    pub session: &'a AgentSession,
    pub revision: &'a WorkspaceRevision,
    pub workspace_anchor_token: &'a str,
    pub anchor_moved: bool,
    pub invalidated: &'a [String],
    pub remaining_tokens: u64,
    pub pinned_root: ContentDigest,
    pub admission_now: TimestampNs,
    pub runtime_time: bool,
}

impl AdmittedSessionRead<'_> {
    /// The caller has verified the view limit and operation-specific grants.
    /// An explicit allowance must fit exactly. Only a default may be capped.
    pub(super) fn view_allowance(
        &self,
        requested: Option<u64>,
        default: u64,
    ) -> Result<u64, DeploymentSessionError> {
        if self.remaining_tokens == 0 {
            return Err(DeploymentSessionError::SessionGrantExhausted);
        }
        match requested {
            Some(tokens) if tokens > self.remaining_tokens => {
                Err(DeploymentSessionError::SessionViewOverBudget)
            }
            Some(tokens) => Ok(tokens),
            None => Ok(default.min(self.remaining_tokens)),
        }
    }
}

/// Hold the existing lock across admission, a bounded read, and final prefix verification.
/// The two counters report the actual session-journal and root-pin bytes/files read here.
/// Deployment/fence reads and the caller's selected objects are accounted separately.
pub(super) fn with_admitted_session_read<T>(
    root: impl SessionRoot,
    principal: &PrincipalId,
    session_id: &SessionId,
    read: impl FnOnce(&AdmittedSessionRead<'_>) -> Result<T, DeploymentSessionError>,
) -> Result<(T, u64, u64), DeploymentSessionError> {
    with_admitted_session_read_cancellable(root, principal, session_id, &|| false, |_| {}, read)
}

/// Keep the caller's cancellation through admission and both verified history projections.
/// A clock admission already started still settles under the retained session lock.
pub(super) fn with_admitted_session_read_cancellable<T>(
    root: impl SessionRoot,
    principal: &PrincipalId,
    session_id: &SessionId,
    cancelled: &(dyn Fn() -> bool + Sync),
    observed: impl FnOnce(&DeploymentSnapshot),
    read: impl FnOnce(&AdmittedSessionRead<'_>) -> Result<T, DeploymentSessionError>,
) -> Result<(T, u64, u64), DeploymentSessionError> {
    with_admitted_session_history(
        root,
        principal,
        session_id,
        |root, limits| DeploymentHistory::read_cancellable(root, limits, cancelled),
        None,
        None,
        cancelled,
        |snapshot, _| {
            observed(snapshot);
            Ok(())
        },
        read,
        std::convert::identity,
    )
}

/// Metadata-only session admission under the selected owner's cumulative payload allowance.
/// This path never invokes the global spool doctor or opens original media. Session journal
/// and pin reads retain their separate existing bounds, reported by the returned counters.
pub(super) fn with_admitted_session_metadata_read<T>(
    root: impl SessionRoot,
    principal: &PrincipalId,
    session_id: &SessionId,
    budget: &crate::agent_orient::MetadataReadBudget,
    cancelled: &dyn Fn() -> bool,
    observed: impl FnOnce(&DeploymentSnapshot),
    read: impl FnOnce(&AdmittedSessionRead<'_>) -> Result<T, DeploymentSessionError>,
) -> Result<(T, u64, u64), DeploymentSessionError> {
    with_admitted_session_history(
        root,
        principal,
        session_id,
        |root, limits| {
            DeploymentHistory::read_metadata_cancellable(root, limits, budget, cancelled)
        },
        Some(budget),
        None,
        cancelled,
        |snapshot, _| {
            observed(snapshot);
            Ok(())
        },
        read,
        std::convert::identity,
    )
}

/// Observe the authority needed for read-only session grants and event descriptor pins.
/// All journal, pin and canonical metadata payloads consume the immutable source owner's
/// shared allowance, admitted before I/O. A plain path selects
/// read-only evidence-clock admission, so no runtime watermark writer can be constructed.
pub(crate) fn observe_session_metadata(
    source: &ImmutableRetainedSource<'_>,
    principal: &PrincipalId,
    session_id: &SessionId,
    expected_revision: Option<u64>,
) -> Result<crate::retained_source::RetainedSessionObservation, DeploymentSessionError> {
    let budget = source.metadata_budget();
    let cancelled = &|| source.context_cancelled();
    let (mut observation, read_bytes, read_objects) = with_admitted_session_history(
        source.root(),
        principal,
        session_id,
        |root, limits| {
            DeploymentHistory::read_metadata_cancellable(root, limits, budget, cancelled)
        },
        Some(budget),
        Some(source),
        cancelled,
        |_, _| Ok(()),
        |read| {
            // Ordinary orientation can describe an uncertain tail, but a hydration guard
            // cannot discard that fresh uncertainty after its source owner has closed.
            if read.head.ledger_tail_uncommitted || read.head.effect_tail_uncommitted {
                return Err(DeploymentSessionError::StoreInvalid(
                    "hydration session metadata has an uncommitted authority or effect tail".into(),
                ));
            }
            if expected_revision
                .is_some_and(|expected| expected != read.revision.capsule().revision)
            {
                return Err(DeploymentSessionError::SessionStale(
                    "retained workspace revision changed".to_owned(),
                ));
            }
            // Descriptor compilation needs the complete canonical basis, not unrelated
            // session plan/mission publications. This compiler is pure and performs no I/O.
            let orientation = crate::agent_orient::orient_deployment(
                read.head,
                &OrientRequest {
                    view: AgentView::Brief,
                    principal: principal.clone(),
                    budget_tokens: None,
                },
                &OrientLimits::default(),
            )?;
            Ok(crate::retained_source::RetainedSessionObservation {
                session: read.session.clone(),
                workspace_revision: read.revision.digest(),
                journal_root: read.store.root(),
                pinned_root: read.pinned_root,
                orientation,
                anchor_moved: read.anchor_moved,
                journal_read_usage: crate::retained_source::RetainedReadUsage::default(),
            })
        },
        std::convert::identity,
    )?;
    observation.journal_read_usage = crate::retained_source::RetainedReadUsage {
        read_bytes,
        read_objects,
    };
    Ok(observation)
}

/// Inspect current mask bindings under one existing live session and its retained lock.
/// Only the native clock watermark or expiry can be settled. The caller must separately
/// admit its launcher grant and keep the compiled result private until this returns.
/// Immutable hydration continues to use evidence time and never opens this writer.
pub fn with_live_mask_session<T>(
    source: &ImmutableRetainedSource<'_>,
    principal: &PrincipalId,
    session_id: &SessionId,
    clock: &dyn SessionTimeAuthority,
    inspect: impl FnOnce() -> T,
) -> Result<T, DeploymentSessionError> {
    with_operational_session(
        source,
        principal,
        session_id,
        OperationalAdmission {
            clock: Some(clock),
            workspace: None,
        },
        fss_core::AgentOperation::Query,
        inspect,
        std::convert::identity,
    )
}

/// Check a supplied operational session against its own role and current verified head.
/// The caller still needs every launcher grant and every native approval. Keep the
/// projection private through the second clock, custody, workspace and prefix checks.
/// Only then can the caller release the result under the original lock. Never execute
/// a mutation inside `inspect`, or turn a rejected release into a stateless request.
pub fn with_operational_session<T, R>(
    source: &ImmutableRetainedSource<'_>,
    principal: &PrincipalId,
    session_id: &SessionId,
    admission: OperationalAdmission<'_>,
    operation: fss_core::AgentOperation,
    inspect: impl FnOnce() -> T,
    release: impl FnOnce(T) -> R,
) -> Result<R, DeploymentSessionError> {
    use fss_core::AgentOperation;
    let required = match operation {
        AgentOperation::Query => "CAP-AGENT-QUERY-001",
        AgentOperation::Investigate => "CAP-AGENT-INVESTIGATE-001",
        AgentOperation::Plan => "CAP-AGENT-PLAN-PREPARE-001",
        AgentOperation::Commit => "CAP-AGENT-PLAN-COMMIT-001",
        _ => return Err(DeploymentSessionError::SessionUnknown),
    };
    let budget = source.metadata_budget();
    if source.principal() != principal.as_str() {
        budget.fail();
        return Err(DeploymentSessionError::SessionUnknown);
    }
    if source.admission_cancelled() {
        return Err(SessionTimeError::Cancelled.into());
    }
    budget.ensure_valid().map_err(|_| {
        DeploymentSessionError::StoreInvalid(
            "retained metadata read allowance is unavailable".into(),
        )
    })?;
    let clock = admission.clock;
    let context = match clock {
        Some(clock) => SessionContext::runtime(source.root(), clock),
        None => SessionContext::evidence(source.root()),
    };
    let result = with_admitted_session_history(
        context,
        principal,
        session_id,
        |root, limits| {
            DeploymentHistory::read_metadata_cancellable(root, limits, budget, &|| {
                source.admission_cancelled()
            })
        },
        Some(budget),
        Some(source),
        &|| source.context_cancelled(),
        |_, store| match admission.workspace {
            Some(expected) => expected.verify(store, principal, session_id),
            None => Ok(()),
        },
        |read| {
            let snapshot = source.snapshot();
            if read.head.ledger_tail_uncommitted
                || read.head.effect_tail_uncommitted
                || read.anchor_moved
                || read.session.current_anchor != snapshot.anchor
                || snapshot_anchor_token(read.head) != snapshot_anchor_token(snapshot)
            {
                return Err(DeploymentSessionError::SessionStale(
                    "operational request requires the current verified session head".into(),
                ));
            }
            if !read.session.capabilities.contains(required) {
                return Err(
                    DurableSessionError::Session(ReferenceSessionError::GrantEscalation).into(),
                );
            }
            let answer = inspect();
            if source.admission_cancelled() {
                return Err(SessionTimeError::Cancelled.into());
            }
            // The runtime branch checks custody after sampling its release
            // clock. Evidence time has no second clock callback.
            if clock.is_none() {
                revalidate_projection(source)?;
            }
            Ok(answer)
        },
        release,
    );
    if result.is_err() {
        budget.fail();
    }
    result.map(|(answer, _, _)| answer)
}

fn revalidate_projection(
    source: &ImmutableRetainedSource<'_>,
) -> Result<(), DeploymentSessionError> {
    let refuse = |_| {
        if source.metadata_budget().was_cancelled() {
            return DeploymentSessionError::Time(SessionTimeError::Cancelled);
        }
        DeploymentSessionError::Read(DeploymentReadError::Unreadable {
            reason: "retained operational custody could not be revalidated".into(),
        })
    };
    source.revalidate_snapshot_metadata().map_err(refuse)?;
    source.revalidate().map_err(refuse)
}

#[allow(clippy::too_many_arguments)]
fn with_admitted_session_history<T, R>(
    root: impl SessionRoot,
    principal: &PrincipalId,
    session_id: &SessionId,
    history: impl FnOnce(&Path, &OrientLimits) -> Result<DeploymentHistory, DeploymentReadError>,
    metadata_budget: Option<&crate::agent_orient::MetadataReadBudget>,
    session_source: Option<&ImmutableRetainedSource<'_>>,
    cancelled: &dyn Fn() -> bool,
    observed: impl FnOnce(
        &DeploymentSnapshot,
        &SessionProjectionSnapshot,
    ) -> Result<(), DeploymentSessionError>,
    read: impl FnOnce(&AdmittedSessionRead<'_>) -> Result<T, DeploymentSessionError>,
    release_checked: impl FnOnce(T) -> R,
) -> Result<(R, u64, u64), DeploymentSessionError> {
    let checkpoint = || -> Result<(), DeploymentSessionError> {
        if cancelled() {
            Err(SessionTimeError::Cancelled.into())
        } else {
            Ok(())
        }
    };
    // The immutable retained-source adapter shares its actual remaining allowance with
    // every journal/pin read. Existing native session callers keep their established
    // accounting; none receive a fresh allowance through this optional adapter.
    let session_budget = session_source.map(ImmutableRetainedSource::metadata_budget);
    let read_session_file =
        |path: &Path, maximum| precondition::session_file(path, maximum, session_budget, cancelled);
    let context = root.session_context();
    // Keep the guard, pinned projection and exclusive lock together
    // through the clock samples and the final journal comparison.
    let local = MetadataReadBudget::default();
    let allowance = metadata_budget.unwrap_or(&local);
    let admission = |root: &Path| check_agent_access(root, Some(allowance), cancelled, None);
    let precondition::LockedPrefix {
        root,
        directory,
        mut lock,
        guard_bytes,
        guard_reads,
        pin_path,
        mut pin_bytes,
        mut pin,
        journal_path,
        mut bytes,
        mut store,
    } = precondition::LockedPrefix::read(context.root(), allowance, session_budget, cancelled)?;
    let limits = OrientLimits::default();
    let history = history(&root, &limits)?;
    checkpoint()?;
    let head = history.snapshot_at_cancellable(history.head(), cancelled)?;
    checkpoint()?;
    // Preserve the already verified historical anchor for a payload-free refusal. The private
    // hydration adapter copies only this observation; it performs no second read or callback.
    observed(&head, &store)?;
    checkpoint()?;
    let now;
    let mut runtime_journal = None;
    let mut clock_checks = None;
    let mut admission_read_bytes = 0;
    if context.is_runtime() && context.persist_read_watermark() {
        // Open only the already verified existing prefix. Holding the original lock prevents
        // a competing writer between admission, its durable pin and the disclosed projection.
        let verified_tip = store.root();
        let prepared = if let Some(budget) = session_budget {
            // Even the first sample can expire a session. Prepay its post-clock
            // fence, pin and descriptor checks and both possible settlements
            // from the guard just measured under this lock.
            let reserve = || {
                budget
                    .reserve_portion(guard_bytes, guard_reads)
                    .map_err(|error| io_failure("clock settlement allowance", &error))
            };
            clock_checks = Some((reserve()?, reserve()?));
            let check = budget
                .reserve_portion(guard_bytes + pin_bytes.len() as u64, guard_reads + 1)
                .map_err(|error| io_failure("clock admission allowance", &error))?;
            let writer = DurableSessionStore::prepare_clock_writer(
                &journal_path,
                verified_tip,
                &bytes,
                budget,
            )
            .map_err(DeploymentSessionError::clock_writer_open)?;
            checkpoint()?;
            Some((check, writer))
        } else {
            None
        };
        now = context.now(&head, principal)?;
        let writer = if let Some((check, reservation)) = prepared {
            // A clock callback can run arbitrary owner code. Recheck the fence
            // and pin and compare the exact prefix before writing. A concurrent
            // cancellation may prevent disclosure, but cannot erase expiry.
            check_agent_access(&root, Some(&check), &|| false, None)?;
            let current_pin = check
                .read_file(&pin_path, MAX_PIN_BYTES, &|| false)
                .map_err(|error| io_failure("runtime session pin", &error))?;
            if current_pin.as_deref() != Some(pin_bytes.as_slice()) {
                return Err(DeploymentSessionError::StoreInvalid(
                    "session root pin changed during clock admission".into(),
                ));
            }
            DurableSessionStore::open_clock_writer(reservation)
        } else {
            DurableSessionStore::open_existing_with_coordination(
                &journal_path,
                verified_tip,
                DurableSessionLimits::default(),
                WorkClaimLimits::default(),
            )
        }
        .map_err(DeploymentSessionError::clock_writer_open)?;
        let mut journal = SessionJournal {
            root: root.clone(),
            directory: directory.clone(),
            store: writer,
            _lock: lock.take().ok_or_else(|| {
                DeploymentSessionError::Internal("runtime session read lost its lock".into())
            })?,
        };
        if let Some((guard, _)) = &clock_checks {
            journal.admit_clock(principal, session_id, now, pin, guard)?;
        } else {
            journal.admit(principal, session_id, now)?;
            if journal.store.committed_root() == verified_tip {
                journal.pin(Some(pin))?;
            }
        }
        // Cancellation cannot interrupt the admitted clock's durable journal/pin settlement.
        // Once settled it may stop verification without undoing that owned state transition.
        checkpoint()?;
        admission_read_bytes = bytes.len() as u64 + pin_bytes.len() as u64;
        pin = journal.store.committed_root();
        pin_bytes = read_session_file(&pin_path, MAX_PIN_BYTES)
            .map_err(|error| io_failure("runtime session pin", &error))?
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid("session pin disappeared".into())
            })?;
        if std::str::from_utf8(&pin_bytes)
            .ok()
            .and_then(|text| ContentDigest::parse(text.trim_end()).ok())
            != Some(pin)
        {
            return Err(DeploymentSessionError::StoreInvalid(
                "session pin changed during clock settlement".into(),
            ));
        }
        checkpoint()?;
        bytes = read_session_file(&journal_path, MAX_SESSION_JOURNAL_BYTES)
            .map_err(|error| io_failure("runtime session journal", &error))?
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid("session journal disappeared".into())
            })?;
        checkpoint()?;
        store = SessionProjectionSnapshot::from_bytes(
            &bytes,
            pin,
            DurableSessionLimits::default(),
            WorkClaimLimits::default(),
        )?;
        runtime_journal = Some(journal);
    } else {
        now = context.now(&head, principal)?;
    }
    let mut latest_now = now;
    let result = (|| {
        checkpoint()?;
        let (session, revision, remaining_tokens) =
            store.session_workspace(principal, session_id, now)?;
        if !["CAP-AGENT-SESSION-READ-001", "CAP-AGENT-SITUATION-READ-001"]
            .iter()
            .all(|capability| session.capabilities.contains(*capability))
            || !session.privacy_scope.contains(SESSION_PRIVACY_SCOPE)
        {
            return Err(
                DurableSessionError::Session(ReferenceSessionError::GrantEscalation).into(),
            );
        }
        if !crate::agent_session::mission::same_generations(&session.current_anchor, &head.anchor) {
            return Err(DeploymentSessionError::SessionStale(
                "current interpretation generations differ from the retained session; explicit rebase is required".to_owned()
            ));
        }
        let workspace_anchor_token = capsule_anchor_token(revision.capsule())
            .ok_or_else(|| {
                DeploymentSessionError::StoreInvalid(
                    "the workspace names no anchor-bound position".to_owned(),
                )
            })?
            .to_owned();
        let token = AnchorToken::parse(&workspace_anchor_token).ok_or_else(|| {
            DeploymentSessionError::StoreInvalid(
                "the workspace anchor token is malformed".to_owned(),
            )
        })?;
        let position = resolve_anchor(&history, &token).map_err(|refusal| {
            DeploymentSessionError::SessionStale(format!(
                "the retained workspace does not resolve in this deployment ({})",
                refusal.code()
            ))
        })?;
        let basis = history.snapshot_at_cancellable(position, cancelled)?;
        if basis.anchor != session.current_anchor
            || revision.capsule().current_anchor != session.current_anchor
        {
            return Err(DeploymentSessionError::SessionStale(
                "the retained workspace and session anchors disagree".to_owned(),
            ));
        }
        let anchor_moved = position != head.position;
        let mut invalidated = Vec::new();
        if anchor_moved {
            invalidated.push(format!(
                "Workspace revision {} remains at {}; this current read does not rebase it.",
                revision.capsule().revision,
                workspace_anchor_token
            ));
            for assumption in &revision.capsule().assumptions {
                invalidated.push(format!(
                    "Retained assumption {} requires revalidation at the current head.",
                    split_assumption(assumption).0
                ));
            }
            for action in &revision.capsule().next_actions {
                invalidated.push(format!(
                    "Retained next action {action} requires re-derivation at the current head."
                ));
            }
        }

        checkpoint()?;
        let result = read(&AdmittedSessionRead {
            root: &root,
            store: &store,
            head: &head,
            session: &session,
            revision: &revision,
            workspace_anchor_token: &workspace_anchor_token,
            anchor_moved,
            invalidated: &invalidated,
            remaining_tokens,
            pinned_root: pin,
            admission_now: now,
            runtime_time: context.is_runtime(),
        });
        checkpoint()?;
        // Even a payload-free budget answer reveals something about this session.
        // Release it only after verifying the same prefix and current authority.
        match result {
            Ok(_)
            | Err(
                DeploymentSessionError::SessionGrantExhausted
                | DeploymentSessionError::SessionViewOverBudget,
            ) => {}
            Err(error) => return Err(error),
        }

        let sample_release = || -> Result<_, DeploymentSessionError> {
            let observed = context.now_at(now, principal)?;
            if observed < now {
                return Err(SessionTimeError::Uncertain.into());
            }
            let admitted = store
                .session_workspace(principal, session_id, observed)
                .map(|_| ());
            Ok((observed, admitted))
        };
        // The live projection has two owners that can call back into the transport.
        // Finish both before the last session prefix check, with the session lock
        // still held. Only the retained context may be polled after source verification.
        let mut verification = None;
        let release = if let Some(source) = session_source.filter(|_| context.is_runtime()) {
            // Do not sample a possible expiry until the final guard and exact
            // prefix comparison can finish without borrowing disclosure work.
            let (guard, _) = clock_checks.as_ref().ok_or_else(|| {
                DeploymentSessionError::Internal("missing clock settlement allowance".into())
            })?;
            let (guard_bytes, guard_reads) = guard.consumed();
            verification = Some(
                source
                    .metadata_budget()
                    .reserve_portion(
                        guard_bytes + bytes.len() as u64 + pin_bytes.len() as u64,
                        guard_reads + 2,
                    )
                    .map_err(|error| io_failure("session verification allowance", &error))?,
            );
            let (observed, admitted) = sample_release()?;
            // Once expiry has been observed, no more disclosure work is needed.
            // Finish prefix verification and settle even if the transport stops.
            if admitted.is_ok() {
                revalidate_projection(source)?;
            }
            Some((observed, admitted))
        } else {
            None
        };
        // A cooperating writer is excluded by the existing lock. Out-of-contract drift observed
        // during metadata/custody reads must still withhold the answer rather than mix prefixes.
        let (verified_journal, verified_pin) = if let Some(reserved) = &verification {
            let must_settle = release.as_ref().is_some_and(|(_, result)| result.is_err());
            let stop = || !must_settle && cancelled();
            check_agent_access(&root, Some(reserved), &stop, None)?;
            let journal = reserved
                .read_file(&journal_path, MAX_SESSION_JOURNAL_BYTES, &stop)
                .map_err(|error| io_failure("session journal verification", &error))?;
            let pin = reserved
                .read_file(&pin_path, MAX_PIN_BYTES, &stop)
                .map_err(|error| io_failure("session root pin verification", &error))?;
            (journal, pin)
        } else {
            admission(&root)?;
            checkpoint()?;
            let journal = read_session_file(&journal_path, MAX_SESSION_JOURNAL_BYTES)
                .map_err(|error| io_failure("session journal verification", &error))?;
            checkpoint()?;
            let pin = read_session_file(&pin_path, MAX_PIN_BYTES)
                .map_err(|error| io_failure("session root pin verification", &error))?;
            checkpoint()?;
            (journal, pin)
        };
        if verified_journal.as_deref() != Some(bytes.as_slice())
            || verified_pin.as_deref() != Some(pin_bytes.as_slice())
        {
            return Err(DeploymentSessionError::StoreInvalid(
                "session history changed during read-only projection; retry from a stable prefix"
                    .to_owned(),
            ));
        }
        if context.is_runtime() {
            let (observed, admitted) = match release {
                Some(verified) => verified,
                None => sample_release()?,
            };
            latest_now = observed;
            // Preserve the captured proof root while checking the fresh release time.
            // Any refusal below persists this observation under the same retained lock.
            admitted?;
        }
        checkpoint()?;
        let bytes_read = (bytes.len() as u64 + pin_bytes.len() as u64) * 2 + admission_read_bytes;
        Ok((
            result?,
            bytes_read,
            if runtime_journal.is_some() { 6 } else { 4 },
        ))
    })();
    if result.is_err() && context.is_runtime() && (session_source.is_none() || latest_now != now) {
        // Sealed native continuations must keep their successful read at the native root.
        // A refusal still records the fresh clock/expiry under this same exclusive lock.
        if let Some(journal) = runtime_journal.as_mut() {
            if let Some((_, guard)) = &clock_checks {
                journal.admit_clock(principal, session_id, latest_now, pin, guard)?;
            } else {
                journal.admit(principal, session_id, latest_now)?;
            }
        } else {
            let verified_tip = store.root();
            let writer = DurableSessionStore::open_existing_with_coordination(
                &journal_path,
                verified_tip,
                DurableSessionLimits::default(),
                WorkClaimLimits::default(),
            )
            .map_err(DeploymentSessionError::clock_writer_open)?;
            let mut journal = SessionJournal {
                root,
                directory,
                store: writer,
                _lock: lock.take().ok_or_else(|| {
                    DeploymentSessionError::Internal("sealed session read lost its lock".into())
                })?,
            };
            journal.admit(principal, session_id, latest_now)?;
            if journal.store.committed_root() == verified_tip {
                journal.pin(Some(pin))?;
            }
        }
    }
    checkpoint()?;
    // No failure or cancellation after handing back the verified result may
    // overwrite an independently authorized submission or its receipt.
    result.map(|(verified, bytes, objects)| (release_checked(verified), bytes, objects))
}

/// Computes an `O(active + learning_top_k)` scaled orientation summary across durable sessions,
/// open/indeterminate effects, and `VirtualRootCatalog`-backed learning roots (`RC-17`).
///
/// Automatically detects derived index checkpoint corruption (`CorruptDerivedStore`) and rebuilds
/// deterministically from canonical epoch journals, returning `(summary, rebuilt_from_epochs)`.
pub fn orient_scaled_agent_index(
    root: &Path,
    now: TimestampNs,
    learning_top_k: usize,
) -> Result<
    (
        fss_projection_store::agent_index::AgentOrientIndexSummary,
        bool,
    ),
    DeploymentSessionError,
> {
    let (store, _, rebuilt) =
        fss_projection_store::agent_index::AgentStoreIndex::open_with_corrupt_index_rebuild(
            root,
            fss_projection_store::agent_index::AgentStoreIndexConfig::default(),
        )
        .map_err(|err| DeploymentSessionError::StoreInvalid(err.to_string()))?;
    Ok((store.orient_summary(now, learning_top_k), rebuilt))
}
