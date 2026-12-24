#![forbid(unsafe_code)]
//! Runtime authority drives durable admission while the evidence position stays quiet.

use std::cell::Cell;

use super::*;
use crate::agent_session::SessionRefresh;
use crate::agent_session::checkpoint::journal::{
    DurableSessionLimits, RetainedSessionState, inspect_session_bytes,
};
use crate::agent_session::work_claims::WorkClaimLimits;
use crate::deployment_session::{
    SessionContext, SessionJournal, SessionTimeAuthority, SessionTimeError,
    orient::{OrientSessionRequest, orient_session, orient_session_observed},
    plan::hold_planning_context,
};

const START: i128 = 1_800_000_000_000_000_000;

struct Clock {
    root: PathBuf,
    now: Cell<Result<TimestampNs, SessionTimeError>>,
    advance_after_observation: Cell<Option<TimestampNs>>,
}

impl Clock {
    fn new(root: &Path, now: i128) -> Self {
        Self {
            root: root.to_owned(),
            now: Cell::new(Ok(TimestampNs(now))),
            advance_after_observation: Cell::new(None),
        }
    }

    fn context(&self) -> SessionContext<'_> {
        SessionContext::runtime(&self.root, self)
    }

    fn set(&self, now: i128) {
        self.now.set(Ok(TimestampNs(now)));
    }
}

impl SessionTimeAuthority for Clock {
    fn observe(&self, root: &Path, actor: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
        if root != self.root || actor.as_str() != "principal:session-unit" {
            return Err(SessionTimeError::Denied);
        }
        let now = self.now.get();
        if let Some(next) = self.advance_after_observation.take() {
            self.now.set(Ok(next));
        }
        now
    }
}

fn retained(root: &Path) -> TestResult<RetainedSessionState> {
    let state = inspect_session_bytes(
        &journal_bytes(root)?,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    assert_eq!(state.sessions.len(), 1);
    Ok(state.sessions[0].clone())
}

fn orient_request(session: &fss_core::SessionId) -> TestResult<OrientSessionRequest> {
    Ok(OrientSessionRequest {
        session_id: session.clone(),
        principal: principal()?,
        view: AgentView::Brief,
        budget_tokens: None,
    })
}

fn mask_cx(root: &Path, actor: &str) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:mask-session".to_owned(),
        operation_id: OperationId::parse("operation:mask-session")?,
        principal: actor.to_owned(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "private:property".to_owned(),
        retention_scope: "retention:current-deletion-restrictions".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority_read_only(
        &authority, root,
    )?)
}

#[test]
fn mask_source_continues_the_same_metadata_allowance_and_rejects_mismatched_limits() -> TestResult {
    use crate::agent_orient::MetadataReadBudget;
    use crate::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

    let mut fixture = Fixture::new("mask-source-cost", SITE)?;
    fixture.commit(SITE)?;
    let root = &fixture.root;
    let cx = mask_cx(root, principal()?.as_str())?;
    let limits = ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 1 << 20,
        max_read_objects: 1_000,
    };
    let open = |budget| {
        ImmutableRetainedSource::open_with_metadata_budget(root, limits, &cx, &|| false, budget)
    };
    for other in [
        MetadataReadBudget::new(limits.max_read_bytes + 1, limits.max_read_objects),
        MetadataReadBudget::new(limits.max_read_bytes, limits.max_read_objects + 1),
    ] {
        assert!(open(other.clone()).is_err());
        assert_eq!(other.consumed(), (0, 0));
    }
    let shared = limits.metadata_budget();
    let _basis =
        DeploymentHistory::read_metadata_cancellable(root, &limits.snapshot, &shared, &|| false)?;
    let before = shared.consumed();
    assert!(before.0 > 0 && before.1 > 0);
    let source = open(shared.clone())?;
    let cost = source.usage();
    assert!(cost.read_bytes > before.0 && cost.read_objects > before.1);
    assert_eq!(shared.consumed(), (cost.read_bytes, cost.read_objects));
    let exhausted = limits.metadata_budget();
    exhausted.reserve_read(limits.max_read_bytes)?;
    assert!(open(exhausted.clone()).is_err());
    assert!(exhausted.exhausted());
    assert!(open(exhausted).is_err());
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn live_mask_session_shares_one_allowance_and_never_borrows_the_launcher_grant() -> TestResult {
    use crate::deployment_session::orient::with_live_mask_session;
    use crate::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

    let mut fixture = Fixture::new("runtime-mask-grant", SITE)?;
    fixture.commit(SITE)?;
    let root = &fixture.root;
    let clock = Clock::new(root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let actor = principal()?;
    let id = &opened.session.session_id;
    let before = tree_snapshot(root)?;
    let limits = |max_read_bytes, max_read_objects| ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes,
        max_read_objects,
    };
    let inspect = |cx: &ReplayCx, bounds| -> TestResult<_> {
        let source = ImmutableRetainedSource::open(root, bounds, cx)?;
        let compiled = Cell::new(false);
        let result = with_live_mask_session(&source, &actor, id, &clock, || {
            compiled.set(true);
            37
        });
        Ok((result, compiled.get(), source.usage()))
    };
    let foreign = mask_cx(root, "principal:other")?;
    let (result, compiled, _) = inspect(&foreign, limits(1 << 20, 1_000))?;
    assert!(matches!(
        result,
        Err(DeploymentSessionError::SessionUnknown)
    ));
    assert!(!compiled);
    foreign.drain_and_finalize();

    // A constant clock leaves the site identical across exact and one-short reads.
    let cx = mask_cx(root, actor.as_str())?;
    let (result, compiled, usage) = inspect(&cx, limits(1 << 20, 1_000))?;
    assert_eq!(result?, 37);
    assert!(compiled);
    let bytes = usize::try_from(usage.read_bytes)?;
    let objects = usize::try_from(usage.read_objects)?;
    // Four session-prefix reads, three retained authority observations, four
    // session guards and both potential journal pin settlements share the cap.
    let guard =
        fs::read(root.join("LAYOUT"))?.len() + fs::read(root.join(RELATIVE_PATH_LEDGER))?.len();
    let pin = fs::read(root.join(SESSIONS_RELPATH).join("ROOT"))?.len();
    assert!(bytes >= 4 * (journal_bytes(root)?.len() + pin) + 9 * guard);
    assert_eq!(inspect(&cx, limits(bytes, objects))?.0?, 37);
    for bounds in [limits(bytes - 1, objects), limits(bytes, objects - 1)] {
        let (answer, _, consumed) = inspect(&cx, bounds)?;
        assert!(answer.is_err());
        assert!(consumed.read_bytes <= usage.read_bytes);
        assert!(consumed.read_objects <= usage.read_objects);
    }
    assert_eq!(tree_snapshot(root)?, before);

    let mut capabilities = opened.session.capabilities.clone();
    assert!(capabilities.remove("CAP-AGENT-QUERY-001"));
    let mut journal = SessionJournal::open(root)?;
    let narrowed = journal.store.refresh(
        &actor,
        id,
        SessionRefresh {
            expected_session_digest: opened.session.session_digest(),
            current_anchor: opened.session.current_anchor.clone(),
            capabilities,
            privacy_scope: opened.session.privacy_scope.clone(),
        },
        TimestampNs(START),
    )?;
    journal.commit_pin()?;
    drop(journal);
    clock.set(START + 10);
    let (result, compiled, _) = inspect(&cx, limits(1 << 20, 1_000))?;
    assert!(matches!(
        result,
        Err(DeploymentSessionError::SessionStale(_))
    ));
    assert!(!compiled);
    let after = retained(root)?;
    assert_eq!(after.session, narrowed);
    assert_eq!(after.spent_tokens, 0);
    assert_eq!(after.last_observed_at, TimestampNs(START + 10));
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn live_mask_reserves_expiry_before_the_first_clock_sample() -> TestResult {
    use crate::deployment_session::orient::with_live_mask_session;
    use crate::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

    struct Observed<F>(F);
    impl<F: Fn() -> TimestampNs> SessionTimeAuthority for Observed<F> {
        fn observe(&self, _: &Path, _: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
            Ok((self.0)())
        }
    }

    for name in ["mask-first-byte", "mask-first-attempt"] {
        let fixture = Fixture::new(name, SITE)?;
        let root = &fixture.root;
        let opened = open_session(Clock::new(root, START).context(), &open_request()?)?;
        let actor = principal()?;
        let id = &opened.session.session_id;
        let expiry = TimestampNs(opened.session.expires_at_ns);
        let cx = mask_cx(root, actor.as_str())?;
        let mut limits = ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: 1 << 20,
            max_read_objects: 1_000,
        };
        let before = tree_snapshot(root)?;
        let control = ImmutableRetainedSource::open(root, limits, &cx)?;
        let first = Cell::new(None);
        let clock = Observed(|| {
            if first.get().is_none() {
                first.set(Some(control.usage()));
            }
            TimestampNs(START)
        });
        with_live_mask_session(&control, &actor, id, &clock, || ())?;
        let charge = first.get().ok_or("missing first clock observation")?;
        for short in [1, 0] {
            if name == "mask-first-byte" {
                limits.max_read_bytes = usize::try_from(charge.read_bytes)? - short;
            } else {
                limits.max_read_objects = usize::try_from(charge.read_objects)? - short;
            }
            let source = ImmutableRetainedSource::open(root, limits, &cx)?;
            let sampled = Cell::new(false);
            let expired = Observed(|| {
                sampled.set(true);
                expiry
            });
            let disclosed = Cell::new(false);
            let result = with_live_mask_session(&source, &actor, id, &expired, || {
                disclosed.set(true);
            });
            assert!(result.is_err());
            assert!(!disclosed.get());
            assert_eq!(sampled.get(), short == 0);
            if short == 1 {
                assert_eq!(tree_snapshot(root)?, before);
            } else {
                let stored = retained(root)?;
                assert!(stored.closed);
                assert_eq!(stored.last_observed_at, expiry);
                assert_eq!(stored.spent_tokens, 0);
            }
        }
        cx.drain_and_finalize();
    }
    Ok(())
}

#[test]
fn live_mask_never_observes_an_expiry_it_cannot_finish_checking() -> TestResult {
    use crate::deployment_session::orient::with_live_mask_session;
    use crate::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

    struct ReleaseClock {
        at_release: Cell<bool>,
        observed_expiry: Cell<bool>,
        expiry: TimestampNs,
    }
    impl SessionTimeAuthority for ReleaseClock {
        fn observe(&self, _: &Path, _: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
            if self.at_release.get() {
                self.observed_expiry.set(true);
                return Ok(self.expiry);
            }
            Ok(TimestampNs(START))
        }
    }

    for (name, restrict_bytes) in [("mask-last-byte", true), ("mask-last-read", false)] {
        let fixture = Fixture::new(name, SITE)?;
        let root = &fixture.root;
        let original = Clock::new(root, START);
        let opened = open_session(original.context(), &open_request()?)?;
        let actor = principal()?;
        let id = &opened.session.session_id;
        let cx = mask_cx(root, actor.as_str())?;
        let mut limits = ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: 1 << 20,
            max_read_objects: 1_000,
        };
        let control = ImmutableRetainedSource::open(root, limits, &cx)?;
        let assembly = with_live_mask_session(&control, &actor, id, &original, || control.usage())?;
        if restrict_bytes {
            limits.max_read_bytes = usize::try_from(assembly.read_bytes)?;
        } else {
            limits.max_read_objects = usize::try_from(assembly.read_objects)?;
        }
        let source = ImmutableRetainedSource::open(root, limits, &cx)?;
        let clock = ReleaseClock {
            at_release: Cell::new(false),
            observed_expiry: Cell::new(false),
            expiry: TimestampNs(opened.session.expires_at_ns),
        };
        let before = tree_snapshot(root)?;
        let result = with_live_mask_session(&source, &actor, id, &clock, || {
            clock.at_release.set(true);
        });
        assert!(result.is_err());
        assert!(clock.at_release.get());
        if clock.observed_expiry.get() {
            let stored = retained(root)?;
            assert!(stored.closed, "an observed expiry must survive cold replay");
            assert_eq!(stored.last_observed_at, clock.expiry);
        } else {
            assert_eq!(tree_snapshot(root)?, before);
        }
        cx.drain_and_finalize();
    }
    Ok(())
}

#[test]
fn live_mask_expiry_at_release_survives_simultaneous_cancellation() -> TestResult {
    use crate::deployment_session::orient::with_live_mask_session;
    use crate::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ReleaseClock<'a> {
        expiring: &'a AtomicBool,
        expired: &'a AtomicBool,
        expiry: i128,
    }
    impl SessionTimeAuthority for ReleaseClock<'_> {
        fn observe(&self, _: &Path, _: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
            if self.expiring.load(Ordering::Relaxed) {
                self.expired.store(true, Ordering::Relaxed);
                Ok(TimestampNs(self.expiry))
            } else {
                Ok(TimestampNs(START))
            }
        }
    }
    let fixture = Fixture::new("mask-expired-cancel", SITE)?;
    let root = &fixture.root;
    let opened = open_session(Clock::new(root, START).context(), &open_request()?)?;
    let actor = principal()?;
    let cx = mask_cx(root, actor.as_str())?;
    let expiring = AtomicBool::new(false);
    let expired = AtomicBool::new(false);
    let cancelled = || expired.load(Ordering::Relaxed);
    let source = ImmutableRetainedSource::open_cancellable(
        root,
        ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: 1 << 20,
            max_read_objects: 1_000,
        },
        &cx,
        &cancelled,
    )?;
    let clock = ReleaseClock {
        expiring: &expiring,
        expired: &expired,
        expiry: opened.session.expires_at_ns,
    };
    let result =
        with_live_mask_session(&source, &actor, &opened.session.session_id, &clock, || {
            expiring.store(true, Ordering::Relaxed);
        });
    assert!(result.is_err());
    assert!(cancelled());
    let persisted = retained(root)?;
    assert!(persisted.closed);
    assert_eq!(persisted.last_observed_at, TimestampNs(clock.expiry));
    assert_eq!(persisted.spent_tokens, 0);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn refused_view_observes_the_admitted_head_only_after_request_validation() -> TestResult {
    let fixture = Fixture::new("runtime-shortfall-position", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let mut opening = open_request()?;
    opening.token_budget = 1_599;
    let opened = open_session(clock.context(), &opening)?;
    let history = DeploymentHistory::read(&fixture.root, &OrientLimits::default())?;
    let head = history.snapshot_at(history.head())?;
    let mut request = orient_request(&opened.session.session_id)?;
    let mut position = None;
    request.budget_tokens = Some(0);
    assert!(
        orient_session_observed(clock.context(), &request, |anchor, at| {
            position = Some((anchor.clone(), at));
        })
        .is_err()
    );
    assert_eq!(position, None);
    request.budget_tokens = Some(1_600);
    assert!(matches!(
        orient_session_observed(clock.context(), &request, |anchor, at| {
            position = Some((anchor.clone(), at));
        }),
        Err(DeploymentSessionError::SessionViewOverBudget)
    ));
    assert_eq!(position, Some((head.anchor, head.latest_evidence_time)));
    assert_eq!(retained(&fixture.root)?.spent_tokens, 0);
    Ok(())
}

#[test]
fn a_view_over_the_grant_must_recheck_expiry_before_disclosing_the_shortfall() -> TestResult {
    let fixture = Fixture::new("runtime-shortfall-expiry", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let mut opening = open_request()?;
    opening.token_budget = 1_599;
    let opened = open_session(clock.context(), &opening)?;
    let mut request = orient_request(&opened.session.session_id)?;
    request.budget_tokens = Some(1_600);
    clock.set(opened.session.expires_at_ns - 1);
    clock
        .advance_after_observation
        .set(Some(TimestampNs(opened.session.expires_at_ns)));
    assert!(matches!(
        orient_session(clock.context(), &request),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    let expired = retained(&fixture.root)?;
    assert!(expired.closed);
    assert_eq!(expired.spent_tokens, 0);
    assert_eq!(expired.last_observed_at.0, opened.session.expires_at_ns);
    Ok(())
}

#[test]
fn quiet_runtime_session_expires_at_its_exact_boundary_and_cold_reopen_cannot_revive_it()
-> TestResult {
    let fixture = Fixture::new("runtime-quiet-expiry", SITE)?;
    let authority = fixture.authority_digests()?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    assert_eq!(opened.session.created_at_ns, START);
    let request = orient_request(&opened.session.session_id)?;
    clock.set(opened.session.expires_at_ns - 1);
    let oriented = orient_session(clock.context(), &request)?;
    assert_eq!(oriented.revision, opened.revision);
    assert_eq!(
        oriented.orientation.anchor_token,
        opened.orientation.anchor_token
    );
    assert_eq!(
        retained(&fixture.root)?.last_observed_at.0,
        opened.session.expires_at_ns - 1
    );

    clock.set(opened.session.expires_at_ns);
    assert!(matches!(
        orient_session(clock.context(), &request),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    let expired = retained(&fixture.root)?;
    assert!(expired.closed);
    assert_eq!(expired.last_observed_at.0, opened.session.expires_at_ns);
    let cold_clock = Clock::new(&fixture.root, START + 1);
    assert!(matches!(
        open_session(cold_clock.context(), &open_request()?),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    assert_eq!(retained(&fixture.root)?, expired);
    assert_eq!(fixture.authority_digests()?, authority);
    Ok(())
}

#[test]
fn refusal_after_live_admission_preserves_the_watermark_across_a_cold_owner() -> TestResult {
    let fixture = Fixture::new("runtime-denied-watermark", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let mut capabilities = opened.session.capabilities.clone();
    assert!(capabilities.remove("CAP-AGENT-SITUATION-READ-001"));
    let mut journal = SessionJournal::open(&fixture.root)?;
    journal.store.refresh(
        &principal()?,
        &opened.session.session_id,
        SessionRefresh {
            expected_session_digest: opened.session.session_digest(),
            current_anchor: opened.session.current_anchor.clone(),
            capabilities,
            privacy_scope: opened.session.privacy_scope.clone(),
        },
        TimestampNs(START),
    )?;
    journal.commit_pin()?;
    drop(journal);

    clock.set(START + 10_000);
    let request = orient_request(&opened.session.session_id)?;
    assert!(matches!(
        orient_session(clock.context(), &request),
        Err(DeploymentSessionError::SessionStale(_))
    ));
    let admitted = retained(&fixture.root)?;
    assert_eq!(admitted.last_observed_at, TimestampNs(START + 10_000));
    assert!(!admitted.closed);
    let cold_clock = Clock::new(&fixture.root, START + 9_999);
    assert!(matches!(
        orient_session(cold_clock.context(), &request),
        Err(DeploymentSessionError::SessionStale(_))
    ));
    assert_eq!(retained(&fixture.root)?, admitted);
    Ok(())
}

#[test]
fn later_open_retries_retain_the_original_lease_workspace_mission_and_narrowed_grants() -> TestResult
{
    let fixture = Fixture::new("runtime-opening-retry", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let request = open_request()?;
    let opened = open_session(clock.context(), &request)?;
    let before_retry = retained(&fixture.root)?;
    clock.set(START + 25_000);
    let retry = open_session(clock.context(), &request)?;
    assert_eq!(retry.session, opened.session);
    assert_eq!(retry.mission, opened.mission);
    assert_eq!(retry.mission_root, opened.mission_root);
    assert_eq!(retry.revision, opened.revision);
    assert_eq!(retry.session.created_at_ns, START);
    assert_eq!(retry.session.expires_at_ns, opened.session.expires_at_ns);
    let after_retry = retained(&fixture.root)?;
    assert_eq!(after_retry.opening_digest, before_retry.opening_digest);
    assert_eq!(after_retry.spent_tokens, before_retry.spent_tokens);
    assert_eq!(after_retry.last_observed_at, TimestampNs(START + 25_000));

    // Narrowing session grants below revision 0's capability projection must refuse
    // fail-closed rather than reopening or disclosing the wider opening workspace,
    // while retaining the narrowed grants and advancing the durable clock watermark.
    let mut capabilities = opened.session.capabilities.clone();
    assert!(capabilities.remove("CAP-AGENT-FEEDBACK-001"));
    let mut journal = SessionJournal::open(&fixture.root)?;
    let narrowed = journal.store.refresh(
        &principal()?,
        &opened.session.session_id,
        SessionRefresh {
            expected_session_digest: opened.session.session_digest(),
            current_anchor: opened.session.current_anchor.clone(),
            capabilities,
            privacy_scope: opened.session.privacy_scope.clone(),
        },
        TimestampNs(START + 25_000),
    )?;
    journal.commit_pin()?;
    drop(journal);
    let before_narrowed = retained(&fixture.root)?;
    clock.set(START + 50_000);
    assert!(matches!(
        open_session(clock.context(), &request),
        Err(DeploymentSessionError::SessionStale(_))
    ));
    let after = retained(&fixture.root)?;
    assert_eq!(after.session, narrowed);
    assert_eq!(after.opening_digest, before_narrowed.opening_digest);
    assert_eq!(after.spent_tokens, before_narrowed.spent_tokens);
    assert_eq!(after.last_observed_at, TimestampNs(START + 50_000));
    Ok(())
}

#[test]
fn relative_opening_retries_keep_deadlines_and_pulse_preserves_lapsed_claims() -> TestResult {
    use crate::agent_session::checkpoint::journal::coordination::investigations::{
        InvestigationChange, InvestigationError,
    };
    use crate::deployment_session::claims::{
        ClaimAction, ClaimChange, ClaimRequest, ClaimWork, work_claim,
    };
    use crate::deployment_session::feedback::{FeedbackRequest, FeedbackTarget, publish_feedback};
    use crate::deployment_session::investigation::{
        CaseAction, CaseDeadline, CaseDraft, InvestigateRequest, investigate,
    };

    let fixture = Fixture::new("runtime-relative-openings", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let mut request = open_request()?;
    request.token_budget = 64_000;
    let opened = open_session(clock.context(), &request)?;
    let session = &opened.session.session_id;

    let mut draft = CaseDraft {
        case_id: "case:runtime-retry".into(),
        question: "Which explanation fits the retained observation?".into(),
        decision_informed: "Whether another observation is needed".into(),
        hypotheses: ["first", "alternative"]
            .into_iter()
            .map(|id| fss_core::CaseHypothesis {
                hypothesis_id: format!("hypothesis:{id}"),
                description: format!("Consider {id}"),
                epistemic_state: fss_core::KnowledgeState::Unknown,
                predictions: vec![
                    "An independent observation distinguishes the alternatives".into(),
                ],
                evidence: Vec::new(),
                contradictions: Vec::new(),
            })
            .collect(),
        knowns: Vec::new(),
        unknowns: Vec::new(),
        discriminators: Vec::new(),
        probes: Vec::new(),
        stop_rules: vec!["Preserve uncertainty".into()],
        deadline: CaseDeadline::After(60_000_000_000),
    };
    let open = |draft: &CaseDraft| InvestigateRequest {
        session_id: session.clone(),
        principal: principal().expect("constant test principal"),
        action: CaseAction::Open(Box::new(draft.clone())),
    };
    clock.set(START + 60_000);
    let first = investigate(clock.context(), &open(&draft))?
        .revision
        .ok_or("first case revision")?;
    clock.set(START + 70_000);
    let active = investigate(
        clock.context(),
        &InvestigateRequest {
            session_id: session.clone(),
            principal: principal()?,
            action: CaseAction::Change {
                case_id: draft.case_id.clone(),
                expected: first.digest(),
                change: InvestigationChange::Activate,
            },
        },
    )?
    .revision
    .ok_or("active case revision")?;
    clock.set(START + 80_000);
    assert_eq!(
        investigate(clock.context(), &open(&draft))?.revision,
        Some(active.clone())
    );
    assert_eq!(
        active.record().decision_deadline_ns,
        START + 60_000 + 60_000_000_000
    );
    draft.deadline = CaseDeadline::After(60_000_000_001);
    assert!(matches!(
        investigate(clock.context(), &open(&draft)),
        Err(DeploymentSessionError::CaseRefused(
            InvestigationError::Conflict
        ))
    ));

    let acquire = |lease_ms| ClaimRequest {
        session_id: session.clone(),
        principal: principal().expect("constant test principal"),
        action: ClaimAction::Acquire {
            case_id: draft.case_id.clone(),
            work: ClaimWork::Case,
            lease_ms,
            dependencies: std::collections::BTreeSet::new(),
        },
    };
    clock.set(START + 100_000);
    let first = work_claim(clock.context(), &acquire(300_000))?
        .claim
        .ok_or("first claim revision")?;
    clock.set(START + 200_000);
    let active = work_claim(
        clock.context(),
        &ClaimRequest {
            session_id: session.clone(),
            principal: principal()?,
            action: ClaimAction::Change {
                claim_id: first.claim().claim_id.clone(),
                expected: first.digest(),
                change: ClaimChange::Activate,
            },
        },
    )?
    .claim
    .ok_or("active claim revision")?;
    clock.set(START + 300_000);
    assert_eq!(
        work_claim(clock.context(), &acquire(300_000))?.claim,
        Some(active.clone())
    );
    assert_eq!(active.claim().expires_at_ns, first.claim().expires_at_ns);
    assert!(matches!(
        work_claim(clock.context(), &acquire(299_999)),
        Err(DeploymentSessionError::ClaimRefused(
            crate::agent_session::work_claims::WorkClaimError::Conflict
        ))
    ));

    let mut feedback = FeedbackRequest {
        session_id: session.clone(),
        principal: principal()?,
        target: FeedbackTarget::Case(draft.case_id.clone()),
        kind: fss_core::FeedbackProposalKind::Correction,
        statement: "Keep the competing explanation open for review".into(),
        supporting: vec![ContentDigest::sha256(b"runtime feedback supporting handle")],
        contradicting: Vec::new(),
        disposition: fss_core::RequestedDisposition::OpenCase,
    };
    clock.set(START + 400_000);
    let first = publish_feedback(clock.context(), &feedback)?;
    assert_eq!(first.proposal.created_at_ns, START + 400_000);
    assert!(first.case_refusal.is_none(), "{:?}", first.case_refusal);
    let first_case = first.case.ok_or("feedback review case")?;
    assert_eq!(
        first_case.opening.decision_deadline_ns,
        START + 400_000 + crate::deployment_session::feedback::case::CASE_REVIEW_LIFETIME_NS
    );
    clock.set(START + 500_000);
    let retry = publish_feedback(clock.context(), &feedback)?;
    assert_eq!(retry.proposal, first.proposal);
    assert_eq!(retry.root, first.root);
    assert!(retry.case_refusal.is_none(), "{:?}", retry.case_refusal);
    let retry_case = retry.case.ok_or("retained feedback case")?;
    assert_eq!(retry_case.opening, first_case.opening);
    assert_eq!(retry_case.revision, first_case.revision);
    let state = inspect_session_bytes(
        &journal_bytes(&fixture.root)?,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    assert_eq!(
        state.cases.len(),
        2,
        "feedback retry must not create another case"
    );
    feedback
        .statement
        .push_str(" after another independent review");
    let changed = publish_feedback(clock.context(), &feedback)?;
    assert_ne!(changed.root, first.root);
    assert_eq!(changed.proposal.created_at_ns, START + 500_000);

    // The evidence head is quiet across the fence. A heartbeat must not report silence
    // just because the original holder is still listed in the claim inventory.
    let mut pulse = orient_request(session)?;
    pulse.view = AgentView::Pulse;
    clock.set(active.claim().expires_at_ns - 1);
    let live = orient_session(clock.context(), &pulse)?;
    clock.set(active.claim().expires_at_ns);
    let lost = orient_session(clock.context(), &pulse)?;
    let full = orient_session(clock.context(), &orient_request(session)?)?;
    assert_eq!(live.orientation.anchor_token, lost.orientation.anchor_token);
    assert_ne!(
        live.orientation.capsule().decision_fingerprint()?,
        lost.orientation.capsule().decision_fingerprint()?
    );
    let reclaim = |orientation: &super::super::DeploymentOrientation| {
        orientation
            .publication
            .context_pack
            .items
            .iter()
            .find(|item| {
                item.content.contains("claim-reclaim")
                    && item.content.contains(&active.claim().claim_id)
            })
            .cloned()
    };
    assert!(reclaim(&live.orientation).is_none());
    assert!(reclaim(&lost.orientation).is_some());
    assert_eq!(reclaim(&lost.orientation), reclaim(&full.orientation));
    Ok(())
}

#[test]
fn cold_interrupted_open_completes_under_later_runtime_time_without_renewing_the_lease()
-> TestResult {
    let fixture = Fixture::new("runtime-interrupted-opening", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let request = open_request()?;
    let original = open_session(clock.context(), &request)?;
    super::opening_retry::interrupt_before_first_workspace(&fixture.root)?;
    let cold_clock = Clock::new(&fixture.root, START + 1_000);
    let recovered = open_session(cold_clock.context(), &request)?;
    assert_eq!(recovered.session, original.session);
    assert_eq!(recovered.mission, original.mission);
    assert_eq!(recovered.mission_root, original.mission_root);
    assert_eq!(recovered.revision, original.revision);
    assert_eq!(
        retained(&fixture.root)?.last_observed_at,
        TimestampNs(START + 1_000)
    );
    Ok(())
}

#[test]
fn explicit_clock_refusal_or_invalid_time_never_falls_back_to_evidence() -> TestResult {
    for (tag, result, expected) in [
        (
            "denied",
            Err(SessionTimeError::Denied),
            SessionTimeError::Denied,
        ),
        (
            "cancelled",
            Err(SessionTimeError::Cancelled),
            SessionTimeError::Cancelled,
        ),
        (
            "uncertain",
            Err(SessionTimeError::Uncertain),
            SessionTimeError::Uncertain,
        ),
        ("negative", Ok(TimestampNs(-1)), SessionTimeError::Uncertain),
    ] {
        let fixture = Fixture::new(&format!("runtime-clock-{tag}"), SITE)?;
        let clock = Clock::new(&fixture.root, START);
        clock.now.set(result);
        assert!(
            matches!(open_session(clock.context(), &open_request()?), Err(DeploymentSessionError::Time(error)) if error == expected)
        );
        assert!(!fixture.root.join(SESSIONS_RELPATH).exists());
        assert!(!fixture.root.join(PUBLICATIONS_RELPATH).exists());
    }
    Ok(())
}

#[test]
fn runtime_handoff_requires_fresh_publication_admission_and_resume_expires_source_session()
-> TestResult {
    let fixture = Fixture::new("runtime-handoff", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let request = handoff_request(&opened.session.session_id, "runtime handoff")?;
    let prepared = prepare_handoff(clock.context(), &request)?;
    assert!(matches!(
        prepared.publish(&[]),
        Err(DeploymentSessionError::Time(SessionTimeError::Denied))
    ));
    let prepared = prepare_handoff(clock.context(), &request)?;
    clock.set(START + 1_000);
    let published = prepared.publish_with_time(&[], &clock)?;
    let resumed = resume_session(
        clock.context(),
        &resume_request(&published.record.capsule.handoff_id)?,
    )?;
    assert_eq!(resumed.session.created_at_ns, START);
    assert_eq!(resumed.session.expires_at_ns, opened.session.expires_at_ns);
    clock.set(opened.session.expires_at_ns);
    assert!(matches!(
        resume_session(
            clock.context(),
            &resume_request(&published.record.capsule.handoff_id)?
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ));
    assert!(retained(&fixture.root)?.closed);
    Ok(())
}

#[test]
fn a_prepared_handoff_cannot_be_published_after_its_session_expires() -> TestResult {
    let fixture = Fixture::new("runtime-prepared-expiry", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let prepared = prepare_handoff(
        clock.context(),
        &handoff_request(&opened.session.session_id, "delay")?,
    )?;
    let slot = HandoffRecord::slot(&prepared.record.capsule.handoff_id)?;
    clock.set(opened.session.expires_at_ns);
    assert!(matches!(
        prepared.publish_with_time(&[], &clock),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    assert!(crate::deployment_session::read_published(&fixture.root, &slot)?.is_none());
    assert!(retained(&fixture.root)?.closed);
    Ok(())
}

fn cancellation_authority() -> TestResult<ContextAuthority> {
    Ok(ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:runtime-session-cancel".into(),
        operation_id: OperationId::parse("operation:runtime-session-cancel")?,
        principal: principal()?.as_str().to_owned(),
        capabilities: vec![crate::deployment_session::cancellation::CAP_SESSION_CANCEL.into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?)
}

#[test]
fn live_cancellation_approval_survives_elapsed_time_but_cannot_extend_expiry() -> TestResult {
    use crate::deployment_session::cancellation::{
        SessionCancellationError, SessionCancellationOutcome, cancel_session,
    };
    for expires in [false, true] {
        let fixture = Fixture::new(
            if expires {
                "runtime-cancel-expiry"
            } else {
                "runtime-cancel-later"
            },
            SITE,
        )?;
        let clock = Clock::new(&fixture.root, START);
        let opened = open_session(clock.context(), &open_request()?)?;
        let authority = cancellation_authority()?;
        clock.set(START + 1_000);
        let preview = cancel_session(
            clock.context(),
            &opened.session.session_id,
            &authority,
            None,
        )?;
        assert_eq!(preview.outcome, SessionCancellationOutcome::Proposed);
        assert_eq!(preview.plan.observed_at, TimestampNs(START + 1_000));
        let approval = preview.plan.approval_digest()?;
        clock.set(if expires {
            opened.session.expires_at_ns
        } else {
            START + 2_000
        });
        let outcome = cancel_session(
            clock.context(),
            &opened.session.session_id,
            &authority,
            Some(approval),
        );
        if expires {
            assert!(matches!(
                outcome,
                Err(SessionCancellationError::Session(
                    DeploymentSessionError::SessionUnknown
                ))
            ));
            let expired = retained(&fixture.root)?;
            assert!(expired.closed);
            assert_eq!(expired.last_observed_at.0, opened.session.expires_at_ns);
        } else {
            let cancelled = outcome?;
            assert_eq!(cancelled.outcome, SessionCancellationOutcome::Cancelled);
            assert_eq!(cancelled.plan, preview.plan);
            assert!(retained(&fixture.root)?.closed);
            let cold_clock = Clock::new(&fixture.root, START + 3_000);
            let retry = cancel_session(
                cold_clock.context(),
                &opened.session.session_id,
                &authority,
                Some(approval),
            )?;
            assert_eq!(retry.outcome, SessionCancellationOutcome::AlreadyCancelled);
            assert_eq!(retry.receipt, cancelled.receipt);
        }
    }
    Ok(())
}

#[test]
fn held_planning_lease_advances_without_poll_writes_and_persists_exact_expiry() -> TestResult {
    let fixture = Fixture::new("runtime-held-plan-expiry", SITE)?;
    let authority = fixture.authority_digests()?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let held = hold_planning_context(
        clock.context(),
        &principal()?,
        &opened.session.session_id,
        None,
    )?;
    assert_eq!(
        held.runtime_deadline(),
        Some(TimestampNs(opened.session.expires_at_ns))
    );
    let before_poll = journal_bytes(&fixture.root)?;
    clock.set(START + 1_000);
    assert_eq!(
        held.check_time(clock.context())?,
        TimestampNs(START + 1_000)
    );
    clock.set(START + 2_000);
    assert_eq!(
        held.check_time(clock.context())?,
        TimestampNs(START + 2_000)
    );
    assert_eq!(journal_bytes(&fixture.root)?, before_poll);
    held.revalidate(clock.context())?;
    assert_eq!(
        retained(&fixture.root)?.last_observed_at,
        TimestampNs(START + 2_000)
    );
    assert_eq!(held.context().session, opened.session);
    assert_eq!(
        held.runtime_deadline(),
        Some(TimestampNs(opened.session.expires_at_ns))
    );

    clock.set(opened.session.expires_at_ns - 1);
    held.check_time(clock.context())?;
    clock.set(opened.session.expires_at_ns);
    assert!(matches!(
        held.check_time(clock.context()),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    let expired = retained(&fixture.root)?;
    assert!(expired.closed);
    assert_eq!(expired.last_observed_at.0, opened.session.expires_at_ns);
    drop(held);
    let cold_clock = Clock::new(&fixture.root, START + 1);
    assert!(matches!(
        open_session(cold_clock.context(), &open_request()?),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    assert_eq!(retained(&fixture.root)?, expired);
    assert_eq!(fixture.authority_digests()?, authority);
    Ok(())
}

#[test]
fn held_planning_admission_rechecks_after_its_own_durable_watermark_write() -> TestResult {
    let fixture = Fixture::new("runtime-held-plan-during-pin", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let held = hold_planning_context(
        clock.context(),
        &principal()?,
        &opened.session.session_id,
        None,
    )?;
    clock.set(opened.session.expires_at_ns - 1);
    clock
        .advance_after_observation
        .set(Some(TimestampNs(opened.session.expires_at_ns)));
    assert!(matches!(
        held.revalidate(clock.context()),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    let expired = retained(&fixture.root)?;
    assert!(expired.closed);
    assert_eq!(expired.last_observed_at.0, opened.session.expires_at_ns);
    Ok(())
}

#[test]
fn held_planning_admission_refuses_clock_downgrade_scope_regression_and_cancellation() -> TestResult
{
    let fixture = Fixture::new("runtime-held-plan-clock", SITE)?;
    let clock = Clock::new(&fixture.root, START);
    let opened = open_session(clock.context(), &open_request()?)?;
    let held = hold_planning_context(
        clock.context(),
        &principal()?,
        &opened.session.session_id,
        None,
    )?;
    assert!(matches!(
        held.check_time(&fixture.root),
        Err(DeploymentSessionError::Time(SessionTimeError::Denied))
    ));
    let other = fixture.root.join("another-deployment");
    assert!(matches!(
        held.check_time(SessionContext::runtime(&other, &clock)),
        Err(DeploymentSessionError::Time(SessionTimeError::Denied))
    ));
    clock.set(START + 100);
    held.check_time(clock.context())?;
    clock.set(START + 99);
    assert!(matches!(
        held.check_time(clock.context()),
        Err(DeploymentSessionError::Time(SessionTimeError::Uncertain))
    ));
    for error in [SessionTimeError::Cancelled, SessionTimeError::Uncertain] {
        clock.now.set(Err(error));
        assert!(matches!(
            held.check_time(clock.context()),
            Err(DeploymentSessionError::Time(actual)) if actual == error
        ));
    }
    clock.set(-1);
    assert!(matches!(
        held.check_time(clock.context()),
        Err(DeploymentSessionError::Time(SessionTimeError::Uncertain))
    ));
    assert!(!retained(&fixture.root)?.closed);
    Ok(())
}

#[test]
fn evidence_clock_planning_never_exports_a_host_deadline_or_renews_the_lease() -> TestResult {
    let fixture = Fixture::new("evidence-held-plan-clock", SITE)?;
    let opened = open_session(&fixture.root, &open_request()?)?;
    let held = hold_planning_context(
        &fixture.root,
        &principal()?,
        &opened.session.session_id,
        None,
    )?;
    let before = journal_bytes(&fixture.root)?;
    assert_eq!(held.runtime_deadline(), None);
    assert_eq!(held.revalidate(&fixture.root)?, held.context().now);
    assert_eq!(held.context().session, opened.session);
    assert_eq!(journal_bytes(&fixture.root)?, before);
    Ok(())
}
