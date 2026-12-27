#![forbid(unsafe_code)]
//! Unit tests for durable sessions and root-last handoffs over real on-disk deployments.

mod opening_retry;
#[cfg(unix)]
mod plan_lock;
mod runtime_time;

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use fss_core::{
    AgentView, BatchId, BudgetVector, CaptureInterval, ContentDigest, ContextAuthority,
    EvidenceDelta, HandoffId, ObjectId, OperationId, Plane, PrincipalId, RootAuthoritySpec,
    TimestampNs,
};
use fss_publication::PublishCutPoint;

use super::{
    ANCHOR_ASSUMPTION_ID, DeploymentSessionError, HandoffRecord, HandoffRequest,
    OpenSessionRequest, PUBLICATIONS_RELPATH, ResumeRequest, SESSION_JOURNAL_FILE,
    SESSIONS_RELPATH, capsule_anchor_token, open_session, prepare_handoff, resume_session,
};
use crate::agent_follow::{AnchorRefusal, AnchorToken, resolve_anchor, snapshot_anchor_token};
use crate::agent_orient::{DeploymentHistory, OrientLimits};
use crate::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};
use crate::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SITE: &str = "site:session-unit";

#[test]
fn only_read_only_clock_writer_open_has_a_storage_refusal() {
    use std::io::ErrorKind;

    use fss_ledger::{AppendPhase, JournalError};

    use super::DurableSessionError;

    let read_only = || std::io::Error::from(ErrorKind::ReadOnlyFilesystem);
    for error in [
        DurableSessionError::Io(read_only()),
        DurableSessionError::Journal(JournalError::Io(read_only())),
    ] {
        assert!(matches!(
            DeploymentSessionError::clock_writer_open(error),
            DeploymentSessionError::ClockStorageReadOnly
        ));
    }
    for error in [
        DurableSessionError::RootMismatch,
        DurableSessionError::Journal(JournalError::IncompleteTail { offset: 0 }),
        DurableSessionError::Journal(JournalError::Io(ErrorKind::PermissionDenied.into())),
        DurableSessionError::Journal(JournalError::AppendIndeterminate {
            sequence: 1,
            phase: AppendPhase::CommitSync,
            source: read_only(),
        }),
    ] {
        assert!(matches!(
            DeploymentSessionError::clock_writer_open(error),
            DeploymentSessionError::StoreInvalid(_)
        ));
    }
    // The same OS error outside this narrow open path cannot rule out partial writes.
    assert!(matches!(
        DeploymentSessionError::from(DurableSessionError::Journal(JournalError::Io(read_only()))),
        DeploymentSessionError::StoreInvalid(_)
    ));
}

struct Fixture {
    root: PathBuf,
    cx: ReplayCx,
    batches: u64,
}

impl Fixture {
    fn new(tag: &str, site: &str) -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!(
            "fss-deployment-session-unit-{tag}-{}",
            std::process::id()
        ));
        match fs::remove_dir_all(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let spec = RootAuthoritySpec {
            trace_id: format!("trace:session-unit-{tag}"),
            operation_id: OperationId::parse(format!("operation:session-unit-{tag}"))?,
            principal: format!("operator:session-unit-{tag}"),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_string()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_string(),
            retention_scope: "retention:ephemeral".to_string(),
            anchor_universe: ContentDigest::sha256(b"session-unit"),
            generation: 1,
        };
        let authority = ContextAuthority::new_root(spec)?;
        let scratch = std::env::temp_dir().join(format!(
            "fss-deployment-session-unit-cx-{tag}-{}",
            std::process::id()
        ));
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority, scratch,
        )?);
        drop(ReferenceDeployment::open(&root, site, &cx)?);
        Ok(Self {
            root,
            cx,
            batches: 0,
        })
    }

    /// Commits one `sensor_capsule` batch through the real deployment append path.
    fn commit(&mut self, site: &str) -> TestResult {
        self.batches += 1;
        let index = self.batches;
        let mut deployment = ReferenceDeployment::open(&self.root, site, &self.cx)?;
        let payload = deployment.stage_payload(format!("capsule-{index}").as_bytes())?;
        let start = i128::from(index) * 1_000;
        deployment.append_batch(
            BatchId::parse(format!("batch:session-unit:{index}"))?,
            vec![EvidenceDelta {
                delta_id: format!("delta:session-unit:{index}"),
                family: "sensor_capsule".to_owned(),
                object_id: ObjectId::parse(format!("object:session-unit:{index}"))?,
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::new(TimestampNs(start), TimestampNs(start + 500))?,
                plane: Plane::Authority,
                payload_digest: payload,
                witness_digest: None,
                operation_id: None,
            }],
            vec![payload],
            &self.cx,
        )?;
        Ok(())
    }

    /// Digests of the authority ledger and the effect journal (absent reads as empty).
    fn authority_digests(&self) -> TestResult<(ContentDigest, ContentDigest)> {
        let read = |relative: &str| -> TestResult<ContentDigest> {
            match fs::read(self.root.join(relative)) {
                Ok(bytes) => Ok(ContentDigest::sha256(&bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Ok(ContentDigest::sha256(b""))
                }
                Err(error) => Err(error.into()),
            }
        };
        Ok((read(RELATIVE_PATH_LEDGER)?, read(RELATIVE_PATH_EFFECTS)?))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn principal() -> TestResult<PrincipalId> {
    Ok(PrincipalId::parse("principal:session-unit")?)
}

fn open_request() -> TestResult<OpenSessionRequest> {
    Ok(OpenSessionRequest {
        mission: "Keep the east door under watch overnight.".to_owned(),
        objective: "Know whether anyone entered through the east door.".to_owned(),
        principal: principal()?,
        view: AgentView::Brief,
        token_budget: 1_600,
    })
}

fn handoff_request(session: &fss_core::SessionId, note: &str) -> TestResult<HandoffRequest> {
    Ok(HandoffRequest {
        session_id: session.clone(),
        principal: principal()?,
        note: Some(note.to_owned()),
    })
}

fn resume_request(handoff: &HandoffId) -> TestResult<ResumeRequest> {
    Ok(ResumeRequest {
        handoff_id: handoff.clone(),
        principal: principal()?,
    })
}

fn journal_bytes(root: &Path) -> TestResult<Vec<u8>> {
    Ok(fs::read(
        root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE),
    )?)
}

#[test]
fn pulse_open_and_session_read_enforce_independent_token_ceilings() -> TestResult {
    use super::OrientError;
    use super::orient::{OrientSessionRequest, orient_session};

    let fixture = Fixture::new("pulse-budget", SITE)?;
    let root = &fixture.root;
    let authority = fixture.authority_digests()?;
    let mut request = open_request()?;
    request.view = AgentView::Pulse;
    let maximum = u64::from(request.view.maximum_tokens());
    request.token_budget = 1;
    let initial = tree_snapshot(root)?;
    assert!(matches!(
        open_session(root, &request),
        Err(DeploymentSessionError::Orient(
            OrientError::ContextBudgetExceeded {
                view: AgentView::Pulse,
                budget_tokens: 1,
            }
        ))
    ));
    assert_eq!(tree_snapshot(root)?, initial);
    request.token_budget = 800;
    let control = open_session(root, &request)?;
    let cost = control.orientation.publication.required_context_tokens()?;
    assert!((2..maximum).contains(&cost));
    let original = tree_snapshot(root)?;
    for allowance in 1..cost {
        request.token_budget = allowance;
        match open_session(root, &request) {
            Err(DeploymentSessionError::Orient(OrientError::ContextBudgetExceeded {
                view: AgentView::Pulse,
                budget_tokens,
            })) => assert_eq!(budget_tokens, allowance),
            Ok(reply) => {
                return Err(format!(
                    "grant {allowance} admitted {} tokens",
                    reply.orientation.consumed.tokens
                )
                .into());
            }
            Err(other) => return Err(other.into()),
        }
    }
    assert_eq!(tree_snapshot(root)?, original);
    for grant in cost..=cost + 1 {
        request.token_budget = grant;
        let opened = open_session(root, &request)?;
        opened.orientation.publication.verify()?;
        assert_eq!(opened.orientation.consumed.tokens, cost);
        assert_eq!(
            opened.orientation.publication.required_context_tokens()?,
            cost
        );
        let worlds = &opened.orientation.capsule().frame.world_envelope;
        let reference = &control.orientation.capsule().frame.world_envelope;
        assert_ne!(worlds.envelope_id, reference.envelope_id);
        assert_eq!(
            worlds.objective_id,
            format!("objective:mission:{}", opened.mission.digest())
        );
        assert_eq!(worlds.anchor, reference.anchor);
        assert_eq!(worlds.alternatives, reference.alternatives);
        assert_eq!(
            worlds.adversarial_residuals,
            reference.adversarial_residuals
        );
        assert_eq!(
            worlds.coverage_boundary_handles,
            reference.coverage_boundary_handles
        );
        assert_eq!(worlds.nominal_claim_ids, reference.nominal_claim_ids);
        assert_eq!(
            worlds.certified_core_claim_ids,
            reference.certified_core_claim_ids
        );
        assert_eq!(worlds.common_invariants, reference.common_invariants);
        // Each grant has a distinct mission record digest. Compare the facts and
        // uncertainty, then verify exact custody within that grant on cold resume.
        let facts = |reply: &super::OpenedSession| {
            reply
                .orientation
                .capsule()
                .frame
                .knowledge_cells
                .iter()
                .map(|cell| {
                    (
                        cell.claim_id().to_owned(),
                        cell.knowledge_state(),
                        cell.statement().to_owned(),
                        cell.contradictions().to_vec(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(facts(&opened), facts(&control));
        assert_eq!(opened.session.token_budget, grant);
        let prepared =
            prepare_handoff(root, &handoff_request(&opened.session.session_id, "pulse")?)?;
        let published = prepared.publish(&[])?;
        let journal = journal_bytes(root)?;
        assert_eq!(open_session(root, &request)?, opened);
        let resumed = resume_session(root, &resume_request(&published.record.capsule.handoff_id)?)?;
        assert_eq!(resumed.result.consumed.tokens, cost);
        assert_eq!(
            resumed.result.capsule().frame,
            opened.orientation.capsule().frame
        );
        assert!(!resumed.committed && !resumed.handoff_situation_changed);
        assert_eq!(journal_bytes(root)?, journal);
    }

    let mut read = OrientSessionRequest {
        session_id: control.session.session_id,
        principal: request.principal,
        view: AgentView::Pulse,
        budget_tokens: None,
    };
    let journal = journal_bytes(root)?;
    let measured = orient_session(root, &read)?
        .orientation
        .publication
        .required_context_tokens()?;
    for allowance in 1..=maximum + 1 {
        read.budget_tokens = Some(allowance);
        if (measured..=maximum).contains(&allowance) {
            let current = orient_session(root, &read)?;
            current.orientation.publication.verify()?;
            assert!((measured..=allowance).contains(&current.orientation.consumed.tokens));
            assert_eq!(
                current.orientation.publication.required_context_tokens()?,
                measured
            );
        } else {
            assert!(matches!(
                orient_session(root, &read),
                Err(DeploymentSessionError::Orient(OrientError::ContextBudgetExceeded {
                    view: AgentView::Pulse, budget_tokens,
                })) if budget_tokens == allowance
            ));
        }
    }
    assert_eq!(journal_bytes(root)?, journal);
    assert_eq!(fixture.authority_digests()?, authority);
    Ok(())
}

#[test]
fn open_handoff_resume_on_an_unchanged_deployment_invalidates_nothing() -> TestResult {
    let fixture = Fixture::new("unchanged", SITE)?;
    let authority = fixture.authority_digests()?;
    let opened = open_session(&fixture.root, &open_request()?)?;
    assert_eq!(opened.revision.capsule().revision, 0);
    let decision = opened.orientation.capsule().decision_fingerprint()?;
    assert_eq!(
        opened.session.last_acknowledged_situation_fingerprint,
        Some(decision)
    );
    assert_eq!(
        opened.revision.capsule().situation_capsule_digest,
        decision.to_text()
    );
    let planning = super::plan::planning_context(
        &fixture.root,
        &opened.session.principal_id,
        &opened.session.session_id,
        None,
    )?;
    assert!(
        !opened
            .session
            .capabilities
            .contains(crate::agent_orient::CAPABILITY_DOCTOR)
    );
    for projection in [&opened.orientation, &planning.orientation] {
        assert_eq!(
            projection.voi_plan.granted_capabilities,
            opened.session.capabilities
        );
        assert_eq!(
            projection.voi_plan.session_available_tokens,
            opened.session.token_budget
        );
        assert_eq!(projection.voi_plan.session_spent_tokens, 0);
    }
    assert_eq!(
        capsule_anchor_token(opened.revision.capsule()),
        Some(opened.orientation.anchor_token.as_str())
    );
    assert_eq!(
        opened.orientation.capsule().session_id,
        opened.session.session_id,
        "the situation is bound to the durable session"
    );
    let prepared = prepare_handoff(
        &fixture.root,
        &handoff_request(&opened.session.session_id, "night shift ends")?,
    )?;
    prepared.record.capsule.verify()?;
    assert_eq!(
        prepared.record.capsule.source_session_id,
        opened.session.session_id
    );
    assert_eq!(
        prepared.record.capsule.mission_id,
        opened.session.mission_id
    );
    let published = prepared.publish(&[b"rendered".to_vec()])?;
    let resumed = resume_session(
        &fixture.root,
        &resume_request(&published.record.capsule.handoff_id)?,
    )?;
    assert!(!resumed.anchor_moved);
    assert!(resumed.invalidated.is_empty(), "{:?}", resumed.invalidated);
    assert!(!resumed.committed);
    assert_eq!(resumed.revision, opened.revision);
    assert_eq!(
        resumed.session.current_anchor,
        opened.session.current_anchor
    );
    assert!(resumed.delta.changed_cells.is_empty());
    assert!(resumed.delta.invalidated_assumptions.is_empty());
    // Nothing was written to the authority ledger or the effect journal.
    assert_eq!(fixture.authority_digests()?, authority);
    Ok(())
}

#[test]
fn resume_after_a_commit_lists_invalidations_and_rebases_exactly_once() -> TestResult {
    let mut fixture = Fixture::new("advanced", SITE)?;
    let opened = open_session(&fixture.root, &open_request()?)?;
    let published = prepare_handoff(
        &fixture.root,
        &handoff_request(&opened.session.session_id, "handing over")?,
    )?
    .publish(&[])?;
    fixture.commit(SITE)?;
    let authority = fixture.authority_digests()?;
    let request = resume_request(&published.record.capsule.handoff_id)?;
    let resumed = resume_session(&fixture.root, &request)?;
    assert!(resumed.anchor_moved);
    assert!(resumed.committed);
    assert_eq!(resumed.revision.capsule().revision, 1);
    assert_eq!(
        resumed.revision.parent_digest(),
        Some(opened.revision.digest())
    );
    assert_eq!(
        resumed.session.current_anchor,
        resumed.result.capsule().anchor,
        "the session is rebased onto the head"
    );
    assert!(
        resumed
            .invalidated
            .iter()
            .any(|line| line.starts_with(&format!("assumption {ANCHOR_ASSUMPTION_ID} invalidated")))
    );
    assert!(
        resumed
            .invalidated
            .iter()
            .any(|line| line.starts_with("claim "))
    );
    // A rebase keeps every earlier assumption as explicit debt and drops no action silently.
    let capsule = resumed.revision.capsule();
    for assumption in &opened.revision.capsule().assumptions {
        assert!(capsule.epistemic_debt.contains(assumption), "{assumption}");
    }
    assert!(capsule.next_actions.is_empty());
    assert_eq!(
        resumed.revision.invalidated_actions(),
        opened.revision.capsule().next_actions.as_slice()
    );
    // Resuming the same handoff again reports the same invalidations and commits nothing new.
    let journal = journal_bytes(&fixture.root)?;
    let again = resume_session(&fixture.root, &request)?;
    assert!(!again.committed);
    assert_eq!(again.revision, resumed.revision);
    assert_eq!(again.invalidated, resumed.invalidated);
    assert_eq!(journal_bytes(&fixture.root)?, journal);
    assert_eq!(fixture.authority_digests()?, authority);
    Ok(())
}

#[test]
fn identical_open_is_an_exact_retry() -> TestResult {
    let fixture = Fixture::new("idempotent", SITE)?;
    let first = open_session(&fixture.root, &open_request()?)?;
    let journal = journal_bytes(&fixture.root)?;
    let second = open_session(&fixture.root, &open_request()?)?;
    assert_eq!(second, first);
    assert_eq!(journal_bytes(&fixture.root)?, journal);
    // Another objective is another session of another mission.
    let mut other = open_request()?;
    other.objective = "Count deliveries at the east door.".to_owned();
    let third = open_session(&fixture.root, &other)?;
    assert_ne!(third.session.session_id, first.session.session_id);
    assert_ne!(third.session.mission_id, first.session.mission_id);
    Ok(())
}

#[test]
fn a_handoff_interrupted_at_every_cut_point_is_absent_or_complete() -> TestResult {
    for (index, point) in [
        PublishCutPoint::AfterChildrenVerified,
        PublishCutPoint::AfterManifestBody,
        PublishCutPoint::AfterRootTempWrite,
        PublishCutPoint::AfterRootRename,
    ]
    .into_iter()
    .enumerate()
    {
        let fixture = Fixture::new(&format!("crash-{index}"), SITE)?;
        let opened = open_session(&fixture.root, &open_request()?)?;
        let request = handoff_request(&opened.session.session_id, "interrupted")?;
        let prepared = prepare_handoff(&fixture.root, &request)?;
        let handoff_id = prepared.record.capsule.handoff_id.clone();
        let crashed = prepared.publish_at(&[b"child".to_vec()], Some(point));
        assert!(
            matches!(crashed, Err(DeploymentSessionError::StoreInvalid(_))),
            "{point}: {crashed:?}"
        );
        let resumed = resume_session(&fixture.root, &resume_request(&handoff_id)?);
        if point == PublishCutPoint::AfterRootRename {
            // Past the commit point the root is complete and verifies end to end.
            let resumed = resumed?;
            assert_eq!(resumed.handoff.capsule.handoff_id, handoff_id);
        } else {
            assert!(
                matches!(resumed, Err(DeploymentSessionError::HandoffUnknown)),
                "{point}: {resumed:?}"
            );
            // A retry either completes the publication or is refused typed (an orphaned temporary
            // record is never adopted implicitly); it never exposes a partial root.
            match prepare_handoff(&fixture.root, &request)?.publish(&[b"child".to_vec()]) {
                Ok(published) => {
                    let resumed = resume_session(&fixture.root, &resume_request(&handoff_id)?)?;
                    assert_eq!(resumed.handoff, published.record);
                }
                Err(DeploymentSessionError::StoreInvalid(_)) => {
                    assert_eq!(point, PublishCutPoint::AfterRootTempWrite);
                    assert!(matches!(
                        resume_session(&fixture.root, &resume_request(&handoff_id)?),
                        Err(DeploymentSessionError::HandoffUnknown)
                    ));
                }
                Err(other) => return Err(format!("{point}: {other}").into()),
            }
        }
    }
    Ok(())
}

#[test]
fn tampered_unknown_foreign_and_unauthorized_handoffs_are_refused() -> TestResult {
    let fixture = Fixture::new("refusals", SITE)?;
    let opened = open_session(&fixture.root, &open_request()?)?;
    let published = prepare_handoff(
        &fixture.root,
        &handoff_request(&opened.session.session_id, "refusals")?,
    )?
    .publish(&[])?;
    let handoff_id = published.record.capsule.handoff_id.clone();

    // A consistently re-encoded record with an altered field no longer reproduces its root.
    let mut forged = published.record.clone();
    forged.capsule.created_at = TimestampNs(forged.capsule.created_at.0 + 1);
    assert!(HandoffRecord::from_bytes(&forged.to_bytes()?).is_err());
    assert_eq!(
        HandoffRecord::from_bytes(&published.record.to_bytes()?)?,
        published.record
    );

    // Unknown identity.
    assert!(matches!(
        resume_session(
            &fixture.root,
            &resume_request(&HandoffId::parse("handoff:unknown")?)?
        ),
        Err(DeploymentSessionError::HandoffUnknown)
    ));
    // Outside the recipient scope.
    let mut stranger = resume_request(&handoff_id)?;
    stranger.principal = PrincipalId::parse("principal:stranger")?;
    assert!(matches!(
        resume_session(&fixture.root, &stranger),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ));

    // Foreign: the same publication copied into another deployment.
    let other = Fixture::new("refusals-foreign", "site:session-unit-other")?;
    copy_tree(
        &fixture.root.join(PUBLICATIONS_RELPATH),
        &other.root.join(PUBLICATIONS_RELPATH),
    )?;
    assert!(matches!(
        resume_session(&other.root, &resume_request(&handoff_id)?),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ));

    // Tampered spool bytes: the published root no longer verifies.
    let mut tampered = 0;
    for file in files_under(&fixture.root.join(PUBLICATIONS_RELPATH).join("spool"))? {
        let mut bytes = fs::read(&file)?;
        if bytes
            .windows(handoff_id.as_str().len())
            .any(|window| window == handoff_id.as_str().as_bytes())
        {
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01;
            fs::write(&file, bytes)?;
            tampered += 1;
        }
    }
    assert!(tampered > 0, "the handoff record was found in the spool");
    assert!(matches!(
        resume_session(&fixture.root, &resume_request(&handoff_id)?),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ));
    Ok(())
}

#[test]
fn a_rolled_back_session_journal_is_refused() -> TestResult {
    let mut fixture = Fixture::new("rollback", SITE)?;
    let opened = open_session(&fixture.root, &open_request()?)?;
    let early = journal_bytes(&fixture.root)?;
    let published = prepare_handoff(
        &fixture.root,
        &handoff_request(&opened.session.session_id, "rollback")?,
    )?
    .publish(&[])?;
    fixture.commit(SITE)?;
    resume_session(
        &fixture.root,
        &resume_request(&published.record.capsule.handoff_id)?,
    )?;
    fs::write(
        fixture
            .root
            .join(SESSIONS_RELPATH)
            .join(SESSION_JOURNAL_FILE),
        early,
    )?;
    assert!(matches!(
        open_session(&fixture.root, &open_request()?),
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    Ok(())
}

/// fss-1s6ac: a deployment root copied byte for byte and advanced on its own is another
/// deployment. Its anchor token after the divergence is refused on the original (the token binds
/// the ledger and effect roots at its position, and the original committed another batch there),
/// and so is a handoff sealed on the copy after the divergence and carried into the original.
/// Before the divergence the copy's token is byte-identical to the original's own: it names history
/// both share, so it is not refused (the residual `SECURITY.md` states).
#[test]
fn a_handoff_and_anchor_from_a_byte_copied_deployment_are_refused_on_the_original() -> TestResult {
    let mut original = Fixture::new("fork-original", SITE)?;
    original.commit(SITE)?;
    let mut fork = Fixture::new("fork-copy", SITE)?;
    fs::remove_dir_all(&fork.root)?;
    copy_tree(&original.root, &fork.root)?;
    fork.batches = original.batches;
    let limits = OrientLimits::default();
    let head_token = |root: &Path| -> TestResult<String> {
        let history = DeploymentHistory::read(root, &limits)?;
        Ok(snapshot_anchor_token(&history.snapshot_at(history.head())?))
    };
    assert_eq!(head_token(&fork.root)?, head_token(&original.root)?);

    // Each advances by a different batch at the same position.
    fork.commit(SITE)?;
    original.batches += 10;
    original.commit(SITE)?;
    let fork_token = head_token(&fork.root)?;
    let original_history = DeploymentHistory::read(&original.root, &limits)?;
    let token = AnchorToken::parse(&fork_token).ok_or("the fork's anchor token does not parse")?;
    assert!(
        matches!(
            resolve_anchor(&original_history, &token),
            Err(AnchorRefusal::Unknown)
        ),
        "{fork_token}"
    );

    let opened = open_session(&fork.root, &open_request()?)?;
    let published = prepare_handoff(
        &fork.root,
        &handoff_request(&opened.session.session_id, "sealed on the copy")?,
    )?
    .publish(&[])?;
    let handoff_id = published.record.capsule.handoff_id.clone();
    copy_tree(
        &fork.root.join(PUBLICATIONS_RELPATH),
        &original.root.join(PUBLICATIONS_RELPATH),
    )?;
    let resumed = resume_session(&original.root, &resume_request(&handoff_id)?);
    assert!(
        matches!(
            &resumed,
            Err(DeploymentSessionError::HandoffInvalid(reason))
                if reason == "the handoff anchor is not in this deployment's committed history"
        ),
        "{:?}",
        resumed.map(|resumed| resumed.revision.capsule().revision)
    );
    // On the copy it was sealed on, the same handoff resumes.
    let _ = resume_session(&fork.root, &resume_request(&handoff_id)?)?;
    Ok(())
}

#[test]
fn equal_committed_bytes_give_equal_sessions_and_handoffs() -> TestResult {
    let run = |tag: &str| -> TestResult<(Vec<u8>, Vec<u8>, Vec<String>)> {
        let mut fixture = Fixture::new(tag, SITE)?;
        let opened = open_session(&fixture.root, &open_request()?)?;
        let published = prepare_handoff(
            &fixture.root,
            &handoff_request(&opened.session.session_id, "determinism")?,
        )?
        .publish(&[])?;
        fixture.commit(SITE)?;
        let resumed = resume_session(
            &fixture.root,
            &resume_request(&published.record.capsule.handoff_id)?,
        )?;
        Ok((
            published.record.to_bytes()?,
            resumed.revision.as_bytes().to_vec(),
            resumed.invalidated,
        ))
    };
    assert_eq!(run("determinism-a")?, run("determinism-b")?);
    Ok(())
}

fn tree_snapshot(root: &Path) -> TestResult<Vec<(PathBuf, Vec<u8>)>> {
    let mut entries = Vec::new();
    for file in files_under(root)? {
        let rel = file.strip_prefix(root)?.to_path_buf();
        entries.push((rel, fs::read(&file)?));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

#[test]
fn session_access_debits_layout_and_ledger_before_reading_the_payload() -> TestResult {
    use crate::agent_orient::MetadataReadBudget;

    let mut fixture = Fixture::new("session-guard-cost", SITE)?;
    fixture.commit(SITE)?;
    let root = &fixture.root;
    let before = tree_snapshot(root)?;
    let layout = fs::read(root.join("LAYOUT"))?.len();
    let ledger = fs::read(root.join(RELATIVE_PATH_LEDGER))?.len();
    assert!(ledger > 0);
    let read = |budget: &MetadataReadBudget, cancelled: &dyn Fn() -> bool| {
        super::check_agent_access(root, Some(budget), cancelled, None)
    };
    for (bytes, attempts) in [
        (layout - 1, 2),
        (layout + ledger - 1, 2),
        (layout + ledger, 1),
    ] {
        let short = MetadataReadBudget::new(bytes, attempts);
        assert!(read(&short, &|| false).is_err());
        assert!(short.exhausted());
        let used = short.consumed();
        assert!(used.0 <= layout as u64 && used.1 <= attempts as u64);
        assert!(read(&short, &|| false).is_err());
        assert_eq!(short.consumed(), used);
    }
    let exact = MetadataReadBudget::new(layout + ledger, 2);
    read(&exact, &|| false)?;
    assert_eq!(exact.consumed(), ((layout + ledger) as u64, 2));
    let stop = MetadataReadBudget::default();
    assert!(matches!(
        read(&stop, &|| stop.consumed().0 == layout as u64),
        Err(DeploymentSessionError::Time(
            super::SessionTimeError::Cancelled
        ))
    ));
    assert!(stop.was_cancelled());
    assert_eq!(stop.consumed().0, layout as u64);
    assert!(tree_snapshot(root)? == before);
    Ok(())
}

#[test]
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn native_fence_observation_is_bounded_cancellable_and_read_only() -> TestResult {
    use crate::agent_orient::MetadataReadBudget;
    use crate::deployment_backup::{
        BackupAccess, BackupAuthority, BackupLimits, create_backup, prepare_backup, restore_backup,
    };
    use crate::migration::{
        DeploymentLayoutV2, MIGRATION_RECEIPT_FILENAME, MigrationRequest, migrate_v1_to_v2,
    };
    use crate::{DeploymentLimits, DurableEffectJournal};
    use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
    use fss_pack::{PACK_KIND_RAW_PAYLOAD, PackConfig, PackObjectInput, PackStore};
    use fss_projection_store::{MvccProjectionStore, PackStorePayloadResolver};
    use std::cell::Cell;

    struct Allow;
    impl BackupAuthority for Allow {
        fn permit(&self, _: BackupAccess<'_>) -> bool {
            true
        }
    }
    let site = Fixture::new("packed-restoration", SITE)?;
    let limits = DeploymentLimits::standard();
    let restore_with_session = |root: &Path, name: &str| -> TestResult<PathBuf> {
        let bundle = site.root.join(format!("bundle-{name}"));
        let destination = site.root.join(format!("target-{name}"));
        open_session(root, &open_request()?)?;
        let bounds = BackupLimits::default();
        let manifest = prepare_backup(root, limits, bounds, &Allow, &site.cx)?;
        assert!(manifest.agent_state().is_some());
        create_backup(
            root,
            &bundle,
            manifest.digest(),
            limits,
            bounds,
            &Allow,
            &site.cx,
        )?;
        restore_backup(
            &bundle,
            &destination,
            manifest.digest(),
            bounds,
            &Allow,
            &site.cx,
        )?;
        Ok(destination)
    };
    let root = site.root.join("native");
    fs::create_dir_all(root.join("effects"))?;
    fs::create_dir_all(root.join("forwarded-requests"))?;
    {
        let packs = PackStore::open(&root, PackConfig::default())?;
        let ledger = MerkleEpochLedger::open(
            root.join("ledger"),
            SITE,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let resolver = PackStorePayloadResolver::new(&packs);
        drop(MvccProjectionStore::open_or_rebuild(
            root.join("projections/mvcc"),
            &ledger,
            &resolver,
        )?);
        drop(DurableEffectJournal::open(
            root.join("effects/journal.fssj"),
            IncompleteTailPolicy::Reject,
        )?);
        let layout = DeploymentLayoutV2::new(SITE, limits.canonical_digest()?);
        fs::write(root.join("LAYOUT"), layout.to_canonical_text())?;
    }
    let destination = restore_with_session(&root, "native")?;

    // The writer is only used to construct the next case. The frozen region
    // covers the ordinary active pack, a sealed pack, then a new active pack.
    for pass in 0..3 {
        if pass != 0 {
            let packs = PackStore::open(&destination, PackConfig::default())?;
            if pass == 1 {
                assert!(packs.seal_active_pack()?.is_some());
            } else {
                packs.append_batch(&[PackObjectInput {
                    expected_digest: None,
                    object_kind: PACK_KIND_RAW_PAYLOAD,
                    flags: 0,
                    payload: b"later unrelated payload",
                }])?;
            }
        }
        let before = tree_snapshot(&destination)?;
        let read = |budget: &MetadataReadBudget, cancelled: &dyn Fn() -> bool| {
            super::check_agent_access(&destination, Some(budget), cancelled, None)
        };
        let admitted = MetadataReadBudget::default();
        assert!(matches!(
            read(&admitted, &|| false),
            Err(DeploymentSessionError::StoreInvalid(s)) if s.contains("historical read-only")
        ));
        let (bytes, calls) = admitted.consumed();
        let layout_len = fs::metadata(destination.join("LAYOUT"))?.len();
        // First admission plus both checks under the shared deployment locks.
        assert!(bytes >= 3 * layout_len && calls >= 3);
        let too_short = MetadataReadBudget::new(usize::try_from(layout_len)? - 1, 1);
        assert!(read(&too_short, &|| false).is_err());
        assert!(too_short.exhausted());
        assert_eq!(too_short.consumed(), (0, 1));
        let bytes = usize::try_from(bytes)?;
        let calls = usize::try_from(calls)?;
        for (max_bytes, max_calls) in [(bytes - 1, calls), (bytes, calls - 1)] {
            let short = MetadataReadBudget::new(max_bytes, max_calls);
            assert!(read(&short, &|| false).is_err());
            assert!(short.exhausted());
            let usage = short.consumed();
            assert!(read(&short, &|| false).is_err());
            assert_eq!(short.consumed(), usage);
        }
        let exact = MetadataReadBudget::new(bytes, calls);
        assert!(matches!(
            read(&exact, &|| false),
            Err(DeploymentSessionError::StoreInvalid(s)) if s.contains("historical read-only")
        ));
        let cut = MetadataReadBudget::default();
        let signalled = Cell::new(false);
        let cancel = || cut.consumed().0 == bytes as u64 && !signalled.replace(true);
        assert!(matches!(
            read(&cut, &cancel),
            Err(DeploymentSessionError::Time(
                super::SessionTimeError::Cancelled
            ))
        ));
        assert!(signalled.get() && cut.was_cancelled());
        assert!(read(&cut, &|| false).is_err());
        assert!(tree_snapshot(&destination)? == before);
    }

    // The verified migration prefix belongs to this manifest. A missing or
    // damaged receipt must not silently switch the origin back to native.
    let mut legacy = Fixture::new("origin-for-migration", SITE)?;
    legacy.commit(SITE)?;
    let migrated = site.root.join("migrated");
    let request = MigrationRequest::new(&legacy.root, &migrated);
    let receipt = migrate_v1_to_v2(&request, &|| false)?;
    assert_eq!(receipt.batches_migrated, 1);
    let restored = restore_with_session(&migrated, "migrated")?;
    let original = tree_snapshot(&restored)?;
    let access = |root: &Path| super::check_agent_access(root, None, &|| false, None);
    assert!(matches!(
        access(&restored),
        Err(DeploymentSessionError::StoreInvalid(s)) if s.contains("historical read-only")
    ));
    assert!(tree_snapshot(&restored)? == original);
    for variant in ["absent", "truncated"] {
        let copy = site.root.join(variant);
        let mut exercised = false;
        for (path, bytes) in &original {
            let file = copy.join(path);
            fs::create_dir_all(file.parent().ok_or("missing parent")?)?;
            if path == Path::new(MIGRATION_RECEIPT_FILENAME) {
                exercised = true;
                if variant == "truncated" {
                    fs::write(file, b"{")?;
                }
            } else {
                fs::write(file, bytes)?;
            }
        }
        assert!(exercised);
        let frozen = tree_snapshot(&copy)?;
        assert!(matches!(
            access(&copy),
            Err(DeploymentSessionError::StoreInvalid(s)) if s.contains("fence custody is invalid")
        ));
        assert!(tree_snapshot(&copy)? == frozen);
    }
    Ok(())
}

#[test]
fn missing_session_lookup_does_not_initialize_the_store() -> TestResult {
    let fixture = Fixture::new("lookup-empty", SITE)?;
    let root = &fixture.root;
    let before = tree_snapshot(root)?;
    let request = handoff_request(&fss_core::SessionId::parse("session:unused")?, "Inspect")?;
    for _ in 0..2 {
        assert!(matches!(
            prepare_handoff(root, &request),
            Err(DeploymentSessionError::SessionUnknown)
        ));
        assert_eq!(tree_snapshot(root)?, before);
        assert!(!root.join("agent").try_exists()?);
    }
    let opened = open_session(root, &open_request()?)?;
    let valid = handoff_request(&opened.session.session_id, "Live")?;
    drop(prepare_handoff(root, &valid)?);
    Ok(())
}

#[test]
fn existing_session_lookup_cannot_create_a_missing_lock_or_journal() -> TestResult {
    let fixture = Fixture::new("lookup-partial", SITE)?;
    let root = &fixture.root;
    let directory = root.join(SESSIONS_RELPATH);
    fs::create_dir_all(&directory)?;
    let request = handoff_request(&fss_core::SessionId::parse("session:unused")?, "Check")?;
    let pin = directory.join(super::SESSION_ROOT_PIN_FILE);
    fs::write(pin, ContentDigest::sha256(b"unavailable prefix").to_text())?;
    let before = tree_snapshot(root)?;
    assert!(matches!(
        prepare_handoff(root, &request),
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    assert_eq!(tree_snapshot(root)?, before);
    assert!(!directory.join(super::SESSION_LOCK_FILE).try_exists()?);

    let fixture = Fixture::new("lookup-lock-only", SITE)?;
    let root = &fixture.root;
    let directory = root.join(SESSIONS_RELPATH);
    fs::create_dir_all(&directory)?;
    let lock = fs::File::create_new(directory.join(super::SESSION_LOCK_FILE))?;
    lock.try_lock()?;
    let before = tree_snapshot(root)?;
    assert!(matches!(
        prepare_handoff(root, &request),
        Err(DeploymentSessionError::StoreLocked)
    ));
    drop(lock);
    assert!(matches!(
        prepare_handoff(root, &request),
        Err(DeploymentSessionError::SessionUnknown)
    ));
    assert_eq!(tree_snapshot(root)?, before);
    assert!(!directory.join(SESSION_JOURNAL_FILE).try_exists()?);
    Ok(())
}

#[test]
fn first_open_retries_when_another_client_started_the_journal() -> TestResult {
    use super::{JournalAccess, SessionJournal, learning};

    let fixture = Fixture::new("competing-first-open", SITE)?;
    let root = &fixture.root;
    let path = root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE);
    // This client saw no journal. The other client gets there first.
    assert!(!path.try_exists()?);
    let request = open_request()?;
    let first = open_session(root, &request)?;
    let before = tree_snapshot(root)?;

    // A publication in progress can make an unlocked inventory look corrupt.
    // A new opening must start over even if the publisher finishes in time.
    let held = fss_publication::LocalRootPublisher::open(
        root.join(PUBLICATIONS_RELPATH),
        super::publication_limits(),
    )?;
    assert!(matches!(
        learning::preflight_publication_inventory(root, false),
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    assert!(matches!(
        SessionJournal::acquire(root, JournalAccess::StartSession),
        Err(DeploymentSessionError::StoreLocked)
    ));
    drop(held);
    learning::preflight_publication_inventory(root, false)?;
    assert!(matches!(
        SessionJournal::acquire(root, JournalAccess::StartSession),
        Err(DeploymentSessionError::StoreLocked)
    ));
    assert_eq!(tree_snapshot(root)?, before);
    assert_eq!(open_session(root, &request)?, first);
    assert_eq!(tree_snapshot(root)?, before);
    Ok(())
}

#[test]
fn racing_start_cannot_hide_unowned_or_damaged_custody() -> TestResult {
    use super::{JournalAccess, SessionJournal};

    let fixture = Fixture::new("damaged-first-open", SITE)?;
    let root = &fixture.root;
    let directory = root.join(SESSIONS_RELPATH);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(SESSION_JOURNAL_FILE), b"damaged")?;
    let before = tree_snapshot(root)?;
    assert!(matches!(
        SessionJournal::acquire(root, JournalAccess::StartSession),
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    assert_eq!(tree_snapshot(root)?, before);
    assert!(!directory.join(super::SESSION_LOCK_FILE).try_exists()?);

    // A retry from a new snapshot must validate the competing journal.
    drop(fs::File::create_new(
        directory.join(super::SESSION_LOCK_FILE),
    )?);
    let before = tree_snapshot(root)?;
    assert!(matches!(
        SessionJournal::acquire(root, JournalAccess::StartSession),
        Err(DeploymentSessionError::StoreLocked)
    ));
    assert!(matches!(
        open_session(root, &open_request()?),
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    assert_eq!(tree_snapshot(root)?, before);
    Ok(())
}

#[test]
fn open_session_preflight_refusal_leaves_agent_directory_byte_identical() -> TestResult {
    // Case 1: agent/publications is an invalid non-directory layout.
    {
        let fixture = Fixture::new("preflight-invalid-layout", SITE)?;
        let agent_dir = fixture.root.join("agent");
        fs::create_dir_all(&agent_dir)?;
        fs::write(fixture.root.join(PUBLICATIONS_RELPATH), b"not-a-directory")?;
        let before = tree_snapshot(&fixture.root)?;
        let result = open_session(&fixture.root, &open_request()?);
        assert!(
            matches!(
                result,
                Err(DeploymentSessionError::StoreInvalid(ref msg))
                    if msg.contains("invalid layout") || msg.contains("non-directory")
            ),
            "expected invalid/non-directory layout refusal, got {result:?}"
        );
        assert!(!fixture.root.join(SESSIONS_RELPATH).exists());
        assert_eq!(tree_snapshot(&fixture.root)?, before);
    }

    // Case 2: agent/publications has a foreign file (incomplete/corrupt inventory).
    {
        let fixture = Fixture::new("preflight-foreign-root", SITE)?;
        let publications = fixture.root.join(PUBLICATIONS_RELPATH);
        drop(fss_publication::LocalRootPublisher::open(
            &publications,
            super::publication_limits(),
        )?);
        fs::write(publications.join("roots").join("stray.foreign"), b"corrupt")?;
        let before = tree_snapshot(&fixture.root)?;
        let result = open_session(&fixture.root, &open_request()?);
        assert!(
            matches!(result, Err(DeploymentSessionError::StoreInvalid(ref msg)) if msg.contains("incomplete or corrupt")),
            "expected incomplete/corrupt inventory refusal, got {result:?}"
        );
        assert!(!fixture.root.join(SESSIONS_RELPATH).exists());
        assert_eq!(tree_snapshot(&fixture.root)?, before);
    }

    // Case 3: concurrent writer actively holds agent/publications/LOCK.
    {
        let fixture = Fixture::new("preflight-locked-publications", SITE)?;
        let publications = fixture.root.join(PUBLICATIONS_RELPATH);
        let holder =
            fss_publication::LocalRootPublisher::open(&publications, super::publication_limits())?;
        let before = tree_snapshot(&fixture.root)?;
        let result = open_session(&fixture.root, &open_request()?);
        drop(holder);
        assert!(
            matches!(result, Err(DeploymentSessionError::StoreInvalid(ref msg)) if msg.contains("incomplete or corrupt")),
            "expected writer-held refusal, got {result:?}"
        );
        assert!(!fixture.root.join(SESSIONS_RELPATH).exists());
        assert_eq!(tree_snapshot(&fixture.root)?, before);
    }

    Ok(())
}

fn files_under(directory: &Path) -> TestResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn copy_tree(from: &Path, to: &Path) -> TestResult {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
