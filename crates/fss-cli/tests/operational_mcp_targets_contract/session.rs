#![forbid(unsafe_code)]
//! The same operational read must satisfy both the caller's grants and
//! the named session at disclosure, including through the short CLI verbs.
use super::evidence::sample;
use super::{
    ALL_CAPS, CAP_AGENT_QUERY, CAP_RETENTION_PREPARE, ERR_CAPABILITY_DENIED, OpsFixture, PRINCIPAL,
    ResponseStatus, Test, checked_cli, checked_response, field, masks::inventory_bytes, text,
};
use fss_cli::envelope_dispatch::{DispatchAuthority, RequestEnvelopeSpec, dispatch_envelope_json};
use fss_cli::error::ExitIdentity;
use fss_cli::json_output::{object, string, strings};
use fss_cli::query_cmd::ops_targets::{
    OpsDispatch, execute_with_control, holds_masks::HoldsQueryRequest,
};
use fss_cli::{RequestControl, execute_fss_with_time, parse_fss_args};
use fss_core::json_input::Value;
use fss_core::{AgentOperation, AgentView, PrincipalId, SensorId, SessionId, TimestampNs};
use fss_reference::deployment_session::{
    OpenSessionRequest, SESSION_ROOT_PIN_FILE, SESSIONS_RELPATH, SessionContext,
    SessionTimeAuthority, SessionTimeError, open_session,
};
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;
use std::cell::Cell;
use std::path::Path;
use std::time::Instant;

const MASK: &str = r#"{"intent":"privacy-mask","sensor":"sensor:driveway-cam","resolution":[96,64],"rectangles":[[10,8,30,20]]}"#;
const HOLDS: &str = r#"{"target":"holds"}"#;
const NOW: i128 = 1_800_000_000_000_000_000;
struct Clock<F>(F);
impl<F: Fn() -> Result<TimestampNs, SessionTimeError>> SessionTimeAuthority for Clock<F> {
    fn observe(&self, _: &Path, principal: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
        assert_eq!(principal.as_str(), PRINCIPAL);
        (self.0)()
    }
}
fn principal() -> Test<PrincipalId> {
    Ok(PrincipalId::parse(PRINCIPAL)?)
}

fn withheld(response: &Value) -> Test {
    assert_eq!(field(response, "payload")?, &Value::Null);
    assert_eq!(text(response, "outcome")?, "refused");
    assert!(!format!("{response:?}").contains("driveway-cam"));
    Ok(())
}

fn with_session(input: &str, id: &str) -> String {
    input.replacen('{', &format!(r#"{{"session":"{id}","#), 1)
}

fn mcp(site: &OpsFixture, grants: &[&str], tool: &str, input: String, denied: bool) -> Test<Value> {
    let response =
        super::evidence::observed_mcp(site, grants, "session-check", tool, &input, denied)?;
    if denied {
        withheld(&response)?;
    }
    Ok(response)
}

fn direct(site: &OpsFixture, session_id: Option<SessionId>, owner: PrincipalId) -> Test<Value> {
    let request = object(&[
        ("target", string("holds")),
        ("principal", string(owner.as_str())),
        (
            "session",
            session_id
                .as_ref()
                .map_or_else(|| "null".into(), |sid| string(sid.as_str())),
        ),
    ]);
    let dispatch = OpsDispatch::Holds(HoldsQueryRequest {
        root: site.root.clone(),
        principal: owner,
        session_id,
        sensor: None,
        attested_now_ns: None,
        granted_capabilities: [CAP_AGENT_QUERY.to_owned(), CAP_RETENTION_PREPARE.to_owned()].into(),
    });
    let started = Instant::now();
    let (answer, exit) = execute_with_control(&dispatch, &RequestControl::uncancelled());
    sample(
        "session-check",
        "direct",
        &request,
        started,
        &answer,
        exit.code.into(),
        None,
    );
    checked_response(&answer, ResponseStatus::Identity(exit))
}

#[test]
fn supplying_a_session_requires_an_existing_journal_on_every_surface() -> Test {
    let site = OpsFixture::build("missing-session")?;
    let id = SessionId::parse("session:missing")?;
    let before = inventory_bytes(&site.root)?;
    let caps = &[CAP_AGENT_QUERY, CAP_RETENTION_PREPARE];
    let mut command = super::evidence::cli();
    command
        .args([
            "query",
            "--target",
            "holds",
            "--principal",
            PRINCIPAL,
            "--capability",
            CAP_AGENT_QUERY,
            "--capability",
            CAP_RETENTION_PREPARE,
            "--json",
            "--root",
        ])
        .arg(&site.root);
    let auth = DispatchAuthority::with_capabilities(
        site.root.clone(),
        principal()?,
        caps.iter().copied().map(str::to_owned).collect(),
    );
    let mut spec =
        RequestEnvelopeSpec::for_operation(AgentOperation::Query, "req:holds", principal()?, HOLDS);
    for session in [None, Some(id.clone())] {
        if let Some(owner) = &session {
            command.args(["--session", owner.as_str()]);
        }
        let args = strings(command.get_args().map(|v| v.to_string_lossy()));
        let started = Instant::now();
        let output = command.output()?;
        sample(
            "session-check",
            "cli",
            &args,
            started,
            std::str::from_utf8(&output.stdout)?,
            output.status.code().ok_or("signal")?,
            None,
        );
        let cli = checked_cli(&output)?;
        let local = direct(&site, session.clone(), principal()?)?;
        let input = session.as_ref().map_or_else(
            || HOLDS.to_owned(),
            |owner| with_session(HOLDS, owner.as_str()),
        );
        let transport = mcp(&site, caps, "query", input, session.is_some())?;
        spec.session_id = session.clone();
        let wire = spec.to_json();
        let started = Instant::now();
        let reply = dispatch_envelope_json(&auth, &wire);
        sample(
            "session-check",
            "universal",
            &wire,
            started,
            &reply.response_json,
            reply.exit_identity.code.into(),
            Some(&reply),
        );
        let universal = checked_response(
            &reply.response_json,
            ResponseStatus::Identity(reply.exit_identity),
        )?;
        for answer in [&cli, &transport, &universal, &local] {
            if session.is_some() {
                withheld(answer)?;
            } else {
                assert_eq!(
                    text(answer, "outcome")?,
                    "ok",
                    "{:?}",
                    field(answer, "errorId")?
                );
            }
        }
    }
    for (tool, input) in [
        ("query", r#"{"target":"cameras"}"#.to_owned()),
        (
            "query",
            r#"{"target":"graph","projection":"SensorCoverageGraph","algorithm":"ALG-BRIDGE-001"}"#
                .to_owned(),
        ),
        ("query", r#"{"target":"privacy-masks"}"#.to_owned()),
        ("plan", MASK.to_owned()),
        (
            "investigate",
            format!(
                r#"{{"transition":"probe-detect","case_id":"case-one","hypothesis_id":"hypothesis-one","import_id":"{}","max_frames":2}}"#,
                site.import_id.to_text()
            ),
        ),
    ] {
        mcp(
            &site,
            ALL_CAPS,
            tool,
            with_session(&input, id.as_str()),
            true,
        )?;
    }
    assert_eq!(inventory_bytes(&site.root)?, before);
    assert!(!site.root.join(SESSIONS_RELPATH).exists());
    Ok(())
}

fn request() -> Test<OpenSessionRequest> {
    Ok(OpenSessionRequest {
        mission: "Read the retained deployment".into(),
        objective: "Verify existing grants again at disclosure".into(),
        principal: principal()?,
        view: AgentView::Brief,
        token_budget: 100_000,
    })
}

#[test]
fn existing_workspace_is_an_additional_ceiling_through_restart() -> Test {
    let site = OpsFixture::build("grant-ceiling")?;
    let open=mcp(&site,ALL_CAPS,"session_open",
        r#"{"mission":"Verify a current deployment","objective":"Confirm limits","budget_tokens":100000}"#.into(),false)?;
    let id = text(&open, "sessionId")?;
    let holds = with_session(HOLDS, id);
    let initial = mcp(&site, ALL_CAPS, "query", holds.clone(), false)?;
    assert_eq!(text(&initial, "sessionId")?, id);
    mcp(&site, &[CAP_AGENT_QUERY], "query", holds.clone(), true)?;
    mcp(&site, ALL_CAPS, "query", holds.clone(), false)?;
    let quote = mcp(&site, ALL_CAPS, "plan", with_session(MASK, id), false)?;
    let approval = text(field(&quote, "payload")?, "approvalDigest")?;
    let approved = MASK.replacen('{', &format!(r#"{{"approval_digest":"{approval}","#), 1);
    // Fresh sessions carry the preparation grant only. Neither a correct
    // operator approval nor a launcher's commit grant may upgrade a session.
    let before = inventory_bytes(&site.root)?;
    let refusal = mcp(&site, ALL_CAPS, "commit", with_session(&approved, id), true)?;
    assert_eq!(text(&refusal, "errorId")?, ERR_CAPABILITY_DENIED);
    for (path, digest) in inventory_bytes(&site.root)? {
        if !path.starts_with(site.root.join(SESSIONS_RELPATH)) {
            assert_eq!(before.get(&path), Some(&digest), "{path:?}");
        }
    }
    let recorded = mcp(&site, ALL_CAPS, "commit", approved, false)?;
    assert_eq!(text(field(&recorded, "payload")?, "status")?, "retained");
    mcp(&site, ALL_CAPS, "query", holds, true)?;
    mcp(&site, ALL_CAPS, "query", HOLDS.to_owned(), false)?;
    Ok(())
}

#[test]
fn evidence_clock_session_rechecks_owner_and_revocation() -> Test {
    use fss_reference::deployment_session::cancellation::{CAP_SESSION_CANCEL, cancel_session};
    let site = OpsFixture::build("owner-revocation")?;
    let opened = open_session(&site.root, &request()?)?;
    let id = opened.session.session_id;
    let before = inventory_bytes(&site.root)?;
    let other = direct(
        &site,
        Some(id.clone()),
        PrincipalId::parse("principal:other")?,
    )?;
    withheld(&other)?;
    let good = direct(&site, Some(id.clone()), principal()?)?;
    assert_eq!(text(&good, "outcome")?, "ok");
    assert_eq!(inventory_bytes(&site.root)?, before);
    let authority = super::test_authority(CAP_SESSION_CANCEL)?;
    let approval = cancel_session(&site.root, &id, &authority, None)?
        .plan
        .approval_digest()?;
    cancel_session(&site.root, &id, &authority, Some(approval))?;
    let closed = inventory_bytes(&site.root)?;
    withheld(&direct(&site, Some(id), principal()?)?)?;
    assert_eq!(inventory_bytes(&site.root)?, closed);
    Ok(())
}

fn advance(site: &OpsFixture) -> Test {
    let policy = PrivacyMaskPolicy::new(
        SensorId::parse("sensor:driveway-cam")?,
        [96, 64],
        &[[0, 0, 16, 24]],
    )?;
    let (_, cx) = super::write_authority(&site.root)?;
    let mut deployment = super::ReferenceDeployment::open(&site.root, super::SITE, &cx)?;
    let approval = super::preview_mask(&deployment, &policy)?.approval;
    super::declare_mask(&mut deployment, &policy, approval, &cx)?;
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn the_final_clock_can_withhold_every_alias_and_settle_expiry() -> Test {
    for (args, fault) in [
        (
            &[
                "investigate",
                "--transition",
                "probe-corroborate",
                "--capability",
                super::CAP_AGENT_INVESTIGATE,
                "--cameras",
                super::evidence::CAMERAS,
                "--observations",
                super::evidence::OBS,
            ][..],
            "expired",
        ),
        (
            &[
                "query",
                "--target",
                "fusion",
                "--capability",
                CAP_AGENT_QUERY,
                "--evidence",
                r#"[{"id":"e1","sensor":"sensor:cam-a","failure_domains":["poe:a"],"llr_lo":1300,"llr_hi":1500,"calibration_generation":"cal:v1"}]"#,
            ][..],
            "uncertain",
        ),
        (&["hold", "list"][..], "expired"),
        (&["camera", "list"][..], "storage"),
        (&["graph", "coverage"][..], "moved"),
        (&["fuse", "evaluate"][..], "expired"),
        (
            &[
                "query",
                "--target",
                "holds",
                "--capability",
                CAP_AGENT_QUERY,
                "--capability",
                CAP_RETENTION_PREPARE,
            ][..],
            "uncertain",
        ),
    ] {
        let site = OpsFixture::build("final-release")?;
        let opened = open_session(
            SessionContext::runtime(&site.root, &Clock(|| Ok(TimestampNs(NOW)))),
            &request()?,
        )?;
        let root = site.root.to_str().ok_or("fixture path")?;
        let argv = args.iter().copied().chain([
            "--root",
            root,
            "--principal",
            PRINCIPAL,
            "--session",
            opened.session.session_id.as_str(),
            "--json",
        ]);
        let command = || parse_fss_args(argv.clone().map(Into::into));
        let pin = site.root.join(SESSIONS_RELPATH).join(SESSION_ROOT_PIN_FILE);
        let before = std::fs::read(&pin)?;
        let count = Cell::new(0);
        let clock = Clock(|| {
            count.set(count.get() + 1);
            if count.get() == 2 {
                match fault {
                    "expired" => return Ok(TimestampNs(opened.session.expires_at_ns)),
                    "storage" => assert!(std::fs::write(&pin, b"drift").is_ok()),
                    "moved" => assert!(advance(&site).is_ok()),
                    _ => return Err(SessionTimeError::Uncertain),
                }
            }
            Ok(TimestampNs(NOW))
        });
        let request = strings(argv.clone());
        let parsed = command()?;
        let started = Instant::now();
        let (reply, exit) = execute_fss_with_time(parsed, &clock);
        sample(
            &format!("clock-{fault}"),
            "clock",
            &request,
            started,
            &reply,
            exit.code.into(),
            None,
        );
        assert_eq!(count.get(), 2, "{args:?} {reply}");
        assert_eq!(exit, ExitIdentity::AGENT_REFUSED, "{args:?} {reply}");
        withheld(&checked_response(&reply, ResponseStatus::Identity(exit))?)?;
        let current = std::fs::read(&pin)?;
        match fault {
            "expired" => {
                assert_ne!(current, before);
                let (reply, exit) =
                    execute_fss_with_time(command()?, &Clock(|| Ok(TimestampNs(NOW))));
                withheld(&checked_response(&reply, ResponseStatus::Identity(exit))?)?;
            }
            "storage" => assert_eq!(current, b"drift"),
            _ => assert_eq!(current, before),
        }
    }
    Ok(())
}

fn advance_workspace(
    root: &Path,
    opened: &fss_reference::deployment_session::OpenedSession,
) -> Test {
    use fss_reference::agent_session::checkpoint::journal::{
        DurableSessionLimits, DurableSessionStore,
    };
    use fss_reference::agent_session::work_claims::WorkClaimLimits;
    use fss_reference::agent_session::workspace::{WorkspaceWrite, WorkspaceWriteMode};
    use fss_reference::deployment_session::{SESSION_JOURNAL_FILE, SESSION_LOCK_FILE};
    let dir = root.join(SESSIONS_RELPATH);
    let lock = std::fs::File::open(dir.join(SESSION_LOCK_FILE))?;
    lock.try_lock()?;
    let mut writer = DurableSessionStore::open_existing_with_coordination(
        dir.join(SESSION_JOURNAL_FILE),
        opened.journal_root,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    let mut capsule = opened.revision.capsule().clone();
    capsule.revision += 1;
    let change = WorkspaceWrite {
        expected_head: Some(opened.revision.digest()),
        capsule,
        mode: WorkspaceWriteMode::Advance,
    };
    writer.publish_workspace(
        &principal()?,
        change,
        TimestampNs(opened.session.created_at_ns),
    )?;
    let root = writer.committed_root();
    assert_ne!(root, opened.journal_root);
    std::fs::write(
        dir.join(SESSION_ROOT_PIN_FILE),
        format!("{}\n", root.to_text()),
    )?;
    Ok(())
}

#[test]
fn compare_the_workspace_inside_the_owner_before_settling_a_clock() -> Test {
    use fss_cli::envelope_dispatch::dispatch_envelope_json_with_control;
    use fss_cli::session_time::HostSessionTime;
    use fss_core::{BudgetVector, ContentDigest};
    use fss_reference::deployment_session::orient::WorkspacePrecondition;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let site = OpsFixture::build("workspace-compare")?;
    let opened = open_session(
        SessionContext::runtime(&site.root, &HostSessionTime::default()),
        &request()?,
    )?;
    let auth = DispatchAuthority::with_capabilities(
        site.root.clone(),
        principal()?,
        ALL_CAPS.iter().copied().map(str::to_owned).collect(),
    );
    let mut spec = RequestEnvelopeSpec::for_operation(
        AgentOperation::Query,
        "req:admitted",
        principal()?,
        HOLDS,
    );
    spec.session_id = Some(opened.session.session_id.clone());
    spec.expected_workspace_revision = Some(opened.revision.capsule().revision);
    let mut small = spec.clone();
    small.budget = BudgetVector::builder().bytes(4096).build()?;
    let saved = inventory_bytes(&site.root)?;
    let denied = dispatch_envelope_json(&auth, &small.to_json());
    assert_eq!(
        denied.receipt.error_id.as_deref(),
        Some("ERR-BUDGET-EXHAUSTED-001")
    );
    assert_eq!(
        inventory_bytes(&site.root)?,
        saved,
        "a refused read settled the clock"
    );
    let mut preview =
        RequestEnvelopeSpec::for_operation(AgentOperation::Plan, "req:compare", principal()?, MASK);
    preview.session_id = spec.session_id.clone();
    preview.expected_decision_fingerprint =
        Some(ContentDigest::sha256(b"different workspace decision"));
    let mismatch = dispatch_envelope_json(&auth, &preview.to_json());
    assert_eq!(
        mismatch.receipt.error_id.as_deref(),
        Some("ERR-AGENT-SESSION-STALE-001"),
        "{}",
        mismatch.response_json
    );
    assert_eq!(inventory_bytes(&site.root)?, saved);
    let check = WorkspacePrecondition {
        revision: spec.expected_workspace_revision,
        decision: None,
    };
    let id = &opened.session.session_id;
    check.check_recorded(&site.root, &principal()?, id, &|| false)?;
    assert!(
        check
            .check_recorded(&site.root, &principal()?, id, &|| true)
            .is_err()
    );

    // The first two probes bracket request validation. On entry to the
    // native owner publish a genuine successor with the same evidence head.
    let checks = AtomicUsize::new(0);
    let during = || {
        if checks.fetch_add(1, Ordering::Relaxed) == 2 {
            assert!(advance_workspace(&site.root, &opened).is_ok());
        }
        false
    };
    let stale =
        dispatch_envelope_json_with_control(&auth, &spec.to_json(), &RequestControl::new(&during));
    assert!(checks.load(Ordering::Relaxed) > 2);
    assert_eq!(
        stale.receipt.error_id.as_deref(),
        Some("ERR-AGENT-SESSION-STALE-001"),
        "{}",
        stale.response_json
    );
    withheld(&checked_response(
        &stale.response_json,
        ResponseStatus::Identity(stale.exit_identity),
    )?)?;
    assert!(
        check
            .check_recorded(&site.root, &principal()?, id, &|| false)
            .is_err()
    );
    spec.expected_workspace_revision = Some(opened.revision.capsule().revision + 1);
    let valid = dispatch_envelope_json(&auth, &spec.to_json());
    assert_eq!(valid.receipt.outcome, "ok", "{}", valid.response_json);
    spec.expected_decision_fingerprint =
        Some(ContentDigest::sha256(b"different output fingerprint"));
    let guarded = dispatch_envelope_json(&auth, &spec.to_json());
    let summary = checked_response(
        &guarded.response_json,
        ResponseStatus::Identity(guarded.exit_identity),
    )?;
    withheld(&summary)?;
    assert_eq!(text(&summary, "sessionId")?, id.as_str());
    assert_eq!(text(&summary, "safeRetry")?, "no");
    assert!(guarded.response_json.contains("expiry may have advanced"));
    assert!(
        field(field(&summary, "executionBoundary")?, "notStarted")?
            .array()
            .is_some_and(<[_]>::is_empty)
    );
    Ok(())
}
