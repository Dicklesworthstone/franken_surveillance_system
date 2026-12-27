#![forbid(unsafe_code)]
//! Plan intents must observe one complete authority and effect prefix under the real writers.

use super::*;
use crate::deployment_session::episode::{CloseRequest, TerminalOutcome, read_episode};
use crate::deployment_session::mission::{MissionAction, MissionError, MissionRequest};
use crate::deployment_session::plan::{AlertRoute, PlanRecord, publish_plan};
use crate::deployment_session::{
    PlanDeployment, SessionContext, SessionTimeAuthority, SessionTimeError,
};
use crate::migration::{MigrationRequest, migrate_v1_to_v2};
use crate::webhook::WebhookDisclosureProfile;
use std::cell::Cell;
use std::fs::File;
use std::io::Write;

fn close_request(root: &Path) -> TestResult<CloseRequest> {
    let session = open_session(root, &open_request()?)?.session;
    Ok(CloseRequest {
        session_id: session.session_id,
        principal: session.principal_id,
        plan_id: "plan:unpublished".into(),
    })
}

fn layouts(tag: &str) -> TestResult<(Fixture, Fixture, PathBuf)> {
    let mut v1 = Fixture::new(&format!("{tag}-legacy"), SITE)?;
    v1.commit(SITE)?;
    let owner = Fixture::new(&format!("{tag}-parent"), SITE)?;
    let v2 = owner.root.join("migrated");
    migrate_v1_to_v2(&MigrationRequest::new(&v1.root, &v2), &|| false)?;
    Ok((v1, owner, v2))
}

#[test]
fn held_writers_are_refused_before_session_admission_on_both_layouts() -> TestResult {
    let (v1, _owner, v2) = layouts("plan-exclusion")?;
    for (root, paths) in [
        (
            &v1.root,
            &[
                "objects/LOCK",
                "objects/spool/LOCK",
                RELATIVE_PATH_LEDGER,
                RELATIVE_PATH_EFFECTS,
            ][..],
        ),
        (&v2, &["LOCK", "ledger/LOCK", RELATIVE_PATH_EFFECTS][..]),
    ] {
        let request = close_request(root)?;
        let before = tree_snapshot(root)?;
        let acquire = || PlanDeployment::lock(SessionContext::evidence(root));
        for path in paths {
            let writer = File::open(root.join(path))?;
            writer.try_lock()?;
            assert!(
                matches!(acquire(), Err(DeploymentSessionError::StoreLocked)),
                "{path}"
            );
            drop(writer);
            let guard = acquire()?;
            let competing = File::open(root.join(path))?;
            assert!(matches!(
                competing.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            drop(guard);
            competing.try_lock()?;
        }
        assert_eq!(tree_snapshot(root)?, before);
        assert!(matches!(
            acquire()?.close(&request, &|_| String::new()),
            Err(DeploymentSessionError::PlanUnknown)
        ));
        for action in [
            MissionAction::Adopt {
                plan_id: request.plan_id.clone(),
                decision_deadline: TimestampNs(i128::MAX),
            },
            MissionAction::Assess {
                plan_id: request.plan_id.clone(),
                expected: ContentDigest::sha256(b"unrelated"),
            },
        ] {
            let mission = MissionRequest {
                session_id: request.session_id.clone(),
                principal: request.principal.clone(),
                action,
            };
            assert!(matches!(
                acquire()?.mission(&mission),
                Err(MissionError::Session(DeploymentSessionError::PlanUnknown))
            ));
        }
        assert_eq!(tree_snapshot(root)?, before);
    }
    assert!(!v2.join(RELATIVE_PATH_LEDGER).try_exists()?);
    Ok(())
}

#[test]
fn native_mixed_missing_and_torn_authority_cannot_mean_withdrawn() -> TestResult {
    let (_v1, _owner, root) = layouts("plan-recovery")?;
    let request = close_request(&root)?;
    let refuse = || -> TestResult {
        let before = tree_snapshot(&root)?;
        let result = PlanDeployment::lock(SessionContext::evidence(&root))
            .and_then(|guard| guard.close(&request, &|_| String::new()));
        assert!(
            matches!(result, Err(DeploymentSessionError::StoreInvalid(_))),
            "{result:?}"
        );
        assert_eq!(tree_snapshot(&root)?, before);
        Ok(())
    };
    for path in [
        crate::deployment_backup::RESTORE_INCOMPLETE_FILENAME,
        crate::migration::MIGRATE_INCOMPLETE_FILENAME,
        crate::doctor::QUICKSTART_PENDING_FILENAME,
        RELATIVE_PATH_LEDGER,
    ] {
        fs::write(root.join(path), b"")?;
        refuse()?;
        fs::rename(root.join(path), root.with_extension("marker"))?;
    }
    let effects = root.join(RELATIVE_PATH_EFFECTS);
    fs::rename(&effects, root.with_extension("effects"))?;
    refuse()?;
    fs::rename(root.with_extension("effects"), &effects)?;
    fs::OpenOptions::new()
        .append(true)
        .open(&effects)?
        .write_all(b"F")?;
    refuse()?;
    Ok(())
}

struct ReplaceOnClock(&'static str);
impl SessionTimeAuthority for ReplaceOnClock {
    fn observe(&self, root: &Path, _: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
        let path = root.join(self.0);
        let other = root.join("replacement");
        fs::copy(&path, &other).map_err(|_| SessionTimeError::Denied)?;
        fs::rename(other, path).map_err(|_| SessionTimeError::Denied)?;
        Ok(TimestampNs(5000))
    }
}

#[test]
fn byte_identical_replacement_is_refused_before_any_clock_append() -> TestResult {
    let (v1, _owner, v2) = layouts("plan-change")?;
    for (root, path) in [
        (&v1.root, RELATIVE_PATH_LEDGER),
        (&v2, "LAYOUT"),
        (&v2, "ledger/LOCK"),
        (&v2, "ledger/epochs/0000000000000000.fssj"),
        (&v2, RELATIVE_PATH_EFFECTS),
    ] {
        let request = close_request(root)?;
        let before = tree_snapshot(root)?;
        let clock = ReplaceOnClock(path);
        let result = PlanDeployment::lock(SessionContext::runtime(root, &clock))?
            .close(&request, &|_| String::new());
        assert!(
            matches!(result, Err(DeploymentSessionError::StoreInvalid(_))),
            "{path}: {result:?}"
        );
        assert_eq!(tree_snapshot(root)?, before);
    }
    Ok(())
}

// The publication reader and owner can withdraw a never-prepared record.
// A retained record is not authority to propose a new native alert or send it.
fn unpublished_effect(root: &Path) -> TestResult<(CloseRequest, i128)> {
    let opened = open_session(
        root,
        &OpenSessionRequest {
            token_budget: 64_000,
            ..open_request()?
        },
    )?;
    let session = opened.session;
    let approval = ContentDigest::sha256(b"unprepared local plan");
    let rendering = b"unprepared plan child";
    let plan = PlanRecord {
        plan_id: PlanRecord::identity(
            &session.session_id,
            &opened.orientation.anchor_token,
            approval,
        ),
        session_id: session.session_id.clone(),
        mission_id: session.mission_id,
        principal: session.principal_id.clone(),
        anchor_token: opened.orientation.anchor_token,
        intent: "alert".into(),
        event_id: "event:plan-owner".into(),
        event_revision: ContentDigest::sha256(b"private revision"),
        route: AlertRoute {
            relay: "127.0.0.1:9".into(),
            path: "/fss/alert".into(),
            plaintext_approval: ContentDigest::sha256(b"local fixture"),
            deadline_ms: 5000,
            disclosure_profile: WebhookDisclosureProfile::ReferencesV1,
            metadata_approval: None,
        },
        operation_id: "operation:plan-owner".into(),
        obligation_id: "obligation:plan-owner".into(),
        plan_approval: approval,
        control_plan_digest: ContentDigest::sha256(rendering),
        case: None,
        created_at: TimestampNs(1500),
    };
    publish_plan(root, &plan, rendering)?;
    Ok((
        CloseRequest {
            session_id: session.session_id,
            principal: session.principal_id,
            plan_id: plan.plan_id,
        },
        session.expires_at_ns,
    ))
}

#[test]
fn native_withdrawal_holds_every_writer_through_publication_and_recovers_once() -> TestResult {
    let (_v1, _owner, root) = layouts("plan-withdraw")?;
    let (request, _) = unpublished_effect(&root)?;
    let paths = [
        "LOCK",
        "ledger/LOCK",
        RELATIVE_PATH_EFFECTS,
        "agent/sessions/LOCK",
    ];
    let writers = paths
        .iter()
        .map(|path| File::open(root.join(path)))
        .collect::<Result<Vec<_>, _>>()?;
    let before = fs::read(root.join(RELATIVE_PATH_EFFECTS))?;
    let count = Cell::new(0);
    let render = |_: &fss_core::ExecutionEpisode| {
        count.set(count.get() + 1);
        for writer in &writers {
            assert!(matches!(
                writer.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
        }
        "withdrawal child".to_owned()
    };
    let run = || PlanDeployment::lock(SessionContext::evidence(&root))?.close(&request, &render);
    let first = run()?;
    assert!(first.committed);
    assert_eq!(
        first.episode.record.terminal_state,
        TerminalOutcome::Withdrawn
    );
    let after = tree_snapshot(&root)?;
    let retry = run()?;
    assert!(!retry.committed);
    assert_eq!(retry.episode.root, first.episode.root);
    assert_eq!(count.get(), 1);
    assert_eq!(tree_snapshot(&root)?, after);
    assert_eq!(fs::read(root.join(RELATIVE_PATH_EFFECTS))?, before);
    for writer in writers {
        writer.try_lock()?;
    }
    Ok(())
}

struct AtPublication(Cell<Result<TimestampNs, SessionTimeError>>);
impl SessionTimeAuthority for AtPublication {
    fn observe(&self, _: &Path, _: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
        self.0.get()
    }
}

#[test]
fn cancellation_regression_or_expiry_after_render_cannot_publish_or_reopen() -> TestResult {
    let (v1, _owner, v2) = layouts("plan-clock")?;
    for root in [&v1.root, &v2] {
        let (request, expiry) = unpublished_effect(root)?;
        let clock = AtPublication(Cell::new(Ok(TimestampNs(5000))));
        for late in [
            Err(SessionTimeError::Cancelled),
            Ok(TimestampNs(4999)),
            Ok(TimestampNs(expiry)),
        ] {
            clock.0.set(Ok(TimestampNs(5000)));
            let result = PlanDeployment::lock(SessionContext::runtime(root, &clock))?.close(
                &request,
                &|_| {
                    clock.0.set(late);
                    "withheld".into()
                },
            );
            match late {
                Err(_) => assert!(matches!(
                    result,
                    Err(DeploymentSessionError::Time(SessionTimeError::Cancelled))
                )),
                Ok(t) if t.0 < expiry => assert!(matches!(
                    result,
                    Err(DeploymentSessionError::Time(SessionTimeError::Uncertain))
                )),
                Ok(_) => assert!(matches!(
                    result,
                    Err(DeploymentSessionError::SessionUnknown)
                )),
            }
            assert!(read_episode(root, &request.plan_id)?.is_none());
        }
        // A different caller at a later time cannot revive the old session.
        clock.0.set(Ok(TimestampNs(expiry + 1)));
        let denied = PlanDeployment::lock(SessionContext::runtime(root, &clock))?
            .close(&request, &|_| String::new());
        assert!(matches!(
            denied,
            Err(DeploymentSessionError::SessionUnknown)
        ));
        assert!(read_episode(root, &request.plan_id)?.is_none());
        File::open(root.join(RELATIVE_PATH_EFFECTS))?.try_lock()?;
    }
    Ok(())
}

#[test]
fn separate_standing_writer_and_a_late_history_change_exclude_withdrawal() -> TestResult {
    let (_v1, _owner, root) = layouts("plan-standing")?;
    let (request, _) = unpublished_effect(&root)?;
    let standing = root.join("effects/standing_alerts.fssj");
    let lock = || PlanDeployment::lock(SessionContext::evidence(&root));
    let create = Cell::new(false);
    let result = lock()?.close(&request, &|_| {
        create.set(File::create_new(&standing).is_ok());
        "not publishable".into()
    });
    assert!(create.get());
    assert!(matches!(
        result,
        Err(DeploymentSessionError::StoreInvalid(_))
    ));
    assert!(read_episode(&root, &request.plan_id)?.is_none());
    let competing = File::open(&standing)?;
    competing.try_lock()?;
    assert!(matches!(lock(), Err(DeploymentSessionError::StoreLocked)));
    Ok(())
}
