#![forbid(unsafe_code)]

use super::*;
use std::collections::VecDeque;
use std::path::PathBuf;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_parent() -> Test<PathBuf> {
    Ok(std::fs::canonicalize(std::env::temp_dir())?)
}

fn test_path(name: &str) -> Test<String> {
    Ok(test_parent()?.join(name).to_string_lossy().into_owned())
}

fn args() -> Test<Vec<OsString>> {
    let root = test_path("fss-reconnect-test-archive")?;
    let pins = test_path("fss-reconnect-test-pins")?;
    let mut input: Vec<_> = [
        ("--root", root.as_str()),
        ("--pins", pins.as_str()),
        ("--peer", "127.0.0.1:8554"),
        ("--authority", "camera.test:8554"),
        ("--presentation", "/camera/main"),
        ("--control-root", "/camera"),
        ("--sensor-id", "sensor:camera"),
        ("--stream-id", "stream:main"),
        ("--generation", "1"),
        ("--ingress", "1"),
        ("--ssrc", "7"),
        ("--frame-duration-ticks", "3600"),
        ("--stop-after-pictures", "2"),
        ("--max-attempts", "2"),
        ("--continue-after-success", "yes"),
        ("--owner-authorized", "yes"),
        ("--plaintext", "yes"),
        ("--retain-originals", "yes"),
    ]
    .into_iter()
    .flat_map(|(key, value)| [key.into(), value.into()])
    .collect();
    for (key, digit) in [
        ("--anchor", "1"),
        ("--receive-clock", "2"),
        ("--timing-evidence", "3"),
        ("--journal-id", "4"),
    ] {
        input.extend([key.into(), format!("sha256:{}", digit.repeat(64)).into()]);
    }
    Ok(input)
}

fn set(input: &mut Vec<OsString>, key: &str, value: &str) {
    if let Some(index) = input.iter().position(|part| part == key) {
        input[index + 1] = value.into();
    } else {
        input.extend([key.into(), value.into()]);
    }
}

fn history_args() -> Test<Vec<OsString>> {
    let mut input = args()?;
    let history = test_path("fss-reconnect-test-history")?;
    set(&mut input, "--history-root", &history);
    Ok(input)
}

fn approved() -> Test<ReconnectPlan> {
    let mut plan = ReconnectPlan::parse(&history_args()?)?;
    plan.approve = Some(plan.digest()?);
    for attempt in &mut plan.attempts {
        attempt.approve = Some(attempt.digest()?);
    }
    Ok(plan)
}

#[test]
fn history_grant_changes_outer_approval_without_rewriting_any_child() -> Test {
    let legacy = ReconnectPlan::parse(&args()?)?;
    let retained = ReconnectPlan::parse(&history_args()?)?;
    assert!(!legacy.preview()?.contains("campaign_history"));
    assert!(retained.preview()?.contains("campaign_history"));
    assert_ne!(legacy.digest()?, retained.digest()?);
    for (a, b) in legacy.attempts.iter().zip(&retained.attempts) {
        assert_eq!(a.digest()?, b.digest()?);
    }
    let expected_history = test_parent()?.join("fss-reconnect-test-history");
    assert_eq!(
        retained.output_paths()?.last().ok_or("history output")?,
        &expected_history
    );
    let another_history = test_path("fss-reconnect-test-another-history")?;
    for (key, value) in [
        ("--history-root", another_history.as_str()),
        ("--history-max-records", "32"),
        ("--history-object-bytes", "131072"),
        ("--history-max-scan-entries", "2048"),
        ("--history-metadata-bytes", "8388608"),
        ("--history-storage-bytes", "16777216"),
        ("--history-work", "9999999999"),
    ] {
        let mut input = history_args()?;
        set(&mut input, key, value);
        let changed = ReconnectPlan::parse(&input)?;
        assert_ne!(changed.digest()?, retained.digest()?, "{key}");
        assert_eq!(changed.child_approval(0)?, retained.child_approval(0)?);
    }
    Ok(())
}

#[test]
fn history_parser_refuses_partial_overflow_duplicate_and_overlapping_grants() -> Test {
    let mut input = args()?;
    set(&mut input, "--history-work", "10");
    assert!(ReconnectPlan::parse(&input).is_err());
    let parent = test_parent()?;
    let traverse = format!("{}/../fss-reconnect-test-history", parent.display());
    let overlap_archive = test_path("fss-reconnect-test-archive.attempt-0002")?;
    let overlap_pins = test_path("fss-reconnect-test-pins.attempt-0001")?;
    let overlap_parent = parent.to_string_lossy().into_owned();
    // The parser binds a future absolute path. Only the approved recorder
    // resolves the parent (exercised by the process-level history test).
    let future = parent.join("fss-reconnect-future-parent").join("history");
    let mut future_args = history_args()?;
    set(
        &mut future_args,
        "--history-root",
        future.to_str().ok_or("history path")?,
    );
    let planned = ReconnectPlan::parse(&future_args)?;
    assert_eq!(
        planned.history.as_ref().ok_or("missing grant")?.root,
        future
    );
    assert_ne!(
        planned.digest()?,
        ReconnectPlan::parse(&history_args()?)?.digest()?
    );
    for (key, value) in [
        ("--history-root", "relative"),
        ("--history-root", "/"),
        ("--history-root", traverse.as_str()),
        ("--history-root", overlap_archive.as_str()),
        ("--history-root", overlap_pins.as_str()),
        ("--history-root", overlap_parent.as_str()),
        ("--history-max-records", "4"),
        ("--history-max-records", "34"),
        ("--history-work", "0"),
        ("--history-work", "10000000001"),
        ("--history-work", "18446744073709551616"),
        ("--history-object-bytes", "262145"),
        ("--history-storage-bytes", "33554433"),
    ] {
        let mut input = history_args()?;
        set(&mut input, key, value);
        assert!(ReconnectPlan::parse(&input).is_err(), "{key} {value}");
    }
    let mut input = history_args()?;
    input.extend([
        "--history-root".into(),
        test_path("fss-reconnect-test-other-history")?.into(),
    ]);
    assert!(ReconnectPlan::parse(&input).is_err());
    let mut input = history_args()?;
    let secret_inside_history = parent
        .join("fss-reconnect-test-history")
        .join("secret")
        .to_string_lossy()
        .into_owned();
    set(&mut input, "--credential-file", &secret_inside_history);
    set(&mut input, "--auth-realm", "camera");
    assert!(ReconnectPlan::parse(&input).is_err());
    let mut input = history_args()?;
    let source_root = test_path("fss-reconnect-test-source")?;
    let overlap_source = test_path("fss-reconnect-test-source.attempt-0002")?;
    set(&mut input, "--source-root", &source_root);
    set(
        &mut input,
        "--source-retention-evidence",
        &ContentDigest::sha256(b"approved raw datagrams").to_text(),
    );
    set(&mut input, "--history-root", &overlap_source);
    assert!(ReconnectPlan::parse(&input).is_err());
    Ok(())
}

#[derive(Default)]
struct Ordered {
    events: Vec<String>,
    outcomes: VecDeque<Result<AttemptOutcome, &'static str>>,
    fail: Option<&'static str>,
    captures: usize,
    finished: Vec<(u32, Option<&'static str>, bool, bool)>,
    reports: Vec<(String, String)>,
    terminal: Option<Result<(), &'static str>>,
}

impl Ordered {
    fn success() -> AttemptOutcome {
        AttemptOutcome {
            result: Ok(()),
            retry: Some(driver::RetryReason::SettledSuccess),
            recovery_required: false,
            durable_pictures: 2,
        }
    }
    fn record(&mut self, event: &str) -> Result<(), &'static str> {
        self.events.push(event.to_owned());
        if self.fail == Some(event) {
            Err("fixture:refused")
        } else {
            Ok(())
        }
    }
}

impl Effects for Ordered {
    fn checkpoint(&mut self) -> Result<(), &'static str> {
        Ok(())
    }
    fn emit(&mut self, kind: &str, detail: String) -> Result<(), &'static str> {
        self.reports.push((kind.to_owned(), detail));
        self.record(kind)
    }
    fn capture(&mut self, _: &Options) -> Result<AttemptOutcome, &'static str> {
        self.record("camera")?;
        self.captures += 1;
        self.outcomes
            .pop_front()
            .unwrap_or_else(|| Ok(Self::success()))
    }
    fn pause(&mut self, _: u64) -> Result<(), &'static str> {
        self.record("pause")
    }
    fn history_start(&mut self, _: u32) -> Result<(), &'static str> {
        self.record("durable_start")
    }
    fn history_finish(
        &mut self,
        ordinal: u32,
        error: Option<&'static str>,
        success: bool,
        next: bool,
    ) -> Result<(), &'static str> {
        self.finished.push((ordinal, error, success, next));
        self.record("durable_finish")
    }
    fn history_terminal(&mut self, result: Result<(), &'static str>) -> Result<(), &'static str> {
        self.terminal = Some(result);
        self.record("durable_terminal")
    }
}

#[test]
fn history_barriers_precede_camera_successor_and_outer_terminal() -> Test {
    let mut effects = Ordered::default();
    assert_eq!(run(&approved()?, &mut effects), Ok(()));
    assert_eq!(
        effects.events,
        [
            "durable_start",
            "attempt_started",
            "camera",
            "durable_finish",
            "attempt_finished",
            "backoff",
            "pause",
            "durable_start",
            "attempt_started",
            "camera",
            "durable_finish",
            "attempt_finished",
            "durable_terminal",
            "reconnect_terminal",
        ]
    );
    assert_eq!(
        effects.finished,
        [(1, None, true, true), (2, None, true, false)]
    );
    Ok(())
}

#[test]
fn history_or_output_failure_never_authorizes_a_successor() -> Test {
    for (cut, cameras) in [
        ("durable_start", 0),
        ("attempt_started", 0),
        ("durable_finish", 1),
        ("attempt_finished", 1),
        ("backoff", 1),
    ] {
        let mut effects = Ordered {
            fail: Some(cut),
            ..Ordered::default()
        };
        assert_eq!(
            run(&approved()?, &mut effects),
            Err("fixture:refused"),
            "{cut}"
        );
        assert_eq!(effects.captures, cameras, "{cut}");
        assert!(
            !effects
                .events
                .iter()
                .any(|event| event == "reconnect_terminal")
        );
    }
    let mut effects = Ordered {
        fail: Some("durable_terminal"),
        ..Ordered::default()
    };
    assert_eq!(run(&approved()?, &mut effects), Err("fixture:refused"));
    assert_eq!(effects.captures, 2);
    assert!(
        !effects
            .events
            .iter()
            .any(|event| event == "reconnect_terminal")
    );
    Ok(())
}

#[test]
fn native_boundary_failure_is_retained_as_controller_failure_without_retry() -> Test {
    let mut effects = Ordered::default();
    effects
        .outcomes
        .push_back(Err("ERR-CAPTURE-RTSP-OUTPUT-001"));
    assert_eq!(
        run(&approved()?, &mut effects),
        Err("ERR-CAPTURE-RTSP-OUTPUT-001")
    );
    assert_eq!(
        effects.finished,
        [(1, Some("ERR-CAPTURE-RTSP-OUTPUT-001"), false, false)]
    );
    assert_eq!(
        effects.events,
        [
            "durable_start",
            "attempt_started",
            "camera",
            "durable_finish",
            "durable_terminal"
        ]
    );
    assert_eq!(effects.captures, 1);
    Ok(())
}

#[test]
fn history_native_retry_failure_is_not_mislabeled_controller_failure() -> Test {
    let mut effects = Ordered::default();
    effects.outcomes.push_back(Ok(AttemptOutcome {
        result: Err("ERR-CAPTURE-RTSP-SHORTFALL-001"),
        retry: Some(driver::RetryReason::SourceEnded),
        recovery_required: false,
        durable_pictures: 1,
    }));
    assert_eq!(
        run(&approved()?, &mut effects),
        Err("ERR-CAPTURE-RTSP-SHORTFALL-001")
    );
    assert_eq!(
        effects.finished,
        [(1, None, false, true), (2, None, true, false)]
    );
    Ok(())
}

fn continuation_args() -> Test<Vec<OsString>> {
    continuation_args_from(history_args()?)
}

fn continuation_args_from(mut input: Vec<OsString>) -> Test<Vec<OsString>> {
    let base = ReconnectPlan::parse(&input)?;
    let capture = base.digest()?;
    let campaign = base
        .history
        .as_ref()
        .ok_or("history config")?
        .campaign(&base)?;
    for (key, value) in [
        ("--continue-history-approval", capture.to_text()),
        ("--continue-history-plan", campaign.digest()?.to_text()),
        (
            "--continue-history-root-digest",
            ContentDigest::sha256(b"independently saved finish root").to_text(),
        ),
        ("--continue-history-records", "2".into()),
    ] {
        input.extend([key.into(), value.into()]);
    }
    Ok(input)
}

fn continued() -> Test<ReconnectPlan> {
    let mut plan = ReconnectPlan::parse(&continuation_args()?)?;
    plan.approve = Some(plan.approval_digest()?);
    for attempt in &mut plan.attempts {
        attempt.approve = Some(attempt.digest()?);
    }
    Ok(plan)
}

#[test]
fn cold_continuation_preserves_original_campaign_identity_but_requires_a_fresh_outer_approval()
-> Test {
    let original = ReconnectPlan::parse(&history_args()?)?;
    let continued = ReconnectPlan::parse(&continuation_args()?)?;
    assert_eq!(continued.digest()?, original.digest()?);
    assert_ne!(continued.approval_digest()?, original.approval_digest()?);
    for (before, after) in original.attempts.iter().zip(&continued.attempts) {
        assert_eq!(before.digest()?, after.digest()?);
    }
    let preview = continued.preview()?;
    for expected in [
        "\"cold_continuation\"",
        "\"fresh_history_work\":true",
        "\"historical_budget_refunded\":false",
        "\"initial_backoff_repeated\":true",
    ] {
        assert!(preview.contains(expected), "missing {expected}");
    }
    Ok(())
}

#[test]
fn continuation_parser_refuses_partial_wrong_mode_and_impossible_finish_coordinates() -> Test {
    for key in [
        "--continue-history-approval",
        "--continue-history-plan",
        "--continue-history-root-digest",
        "--continue-history-records",
    ] {
        let mut input = continuation_args()?;
        let at = input
            .iter()
            .position(|part| part == key)
            .ok_or("missing continuation arg")?;
        input.drain(at..at + 2);
        assert!(ReconnectPlan::parse(&input).is_err(), "missing {key}");
    }
    let mut odd = continuation_args()?;
    set(&mut odd, "--continue-history-records", "1");
    assert!(ReconnectPlan::parse(&odd).is_err());
    let mut terminal_sized = continuation_args()?;
    set(&mut terminal_sized, "--continue-history-records", "4");
    assert!(ReconnectPlan::parse(&terminal_sized).is_err());
    let mut recovery = continuation_args()?;
    recovery.extend(["--recover".into(), "yes".into()]);
    assert!(ReconnectPlan::parse(&recovery).is_err());
    let mut no_campaign = continuation_args()?;
    let at = no_campaign
        .iter()
        .position(|part| part == "--continue-after-success")
        .ok_or("missing --continue-after-success")?;
    no_campaign.drain(at..at + 2);
    assert!(ReconnectPlan::parse(&no_campaign).is_err());
    Ok(())
}

#[test]
fn resumed_controller_skips_prior_capture_and_repeats_backoff_before_next_camera() -> Test {
    let plan = continued()?;
    let mut effects = Ordered::default();
    effects.outcomes.push_back(Ok(Ordered::success()));
    assert_eq!(run_from(&plan, &mut effects, 1, 2, 1, None), Ok(()));
    assert_eq!(effects.captures, 1);
    assert_eq!(
        effects.events,
        [
            "continuation_resumed",
            "backoff",
            "pause",
            "durable_start",
            "attempt_started",
            "camera",
            "durable_finish",
            "attempt_finished",
            "durable_terminal",
            "reconnect_terminal",
        ]
    );
    assert_eq!(effects.finished, [(2, None, true, false)]);
    Ok(())
}

#[test]
fn retry_continuation_requires_its_own_approval_without_changing_original_attempts() -> Test {
    let success_only = ReconnectPlan::parse(&continuation_args()?)?;
    let mut input = continuation_args()?;
    set(&mut input, "--continue-retry-history", "yes");
    let mut retry = ReconnectPlan::parse(&input)?;
    assert_eq!(retry.digest()?, success_only.digest()?);
    assert_ne!(retry.approval_digest()?, success_only.approval_digest()?);
    for (original, continued) in success_only.attempts.iter().zip(&retry.attempts) {
        assert_eq!(original.digest()?, continued.digest()?);
    }
    assert!(retry.preview()?.contains(RETRY_CONTINUATION_POLICY));
    retry.approve = Some(success_only.approval_digest()?);
    let mut effects = Ordered::default();
    assert_eq!(
        run_from(
            &retry,
            &mut effects,
            1,
            1,
            0,
            Some((1, "ERR-CAPTURE-RTSP-SHORTFALL-001"))
        ),
        Err("ERR-CAPTURE-RTSP-APPROVAL-001")
    );
    assert!(effects.events.is_empty());

    for value in ["no", "true", "1"] {
        set(&mut input, "--continue-retry-history", value);
        assert!(ReconnectPlan::parse(&input).is_err());
    }
    let mut no_pin = history_args()?;
    set(&mut no_pin, "--continue-retry-history", "yes");
    assert!(ReconnectPlan::parse(&no_pin).is_err());
    Ok(())
}

#[test]
fn cold_retry_keeps_original_failure_and_partial_pictures_after_later_success() -> Test {
    let mut input = continuation_args()?;
    set(&mut input, "--continue-retry-history", "yes");
    let mut plan = ReconnectPlan::parse(&input)?;
    plan.approve = Some(plan.approval_digest()?);
    let failure = "ERR-CAPTURE-RTSP-SHORTFALL-001";
    let mut effects = Ordered::default();
    assert_eq!(
        run_from(&plan, &mut effects, 1, 1, 0, Some((1, failure))),
        Err(failure)
    );
    assert_eq!(effects.captures, 1);
    assert_eq!(effects.finished, [(2, None, true, false)]);
    assert_eq!(effects.terminal, Some(Err(failure)));
    let terminal = &effects
        .reports
        .iter()
        .find(|(kind, _)| kind == "reconnect_terminal")
        .ok_or("reconnect_terminal report")?
        .1;
    for field in [
        "\"complete\":false",
        "\"attempts_used\":2",
        "\"successful_attempts\":1",
        "\"unsuccessful_attempts\":1",
        "\"first_failed_attempt\":1",
        "\"durable_pictures_all_attempts\":3",
        "\"error_id\":\"ERR-CAPTURE-RTSP-SHORTFALL-001\"",
    ] {
        assert!(terminal.contains(field), "missing {field}: {terminal}");
    }
    let resumed = &effects.reports[0].1;
    assert!(resumed.contains("\"remaining_original_attempts\":1"));
    assert!(resumed.contains("\"historical_budget_refunded\":false"));
    assert!(resumed.contains("\"first_error_id\":\"ERR-CAPTURE-RTSP-SHORTFALL-001\""));
    Ok(())
}

#[test]
fn cold_retry_cannot_extend_exhausted_schedule_or_authorize_an_unrecognized_failure() -> Test {
    let mut input = continuation_args()?;
    set(&mut input, "--continue-retry-history", "yes");
    let mut plan = ReconnectPlan::parse(&input)?;
    plan.approve = Some(plan.approval_digest()?);
    let mut effects = Ordered::default();
    assert_eq!(
        run_from(
            &plan,
            &mut effects,
            2,
            3,
            1,
            Some((1, "ERR-CAPTURE-RTSP-SHORTFALL-001"))
        ),
        Err("ERR-CAPTURE-RTSP-STATE-001")
    );
    assert!(effects.events.is_empty());
    for error in [
        "ERR-CAPTURE-RTSP-STORAGE-001",
        "ERR-CAPTURE-RTSP-AUTH-REFUSED-001",
        "arbitrary_failure",
    ] {
        assert_eq!(driver::retained_retry_error(error), None);
    }
    for error in [
        "ERR-CAPTURE-RTSP-CONNECT-001",
        "ERR-CAPTURE-RTSP-SHORTFALL-001",
        "ERR-CAPTURE-RTSP-PROGRESS-001",
        "ERR-CAPTURE-RTSP-SOURCE-001",
    ] {
        assert_eq!(driver::retained_retry_error(error), Some(error));
    }
    Ok(())
}

#[test]
fn ordinary_reconnect_cold_retry_stops_at_success_and_retains_original_failed_history() -> Test {
    let mut original_args = history_args()?;
    let at = original_args
        .iter()
        .position(|part| part == "--continue-after-success")
        .ok_or("missing --continue-after-success")?;
    original_args.drain(at..at + 2);
    set(&mut original_args, "--max-attempts", "3");
    let original = ReconnectPlan::parse(&original_args)?;
    let mut input = continuation_args_from(original_args)?;
    assert!(
        ReconnectPlan::parse(&input).is_err(),
        "legacy settled-success continuation cannot admit ordinary reconnect"
    );
    set(&mut input, "--continue-retry-history", "yes");
    let mut plan = ReconnectPlan::parse(&input)?;
    assert!(!plan.continue_after_success);
    assert_eq!(plan.digest()?, original.digest()?);
    assert_ne!(plan.approval_digest()?, original.digest()?);
    for (original, continued) in original.attempts.iter().zip(&plan.attempts) {
        assert_eq!(original.digest()?, continued.digest()?);
    }
    let failure = "ERR-CAPTURE-RTSP-SHORTFALL-001";
    plan.approve = Some(original.digest()?);
    let mut denied = Ordered::default();
    assert_eq!(
        run_from(&plan, &mut denied, 1, 1, 0, Some((1, failure))),
        Err("ERR-CAPTURE-RTSP-APPROVAL-001")
    );
    assert!(denied.events.is_empty());

    plan.approve = Some(plan.approval_digest()?);
    let mut effects = Ordered::default();
    assert_eq!(
        run_from(&plan, &mut effects, 1, 1, 0, Some((1, failure))),
        Ok(())
    );
    assert_eq!(
        effects.captures, 1,
        "third original attempt must stay unused"
    );
    assert_eq!(effects.finished, [(2, None, true, false)]);
    assert_eq!(effects.terminal, Some(Ok(())));
    let terminal = &effects
        .reports
        .iter()
        .find(|(kind, _)| kind == "reconnect_terminal")
        .ok_or("reconnect_terminal report")?
        .1;
    for field in [
        "\"complete\":true",
        "\"completion_scope\":\"first_successful_attempt\"",
        "\"planned_attempts\":3",
        "\"attempts_used\":2",
        "\"attempt_limit_reached\":false",
        "\"successful_attempts\":1",
        "\"unsuccessful_attempts\":1",
        "\"first_failed_attempt\":1",
        "\"first_error_id\":\"ERR-CAPTURE-RTSP-SHORTFALL-001\"",
        "\"durable_pictures_all_attempts\":3",
        "\"error_id\":null",
    ] {
        assert!(terminal.contains(field), "missing {field}: {terminal}");
    }
    assert!(
        effects.reports[0]
            .1
            .contains("\"remaining_original_attempts\":2")
    );
    Ok(())
}
