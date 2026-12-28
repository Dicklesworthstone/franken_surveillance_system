#![forbid(unsafe_code)]
//! Argument and real empty-deployment regressions for the query projection.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use fss_core::{ContextAuthority, OperationId, RootAuthoritySpec};
use fss_reference::agent_orient::read_deployment;
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

use super::*;
use crate::token::tokenize_os_args;
use fss_core::ContentDigest;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn parse(extra: &[&str]) -> Result<QueryArgs, CliError> {
    let args = ["query", "--json", "--root", "/owner/deployment"]
        .into_iter()
        .chain(extra.iter().copied())
        .map(OsString::from);
    parse_query_args(&tokenize_os_args(args)?)
}

#[test]
fn exact_predicates_are_native_and_conjunctive() -> TestResult {
    let parsed = parse(&[
        "--event-id",
        "event:query:1",
        "--evidence-sensor",
        "sensor:door",
        "--kind",
        "unknown_presence",
        "--state",
        "indeterminate",
        "--zone",
        "door",
        "--from-ns",
        "-10",
        "--through-ns",
        "20",
        "--max-entries",
        "1",
        "--principal",
        "principal:query-test",
    ])?;
    assert_eq!(
        parsed.request.filter.event_id.as_ref().map(EventId::as_str),
        Some("event:query:1")
    );
    assert_eq!(parsed.request.filter.kind, Some(EventKind::UnknownPresence));
    assert_eq!(
        parsed
            .request
            .filter
            .evidence_sensor
            .as_ref()
            .map(fss_core::SensorId::as_str),
        Some("sensor:door")
    );
    assert!(
        parse(&[
            "--evidence-sensor",
            "sensor:door",
            "--evidence-sensor",
            "sensor:other"
        ])
        .is_err()
    );
    assert!(parse(&["--evidence-sensor", "bad id"]).is_err());
    assert_eq!(parsed.request.filter.state, Some(EventState::Indeterminate));
    assert_eq!(parsed.request.filter.zone.as_deref(), Some("door"));
    assert_eq!(parsed.request.filter.from_ns, Some(-10));
    assert_eq!(parsed.request.filter.through_ns, Some(20));
    assert_eq!(parsed.request.max_entries, 1);
    assert_eq!(parsed.request.principal.as_str(), "principal:query-test");
    Ok(())
}

#[test]
fn time_bounds_can_be_one_sided_and_preserve_all_i128_bits() -> TestResult {
    assert_eq!(parse(&["--from-ns", "-1"])?.request.filter.through_ns, None);
    assert_eq!(parse(&["--through-ns", "1"])?.request.filter.from_ns, None);
    let lower = i128::MIN.to_string();
    let upper = i128::MAX.to_string();
    let args = parse(&["--from-ns", &lower, "--through-ns", &upper])?;
    assert_eq!(args.request.filter.from_ns, Some(i128::MIN));
    assert_eq!(args.request.filter.through_ns, Some(i128::MAX));
    Ok(())
}

#[test]
fn malformed_ambiguous_and_mutating_inputs_are_refused() {
    for extra in [
        vec!["--from-ns", "2", "--through-ns", "1"],
        vec!["--from-ns", "-0"],
        vec!["--from-ns", "+1"],
        vec!["--from-ns", "1e2"],
        vec!["--max-entries", "0"],
        vec!["--max-entries", "33"],
        vec!["--max-entries", "01"],
        vec!["--zone", "door", "--zone", "window"],
        vec!["--zone", "bad\nzone"],
        vec!["--kind", "person"],
        vec!["--state", "safe"],
        vec!["--anchor", "latest"],
        vec!["--at", "latest"],
        vec!["--continuation", "--root=/other"],
        vec!["--approve", "yes"],
        vec!["--certify-absence"],
        vec!["anything suspicious?"],
    ] {
        assert!(parse(&extra).is_err(), "accepted {extra:?}");
    }
}

struct Directory(PathBuf);
impl Directory {
    fn deployment(tag: &str) -> TestResult<(Self, PathBuf)> {
        let mut owned = None;
        for attempt in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "fss-query-projection-{tag}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    owned = Some(Self(path));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        let directory = owned.ok_or("query test directory capacity")?;
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:query-projection".to_owned(),
            operation_id: OperationId::parse("operation:query-projection")?,
            principal: "operator:query-projection".to_owned(),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_owned(),
            retention_scope: "retention:ephemeral".to_owned(),
            anchor_universe: ContentDigest::sha256(b"query-projection"),
            generation: 1,
        })?;
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            directory.0.join("cx"),
        )?);
        let root = directory.0.join("deployment");
        drop(ReferenceDeployment::open(
            &root,
            "site:query-projection",
            &cx,
        )?);
        Ok((directory, root))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn snapshot(root: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    let mut pending = vec![root.to_path_buf()];
    let mut rows = BTreeMap::new();
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            rows.insert(path.strip_prefix(root)?.to_path_buf(), Vec::new());
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            rows.insert(path.strip_prefix(root)?.to_path_buf(), fs::read(path)?);
        } else {
            return Err("unexpected special file in fixture".into());
        }
    }
    Ok(rows)
}

#[test]
fn empty_read_preserves_uncertainty_is_deterministic_and_writes_nothing() -> TestResult {
    let (_directory, root) = Directory::deployment("empty")?;
    let before = snapshot(&root)?;
    let mut args = parse(&[])?;
    args.root = root.clone();
    let (text, exit) = execute_query(&args);
    assert_eq!(exit, ExitIdentity::SUCCESS, "{text}");
    assert!(text.contains("fss.agent_response_envelope.v1"));
    assert!(text.contains("fss.agent_cognitive_envelope.v1"));
    assert!(text.contains("committed_index_exhausted"));
    assert!(text.contains("claim:query:physical-absence"));
    assert!(text.contains("not_observable"));
    assert!(text.contains("bounded_summary"));
    assert!(!text.contains("silence_certificate"));
    assert_eq!(execute_query(&args).0, text);
    assert_eq!(snapshot(&root)?, before);
    Ok(())
}

#[test]
fn exact_anchor_and_wrong_cursor_refusals_are_not_empty_successes() -> TestResult {
    let (_directory, root) = Directory::deployment("refusal")?;
    let before = snapshot(&root)?;
    let current = read_deployment(&root, &OrientLimits::default())?;
    let token = snapshot_anchor_token(&current);
    let historical = parse(&["--at", &token])?;
    assert_eq!(
        historical.at.as_ref().map(AnchorToken::as_str),
        Some(token.as_str())
    );
    assert!(historical.request.expected_anchor.is_none());
    assert!(parse(&["--at", &token, "--anchor", &token]).is_err());
    let mut conflict = historical.clone();
    conflict.request.expected_anchor = historical.at;
    assert_eq!(execute_query(&conflict).1, ExitIdentity::MALFORMED_VALUE);
    let mut args = parse(&["--anchor", &token])?;
    args.root = root.clone();
    assert_eq!(execute_query(&args).1, ExitIdentity::SUCCESS);
    args.request.continuation = Some("continuation:wrong-stream".to_owned());
    let (text, exit) = execute_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(text.contains("continuation_wrong_stream"));
    assert!(text.contains("rebase_required"));
    assert!(text.contains("\"payload\":null"));
    args.request.continuation = None;
    let stale = format!("anchor:{}:999:none:{}", "a".repeat(16), "b".repeat(64));
    args.request.expected_anchor = Some(AnchorToken::parse(&stale).ok_or("bad fixture anchor")?);
    let (text, exit) = execute_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(text.contains("query anchor changed"));
    assert_eq!(snapshot(&root)?, before);
    Ok(())
}

#[test]
fn cancelled_query_identity_keeps_filters_page_and_history_preconditions() -> TestResult {
    let (_directory, root) = Directory::deployment("cancelled-identity")?;
    let snapshot = read_deployment(&root, &OrientLimits::default())?;
    let token = snapshot_anchor_token(&snapshot);
    let base = parse(&[])?;
    let original = cancelled_query(&base, &snapshot);
    assert_eq!(original.1, ExitIdentity::AGENT_REFUSED);
    for extra in [
        vec!["--zone", "door"],
        vec!["--evidence-sensor", "sensor:door"],
        vec!["--max-entries", "1"],
        vec!["--from-ns", "1"],
        vec!["--through-ns", "2"],
        vec!["--principal", "principal:another"],
        vec!["--anchor", token.as_str()],
        vec!["--at", token.as_str()],
        vec!["--continuation", "continuation:cancelled"],
    ] {
        let changed = cancelled_query(&parse(&extra)?, &snapshot);
        assert_eq!(changed.1, ExitIdentity::AGENT_REFUSED);
        let read_id = |body: &str| -> TestResult<String> {
            let value = crate::json_input::parse(body)?;
            let object = value.object().ok_or("cancelled response object")?;
            object
                .get("requestId")
                .and_then(crate::json_input::Value::text)
                .map(str::to_owned)
                .ok_or_else(|| "cancelled request identity".into())
        };
        assert_ne!(read_id(&original.0)?, read_id(&changed.0)?, "{extra:?}");
    }
    Ok(())
}

#[test]
fn cancellation_during_query_refusal_rendering_keeps_the_cancelled_outcome() -> TestResult {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_directory, root) = Directory::deployment("cancelled-refusal-delivery")?;
    let mut args = parse(&["--continuation", "continuation:wrong-stream"])?;
    args.root = root.clone();
    let before = snapshot(&root)?;
    let observations = AtomicUsize::new(0);
    let never = || {
        observations.fetch_add(1, Ordering::AcqRel);
        false
    };
    let (original, exit) = execute_query_with_control(&args, &crate::RequestControl::new(&never));
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED, "{original}");
    assert!(original.contains("\"outcome\":\"refused\""), "{original}");
    let checkpoints = observations.load(Ordering::Acquire);
    assert!(checkpoints > 4);
    let attempts = AtomicUsize::new(0);
    let cancel_last = || attempts.fetch_add(1, Ordering::AcqRel) >= checkpoints - 1;
    let (cancelled, exit) =
        execute_query_with_control(&args, &crate::RequestControl::new(&cancel_last));
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED, "{cancelled}");
    assert!(
        cancelled.contains("\"outcome\":\"cancelled\""),
        "{cancelled}"
    );
    assert!(cancelled.contains("\"payload\":null"), "{cancelled}");
    assert_eq!(snapshot(&root)?, before);
    Ok(())
}

#[test]
fn ops_query_parser_refuses_duplicates_empty_root_positionals_and_inverted_bounds() -> TestResult {
    // Duplicate single-valued options must fail closed with DuplicateOption.
    for extra in [
        vec!["--target", "cameras", "--root", "/other/root"],
        vec![
            "--target",
            "cameras",
            "--principal",
            "principal:a",
            "--principal",
            "principal:b",
        ],
        vec![
            "--target",
            "cameras",
            "--camera-id",
            "cam:a",
            "--camera-id",
            "cam:b",
        ],
        vec![
            "--target",
            "graph",
            "--projection",
            "SensorCoverageGraph",
            "--projection",
            "SensorCoverageGraph",
        ],
        vec![
            "--target",
            "fusion",
            "--prior-lo",
            "-500",
            "--prior-lo",
            "-450",
        ],
        vec![
            "--target", "holds", "--sensor", "sensor:a", "--sensor", "sensor:b",
        ],
    ] {
        let err = parse(&extra).expect_err(&format!("duplicate must fail: {extra:?}"));
        assert!(
            matches!(err, CliError::DuplicateOption { .. }),
            "expected DuplicateOption for {extra:?}, got {err:?}"
        );
    }

    // Unexpected positional token must fail with UnexpectedPositional.
    let err = parse(&["--target", "cameras", "stray-positional"])
        .expect_err("positional token must fail");
    assert!(
        matches!(err, CliError::UnexpectedPositional { .. }),
        "expected UnexpectedPositional, got {err:?}"
    );

    // Empty --root must be refused.
    let empty_root_tokens = tokenize_os_args(
        ["query", "--json", "--target", "cameras", "--root="]
            .into_iter()
            .map(OsString::from),
    )?;
    assert!(matches!(
        parse_query_args(&empty_root_tokens),
        Err(CliError::MalformedValue { .. })
    ));

    // Inverted attested interval and inverted fusion prior must fail closed.
    assert!(matches!(
        parse(&[
            "--target",
            "holds",
            "--attested-earliest-ns",
            "200",
            "--attested-latest-ns",
            "100",
        ]),
        Err(CliError::MalformedValue { .. })
    ));
    assert!(matches!(
        parse(&[
            "--target",
            "fusion",
            "--prior-lo",
            "100",
            "--prior-hi",
            "-100",
        ]),
        Err(CliError::MalformedValue { .. })
    ));
    assert!(matches!(
        parse(&["--target", "fusion", "--min-independent-support", "0"]),
        Err(CliError::MalformedValue { .. })
    ));

    // Empty capability and >32 distinct capabilities must fail closed.
    assert!(matches!(
        parse(&["--target", "cameras", "--capability", ""]),
        Err(CliError::MalformedValue { .. })
    ));
    let mut cap_args: Vec<String> = vec!["--target".to_owned(), "cameras".to_owned()];
    for i in 0..33 {
        cap_args.push("--capability".to_owned());
        cap_args.push(format!("CAP-TEST-{i:03}"));
    }
    let cap_refs: Vec<&str> = cap_args.iter().map(String::as_str).collect();
    assert!(matches!(
        parse(&cap_refs),
        Err(CliError::MalformedValue { .. })
    ));
    Ok(())
}
