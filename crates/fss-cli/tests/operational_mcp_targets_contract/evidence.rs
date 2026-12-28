#![forbid(unsafe_code)]
//! RC-T151 and RC-T203. Exercise the same synthetic deployment and selectors
//! at each public entry. The optional installed reader consumes original JSON
//! from its child pipe and retains only hashes, counters and dispositions.
use super::{
    ALL_CAPS, OpsFixture, PRINCIPAL, Test, checked_cli, checked_response, extract_envelope, field,
    text,
};
use fss_cli::crosswalk::response::ResponseStatus;
use fss_cli::json_output::{object, render_canonical_json_value as encode, string, strings};
use fss_cli::query_cmd::ops_targets::execute_with_control;
use fss_cli::{
    DispatchAuthority, DispatchOutcome, FssCommand, RequestControl, RequestEnvelopeSpec,
    dispatch_envelope_json, execute_live_fss_with_exit, parse_fss_args,
};
use fss_core::contract_basis::operations::operational_contract_basis;
use fss_core::json_input::{Value, parse};
use fss_core::{AgentOperation as Op, ContentDigest, PrincipalId, SessionId};
use std::process::Command;
use std::time::Instant;

#[path = "../support/operational_package.rs"]
mod operational_package;
use operational_package::{command, installed};

pub(super) fn mcp() -> Command {
    command("fss-mcp")
}

pub(super) fn cli() -> Command {
    command("fss")
}

pub(super) fn sample(
    case: &str,
    via: &str,
    request: &str,
    start: Instant,
    raw: &str,
    status: i32,
    receipt: Option<&DispatchOutcome>,
) {
    if installed().is_none() {
        return;
    }
    let time = start.elapsed().as_nanos();
    let row = object(&[
        ("case", string(case)),
        ("via", string(via)),
        ("elapsedNs", time.to_string()),
        ("request", string(request)),
        ("exit", status.to_string()),
        ("response", string(raw)),
        (
            "receipt",
            receipt.map_or_else(|| "null".into(), |r| r.receipt.to_json()),
        ),
        (
            "limit",
            receipt
                .map_or(0, DispatchOutcome::outbound_limit)
                .to_string(),
        ),
        (
            "sent",
            receipt
                .map_or(raw.len(), |r| r.outbound_json().map_or(0, str::len))
                .to_string(),
        ),
    ]);
    eprintln!("FSS_OPS {row}");
}

fn argv(op: Op, input: &Value, grants: &[&str], site: &OpsFixture) -> Test<Vec<String>> {
    let mut args = vec![
        op.name().to_owned(),
        "--json".to_owned(),
        "--root".into(),
        site.root.to_str().ok_or("fixture root")?.into(),
        "--principal".into(),
        PRINCIPAL.into(),
    ];
    args.extend(grants.iter().map(|cap| format!("--capability={cap}")));
    for (key, v) in input.object().ok_or("input")? {
        let name = key.replace('_', "-");
        match key.as_str() {
            "resolution" => args.push("--resolution=32x24".into()),
            "rectangles" => args.push("--rect=1,1,8,8".into()),
            _ => args.push(format!(
                "--{name}={}",
                v.text().map_or_else(|| encode(v), str::to_owned)
            )),
        }
    }
    Ok(args)
}

pub(super) fn observed_mcp(
    site: &OpsFixture,
    grants: &[&str],
    case: &str,
    tool: &str,
    raw: &str,
    refused: bool,
) -> Test<Value> {
    let start = Instant::now();
    let calls = site.run_mcp_session(grants, &[(2, tool, raw.into())])?;
    let result = field(&calls[0], "result")?;
    let parts = field(result, "content")?.array().ok_or("content")?;
    assert_eq!(parts.len(), 1);
    let (failed, reply) = extract_envelope(&calls[0])?;
    sample(
        case,
        "mcp",
        raw,
        start,
        text(&parts[0], "text")?,
        i32::from(failed),
        None,
    );
    assert_eq!(failed, refused, "{tool}: {:?}", field(&reply, "errorId"));
    Ok(reply)
}

fn compare(site: &OpsFixture, case: &str, op: Op, raw: &str, granted: bool) -> Test<Value> {
    let grants = if granted { ALL_CAPS } else { &[] };
    let mut input = parse(raw)?;
    let args = argv(op, &input, grants, site)?;
    let cli_request = strings(&args);
    let parsed = || parse_fss_args(args.iter().map(Into::into));
    let command = parsed()?;
    let FssCommand::Query(query) = &command else {
        return Err("unexpected fallback".into());
    };
    let typed = query.ops.as_ref().ok_or("expected operational dispatch")?;

    let start = Instant::now();
    let (cancelled, exit) = execute_with_control(typed, &RequestControl::new(&|| true));
    sample(
        case,
        "cancel",
        &cli_request,
        start,
        &cancelled,
        exit.code.into(),
        None,
    );
    let interrupted = checked_response(&cancelled, ResponseStatus::Identity(exit))?;
    assert_ne!(text(&interrupted, "outcome")?, "ok");
    assert_eq!(field(&interrupted, "payload")?, &Value::Null);

    let start = Instant::now();
    let (answer, exit) = execute_live_fss_with_exit(command);
    sample(
        case,
        "direct",
        &cli_request,
        start,
        &answer,
        exit.code.into(),
        None,
    );
    let direct = checked_response(&answer, ResponseStatus::Identity(exit))?;
    let start = Instant::now();
    let output = cli().args(&args).output()?;
    sample(
        case,
        "cli",
        &cli_request,
        start,
        std::str::from_utf8(&output.stdout)?,
        output.status.code().ok_or("signal")?,
        None,
    );
    let observed = checked_cli(&output)?;

    let mcp_answer = observed_mcp(
        site,
        grants,
        case,
        op.name(),
        raw,
        text(&observed, "outcome")? != "ok",
    )?;
    assert_eq!(observed, mcp_answer, "MCP {case}");

    let Value::Object(values) = &mut input else {
        return Err("expected arguments".into());
    };
    let session = values.remove("session");
    let principal = PrincipalId::parse(PRINCIPAL)?;
    let auth = DispatchAuthority::with_capabilities(
        site.root.clone(),
        principal.clone(),
        grants.iter().copied().map(str::to_owned).collect(),
    );
    let mut spec =
        RequestEnvelopeSpec::for_operation(op, "request:proof", principal, encode(&input));
    if let Some(Value::Text(id)) = session {
        spec.session_id = Some(SessionId::parse(id)?);
    }
    assert_eq!(spec.contract_basis, operational_contract_basis());
    let wire = spec.to_json();
    let start = Instant::now();
    let out = dispatch_envelope_json(&auth, &wire);
    sample(
        case,
        "universal",
        &wire,
        start,
        &out.response_json,
        out.exit_identity.code.into(),
        Some(&out),
    );
    assert!(!out.receipt.grants_effect_authority);
    let universal = checked_response(
        &out.response_json,
        ResponseStatus::Identity(out.exit_identity),
    )?;
    if !granted {
        for value in [&direct, &observed, &universal] {
            assert_ne!(text(value, "outcome")?, "ok", "refusal {case}");
            assert_eq!(field(value, "payload")?, &Value::Null);
        }
    } else {
        assert_eq!(
            text(&observed, "outcome")?,
            "ok",
            "{case} {:?}",
            field(&observed, "errorId")?
        );
        assert_eq!(text(&direct, "outcome")?, "ok", "{case} direct");
        assert_eq!(
            text(&universal, "outcome")?,
            "ok",
            "{case} {:?}",
            out.receipt
        );
        assert_eq!(observed, universal, "universal {case}");
    }
    if op != Op::Commit || !granted {
        assert_eq!(direct, observed, "CLI {case}");
    } else {
        assert_eq!(
            field(field(&direct, "payload")?, "authorityChanged")?,
            &Value::Bool(true)
        );
        assert_eq!(
            field(field(&observed, "payload")?, "authorityChanged")?,
            &Value::Bool(false)
        );
    }
    Ok(observed)
}

fn exercise(site: &OpsFixture, id: &str, op: Op, input: &str) -> Test<Value> {
    compare(site, &format!("{id}-denied"), op, input, false)?;
    compare(site, id, op, input, true)
}

const INPUT: &str = r#"{"target":"fusion","evidence":[{"id":"e1","sensor":"sensor:cam-a","failure_domains":["poe:a"],"llr_lo":1300,"llr_hi":1500,"calibration_generation":"cal:v1"},{"id":"e2","sensor":"sensor:cam-b","failure_domains":["poe:b"],"llr_lo":1300,"llr_hi":1500,"calibration_generation":"cal:v1"}]}"#;
pub(super) const CAMERAS: &str = r#"[{"sensor_id":"cam-a","failure_domains":["poe:a"],"zones":["driveway"]},{"sensor_id":"cam-b","failure_domains":["poe:b"],"zones":["driveway"]}]"#;
pub(super) const OBS: &str = r#"[{"sensor_id":"cam-a","zone_id":"driveway","track_id":1,"class_label":"person","score_ppm":930000,"earliest_ns":1000000000,"latest_ns":1050000000},{"sensor_id":"cam-b","zone_id":"driveway","track_id":2,"class_label":"person","score_ppm":940000,"earliest_ns":"1010000000","latest_ns":"1060000000"}]"#;
const MASK: &str = r#"{"intent":"privacy-mask","sensor":"sensor:lab","resolution":[32,24],"rectangles":[[1,1,8,8]]}"#;

#[test]
fn operational_profile_on_each_transport() -> Test {
    if installed().is_some() {
        eprintln!(
            "FSS_BUILD {}",
            fss_core::build_provenance::BuildProvenance::current().to_json()
        );
    }
    let site = OpsFixture::build("rows")?;
    for target in ["privacy-masks", "cameras", "holds", "graph"] {
        exercise(
            &site,
            target,
            Op::Query,
            &object(&[("target", string(target))]),
        )?;
    }
    let fusion = exercise(&site, "fusion", Op::Query, INPUT)?;
    let decision = field(field(field(&fusion, "payload")?, "baseline")?, "decision")?;
    assert_eq!(text(decision, "kind")?, "alert");
    let opened = site.run_mcp_session(ALL_CAPS,&[(2,"session_open",
        r#"{"mission":"Read generated footage","objective":"Check two probes","budget_tokens":50000}"#.into())])?;
    let (failed, session) = extract_envelope(&opened[0])?;
    assert!(!failed);
    let id = text(&session, "sessionId")?;
    let detect = object(&[
        ("transition", string("probe-detect")),
        ("session", string(id)),
        ("case_id", string("case:lab")),
        ("hypothesis_id", string("hypothesis:lab")),
        ("import_id", string(&site.import_id.to_text())),
        ("max_frames", "2".into()),
    ]);
    let proposal = exercise(&site, "detect", Op::Investigate, &detect)?;
    assert_eq!(
        field(field(&proposal, "payload")?, "framesEvaluated")?.integer(),
        Some(2)
    );
    for (case, cameras, outcome) in [
        ("independent", CAMERAS.to_owned(), "corroborated"),
        (
            "shared",
            CAMERAS.replace("poe:b", "poe:a"),
            "shared_failure_domain_held",
        ),
    ] {
        let input = object(&[
            ("transition", string("probe-corroborate")),
            ("session", string(id)),
            ("cameras", cameras),
            ("observations", OBS.into()),
        ]);
        let reply = exercise(&site, case, Op::Investigate, &input)?;
        let decisions = field(field(&reply, "payload")?, "decisions")?
            .array()
            .ok_or("decisions")?;
        assert_eq!(text(&decisions[0], "outcome")?, outcome);
    }

    let preview = exercise(&site, "preview", Op::Plan, MASK)?;
    let payload = field(&preview, "payload")?;
    let digest = text(payload, "approvalDigest")?;
    let commit = MASK.replacen('{', &format!(r#"{{"approval_digest":"{digest}","#), 1);
    let published = exercise(&site, "publish", Op::Commit, &commit)?;
    assert_eq!(
        field(&published, "idempotencyKey")?,
        field(&preview, "idempotencyKey")?
    );
    exercise(&site, "after", Op::Query, r#"{"target":"privacy-masks"}"#)?;
    let hold = format!(
        r#"{{"intent":"evidence-hold","action":"place","hold_id":"hold-lab-1","import_id":"{}","reason":"fixture only"}}"#,
        site.import_id.to_text()
    );
    commit_and_replay(&site, "hold", &hold)?;
    commit_and_replay(
        &site,
        "policy",
        r#"{"intent":"retention-policy","sensor":"sensor:driveway-cam","enabled":true,"retain_for_ns":3600000000000,"max_retained_source_bytes":50000000,"attested_earliest_ns":1700000010000000000,"attested_latest_ns":1700000010000000000,"reason":"fixture only"}"#,
    )?;
    exercise(&site, "protected", Op::Query, r#"{"target":"holds"}"#)?;
    supervisor_replay(&site)?;
    Ok(())
}

fn commit_and_replay(site: &OpsFixture, id: &str, input: &str) -> Test {
    let quote = exercise(site, &format!("{id}-plan"), Op::Plan, input)?;
    let payload = field(&quote, "payload")?;
    let approval = text(payload, "approvalDigest")?;
    let key = text(payload, "idempotencyKey")?;
    let mut extra = format!(r#""approval_digest":"{approval}","#);
    if id == "scrub" {
        extra.push_str(&format!(r#""idempotency_key":"{key}","#));
    }
    let request = input.replacen('{', &format!("{{{extra}"), 1);
    let replay = exercise(site, &format!("{id}-commit"), Op::Commit, &request)?;
    assert_eq!(text(&replay, "idempotencyKey")?, key);
    Ok(())
}

fn supervisor_replay(site: &OpsFixture) -> Test {
    use fss_daemon::{DaemonStartConfig, DaemonSupervisor, SiteManifest};
    // Only a real local supervisor can journal the first key. The test
    // holds the next tick until all transports have observed its replay.
    let raw=object(&[
        ("schema",string("fss.site_manifest.v1")),
        ("site_id",string(super::SITE)),
        ("deployment_root",string(site.dir.join("spool").to_str().ok_or("fixture")?)),
        ("cameras",r#"[{"sensor_id":"sensor:driveway-cam","adapter":"synthetic","endpoint":"synthetic://driveway","zone_id":"driveway","dimensions":[32,32],"failure_domains":["poe:a"]}]"#.into()),
    ]);
    let mut manifest = SiteManifest::parse_json(&raw)?;
    manifest.ipc_socket_override = Some(site.root.clone());
    let mut config = DaemonStartConfig::new(manifest);
    let time = 1_700_000_000_000_000_000;
    config.started_at_ns = time;
    let mut owner = DaemonSupervisor::start(config)?;
    let outcome = commit_and_replay(
        site,
        "scrub",
        r#"{"intent":"camera-supervision","op":"trigger_scrub"}"#,
    );
    let tick = owner.step_tick(time + 50_000_000);
    let report = owner.shutdown_graceful()?;
    assert_eq!((report.active_tasks, report.leaked_obligations), (0, 0));
    tick?;
    outcome?;
    Ok(())
}

#[test]
fn unsupported_probe_or_invalid_fusion_data_never_invokes_an_owner() -> Test {
    let site = OpsFixture::build("bad")?;
    let before = super::masks::inventory_bytes(&site.root)?;
    let event = ContentDigest::sha256(b"other input").to_text();
    let base = [
        "investigate",
        "--transition",
        "probe-detect",
        "--session",
        "session:test",
        "--case-id",
        "case:one",
        "--hypothesis-id",
        "hypothesis:one",
        "--import-id",
        &event,
    ];
    for additions in [
        vec!["--max-frames", "17"],
        vec!["--max-frames", "02"],
        vec!["--capability", ""],
        vec!["--observations", OBS],
        vec!["--transition", "probe"],
        vec!["--transition", "probe-corroborate"],
    ] {
        let mut args = base.to_vec();
        args.extend(additions);
        let result = cli()
            .args(args)
            .arg("--root")
            .arg(&site.root)
            .arg("--json")
            .output()?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
    let huge = "x".repeat(4097);
    let repeated = format!("[{}]", vec![r#"{"id":"one","sensor":"cam"}"#; 33].join(","));
    for value in [
        r#"[{"id":"fake","sensor":"cam","llr_lo":7}]"#,
        r#"[{"id":"one","id":"two","sensor":"cam"}]"#,
        r#"[{"id":"one","sensor":"cam","grant":"not-a-grant"}]"#,
        "not-json",
        &huge,
        &repeated,
    ] {
        let result = cli()
            .args([
                "query",
                "--json",
                "--target",
                "fusion",
                "--evidence",
                value,
                "--root",
            ])
            .arg(&site.root)
            .output()?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8(result.stderr)?.contains(value));
    }
    let malformed = OBS.replacen("score_ppm", "unknown_canary", 1);
    let excessive = format!("[{}]", [&OBS[1..OBS.len() - 1]; 9].join(","));
    for args in [
        vec!["--observations", OBS],
        vec![
            "--observations",
            &malformed,
            "--session",
            "session:supplied",
        ],
        vec![
            "--observations",
            &excessive,
            "--session",
            "session:supplied",
        ],
        vec![
            "--observations",
            OBS,
            "--session",
            "session:supplied",
            "--max-clock-uncertainty-ns",
            "0",
        ],
        vec![
            "--observations",
            OBS,
            "--session",
            "session:supplied",
            "--use-probe-calibration",
            "1",
        ],
        vec![
            "--observations",
            OBS,
            "--session",
            "session:supplied",
            "--import-id",
            &event,
        ],
    ] {
        let output = cli()
            .args([
                "investigate",
                "--json",
                "--transition=probe-corroborate",
                "--cameras",
                CAMERAS,
            ])
            .args(args)
            .arg("--root")
            .arg(&site.root)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr)?;
        assert!(!error.contains("unknown_canary") && !error.contains("driveway"));
    }
    assert_eq!(super::masks::inventory_bytes(&site.root)?, before);
    Ok(())
}

#[test]
fn operational_probe_refuses_the_wrong_principal_or_closed_owner() -> Test {
    use fss_reference::deployment_session::cancellation::{CAP_SESSION_CANCEL, cancel_session};
    let site = OpsFixture::build("owner")?;
    let opened=site.run_mcp_session(ALL_CAPS,&[(2,"session_open",
        r#"{"mission":"Check retained evidence","objective":"Test session ownership","budget_tokens":10000}"#.into())])?;
    let (error, reply) = extract_envelope(&opened[0])?;
    assert!(!error);
    let session = SessionId::parse(text(&reply, "sessionId")?)?;
    let launch = |owner| -> Test<Value> {
        let result = cli()
            .args([
                "investigate",
                "--json",
                "--transition",
                "probe-detect",
                "--session",
                session.as_str(),
                "--principal",
                owner,
                "--case-id",
                "case:lab",
                "--hypothesis-id",
                "hypothesis:lab",
                "--capability",
                super::CAP_AGENT_INVESTIGATE,
                "--import-id",
                &site.import_id.to_text(),
                "--max-frames",
                "1",
                "--root",
            ])
            .arg(&site.root)
            .output()?;
        checked_cli(&result)
    };
    let check = |reply: Value| -> Test {
        assert_eq!(text(&reply, "outcome")?, "refused");
        assert_eq!(field(&reply, "payload")?, &Value::Null);
        assert!(!format!("{reply:?}").contains(&site.import_id.to_text()));
        Ok(())
    };
    check(launch("principal:unrelated")?)?;
    assert_eq!(text(&launch(PRINCIPAL)?, "outcome")?, "ok");
    let auth = super::test_authority(CAP_SESSION_CANCEL)?;
    // The installed launcher observed wall time. An evidence-time
    // context here would predate its journal watermark.
    let clock = fss_cli::session_time::HostSessionTime::default();
    let current = || fss_reference::deployment_session::SessionContext::runtime(&site.root, &clock);
    let approval = cancel_session(current(), &session, &auth, None)?
        .plan
        .approval_digest()?;
    cancel_session(current(), &session, &auth, Some(approval))?;
    check(launch(PRINCIPAL)?)?;
    Ok(())
}
