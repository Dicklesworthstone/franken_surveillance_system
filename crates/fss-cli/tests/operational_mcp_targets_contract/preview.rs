#![forbid(unsafe_code)]
//! The owner of an operational quote must not need or open a writer.
use super::{
    ALL_CAPS, CAP_AGENT_PLAN_PREPARE, ERR_APPROVAL_MISMATCH, OpsFixture, PRINCIPAL, ResponseStatus,
    Test, checked_response, extract_envelope, field,
    masks::{inventory_bytes, publish},
    text,
};
use fss_cli::RequestControl;
use fss_cli::envelope_dispatch::{
    DispatchAuthority, ERR_IDEMPOTENCY_CONFLICT, RequestEnvelopeSpec, dispatch_envelope_json,
};
use fss_cli::query_cmd::ops_targets::{
    OpsDispatch, execute_with_control,
    intents::{OpsIntentKind, OpsIntentRequest},
};
use fss_core::json_input::Value;
use fss_core::{AgentOperation as Op, ContentDigest, PrincipalId, SensorId};
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, approval_digest};
use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};
use std::sync::atomic::{AtomicUsize, Ordering};

const SENSOR: &str = "sensor:driveway-cam";
const MASK: &str = r#"{"intent":"privacy-mask","sensor":"sensor:driveway-cam","resolution":[96,64],"rectangles":[[10,8,30,20]]}"#;
fn candidate() -> Test<PrivacyMaskPolicy> {
    Ok(PrivacyMaskPolicy::new(
        SensorId::parse(SENSOR)?,
        [96, 64],
        &[[10, 8, 30, 20]],
    )?)
}
fn approved(digest: &str) -> String {
    MASK.replacen('{', &format!(r#"{{"approval_digest":"{digest}","#), 1)
}

fn mcp(site: &OpsFixture, method: &str, payload: String, failure: bool) -> Test<Value> {
    let reply = site.run_mcp_session(ALL_CAPS, &[(2, method, payload)])?;
    let (failed, body) = extract_envelope(&reply[0])?;
    assert_eq!(failed, failure, "{method}: {:?}", field(&body, "errorId"));
    Ok(body)
}

#[test]
fn a_held_writer_does_not_block_preview_or_mask_approval_refusal() -> Test {
    let site = OpsFixture::build("held-quote")?;
    let before = inventory_bytes(&site.root)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(site.root.join("objects/LOCK"))?;
    lock.try_lock()?;
    let plan = mcp(&site, "plan", MASK.to_owned(), false)?;
    let expected = approval_digest(candidate()?.digest(), None).to_text();
    let payload = field(&plan, "payload")?;
    assert_eq!(text(payload, "approvalDigest")?, expected);
    let wrong = mcp(
        &site,
        "commit",
        approved(&ContentDigest::sha256(b"wrong").to_text()),
        true,
    )?;
    assert_eq!(text(&wrong, "errorId")?, ERR_APPROVAL_MISMATCH);
    assert_eq!(inventory_bytes(&site.root)?, before);
    drop(lock);
    let key = text(&plan, "idempotencyKey")?;
    let first = mcp(&site, "commit", approved(&expected), false)?;
    assert_eq!(text(field(&first, "payload")?, "status")?, "retained");
    let saved = inventory_bytes(&site.root)?;
    assert_ne!(saved, before);
    let repeated = mcp(&site, "commit", approved(&expected), false)?;
    for result in [&first, &repeated] {
        assert_eq!(text(result, "idempotencyKey")?, key);
        assert_eq!(text(field(result, "payload")?, "approvalDigest")?, expected);
    }
    assert_eq!(
        text(field(&repeated, "payload")?, "status")?,
        "already_current"
    );
    assert_eq!(inventory_bytes(&site.root)?, saved);
    Ok(())
}

#[test]
fn quote_migrated_and_native_policy_children_without_writing() -> Test {
    let initial = PrivacyMaskPolicy::new(SensorId::parse(SENSOR)?, [96, 64], &[[0, 0, 8, 8]])?;
    let mut site = OpsFixture::build_with_policy("quote-native", Some(&initial))?;
    let quote = |site: &OpsFixture, generation: u64, prior: &PrivacyMaskPolicy| -> Test {
        let before = inventory_bytes(&site.root)?;
        let plan = mcp(site, "plan", MASK.to_owned(), false)?;
        let expected =
            approval_digest(candidate()?.digest(), Some((generation, prior.digest()))).to_text();
        let payload = field(&plan, "payload")?;
        assert_eq!(text(payload, "approvalDigest")?, expected);
        assert_eq!(text(payload, "replaces")?, prior.digest().to_text());
        assert_eq!(
            field(payload, "generation")?.integer(),
            Some(i128::from(generation))
        );
        assert_eq!(inventory_bytes(&site.root)?, before);
        Ok(())
    };
    quote(&site, 1, &initial)?;
    let destination = site.dir.join("v2");
    migrate_v1_to_v2(&MigrationRequest::new(&site.root, &destination), &|| false)?;
    site.root = destination;
    quote(&site, 1, &initial)?;
    let second = PrivacyMaskPolicy::new(SensorId::parse(SENSOR)?, [96, 64], &[[32, 0, 8, 8]])?;
    assert_eq!(publish(&site.root, &second)?, 2);
    quote(&site, 2, &second)?;
    let before = inventory_bytes(&site.root)?;
    let expected = approval_digest(candidate()?.digest(), Some((2, second.digest()))).to_text();
    let denied = mcp(&site, "commit", approved(&expected), true)?;
    assert_eq!(text(&denied, "outcome")?, "refused");
    assert!(matches!(field(&denied, "payload")?, Value::Null));
    assert_eq!(inventory_bytes(&site.root)?, before);
    Ok(())
}

#[test]
fn cancellation_and_a_different_envelope_key_stop_before_publication() -> Test {
    let site = OpsFixture::build("quote-stop")?;
    let before = inventory_bytes(&site.root)?;
    let principal = PrincipalId::parse(PRINCIPAL)?;
    let command = OpsDispatch::PlanIntent(OpsIntentRequest {
        root: site.root.clone(),
        session_id: None,
        principal: principal.clone(),
        intent: OpsIntentKind::PrivacyMask {
            sensor: SensorId::parse(SENSOR)?,
            resolution: [96, 64],
            rectangles: vec![[10, 8, 30, 20]],
        },
        approval_digest: None,
        granted_capabilities: [CAP_AGENT_PLAN_PREPARE.to_owned()].into_iter().collect(),
    });
    let run = |limit: usize| -> Test<(usize, Value)> {
        let calls = AtomicUsize::new(0);
        let probe = || calls.fetch_add(1, Ordering::Relaxed) >= limit;
        let (body, exit) = execute_with_control(&command, &RequestControl::new(&probe));
        Ok((
            calls.load(Ordering::Relaxed),
            checked_response(&body, ResponseStatus::Identity(exit))?,
        ))
    };
    let (checks, success) = run(usize::MAX)?;
    assert!(checks > 2);
    assert_eq!(text(&success, "outcome")?, "ok");
    for limit in [0, checks / 2, checks - 1] {
        let (_, stopped) = run(limit)?;
        assert!(
            matches!(field(&stopped, "payload")?, Value::Null),
            "checkpoint {limit}"
        );
    }
    let auth = DispatchAuthority::with_capabilities(
        site.root.clone(),
        principal.clone(),
        ALL_CAPS.iter().copied().map(str::to_owned).collect(),
    );
    let body = approved(text(field(&success, "payload")?, "approvalDigest")?);
    let mut req = RequestEnvelopeSpec::for_operation(Op::Commit, "req:key", principal, body);
    assert_eq!(
        req.idempotency_key.as_deref(),
        Some(text(&success, "idempotencyKey")?)
    );
    req.idempotency_key = Some(ContentDigest::sha256(b"other").to_text());
    let out = dispatch_envelope_json(&auth, &req.to_json());
    let refused = checked_response(
        &out.response_json,
        ResponseStatus::Identity(out.exit_identity),
    )?;
    assert_eq!(text(&refused, "errorId")?, ERR_IDEMPOTENCY_CONFLICT);
    assert_eq!(text(&refused, "safeRetry")?, "no");
    assert_eq!(inventory_bytes(&site.root)?, before);
    Ok(())
}

use super::{
    CaptureInterval, ReferenceDeployment, SITE, TimestampNs, bool_field, test_authority,
    write_authority,
};
use fss_reference::deletion::{
    holds::{CAP_HOLD_PREPARE, HoldRequest, HoldState, preview_hold},
    retention::policy::{PolicyChangeRequest, preview_policy_change},
};

const NOW: i128 = 1_710_000_000_000_000_000;
fn hold_message(site: &OpsFixture, active: bool) -> String {
    let import = site.import_id.to_text();
    let action = if active { "place" } else { "release" };
    format!(
        r#"{{"intent":"evidence-hold","action":"{action}","hold_id":"incident","import_id":"{import}","reason":"owner review"}}"#
    )
}

fn policy_message(now: i128, cap: Option<u64>) -> String {
    let budget = cap.map_or_else(String::new, |value| {
        format!(r#","max_retained_source_bytes":{value}"#)
    });
    format!(
        r#"{{"intent":"retention-policy","sensor":"{SENSOR}","enabled":true,"retain_for_ns":100,"attested_earliest_ns":{now},"attested_latest_ns":{now},"reason":"age review"{budget}}}"#
    )
}

fn authorized(body: &str, digest: ContentDigest) -> String {
    body.replacen(
        '{',
        &format!(r#"{{"approval_digest":"{}","#, digest.to_text()),
        1,
    )
}

fn check_locked(
    site: &OpsFixture,
    body: &str,
    expected: ContentDigest,
    approval: ContentDigest,
) -> Test {
    let before = inventory_bytes(&site.root)?;
    let plan = mcp(site, "plan", body.into(), false)?;
    let receipt = field(&plan, "payload")?;
    assert_eq!(text(receipt, "recordDigest")?, expected.to_text());
    assert_eq!(text(receipt, "approvalDigest")?, approval.to_text());
    assert!(!bool_field(receipt, "authorityChanged")?);
    assert!(!bool_field(receipt, "deletionPerformed")?);
    let wrong = mcp(
        site,
        "commit",
        authorized(body, ContentDigest::sha256(b"wrong")),
        true,
    )?;
    assert_eq!(text(&wrong, "errorId")?, ERR_APPROVAL_MISMATCH);
    assert_eq!(before, inventory_bytes(&site.root)?);
    Ok(())
}

fn check_accepted_once(site: &OpsFixture, body: &str, approval: ContentDigest) -> Test {
    let message = authorized(body, approval);
    let first = mcp(site, "commit", message.clone(), false)?;
    let saved = inventory_bytes(&site.root)?;
    let retry = mcp(site, "commit", message, false)?;
    assert_eq!(
        text(&first, "idempotencyKey")?,
        text(&retry, "idempotencyKey")?
    );
    for (response, changed) in [(&first, true), (&retry, false)] {
        let receipt = field(response, "payload")?;
        assert_eq!(text(receipt, "approvalDigest")?, approval.to_text());
        assert_eq!(bool_field(receipt, "authorityChanged")?, changed);
        assert!(!bool_field(receipt, "deletionPerformed")?);
    }
    assert_eq!(inventory_bytes(&site.root)?, saved);
    Ok(())
}

fn transition_hold(site: &OpsFixture, active: bool) -> Test {
    let body = hold_message(site, active);
    let (_, cx) = write_authority(&site.root)?;
    let writer = ReferenceDeployment::open(&site.root, SITE, &cx)?;
    let authority = test_authority(CAP_HOLD_PREPARE)?;
    let receipt = preview_hold(
        &writer,
        &HoldRequest {
            hold_id: "incident".into(),
            import_identity: site.import_id,
            state: if active {
                HoldState::Held
            } else {
                HoldState::Released
            },
            reason: "owner review".into(),
        },
        &authority,
        &cx,
    )?;
    let approval = receipt.record.approval();
    check_locked(site, &body, receipt.record.digest(), approval)?;
    drop(writer);
    cx.drain_and_finalize();
    check_accepted_once(site, &body, approval)
}

fn check_impact(site: &OpsFixture, cap: Option<u64>, selected: bool) -> Test<ContentDigest> {
    let (_, cx) = write_authority(&site.root)?;
    let writer = ReferenceDeployment::open(&site.root, SITE, &cx)?;
    let authority = test_authority(CAP_HOLD_PREPARE)?;
    let receipt = preview_policy_change(
        &writer,
        &PolicyChangeRequest {
            sensor: SensorId::parse(SENSOR)?,
            enabled: true,
            retain_for_ns: 100,
            max_retained_source_bytes: cap,
            expected_policy: None,
            attested_now: CaptureInterval::new(TimestampNs(NOW), TimestampNs(NOW))?,
            reason: "age review".into(),
        },
        &authority,
        &cx,
    )?;
    let affected = receipt.affected.ok_or("expected a fresh quote")?;
    assert_eq!(affected.deletion.is_some(), selected);
    if let Some(plan) = affected.deletion {
        assert_eq!(plan.imports, [site.import_id]);
        assert_eq!(receipt.record.affected_plan(), Some(plan.digest()?));
    }
    let approval = receipt.record.approval();
    check_locked(
        site,
        &policy_message(NOW, cap),
        receipt.record.digest(),
        approval,
    )?;
    drop(writer);
    cx.drain_and_finalize();
    Ok(approval)
}

#[test]
fn quoted_hold_and_impact_match_writer_even_with_an_active_lease() -> Test {
    let site = OpsFixture::build_with_policy("retained", Some(&candidate()?))?;
    let free = check_impact(&site, Some(1), true)?;
    check_impact(&site, None, true)?;
    transition_hold(&site, true)?;
    let held = check_impact(&site, Some(1), false)?;
    assert_ne!(held, free);
    let policy = policy_message(NOW, Some(1));
    let before = inventory_bytes(&site.root)?;
    let stale = mcp(&site, "commit", authorized(&policy, free), true)?;
    assert_eq!(text(&stale, "errorId")?, ERR_APPROVAL_MISMATCH);
    assert_eq!(inventory_bytes(&site.root)?, before);
    transition_hold(&site, false)?;
    let released = check_impact(&site, Some(1), true)?;
    assert_ne!(released, free);
    check_accepted_once(&site, &policy, released)?;
    Ok(())
}

#[test]
fn migrated_hold_and_unaffected_policy_quotes_leave_native_custody_untouched() -> Test {
    let mut site = OpsFixture::build_with_policy("retained2", Some(&candidate()?))?;
    transition_hold(&site, true)?;
    let destination = site.dir.join("v2");
    migrate_v1_to_v2(&MigrationRequest::new(&site.root, &destination), &|| false)?;
    site.root = destination;
    let before = inventory_bytes(&site.root)?;
    for body in [
        hold_message(&site, false),
        policy_message(1_699_999_999_000_000_000, None),
    ] {
        let first = mcp(&site, "plan", body.clone(), false)?;
        let second = mcp(&site, "plan", body.clone(), false)?;
        let digest = |value: &Value| -> Test<ContentDigest> {
            Ok(ContentDigest::parse(text(
                field(value, "payload")?,
                "approvalDigest",
            )?)?)
        };
        assert_eq!(digest(&first)?, digest(&second)?);
        let refused = mcp(&site, "commit", authorized(&body, digest(&first)?), true)?;
        assert!(matches!(field(&refused, "payload")?, Value::Null));
        assert_eq!(inventory_bytes(&site.root)?, before);
    }
    Ok(())
}
