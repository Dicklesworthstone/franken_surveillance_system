#![forbid(unsafe_code)]
//! A shared mistake on four surfaces cannot be detected by equality alone.
use super::{
    ALL_CAPS, CAP_AGENT_QUERY, OpsFixture, PRINCIPAL, Test, checked_cli, checked_response,
    extract_envelope, field, stateless_inventory, text, validate_live_response,
};
use fss_cli::RequestControl;
use fss_cli::crosswalk::response::ResponseStatus;
use fss_cli::envelope_dispatch::{
    DispatchAuthority, RequestEnvelopeSpec, dispatch_envelope_json,
    validate_response_envelope_against_registry,
};
use fss_cli::json_output::render_canonical_json_value as encode;
use fss_cli::query_cmd::ops_targets::{
    OpsDispatch, execute_with_control, holds_masks::PrivacyMasksQueryRequest,
};
use fss_core::contract_basis::operations::{REQUEST_SCHEMA, operational_contract_basis};
use fss_core::json_input::{Value, parse};
use fss_core::{AgentOperation as Op, ContentDigest, PrincipalId, reference_contract_basis};
use std::collections::BTreeMap;
use std::process::Command;

type Object = BTreeMap<String, Value>;
const MASKS: &str = r#"{"target":"privacy-masks"}"#;

fn principal() -> Test<PrincipalId> {
    Ok(PrincipalId::parse(PRINCIPAL)?)
}

fn authority(fixture: &OpsFixture, caps: &[&str]) -> Test<DispatchAuthority> {
    Ok(DispatchAuthority::with_capabilities(
        fixture.root.clone(),
        principal()?,
        caps.iter().copied().map(str::to_owned).collect(),
    ))
}

fn inventory(fixture: &OpsFixture, granted: bool) -> Test<[Value; 4]> {
    let caps: &[&str] = if granted { &[CAP_AGENT_QUERY] } else { &[] };
    let auth = authority(fixture, caps)?;
    let dispatch = OpsDispatch::PrivacyMasks(PrivacyMasksQueryRequest {
        root: fixture.root.clone(),
        principal: auth.principal.clone(),
        session_id: None,
        sensor: None,
        granted_capabilities: auth.granted_capabilities.clone(),
    });
    let (answer, exit) = execute_with_control(&dispatch, &RequestControl::uncancelled());
    let direct = checked_response(&answer, ResponseStatus::Identity(exit))?;
    let calls = fixture.run_mcp_session(caps, &[(2, "query", MASKS.to_owned())])?;
    let (failed, mcp) = extract_envelope(&calls[0])?;
    assert_eq!(failed, !granted);
    let mut command = Command::new(env!("CARGO_BIN_EXE_fss"));
    command
        .args([
            "query",
            "--target",
            "privacy-masks",
            "--principal",
            PRINCIPAL,
            "--json",
            "--root",
        ])
        .arg(&fixture.root);
    for cap in caps {
        command.args(["--capability", cap]);
    }
    let cli = checked_cli(&command.output()?)?;
    assert_eq!(direct, cli);
    assert_eq!(direct, mcp);
    let spec = RequestEnvelopeSpec::for_operation(
        Op::Query,
        "req:inventory",
        auth.principal.clone(),
        MASKS,
    );
    assert_eq!(spec.contract_basis, operational_contract_basis());
    assert_eq!(spec.payload_schema, REQUEST_SCHEMA);
    let result = dispatch_envelope_json(&auth, &spec.to_json());
    assert!(!result.receipt.grants_effect_authority);
    let universal = checked_response(
        &result.response_json,
        ResponseStatus::Identity(result.exit_identity),
    )?;
    if granted {
        assert_eq!(result.receipt.outcome, "ok", "{:?}", result.receipt);
        assert_eq!(
            result.receipt.contract_basis_digest,
            spec.contract_basis.basis_digest()
        );
        assert_eq!(result.receipt.request_payload_schema, REQUEST_SCHEMA);
        assert_eq!(universal, direct);
    } else {
        // The dispatcher can refuse *before* selecting the owner. It cannot
        // attest to owner execution or silently fill in a missing capability.
        assert_eq!(text(&universal, "errorId")?, "ERR-AUTH-DENIED-001");
        for reply in [&cli, &mcp, &direct, &universal] {
            assert_eq!(field(reply, "payload")?, &Value::Null);
            assert_ne!(text(reply, "outcome")?, "ok");
        }
    }
    Ok([direct, cli, mcp, universal])
}

fn rejected(value: &Object) -> Test {
    let v = Value::Object(value.clone());
    assert!(validate_live_response(value, Some(ResponseStatus::Process(Some(0)))).is_err());
    assert!(
        validate_response_envelope_against_registry(
            &encode(&v),
            Op::Query,
            &operational_contract_basis(),
            &principal()?
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn pinned_operational_server_can_refuse_before_dispatch_on_the_shared_row() -> Test {
    let fixture = OpsFixture::build("pin-deny")?;
    let mut auth = authority(&fixture, &[])?;
    auth.server_basis = operational_contract_basis();
    let req = RequestEnvelopeSpec::for_operation(Op::Query, "req:pin", principal()?, MASKS);
    let out = dispatch_envelope_json(&auth, &req.to_json());
    let refusal = checked_response(
        &out.response_json,
        ResponseStatus::Identity(out.exit_identity),
    )?;
    assert_eq!(text(&refusal, "errorId")?, "ERR-AUTH-DENIED-001");
    assert_eq!(field(&refusal, "payload")?, &Value::Null);
    assert_eq!(
        out.receipt.contract_basis_digest,
        reference_contract_basis().basis_digest()
    );
    assert!(
        matches!(field(field(&refusal,"executionBoundary")?,"notStarted")?.array(),
        Some([Value::Text(op)]) if op=="query")
    );
    auth.granted_capabilities.insert(CAP_AGENT_QUERY.into());
    let ok = dispatch_envelope_json(&auth, &req.to_json());
    assert_eq!(ok.receipt.outcome, "ok");
    assert_eq!(
        ok.receipt.contract_basis_digest,
        auth.server_basis.basis_digest()
    );
    Ok(())
}

#[test]
fn operational_inventory_cross_checks_all_surfaces_even_if_all_answers_drift_together() -> Test {
    let fixture = OpsFixture::build("profile-surfaces")?;
    let answers = inventory(&fixture, true)?;
    let _ = inventory(&fixture, false)?;
    for answer in &answers {
        let original = answer.object().ok_or("missing response")?;
        let sorted = encode(answer);
        validate_response_envelope_against_registry(
            &sorted,
            Op::Query,
            &operational_contract_basis(),
            &principal()?,
        )
        .map_err(|message| format!("key reordering failed: {message}"))?;
        for (key, wrong) in [
            ("payloadSchema", "fss.agent_ops_holds.v1"),
            ("payloadSchema", "fss.agent_cognitive_envelope.v2"),
            ("recoveryClass", "backoff"),
            ("recoveryClass", "reconciliation_required"),
            ("safeRetry", "yes_after_refresh"),
            (
                "payloadDigest",
                &ContentDigest::sha256(b"unrelated").to_text(),
            ),
        ] {
            let mut changed = original.clone();
            changed.insert(key.to_owned(), Value::Text(wrong.to_owned()));
            rejected(&changed)?;
        }
        let mut stale = original.clone();
        stale.insert(
            "contractBasis".to_owned(),
            parse(&fss_cli::agent_json::contract_basis(
                &reference_contract_basis(),
            ))?,
        );
        rejected(&stale)?;
        for caps in [
            r#"[]"#,
            r#"["CAP-OBSERVE-STATUS-001"]"#,
            r#"["CAP-AGENT-QUERY-001","CAP-UNREGISTERED-999"]"#,
        ] {
            let mut changed = original.clone();
            changed.insert("effectiveCapabilities".to_owned(), parse(caps)?);
            rejected(&changed)?;
        }
    }
    Ok(())
}

fn replace_at(value: &mut Value, path: &str, replacement: Value) -> Test {
    let mut node = value;
    for member in path.split('/') {
        node = match node {
            Value::Object(values) => values.get_mut(member),
            Value::Array(values) => values.get_mut(member.parse::<usize>()?),
            _ => None,
        }
        .ok_or_else(|| format!("fixture lacks {member} in {path}"))?;
    }
    *node = replacement;
    Ok(())
}

#[test]
fn operational_answers_reject_false_claims_even_with_a_matching_payload_digest() -> Test {
    let reply = stateless_inventory(true)?;
    for (path, wrong) in [
        ("payload/effectsAuthorized", "true"),
        ("payload/sensorCount", "0"),
        ("payload/siteLineage", r#""site:wrong""#),
        ("payload/masks/0/coverageImpact/absenceAuthorized", "true"),
        ("payload/masks/0/mask/unmasked_access", "true"),
        (
            "effectivePrivacyProjection/allowedDomains",
            r#"["media-payloads"]"#,
        ),
        ("proofPointers", "[]"),
        ("proofPointers/0", r#""unresolved""#),
        ("budgets/consumed/tokens", "0"),
        ("budgets/consumed/bytes", "1"),
        ("budgets/remaining/tokens", "9999"),
        ("budgets/requested/bytes", "1"),
        ("budgets/consumed/storageOperations", "-1"),
        ("budgets/consumed/storageOperations", r#""0""#),
        ("budgets/requested/bytes", r#""262144""#),
        ("budgets/remaining/modelCalls", r#""0""#),
        ("idempotencyKey", r#""unrequested-key""#),
        (
            "inputAnchor/authorityRoot",
            r#""sha256:1111111111111111111111111111111111111111111111111111111111111111""#,
        ),
    ] {
        let mut copy = reply.clone();
        replace_at(&mut copy, path, parse(wrong)?)?;
        assert_ne!(reply, copy, "vacuous change at {path}");
        let raw = encode(field(&copy, "payload")?);
        replace_at(
            &mut copy,
            "payloadDigest",
            Value::Text(ContentDigest::sha256(raw.as_bytes()).to_text()),
        )?;
        let changed = copy.object().ok_or("expected response")?;
        assert!(
            validate_live_response(changed, None).is_err(),
            "accepted mutation at {path}"
        );
        rejected(changed)?;
    }
    let mut refusal = stateless_inventory(false)?;
    let mut untyped = refusal.clone();
    replace_at(&mut untyped, "budgets/consumed/tokens", parse(r#""0""#)?)?;
    assert!(validate_live_response(untyped.object().ok_or("expected refusal")?, None).is_err());
    replace_at(
        &mut refusal,
        "effectiveCapabilities",
        parse(r#"["CAP-AGENT-QUERY-001"]"#)?,
    )?;
    assert!(validate_live_response(refusal.object().ok_or("expected refusal")?, None).is_err());
    Ok(())
}

#[test]
fn operational_selectors_cannot_mix_request_rows_or_borrow_grants() -> Test {
    let fixture = OpsFixture::build("profile-wrong-row")?;
    let auth = authority(&fixture, ALL_CAPS)?;
    let spec =
        RequestEnvelopeSpec::for_operation(Op::Query, "req:mask", auth.principal.clone(), MASKS);
    let mut ordinary = RequestEnvelopeSpec::for_operation(
        Op::Query,
        "req:ordinary",
        auth.principal.clone(),
        r#"{"target":"events"}"#,
    );
    assert_eq!(ordinary.contract_basis, reference_contract_basis());
    let mut swapped = spec.clone();
    std::mem::swap(&mut swapped.contract_basis, &mut ordinary.contract_basis);
    std::mem::swap(&mut swapped.payload_schema, &mut ordinary.payload_schema);
    let mut stale = spec.clone();
    stale.payload_schema = Op::Query.request_payload_schema().to_owned();
    let mut extra = spec.clone();
    extra
        .requested_capabilities
        .push("CAP-AGENT-PLAN-COMMIT-001".to_owned());
    let mut missing = spec.clone();
    missing.requested_capabilities.clear();
    let mut mixed = spec.clone();
    mixed.contract_basis.schema_catalog_digest = reference_contract_basis().schema_catalog_digest;
    let mut unknown = spec.clone();
    unknown.payload_json = r#"{"target":"privacy-masks","unrequested":true}"#.to_owned();
    for drift in [ordinary, swapped, stale, extra, missing, mixed, unknown] {
        let result = dispatch_envelope_json(&auth, &drift.to_json());
        assert_eq!(result.receipt.outcome, "refused", "{:?}", result.receipt);
        assert!(!result.receipt.grants_effect_authority);
        assert_eq!(
            field(&parse(&result.response_json)?, "payload")?,
            &Value::Null
        );
    }
    Ok(())
}

#[test]
fn operational_probes_use_the_same_session_and_result_on_both_wires() -> Test {
    let fixture = OpsFixture::build("profile-probes")?;
    let opened=fixture.run_mcp_session(ALL_CAPS,&[(2,"session_open",
        r#"{"mission":"Compare probe receipts","objective":"Bound the read","budget_tokens":10000}"#.to_owned())])?;
    let (failed, open) = extract_envelope(&opened[0])?;
    assert!(!failed);
    let id = text(&open, "sessionId")?;
    let auth = authority(&fixture, &[super::CAP_AGENT_INVESTIGATE])?;
    for args in [
        format!(r#"{{
            "transition":"probe-detect","case_id":"case-one","hypothesis_id":"hypothesis-one",
            "import_id":"{}","max_frames":"2"
        }}"#,fixture.import_id.to_text()),
        r#"{"transition":"probe-corroborate",
            "cameras":[{"sensor_id":"cam-a","failure_domains":["poe:a"],"zones":["driveway"]},
                       {"sensor_id":"cam-b","failure_domains":["poe:b"],"zones":["driveway"]}],
            "observations":[
              {"sensor_id":"cam-a","zone_id":"driveway","track_id":1,"class_label":"person","score_ppm":900000,
               "earliest_ns":1000000000,"latest_ns":1050000000},
              {"sensor_id":"cam-b","zone_id":"driveway","track_id":2,"class_label":"person","score_ppm":900000,
               "earliest_ns":"1010000000","latest_ns":"1060000000"}]}"#.to_owned(),
    ]{
        // One JSON object per stdio frame. Keep whitespace out of the framing delimiter.
        let args=args.replace('\n',"");
        let mut spec=RequestEnvelopeSpec::for_operation(Op::Investigate,"req:probe",auth.principal.clone(),&args);
        spec.session_id=Some(fss_core::SessionId::parse(id)?);
        assert_eq!(spec.requested_capabilities,[super::CAP_AGENT_INVESTIGATE]);
        let raw=args.replacen('{',&format!(r#"{{"session":"{id}","#),1);
        let calls=fixture.run_mcp_session(&[super::CAP_AGENT_INVESTIGATE],&[(3,"investigate",raw)])?;
        let (failed,reply)=extract_envelope(&calls[0])?;
        assert!(!failed,"{:?}",field(&reply,"errorId")?);
        let observed=dispatch_envelope_json(&auth,&spec.to_json());
        assert_eq!(observed.receipt.outcome,"ok","{:?}",field(&parse(&observed.response_json)?,"warnings"));
        let other=checked_response(&observed.response_json,ResponseStatus::Identity(observed.exit_identity))?;
        assert_eq!(reply,other);
        let mut redacted=spec.clone();
        redacted.requested_privacy_projection.redacted_domains=vec!["metadata".to_owned()];
        let denied=dispatch_envelope_json(&auth,&redacted.to_json());
        assert_eq!(denied.receipt.error_id.as_deref(),Some("ERR-AUTH-DENIED-001"));
        assert_eq!(field(&parse(&denied.response_json)?,"payload")?,&Value::Null);
        let mut without=spec.clone();
        without.session_id=None;
        let denied=dispatch_envelope_json(&auth,&without.to_json());
        assert_eq!(denied.receipt.outcome,"refused");
    }
    Ok(())
}
