#![forbid(unsafe_code)]
//! Actual MCP translation and CLI parsing reach the same explicit native H2 owner.

use std::ffi::OsString;

use fss_core::AgentView;
use fss_reference::agent_follow::{AnchorToken, snapshot_anchor_token};
use fss_reference::deployment_session::{OpenSessionRequest, open_session};

use crate::error::ExitIdentity;
use crate::event_hydration_query_cmd::{
    execute_event_hydration_query, parse_event_hydration_query_args,
};
use crate::query_cmd::hydration::h2::hydrate_native_h2;
use crate::query_cmd::hydration::native_tests::{json, mcp_hydration};
use crate::query_cmd::hydration::{ERR_CAPABILITY_DENIED, ERR_HYDRATION_BOUNDS, execute_native_h2};
use crate::token::tokenize_os_args;

use super::*;

fn exact_request(fixture: &H2Fixture) -> Test<H2HydrationRequest> {
    let mut request = fixture.request()?;
    let cx = build_readonly_cx(
        &request.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&request.root, &cx, &|| false)?;
    request.expected_anchor = Some(
        AnchorToken::parse(&snapshot_anchor_token(owner.snapshot())).ok_or("bad native anchor")?,
    );
    owner.revalidate()?;
    Ok(request)
}

fn selector_json(fixture: &H2Fixture, request: &H2HydrationRequest) -> Test<String> {
    Ok(format!(
        r#"{{"target":"evidence-hydration","level":"H2","native_event":true,"event_id":"{}","revision_digest":"{}","anchor":"{}"}}"#,
        fixture.event.event_id.as_str(),
        fixture.event.revision_digest().to_text(),
        request
            .expected_anchor
            .as_ref()
            .ok_or("anchor missing")?
            .as_str(),
    ))
}

fn fields(
    fixture: &H2Fixture,
    request: &H2HydrationRequest,
) -> Test<BTreeMap<String, json::Value>> {
    let value = json::parse(&selector_json(fixture, request)?)
        .map_err(|()| "invalid fixture MCP fields")?;
    let json::Value::Object(fields) = value else {
        return Err("wrong MCP shape".into());
    };
    Ok(fields)
}

fn base(root: &Path) -> Vec<OsString> {
    vec![
        "query".into(),
        "--json".into(),
        format!("--root={}", root.display()).into(),
        "--principal=principal:native-h3".into(),
    ]
}

fn arguments(fixture: &H2Fixture, fields: &BTreeMap<String, json::Value>) -> Test<Vec<OsString>> {
    Ok(mcp_hydration::arguments(
        fields,
        false,
        &[CAP_AGENT_HYDRATE_H2.to_owned()],
        base(&fixture.source.root),
    )
    .map_err(|(_, message)| message)?)
}

#[test]
fn native_h2_refuses_translation_without_machine_output_mode() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let mut argv = arguments(&fixture, &fields(&fixture, &exact_request(&fixture)?)?)?;
    argv.retain(|arg| arg != "--json");
    assert!(matches!(
        parse_event_hydration_query_args(&tokenize_os_args(argv)?),
        Err(crate::error::CliError::MissingValue { option, .. }) if option == "--json"
    ));
    Ok(())
}

#[test]
fn native_h2_universal_dispatch_cannot_substitute_a_recorded_basis_or_session() -> Test {
    use crate::{
        DispatchAuthority, RequestControl, RequestEnvelopeSpec, dispatch_envelope_json_with_control,
    };
    use fss_core::{AgentOperation, contract_basis::media_hydration::MediaRoute};
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    let before = files(&request.root)?;
    let control = RequestControl::uncancelled();
    let answer = hydrate_native_h2(&request, &|| false)?;
    let anchor = answer.anchor.clone();
    let baseline = execute_native_h2(&request, &control);
    assert_eq!(baseline.1, ExitIdentity::SUCCESS);
    crate::crosswalk::response::validate_live_response(
        fss_core::json_input::parse_mcp_reply(&baseline.0)?
            .object()
            .ok_or("response")?,
        Some(crate::crosswalk::response::ResponseStatus::Identity(
            baseline.1,
        )),
    )?;
    let owner = DispatchAuthority::with_capabilities(
        request.root.clone(),
        request.principal.clone(),
        request.capabilities.granted_capabilities.clone(),
    );
    let mut spec = RequestEnvelopeSpec::for_operation(
        AgentOperation::Query,
        "request:verified-native",
        request.principal.clone(),
        selector_json(&fixture, &request)?,
    );
    spec.requested_privacy_projection.policy_generation_id =
        format!("privacy-epoch:{}", anchor.privacy_epoch);
    spec.input_anchor = Some(anchor);
    assert_eq!(spec.contract_basis, MediaRoute::NativeH2.basis());
    let dispatch = |s: &RequestEnvelopeSpec| {
        dispatch_envelope_json_with_control(&owner, &s.to_json(), &control)
    };
    let result = dispatch(&spec);
    assert_eq!(
        result.receipt.outcome, "ok",
        "{:?}",
        result.receipt.error_id
    );
    assert_eq!(
        result.receipt.contract_basis_digest,
        spec.contract_basis.basis_digest()
    );
    assert!(result.outbound_json() == Some(baseline.0.as_str()));
    assert!(!result.receipt.grants_effect_authority);
    let mut bounded = spec.clone();
    let bytes = answer.budget.vector.bytes;
    assert!(bytes > result.response_json.len() as u64);
    bounded.budget.bytes = bytes - 1;
    let short = dispatch(&bounded);
    assert_ne!(short.exit_identity, ExitIdentity::SUCCESS);
    assert!(!short.response_json.contains("nativeExplanation"));
    bounded.budget.bytes = bytes;
    let exact = dispatch(&bounded);
    assert_eq!(
        exact.exit_identity,
        ExitIdentity::SUCCESS,
        "{:?}",
        exact.receipt.error_id
    );
    // The envelope writer canonicalizes member order. Check the entire
    // projection and the precise debits on the actual outbound wire.
    use fss_core::json_input::{Value, parse_mcp_reply};
    fn field<'a>(obj: &'a Value, name: &'static str) -> Result<&'a Value, &'static str> {
        obj.object().and_then(|fields| fields.get(name)).ok_or(name)
    }
    let wire = parse_mcp_reply(exact.outbound_json().ok_or("missing native reply")?)?;
    let payload = field(&wire, "payload")?;
    assert!(payload == &parse_mcp_reply(&answer.to_json())?);
    assert_eq!(
        field(payload, "budget")?,
        &parse_mcp_reply(&answer.budget.to_json())?
    );
    let budgets = field(&wire, "budgets")?;
    for (entry, expected) in [("requested", bytes), ("consumed", bytes), ("remaining", 0)] {
        assert_eq!(
            field(field(budgets, entry)?, "bytes")?.integer(),
            Some(i128::from(expected)),
            "{entry}"
        );
    }
    for route in [MediaRoute::RecordedH2, MediaRoute::VisualH3] {
        let mut other = spec.clone();
        other.contract_basis = route.basis();
        let refused = dispatch(&other);
        assert_ne!(refused.exit_identity, ExitIdentity::SUCCESS);
        assert!(!refused.response_json.contains("nativeExplanation"));
    }
    let (body, exit) = execute_extended(&ExtendedHydrationRequest::H2(request.clone()), &control);
    assert_ne!(exit, ExitIdentity::SUCCESS);
    assert!(!body.contains("nativeExplanation"));
    spec.session_id = Some(fss_core::SessionId::parse("session:unrelated")?);
    let refused = dispatch(&spec);
    assert_ne!(refused.exit_identity, ExitIdentity::SUCCESS);
    assert!(!refused.response_json.contains("nativeExplanation"));
    assert_eq!(files(&request.root)?, before);
    Ok(())
}

#[test]
fn native_h2_mcp_cli_and_library_return_identical_complete_envelopes() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    let argv = arguments(&fixture, &fields(&fixture, &request)?)?;
    let args = parse_event_hydration_query_args(&tokenize_os_args(argv)?)?;
    assert!(args.native_event_h2);
    assert_eq!(
        args.extended,
        Some(ExtendedHydrationRequest::H2(request.clone()))
    );
    let before = files(&fixture.source.root)?;
    let library = hydrate_native_h2(&request, &|| false)?;
    let translated = execute_event_hydration_query(&args);
    let direct = execute_native_h2(&request, &crate::RequestControl::uncancelled());
    assert_eq!(translated.1, ExitIdentity::SUCCESS);
    assert_eq!(translated, direct);
    assert_eq!(translated, execute_event_hydration_query(&args));
    assert!(translated.0.contains(NATIVE_H2_PAYLOAD_SCHEMA));
    assert!(
        translated
            .0
            .contains(&library.receipt.receipt_digest.to_text())
    );
    assert!(
        translated
            .0
            .contains(&fixture.artifacts.explanation_digest().to_text())
    );
    assert!(translated.0.contains("\"counterfactuals\":["));
    assert!(!translated.0.contains("\"jpegBase64\":"));
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_h2_charges_the_complete_payload_even_at_the_exact_token_boundary() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let mut request = exact_request(&fixture)?;
    let before = files(&fixture.source.root)?;
    let answer = hydrate_native_h2(&request, &|| false)?;
    let bytes = answer.to_json().len();
    let exact = u64::try_from(bytes.div_ceil(4))?;
    assert_eq!(answer.budget.serialized_bytes, bytes);
    assert_eq!(answer.budget.vector.tokens, exact);
    assert!(answer.budget.vector.bytes > u64::try_from(bytes)?);
    for limit in [exact, exact - 1] {
        request.budget_tokens = Some(limit);
        let mut selected = fields(&fixture, &request)?;
        selected.insert(
            "budget_tokens".to_owned(),
            json::Value::Number(limit.to_string()),
        );
        let args =
            parse_event_hydration_query_args(&tokenize_os_args(arguments(&fixture, &selected)?)?)?;
        let (response, exit) = execute_event_hydration_query(&args);
        assert_eq!(
            (response.clone(), exit),
            execute_native_h2(&request, &crate::RequestControl::uncancelled())
        );
        if limit == exact {
            assert_eq!(exit, ExitIdentity::SUCCESS);
            assert_eq!(
                hydrate_native_h2(&request, &|| false)?.to_json(),
                answer.to_json()
            );
        } else {
            assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
            assert!(response.contains(ERR_HYDRATION_BOUNDS));
            assert!(response.contains("\"payload\":null"));
            assert!(!response.contains("\"nativeExplanation\":"));
        }
    }
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_h2_transport_preserves_budget_and_launcher_grant_boundaries() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    let before = files(&fixture.source.root)?;
    let mut bounded = fields(&fixture, &request)?;
    bounded.insert(
        "budget_tokens".to_owned(),
        json::Value::Number("1".to_owned()),
    );
    let args =
        parse_event_hydration_query_args(&tokenize_os_args(arguments(&fixture, &bounded)?)?)?;
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains(ERR_HYDRATION_BOUNDS));
    assert!(response.contains("\"payload\":null"));
    assert!(!response.contains("\"nativeExplanation\":"));

    let argv = mcp_hydration::arguments(
        &fields(&fixture, &request)?,
        false,
        &[],
        base(&fixture.source.root.join("must-not-open")),
    )
    .map_err(|(_, message)| message)?;
    let args = parse_event_hydration_query_args(&tokenize_os_args(argv)?)?;
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains(ERR_CAPABILITY_DENIED));
    assert!(response.contains("\"payload\":null"));

    for unauthorized in [
        "capabilities",
        "principal",
        "root",
        "allow_visual_hydration",
    ] {
        let mut malicious = fields(&fixture, &request)?;
        malicious.insert(unauthorized.to_owned(), json::Value::Boolean(true));
        assert!(
            mcp_hydration::arguments(&malicious, false, &[], base(&fixture.source.root)).is_err()
        );
    }
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn native_h2_transport_has_a_closed_scope_and_does_not_relax_descriptor_modes() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    let exact = fields(&fixture, &request)?;
    let argv = arguments(&fixture, &exact)?;
    for (wire, cli, value) in [
        ("session", "--session", "session:foreign".to_owned()),
        ("generation", "--generation", "0".to_owned()),
        (
            "descriptor_digest",
            "--descriptor-digest",
            fixture.event.revision_digest().to_text(),
        ),
        (
            "import_id",
            "--import-id",
            fixture.source.import.import_id.to_text(),
        ),
        (
            "continuation",
            "--continuation",
            "foreign-h1-cursor".to_owned(),
        ),
    ] {
        let mut invalid = fields(&fixture, &request)?;
        invalid.insert(wire.to_owned(), json::Value::Text(value.clone()));
        assert!(arguments(&fixture, &invalid).is_err(), "{wire}");
        let mut invalid = argv.clone();
        invalid.push(format!("{cli}={value}").into());
        assert!(
            parse_event_hydration_query_args(&tokenize_os_args(invalid)?).is_err(),
            "{cli}"
        );
    }
    for level in ["H0", "H1", "H3"] {
        let mut invalid = fields(&fixture, &request)?;
        invalid.insert("level".to_owned(), json::Value::Text(level.to_owned()));
        assert!(arguments(&fixture, &invalid).is_err(), "{level}");
        let invalid = argv
            .iter()
            .map(|value| {
                if value.to_str() == Some("--level=H2") {
                    OsString::from(format!("--level={level}"))
                } else {
                    value.clone()
                }
            })
            .collect::<Vec<_>>();
        assert!(
            parse_event_hydration_query_args(&tokenize_os_args(invalid)?).is_err(),
            "{level}"
        );
    }
    for value in [
        json::Value::Boolean(false),
        json::Value::Text("true".to_owned()),
        json::Value::Number("1".to_owned()),
    ] {
        let mut invalid = fields(&fixture, &request)?;
        invalid.insert("native_event".to_owned(), value);
        assert!(arguments(&fixture, &invalid).is_err());
    }
    let mut no_anchor = fields(&fixture, &request)?;
    no_anchor.remove("anchor");
    assert!(arguments(&fixture, &no_anchor).is_err());
    let no_anchor = argv
        .iter()
        .filter(|value| !value.to_string_lossy().starts_with("--anchor="))
        .cloned()
        .collect::<Vec<_>>();
    assert!(parse_event_hydration_query_args(&tokenize_os_args(no_anchor)?).is_err());

    // Removing the explicit mode restores the unchanged exact H0-descriptor requirement.
    let mut ordinary = exact;
    ordinary.remove("native_event");
    assert!(arguments(&fixture, &ordinary).is_err());
    let ordinary = argv
        .iter()
        .filter(|value| value.to_str() != Some("--native-event=yes"))
        .cloned()
        .collect::<Vec<_>>();
    assert!(parse_event_hydration_query_args(&tokenize_os_args(ordinary)?).is_err());
    Ok(())
}

#[test]
fn native_h2_exact_anchor_and_native_only_preconditions_cannot_be_omitted() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    let mut invalid = request.clone();
    invalid.expected_anchor = None;
    assert!(hydrate_native_h2(&invalid, &|| false).is_err());
    invalid = request.clone();
    invalid.expected_descriptor = Some(fixture.event.revision_digest());
    assert!(hydrate_native_h2(&invalid, &|| false).is_err());
    invalid = request.clone();
    invalid.session_id = Some(fss_core::SessionId::parse("session:foreign")?);
    assert!(hydrate_native_h2(&invalid, &|| false).is_err());
    invalid = request.clone();
    invalid.target = HydrationTarget::Import {
        import_id: fixture.source.import.import_id,
    };
    assert!(hydrate_native_h2(&invalid, &|| false).is_err());

    let _successor = fixture.successor()?;
    let before = files(&fixture.source.root)?;
    let args = parse_event_hydration_query_args(&tokenize_os_args(arguments(
        &fixture,
        &fields(&fixture, &request)?,
    )?)?)?;
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains("ERR-AGENT-RESNAPSHOT-001"));
    assert!(response.contains("\"payload\":null"));
    assert!(!response.contains("\"nativeExplanation\":"));
    assert_eq!(files(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn legacy_session_and_descriptor_path_never_fabricates_native_session_authority() -> Test {
    let fixture = H2Fixture::new(false, true)?;
    let request = exact_request(&fixture)?;
    hydrate_native_h2(&request, &|| false)?;
    let before = files(&fixture.source.root)?;
    let mut ordinary = fields(&fixture, &request)?;
    ordinary.remove("native_event");
    // A syntactically valid hash is deliberately not an H0 session descriptor.
    ordinary.insert(
        "descriptor_digest".to_owned(),
        json::Value::Text(fixture.event.revision_digest().to_text()),
    );
    // A sessionless recorded selector is already invalid at the transport
    // boundary. Check the CLI owner independently as well.
    assert!(matches!(
        mcp_hydration::arguments(
            &ordinary,
            false,
            &[CAP_AGENT_HYDRATE_H2.to_owned()],
            base(&fixture.source.root)
        ),
        Err((-32602, _))
    ));
    let mut argv = base(&fixture.source.root);
    argv.extend([
        "--target=evidence-hydration".into(),
        "--level=H2".into(),
        format!("--event-id={}", fixture.event.event_id.as_str()).into(),
        format!(
            "--revision-digest={}",
            fixture.event.revision_digest().to_text()
        )
        .into(),
        format!(
            "--descriptor-digest={}",
            fixture.event.revision_digest().to_text()
        )
        .into(),
        format!(
            "--anchor={}",
            request
                .expected_anchor
                .as_ref()
                .ok_or("missing anchor")?
                .as_str()
        )
        .into(),
        format!("--capability={CAP_AGENT_HYDRATE_H2}").into(),
    ]);
    let args = parse_event_hydration_query_args(&tokenize_os_args(argv)?)?;
    assert!(!args.native_event_h2);
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains("\"payload\":null"));
    assert!(!response.contains("\"nativeExplanation\":"));
    assert_eq!(files(&fixture.source.root)?, before);
    // The native session owner now supports this layout. Even a real session cannot
    // turn the event revision into an H0 descriptor.
    let opened = open_session(
        &fixture.source.root,
        &OpenSessionRequest {
            mission: "Explain an exact native incident".to_owned(),
            objective: "Require the real session owner".to_owned(),
            principal: request.principal.clone(),
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )?;
    let pinned = files(&fixture.source.root)?;
    ordinary.insert(
        "session".into(),
        json::Value::Text(opened.session.session_id.as_str().into()),
    );
    let args =
        parse_event_hydration_query_args(&tokenize_os_args(arguments(&fixture, &ordinary)?)?)?;
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains("ERR-AGENT-RESNAPSHOT-001"));
    assert!(response.contains("\"payload\":null"));
    assert_eq!(files(&fixture.source.root)?, pinned);
    Ok(())
}
