#![forbid(unsafe_code)]
//! Compare the closed media profiles using real retained events and their H0 descriptors.
use super::*;
use fss_cli::{
    DispatchAuthority, DispatchOutcome, RequestControl, RequestEnvelopeSpec,
    dispatch_envelope_json_with_control, dispatch_envelope_json_with_visual_hydration,
};
use fss_core::{AgentOperation, contract_basis::media_hydration::MediaRoute};

// Retained CLI bytes from 896aa620a on the generated Annex B fixture.
// A historical read yields the receipt, never a live answer, price or permission.
#[test]
fn reference_v4_media_receipts_still_replay_only_for_their_exact_retained_file() -> Test {
    use fss_cli::crosswalk::response::read_historical_media_receipt;
    for (raw, file, receipt) in [
        (
            include_str!("../../../../tests/fixtures/media_hydration/h2-reference-v4.json"),
            "sha256:b3679044a3743536c8fdc7957edbabfe7889f924569c3f1fdcd8dfc25128d3b4",
            "sha256:9f9e14c8f5bebd11eab61ffaf967c9a18aee568f0d32951772070c4782883e14",
        ),
        (
            include_str!("../../../../tests/fixtures/media_hydration/h3-reference-v4.json"),
            "sha256:69c5ebd1514d96fbdbe6c1502a2ee09ef83b23a0f833839a61771571f5c5cf32",
            "sha256:3fe739d46baf258daf73e45a3800f6c73ffbadd92753274a8dab315a3d853eee",
        ),
    ] {
        let retained = ContentDigest::parse(file)?;
        let expected = ContentDigest::parse(receipt)?;
        assert_eq!(ContentDigest::sha256(raw.as_bytes()), retained);
        assert_eq!(read_historical_media_receipt(raw, retained)?, expected);
        assert!(read_historical_media_receipt(raw, expected).is_err());
        assert!(read_historical_media_receipt(raw.trim_end(), retained).is_err());
        let doc = parse_mcp_reply(raw)?;
        assert!(validate_live_response(doc.object().ok_or("historical object")?, None).is_err());
        let changed = raw.replace(receipt, file);
        assert_ne!(ContentDigest::sha256(changed.as_bytes()), retained);
        assert!(
            read_historical_media_receipt(&changed, ContentDigest::sha256(changed.as_bytes()))
                .is_err()
        );
    }
    Ok(())
}

fn withheld(name: &str, value: DispatchOutcome) -> Test {
    assert_ne!(value.receipt.outcome, "ok", "{name} must not disclose");
    assert!(!value.receipt.grants_effect_authority);
    let body = parse_mcp_reply(&value.response_json)?;
    assert!(
        matches!(field(&body, "payload")?, Value::Null),
        "{name} exposed a payload"
    );
    assert!(
        !value.response_json.contains("jpegBase64"),
        "{name} exposed pixels"
    );
    assert!(
        value.receipt.error_id.is_some(),
        "{name} has no error identity"
    );
    eprintln!(
        "case={name} outcome={} id={} bytes={} digest={}",
        value.receipt.outcome,
        value.receipt.error_id.as_deref().unwrap_or("none"),
        value.response_json.len(),
        value.receipt.response_digest.to_text()
    );
    Ok(())
}

pub(super) fn compare_universal(f: &E2eFixture, level: &str, expected: &Value) -> Test {
    let visual = level == "H3";
    let (route, neighbor, extra) = if visual {
        (
            MediaRoute::VisualH3,
            MediaRoute::RecordedH2,
            r#","max_h3_frames":2,"max_dimension":640"#,
        )
    } else {
        (MediaRoute::RecordedH2, MediaRoute::VisualH3, "")
    };
    let payload = format!(
        r#"{{"target":"evidence-hydration","level":{},"session":{},"event_id":{},"revision_digest":{},"descriptor_digest":{},"anchor":{}{extra}}}"#,
        quote(level),
        quote(&f.session_id),
        quote(&f.event_id),
        quote(&f.revision_digest.to_text()),
        quote(f.descriptor_digest.as_deref().ok_or("H0 descriptor")?),
        quote(&f.anchor)
    );
    let principal = PrincipalId::parse(PRINCIPAL)?;
    let mut spec = RequestEnvelopeSpec::for_operation(
        AgentOperation::Query,
        "request:profile",
        principal.clone(),
        payload,
    );
    assert_eq!(spec.contract_basis, route.basis());
    assert_eq!(spec.requested_capabilities, route.capabilities());
    let before = authority_snapshot(&f.root)?;
    let anchor = read_deployment(&f.root, &OrientLimits::default())?.anchor;
    spec.requested_privacy_projection.policy_generation_id =
        format!("privacy-epoch:{}", anchor.privacy_epoch);
    spec.input_anchor = Some(anchor.clone());
    let launcher = |grants: &[&str]| {
        DispatchAuthority::with_capabilities(
            f.root.clone(),
            principal.clone(),
            grants.iter().copied().map(str::to_owned).collect(),
        )
    };
    let owner = launcher(route.capabilities());
    let dispatch = if visual {
        dispatch_envelope_json_with_visual_hydration
    } else {
        dispatch_envelope_json_with_control
    };
    let active = RequestControl::new(&|| false);
    let run = |s: &RequestEnvelopeSpec| dispatch(&owner, &s.to_json(), &active);
    let ok = run(&spec);
    assert_eq!(
        ok.receipt.outcome, "ok",
        "{level} unexpected refusal: {:?}",
        ok.receipt.error_id
    );
    assert!(!ok.receipt.grants_effect_authority);
    assert_eq!(
        ok.receipt.contract_basis_digest,
        route.basis().basis_digest()
    );
    assert_eq!(
        ok.receipt.response_payload_schema.as_deref(),
        Some(text(expected, "payloadSchema")?)
    );
    let answer = parse_mcp_reply(ok.outbound_json().ok_or("missing response")?)?;
    assert!(
        &answer == expected,
        "{level} differs under universal dispatch"
    );
    let raw = spec.to_json();
    withheld("no-grant", dispatch(&launcher(&[]), &raw, &active))?;
    withheld(
        "other-grant",
        dispatch(&launcher(neighbor.capabilities()), &raw, &active),
    )?;
    withheld(
        "cancelled",
        dispatch(&owner, &raw, &RequestControl::new(&|| true)),
    )?;
    if visual {
        withheld(
            "no-consent",
            dispatch_envelope_json_with_control(&owner, &raw, &active),
        )?;
    }
    let mut shorter = owner.clone();
    shorter.max_response_bytes = ok.response_json.len() - 1;
    withheld("one-byte-short", dispatch(&shorter, &raw, &active))?;
    let mut denied = spec.clone();
    denied.budget.storage_operations = 1;
    withheld("one-read", run(&denied))?;
    let cost = field(field(expected, "payload")?, "budget")?;
    let tokens = u64::try_from(field(cost, "payloadTokens")?.integer().ok_or("meter")?)?;
    denied = spec.clone();
    denied.budget.tokens = tokens - 1;
    withheld("one-token-short", run(&denied))?;
    denied.budget.tokens = tokens;
    let admitted = run(&denied);
    assert_eq!(admitted.receipt.outcome, "ok", "exact token price");
    // Both the complete response AND the sum of retained reads and
    // delivered payload must fit budget.bytes. Exercise a limit large
    // enough for the wire but too small for that sum.
    let bytes = u64::try_from(
        field(field(cost, "budgetVector")?, "bytes")?
            .integer()
            .ok_or("bytes")?,
    )?;
    assert!(bytes > ok.response_json.len() as u64);
    denied.budget.bytes = bytes - 1;
    let short = run(&denied);
    withheld("one-total-byte-short", short)?;
    denied.budget.bytes = bytes;
    let exact = run(&denied);
    assert_eq!(
        exact.receipt.outcome, "ok",
        "exact combined price: {:?}",
        exact.receipt.error_id
    );
    let actual = parse_mcp_reply(exact.outbound_json().ok_or("exact bytes")?)?;
    let budgets = field(&actual, "budgets")?;
    assert_eq!(
        field(field(budgets, "requested")?, "bytes")?.integer(),
        Some(i128::from(bytes))
    );
    assert_eq!(
        field(field(budgets, "remaining")?, "bytes")?.integer(),
        Some(0)
    );
    assert_eq!(
        field(&actual, "payloadDigest")?,
        field(expected, "payloadDigest")?
    );
    denied.budget.bytes = u64::try_from(ok.response_json.len())?;
    let tight = run(&denied);
    let receipt = parse_mcp_reply(tight.outbound_json().ok_or("bounded read")?)?;
    let spent = field(field(field(&receipt, "budgets")?, "consumed")?, "bytes")?
        .integer()
        .ok_or("retained charge")?;
    assert!(spent <= i128::from(denied.budget.bytes));
    withheld("bounded-retained-reads", tight)?;
    denied = spec.clone();
    denied.expected_workspace_revision = Some(999_999);
    withheld("workspace-moved", run(&denied))?;
    denied = spec.clone();
    denied.input_anchor.as_mut().ok_or("anchor")?.privacy_epoch += 1;
    assert_ne!(denied.to_json(), spec.to_json());
    withheld("conflicting-epochs", run(&denied))?;
    denied = spec.clone();
    denied
        .input_anchor
        .as_mut()
        .ok_or("anchor")?
        .commit_sequence += 1;
    withheld("anchor-moved", run(&denied))?;
    denied = spec.clone();
    denied.input_anchor.as_mut().ok_or("anchor")?.privacy_epoch += 1;
    denied.requested_privacy_projection.policy_generation_id =
        format!("privacy-epoch:{}", anchor.privacy_epoch + 1);
    withheld("epoch-and-anchor-moved", run(&denied))?;
    denied = spec.clone();
    denied.input_anchor = None;
    denied.requested_privacy_projection.policy_generation_id =
        format!("privacy-epoch:{}", anchor.privacy_epoch + 1);
    withheld("epoch-moved", run(&denied))?;
    denied = spec.clone();
    denied.max_hydration_level = HydrationLevel::H1;
    withheld("level-clamped", run(&denied))?;
    denied = spec.clone();
    denied.requested_privacy_projection.allowed_domains.clear();
    withheld("domains-clamped", run(&denied))?;
    denied = spec.clone();
    denied.contract_basis = neighbor.basis();
    withheld("neighbor-basis", run(&denied))?;
    denied.contract_basis = fss_core::reference_contract_basis();
    withheld("reference-basis", run(&denied))?;
    assert!(
        before == authority_snapshot(&f.root)?,
        "{level} changed retained state"
    );
    Ok(())
}
