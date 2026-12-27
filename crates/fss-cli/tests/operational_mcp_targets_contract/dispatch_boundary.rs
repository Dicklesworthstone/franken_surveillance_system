#![forbid(unsafe_code)]
//! Compare transport statements with a cold journal and a separate
//! installed read. Never send an effect to a device.
use super::{
    ALL_CAPS, CAP_AGENT_QUERY, OpsFixture, PRINCIPAL, Test, checked_cli, checked_response, field,
    text, validate_live_response,
};
use fss_cli::crosswalk::response::ResponseStatus;
use fss_cli::envelope_dispatch::{
    DispatchAuthority, DispatchOutcome, ERR_AGENT_SESSION_STALE, ERR_BUDGET_EXHAUSTED,
    MAX_RESPONSE_ENVELOPE_BYTES, RequestEnvelopeSpec, dispatch_envelope_json,
};
use fss_cli::query_cmd::MAX_QUERY_OUTPUT_BYTES;
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{AgentOperation as Op, BudgetVector, ContentDigest, PrincipalId};
use fss_reference::agent_session::checkpoint::journal::{
    DurableSessionLimits, inspect_session_bytes,
};
use fss_reference::agent_session::work_claims::WorkClaimLimits;
use fss_reference::deployment_session::{SESSION_JOURNAL_FILE, SESSIONS_RELPATH};
use std::path::Path;
use std::process::Command;

fn owner(site: &OpsFixture) -> Test<DispatchAuthority> {
    let mut auth =
        DispatchAuthority::owner_standard(site.root.clone(), PrincipalId::parse(PRINCIPAL)?);
    for grant in ALL_CAPS {
        auth.granted_capabilities.insert((*grant).to_owned());
    }
    Ok(auth)
}

fn session_count(root: &Path) -> Test<usize> {
    let journal = root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE);
    if !journal.try_exists()? {
        return Ok(0);
    }
    let bytes = std::fs::read(journal)?;
    let view = inspect_session_bytes(
        &bytes,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    Ok(view.sessions.len())
}

fn preflight(out: &DispatchOutcome, op: Op) -> Test {
    let body = checked_response(
        &out.response_json,
        ResponseStatus::Identity(out.exit_identity),
    )?;
    assert_eq!(text(&body, "errorId")?, ERR_BUDGET_EXHAUSTED);
    assert_eq!(text(&body, "outcome")?, "refused");
    let boundary = field(&body, "executionBoundary")?;
    assert!(
        matches!(field(boundary,"notStarted")?.array(),Some([Value::Text(name)]) if name==op.name())
    );
    assert!(!out.receipt.grants_effect_authority);
    Ok(())
}

#[test]
fn reply_admission_precedes_journal_creation() -> Test {
    let site = OpsFixture::build("budget")?;
    let mut auth = owner(&site)?;
    let mut req = RequestEnvelopeSpec::for_operation(
        Op::SessionOpen,
        "req:admit",
        auth.principal.clone(),
        r#"{"mission":"Read the site history","objective":"Check retained gaps","view":"brief","budget_tokens":64000}"#,
    );
    let journal = site.root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE);
    assert!(!journal.try_exists()?);
    for (budget, ceiling) in [
        (256, MAX_RESPONSE_ENVELOPE_BYTES),
        (4096, MAX_RESPONSE_ENVELOPE_BYTES),
        (0, 4096),
        (0, MAX_RESPONSE_ENVELOPE_BYTES - 1),
    ] {
        req.budget = BudgetVector::builder().bytes(budget).build()?;
        auth.max_response_bytes = ceiling;
        let wire = req.to_json();
        assert!((257..4096).contains(&wire.len()));
        let out = dispatch_envelope_json(&auth, &wire);
        preflight(&out, Op::SessionOpen)?;
        assert!(
            !journal.try_exists()?,
            "mutated journal at budget={budget}, limit={ceiling}"
        );
    }
    auth.max_response_bytes = MAX_RESPONSE_ENVELOPE_BYTES;
    req.budget = BudgetVector::builder()
        .bytes(MAX_RESPONSE_ENVELOPE_BYTES as u64)
        .build()?;
    let success = dispatch_envelope_json(&auth, &req.to_json());
    assert_eq!(success.receipt.outcome, "ok");
    assert!(success.response_json.len() > 4096);
    assert_eq!(session_count(&site.root)?, 1);
    Ok(())
}

fn inventory(root: &Path) -> Test<(i128, i128)> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["query", "--root"])
        .arg(root)
        .args([
            "--principal",
            PRINCIPAL,
            "--target",
            "privacy-masks",
            "--capability",
            CAP_AGENT_QUERY,
            "--json",
        ])
        .output()?;
    let answer = checked_cli(&out)?;
    assert_eq!(text(&answer, "outcome")?, "ok");
    let payload = field(&answer, "payload")?;
    let rows = field(payload, "masks")?.array().ok_or("inventory")?;
    assert_eq!(
        field(payload, "sensorCount")?.integer(),
        Some(i128::try_from(rows.len())?)
    );
    let (existing, rest) = rows.split_first().ok_or("expected driveway coverage")?;
    assert_eq!(text(existing, "sensorId")?, "sensor:driveway-cam");
    assert_eq!(
        text(field(existing, "coverageImpact")?, "reason")?,
        "no_policy_declared"
    );
    let masked = match rest {
        [] => 0,
        [lab] => {
            assert_eq!(text(lab, "sensorId")?, "sensor:lab");
            field(field(lab, "coverageImpact")?, "maskedPixels")?
                .integer()
                .ok_or("masked pixels")?
        }
        _ => return Err("unexpected additional sensor".into()),
    };
    Ok((
        field(field(&answer, "inputAnchor")?, "capsuleSequence")?
            .integer()
            .ok_or("sequence")?,
        masked,
    ))
}

#[test]
fn below_the_commit_reply_bound_a_valid_approval_changes_nothing() -> Test {
    let site = OpsFixture::build("bound")?;
    let auth = owner(&site)?;
    let body = r#"{"intent":"privacy-mask","sensor":"sensor:lab","resolution":[32,24],"rectangles":[[1,1,8,8]]}"#;
    let preview =
        RequestEnvelopeSpec::for_operation(Op::Plan, "req:preview", auth.principal.clone(), body);
    let quote = dispatch_envelope_json(&auth, &preview.to_json());
    assert_eq!(quote.receipt.outcome, "ok");
    let proof = parse_mcp_reply(&quote.response_json)?;
    let receipt = field(&proof, "payload")?;
    let approval = text(receipt, "approvalDigest")?;
    let mut commit = RequestEnvelopeSpec::for_operation(
        Op::Commit,
        "req:apply",
        auth.principal.clone(),
        body.replacen('{', &format!(r#"{{"approval_digest":"{approval}","#), 1),
    );
    commit.idempotency_key = Some(text(receipt, "idempotencyKey")?.to_owned());
    let before = inventory(&site.root)?;
    assert_eq!(before.1, 0);
    for budget in [4096, MAX_QUERY_OUTPUT_BYTES - 1] {
        commit.budget = BudgetVector::builder().bytes(budget as u64).build()?;
        let wire = commit.to_json();
        assert!(wire.len() < budget);
        let out = dispatch_envelope_json(&auth, &wire);
        preflight(&out, Op::Commit)?;
        assert_eq!(inventory(&site.root)?, before);
    }
    commit.budget = BudgetVector::builder()
        .bytes(MAX_QUERY_OUTPUT_BYTES as u64)
        .build()?;
    let out = dispatch_envelope_json(&auth, &commit.to_json());
    assert_eq!(out.receipt.outcome, "ok");
    assert!(out.response_json.len() > 4096);
    assert_eq!(inventory(&site.root)?, (before.0 + 1, 64));
    Ok(())
}

#[test]
fn a_read_after_owner_dispatch_preserves_the_original_scope_and_cannot_offer_replay() -> Test {
    let site = OpsFixture::build("late")?;
    let mut auth = owner(&site)?;
    let mut req = RequestEnvelopeSpec::for_operation(
        Op::Query,
        "req:observed",
        auth.principal.clone(),
        r#"{"target":"privacy-masks"}"#,
    );
    let control = dispatch_envelope_json(&auth, &req.to_json());
    assert_eq!(control.receipt.outcome, "ok");
    for (limit, error) in [
        (1024, ERR_BUDGET_EXHAUSTED),
        (MAX_RESPONSE_ENVELOPE_BYTES, ERR_AGENT_SESSION_STALE),
    ] {
        auth.max_response_bytes = limit;
        if error == ERR_AGENT_SESSION_STALE {
            req.expected_decision_fingerprint = Some(ContentDigest::sha256(b"drift"));
        }
        let wire = req.to_json();
        let out = dispatch_envelope_json(&auth, &wire);
        let status = Some(ResponseStatus::Identity(out.exit_identity));
        let answer = checked_response(
            &out.response_json,
            ResponseStatus::Identity(out.exit_identity),
        )?;
        assert_eq!(text(&answer, "outcome")?, "refused");
        assert_eq!(text(&answer, "errorId")?, error);
        assert_eq!(text(&answer, "safeRetry")?, "no");
        assert!(matches!(field(&answer, "payload")?, Value::Null));
        let pointers = field(&answer, "proofPointers")?.array().ok_or("proof")?;
        assert_eq!(
            pointers[0].text(),
            Some(req.contract_basis.basis_digest().to_text().as_str())
        );
        assert_eq!(
            pointers[1].text(),
            Some(out.receipt.request_digest.to_text().as_str())
        );
        assert_eq!(
            out.receipt.contract_basis_digest,
            req.contract_basis.basis_digest()
        );
        for (from, to) in [
            (r#""notStarted":[]"#, r#""notStarted":["query"]"#),
            (r#""safeRetry":"no""#, r#""safeRetry":"yes_after_refresh""#),
            (
                r#""possiblyOccurred":[]"#,
                r#""possiblyOccurred":["query"]"#,
            ),
        ] {
            let changed = out.response_json.replacen(from, to, 1);
            assert_ne!(changed, out.response_json);
            let value = parse_mcp_reply(&changed)?;
            assert!(validate_live_response(value.object().ok_or("response")?, status).is_err());
        }
    }
    Ok(())
}
