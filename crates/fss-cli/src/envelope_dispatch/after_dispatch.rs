#![forbid(unsafe_code)]
//! The launcher owns admission. Once an owner has run, a transport
//! failure cannot tell us whether the durable work succeeded.

use super::{
    AgentOperation, BudgetVector, CanonicalEncoder, Completeness, ContentDigest, ContractBasis,
    DispatchAuthority, DispatchOutcome, ERR_AGENT_PROTOCOL, ERR_AGENT_SESSION_STALE,
    ERR_BUDGET_EXHAUSTED, ExecutionBoundary, FssCommand, LedgerAnchor, MAX_RESPONSE_ENVELOPE_BYTES,
    OpsDispatch, RefusalSpec, ResponseOutcome, ResponseSafeRetry, ValidatedRequest, agent_json,
    build_dispatch_issue,
};

pub(crate) const PREFIX: &str = "trace:dispatch-withheld:";
pub(crate) fn notice(session: Option<&str>) -> &'static str {
    if session.is_some() {
        "The native owner returned. Its reply was withheld. Session time or expiry may have advanced. Inspect the original request and saved state before taking further action."
    } else {
        "The native owner returned. Its reply was withheld. Inspect the original request and saved state before taking further action."
    }
}
pub(crate) const RECONCILE: &str = "Do not replay. Inspect the journal or receipt for this request and reconcile any pending work with its owner.";

pub(super) fn response_limit(authority: &DispatchAuthority, declared: u64) -> usize {
    let ceiling = authority
        .max_response_bytes
        .min(MAX_RESPONSE_ENVELOPE_BYTES);
    if declared == 0 {
        ceiling
    } else {
        ceiling.min(usize::try_from(declared).unwrap_or(usize::MAX))
    }
}

// Wait observes a receipt without changing it and universal doctor only
// compiles the empty diagnostic request. Follow can publish a lease. A
// paid query must never inherit the reference query's read classification.
pub(crate) fn potential_write(op: AgentOperation, basis: &ContractBasis) -> bool {
    !matches!(op, AgentOperation::Wait | AgentOperation::Doctor)
        && op.durable_for_basis(basis) != Some(false)
}

fn diagnostic(
    req: &ValidatedRequest,
    error_id: &'static str,
    detail: String,
    remediation: String,
) -> RefusalSpec {
    RefusalSpec {
        operation: req.operation,
        request_id: req.request_id.clone(),
        session_id: session(req).map(str::to_owned),
        mission_id: req.mission_id.as_ref().map(|id| id.as_str().to_owned()),
        view: req.view,
        error_id,
        outcome: ResponseOutcome::Refused,
        completeness: Completeness::Unknown,
        recovery_class: "operator_action_required",
        safe_retry: ResponseSafeRetry::No,
        resnapshot_required: false,
        detail,
        remediation,
        request_payload_schema: req.payload_schema.clone(),
        request_digest: req.request_digest,
        tainted: req.taint.contains_untrusted_control_text,
    }
}

fn session(req: &ValidatedRequest) -> Option<&str> {
    req.session_id.as_ref().map(|id| id.as_str()).or_else(|| {
        req.payload_obj
            .get("session")?
            .text()
            .filter(|id| fss_core::SessionId::parse(*id).is_ok())
    })
}

pub(super) fn preflight(
    req: &ValidatedRequest,
    command: &FssCommand,
    limit: usize,
) -> Option<RefusalSpec> {
    // Accept only keys that can be carried intact on a diagnostic. Never
    // discover an unpublishable key after dispatching durable work.
    if req.idempotency_key.as_deref().is_some_and(|key| {
        !key.starts_with(|c: char| c.is_ascii_alphanumeric())
            || crate::protocol_taint::verify_protocol_egress_clean(key).is_err()
    }) {
        return Some(diagnostic(
            req,
            ERR_AGENT_PROTOCOL,
            "The idempotency key cannot be represented in the bounded public response.".to_owned(),
            "Use a non-sensitive, stable identifier beginning with a letter or digit.".to_owned(),
        ));
    }
    if let FssCommand::Query(args) = command
        && let Some(OpsDispatch::CommitIntent(intent)) = &args.ops
        && let Some(approval) = intent.approval_digest
        && intent
            .intent
            .approved_key(approval)
            .map(|key| key.to_text())
            != req.idempotency_key
    {
        return Some(diagnostic(req,super::ERR_IDEMPOTENCY_CONFLICT,
            "The envelope key differs from the approved operational request.".to_owned(),
            "Inspect the original preview and retain its exact key. Do not issue a replacement key.".to_owned()));
    }
    // Named operational reads can settle a clock watermark or expiry. A
    // stateless read can still use a tighter request-specific output limit.
    let operational = matches!(command,FssCommand::Query(args) if args.ops.is_some());
    if !(potential_write(req.operation, &req.effective_basis)
        || operational && session(req).is_some())
    {
        return None;
    }
    // These exact owners enforce a smaller cap on the *complete* reply.
    // Payload, token and row limits alone cannot bound an envelope.
    let required = if operational {
        crate::query_cmd::MAX_QUERY_OUTPUT_BYTES
    } else {
        MAX_RESPONSE_ENVELOPE_BYTES
    };
    if limit >= required {
        return None;
    }
    let mut refusal=diagnostic(req,ERR_BUDGET_EXHAUSTED,
        format!("State-changing dispatch needs a reply allowance of {required} bytes. The effective limit is {limit} bytes. The owner did not run."),
        "Check both the authority ceiling and budget.bytes, then refresh the request before dispatch.".to_owned());
    refusal.recovery_class = "refresh_and_retry";
    refusal.safe_retry = ResponseSafeRetry::YesAfterRefresh;
    Some(refusal)
}

pub(super) struct Observation {
    pub(super) negotiated: ContentDigest,
    pub(super) anchor: Option<LedgerAnchor>,
    pub(super) key: Option<String>,
    pub(super) potential_write: bool,
    request: ContentDigest,
    withheld: ContentDigest,
    bytes: usize,
    pub(super) limit: usize,
    requested: BudgetVector,
}

impl Observation {
    pub(super) fn pointers(&self) -> Vec<String> {
        vec![
            self.negotiated.to_text(),
            self.request.to_text(),
            self.withheld.to_text(),
            format!("bytes:{}", self.bytes),
            format!("limit:{}", self.limit),
        ]
    }

    pub(super) fn budget_summary(&self) -> String {
        // Only the size of the withheld serialization is known. Do not
        // infer any owner charge or remaining permission from a bad reply.
        let consumed = BudgetVector::builder()
            .bytes(self.bytes as u64)
            .build()
            .unwrap_or(BudgetVector::ZERO);
        agent_json::budget_summary(&self.requested, &consumed)
    }

    pub(super) fn boundary(
        &self,
        operation: AgentOperation,
        session: Option<&str>,
    ) -> ExecutionBoundary {
        ExecutionBoundary {
            completed: vec!["native_dispatch".to_owned()],
            not_started: Vec::new(),
            possibly_occurred: if self.potential_write {
                vec![operation.name().to_owned()]
            } else {
                Vec::new()
            },
            preserved_truth: vec![notice(session).to_owned()],
            invalidated: Vec::new(),
        }
    }
}

pub(crate) fn fingerprint(
    operation: AgentOperation,
    error: &str,
    anchor: &LedgerAnchor,
    key: Option<&str>,
    session: Option<&str>,
    pointers: &[String],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("envelope-dispatch-withheld-v1");
    enc.text(operation.id());
    enc.text(error);
    enc.text(&agent_json::evidence_anchor(anchor));
    enc.text(key.unwrap_or_default());
    if let Some(id) = session {
        enc.text("session");
        enc.text(id);
    }
    for pointer in pointers {
        enc.text(pointer);
    }
    ContentDigest::sha256(&enc.finish())
}

pub(super) fn withhold(
    authority: &DispatchAuthority,
    req: &ValidatedRequest,
    raw: &str,
    limit: usize,
    error: &'static str,
) -> DispatchOutcome {
    let observed = Observation {
        negotiated: req.effective_basis.basis_digest(),
        anchor: req.input_anchor.clone(),
        key: req.idempotency_key.clone(),
        potential_write: potential_write(req.operation, &req.effective_basis),
        request: req.request_digest,
        withheld: ContentDigest::sha256(raw.as_bytes()),
        bytes: raw.len(),
        limit,
        requested: req.budget,
    };
    // Never quote any bytes or parser errors from an unadmitted answer.
    let detail = match error {
        ERR_BUDGET_EXHAUSTED => format!(
            "The native reply exceeded its allowance ({} bytes, limit {limit}). No part of it was returned.",
            raw.len()
        ),
        ERR_AGENT_SESSION_STALE => {
            "The observed decision fingerprint changed during the read.".to_owned()
        }
        _ => "The native reply failed the negotiated operation contract.".to_owned(),
    };
    let mut issue = diagnostic(req, error, detail, RECONCILE.to_owned());
    issue.resnapshot_required = true;
    if observed.potential_write {
        issue.outcome = ResponseOutcome::Indeterminate;
    } else if error == ERR_AGENT_SESSION_STALE {
        issue.completeness = Completeness::Stale;
    }
    build_dispatch_issue(authority, issue, Some(observed))
}

#[cfg(test)]
mod tests {
    use super::super::{
        AgentOperation, BudgetVector, ContentDigest, DispatchAuthority, ExitIdentity, LedgerAnchor,
        PrincipalId, RequestEnvelopeSpec, ResponseOutcome, Value, finish_dispatch,
        parse_and_validate_request, parse_mcp_reply,
    };
    use super::{ERR_BUDGET_EXHAUSTED, MAX_RESPONSE_ENVELOPE_BYTES, potential_write};
    use crate::crosswalk::response::{ResponseStatus, validate_live_response};
    use crate::envelope_dispatch::ERR_AGENT_TRANSPORT_DIVERGED;
    use fss_core::contract_basis::{hydration_contract_basis, reference_contract_basis};
    use std::error::Error;
    use std::path::PathBuf;

    #[test]
    fn admission_uses_the_negotiated_operation_mode() {
        let baseline = reference_contract_basis();
        for op in [
            AgentOperation::SessionOpen,
            AgentOperation::SessionResume,
            AgentOperation::SessionFollow,
            AgentOperation::Investigate,
            AgentOperation::Plan,
            AgentOperation::Commit,
            AgentOperation::Cancel,
            AgentOperation::Handoff,
            AgentOperation::Feedback,
        ] {
            assert!(potential_write(op, &baseline), "{op:?}");
        }
        for op in [
            AgentOperation::SessionOrient,
            AgentOperation::Query,
            AgentOperation::Wait,
            AgentOperation::Explain,
            AgentOperation::Doctor,
        ] {
            assert!(!potential_write(op, &baseline), "{op:?}");
        }
        assert!(potential_write(
            AgentOperation::Query,
            &hydration_contract_basis()
        ));
    }

    #[test]
    fn lost_or_divergent_reply_after_one_real_session_open() -> Result<(), Box<dyn Error>> {
        use super::super::dispatch_envelope_json;
        use fss_reference::agent_session::checkpoint::journal::{
            DurableSessionLimits, inspect_session_bytes,
        };
        use fss_reference::agent_session::work_claims::WorkClaimLimits;
        use fss_reference::deployment_session::{SESSION_JOURNAL_FILE, SESSIONS_RELPATH};

        let site = crate::query_cmd::ops_targets::tests::TempDeployment::create("lost-open")?;
        let auth = DispatchAuthority::owner_standard(
            site.0.clone(),
            PrincipalId::parse("principal:fixture")?,
        );
        let wire = RequestEnvelopeSpec::for_operation(
            AgentOperation::SessionOpen, "request:open",auth.principal.clone(),
            r#"{"mission":"Check session custody","objective":"Record the initial receipt","view":"brief","budget_tokens":64000}"#,
        ).to_json();
        let valid =
            parse_and_validate_request(&auth, &wire, ContentDigest::sha256(wire.as_bytes()))
                .map_err(|r| r.detail)?;
        let journal = site.0.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE);
        assert!(!journal.try_exists()?);
        let opened = dispatch_envelope_json(&auth, &wire);
        assert_eq!(opened.exit_identity, ExitIdentity::SUCCESS);
        let bytes = std::fs::read(&journal)?;
        let state = inspect_session_bytes(
            &bytes,
            DurableSessionLimits::default(),
            WorkClaimLimits::default(),
        )?;
        assert_eq!(state.sessions.len(), 1);
        let raw = opened.response_json;
        let altered = raw.replacen("fss.situation_capsule.v1", "fss.agent_control_plan.v1", 1);
        assert_ne!(raw, altered);
        // The owner has already returned. Inject transport loss at the
        // final boundary, without relaxing the real launcher's preflight.
        for (body, limit, error) in [
            (raw, 4096, ERR_BUDGET_EXHAUSTED),
            (
                altered,
                MAX_RESPONSE_ENVELOPE_BYTES,
                ERR_AGENT_TRANSPORT_DIVERGED,
            ),
        ] {
            let lost = finish_dispatch(&auth, valid.clone(), body, ExitIdentity::SUCCESS, limit);
            assert_eq!(lost.receipt.outcome, "indeterminate");
            assert_eq!(lost.receipt.error_id.as_deref(), Some(error));
            assert!(!lost.receipt.grants_effect_authority);
            let value = parse_mcp_reply(&lost.response_json)?;
            let obj = value.object().ok_or("response")?;
            validate_live_response(obj, Some(ResponseStatus::Identity(lost.exit_identity)))?;
            assert_eq!(obj.get("safeRetry").and_then(Value::text), Some("no"));
            assert_eq!(obj.get("payload"), Some(&Value::Null));
            assert!(!lost.response_json.contains("Check session custody"));
            assert_eq!(std::fs::read(&journal)?, bytes);
        }
        Ok(())
    }

    #[test]
    fn a_returned_owner_cannot_be_reclassified_as_not_started() -> Result<(), Box<dyn Error>> {
        // Use the actual post-owner path. Neither a malformed reply nor
        // the untrusted parser diagnostic belongs in the public envelope.
        let auth = DispatchAuthority::owner_standard(
            PathBuf::from("unused"),
            PrincipalId::parse("principal:fixture")?,
        );
        let mut spec = RequestEnvelopeSpec::for_operation(
            AgentOperation::Commit,
            "req:lost",
            auth.principal.clone(),
            r#"{"intent":"alert-dispatch"}"#,
        );
        spec.idempotency_key = Some("idem:reconcile".to_owned());
        spec.input_anchor = Some(LedgerAnchor::genesis("site:pinned"));
        spec.budget = BudgetVector::builder()
            .bytes(MAX_RESPONSE_ENVELOPE_BYTES as u64)
            .build()?;
        let wire = spec.to_json();
        let valid =
            parse_and_validate_request(&auth, &wire, ContentDigest::sha256(wire.as_bytes()))
                .map_err(|r| r.detail)?;
        let raw = "PRIVATE_REPLY_BYTES".to_owned();
        for (limit, error) in [
            (1, ERR_BUDGET_EXHAUSTED),
            (MAX_RESPONSE_ENVELOPE_BYTES, ERR_AGENT_TRANSPORT_DIVERGED),
        ] {
            let out = finish_dispatch(
                &auth,
                valid.clone(),
                raw.clone(),
                ExitIdentity::SUCCESS,
                limit,
            );
            assert_eq!(out.exit_identity, ExitIdentity::RUNTIME_FAILURE);
            assert_eq!(out.outbound_limit(), limit);
            assert_eq!(
                out.outbound_json().is_some(),
                limit == MAX_RESPONSE_ENVELOPE_BYTES
            );
            assert_eq!(out.receipt.outcome, ResponseOutcome::Indeterminate.as_str());
            assert_eq!(out.receipt.error_id.as_deref(), Some(error));
            assert_eq!(out.receipt.request_digest, valid.request_digest);
            assert_eq!(
                out.receipt.contract_basis_digest,
                valid.effective_basis.basis_digest()
            );
            assert!(!out.response_json.contains(&raw));
            assert!(
                !out.response_json
                    .contains("No authority, cognition, or effect")
            );
            assert!(out.response_json.contains("site:pinned"));
            let parsed = parse_mcp_reply(&out.response_json)?;
            let root = parsed.object().ok_or("response")?;
            let status = Some(ResponseStatus::Identity(out.exit_identity));
            validate_live_response(root, status)?;
            assert_eq!(
                root.get("idempotencyKey").and_then(Value::text),
                Some("idem:reconcile")
            );
            assert!(
                out.response_json
                    .contains(&ContentDigest::sha256(raw.as_bytes()).to_text())
            );
            assert!(
                validate_live_response(
                    root,
                    Some(ResponseStatus::Identity(ExitIdentity::AGENT_REFUSED))
                )
                .is_err()
            );
            for (from, to) in [
                (r#""notStarted":[]"#, r#""notStarted":["commit"]"#),
                (
                    r#""possiblyOccurred":["commit"]"#,
                    r#""possiblyOccurred":[]"#,
                ),
                (r#""safeRetry":"no""#, r#""safeRetry":"yes_after_refresh""#),
                (r#""outcome":"indeterminate""#, r#""outcome":"refused""#),
                (r#""payload":null"#, r#""payload":{}"#),
                (r#""taskState":"indeterminate""#, r#""taskState":"none""#),
                (
                    r#""resnapshotRequired":true"#,
                    r#""resnapshotRequired":false"#,
                ),
                ("trace:dispatch-withheld:", "trace:dispatch-refusal:"),
                ("native_dispatch", "commit"),
                ("site:pinned", "site:drift"),
                ("idem:reconcile", "idem:changed"),
                ("bytes:19", "bytes:18"),
            ] {
                let changed = out.response_json.replacen(from, to, 1);
                assert_ne!(changed, out.response_json, "{from}");
                let changed = parse_mcp_reply(&changed)?;
                assert!(
                    validate_live_response(changed.object().ok_or("response")?, status).is_err(),
                    "{from}"
                );
            }
        }
        Ok(())
    }
}
