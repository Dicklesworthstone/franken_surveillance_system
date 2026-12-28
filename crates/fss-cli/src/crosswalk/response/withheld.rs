#![forbid(unsafe_code)]
//! Dispatch failures after the native owner returned. These receipts
//! cannot substitute for an owner payload, replay grant or effect result.

use super::{
    AgentOperation, ContentDigest, ContractBasis, Object, Value, field, reference_contract_basis,
};
use crate::envelope_dispatch::{
    ERR_AGENT_SESSION_STALE, ERR_AGENT_TRANSPORT_DIVERGED, ERR_BUDGET_EXHAUSTED,
    MAX_RESPONSE_ENVELOPE_BYTES,
    after_dispatch::{PREFIX, RECONCILE, fingerprint, notice, potential_write},
    parse_evidence_anchor_json,
};
use fss_core::contract_basis::{hydration_contract_basis, probe_contract_basis};

const INVALID: &str = "invalid withheld-response receipt";

fn empty(root: &Object, key: &str) -> bool {
    matches!(root.get(key).and_then(Value::array), Some([]))
}

fn one(root: &Object, key: &str, s: &str) -> bool {
    matches!(root.get(key).and_then(Value::array),Some([Value::Text(name)]) if name==s)
}

pub(super) fn marked(root: &Object) -> bool {
    field(root, "traceId").is_some_and(|trace| trace.starts_with(PREFIX))
        || root
            .get("executionBoundary")
            .and_then(Value::object)
            .is_some_and(|boundary| one(boundary, "completed", "native_dispatch"))
}

fn original(op: AgentOperation, basis: &ContractBasis, digest: &str) -> Option<ContractBasis> {
    if digest == basis.basis_digest().to_text() {
        return Some(basis.clone());
    }
    let operational = fss_core::contract_basis::operations::operational_contract_basis();
    if operational.basis_digest().to_text() == digest
        && fss_core::contract_basis::operations::schemas(op).is_some()
    {
        return Some(operational);
    }
    if op == AgentOperation::Query
        && let Some(original) = super::MediaRoute::ALL
            .into_iter()
            .map(super::MediaRoute::basis)
            .find(|candidate| candidate.basis_digest().to_text() == digest)
    {
        return Some(original);
    }
    let selected = match op {
        AgentOperation::Query => hydration_contract_basis(),
        AgentOperation::Investigate => probe_contract_basis(),
        _ => return None,
    };
    (selected.basis_digest().to_text() == digest).then_some(selected)
}

fn quantity(raw: &str, prefix: &str) -> Option<usize> {
    let value = raw.strip_prefix(prefix)?.parse::<usize>().ok()?;
    (format!("{prefix}{value}") == raw).then_some(value)
}

pub(super) fn verify(
    root: &Object,
    op: AgentOperation,
    basis: &ContractBasis,
    payload: &str,
) -> Result<(), &'static str> {
    if *basis != reference_contract_basis()
        || !op
            .response_payload_schemas_for_basis(basis)
            .and_then(|list| list.first().copied())
            .is_some_and(|first| first == payload)
        || !matches!(root.get("payload"), Some(Value::Null))
        || field(root, "payloadDigest") != Some(ContentDigest::sha256(b"null").to_text().as_str())
        || !matches!(root.get("outputAnchor"), Some(Value::Null))
        || field(root, "recoveryClass") != Some("operator_action_required")
        || field(root, "safeRetry") != Some("no")
        || field(root, "epistemicState") != Some("unknown")
        || root.get("resnapshotRequired").and_then(Value::boolean) != Some(true)
        || !empty(root, "effectiveCapabilities")
        || !empty(root, "affordances")
        || !one(root, "degradation", RECONCILE)
    {
        return Err(INVALID);
    }
    let Some(
        [
            Value::Text(negotiated),
            Value::Text(request),
            Value::Text(raw),
            Value::Text(bytes),
            Value::Text(limit),
        ],
    ) = root.get("proofPointers").and_then(Value::array)
    else {
        return Err(INVALID);
    };
    let source = original(op, basis, negotiated).ok_or(INVALID)?;
    let stateful = potential_write(op, &source);
    let session = field(root, "sessionId");
    let error = field(root, "errorId").ok_or(INVALID)?;
    let observed = quantity(bytes, "bytes:").ok_or(INVALID)?;
    let ceiling = quantity(limit, "limit:").ok_or(INVALID)?;
    let key = match root.get("idempotencyKey") {
        Some(Value::Text(k))
            if fss_core::validate_id(k).is_ok()
                && k.len() <= 256
                && k.starts_with(|c: char| c.is_ascii_alphanumeric())
                && crate::protocol_taint::verify_protocol_egress_clean(k).is_ok() =>
        {
            Some(k.as_str())
        }
        Some(Value::Null) if !op.effectful() => None,
        _ => return Err(INVALID),
    };
    let boundary = root
        .get("executionBoundary")
        .and_then(Value::object)
        .ok_or(INVALID)?;
    let (outcome, task) = if stateful {
        ("indeterminate", "indeterminate")
    } else {
        ("refused", "none")
    };
    if !matches!(
        error,
        ERR_BUDGET_EXHAUSTED | ERR_AGENT_SESSION_STALE | ERR_AGENT_TRANSPORT_DIVERGED
    ) || ceiling > MAX_RESPONSE_ENVELOPE_BYTES
        || (observed > ceiling) != (error == ERR_BUDGET_EXHAUSTED)
        || ContentDigest::parse(request).is_err()
        || ContentDigest::parse(raw).is_err()
        || field(root, "traceId").and_then(|s| s.strip_prefix(PREFIX)) != Some(request)
        || field(root, "outcome") != Some(outcome)
        || field(root, "taskState") != Some(task)
        || !one(boundary, "completed", "native_dispatch")
        || !empty(boundary, "notStarted")
        || !empty(boundary, "invalidated")
        || !one(boundary, "preservedTruth", notice(session))
        || !(if stateful {
            one(boundary, "possiblyOccurred", op.name())
        } else {
            empty(boundary, "possiblyOccurred")
        })
    {
        return Err(INVALID);
    }
    let anchor = parse_evidence_anchor_json(root.get("inputAnchor").ok_or(INVALID)?, None)
        .map_err(|_| INVALID)?;
    let pointers = [negotiated, request, raw, bytes, limit].map(Clone::clone);
    let expected = fingerprint(op, error, &anchor, key, session, &pointers);
    if field(root, "decisionFingerprint") != Some(expected.to_text().as_str()) {
        return Err(INVALID);
    }
    Ok(())
}
