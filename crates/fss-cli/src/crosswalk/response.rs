#![forbid(unsafe_code)]
//! Check the identities on a current response before normalizing any field.
//! Historical receipts keep the interpretation of their original registry.

use std::collections::BTreeMap;

use fss_core::contract_basis::media_hydration::MediaRoute;
use fss_core::contract_basis::operations::{OperationalReply, is_operational_contract_basis};
use fss_core::contract_basis::{
    is_hydration_contract_basis, reference_contract_basis, registered_operation,
};
use fss_core::json_input::Value;
use fss_core::{AgentOperation, AgentResponseEnvelope, ContentDigest, ContractBasis};

use super::{OperationCrosswalkEntry, lookup_by_operation_id};
use crate::error::ExitIdentity;
use crate::query_cmd::hydration::{H2_PAYLOAD_SCHEMA, H3_PAYLOAD_SCHEMA, NATIVE_H2_PAYLOAD_SCHEMA};
use crate::query_cmd::ops_targets::{cameras, fusion, graph, holds_masks, intents, probes};

/// Transport evidence observed alongside the original reply. MCP tool errors
/// are independent of the exit code of the long-lived stdio process.
#[derive(Debug, Clone, Copy)]
pub enum ResponseStatus {
    /// MCP isError flag or a caller with only the success bit.
    ErrorFlag(bool),
    /// Process exit code. A missing code cannot establish a valid reply.
    Process(Option<i32>),
    /// The exact identity returned by the direct API or envelope dispatcher.
    Identity(ExitIdentity),
}

impl ResponseStatus {
    /// True when the transport reported failure.
    #[must_use]
    pub fn is_error(self) -> bool {
        match self {
            Self::ErrorFlag(flag) => flag,
            Self::Process(code) => code != Some(0),
            Self::Identity(exit) => exit != ExitIdentity::SUCCESS,
        }
    }

    fn matches(self, expected: ExitIdentity) -> bool {
        match self {
            Self::ErrorFlag(flag) => flag == (expected != ExitIdentity::SUCCESS),
            Self::Process(code) => code == Some(i32::from(expected.code)),
            Self::Identity(exit) => exit == expected,
        }
    }
}

type Object = BTreeMap<String, Value>;

mod media_hydration;
pub use media_hydration::read_historical_media_receipt;
mod withheld;

fn field<'a>(root: &'a Object, key: &str) -> Option<&'a str> {
    root.get(key).and_then(Value::text)
}

/// Historical crosswalk inventory. Active projection admission is based on
/// the negotiated operation row, never on this list of old presentations.
pub const OPERATIONAL_PAYLOADS: &[(AgentOperation, &[&str])] = &[
    (
        AgentOperation::Query,
        &[
            cameras::CAMERAS_PAYLOAD_SCHEMA,
            graph::GRAPH_PAYLOAD_SCHEMA,
            fusion::FUSION_PAYLOAD_SCHEMA,
            holds_masks::HOLDS_PAYLOAD_SCHEMA,
            holds_masks::PRIVACY_MASKS_PAYLOAD_SCHEMA,
            H2_PAYLOAD_SCHEMA,
            NATIVE_H2_PAYLOAD_SCHEMA,
            H3_PAYLOAD_SCHEMA,
        ],
    ),
    (
        AgentOperation::Investigate,
        &[
            probes::PROBE_DETECT_PAYLOAD_SCHEMA,
            probes::PROBE_CORROBORATE_PAYLOAD_SCHEMA,
        ],
    ),
    (AgentOperation::Plan, &[intents::OPS_PLAN_PAYLOAD_SCHEMA]),
    (
        AgentOperation::Commit,
        &[intents::OPS_COMMIT_PAYLOAD_SCHEMA],
    ),
];

// A universal dispatcher can refuse the request before it reaches any
// operation. This exception never admits a result from the operation itself.
fn dispatch_refusal(root: &Object, operation: AgentOperation) -> bool {
    let Some(boundary) = root.get("executionBoundary").and_then(Value::object) else {
        return false;
    };
    matches!(field(root, "outcome"), Some("refused" | "cancelled"))
        && matches!(root.get("payload"), Some(Value::Null))
        && field(root, "traceId")
            .and_then(|s| s.strip_prefix("trace:dispatch-refusal:"))
            .is_some_and(|digest| ContentDigest::parse(digest).is_ok())
        && ["completed", "possiblyOccurred"].iter().all(|key| {
            boundary
                .get(*key)
                .and_then(Value::array)
                .is_some_and(<[_]>::is_empty)
        })
        && matches!(boundary.get("notStarted").and_then(Value::array), Some([Value::Text(name)]) if name == operation.name())
}

/// Shared dispatcher errors apply only to a payload-free dispatch refusal.
pub const DISPATCH_ERRORS: &[&str] = &[
    "ERR-AGENT-PROTOCOL-001",
    "ERR-AGENT-TRANSPORT-DIVERGED-001",
    "ERR-AGENT-SESSION-STALE-001",
    "ERR-AUTH-DENIED-001",
    "ERR-BUDGET-EXHAUSTED-001",
    "ERR-IDEMPOTENCY-CONFLICT-001",
    "ERR-CLI-READ-CANCELLED-001",
];

/// Recovery guidance of the shared dispatcher, independent of retry of an
/// admitted operation.
pub const DISPATCH_RETRY: &[(&str, &str)] = &[
    ("never_unchanged", "no"),
    ("operator_action_required", "no"),
    ("refresh_and_retry", "yes_after_refresh"),
    ("rebase_required", "yes_after_refresh"),
];

fn validate_exit(
    row: &OperationCrosswalkEntry,
    status: Option<ResponseStatus>,
    outcome: &str,
    error: Option<&str>,
    payload: &str,
) -> Result<(), &'static str> {
    let expected = match (outcome, error) {
        ("ok", None) => ExitIdentity::SUCCESS,
        ("partial", Some(crate::error::ERR_DOCTOR_ATTENTION_REQUIRED)) => {
            ExitIdentity::DOCTOR_ATTENTION_REQUIRED
        }
        // A saved proposal, investigation progress or a stopped follow can
        // have useful evidence even though the requested operation refused.
        ("partial", Some(_))
            if matches!(
                (row.operation_name, payload),
                ("feedback", crate::feedback_cmd::FEEDBACK_PAYLOAD_SCHEMA)
                    | ("investigate", crate::probe_cmd::SCHEMA)
                    | ("session.follow", _)
            ) =>
        {
            ExitIdentity::AGENT_REFUSED
        }
        ("partial", Some(fss_core::ERR_OP_TIMEOUT_001)) if row.operation_name == "wait" => {
            ExitIdentity::SUCCESS
        }
        ("partial", None) => ExitIdentity::SUCCESS,
        ("refused", Some(crate::error::ERR_DOCTOR_NOT_A_DEPLOYMENT)) => {
            ExitIdentity::DOCTOR_NOT_A_DEPLOYMENT
        }
        ("refused", Some(crate::error::ERR_CLI_MALFORMED_VALUE))
            if payload.starts_with("fss.agent_ops_") =>
        {
            ExitIdentity::MALFORMED_VALUE
        }
        ("refused", Some(_)) | ("cancelled", _) => ExitIdentity::AGENT_REFUSED,
        ("indeterminate", Some(_)) if payload == intents::OPS_COMMIT_PAYLOAD_SCHEMA => {
            ExitIdentity::AGENT_REFUSED
        }
        ("indeterminate" | "error" | "panicked", Some(_)) => ExitIdentity::RUNTIME_FAILURE,
        _ => return Err("agent outcome conflicts with errorId"),
    };
    if !row.exit_identities.contains(&expected)
        || status.is_some_and(|seen| !seen.matches(expected))
    {
        return Err("transport exit disagrees with the registered outcome");
    }
    Ok(())
}

/// Resolve a current response to a full registered basis and operation.
/// This validates the fields used for recovery and transcript evidence. It
/// grants no authority and does not reinterpret stored historical receipts.
pub fn validate_live_response(
    root: &BTreeMap<String, Value>,
    status: Option<ResponseStatus>,
) -> Result<ContractBasis, &'static str> {
    if field(root, "schema") != Some(AgentResponseEnvelope::SCHEMA) {
        return Err("unexpected agent response schema");
    }
    let row = field(root, "operationId")
        .and_then(lookup_by_operation_id)
        .ok_or("unknown response operationId")?;
    let basis =
        ContractBasis::from_json_value(root.get("contractBasis").ok_or("missing contractBasis")?)
            .map_err(|_| "malformed response contractBasis")?;
    let operation = registered_operation(&basis, row.operation_name)
        .map_err(|_| "response operation is not registered under contractBasis")?;
    if row.operation_id != operation.id() {
        return Err("operation crosswalk conflicts with contractBasis");
    }
    let payload = field(root, "payloadSchema").ok_or("missing payloadSchema")?;
    let operational = is_operational_contract_basis(&basis);
    let media = MediaRoute::for_basis(&basis);
    if !operation
        .response_payload_schemas_for_basis(&basis)
        .is_some_and(|allow| allow.contains(&payload))
    {
        return Err("response payloadSchema is not registered for this operation and basis");
    }
    let outcome = field(root, "outcome").ok_or("missing outcome")?;
    let recovery = field(root, "recoveryClass").ok_or("missing recoveryClass")?;
    let retry = field(root, "safeRetry").ok_or("missing safeRetry")?;
    let error = match root.get("errorId") {
        Some(Value::Null) => None,
        Some(Value::Text(error)) => Some(error.as_str()),
        _ => return Err("missing or malformed response errorId"),
    };
    if withheld::marked(root) {
        withheld::verify(root, operation, &basis, payload)?;
        validate_exit(row, status, outcome, error, payload)?;
        return Ok(basis);
    }
    let dispatch = dispatch_refusal(root, operation);
    if !dispatch
        && field(root, "traceId").is_some_and(|trace| trace.starts_with("trace:dispatch-refusal:"))
    {
        return Err("invalid dispatch refusal boundary");
    }
    if let Some(id) = error
        && !row.error_identities.contains(&id)
        && !(dispatch && DISPATCH_ERRORS.contains(&id))
    {
        return Err("errorId is not active on this operation");
    }
    let allowed = operation
        .response_recovery_classes_for_basis(&basis)
        .is_some_and(|mut classes| classes.any(|class| class.as_str() == recovery));
    if dispatch {
        if !DISPATCH_RETRY.contains(&(recovery, retry))
            || operational
            || media.is_some()
            || error.is_none()
        {
            return Err("invalid dispatch refusal");
        }
    } else if !allowed {
        return Err("recoveryClass is not registered for this operation and basis");
    }
    if !matches!(
        retry,
        "yes_same_request" | "yes_after_refresh" | "yes_after_reconcile" | "no" | "not_applicable"
    ) || (operation == AgentOperation::Query
        && is_hydration_contract_basis(&basis)
        && retry != "no")
        || (recovery == "operator_action_required" && retry == "yes_same_request")
    {
        return Err("unsafe or unregistered safeRetry");
    }
    if error == Some(fss_core::ERR_OP_RECEIPT_UNAVAILABLE_001)
        && (outcome != "refused"
            || recovery != "operator_action_required"
            || retry != "no"
            || !matches!(root.get("payload"), Some(Value::Null)))
    {
        return Err("unavailable receipt cannot authorize a retry or assert an effect");
    }
    if operation == AgentOperation::Wait && !dispatch {
        validate_wait(root, outcome, error, recovery, retry)?;
    }
    if operational || media.is_some() {
        validate_operational(root, operation, error, media)?;
    }
    validate_exit(row, status, outcome, error, payload)?;
    Ok(basis)
}

fn validate_operational(
    root: &Object,
    operation: AgentOperation,
    error: Option<&str>,
    media: Option<MediaRoute>,
) -> Result<(), &'static str> {
    let malformed = "incomplete operational response";
    let grants = root
        .get("effectiveCapabilities")
        .and_then(Value::array)
        .filter(|g| g.len() <= 2)
        .ok_or(malformed)?
        .iter()
        .map(Value::text)
        .collect::<Option<Vec<_>>>()
        .ok_or(malformed)?;
    let proof = root
        .get("proofPointers")
        .and_then(Value::array)
        .filter(|g| g.len() <= 4096)
        .ok_or(malformed)?
        .iter()
        .map(Value::text)
        .collect::<Option<Vec<_>>>()
        .ok_or(malformed)?;
    let input = root
        .get("inputAnchor")
        .and_then(Value::object)
        .ok_or(malformed)?;
    let payload = root.get("payload").ok_or(malformed)?;
    let canonical = crate::json_output::render_canonical_json_value(payload);
    let answer = OperationalReply {
        payload_bytes: canonical.len(),
        budgets: root.get("budgets").ok_or(malformed)?,
        proof: &proof,
        authority_root: field(input, "authorityRoot").ok_or(malformed)?,
        lineage: field(input, "deploymentId").ok_or(malformed)?,
        operation,
        error,
        grants: &grants,
        outcome: field(root, "outcome").ok_or(malformed)?,
        schema: field(root, "payloadSchema").ok_or(malformed)?,
        recovery: field(root, "recoveryClass").ok_or(malformed)?,
        retry: field(root, "safeRetry").ok_or(malformed)?,
        payload,
        privacy: root.get("effectivePrivacyProjection").ok_or(malformed)?,
        key: match root.get("idempotencyKey") {
            Some(Value::Null) => None,
            Some(Value::Text(key)) => Some(key),
            _ => return Err(malformed),
        },
    };
    if canonical.len() > media.map_or(256 * 1024, MediaRoute::max_bytes)
        || ContentDigest::sha256(canonical.as_bytes()).to_text()
            != field(root, "payloadDigest").ok_or(malformed)?
    {
        return Err("operational payload digest or size mismatch");
    }
    if let Some(route) = media {
        return media_hydration::validate(root, route, &answer)
            .ok_or("invalid media receipt, projection or cost");
    }
    if !answer.valid() {
        return Err("operational payload, recovery or scope mismatch");
    }
    Ok(())
}

fn validate_wait(
    root: &Object,
    outcome: &str,
    error: Option<&str>,
    recovery: &str,
    retry: &str,
) -> Result<(), &'static str> {
    let timeout = error == Some(fss_core::ERR_OP_TIMEOUT_001);
    if timeout != (outcome == "partial") {
        return Err("wait timeout must describe a partial observation");
    }
    if matches!(outcome, "ok" | "partial" | "cancelled")
        && (recovery != "safe_read_retry"
            || retry != "yes_same_request"
            || root.get("payload").and_then(Value::object).is_none())
    {
        return Err("wait observation requires a visible receipt and read-only retry");
    }
    Ok(())
}
