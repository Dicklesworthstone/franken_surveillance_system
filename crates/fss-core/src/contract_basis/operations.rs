#![forbid(unsafe_code)]
//! Explicit response contracts for operational reads, probes and keyed intents.
//! The session and the underlying receipts keep their original reference basis.
//! Only a matching selector can request this outer projection. It adds no grants.

use super::{ContractBasis, parse_reference_digest, reference_contract_basis};
use crate::agent_operation::{
    AgentOperation, OperationRetryClass as Retry, ResponseSchemaList, RetryClassList,
};
use crate::json_input::{self, Value};
use std::collections::BTreeMap;

pub(super) mod shape;
#[cfg(test)]
mod tests;

/// Exact bytes that select the operation rows, recovery policy and grant requirements.
pub const REGISTRY: &str =
    include_str!("../../../../architecture/agent_operational_profile.v1.json");
/// Generation of the row encodings in this projection.
pub const GENERATION: &str = "gen:fss1:operational-operations-v1";
/// Canonical domain, reference operation digest and exact registry file digest.
pub const OPERATION_DIGEST: &str =
    "sha256:06281c918417cc246bc2a7ce3a21e697f358454936d1b8a6d3b56a37cddac0ec";
/// Canonical catalog domain, reference schema digest and ordered path/digest pairs.
pub const SCHEMA_DIGEST: &str =
    "sha256:0abf35a337e89fb11d93187de5289af7b08ff403e36490aee32fde3f75ab5cc4";
impl AgentOperation {
    /// Selector arguments carried by an operational request, before compilation.
    pub const OPERATIONAL_REQUEST_SCHEMA: &'static str = "fss.agent_operational_request.v1";
}
/// The operational input document, distinct from the corresponding public plan.
pub const REQUEST_SCHEMA: &str = AgentOperation::OPERATIONAL_REQUEST_SCHEMA;

/// Check the branch identified by operationId. Owner-specific checks, such
/// as approval matching and all interval comparisons, still apply afterwards.
#[must_use]
pub fn valid_request(op: AgentOperation, value: &Value) -> bool {
    let Some(args) = value.object() else {
        return false;
    };
    selected_schema(op, args).is_some() && shape::valid_request(op.id(), value)
}

/// This profile does not reinterpret reference, probe or charged hydration histories.
#[must_use]
pub fn operational_contract_basis() -> ContractBasis {
    let mut basis = reference_contract_basis();
    basis.operation_registry_digest = parse_reference_digest(OPERATION_DIGEST);
    basis.schema_catalog_digest = parse_reference_digest(SCHEMA_DIGEST);
    basis
}

/// Mixed generations and changes to any other contract coordinate are not supported.
#[must_use]
pub fn is_operational_contract_basis(basis: &ContractBasis) -> bool {
    basis.operation_registry_digest == parse_reference_digest(OPERATION_DIGEST)
        && *basis == operational_contract_basis()
}

impl OperationalReply<'_> {
    /// Schema document that supplies the definitions for all nine projections.
    pub const SCHEMA: &'static str = "fss.agent_operational_payload.v1";
    /// Exact registered payload names. The same query operation has separate
    /// metadata and media profiles. Neither is selected through this table.
    pub const PAYLOADS: &'static [(AgentOperation, ResponseSchemaList)] = &[
        (
            AgentOperation::Query,
            &[
                "fss.agent_ops_cameras.v1",
                "fss.agent_ops_graph.v1",
                "fss.agent_ops_fusion.v1",
                "fss.agent_ops_holds.v1",
                "fss.agent_ops_privacy_masks.v1",
            ],
        ),
        (
            AgentOperation::Investigate,
            &[
                "fss.agent_ops_probe_detect.v1",
                "fss.agent_ops_probe_corroborate.v1",
            ],
        ),
        (AgentOperation::Plan, &["fss.agent_ops_intent_plan.v1"]),
        (AgentOperation::Commit, &["fss.agent_ops_intent_commit.v1"]),
    ];
}
/// Immutable projection rows shared with the crosswalk.
pub const PAYLOADS: &[(AgentOperation, ResponseSchemaList)] = OperationalReply::PAYLOADS;

/// Resolve a row only when this profile actually defines the operation.
#[must_use]
pub fn schemas(op: AgentOperation) -> Option<ResponseSchemaList> {
    PAYLOADS
        .iter()
        .find_map(|&(key, list)| (key == op).then_some(list))
}

pub(crate) fn retries(op: AgentOperation) -> Option<RetryClassList> {
    match op {
        AgentOperation::Query | AgentOperation::Investigate => Some(&[
            Retry::SafeReadRetry,
            Retry::RefreshAndRetry,
            Retry::RebaseRequired,
            Retry::Backoff,
            Retry::OperatorActionRequired,
            Retry::NeverUnchanged,
        ]),
        AgentOperation::Plan => Some(&[
            Retry::RefreshAndRetry,
            Retry::RebaseRequired,
            Retry::Backoff,
            Retry::OperatorActionRequired,
            Retry::NeverUnchanged,
        ]),
        AgentOperation::Commit => Some(&[
            Retry::NeverUnchanged,
            Retry::Backoff,
            Retry::ReconciliationRequired,
            Retry::OperatorActionRequired,
            Retry::RefreshAndRetry,
            Retry::RebaseRequired,
        ]),
        _ => None,
    }
}

pub(crate) fn row(op: AgentOperation) -> Option<&'static str> {
    Some(match op {
        AgentOperation::Query => {
            "AOP-005|query|read_compile|fss-query-plan|AVIEW-003|fss.agent_operational_request.v1|fss.agent_ops_cameras.v1;fss.agent_ops_graph.v1;fss.agent_ops_fusion.v1;fss.agent_ops_holds.v1;fss.agent_ops_privacy_masks.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|0|QL-AGENT-001|CAP-AGENT-QUERY-001|safe_read_retry;refresh_and_retry;rebase_required;backoff;operator_action_required;never_unchanged"
        }
        AgentOperation::Investigate => {
            "AOP-006|investigate|read_compute|fss-investigation|AVIEW-003|fss.agent_operational_request.v1|fss.agent_ops_probe_detect.v1;fss.agent_ops_probe_corroborate.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|0|QL-AGENT-001|CAP-AGENT-INVESTIGATE-001|safe_read_retry;refresh_and_retry;rebase_required;backoff;operator_action_required;never_unchanged"
        }
        AgentOperation::Plan => {
            "AOP-007|plan|plan_prepare|fss-agent-plan|AVIEW-007|fss.agent_operational_request.v1|fss.agent_ops_intent_plan.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|1|QL-AGENT-001|CAP-AGENT-PLAN-PREPARE-001|refresh_and_retry;rebase_required;backoff;operator_action_required;never_unchanged"
        }
        AgentOperation::Commit => {
            "AOP-008|commit|effect_commit|fss-effect|AVIEW-005|fss.agent_operational_request.v1|fss.agent_ops_intent_commit.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|1|1|QL-AGENT-001|CAP-AGENT-PLAN-COMMIT-001|never_unchanged;backoff;reconciliation_required;operator_action_required;refresh_and_retry;rebase_required"
        }
        _ => return None,
    })
}

type Object = BTreeMap<String, Value>;

fn text<'a>(obj: &'a Object, key: &str) -> Option<&'a str> {
    obj.get(key)?.text()
}

fn operation_row(registry: &Value, op: AgentOperation) -> Option<&Object> {
    registry
        .object()?
        .get("operations")?
        .array()?
        .iter()
        .filter_map(Value::object)
        .find(|entry| text(entry, "id") == Some(op.id()))
}

/// Select only an explicitly named target. Neither a fallback query nor an
/// ordinary case transition can opt into the operational profile by basis alone.
#[must_use]
pub fn selected_schema(
    op: AgentOperation,
    request: &BTreeMap<String, Value>,
) -> Option<&'static str> {
    let allowed = schemas(op)?;
    let registry = json_input::parse(REGISTRY).ok()?;
    let operation = operation_row(&registry, op)?;
    let selector = text(request, text(operation, "selector")?)?;
    let target = operation
        .get("targets")?
        .object()?
        .get(selector)?
        .object()?;
    let name = text(target, "payload")?;
    allowed.iter().copied().find(|&schema| schema == name)
}

/// Grants that the client must request. This list never replaces the
/// launcher's authority ceiling or live session admission by the owner.
#[must_use]
pub fn requested_grants(
    op: AgentOperation,
    request: &BTreeMap<String, Value>,
) -> Option<Vec<String>> {
    let _ = schemas(op)?;
    let registry = json_input::parse(REGISTRY).ok()?;
    let row = operation_row(&registry, op)?;
    let selector = text(request, text(row, "selector")?)?;
    let entry = row.get("targets")?.object()?.get(selector)?.object()?;
    row.get("requiredCapabilities")?
        .array()?
        .iter()
        .chain(entry.get("additional")?.array()?)
        .map(|grant| grant.text().map(str::to_owned))
        .collect()
}

/// Evidence from the original response, before any transport comparison.
/// No request authority is derived from the returned fields.
pub struct OperationalReply<'a> {
    /// Selected operation.
    pub operation: AgentOperation,
    /// Operation-specific response type.
    pub schema: &'a str,
    /// Serialized operation outcome.
    pub outcome: &'a str,
    /// Exact identifier on a refusal or indeterminate outcome.
    pub error: Option<&'a str>,
    /// Registered recovery instruction.
    pub recovery: &'a str,
    /// Permission to replay the exact operation.
    pub retry: &'a str,
    /// Parsed inner result. A payload-free refusal carries JSON null.
    pub payload: &'a Value,
    /// Effective capabilities, without unrequested grants.
    pub grants: &'a [&'a str],
    /// Parsed effective privacy projection.
    pub privacy: &'a Value,
    /// Idempotency key echoed for accepted or uncertain operational intents.
    pub key: Option<&'a str>,
    /// Number of canonical payload bytes before transport-specific wrapping.
    pub payload_bytes: usize,
    /// Original requested, consumed and remaining projection budgets.
    pub budgets: &'a Value,
    /// Evidence identities disclosed by this response.
    pub proof: &'a [&'a str],
    /// Input anchor's authority root, checked against read evidence.
    pub authority_root: &'a str,
    /// Deployment bound to that anchor.
    pub lineage: &'a str,
}

fn same_list(field: Option<&Value>, expected: &[&str]) -> bool {
    field.and_then(Value::array).is_some_and(|values| {
        values
            .iter()
            .map(Value::text)
            .eq(expected.iter().copied().map(Some))
    })
}

impl OperationalReply<'_> {
    /// Validate profile membership, outcome-specific recovery, nested payload,
    /// disclosure scope and exact capability set. No access to a deployment.
    #[must_use]
    pub fn valid(&self) -> bool {
        let Ok(registry) = json_input::parse(REGISTRY) else {
            return false;
        };
        self.check(&registry) == Some(true)
    }

    fn check(&self, registry: &Value) -> Option<bool> {
        let op = self.operation;
        if !self.support()?
            || !schemas(op)?.contains(&self.schema)
            || !retries(op)?
                .iter()
                .any(|item| item.as_str() == self.recovery)
            || !crate::agent_response::valid_response_privacy_projection(self.privacy)
        {
            return Some(false);
        }
        let table = registry.object()?;
        let row = operation_row(registry, op)?;
        let privacy = self.privacy.object()?;
        let allowed = privacy.get("allowedDomains");
        let redacted = privacy.get("redactedDomains");
        let pair = [self.recovery, self.retry];
        if self.outcome != "ok" {
            let error = self.error?;
            if error.is_empty()
                || !self.grants.is_empty()
                || !same_list(allowed, &[])
                || !same_list(redacted, &["all-requested-operational-data"])
            {
                return Some(false);
            }
            return match self.outcome {
                "refused" => {
                    let rules = table.get("refusal")?.object()?;
                    let options = rules.get(self.recovery)?.array()?;
                    Some(
                        matches!(self.payload, Value::Null)
                            && self.key.is_none()
                            && error != "ERR-EFFECT-INDETERMINATE-001"
                            && options.iter().any(|s| s.text() == Some(self.retry)),
                    )
                }
                "indeterminate" => {
                    let rule = table.get("indeterminate")?.object()?;
                    let body = self.payload.object()?;
                    Some(
                        op.id() == text(rule, "operation")?
                            && error == "ERR-EFFECT-INDETERMINATE-001"
                            && same_list(rule.get("recovery"), &pair)
                            && text(body, "intent")? == text(rule, "intent")?
                            && text(body, "status")? == "indeterminate"
                            && text(body, "idempotencyKey")? == self.key?
                            && shape::valid(self.schema, self.payload),
                    )
                }
                _ => None,
            };
        }
        if self.error.is_some() || !same_list(row.get("success"), &pair) {
            return Some(false);
        }
        let body = self.payload.object()?;
        let entries = row.get("targets")?.object()?;
        let selected = if matches!(op, AgentOperation::Plan | AgentOperation::Commit) {
            if text(body, "status")? == "indeterminate"
                || text(body, "idempotencyKey")? != self.key?
            {
                return Some(false);
            }
            entries.get(text(body, "intent")?)?.object()?
        } else {
            if self.key.is_some() {
                return Some(false);
            }
            entries
                .values()
                .filter_map(Value::object)
                .find(|entry| text(entry, "payload") == Some(self.schema))?
        };
        let required = row
            .get("requiredCapabilities")?
            .array()?
            .iter()
            .chain(selected.get("additional")?.array()?)
            .map(Value::text);
        if text(selected, "payload")? != self.schema
            || !required.eq(self.grants.iter().copied().map(Some))
            || allowed != selected.get("allowed")
            || redacted != selected.get("redacted")
            || !shape::valid(self.schema, self.payload)
        {
            return Some(false);
        }
        Some(consistent(body))
    }
}

impl OperationalReply<'_> {
    // This profile reports the cost of the response projection. It does not
    // claim to price upstream capture, inference or a policy change.
    fn support(&self) -> Option<bool> {
        if self.payload_bytes > 256 * 1024 || self.proof.len() > 4096 || !self.projected_cost()? {
            return Some(false);
        }
        if self.outcome != "ok" {
            return Some(self.proof.is_empty());
        }
        let body = self.payload.object()?;
        if self.proof.is_empty()
            || self
                .proof
                .iter()
                .any(|raw| crate::ContentDigest::parse(raw).is_err() || !raw.starts_with("sha256:"))
            || text(body, "siteLineage").is_some_and(|lineage| lineage != self.lineage)
        {
            return Some(false);
        }
        if matches!(
            self.operation,
            AgentOperation::Plan | AgentOperation::Commit
        ) {
            return Some(
                self.proof.contains(&text(body, "approvalDigest")?)
                    && self.proof.contains(&text(body, "idempotencyKey")?),
            );
        }
        if self.proof.first().copied() != Some(self.authority_root) {
            return Some(false);
        }
        for key in [
            "witnessDigest",
            "importId",
            "residentDigest",
            "proposalDigest",
            "topologyDigest",
        ] {
            if let Some(value) = text(body, key)
                && !self.proof.contains(&value)
            {
                return Some(false);
            }
        }
        if let Some(rows) = body.get("masks").and_then(Value::array) {
            let mut proof = self.proof.iter().copied().skip(1);
            for row in rows {
                let binding = row.object()?.get("mask")?.object()?;
                if let Some(digest) = text(binding, "policy_digest")
                    && proof.next() != Some(digest)
                {
                    return Some(false);
                }
            }
            if proof.next().is_some() {
                return Some(false);
            }
        }
        Some(true)
    }

    fn projected_cost(&self) -> Option<bool> {
        let usage = self.budgets.object()?;
        let (limit, bytes, tokens, wanted) = if self.outcome == "ok" {
            let bytes = self.payload_bytes as i128;
            let tokens = (bytes + 3) / 4;
            (262_144, bytes, tokens, tokens.max(1024))
        } else {
            (0, 0, 0, 0)
        };
        const ZERO: &[&str] = &[
            "latencyMs",
            "modelCalls",
            "cpuMillis",
            "acceleratorMillis",
            "energyMilliJoules",
            "networkBytes",
            "storageOperations",
            "privacyExposure",
            "operatorAttentionSeconds",
        ];
        for (kind, expected_bytes, expected_tokens) in [
            ("requested", limit, wanted),
            ("consumed", bytes, tokens),
            ("remaining", limit - bytes, wanted - tokens),
        ] {
            let vector = usage.get(kind)?.object()?;
            if vector.len() != ZERO.len() + 2
                // The public envelope uses integer counters throughout. Only
                // specific operation inputs permit equivalent decimal strings.
                || vector.values().any(|v| !matches!(v, Value::Number(_)))
                || vector.get("bytes")?.integer()? != expected_bytes
                || vector.get("tokens")?.integer()? != expected_tokens
                || ZERO
                    .iter()
                    .any(|name| vector.get(*name).and_then(Value::integer) != Some(0))
            {
                return Some(false);
            }
        }
        Some(usage.len() == 3)
    }
}

fn consistent(body: &Object) -> bool {
    for (count, key) in [
        ("sensorCount", "masks"),
        ("totalHoldCount", "holds"),
        ("retentionPolicyCount", "retentionPolicies"),
        ("framesEvaluated", "proposals"),
        ("decisionCount", "decisions"),
    ] {
        if let Some(items) = body.get(key).and_then(Value::array)
            && body.get(count).and_then(Value::integer) != Some(items.len() as i128)
        {
            return false;
        }
    }
    if let Some(rows) = body.get("holds").and_then(Value::array) {
        let active = rows
            .iter()
            .filter_map(Value::object)
            .filter(|hold| hold.get("active") == Some(&Value::Bool(true)))
            .count();
        if body.get("activeHoldCount").and_then(Value::integer) != Some(active as i128) {
            return false;
        }
    }
    if let Some(rows) = body.get("masks").and_then(Value::array) {
        let mut seen = std::collections::BTreeSet::new();
        for row in rows.iter().filter_map(Value::object) {
            if !seen.insert(text(row, "sensorId")) {
                return false;
            }
            if let Some(impact) = row.get("coverageImpact").and_then(Value::object)
                && let Some(frame) = impact.get("framePixels").and_then(Value::integer)
            {
                let total = impact
                    .get("maskedPixels")
                    .and_then(Value::integer)
                    .zip(impact.get("outsideMaskPixels").and_then(Value::integer))
                    .and_then(|(a, b)| a.checked_add(b));
                let pixels = row
                    .get("mask")
                    .and_then(Value::object)
                    .and_then(|mask| mask.get("stream_resolution"))
                    .and_then(Value::array)
                    .and_then(|size| match size {
                        [w, h] => w.integer()?.checked_mul(h.integer()?),
                        _ => None,
                    });
                if total != Some(frame) || pixels != Some(frame) {
                    return false;
                }
            }
        }
    }
    if let Some(witness) = body.get("witness").and_then(Value::object)
        && (text(body, "algorithmId") != text(witness, "algorithmId")
            || text(body, "projectionId") != text(witness, "projectionId"))
    {
        return false;
    }
    true
}
