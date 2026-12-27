#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable, clippy::disallowed_methods))]
//! Independent cold-consumer wire discriminator and pre-hydration validator (`RC-80`, `RC-T73`).
//!
//! Deliberately shares NO producer helpers with `compact_envelope.rs` or `compact_replay.rs`:
//! parses raw wire JSON directly via `fss_core::json_input::parse_agent_response`, discriminates full
//! `fss.agent_response_envelope.v1` vs compact `fss.agent_response_compact_envelope.v1`,
//! rejects disguised full/compact swaps, verifies principal, contract basis, safety fields,
//! compression receipt consistency, separate view/wire/hydration cost accounting, and verifies
//! hydrated full replies against compact digests without granting any new authority.
//!
//! Semantic plane: `"support"` (read-only client wire parser; grants zero effect or rights authority).

use std::collections::BTreeMap;
use std::fmt;

use fss_core::json_input::{Value, parse_agent_response};
use fss_core::{AgentOperation, AgentView, ContentDigest, ContractBasis, DigestAlgorithm};

type JsonObject = BTreeMap<String, Value>;

/// Canonical full agent response envelope schema (strict 40-field closed contract).
pub const FULL_RESPONSE_SCHEMA: &str = "fss.agent_response_envelope.v1";
/// Registered additive compact wire envelope schema (`SCHEMA-AGENT-RESPONSE-COMPACT-001`, `RC-80`).
pub const COMPACT_WIRE_SCHEMA: &str = "fss.agent_response_compact_envelope.v1";

/// Required top-level keys of the strict full `fss.agent_response_envelope.v1` schema.
const FULL_ENVELOPE_CORE_REQUIRED_KEYS: &[&str] = &[
    "schema",
    "contractBasis",
    "operationId",
    "requestId",
    "responseRevision",
    "principalId",
    "sessionId",
    "missionId",
    "traceId",
    "inputAnchor",
    "outputAnchor",
    "workspaceRevision",
    "effectiveViewId",
    "effectiveCapabilities",
    "effectivePrivacyProjection",
    "outcome",
    "taskId",
    "taskState",
    "errorId",
    "payloadSchema",
    "payload",
    "payloadDigest",
    "epistemicState",
    "completeness",
    "warnings",
    "contradictions",
    "degradation",
    "budgets",
    "proofPointers",
    "affordances",
    "decisionFingerprint",
    "compressionReceiptId",
    "validUntilNs",
    "continuation",
    "idempotencyKey",
    "recoveryClass",
    "safeRetry",
    "resnapshotRequired",
    "executionBoundary",
    "createdAtNs",
];

const COMPACT_PULSE_ALLOWED_KEYS: &[&str] = &[
    "schema",
    "wireProfile",
    "op",
    "outcome",
    "principalId",
    "sessionId",
    "view",
    "contractBasisDigest",
    "anchor",
    "epistemicState",
    "completeness",
    "decisionFingerprint",
    "payloadDigest",
    "coverageStatus",
    "absenceCertified",
    "coverageGaps",
    "protectedWorlds",
    "contradictions",
    "obligations",
    "indeterminate",
    "warnings",
    "affordances",
    "compressionReceipt",
    "hydration",
];

const COMPACT_ORIENT_ALLOWED_KEYS: &[&str] = &[
    "schema",
    "wireProfile",
    "fullSchema",
    "fullResponseDigest",
    "operationId",
    "outcome",
    "principalId",
    "sessionId",
    "missionId",
    "workspaceRevision",
    "effectiveViewId",
    "contractBasisDigest",
    "contractBasis",
    "anchor",
    "epistemicState",
    "completeness",
    "warnings",
    "contradictions",
    "payloadSchema",
    "payloadDigest",
    "decisionFingerprint",
    "compressionReceipt",
    "payload",
    "hydrationHandles",
];

/// Wire-client validation policy controlling legacy compact fallback and expected bindings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WireClientPolicy {
    /// Expected principal ID (`None` skips principal pin).
    pub expected_principal: Option<String>,
    /// Expected `contractBasisDigest` (`None` skips basis pin).
    pub expected_basis_digest: Option<ContentDigest>,
    /// Explicit opt-in compatibility fallback for legacy pre-RC-80 compact bytes that carried
    /// `schema: "fss.agent_response_envelope.v1"` + `wireProfile`. Default is `false` (strict)!
    pub allow_legacy_v1_compact_fallback: bool,
}

/// Separate cost accounting for view tokens, compact wire bytes, and subsequent hydration reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireCostAccounting {
    /// Exact UTF-8 bytes of the received wire document.
    pub wire_bytes: usize,
    /// Estimated view tokens for the received wire projection (`ceil(wire_bytes / 4)`).
    pub estimated_view_tokens: usize,
    /// Quoted full-envelope bytes for subsequent hydration (`None` if resnapshot required or full).
    pub quoted_hydration_bytes: Option<usize>,
    /// Quoted full-envelope tokens for subsequent hydration (`None` if resnapshot required or full).
    pub quoted_hydration_tokens: Option<usize>,
}

/// Typed hydration continuation extracted before paying for hydration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactHydrationState {
    /// Hydratable via exact priced read quote.
    PricedOffer {
        /// Exact byte size of full canonical response.
        full_bytes: usize,
        /// Estimated tokens of full canonical response.
        estimated_tokens: usize,
        /// SHA-256 digest of exact full canonical response bytes.
        answer_digest: ContentDigest,
        /// Optional explicit view token budget.
        budget_tokens: Option<u64>,
    },
    /// Must resnapshot via `session.orient` (e.g., durable session clock admission or input bound).
    ResnapshotRequired {
        /// Typed refusal/continuation reason.
        reason: String,
        /// Recommended safe operation (`session.orient`).
        operation: String,
    },
}

/// Validated summary of a full `fss.agent_response_envelope.v1` reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullReplySummary {
    /// Operation identifier (`AOP-001`, `AOP-003`, etc.).
    pub operation_id: String,
    /// Outcome (`ok`, `partial`, `refused`, `error`, etc.).
    pub outcome: String,
    /// Bound principal identifier.
    pub principal_id: String,
    /// Effective `AgentView` ID (`AVIEW-001`, `AVIEW-002`, etc.).
    pub effective_view_id: String,
    /// Canonical SHA-256 digest of the raw full reply bytes.
    pub raw_digest: ContentDigest,
    /// Payload SHA-256 digest.
    pub payload_digest: ContentDigest,
    /// Decision fingerprint digest.
    pub decision_fingerprint: ContentDigest,
    /// Preserved warning strings.
    pub warnings: Vec<String>,
    /// Preserved contradiction strings.
    pub contradictions: Vec<String>,
    /// Separate wire/view cost accounting.
    pub cost: WireCostAccounting,
}

/// Validated summary of a compact (`compact_pulse` or `compact`) wire reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactReplySummary {
    /// Wire profile (`"compact_pulse"` or `"compact"`).
    pub wire_profile: String,
    /// Whether this reply used explicit legacy fallback (`schema == v1 + wireProfile`).
    pub legacy_schema_fallback: bool,
    /// Operation identifier (`AOP-001` or `AOP-003`).
    pub operation_id: String,
    /// Outcome (`ok`, etc.).
    pub outcome: String,
    /// Bound principal identifier.
    pub principal_id: String,
    /// Effective view ID (`AVIEW-001`, `AVIEW-002`, `AVIEW-003`).
    pub effective_view_id: String,
    /// Pinned `contractBasisDigest`.
    pub contract_basis_digest: ContentDigest,
    /// Canonical SHA-256 digest of the bound full `fss.agent_response_envelope.v1` bytes.
    pub full_response_digest: ContentDigest,
    /// Canonical SHA-256 digest of the full `fss.situation_capsule.v1` payload.
    pub payload_digest: ContentDigest,
    /// Decision fingerprint digest.
    pub decision_fingerprint: ContentDigest,
    /// Compression receipt digest.
    pub compression_receipt_digest: ContentDigest,
    /// Full envelope byte size declared inside `compressionReceipt`.
    pub receipt_full_bytes: usize,
    /// Anchor site lineage.
    pub anchor_site: String,
    /// Anchor ledger epoch.
    pub anchor_epoch: u64,
    /// Anchor commit sequence.
    pub anchor_seq: u64,
    /// Anchor state root digest.
    pub anchor_root: ContentDigest,
    /// Preserved warning strings (never silently omitted).
    pub warnings: Vec<String>,
    /// Preserved contradiction strings.
    pub contradictions: Vec<String>,
    /// Preserved coverage gap strings.
    pub coverage_gaps: Vec<String>,
    /// Observability of the declared domain, separate from a certified absence.
    pub coverage_status: String,
    /// Whether the original assessment certified its absence claims.
    pub absence_certified: bool,
    /// Preserved protected world IDs.
    pub protected_world_ids: Vec<String>,
    /// Preserved obligation IDs.
    pub obligation_ids: Vec<String>,
    /// Operations whose external outcomes still need reconciliation.
    pub indeterminate_effect_ids: Vec<String>,
    /// Priced hydration offer or typed resnapshot continuation.
    pub hydration: CompactHydrationState,
    // Retain only fields the paid answer can independently corroborate.
    context: Box<ProjectionContext>,
    /// Separate view/wire/hydration cost accounting.
    pub cost: WireCostAccounting,
}

/// Discriminated cold-consumer parse result before any hydration spend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedAgentWireReply {
    /// Strict 40-field full `fss.agent_response_envelope.v1` reply.
    Full(FullReplySummary),
    /// Registered compact pulse projection (`<= 1,536 B`).
    CompactPulse(CompactReplySummary),
    /// Registered compact open/orient projection (`<= 4,096 B`).
    CompactOrient(CompactReplySummary),
}

/// Typed fail-closed refusal from the independent cold-consumer wire client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactWireError {
    /// Input is not valid JSON or not a JSON object.
    MalformedJson(String),
    /// Missing or unrecognized `schema` identifier.
    UnknownSchema(String),
    /// Disguised full/compact swap (e.g., full schema carrying `wireProfile`, or compact schema
    /// missing/forged `wireProfile` or missing full required fields).
    DisguisedSchemaSwap(String),
    /// Required structural or safety field missing or wrong JSON type.
    MissingOrInvalidField(&'static str),
    /// Principal does not match caller's expected principal (`RC-T73` wrong-principal check).
    WrongPrincipal {
        /// Expected principal ID.
        expected: String,
        /// Observed principal ID on the wire.
        observed: String,
    },
    /// Contract basis digest does not match caller's pinned basis (`RC-T73` stale-basis check).
    StaleContractBasis {
        /// Expected basis digest.
        expected: ContentDigest,
        /// Observed basis digest.
        observed: ContentDigest,
    },
    /// Compression receipt disagrees with preserved arrays or hydration byte quote / digest!
    InconsistentCompressionReceipt(String),
    /// Hydration offer requires resnapshot rather than paying to hydrate a stale/session handle.
    ResnapshotRequired {
        /// Typed reason from continuation.
        reason: String,
        /// Safe recovery operation (`session.orient`).
        operation: String,
    },
    /// Compact wire reply exceeded its declared final UTF-8 byte budget (`RC-80`); rejected BEFORE offering hydration!
    OversizedCompactSuccess {
        /// Compact wire profile (`compact_pulse` or `compact`).
        wire_profile: String,
        /// Observed UTF-8 serialized wire byte length.
        wire_bytes: usize,
        /// Declared maximum wire bytes (`1,536` for `compact_pulse`, `4,096` for `compact`).
        max_bytes: usize,
    },
    /// Hydration byte quote exceeds caller's `max_hydration_bytes` (even 1 byte short fails!).
    HydrationOverBudget {
        /// Quoted full-envelope bytes.
        quoted_bytes: usize,
        /// Caller's maximum hydration bytes.
        max_bytes: usize,
    },
    /// Hydrated full envelope failed digest, anchor, principal, or safety-field parity check!
    HydratedReplayMismatch(String),
}

impl fmt::Display for CompactWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CompactWireError {}

fn req_str<'a>(obj: &'a JsonObject, key: &'static str) -> Result<&'a str, CompactWireError> {
    obj.get(key)
        .and_then(Value::text)
        .filter(|text| !text.is_empty())
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn bounded_id<'a>(obj: &'a JsonObject, key: &'static str) -> Result<&'a str, CompactWireError> {
    let text = req_str(obj, key)?;
    if text.chars().count() > 256 {
        return Err(CompactWireError::MissingOrInvalidField(key));
    }
    Ok(text)
}

// The readers below consume every required field. Reject extra fields as
// well, including a price and a stop in the same hydration object.
fn closed(obj: &JsonObject, key: &'static str, allowed: &[&str]) -> Result<(), CompactWireError> {
    if obj.keys().any(|field| !allowed.contains(&field.as_str())) {
        return Err(CompactWireError::MissingOrInvalidField(key));
    }
    Ok(())
}

fn rows<'a>(obj: &'a JsonObject, key: &'static str) -> Result<&'a [Value], CompactWireError> {
    obj.get(key)
        .and_then(Value::array)
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_u64(obj: &JsonObject, key: &'static str) -> Result<u64, CompactWireError> {
    obj.get(key)
        .and_then(Value::integer)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_bool(obj: &JsonObject, key: &'static str) -> Result<bool, CompactWireError> {
    obj.get(key)
        .and_then(Value::boolean)
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_usize(obj: &JsonObject, key: &'static str) -> Result<usize, CompactWireError> {
    let v = req_u64(obj, key)?;
    usize::try_from(v).map_err(|_| CompactWireError::MissingOrInvalidField(key))
}

fn req_digest(obj: &JsonObject, key: &'static str) -> Result<ContentDigest, CompactWireError> {
    let text = req_str(obj, key)?;
    ContentDigest::parse(text)
        .ok()
        .filter(|digest| digest.algorithm() == DigestAlgorithm::Sha256 && digest.to_text() == text)
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_obj<'a>(obj: &'a JsonObject, key: &'static str) -> Result<&'a JsonObject, CompactWireError> {
    obj.get(key)
        .and_then(Value::object)
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_str_array(obj: &JsonObject, key: &'static str) -> Result<Vec<String>, CompactWireError> {
    let arr = rows(obj, key)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .text()
            .ok_or(CompactWireError::MissingOrInvalidField(key))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn has_key(obj: &JsonObject, key: &str) -> bool {
    obj.contains_key(key)
}

fn full_basis_digest(obj: &JsonObject) -> Result<ContentDigest, CompactWireError> {
    let field = "contractBasis";
    let value = obj
        .get(field)
        .ok_or(CompactWireError::MissingOrInvalidField(field))?;
    ContractBasis::from_json_value(value)
        .map(|basis| basis.basis_digest())
        .map_err(|_| CompactWireError::MissingOrInvalidField(field))
}

fn parse_hydration_offer(
    offer_obj: &JsonObject,
) -> Result<CompactHydrationState, CompactWireError> {
    let version = req_u64(offer_obj, "v")?;
    if version != 2 {
        return Err(CompactWireError::MissingOrInvalidField("v"));
    }
    if has_key(offer_obj, "status") {
        closed(
            offer_obj,
            "hydration",
            &["v", "status", "reason", "operation"],
        )?;
        let status = req_str(offer_obj, "status")?;
        if status != "resnapshot_required" {
            return Err(CompactWireError::MissingOrInvalidField("status"));
        }
        let reason = req_str(offer_obj, "reason")?.to_owned();
        let operation = req_str(offer_obj, "operation")?.to_owned();
        if operation != "session.orient" {
            return Err(CompactWireError::MissingOrInvalidField("operation"));
        }
        return Ok(CompactHydrationState::ResnapshotRequired { reason, operation });
    }
    closed(
        offer_obj,
        "hydration",
        &[
            "v",
            "requires",
            "fullBytes",
            "estimatedTokens",
            "answer",
            "budgetTokens",
        ],
    )?;
    if !matches!(
        req_str(offer_obj, "requires")?,
        "--root --principal --hydrate-compact --max-hydration-bytes"
            | "--hydrate-compact --max-hydration-bytes"
    ) {
        return Err(CompactWireError::MissingOrInvalidField("requires"));
    }
    let full_bytes = req_usize(offer_obj, "fullBytes")?;
    let estimated_tokens = req_usize(offer_obj, "estimatedTokens")?;
    let answer_digest = req_digest(offer_obj, "answer")?;
    if full_bytes == 0 || full_bytes > fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES {
        return Err(CompactWireError::MissingOrInvalidField("fullBytes"));
    }
    if estimated_tokens != full_bytes.div_ceil(4) {
        return Err(CompactWireError::MissingOrInvalidField("estimatedTokens"));
    }
    let budget_tokens = match offer_obj.get("budgetTokens") {
        None => None,
        Some(v) => {
            let n = v
                .integer()
                .and_then(|i| u64::try_from(i).ok())
                .filter(|&i| i > 0)
                .ok_or(CompactWireError::MissingOrInvalidField("budgetTokens"))?;
            Some(n)
        }
    };
    Ok(CompactHydrationState::PricedOffer {
        full_bytes,
        estimated_tokens,
        answer_digest,
        budget_tokens,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProjectionContext {
    epistemic_state: String,
    completeness: String,
    stop: String,
    omitted_classes: usize,
    view: ProjectedView,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Action {
    id: String,
    operation: AgentOperation,
    robustness: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ProjectedView {
    Pulse(Vec<String>),
    Orient {
        mission: String,
        workspace: Option<u64>,
        receipt: String,
        capsule: String,
        revision: u64,
        protected: Vec<bool>,
        actions: Vec<Action>,
    },
}

fn optional_revision(obj: &JsonObject) -> Result<Option<u64>, CompactWireError> {
    match obj.get("workspaceRevision") {
        Some(Value::Null) => Ok(None),
        _ => req_u64(obj, "workspaceRevision").map(Some),
    }
}

fn actions(payload: &JsonObject) -> Result<Vec<Action>, CompactWireError> {
    let items = rows(payload, "affordances")?;
    if items.len() > 8 {
        return Err(CompactWireError::MissingOrInvalidField("affordances"));
    }
    let mut selected = Vec::with_capacity(items.len());
    for item in items {
        let row = item
            .object()
            .ok_or(CompactWireError::MissingOrInvalidField("affordances"))?;
        closed(row, "affordances", &["id", "op", "class"])?;
        let operation = AgentOperation::from_name(req_str(row, "op")?)
            .map_err(|_| CompactWireError::MissingOrInvalidField("op"))?;
        let robustness = match req_str(row, "class")? {
            "robust" => "robust_across_envelope",
            "conditional" => "conditional_on_named_worlds",
            "probe" => "information_gathering",
            "wait" => "wait_and_watch",
            "blocked" => "blocked",
            "unavailable" => "unavailable",
            _ => return Err(CompactWireError::MissingOrInvalidField("class")),
        };
        selected.push(Action {
            id: req_str(row, "id")?.into(),
            operation,
            robustness,
        });
    }
    Ok(selected)
}

fn orient_view(obj: &JsonObject, receipt: &JsonObject) -> Result<ProjectedView, CompactWireError> {
    closed(
        receipt,
        "compressionReceipt",
        &[
            "schema",
            "receiptId",
            "receiptDigest",
            "stopReason",
            "fullEnvelopeBytes",
            "omittedClasses",
            "preservedProtectedWorlds",
            "preservedContradictions",
            "preservedCoverageGaps",
            "preservedObligations",
            "preservedWarnings",
        ],
    )?;
    if req_str(receipt, "schema")? != "fss.semantic_compression_receipt.v1" {
        return Err(CompactWireError::MissingOrInvalidField(
            "compressionReceipt",
        ));
    }
    if req_str(obj, "payloadSchema")? != "fss.situation_capsule.v1" {
        return Err(CompactWireError::MissingOrInvalidField("payloadSchema"));
    }
    let payload = req_obj(obj, "payload")?;
    closed(
        payload,
        "payload",
        &[
            "capsuleId",
            "revision",
            "coverageStatus",
            "absenceClaimsCertified",
            "coverageGaps",
            "protectedWorlds",
            "salientEvents",
            "contradictions",
            "obligations",
            "indeterminateEffects",
            "affordances",
        ],
    )?;
    let mut protected = Vec::new();
    for item in rows(payload, "protectedWorlds")? {
        let world = item
            .object()
            .ok_or(CompactWireError::MissingOrInvalidField("protectedWorlds"))?;
        closed(world, "protectedWorlds", &["id", "protected"])?;
        protected.push(req_bool(world, "protected")?);
    }
    let events = rows(payload, "salientEvents")?;
    if events.len() > 6 {
        return Err(CompactWireError::MissingOrInvalidField("salientEvents"));
    }
    for item in events {
        let row = item
            .object()
            .ok_or(CompactWireError::MissingOrInvalidField("salientEvents"))?;
        let keys = ["id", "state", "handle"];
        closed(row, "salientEvents", &keys)?;
        for field in keys {
            req_str(row, field)?;
        }
    }
    let handles = req_obj(obj, "hydrationHandles")?;
    closed(
        handles,
        "hydrationHandles",
        &["fullCapsule", "contractBasis"],
    )?;
    if handles.contains_key("contractBasis") {
        let locator = req_obj(handles, "contractBasis")?;
        closed(locator, "contractBasis", &["via", "pointer"])?;
        if req_str(locator, "via")? != "fullCapsule"
            || req_str(locator, "pointer")? != "/contractBasis"
        {
            return Err(CompactWireError::MissingOrInvalidField("contractBasis"));
        }
    }
    Ok(ProjectedView::Orient {
        mission: req_str(obj, "missionId")?.into(),
        workspace: optional_revision(obj)?,
        receipt: req_str(receipt, "receiptId")?.into(),
        capsule: req_str(payload, "capsuleId")?.into(),
        revision: req_u64(payload, "revision")?,
        protected,
        actions: actions(payload)?,
    })
}

fn context(
    obj: &JsonObject,
    pulse: bool,
    refused: bool,
) -> Result<ProjectionContext, CompactWireError> {
    let receipt = req_obj(obj, "compressionReceipt")?;
    let stop = req_str(receipt, if pulse { "stop" } else { "stopReason" })?;
    let completeness = req_str(obj, "completeness")?;
    if refused != (stop == "ERR-AGENT-COMPACT-WIRE-OVER-BUDGET-001")
        || (refused && completeness != "bounded")
    {
        return Err(CompactWireError::MissingOrInvalidField("outcome"));
    }
    let view = if pulse {
        closed(
            receipt,
            "compressionReceipt",
            &[
                "digest",
                "stop",
                "fullBytes",
                "protectedWorlds",
                "contradictions",
                "coverageGaps",
                "obligations",
                "warnings",
                "omittedClasses",
            ],
        )?;
        ProjectedView::Pulse(req_str_array(obj, "affordances")?)
    } else {
        orient_view(obj, receipt)?
    };
    Ok(ProjectionContext {
        epistemic_state: req_str(obj, "epistemicState")?.into(),
        completeness: completeness.into(),
        stop: stop.into(),
        omitted_classes: req_usize(receipt, "omittedClasses")?,
        view,
    })
}

// Strip at most one transport line ending. Any other whitespace belongs
// to the native reply and must be charged and included in its digest.
pub(crate) fn native_document(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

fn native_reply(raw: &str) -> Result<(&str, Value), CompactWireError> {
    let document = native_document(raw);
    let parsed = parse_agent_response(document)
        .map_err(|e| CompactWireError::MalformedJson(e.to_string()))?;
    Ok((document, parsed))
}

/// Discriminates and validates an agent wire reply before paying to hydrate.
pub fn classify_and_validate_agent_reply(
    raw_json: &str,
    policy: &WireClientPolicy,
) -> Result<ParsedAgentWireReply, CompactWireError> {
    let (trimmed, parsed) = native_reply(raw_json)?;
    classify_parsed(trimmed, &parsed, policy)
}

pub(crate) fn classify_parsed(
    trimmed: &str,
    parsed: &Value,
    policy: &WireClientPolicy,
) -> Result<ParsedAgentWireReply, CompactWireError> {
    let obj = parsed.object().ok_or_else(|| {
        CompactWireError::MalformedJson("top-level value must be JSON object".to_owned())
    })?;

    let schema = req_str(obj, "schema")?;
    let has_wire_profile = has_key(obj, "wireProfile");

    match schema {
        FULL_RESPONSE_SCHEMA if !has_wire_profile => {
            // Strict closed 40-field full envelope validation!
            for &required_key in FULL_ENVELOPE_CORE_REQUIRED_KEYS {
                if !has_key(obj, required_key) {
                    return Err(CompactWireError::DisguisedSchemaSwap(format!(
                        "full schema `{FULL_RESPONSE_SCHEMA}` missing required field `{required_key}`"
                    )));
                }
            }
            for k in obj.keys() {
                if !FULL_ENVELOPE_CORE_REQUIRED_KEYS.contains(&k.as_str()) {
                    return Err(CompactWireError::DisguisedSchemaSwap(format!(
                        "full schema `{FULL_RESPONSE_SCHEMA}` forbids extra field `{k}`"
                    )));
                }
            }
            if !obj
                .get("effectivePrivacyProjection")
                .is_some_and(fss_core::agent_response::valid_response_privacy_projection)
            {
                return Err(CompactWireError::MissingOrInvalidField(
                    "effectivePrivacyProjection",
                ));
            }
            let principal_id = req_str(obj, "principalId")?.to_owned();
            if let Some(ref exp) = policy.expected_principal
                && &principal_id != exp
            {
                return Err(CompactWireError::WrongPrincipal {
                    expected: exp.clone(),
                    observed: principal_id,
                });
            }
            let operation_id = req_str(obj, "operationId")?.to_owned();
            if let Some(expected) = policy.expected_basis_digest {
                let observed = full_basis_digest(obj)?;
                if observed != expected {
                    return Err(CompactWireError::StaleContractBasis { expected, observed });
                }
            }
            let outcome = req_str(obj, "outcome")?.to_owned();
            let effective_view_id = req_str(obj, "effectiveViewId")?.to_owned();
            let payload_digest = req_digest(obj, "payloadDigest")?;
            let decision_fingerprint = req_digest(obj, "decisionFingerprint")?;
            let warnings = req_str_array(obj, "warnings")?;
            let contradictions = req_str_array(obj, "contradictions")?;
            let wire_bytes = trimmed.len();
            Ok(ParsedAgentWireReply::Full(FullReplySummary {
                operation_id,
                outcome,
                principal_id,
                effective_view_id,
                raw_digest: ContentDigest::sha256(trimmed.as_bytes()),
                payload_digest,
                decision_fingerprint,
                warnings,
                contradictions,
                cost: WireCostAccounting {
                    wire_bytes,
                    estimated_view_tokens: wire_bytes.div_ceil(4),
                    quoted_hydration_bytes: None,
                    quoted_hydration_tokens: None,
                },
            }))
        }
        FULL_RESPONSE_SCHEMA if has_wire_profile => {
            if !policy.allow_legacy_v1_compact_fallback {
                return Err(CompactWireError::DisguisedSchemaSwap(
                    "full schema `fss.agent_response_envelope.v1` must not carry `wireProfile`; use `fss.agent_response_compact_envelope.v1`".to_owned(),
                ));
            }
            parse_compact_reply(trimmed, obj, policy, true)
        }
        COMPACT_WIRE_SCHEMA => {
            if !has_wire_profile {
                return Err(CompactWireError::DisguisedSchemaSwap(
                    "compact schema requires explicit `wireProfile` (`compact_pulse` or `compact`)"
                        .to_owned(),
                ));
            }
            parse_compact_reply(trimmed, obj, policy, false)
        }
        other => Err(CompactWireError::UnknownSchema(other.to_owned())),
    }
}

fn parse_compact_reply(
    raw_trimmed: &str,
    obj: &JsonObject,
    policy: &WireClientPolicy,
    legacy_fallback: bool,
) -> Result<ParsedAgentWireReply, CompactWireError> {
    let wire_profile = req_str(obj, "wireProfile")?;
    let is_pulse = match wire_profile {
        "compact_pulse" => true,
        "compact" => false,
        other => {
            return Err(CompactWireError::DisguisedSchemaSwap(format!(
                "invalid wireProfile `{other}` for compact schema"
            )));
        }
    };

    // Enforce closed top-level object keys matching schemas/agent_response_compact_envelope.v1.json!
    let allowed = if is_pulse {
        COMPACT_PULSE_ALLOWED_KEYS
    } else {
        COMPACT_ORIENT_ALLOWED_KEYS
    };
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(CompactWireError::DisguisedSchemaSwap(format!(
                "compact profile `{wire_profile}` forbids extra field `{k}`"
            )));
        }
    }

    if !legacy_fallback && !is_pulse {
        let full_schema = req_str(obj, "fullSchema")?;
        if full_schema != FULL_RESPONSE_SCHEMA {
            return Err(CompactWireError::DisguisedSchemaSwap(format!(
                "compact reply fullSchema `{full_schema}` != `{FULL_RESPONSE_SCHEMA}`"
            )));
        }
    }

    let operation_id = req_str(obj, if is_pulse { "op" } else { "operationId" })?.to_owned();
    let outcome = req_str(obj, "outcome")?.to_owned();
    if !matches!(operation_id.as_str(), "AOP-003" | "AOP-001")
        || (is_pulse && operation_id != "AOP-003")
    {
        return Err(CompactWireError::MissingOrInvalidField("operationId"));
    }
    if !matches!(outcome.as_str(), "ok" | "refused") {
        return Err(CompactWireError::MissingOrInvalidField("outcome"));
    }
    let has_session = match obj.get("sessionId") {
        None if is_pulse => false,
        Some(Value::Null) if !is_pulse => false,
        _ => {
            bounded_id(obj, "sessionId")?;
            true
        }
    };
    let context = context(obj, is_pulse, outcome == "refused")?;
    let effective_view_id =
        req_str(obj, if is_pulse { "view" } else { "effectiveViewId" })?.to_owned();
    let view = AgentView::from_id(&effective_view_id)
        .map_err(|_| CompactWireError::MissingOrInvalidField("view"))?;
    // AOP-001 may open a Pulse session with the larger inline basis.
    // AOP-003 always binds Pulse to its own smaller wire ceiling.
    if operation_id == "AOP-003" && is_pulse != (view == AgentView::Pulse) {
        return Err(CompactWireError::DisguisedSchemaSwap(format!(
            "inconsistent orientation profile `{wire_profile}` and view `{effective_view_id}`"
        )));
    }

    let principal_id = if legacy_fallback && is_pulse && !has_key(obj, "principalId") {
        String::new()
    } else {
        bounded_id(obj, "principalId")?.to_owned()
    };
    if let Some(ref exp) = policy.expected_principal
        && &principal_id != exp
    {
        return Err(CompactWireError::WrongPrincipal {
            expected: exp.clone(),
            observed: principal_id,
        });
    }

    let contract_basis_digest = req_digest(obj, "contractBasisDigest")?;
    if obj.contains_key("contractBasis") && full_basis_digest(obj)? != contract_basis_digest {
        return Err(CompactWireError::MissingOrInvalidField(
            "contractBasisDigest",
        ));
    }
    if operation_id == "AOP-001" && outcome == "ok" && !obj.contains_key("contractBasis") {
        return Err(CompactWireError::MissingOrInvalidField("contractBasis"));
    }
    if let Some(exp_basis) = policy.expected_basis_digest
        && contract_basis_digest != exp_basis
    {
        return Err(CompactWireError::StaleContractBasis {
            expected: exp_basis,
            observed: contract_basis_digest,
        });
    }

    let anchor_obj = req_obj(obj, "anchor")?;
    closed(anchor_obj, "anchor", &["site", "epoch", "seq", "root"])?;
    let anchor_site = bounded_id(anchor_obj, "site")?.to_owned();
    let anchor_epoch = req_u64(anchor_obj, "epoch")?;
    let anchor_seq = req_u64(anchor_obj, "seq")?;
    let anchor_root = req_digest(anchor_obj, "root")?;

    let payload_digest = req_digest(obj, "payloadDigest")?;
    let decision_fingerprint = req_digest(obj, "decisionFingerprint")?;
    let warnings = req_str_array(obj, "warnings")?;
    let contradictions = req_str_array(obj, "contradictions")?;

    let (
        coverage_gaps,
        coverage_status,
        absence_certified,
        protected_world_ids,
        obligation_ids,
        indeterminate_effect_ids,
        compression_receipt_digest,
        receipt_full_bytes,
        hydration,
    ) = if is_pulse {
        let cov_gaps = req_str_array(obj, "coverageGaps")?;
        let worlds = req_str_array(obj, "protectedWorlds")?;
        let obligations = req_str_array(obj, "obligations")?;
        let indeterminate = req_str_array(obj, "indeterminate")?;
        let receipt_obj = req_obj(obj, "compressionReceipt")?;
        let receipt_digest = req_digest(receipt_obj, "digest")?;
        let full_bytes = req_usize(receipt_obj, "fullBytes")?;
        let rec_worlds = req_usize(receipt_obj, "protectedWorlds")?;
        let rec_contradictions = req_usize(receipt_obj, "contradictions")?;
        let rec_gaps = req_usize(receipt_obj, "coverageGaps")?;
        let rec_obligations = req_usize(receipt_obj, "obligations")?;
        let rec_warnings = if legacy_fallback && !has_key(receipt_obj, "warnings") {
            warnings.len()
        } else {
            req_usize(receipt_obj, "warnings")?
        };
        if rec_worlds != worlds.len()
            || rec_contradictions != contradictions.len()
            || rec_gaps != cov_gaps.len()
            || rec_obligations != obligations.len()
            || rec_warnings != warnings.len()
        {
            return Err(CompactWireError::InconsistentCompressionReceipt(
                "compact_pulse compressionReceipt counts disagree with wire safety arrays"
                    .to_owned(),
            ));
        }
        let hyd = parse_hydration_offer(req_obj(obj, "hydration")?)?;
        (
            cov_gaps,
            req_str(obj, "coverageStatus")?.to_owned(),
            req_bool(obj, "absenceCertified")?,
            worlds,
            obligations,
            indeterminate,
            receipt_digest,
            full_bytes,
            hyd,
        )
    } else {
        let payload_obj = req_obj(obj, "payload")?;
        let cov_gaps = req_str_array(payload_obj, "coverageGaps")?;
        let obligations = req_str_array(payload_obj, "obligations")?;
        let indeterminate = req_str_array(payload_obj, "indeterminateEffects")?;
        let payload_contradictions = req_str_array(payload_obj, "contradictions")?;
        if payload_contradictions != contradictions {
            return Err(CompactWireError::InconsistentCompressionReceipt(
                "compact top-level contradictions disagree with payload contradictions".to_owned(),
            ));
        }
        let worlds_arr = payload_obj
            .get("protectedWorlds")
            .and_then(Value::array)
            .ok_or(CompactWireError::MissingOrInvalidField("protectedWorlds"))?;
        let mut worlds = Vec::with_capacity(worlds_arr.len());
        for w in worlds_arr {
            let w_obj = w
                .object()
                .ok_or(CompactWireError::MissingOrInvalidField("protectedWorlds"))?;
            worlds.push(req_str(w_obj, "id")?.to_owned());
        }
        let receipt_obj = req_obj(obj, "compressionReceipt")?;
        let receipt_digest = req_digest(receipt_obj, "receiptDigest")?;
        let full_bytes = req_usize(receipt_obj, "fullEnvelopeBytes")?;
        let rec_worlds = req_usize(receipt_obj, "preservedProtectedWorlds")?;
        let rec_contradictions = req_usize(receipt_obj, "preservedContradictions")?;
        let rec_gaps = req_usize(receipt_obj, "preservedCoverageGaps")?;
        let rec_obligations = req_usize(receipt_obj, "preservedObligations")?;
        let rec_warnings = req_usize(receipt_obj, "preservedWarnings")?;
        if rec_worlds != worlds.len()
            || rec_contradictions != contradictions.len()
            || rec_gaps != cov_gaps.len()
            || rec_obligations != obligations.len()
            || rec_warnings != warnings.len()
        {
            return Err(CompactWireError::InconsistentCompressionReceipt(
                "compact compressionReceipt preserved counts disagree with wire safety arrays"
                    .to_owned(),
            ));
        }
        let handles_obj = req_obj(obj, "hydrationHandles")?;
        let hyd = parse_hydration_offer(req_obj(handles_obj, "fullCapsule")?)?;
        (
            cov_gaps,
            req_str(payload_obj, "coverageStatus")?.to_owned(),
            req_bool(payload_obj, "absenceClaimsCertified")?,
            worlds,
            obligations,
            indeterminate,
            receipt_digest,
            full_bytes,
            hyd,
        )
    };

    if receipt_full_bytes == 0 {
        return Err(CompactWireError::MissingOrInvalidField("fullBytes"));
    }
    if absence_certified
        && (coverage_status != "complete_for_declared_domain" || !coverage_gaps.is_empty())
    {
        return Err(CompactWireError::InconsistentCompressionReceipt(
            "absence certification requires complete coverage without gaps".into(),
        ));
    }
    let full_response_digest =
        if is_pulse || (legacy_fallback && !has_key(obj, "fullResponseDigest")) {
            match &hydration {
                CompactHydrationState::PricedOffer { answer_digest, .. } => *answer_digest,
                CompactHydrationState::ResnapshotRequired { .. } => payload_digest,
            }
        } else {
            req_digest(obj, "fullResponseDigest")?
        };

    // Cross-check hydration offer against compressionReceipt & fullResponseDigest!
    let (quoted_hydration_bytes, quoted_hydration_tokens) = match &hydration {
        CompactHydrationState::PricedOffer {
            full_bytes,
            estimated_tokens,
            answer_digest,
            budget_tokens,
        } => {
            if has_session || operation_id != "AOP-003" {
                return Err(CompactWireError::MissingOrInvalidField("hydration"));
            }
            if budget_tokens.is_some_and(|tokens| tokens > u64::from(view.maximum_tokens())) {
                return Err(CompactWireError::MissingOrInvalidField("budgetTokens"));
            }
            if *full_bytes != receipt_full_bytes {
                return Err(CompactWireError::InconsistentCompressionReceipt(format!(
                    "hydration fullBytes ({full_bytes}) != compressionReceipt fullBytes ({receipt_full_bytes})"
                )));
            }
            if !legacy_fallback && *answer_digest != full_response_digest {
                return Err(CompactWireError::InconsistentCompressionReceipt(
                    "hydration answer digest disagrees with fullResponseDigest".to_owned(),
                ));
            }
            (Some(*full_bytes), Some(*estimated_tokens))
        }
        CompactHydrationState::ResnapshotRequired { .. } => (None, None),
    };

    let wire_bytes = raw_trimmed.len();
    let max_wire_bytes = if is_pulse {
        crate::compact_envelope::COMPACT_PULSE_MAX_BYTES
    } else {
        crate::compact_envelope::COMPACT_ENVELOPE_MAX_BYTES
    };
    if wire_bytes > max_wire_bytes {
        return Err(CompactWireError::OversizedCompactSuccess {
            wire_profile: wire_profile.to_owned(),
            wire_bytes,
            max_bytes: max_wire_bytes,
        });
    }
    let summary = CompactReplySummary {
        wire_profile: wire_profile.to_owned(),
        legacy_schema_fallback: legacy_fallback,
        operation_id,
        outcome,
        principal_id,
        effective_view_id,
        contract_basis_digest,
        full_response_digest,
        payload_digest,
        decision_fingerprint,
        compression_receipt_digest,
        receipt_full_bytes,
        anchor_site,
        anchor_epoch,
        anchor_seq,
        anchor_root,
        warnings,
        contradictions,
        coverage_gaps,
        coverage_status,
        absence_certified,
        protected_world_ids,
        obligation_ids,
        indeterminate_effect_ids,
        hydration,
        context: Box::new(context),
        cost: WireCostAccounting {
            wire_bytes,
            estimated_view_tokens: wire_bytes.div_ceil(4),
            quoted_hydration_bytes,
            quoted_hydration_tokens,
        },
    };

    if is_pulse {
        Ok(ParsedAgentWireReply::CompactPulse(summary))
    } else {
        Ok(ParsedAgentWireReply::CompactOrient(summary))
    }
}

fn mismatched(field: &str) -> CompactWireError {
    CompactWireError::HydratedReplayMismatch(format!(
        "compact and full replies disagree on {field}"
    ))
}

// RC-92 adds a search high-water generation to the outer response only.
// The answer digest binds that generation and its warnings. The capsule,
// frame, receipt and possible worlds all share the underlying ledger anchor.
fn same_ledger(input: &JsonObject, anchor: &JsonObject) -> bool {
    input.len() == anchor.len()
        && input.iter().all(|(name, value)| {
            let inner = anchor.get(name);
            inner == Some(value)
                || (name == "searchGeneration"
                    && inner == Some(&Value::Null)
                    && value
                        .text()
                        .is_some_and(|token| fss_core::SearchGeneration::parse(token).is_ok()))
        })
}

fn world_ids(envelope: &JsonObject) -> Result<Vec<&str>, CompactWireError> {
    let mut worlds = Vec::new();
    for (key, id) in [
        ("materialAlternativeWorlds", "worldId"),
        ("adversarialResiduals", "residualId"),
    ] {
        let rows = envelope
            .get(key)
            .and_then(Value::array)
            .ok_or(CompactWireError::MissingOrInvalidField(key))?;
        for row in rows {
            let fields = row
                .object()
                .ok_or(CompactWireError::MissingOrInvalidField(key))?;
            worlds.push(req_str(fields, id)?);
        }
    }
    Ok(worlds)
}

// The stateless Pulse may defer historical detail for exactly one native
// sample. Reconstruct the short form from the *full* label and evidence ID.
// A general substring match would also accept a different camera or zone.
fn native_gap_matches(short: &str, full: &str) -> bool {
    let Some((label, sample)) = full.rsplit_once(" daemon sample at commit ") else {
        return false;
    };
    let Some((_, evidence)) = sample.rsplit_once(". Current activity unknown. Evidence ") else {
        return false;
    };
    let Some(digest) = evidence.strip_suffix('.') else {
        return false;
    };
    ContentDigest::parse(digest).is_ok()
        && short == format!("{label} not_observable. Current activity unknown. {digest}")
}

impl ProjectionContext {
    fn verify(
        &self,
        obj: &JsonObject,
        payload: &JsonObject,
        receipt: &JsonObject,
        worlds: &JsonObject,
        refused: bool,
    ) -> Result<(), CompactWireError> {
        if req_str(obj, "outcome")? != "ok"
            || req_str(obj, "epistemicState")? != self.epistemic_state
            || req_str(obj, "missionId")? != req_str(payload, "missionId")?
            || obj.get("sessionId") != payload.get("sessionId")
            || req_str(obj, "payloadSchema")? != req_str(payload, "schema")?
            || req_str(obj, "compressionReceiptId")? != req_str(receipt, "receiptId")?
            || req_str(receipt, "viewId")? != req_str(obj, "effectiveViewId")?
            || req_str(receipt, "schema")? != "fss.semantic_compression_receipt.v1"
        {
            return Err(mismatched("context identity"));
        }
        // A refusal has its own wire stop, bounded completeness and omission
        // accounting. It cannot be used as the full answer's recommendation.
        if !refused
            && (self.completeness != req_str(obj, "completeness")?
                || self.stop != req_str(receipt, "stopReason")?
                || self.omitted_classes != rows(receipt, "omittedClasses")?.len())
        {
            return Err(mismatched("completeness or compression stop"));
        }
        match &self.view {
            ProjectedView::Pulse(ids) if !refused => {
                // Frame.next is carried by mandatory ContextPack items.
                // The pack orders them by context identity, not display order.
                let mut next = Vec::new();
                for item in rows(req_obj(payload, "contextPack")?, "items")? {
                    let item = item.object().ok_or_else(|| mismatched("context item"))?;
                    if req_str(item, "kind")? == "next_affordance" {
                        next.push(
                            req_str(item, "itemId")?
                                .strip_prefix("context:affordance:")
                                .ok_or_else(|| mismatched("next action id"))?,
                        );
                    }
                }
                let mut offered: Vec<_> = ids.iter().map(String::as_str).collect();
                next.sort_unstable();
                offered.sort_unstable();
                if next != offered {
                    return Err(mismatched("next actions"));
                }
            }
            ProjectedView::Pulse(_) => {}
            ProjectedView::Orient {
                mission,
                workspace,
                receipt: id,
                capsule,
                revision,
                protected,
                actions,
            } => {
                if mission != req_str(payload, "missionId")?
                    || *workspace != optional_revision(obj)?
                    || id != req_str(receipt, "receiptId")?
                    || capsule != req_str(payload, "capsuleId")?
                    || *revision != req_u64(payload, "revision")?
                {
                    return Err(mismatched("mission, workspace or capsule"));
                }
                // Only the residual class independently implies protection
                // in the full wire. Never demote an adversarial residual.
                let alternatives = rows(worlds, "materialAlternativeWorlds")?.len();
                if protected.iter().skip(alternatives).any(|flag| !flag) {
                    return Err(mismatched("residual protection"));
                }
                if !refused {
                    let full = rows(payload, "affordances")?;
                    if actions.len() != full.len().min(8) {
                        return Err(mismatched("action count"));
                    }
                    for (short, row) in actions.iter().zip(full) {
                        let row = row.object().ok_or_else(|| mismatched("action"))?;
                        if short.id != req_str(row, "affordanceId")?
                            || short.operation.id() != req_str(row, "operationId")?
                            || short.robustness != req_str(row, "robustnessClass")?
                        {
                            return Err(mismatched("action, operation or robustness"));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl CompactReplySummary {
    /// Returns `true` when this compact wire reply is a bounded wire-budget refusal rather than an `"ok"` reply.
    #[must_use]
    pub fn is_wire_budget_refusal(&self) -> bool {
        self.outcome == "refused"
    }

    /// Checks whether a cold consumer can pay to hydrate this compact reply under `max_hydration_bytes`.
    /// Even 1 byte short fails closed with `HydrationOverBudget`!
    pub fn check_hydration_budget(
        &self,
        max_hydration_bytes: usize,
    ) -> Result<usize, CompactWireError> {
        match &self.hydration {
            CompactHydrationState::ResnapshotRequired { reason, operation } => {
                Err(CompactWireError::ResnapshotRequired {
                    reason: reason.clone(),
                    operation: operation.clone(),
                })
            }
            CompactHydrationState::PricedOffer { full_bytes, .. } => {
                if *full_bytes > max_hydration_bytes {
                    Err(CompactWireError::HydrationOverBudget {
                        quoted_bytes: *full_bytes,
                        max_bytes: max_hydration_bytes,
                    })
                } else {
                    Ok(*full_bytes)
                }
            }
        }
    }

    fn verify_coverage(&self, coverage: &JsonObject) -> Result<(), CompactWireError> {
        if req_str(coverage, "status")? != self.coverage_status
            || req_bool(coverage, "absenceClaimsCertified")? != self.absence_certified
        {
            return Err(mismatched("coverage status or absence certification"));
        }
        let gaps = req_str_array(coverage, "gaps")?;
        if self.coverage_gaps == gaps
            || (self.is_wire_budget_refusal() && self.coverage_gaps.is_empty())
        {
            return Ok(());
        }
        if let ([short], [full]) = (self.coverage_gaps.as_slice(), gaps.as_slice()) {
            match self.coverage_status.as_str() {
                "uncertified"
                    if short == "no_coverage_witness_retained"
                        && full == "No CoverageWitness is retained for the site." =>
                {
                    return Ok(());
                }
                "not_observable"
                    if self.wire_profile == "compact_pulse" && native_gap_matches(short, full) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(mismatched("coverage gaps"))
    }

    fn verify_capsule(&self, obj: &JsonObject) -> Result<(), CompactWireError> {
        let payload = req_obj(obj, "payload")?;
        let frame = req_obj(payload, "situationFrame")?;
        let worlds = req_obj(frame, "worldEnvelope")?;
        let receipt = req_obj(payload, "compressionReceipt")?;
        let anchor = req_obj(payload, "anchor")?;
        if req_str(payload, "schema")? != "fss.situation_capsule.v1"
            || req_str(payload, "principalId")? != req_str(obj, "principalId")?
            || req_digest(payload, "decisionFingerprint")? != self.decision_fingerprint
            || payload.get("contractBasis") != obj.get("contractBasis")
        {
            return Err(mismatched("capsule identity"));
        }
        if req_str(anchor, "deploymentId")? != self.anchor_site
            || req_u64(anchor, "observationEpoch")? != self.anchor_epoch
            || req_u64(anchor, "capsuleSequence")? != self.anchor_seq
            || req_digest(anchor, "authorityRoot")? != self.anchor_root
            || !same_ledger(req_obj(obj, "inputAnchor")?, anchor)
            || req_obj(frame, "anchor")? != anchor
            || req_obj(worlds, "anchor")? != anchor
            || req_obj(receipt, "sourceAnchor")? != anchor
        {
            return Err(mismatched("anchor"));
        }
        if req_digest(receipt, "outputDigest")? != self.compression_receipt_digest
            || req_str(receipt, "viewId")? != self.effective_view_id
            || req_str(receipt, "receiptId")? != req_str(obj, "compressionReceiptId")?
        {
            return Err(mismatched("compression receipt"));
        }
        // The projection can name a legal but different token grant while
        // retaining the digest of an authentic answer. Check the admission
        // against both the receipt and the independent response budget.
        let target = req_u64(receipt, "targetTokens")?;
        let requested = req_obj(req_obj(obj, "budgets")?, "requested")?;
        let view = AgentView::from_id(&self.effective_view_id).map_err(|_| mismatched("view"))?;
        let CompactHydrationState::PricedOffer { budget_tokens, .. } = &self.hydration else {
            return Err(mismatched("missing quote"));
        };
        let allowed = match budget_tokens {
            Some(limit) => target == *limit,
            None => {
                target == u64::from(view.target_tokens())
                    || target == u64::from(view.maximum_tokens())
            }
        };
        if !allowed || target != req_u64(requested, "tokens")? {
            return Err(mismatched("context token grant"));
        }
        // A bounded refusal may withhold an entire group. It can never
        // substitute a different group or present a partial list as complete.
        let refused = self.is_wire_budget_refusal();
        self.context
            .verify(obj, payload, receipt, worlds, refused)?;
        if !(refused && self.protected_world_ids.is_empty())
            && self.protected_world_ids != world_ids(worlds)?
        {
            return Err(mismatched("protected worlds"));
        }
        if !(refused && self.obligation_ids.is_empty() && self.indeterminate_effect_ids.is_empty())
            && (req_str_array(payload, "obligations")? != self.obligation_ids
                || req_str_array(payload, "indeterminateEffects")? != self.indeterminate_effect_ids)
        {
            return Err(mismatched("obligations or indeterminate effects"));
        }
        self.verify_coverage(req_obj(frame, "coverage")?)
    }

    /// Compare a paid answer with the received projection. A wire refusal can
    /// describe an exact full recovery without itself being decision context.
    pub fn verify_hydrated_full_reply(
        &self,
        full_raw_json: &str,
    ) -> Result<FullReplySummary, CompactWireError> {
        let strict_policy = WireClientPolicy {
            expected_principal: if self.principal_id.is_empty() {
                None
            } else {
                Some(self.principal_id.clone())
            },
            expected_basis_digest: Some(self.contract_basis_digest),
            allow_legacy_v1_compact_fallback: false,
        };
        let quoted = self.check_hydration_budget(self.receipt_full_bytes)?;
        let (trimmed, parsed) = native_reply(full_raw_json)?;
        let ParsedAgentWireReply::Full(full) = classify_parsed(trimmed, &parsed, &strict_policy)?
        else {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated response was not a strict full fss.agent_response_envelope.v1".to_owned(),
            ));
        };
        if quoted != self.receipt_full_bytes || full.cost.wire_bytes != quoted {
            return Err(mismatched("full answer price"));
        }
        if full.raw_digest != self.full_response_digest {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated full response digest disagrees with compact fullResponseDigest"
                    .to_owned(),
            ));
        }
        if full.operation_id != self.operation_id
            || full.effective_view_id != self.effective_view_id
        {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated operationId or effectiveViewId disagrees with compact reply".to_owned(),
            ));
        }
        if full.payload_digest != self.payload_digest
            || full.decision_fingerprint != self.decision_fingerprint
        {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated payloadDigest or decisionFingerprint disagrees with compact reply"
                    .to_owned(),
            ));
        }
        if full.contradictions != self.contradictions {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated contradictions disagree with compact reply".to_owned(),
            ));
        }
        for w in &full.warnings {
            if !self.warnings.contains(w) {
                return Err(CompactWireError::HydratedReplayMismatch(format!(
                    "compact reply omitted full warning `{w}`"
                )));
            }
        }
        let obj = parsed
            .object()
            .ok_or(CompactWireError::MissingOrInvalidField("payload"))?;
        self.verify_capsule(obj)?;
        Ok(full)
    }
}
