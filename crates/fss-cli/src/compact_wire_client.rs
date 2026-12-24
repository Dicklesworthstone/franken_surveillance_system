#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable, clippy::disallowed_methods))]
//! Independent cold-consumer wire discriminator and pre-hydration validator (`RC-80`, `RC-T73`).
//!
//! Deliberately shares NO producer helpers with `compact_envelope.rs` or `compact_replay.rs`:
//! parses raw wire JSON directly via `fss_core::json_input::parse`, discriminates full
//! `fss.agent_response_envelope.v1` vs compact `fss.agent_response_compact_envelope.v1`,
//! rejects disguised full/compact swaps, verifies principal, contract basis, safety fields,
//! compression receipt consistency, separate view/wire/hydration cost accounting, and verifies
//! hydrated full replies against compact digests without granting any new authority.
//!
//! Semantic plane: `"support"` (read-only client wire parser; grants zero effect or rights authority).

use std::collections::BTreeMap;
use std::fmt;

use fss_core::json_input::{Value, parse};
use fss_core::{AgentView, ContentDigest};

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
    /// Preserved protected world IDs.
    pub protected_world_ids: Vec<String>,
    /// Preserved obligation IDs.
    pub obligation_ids: Vec<String>,
    /// Priced hydration offer or typed resnapshot continuation.
    pub hydration: CompactHydrationState,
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
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_u64(obj: &JsonObject, key: &'static str) -> Result<u64, CompactWireError> {
    obj.get(key)
        .and_then(Value::integer)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_usize(obj: &JsonObject, key: &'static str) -> Result<usize, CompactWireError> {
    let v = req_u64(obj, key)?;
    usize::try_from(v).map_err(|_| CompactWireError::MissingOrInvalidField(key))
}

fn req_digest(obj: &JsonObject, key: &'static str) -> Result<ContentDigest, CompactWireError> {
    let text = req_str(obj, key)?;
    ContentDigest::parse(text).map_err(|_| CompactWireError::MissingOrInvalidField(key))
}

fn req_obj<'a>(obj: &'a JsonObject, key: &'static str) -> Result<&'a JsonObject, CompactWireError> {
    obj.get(key)
        .and_then(Value::object)
        .ok_or(CompactWireError::MissingOrInvalidField(key))
}

fn req_str_array(obj: &JsonObject, key: &'static str) -> Result<Vec<String>, CompactWireError> {
    let arr = obj
        .get(key)
        .and_then(Value::array)
        .ok_or(CompactWireError::MissingOrInvalidField(key))?;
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

fn parse_hydration_offer(
    offer_obj: &JsonObject,
) -> Result<CompactHydrationState, CompactWireError> {
    let version = req_u64(offer_obj, "v")?;
    if version != 2 {
        return Err(CompactWireError::MissingOrInvalidField("v"));
    }
    if has_key(offer_obj, "status") {
        let status = req_str(offer_obj, "status")?;
        if status != "resnapshot_required" {
            return Err(CompactWireError::MissingOrInvalidField("status"));
        }
        let reason = req_str(offer_obj, "reason")?.to_owned();
        let operation = req_str(offer_obj, "operation")?.to_owned();
        return Ok(CompactHydrationState::ResnapshotRequired { reason, operation });
    }
    let _requires = req_str(offer_obj, "requires")?;
    let full_bytes = req_usize(offer_obj, "fullBytes")?;
    let estimated_tokens = req_usize(offer_obj, "estimatedTokens")?;
    let answer_digest = req_digest(offer_obj, "answer")?;
    if full_bytes == 0 || estimated_tokens == 0 {
        return Err(CompactWireError::MissingOrInvalidField("fullBytes"));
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

/// Discriminates and validates an agent wire reply BEFORE paying to hydrate (`RC-80`, `RC-T73`).
pub fn classify_and_validate_agent_reply(
    raw_json: &str,
    policy: &WireClientPolicy,
) -> Result<ParsedAgentWireReply, CompactWireError> {
    let trimmed = raw_json.trim_end_matches(['\r', '\n']);
    let parsed = parse(trimmed).map_err(|e| CompactWireError::MalformedJson(e.to_string()))?;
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
    let effective_view_id =
        req_str(obj, if is_pulse { "view" } else { "effectiveViewId" })?.to_owned();
    let view = AgentView::from_id(&effective_view_id)
        .map_err(|_| CompactWireError::MissingOrInvalidField("view"))?;
    if is_pulse && view != AgentView::Pulse {
        return Err(CompactWireError::DisguisedSchemaSwap(format!(
            "compact_pulse must use AVIEW-001, observed `{effective_view_id}`"
        )));
    }

    let principal_id = if legacy_fallback && is_pulse && !has_key(obj, "principalId") {
        String::new()
    } else {
        req_str(obj, "principalId")?.to_owned()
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
    if let Some(exp_basis) = policy.expected_basis_digest
        && contract_basis_digest != exp_basis
    {
        return Err(CompactWireError::StaleContractBasis {
            expected: exp_basis,
            observed: contract_basis_digest,
        });
    }

    let anchor_obj = req_obj(obj, "anchor")?;
    let anchor_site = req_str(anchor_obj, "site")?.to_owned();
    let anchor_epoch = req_u64(anchor_obj, "epoch")?;
    let anchor_seq = req_u64(anchor_obj, "seq")?;
    let anchor_root = req_digest(anchor_obj, "root")?;

    let payload_digest = req_digest(obj, "payloadDigest")?;
    let decision_fingerprint = req_digest(obj, "decisionFingerprint")?;
    let warnings = req_str_array(obj, "warnings")?;
    let contradictions = req_str_array(obj, "contradictions")?;

    let (
        coverage_gaps,
        protected_world_ids,
        obligation_ids,
        compression_receipt_digest,
        receipt_full_bytes,
        hydration,
    ) = if is_pulse {
        let cov_gaps = req_str_array(obj, "coverageGaps")?;
        let worlds = req_str_array(obj, "protectedWorlds")?;
        let obligations = req_str_array(obj, "obligations")?;
        let _indeterminate = req_str_array(obj, "indeterminate")?;
        let _affordances = req_str_array(obj, "affordances")?;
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
            worlds,
            obligations,
            receipt_digest,
            full_bytes,
            hyd,
        )
    } else {
        let payload_obj = req_obj(obj, "payload")?;
        let cov_gaps = req_str_array(payload_obj, "coverageGaps")?;
        let obligations = req_str_array(payload_obj, "obligations")?;
        let _indeterminate = req_str_array(payload_obj, "indeterminateEffects")?;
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
            worlds,
            obligations,
            receipt_digest,
            full_bytes,
            hyd,
        )
    };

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
            ..
        } => {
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
        protected_world_ids,
        obligation_ids,
        hydration,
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

    /// Independently verifies that a hydrated full reply matches this compact reply's pinned
    /// digest, principal, decision fingerprint, payload digest, and safety arrays.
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
            expected_basis_digest: None,
            allow_legacy_v1_compact_fallback: false,
        };
        let ParsedAgentWireReply::Full(full) =
            classify_and_validate_agent_reply(full_raw_json, &strict_policy)?
        else {
            return Err(CompactWireError::HydratedReplayMismatch(
                "hydrated response was not a strict full fss.agent_response_envelope.v1".to_owned(),
            ));
        };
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
        Ok(full)
    }
}
