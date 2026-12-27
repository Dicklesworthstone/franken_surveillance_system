#![forbid(unsafe_code)]
//! `fss session open` (AOP-001 `session.open`), `fss session handoff` (AOP-012 `handoff`), and
//! `fss session resume` (AOP-002 `session.resume`): durable, mission-scoped agent sessions over a
//! deployment root, answered as the registered `AgentResponseEnvelope`.
//!
//! [`fss_reference::deployment_session`] owns every durable effect of these commands, and every
//! one of them is agent-plane state under `<root>/agent/`: the session journal (sessions and
//! immutable workspace revisions) and root-last mission and handoff publications. The authority
//! ledger, the effect journal, and the deployment spool are only read. This module decodes
//! arguments and renders the typed values under their registered schemas: `session open` and
//! `session resume` answer `fss.situation_capsule.v1` (the registered response payload of AOP-001
//! and AOP-002), and `session handoff` answers `fss.agent_handoff_capsule.v1` (AOP-012). The
//! handoff publication also carries the handed-off session as `fss.agent_session.v1` and its
//! workspace revision as `fss.agent_session_capsule.v1`, so another agent can hydrate them from
//! the handoff alone. Affordances are listed, never executed.

use std::path::{Path, PathBuf};

use fss_core::{
    AgentView, BudgetVector, CanonicalEncode, Completeness, ContentDigest, HandoffId,
    KnowledgeState, LedgerAnchor, PrincipalId, ResponseOutcome, ResponseSafeRetry, SessionId,
};
use fss_reference::agent_orient::{OrientError, OrientLimits, read_deployment};
use fss_reference::agent_session::checkpoint::journal::coordination::investigations::InvestigationError;
use fss_reference::deployment_session::{
    DeploymentSessionError, HandoffRecord, HandoffRequest, MAX_MISSION_BYTES, MAX_NOTE_BYTES,
    MAX_OBJECTIVE_BYTES, MAX_SESSION_TOKEN_BUDGET, OpenSessionRequest, OpenedSession,
    PreparedHandoff, PublishedHandoff, ResumeRequest, ResumedSession, open_session,
    prepare_handoff, resume_session, split_assumption,
};

use crate::agent_json;
use crate::error::{CliError, ExitIdentity};
use crate::follow_cmd::meaningful_delta_json;
use crate::orient_cmd::{
    CapsuleOverrides, ERR_AGENT_CONTEXT_INCOMPLETE, ORIENT_VIEWS, RenderError, ResponseParts,
    build_response, collect_options, contexts, internal_failure, principal, read_refusal, rendered,
    required_root, situation_capsule_payload, take,
};
use crate::token::ArgToken;

/// Registered error identity: the session is unknown, closed, expired, or another principal's.
pub const ERR_AGENT_SESSION_NOT_FOUND: &str = "ERR-AGENT-SESSION-NOT-FOUND-001";
/// Registered error identity: the session or workspace basis no longer admits the request.
pub const ERR_AGENT_SESSION_STALE: &str = "ERR-AGENT-SESSION-STALE-001";
/// Registered error identity: no handoff with that identity is published in the deployment.
pub const ERR_AGENT_HANDOFF_NOT_FOUND: &str = "ERR-AGENT-HANDOFF-NOT-FOUND-001";
/// Registered error identity: the handoff is tampered, incomplete, expired, unauthorized, or
/// foreign.
pub const ERR_AGENT_HANDOFF_INVALID: &str = "ERR-AGENT-HANDOFF-INVALID-001";
/// Another command held the session store or initialized it during this request.
pub const ERR_AGENT_SESSION_STORE_LOCKED: &str = "ERR-AGENT-SESSION-STORE-LOCKED-001";
/// Registered error identity: the agent-session store failed verification.
pub const ERR_AGENT_SESSION_STORE_INVALID: &str = "ERR-AGENT-SESSION-STORE-INVALID-001";
/// Historical reader constant. Active producers must select a current disposition.
pub const ERR_OP_PRECONDITION_FAILED: &str = fss_core::ERR_OP_PRECONDITION_FAILED_001;
/// The request is invalid or its subject does not admit this transition.
pub const ERR_OP_REQUEST_REFUSED: &str = fss_core::ERR_OP_REQUEST_REFUSED_001;
/// Registered error identity: the principal lacks the required capability.
pub const ERR_AUTH_DENIED: &str = "ERR-AUTH-DENIED-001";
/// Registered error identity: a stable identity was reused for a different request.
pub const ERR_IDEMPOTENCY_CONFLICT: &str = "ERR-IDEMPOTENCY-CONFLICT-001";
/// Registered error identity: the exact precondition (revision, digest) is stale.
pub const ERR_PRECONDITION_STALE: &str = "ERR-PRECONDITION-STALE-001";
/// Registered error identity: a deadline elapsed.
pub const ERR_OP_TIMEOUT: &str = "ERR-OP-TIMEOUT-001";
/// Registered error identity: required evidence is missing.
pub const ERR_EVIDENCE_MISSING: &str = "ERR-EVIDENCE-MISSING-001";
/// Registered error identity: a bounded budget or capacity is exhausted.
pub const ERR_BUDGET_EXHAUSTED: &str = "ERR-BUDGET-EXHAUSTED-001";
/// Registered error identity: the clock basis is uncertain or regressed.
pub const ERR_CLOCK_UNCERTAIN: &str = "ERR-CLOCK-UNCERTAIN-001";
/// Registered error identity: the work scope is already reserved by another claim.
pub const ERR_AGENT_WORK_CLAIM_CONFLICT: &str = "ERR-AGENT-WORK-CLAIM-CONFLICT-001";
/// Capability registry row admitting `session.open` (AOP-001).
pub const CAPABILITY_SESSION_OPEN: &str = "CAP-AGENT-SESSION-OPEN-001";
/// Capability registry row admitting `session.resume` (AOP-002).
pub const CAPABILITY_SESSION_READ: &str = "CAP-AGENT-SESSION-READ-001";
/// Capability registry row admitting `handoff` (AOP-012).
pub const CAPABILITY_HANDOFF_WRITE: &str = "CAP-AGENT-HANDOFF-WRITE-001";
/// Response payload schema of `session open` and `session resume`.
pub const SITUATION_PAYLOAD_SCHEMA: &str = "fss.situation_capsule.v1";
/// Response payload schema of `session handoff`.
pub const HANDOFF_PAYLOAD_SCHEMA: &str = "fss.agent_handoff_capsule.v1";

/// Options for `session open`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionOpenArgs {
    /// Existing deployment root.
    pub root: PathBuf,
    /// Mission statement (`--mission-text` is literal; `--mission` may name a file).
    pub mission: String,
    /// Objective text.
    pub objective: String,
    /// Opening principal label.
    pub principal: PrincipalId,
    /// Orientation view the session compiles situations in (default `brief`).
    pub view: AgentView,
    /// Cumulative session token budget (default: the view's registered maximum).
    pub budget_tokens: u64,
    /// Optional canonical site lineage filter (`--site <site-id>`), verified fail-closed.
    pub site: Option<String>,
    /// Emit compact wire projection (`<= 4,096 B`) carrying the full 7-digest `contractBasis`
    /// once plus `contractBasisDigest`, `SemanticCompressionReceipt`, and hydration handles.
    pub compact: bool,
}

/// Options for `session handoff`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionHandoffArgs {
    /// Existing deployment root.
    pub root: PathBuf,
    /// Session to hand off.
    pub session: SessionId,
    /// The session's principal.
    pub principal: PrincipalId,
    /// Operator note carried verbatim in the handoff.
    pub note: Option<String>,
}

/// Options for `session resume`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionResumeArgs {
    /// Existing deployment root.
    pub root: PathBuf,
    /// Published handoff to accept.
    pub handoff: HandoffId,
    /// Resuming principal.
    pub principal: PrincipalId,
}

/// One `fss session` subcommand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionCommand {
    /// AOP-001 `session.open`.
    Open(SessionOpenArgs),
    /// AOP-012 `handoff`.
    Handoff(SessionHandoffArgs),
    /// AOP-002 `session.resume`.
    Resume(SessionResumeArgs),
}

fn malformed(command: &str, option: &str, value: &str, reason: &str, index: usize) -> CliError {
    CliError::MalformedValue {
        option: option.to_owned(),
        value: value.to_owned(),
        reason: reason.to_owned(),
        command: Some(command.to_owned()),
        index,
    }
}

fn required<'a>(
    command: &str,
    values: &'a [(String, String, usize)],
    option: &str,
    expected: &str,
) -> Result<&'a (String, String, usize), CliError> {
    take(values, option).ok_or_else(|| CliError::MissingValue {
        option: option.to_owned(),
        command: Some(command.to_owned()),
        expected: expected.to_owned(),
    })
}

/// Validates mission text without inspecting the filesystem.
fn literal_mission_text(value: &str, option: &str, index: usize) -> Result<String, CliError> {
    if value.is_empty() || value.len() > MAX_MISSION_BYTES {
        return Err(malformed(
            "session open",
            option,
            value,
            &format!("the mission statement must be 1..={MAX_MISSION_BYTES} bytes"),
            index,
        ));
    }
    Ok(value.to_owned())
}

/// Reads `--mission`: the contents of the regular file it names, or else the text itself.
fn mission_text(value: &str, index: usize) -> Result<String, CliError> {
    let path = Path::new(value);
    let text = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            if metadata.len() > MAX_MISSION_BYTES as u64 {
                return Err(malformed(
                    "session open",
                    "--mission",
                    value,
                    &format!("the mission file exceeds {MAX_MISSION_BYTES} bytes"),
                    index,
                ));
            }
            let bytes = std::fs::read(path).map_err(|error| {
                malformed(
                    "session open",
                    "--mission",
                    value,
                    &format!("the mission file cannot be read: {error}"),
                    index,
                )
            })?;
            String::from_utf8(bytes).map_err(|_| {
                malformed(
                    "session open",
                    "--mission",
                    value,
                    "the mission file is not UTF-8",
                    index,
                )
            })?
        }
        _ => value.to_owned(),
    };
    if text.is_empty() || text.len() > MAX_MISSION_BYTES {
        return Err(malformed(
            "session open",
            "--mission",
            value,
            &format!("the mission statement must be 1..={MAX_MISSION_BYTES} bytes"),
            index,
        ));
    }
    Ok(text)
}

fn parse_open(tokens: &[ArgToken]) -> Result<SessionOpenArgs, CliError> {
    const COMMAND: &str = "session open";
    let (filtered, compact) = crate::orient_cmd::strip_wire_profile_flags(COMMAND, tokens, false)?;
    let values = collect_options(
        COMMAND,
        &filtered,
        &[
            "--root",
            "--mission",
            "--mission-text",
            "--objective",
            "--principal",
            "--view",
            "--budget-tokens",
            "--site",
        ],
    )?;
    let root = required_root(COMMAND, &values)?;
    let site = crate::orient_cmd::optional_site(COMMAND, &values)?;
    // Reject conflicting sources before the legacy file-aware option can perform I/O.
    // Transports use --mission-text so arbitrary mission prose always remains literal data.
    let mission = if let Some((_, raw, index)) = take(&values, "--mission-text") {
        if take(&values, "--mission").is_some() {
            return Err(malformed(
                COMMAND,
                "--mission-text",
                raw,
                "choose exactly one of --mission or --mission-text",
                *index,
            ));
        }
        literal_mission_text(raw, "--mission-text", *index)?
    } else {
        let (_, raw, index) = required(
            COMMAND,
            &values,
            "--mission",
            "a mission statement or file, or literal text with --mission-text",
        )?;
        mission_text(raw, *index)?
    };
    let (_, objective, index) = required(COMMAND, &values, "--objective", "an objective")?;
    if objective.len() > MAX_OBJECTIVE_BYTES {
        return Err(malformed(
            COMMAND,
            "--objective",
            objective,
            &format!("the objective must be at most {MAX_OBJECTIVE_BYTES} bytes"),
            *index,
        ));
    }
    let view = match take(&values, "--view") {
        None => AgentView::Brief,
        Some((_, value, index)) => {
            if !ORIENT_VIEWS.contains(&value.as_str()) {
                return Err(malformed(
                    COMMAND,
                    "--view",
                    value,
                    "view must be one of pulse, brief, epistemic_map",
                    *index,
                ));
            }
            AgentView::from_name(value).map_err(|_| {
                malformed(COMMAND, "--view", value, "view is not registered", *index)
            })?
        }
    };
    let budget_tokens = match take(&values, "--budget-tokens") {
        None => u64::from(view.maximum_tokens()),
        Some((_, value, index)) => match value.parse::<u64>() {
            Ok(tokens) if (1..=MAX_SESSION_TOKEN_BUDGET).contains(&tokens) => tokens,
            _ => {
                return Err(malformed(
                    COMMAND,
                    "--budget-tokens",
                    value,
                    &format!(
                        "the session budget must be an integer in 1..={MAX_SESSION_TOKEN_BUDGET}"
                    ),
                    *index,
                ));
            }
        },
    };
    Ok(SessionOpenArgs {
        root,
        mission,
        objective: objective.clone(),
        principal: principal(COMMAND, &values)?,
        view,
        budget_tokens,
        site,
        compact,
    })
}

/// Parses `handoff --json --root <dir> --session <id> ...`; `tokens[0]` is the command word
/// (`handoff` of the registered `fss handoff`, or of its `fss session handoff` alias).
pub fn parse_handoff(tokens: &[ArgToken]) -> Result<SessionHandoffArgs, CliError> {
    const COMMAND: &str = "session handoff";
    let values = collect_options(
        COMMAND,
        tokens,
        &["--root", "--session", "--principal", "--note"],
    )?;
    let root = required_root(COMMAND, &values)?;
    let (_, raw, index) = required(COMMAND, &values, "--session", "the session identity")?;
    let session = SessionId::parse(raw.clone()).map_err(|_| {
        malformed(
            COMMAND,
            "--session",
            raw,
            "session identity must be 1..128 characters of [A-Za-z0-9._:-]",
            *index,
        )
    })?;
    let note = match take(&values, "--note") {
        None => None,
        Some((_, value, index)) => {
            if value.len() > MAX_NOTE_BYTES {
                return Err(malformed(
                    COMMAND,
                    "--note",
                    value,
                    &format!("the note must be at most {MAX_NOTE_BYTES} bytes"),
                    *index,
                ));
            }
            Some(value.clone())
        }
    };
    Ok(SessionHandoffArgs {
        root,
        session,
        principal: principal(COMMAND, &values)?,
        note,
    })
}

fn parse_resume(tokens: &[ArgToken]) -> Result<SessionResumeArgs, CliError> {
    const COMMAND: &str = "session resume";
    let values = collect_options(COMMAND, tokens, &["--root", "--handoff", "--principal"])?;
    let root = required_root(COMMAND, &values)?;
    let (_, raw, index) = required(COMMAND, &values, "--handoff", "the handoff identity")?;
    let handoff = HandoffId::parse(raw.clone()).map_err(|_| {
        malformed(
            COMMAND,
            "--handoff",
            raw,
            "handoff identity must be 1..128 characters of [A-Za-z0-9._:-]",
            *index,
        )
    })?;
    Ok(SessionResumeArgs {
        root,
        handoff,
        principal: principal(COMMAND, &values)?,
    })
}

/// Parses `session <open|handoff|resume> --json --root <dir> ...`.
pub fn parse_session_args(tokens: &[ArgToken]) -> Result<SessionCommand, CliError> {
    let Some(sub) = tokens.get(1) else {
        return Err(CliError::MissingValue {
            option: "<open|handoff|resume>".to_owned(),
            command: Some("session".to_owned()),
            expected: "a session subcommand: open, handoff, or resume".to_owned(),
        });
    };
    let rest = &tokens[1..];
    match sub.as_str() {
        "open" => Ok(SessionCommand::Open(parse_open(rest)?)),
        "handoff" => Ok(SessionCommand::Handoff(parse_handoff(rest)?)),
        "resume" => Ok(SessionCommand::Resume(parse_resume(rest)?)),
        other if other.starts_with('-') => Err(CliError::UnknownOption {
            option: other.to_owned(),
            command: Some("session".to_owned()),
            index: sub.index,
        }),
        other => Err(CliError::UnknownCommand {
            command: other.to_owned(),
            context: Some("session".to_owned()),
            index: sub.index,
        }),
    }
}

pub(crate) fn idempotency_key(request_digest: ContentDigest) -> String {
    let text = request_digest.to_text();
    let hex = text.split_once(':').map_or(text.as_str(), |(_, hex)| hex);
    format!("idempotency:{hex}")
}

pub(crate) fn agent_plane_boundary(
    completed: String,
    invalidated: Vec<String>,
) -> fss_core::ExecutionBoundary {
    fss_core::ExecutionBoundary {
        completed: vec![completed],
        not_started: vec![
            "Every listed affordance: this command executes none of them.".to_owned(),
        ],
        possibly_occurred: Vec::new(),
        preserved_truth: vec![
            "Only agent-plane state under agent/ was written: no authority-ledger batch, \
             effect-journal record, or deployment spool object was created."
                .to_owned(),
        ],
        invalidated,
    }
}

// ---------------------------------------------------------------------------------------------
// session open
// ---------------------------------------------------------------------------------------------

fn open_response(
    opened: &OpenedSession,
    compact: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let orientation = &opened.orientation;
    let capsule = orientation.capsule();
    let publication = &orientation.publication;
    let mut proof_pointers: Vec<String> = orientation
        .proof_roots()
        .iter()
        .map(|root| root.to_text())
        .collect();
    proof_pointers.push(publication.publication_digest.to_text());
    proof_pointers.push(orientation.projection.projection_digest().to_text());
    proof_pointers.push(orientation.anchor_token.clone());
    proof_pointers.push(opened.mission.digest().to_text());
    proof_pointers.push(opened.mission_root.to_text());
    proof_pointers.push(opened.revision.digest().to_text());
    proof_pointers.push(opened.journal_root.to_text());
    proof_pointers.push(orientation.dro_guard.proof_pointer());
    let (_, affordance_context) = contexts(orientation);
    let affordance_objects = agent_json::affordance_objects(
        &capsule.frame.next,
        &capsule.affordances,
        &affordance_context,
    )
    .ok_or(RenderError("next affordance objects"))?;
    let mut degradation = orientation.degradation.clone();
    degradation.push(
        "The session was opened at this anchor: meaningfulDelta is null and no change is claimed."
            .to_owned(),
    );
    degradation.push(format!(
        "Session lease and handoff lifetimes use the admitted session clock: host Unix time for \
         live commands, committed evidence time for explicit replay. This session expires at {} ns.",
        opened.session.expires_at_ns
    ));
    let payload_json = situation_capsule_payload(
        orientation,
        &CapsuleOverrides {
            symbol_table_generation: opened.session.symbol_table_generation,
            ..CapsuleOverrides::default()
        },
    )?;
    let full_payload_digest = ContentDigest::sha256(payload_json.as_bytes());
    let budgets_json = agent_json::session_budget_summary(
        orientation.session_ledger,
        orientation.requested,
        orientation.consumed,
        &mut degradation,
    )?;
    let full_json = build_response(ResponseParts {
        operation: "session.open",
        request_digest: opened.request_digest,
        principal: opened.session.principal_id.clone(),
        session_id: Some(opened.session.session_id.as_str().to_owned()),
        mission_id: Some(opened.session.mission_id.as_str().to_owned()),
        anchor: capsule.anchor.clone(),
        view: orientation.view,
        capability: CAPABILITY_SESSION_OPEN,
        outcome: ResponseOutcome::Ok,
        error_id: None,
        payload_schema: SITUATION_PAYLOAD_SCHEMA,
        payload_json,
        epistemic_state: orientation.epistemic_state,
        completeness: capsule.completeness,
        warnings: orientation.warnings.clone(),
        contradictions: orientation.contradictions.clone(),
        degradation,
        budgets_json,
        proof_pointers,
        affordances: capsule.frame.next.clone(),
        affordance_objects,
        decision_fingerprint: capsule.decision_fingerprint()?,
        compression_receipt_id: Some(publication.compression_receipt.receipt_id.clone()),
        continuation: publication.context_pack.continuation.clone(),
        recovery_class: "safe_read_retry",
        safe_retry: ResponseSafeRetry::YesSameRequest,
        boundary: agent_plane_boundary(
            format!(
                "Published mission record {} root-last and committed session {} with workspace \
                 revision 0 at commit {} (session journal root {}).",
                opened.mission.digest(),
                opened.session.session_id.as_str(),
                capsule.anchor.commit_sequence,
                opened.journal_root
            ),
            Vec::new(),
        ),
        created_at_ns: capsule.created_at.0,
        workspace_revision: Some(opened.revision.capsule().revision),
        idempotency_key: Some(idempotency_key(opened.request_digest)),
    })?;
    if compact {
        return crate::compact_envelope::render_compact_orientation(
            &crate::compact_envelope::CompactOrientInput {
                operation_id: "AOP-001",
                principal: &opened.session.principal_id,
                session_id: Some(opened.session.session_id.as_str()),
                workspace_revision: Some(opened.revision.capsule().revision),
                orientation,
                full_envelope: &full_json,
                budget_tokens: None,
                full_payload_digest,
                basis_mode: crate::compact_envelope::BasisEmissionMode::FullOnceWithDigest,
                extra_warnings: &[],
            },
        );
    }
    Ok(full_json)
}

// ---------------------------------------------------------------------------------------------
// session handoff
// ---------------------------------------------------------------------------------------------

/// Reasons the handoff's not-applicable sentinels give.
const NO_RETENTION_POLICY: &str = "no_retention_policy_retained";
const NO_DELETION_CLOSURE: &str = "no_deletion_committed";

fn assumption_objects(record: &HandoffRecord) -> Vec<String> {
    record
        .assumptions
        .iter()
        .map(|entry| {
            let (statement, text) = split_assumption(entry);
            let anchored = statement == fss_reference::deployment_session::ANCHOR_ASSUMPTION_ID;
            agent_json::object(&[
                ("statementId", agent_json::string(statement)),
                ("text", agent_json::string(text)),
                (
                    "epistemicState",
                    agent_json::string(if anchored { "known" } else { "unknown" }),
                ),
                (
                    "basis",
                    agent_json::strings([if anchored {
                        record.anchor_token.as_str()
                    } else {
                        statement
                    }]),
                ),
            ])
        })
        .collect()
}

fn handoff_payload(
    record: &HandoffRecord,
    orientation: &fss_reference::agent_orient::DeploymentOrientation,
    objective: &str,
    publication_receipt: ContentDigest,
    workspace_digest: ContentDigest,
) -> String {
    let capsule = &record.capsule;
    let schema = HANDOFF_PAYLOAD_SCHEMA;
    let mut invalidated: Vec<&str> = record
        .invalidated_assumptions
        .iter()
        .map(|entry| split_assumption(entry).0)
        .collect();
    invalidated.sort_unstable();
    invalidated.dedup();
    let budgets = BudgetVector::builder()
        .tokens(record.token_budget)
        .build()
        .unwrap_or(BudgetVector::ZERO);
    let mut proof_pointers = vec![
        record.publication_digest.to_text(),
        record.mission_digest.to_text(),
        workspace_digest.to_text(),
        record.session_digest.to_text(),
        record.anchor_token.clone(),
    ];
    proof_pointers.extend(orientation.objective.terminal_proof.iter().cloned());
    proof_pointers.push(orientation.dro_guard.proof_pointer());
    agent_json::object(&[
        ("schema", agent_json::string(schema)),
        ("handoffId", agent_json::string(capsule.handoff_id.as_str())),
        ("missionId", agent_json::string(capsule.mission_id.as_str())),
        (
            "sourceSessionId",
            agent_json::string(capsule.source_session_id.as_str()),
        ),
        (
            "sourcePrincipalId",
            agent_json::string(capsule.source_principal_id.as_str()),
        ),
        ("anchor", agent_json::evidence_anchor(&capsule.anchor)),
        (
            "situationFingerprint",
            agent_json::string(&record.situation_fingerprint.to_text()),
        ),
        ("objective", agent_json::string(objective)),
        (
            "criteria",
            agent_json::object(&[
                (
                    "success",
                    agent_json::strings(&orientation.objective.success_predicates),
                ),
                (
                    "failure",
                    agent_json::strings(&orientation.objective.failure_predicates),
                ),
                (
                    "stop",
                    agent_json::strings(&orientation.objective.stop_conditions),
                ),
            ]),
        ),
        ("budgets", agent_json::budget(&budgets)),
        (
            "symbolTableGeneration",
            record.symbol_table_generation.to_string(),
        ),
        (
            "activeInvestigations",
            agent_json::strings(&orientation.active_investigations),
        ),
        (
            "findings",
            agent_json::strings(&orientation.active_findings),
        ),
        ("unresolvedQuestions", agent_json::strings(&record.unknowns)),
        (
            "assumptions",
            agent_json::array(&assumption_objects(record)),
        ),
        ("invalidatedAssumptions", agent_json::strings(invalidated)),
        (
            "activePlans",
            agent_json::strings(&orientation.active_plans),
        ),
        (
            "preparedOperations",
            agent_json::strings(&record.prepared_operations),
        ),
        (
            "tasks",
            agent_json::strings(
                orientation
                    .supervision_inventory
                    .iter()
                    .map(|entry| format!("supervision:{}", entry.subscription_id)),
            ),
        ),
        ("leases", agent_json::strings(&orientation.active_claims)),
        ("obligations", agent_json::strings(&record.obligations)),
        (
            "indeterminateEffects",
            agent_json::strings(&record.indeterminate_effects),
        ),
        (
            "recommendedAffordances",
            agent_json::strings(&record.recommended_affordances),
        ),
        ("proofPointers", agent_json::strings(&proof_pointers)),
        (
            "requiredCapabilityProjection",
            agent_json::strings([CAPABILITY_SESSION_READ]),
        ),
        (
            "compressionReceiptId",
            agent_json::string(&record.compression_receipt_id),
        ),
        (
            "continuation",
            agent_json::optional_string(record.continuation.as_deref()),
        ),
        ("createdAtNs", capsule.created_at.0.max(0).to_string()),
        ("expiresAtNs", capsule.expires_at.0.max(0).to_string()),
        (
            "contractBasis",
            agent_json::contract_basis(&capsule.contract_basis),
        ),
        (
            "handoffRoot",
            agent_json::string(&capsule.handoff_root.to_text()),
        ),
        ("childRoots", agent_json::digests(&capsule.child_roots)),
        (
            "situationCapsuleRoot",
            agent_json::string(&capsule.situation_capsule_root.to_text()),
        ),
        (
            "recipientScope",
            agent_json::object(&[
                (
                    "allowedPrincipals",
                    agent_json::strings([capsule.source_principal_id.as_str()]),
                ),
                (
                    "requiredCapabilities",
                    agent_json::strings([CAPABILITY_SESSION_READ]),
                ),
                (
                    "purpose",
                    agent_json::string(&format!(
                        "Resume session {} of mission {} on this deployment.",
                        capsule.source_session_id.as_str(),
                        capsule.mission_id.as_str()
                    )),
                ),
            ]),
        ),
        (
            "privacyGenerationId",
            agent_json::string(&record.privacy_generation_id),
        ),
        (
            "retentionClass",
            agent_json::string(&agent_json::not_applicable_sentinel(
                schema,
                "retentionClass",
                NO_RETENTION_POLICY,
            )),
        ),
        (
            "deletionClosureId",
            agent_json::string(orientation.latest_deletion_closure_id.as_deref().unwrap_or(
                &agent_json::not_applicable_sentinel(
                    schema,
                    "deletionClosureId",
                    NO_DELETION_CLOSURE,
                ),
            )),
        ),
        (
            "resumePolicy",
            agent_json::object(&[
                ("rebaseRequired", "true".to_owned()),
                ("invalidators", agent_json::strings(&record.invalidators)),
                ("minimumSemanticProtocol", agent_json::string("fss/1")),
                (
                    "expiredAction",
                    agent_json::string("orient_from_live_state"),
                ),
            ]),
        ),
        (
            "publicationReceiptId",
            agent_json::string(&publication_receipt.to_text()),
        ),
    ])
}

/// The public session/workspace projections and any exact mission revision protected by the
/// handoff. The native publisher deduplicates that canonical revision child.
fn handoff_children(prepared: &PreparedHandoff) -> Vec<Vec<u8>> {
    let basis = &prepared.record.capsule.contract_basis;
    let mut children = vec![
        agent_json::agent_session(&prepared.session, basis).into_bytes(),
        agent_json::session_capsule(
            prepared.workspace.capsule(),
            basis,
            prepared.workspace.invalidated_actions(),
        )
        .into_bytes(),
    ];
    if let Some(progress) = &prepared.mission_progress {
        children.push(progress.as_bytes().to_vec());
    }
    children
}

fn handoff_response(
    prepared_orientation: &fss_reference::agent_orient::DeploymentOrientation,
    published: &PublishedHandoff,
    objective: &str,
    children: &[Vec<u8>],
    journal_root: ContentDigest,
    request_digest: ContentDigest,
) -> Result<String, Box<dyn std::error::Error>> {
    let record = &published.record;
    let capsule = &record.capsule;
    let orientation = prepared_orientation;
    let mut proof_pointers = vec![
        capsule.handoff_root.to_text(),
        published.receipt.root.to_text(),
        published.receipt.record_digest.to_text(),
        record.workspace_digest.to_text(),
        record.mission_digest.to_text(),
        journal_root.to_text(),
        record.anchor_token.clone(),
    ];
    proof_pointers.extend(orientation.objective.terminal_proof.iter().cloned());
    proof_pointers.extend(
        children
            .iter()
            .map(|child| ContentDigest::sha256(child).to_text()),
    );
    proof_pointers.push(orientation.dro_guard.proof_pointer());
    let (_, affordance_context) = contexts(orientation);
    let affordance_objects = agent_json::affordance_objects(
        &record.recommended_affordances,
        &orientation.capsule().affordances,
        &affordance_context,
    )
    .ok_or(RenderError("recommended affordance objects"))?;
    let mut degradation = orientation.degradation.clone();
    if orientation.objective.success_predicates.is_empty()
        && orientation.objective.failure_predicates.is_empty()
        && orientation.objective.stop_conditions.is_empty()
    {
        degradation.push(
            "The handoff carries no success, failure, or stop criteria: none were supplied at \
             session open."
                .to_owned(),
        );
    }
    let budgets_json = agent_json::session_budget_summary(
        orientation.session_ledger,
        orientation.requested,
        orientation.consumed,
        &mut degradation,
    )?;
    build_response(ResponseParts {
        operation: "handoff",
        request_digest,
        principal: capsule.source_principal_id.clone(),
        session_id: Some(capsule.source_session_id.as_str().to_owned()),
        mission_id: Some(capsule.mission_id.as_str().to_owned()),
        anchor: capsule.anchor.clone(),
        view: AgentView::Handoff,
        capability: CAPABILITY_HANDOFF_WRITE,
        outcome: ResponseOutcome::Ok,
        error_id: None,
        payload_schema: HANDOFF_PAYLOAD_SCHEMA,
        payload_json: handoff_payload(
            record,
            orientation,
            objective,
            published.receipt.record_digest,
            record.workspace_digest,
        ),
        epistemic_state: orientation.epistemic_state,
        completeness: orientation.capsule().completeness,
        warnings: orientation.warnings.clone(),
        contradictions: orientation.contradictions.clone(),
        degradation,
        budgets_json,
        proof_pointers,
        affordances: record.recommended_affordances.clone(),
        affordance_objects,
        decision_fingerprint: capsule.handoff_root,
        compression_receipt_id: Some(record.compression_receipt_id.clone()),
        continuation: record.continuation.clone(),
        recovery_class: "safe_read_retry",
        safe_retry: ResponseSafeRetry::YesSameRequest,
        boundary: agent_plane_boundary(
            format!(
                "Published handoff {} of session {} root-last (root {}) as of commit {}.",
                capsule.handoff_id.as_str(),
                capsule.source_session_id.as_str(),
                published.receipt.root,
                capsule.anchor.commit_sequence
            ),
            Vec::new(),
        ),
        created_at_ns: capsule.created_at.0,
        workspace_revision: Some(record.workspace_revision),
        idempotency_key: Some(idempotency_key(request_digest)),
    })
}

// ---------------------------------------------------------------------------------------------
// session resume
// ---------------------------------------------------------------------------------------------

fn resume_response(resumed: &ResumedSession) -> Result<String, Box<dyn std::error::Error>> {
    let result = &resumed.result;
    let capsule = result.capsule();
    let publication = &result.publication;
    let handoff = &resumed.handoff;
    // The registered payload can carry either a complete meaningful delta or null. When the
    // sealed handoff differs from its reconstructed basis, the engine's evidence-axis delta
    // does not cover the intervening agent state. Do not present its no-change certificate as
    // a comparison against the sealed handoff, or mutate it into an invalid/fabricated delta.
    let delta_json = if resumed.handoff_situation_changed {
        None
    } else {
        Some(meaningful_delta_json(
            &resumed.delta,
            &resumed.items,
            &resumed.delta.continuation,
            result,
        ))
    };
    let extra_debt: Vec<String> = if resumed.anchor_moved {
        resumed
            .handed_off
            .capsule()
            .assumptions
            .iter()
            .map(|entry| {
                agent_json::workspace_debt_item(
                    entry,
                    &format!(
                        "Invalidated since the handoff anchor {}: the head is now {}.",
                        handoff.anchor_token, result.anchor_token
                    ),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut proof_pointers: Vec<String> = result
        .proof_roots()
        .iter()
        .map(|root| root.to_text())
        .collect();
    proof_pointers.push(publication.publication_digest.to_text());
    proof_pointers.push(result.projection.projection_digest().to_text());
    if delta_json.is_some() {
        proof_pointers.push(resumed.delta.selection_witness.to_text());
    }
    proof_pointers.push(handoff.capsule.handoff_root.to_text());
    proof_pointers.push(resumed.handoff_publication_root.to_text());
    proof_pointers.push(resumed.revision.digest().to_text());
    proof_pointers.push(resumed.journal_root.to_text());
    proof_pointers.push(handoff.anchor_token.clone());
    proof_pointers.push(result.anchor_token.clone());
    proof_pointers.push(result.dro_guard.proof_pointer());
    proof_pointers.dedup();
    let (_, affordance_context) = contexts(result);
    let affordance_objects = agent_json::affordance_objects(
        &capsule.frame.next,
        &capsule.affordances,
        &affordance_context,
    )
    .ok_or(RenderError("next affordance objects"))?;
    let mut warnings = result.warnings.clone();
    if resumed.anchor_moved {
        warnings.push(format!(
            "The committed position moved since the handoff ({} -> {}): {} assumption(s), \
             action(s), and anchor-bound fact(s) are invalidated; re-derive every next action \
             at the head before acting.",
            handoff.anchor_token,
            result.anchor_token,
            resumed.invalidated.len()
        ));
    }
    if resumed.handoff_situation_changed {
        warnings.push(format!(
            "The situation sealed in handoff {} no longer matches its reconstruction with \
             current session state at the original evidence anchor {}. Review the current \
             situation and re-derive next actions before acting; the handoff's action advice \
             is not current authorization.",
            handoff.capsule.handoff_id.as_str(),
            handoff.anchor_token,
        ));
    }
    let mut degradation = result.degradation.clone();
    let (requested, consumed) = resumed
        .basis
        .comparison_budget(result)
        .map_err(|_| RenderError("resume comparison budget overflows"))?;
    if resumed.basis.session_ledger != result.session_ledger {
        return Err(RenderError("resume projections disagree on session credit").into());
    }
    let budgets_json = agent_json::session_budget_summary(
        result.session_ledger,
        requested,
        consumed,
        &mut degradation,
    )?;
    degradation.push(format!(
        "Resume compares two contexts. The basis used {} of {} tokens and the current view used {} of {}. Both views share one session grant.",
        resumed.basis.consumed.tokens, resumed.basis.requested.tokens,
        result.consumed.tokens, result.requested.tokens
    ));
    if resumed.handoff_situation_changed {
        degradation.push(
            "Historical agent state is not reconstructed from the handoff fingerprint. The \
             complete meaningful delta and any silence certificate for that handoff are \
             withheld (meaningfulDelta is null); the returned situation reflects current \
             session state. Evidence-anchor invalidations are still listed separately."
                .to_owned(),
        );
    } else if !resumed.anchor_moved {
        degradation.push(
            "The evidence position is unchanged since the handoff; the engine still reports \
             every persisting protected class. Workspace progress is reported separately."
                .to_owned(),
        );
    }
    // Described from the resulting state, never from whether this call committed, so an exact
    // retry after a lost answer renders the identical answer.
    let (id, session, revision, commit) = (
        handoff.capsule.handoff_id.as_str(),
        resumed.session.session_id.as_str(),
        resumed.revision.capsule().revision,
        capsule.anchor.commit_sequence,
    );
    let completed = if resumed.revision.digest() == handoff.workspace_digest {
        format!(
            "Accepted handoff {id}; session {session} holds the handed-off workspace revision \
             {revision} at commit {commit}, with the current situation revalidated."
        )
    } else if !resumed.anchor_moved
        && resumed.revision.parent_digest() == Some(handoff.workspace_digest)
    {
        format!(
            "Accepted handoff {id}; session {session} records the current situation in workspace \
             revision {revision} at the unchanged evidence commit {commit}."
        )
    } else if resumed.revision.parent_digest() == Some(handoff.workspace_digest) {
        format!(
            "Accepted handoff {id}; session {session} is rebased from the handed-off revision \
             onto commit {commit} as workspace revision {revision}."
        )
    } else {
        degradation.push(
            "The session's workspace had already moved past the handed-off revision; the current \
             head revision is returned."
                .to_owned(),
        );
        format!(
            "Accepted handoff {id}; session {session} already holds the later workspace revision \
             {revision} at commit {commit}."
        )
    };
    build_response(ResponseParts {
        operation: "session.resume",
        request_digest: resumed.request_digest,
        principal: resumed.session.principal_id.clone(),
        session_id: Some(resumed.session.session_id.as_str().to_owned()),
        mission_id: Some(resumed.session.mission_id.as_str().to_owned()),
        anchor: capsule.anchor.clone(),
        view: result.view,
        capability: CAPABILITY_SESSION_READ,
        outcome: ResponseOutcome::Ok,
        error_id: None,
        payload_schema: SITUATION_PAYLOAD_SCHEMA,
        payload_json: situation_capsule_payload(
            result,
            &CapsuleOverrides {
                previous_anchor: Some(&handoff.capsule.anchor),
                meaningful_delta: delta_json,
                extra_debt,
                symbol_table_generation: resumed.session.symbol_table_generation,
            },
        )?,
        epistemic_state: result.epistemic_state,
        completeness: capsule.completeness,
        warnings,
        contradictions: result.contradictions.clone(),
        degradation,
        budgets_json,
        proof_pointers,
        affordances: capsule.frame.next.clone(),
        affordance_objects,
        decision_fingerprint: capsule.decision_fingerprint()?,
        compression_receipt_id: Some(publication.compression_receipt.receipt_id.clone()),
        continuation: publication.context_pack.continuation.clone(),
        recovery_class: "safe_read_retry",
        safe_retry: ResponseSafeRetry::YesSameRequest,
        boundary: agent_plane_boundary(completed, resumed.invalidated.clone()),
        created_at_ns: capsule.created_at.0,
        workspace_revision: Some(resumed.revision.capsule().revision),
        idempotency_key: Some(idempotency_key(resumed.request_digest)),
    })
}

// ---------------------------------------------------------------------------------------------
// Refusals and dispatch.
// ---------------------------------------------------------------------------------------------

/// What differs between agent-plane commands' refusals.
pub(crate) struct Operation {
    pub(crate) command: &'static str,
    pub(crate) name: &'static str,
    pub(crate) capability: &'static str,
    pub(crate) payload_schema: &'static str,
    pub(crate) view: AgentView,
    pub(crate) root: PathBuf,
    pub(crate) principal: PrincipalId,
    pub(crate) request: Vec<u8>,
}

/// One typed refusal: what was refused and how to recover.
pub(crate) struct Refusal {
    pub(crate) error_id: &'static str,
    pub(crate) reason: String,
    pub(crate) guidance: &'static str,
    pub(crate) recovery_class: &'static str,
    pub(crate) safe_retry: ResponseSafeRetry,
}

pub(crate) fn classify(error: DeploymentSessionError) -> Result<Refusal, DeploymentSessionError> {
    Ok(match error {
        error @ DeploymentSessionError::Time(
            fss_reference::deployment_session::SessionTimeError::Cancelled,
        ) => return Err(error),
        DeploymentSessionError::Time(reason) => Refusal {
            error_id: if reason == fss_reference::deployment_session::SessionTimeError::Denied {
                ERR_AUTH_DENIED
            } else {
                ERR_CLOCK_UNCERTAIN
            },
            reason: reason.to_string(),
            guidance: "Restore the runtime clock owner before retrying; request timestamps cannot renew session authority.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::SessionUnknown => Refusal {
            error_id: ERR_AGENT_SESSION_NOT_FOUND,
            reason: error.to_string(),
            guidance: "Open a session with `fss session open`, or resume a published handoff \
                       with `fss session resume`.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::SessionGrantExhausted => Refusal {
            error_id: ERR_BUDGET_EXHAUSTED,
            reason: error.to_string(),
            guidance: "Stop metered work and request an authorized grant. Refreshing, reopening \
                       or resuming a handoff cannot restore spent tokens.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::SessionViewOverBudget => Refusal {
            error_id: ERR_BUDGET_EXHAUSTED,
            reason: error.to_string(),
            guidance: "Choose a smaller view allowance or omit the token limit to use the \
                       view's default capped at the available balance. Mandatory context must still fit.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::SessionStale(_) => Refusal {
            error_id: ERR_AGENT_SESSION_STALE,
            reason: error.to_string(),
            guidance: "Hand off and resume the session, or open a new one at the head.",
            recovery_class: "rebase_required",
            safe_retry: ResponseSafeRetry::YesAfterRefresh,
        },
        DeploymentSessionError::HandoffUnknown => Refusal {
            error_id: ERR_AGENT_HANDOFF_NOT_FOUND,
            reason: error.to_string(),
            guidance: "Resume only a handoff identity that `fss handoff` returned for \
                       this deployment.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::HandoffInvalid(_) => Refusal {
            error_id: ERR_AGENT_HANDOFF_INVALID,
            reason: error.to_string(),
            guidance: "Never resume silently: orient the live deployment and open a new session, \
                       or have the source principal publish a fresh handoff.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::StoreLocked => Refusal {
            error_id: ERR_AGENT_SESSION_STORE_LOCKED,
            reason: error.to_string(),
            guidance: "Retry after the other session command finishes.",
            recovery_class: "backoff",
            safe_retry: ResponseSafeRetry::YesSameRequest,
        },
        DeploymentSessionError::ClockStorageReadOnly => Refusal {
            error_id: fss_core::ERR_OP_EXECUTION_FAILED_001,
            reason: error.to_string(),
            guidance: "Live reads require an authorized session on writable storage. For history, \
                       use fss-backup agent-inspect --root <DIR> --allow-originals only with \
                       original-read permission.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::SessionStorageReadOnly => Refusal {
            error_id: fss_core::ERR_OP_EXECUTION_FAILED_001,
            reason: error.to_string(),
            guidance: "A live session change requires its authorized writable deployment. Keep historical copies read-only. With original-read permission use fss-backup agent-inspect --root <DIR> --allow-originals.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::StoreInvalid(_) => Refusal {
            error_id: ERR_AGENT_SESSION_STORE_INVALID,
            reason: error.to_string(),
            guidance: error.restore_guidance().unwrap_or(
                "Inspect agent/ under the deployment root; the session store is never \
                 repaired implicitly.",
            ),
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::Orient(
            orient
            @ (OrientError::ContextBudgetExceeded { .. } | OrientError::TooManyEvents { .. }),
        ) => Refusal {
            error_id: ERR_AGENT_CONTEXT_INCOMPLETE,
            reason: orient.to_string(),
            guidance: "Allow enough response tokens for critical context within the remaining \
                       grant. Use brief or epistemic_map if the view is too small, or open a \
                       new session with sufficient budget if the grant is exhausted.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::CaseRefused(case) => case_refusal(case, error.to_string()),
        DeploymentSessionError::ClaimRefused(ref claim) => claim_refusal(claim, error.to_string()),
        DeploymentSessionError::FindingRefused(_) => Refusal {
            error_id: ERR_OP_REQUEST_REFUSED,
            reason: error.to_string(),
            guidance: "A finding cites 1..256 evidence digests about a case (and hypothesis) \
                       visible to the session; it may disagree with or supersede only visible \
                       findings of the same case. List them with `fss investigate --transition \
                       finding-list`.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::FindingStale(_) => Refusal {
            error_id: ERR_PRECONDITION_STALE,
            reason: error.to_string(),
            guidance: "The named finding was superseded or withdrawn: list the findings and refer \
                       to its current successor.",
            recovery_class: "refresh_and_retry",
            safe_retry: ResponseSafeRetry::YesAfterRefresh,
        },
        DeploymentSessionError::FeedbackDenied => Refusal {
            error_id: ERR_AUTH_DENIED,
            reason: error.to_string(),
            guidance: "Open a new session: sessions are negotiated with the advisory feedback \
                       grant.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::FeedbackRefused(_) => Refusal {
            error_id: ERR_OP_REQUEST_REFUSED,
            reason: error.to_string(),
            guidance: "Cite 1..256 evidence digests about a target that exists where the session \
                       can see it (event at the session anchor, visible case, journal operation, \
                       or published plan).",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::PlanVerificationBudget => Refusal {
            error_id: ERR_BUDGET_EXHAUSTED,
            reason: error.to_string(),
            guidance: "Stop and inspect the deployment size and retained plan. Repeating the request cannot enlarge its verification allowance.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::PlanUnknown => Refusal {
            error_id: ERR_OP_REQUEST_REFUSED,
            reason: error.to_string(),
            guidance: "Check the exact plan identity, mission and principal against the original authorized session before continuing.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::PlanDenied => Refusal {
            error_id: ERR_AUTH_DENIED,
            reason: error.to_string(),
            guidance: "Open a new session: sessions are negotiated with the plan grant.",
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
        },
        DeploymentSessionError::PlanOpen(state) => {
            let reconcile = matches!(state, Some("adapter_accepted" | "indeterminate"));
            Refusal {
                error_id: if reconcile {
                    fss_core::ERR_OP_RECONCILIATION_REQUIRED_001
                } else {
                    ERR_OP_REQUEST_REFUSED
                },
                reason: error.to_string(),
                guidance: if state.is_none() {
                    "A plan has an outcome only once its effect is prepared and terminal: \
                     approve it (`fss plan ... --approve`), then commit or cancel it."
                } else if reconcile {
                    "The dispatched alert's outcome is not established: reconcile it on the \
                     owner's attestation (`fss commit --reconcile ...`), then close the plan."
                } else {
                    "The plan's effect is still in flight: `fss wait` for it, commit or cancel \
                     it, then close the plan."
                },
                recovery_class: if reconcile {
                    "reconciliation_required"
                } else {
                    "backoff"
                },
                safe_retry: if reconcile {
                    ResponseSafeRetry::YesAfterReconcile
                } else {
                    ResponseSafeRetry::YesAfterRefresh
                },
            }
        }
        DeploymentSessionError::PlanInvalid(_) => Refusal {
            error_id: ERR_OP_REQUEST_REFUSED,
            reason: error.to_string(),
            guidance: "The published plan failed verification or conflicts: replan with \
                       `fss plan` and review the new plan.",
            recovery_class: "never_unchanged",
            safe_retry: ResponseSafeRetry::No,
        },
        other => return Err(other),
    })
}

/// The typed refusal of one investigation-engine refusal class.
fn case_refusal(case: InvestigationError, reason: String) -> Refusal {
    let (error_id, guidance, recovery_class, safe_retry) = match case {
        InvestigationError::Unavailable => (
            ERR_OP_REQUEST_REFUSED,
            "No case with that identity is visible to this session (unknown case, another \
             principal or mission, or an unavailable privacy domain): list cases with \
             `fss investigate --transition list`.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        InvestigationError::Denied => (
            ERR_AUTH_DENIED,
            "The session was not negotiated with the case grant; open a new session.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        InvestigationError::InvalidRecord => (
            ERR_OP_REQUEST_REFUSED,
            "The case content fails the investigation contract (identities, bounds, at least \
             two hypotheses, discriminators naming existing hypotheses, at least one stop rule, \
             a future deadline); correct it and retry.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::Conflict => (
            ERR_IDEMPOTENCY_CONFLICT,
            "The case identity already belongs to a different opening; choose another identity \
             or inspect the existing case.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::StaleRevision => (
            ERR_PRECONDITION_STALE,
            "Another writer advanced the case: inspect its head and re-derive the change against \
             that exact revision.",
            "refresh_and_retry",
            ResponseSafeRetry::YesAfterRefresh,
        ),
        InvestigationError::StaleBasis => (
            ERR_AGENT_SESSION_STALE,
            "The case was opened at another anchor than the session's: rebase it with \
             `--transition rebase` before any change.",
            "rebase_required",
            ResponseSafeRetry::YesAfterRefresh,
        ),
        InvestigationError::DeadlineElapsed => (
            ERR_OP_TIMEOUT,
            "The decision deadline elapsed on the admitted session clock: only \
             indeterminate, cancelled, or closed remain available.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        InvestigationError::InvalidTransition => (
            ERR_OP_REQUEST_REFUSED,
            "The lifecycle or disposition transition is not legal from the case's current \
             state; inspect the case.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::UnresolvedAlternatives => (
            ERR_OP_REQUEST_REFUSED,
            "Live alternatives remain: a resolved conclusion needs a supported hypothesis and \
             a refuted one needs every hypothesis refuted. Discriminate first.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::EvidenceRequired => (
            ERR_EVIDENCE_MISSING,
            "An assessment must cite evidence already attached on the matching side (support or \
             contradiction), readmitted after a rebase.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::ResidualsRequired => (
            ERR_OP_REQUEST_REFUSED,
            "A conclusion must name one declared stop rule exactly and acknowledge every \
             residual unknown by identity.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        InvestigationError::CapacityExceeded | InvestigationError::CounterExhausted => (
            ERR_BUDGET_EXHAUSTED,
            "A bounded case store limit was reached; history is never evicted to proceed.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        InvestigationError::ClockRegression => (
            ERR_CLOCK_UNCERTAIN,
            "The admitted session clock regressed below the case store's watermark.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
    };
    Refusal {
        error_id,
        reason,
        guidance,
        recovery_class,
        safe_retry,
    }
}

/// The typed refusal of one work-claim refusal class.
fn claim_refusal(
    claim: &fss_reference::deployment_session::claims::ClaimError,
    reason: String,
) -> Refusal {
    use fss_reference::deployment_session::claims::ClaimError;
    let (error_id, guidance, recovery_class, safe_retry) = match claim {
        ClaimError::Unavailable => (
            ERR_OP_REQUEST_REFUSED,
            "No claim, case, or work item with that identity is visible to this session \
             (unknown, another principal or mission, or an unavailable privacy domain): list \
             claims with `fss investigate --transition claim-list`.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        ClaimError::Conflict => (
            ERR_AGENT_WORK_CLAIM_CONFLICT,
            "This exact work is already reserved by a claim: never duplicate it. Wait, work on \
             something else, or have its holder transfer or release it.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        ClaimError::StaleRevision => (
            ERR_PRECONDITION_STALE,
            "The claim's head moved or this session does not hold it: inspect the claim and \
             pass its current revision digest as --expected (only the holder can change it).",
            "refresh_and_retry",
            ResponseSafeRetry::YesAfterRefresh,
        ),
        ClaimError::StaleBasis => (
            ERR_AGENT_SESSION_STALE,
            "The claim was taken at another anchor or contract basis than the session's: \
             reclaim it at the session's current anchor.",
            "rebase_required",
            ResponseSafeRetry::YesAfterRefresh,
        ),
        ClaimError::InvalidLease => (
            ERR_OP_REQUEST_REFUSED,
            "The lease is lapsed, terminal, or out of bounds (1..=300000 ms on the admission \
             clock, within the session's expiry, and a renewal must strictly extend it): expire \
             or reclaim a lapsed claim.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        ClaimError::InvalidTransition => (
            ERR_OP_REQUEST_REFUSED,
            "The claim lifecycle does not admit that transition from its current state; \
             inspect the claim.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        ClaimError::DependencyPending => (
            ERR_OP_REQUEST_REFUSED,
            "A dependency claim has not completed at the session's anchor; complete it first.",
            "backoff",
            ResponseSafeRetry::YesAfterRefresh,
        ),
        ClaimError::CapacityExceeded | ClaimError::CounterExhausted => (
            ERR_BUDGET_EXHAUSTED,
            "A bounded claim store limit was reached; claim history is never evicted to proceed.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        ClaimError::ClockRegression => (
            ERR_CLOCK_UNCERTAIN,
            "The admitted session clock regressed below the claim store's watermark.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        ClaimError::Contract(_) => (
            ERR_OP_REQUEST_REFUSED,
            "A claim, case, or session identity is malformed.",
            "never_unchanged",
            ResponseSafeRetry::No,
        ),
        ClaimError::Session(
            fss_reference::agent_session::ReferenceSessionError::GrantEscalation,
        ) => (
            ERR_AUTH_DENIED,
            "The session was not negotiated with the work-claim grant; open a new session.",
            "operator_action_required",
            ResponseSafeRetry::No,
        ),
        ClaimError::Session(_) => (
            ERR_AGENT_SESSION_STALE,
            "The session no longer admits the command (closed, expired, or rebased); resume or \
             open a session.",
            "rebase_required",
            ResponseSafeRetry::No,
        ),
    };
    Refusal {
        error_id,
        reason,
        guidance,
        recovery_class,
        safe_retry,
    }
}

/// A bound read already captured this position. Reopening the deployment here could
/// attribute the refusal to a later head, or replace it with an unrelated I/O failure.
pub(crate) fn refuse_observed_view(
    operation: &Operation,
    (anchor, observed_at): &(LedgerAnchor, fss_core::TimestampNs),
    tokens: Option<u64>,
    refusal: Refusal,
    runtime_time: bool,
) -> (String, ExitIdentity) {
    let mut requested = BudgetVector::ZERO;
    // A refused default has no admitted allowance. An explicit limit is still the
    // caller's request, even when the current grant cannot accommodate it.
    requested.tokens = tokens.unwrap_or(0);
    let mut preserved_truth =
        vec!["The request did not rebase the workspace or change grants.".into()];
    if runtime_time {
        preserved_truth.push(
            "The runtime handles clock and expiry admission separately. Any recorded watermark remains in force."
                .into(),
        );
    }
    let boundary = fss_core::ExecutionBoundary {
        completed: vec!["Observed the deployment position and refused the requested view.".into()],
        not_started: vec!["View delivery, token debit and effect execution.".into()],
        possibly_occurred: Vec::new(),
        preserved_truth,
        invalidated: Vec::new(),
    };
    rendered(
        refusal_response_with_budget(
            operation,
            anchor,
            observed_at.0,
            refusal,
            Some(boundary),
            (&requested, &BudgetVector::ZERO),
        ),
        ExitIdentity::AGENT_REFUSED,
        operation.command,
        &operation.root,
    )
}

/// Render a typed refusal, optionally preserving a caller's known or possible durable progress.
pub(crate) fn refusal_response(
    operation: &Operation,
    anchor: &LedgerAnchor,
    created_at_ns: i128,
    refusal: Refusal,
    boundary: Option<fss_core::ExecutionBoundary>,
) -> Result<String, Box<dyn std::error::Error>> {
    refusal_response_with_budget(
        operation,
        anchor,
        created_at_ns,
        refusal,
        boundary,
        (&BudgetVector::ZERO, &BudgetVector::ZERO),
    )
}

pub(crate) fn refusal_response_with_budget(
    operation: &Operation,
    anchor: &LedgerAnchor,
    created_at_ns: i128,
    refusal: Refusal,
    boundary: Option<fss_core::ExecutionBoundary>,
    (requested, consumed): (&BudgetVector, &BudgetVector),
) -> Result<String, Box<dyn std::error::Error>> {
    let request_digest = crate::orient_cmd::request_identity(operation.name, |encoder| {
        encoder.bytes(&operation.request);
        operation.principal.encode_canonical(encoder);
        anchor.encode_canonical(encoder);
    });
    let decision_fingerprint = if refusal.error_id == ERR_BUDGET_EXHAUSTED
        && matches!(operation.name, "session.orient" | "explain")
    {
        // An intervening debit can change recovery without changing the deployment
        // anchor or caller's request. Keep the request identity stable across both.
        crate::orient_cmd::request_identity("fss.cli.view_budget_refusal.v1", |encoder| {
            encoder.digest(request_digest);
            encoder.text(refusal.error_id);
            encoder.text(refusal.recovery_class);
        })
    } else {
        request_digest
    };
    let parts = ResponseParts {
        operation: operation.name,
        request_digest,
        principal: operation.principal.clone(),
        session_id: None,
        mission_id: None,
        anchor: anchor.clone(),
        view: operation.view,
        capability: operation.capability,
        outcome: ResponseOutcome::Refused,
        error_id: Some(refusal.error_id),
        payload_schema: operation.payload_schema,
        payload_json: "null".to_owned(),
        epistemic_state: KnowledgeState::Unknown,
        completeness: Completeness::Partial,
        warnings: Vec::new(),
        contradictions: Vec::new(),
        degradation: vec![refusal.reason, refusal.guidance.to_owned()],
        budgets_json: agent_json::budget_summary(requested, consumed),
        proof_pointers: vec![anchor.state_root.to_text()],
        affordances: Vec::new(),
        affordance_objects: Vec::new(),
        decision_fingerprint,
        compression_receipt_id: None,
        continuation: None,
        recovery_class: refusal.recovery_class,
        safe_retry: refusal.safe_retry,
        boundary: boundary.unwrap_or_else(|| fss_core::ExecutionBoundary {
            completed: vec![format!(
                "Read the deployment at commit {}; the request was refused.",
                anchor.commit_sequence
            )],
            not_started: vec!["The requested session command.".to_owned()],
            possibly_occurred: Vec::new(),
            preserved_truth: vec![
                "No authority-ledger batch, effect-journal record, or deployment spool object \
                 was written."
                    .to_owned(),
            ],
            invalidated: Vec::new(),
        }),
        created_at_ns,
        workspace_revision: None,
        idempotency_key: None,
    };
    crate::orient_cmd::build_response_with_resnapshot(
        parts,
        refusal.error_id == ERR_AGENT_SESSION_STALE,
    )
}

pub(crate) fn refuse(
    operation: &Operation,
    error: DeploymentSessionError,
) -> (String, ExitIdentity) {
    let refusal = match error {
        DeploymentSessionError::Time(
            fss_reference::deployment_session::SessionTimeError::Cancelled,
        ) => return cancelled_response(operation),
        DeploymentSessionError::Read(read) => {
            return read_refusal(operation.command, &operation.root, &read);
        }
        other => match classify(other) {
            Ok(refusal) => refusal,
            Err(_) => return internal_failure(operation.command, &operation.root),
        },
    };
    refuse_typed(operation, refusal, ExitIdentity::AGENT_REFUSED)
}

/// Preserve interruption as an outcome, without treating it as clock uncertainty or rollback.
/// Like the existing refusal renderer, this bounded read supplies a real response anchor;
/// it never continues the cancelled command or writes a session/effect transition.
fn cancelled_response(operation: &Operation) -> (String, ExitIdentity) {
    let snapshot = match read_deployment(&operation.root, &OrientLimits::default()) {
        Ok(snapshot) => snapshot,
        Err(error) => return read_refusal(operation.command, &operation.root, &error),
    };
    let request_digest = crate::orient_cmd::request_identity(operation.name, |encoder| {
        encoder.bytes(&operation.request);
        operation.principal.encode_canonical(encoder);
        snapshot.anchor.encode_canonical(encoder);
    });
    rendered(
        build_response(ResponseParts {
            operation: operation.name,
            request_digest,
            principal: operation.principal.clone(),
            session_id: None,
            mission_id: None,
            anchor: snapshot.anchor.clone(),
            view: operation.view,
            capability: operation.capability,
            outcome: ResponseOutcome::Cancelled,
            error_id: None,
            payload_schema: operation.payload_schema,
            payload_json: "null".to_owned(),
            epistemic_state: KnowledgeState::Unknown,
            completeness: Completeness::Partial,
            warnings: Vec::new(),
            contradictions: Vec::new(),
            degradation: vec![
                "The caller cancelled at a session authority checkpoint. Earlier durable work \
                 is not rolled back; inspect committed state before deciding whether to retry."
                    .to_owned(),
                "The bounded refusal read supplies this anchor. Failed-call work is not fully \
                 metered; zero budget placeholders do not claim zero work."
                    .to_owned(),
            ],
            budgets_json: agent_json::budget_summary(&BudgetVector::ZERO, &BudgetVector::ZERO),
            proof_pointers: vec![snapshot.anchor.state_root.to_text()],
            affordances: Vec::new(),
            affordance_objects: Vec::new(),
            decision_fingerprint: request_digest,
            compression_receipt_id: None,
            continuation: None,
            recovery_class: "operator_action_required",
            safe_retry: ResponseSafeRetry::No,
            boundary: fss_core::ExecutionBoundary {
                completed: vec![
                    "Observed caller cancellation at the native session authority checkpoint."
                        .to_owned(),
                ],
                not_started: Vec::new(),
                possibly_occurred: vec![
                    "Session-owned admission or other durable work before the cancellation \
                     checkpoint may already be committed."
                        .to_owned(),
                ],
                preserved_truth: vec![
                    "Existing durable state and effect outcomes were not rolled back.".to_owned(),
                ],
                invalidated: Vec::new(),
            },
            created_at_ns: snapshot.latest_evidence_time.0,
            workspace_revision: None,
            idempotency_key: None,
        }),
        ExitIdentity::AGENT_REFUSED,
        operation.command,
        &operation.root,
    )
}

/// Renders one already-classified refusal as an envelope at the deployment's committed anchor.
pub(crate) fn refuse_typed(
    operation: &Operation,
    refusal: Refusal,
    exit: ExitIdentity,
) -> (String, ExitIdentity) {
    refuse_typed_with_boundary(operation, refusal, exit, None)
}

/// Preserve native progress when a refusal occurs after the request began execution.
pub(crate) fn refuse_typed_with_boundary(
    operation: &Operation,
    refusal: Refusal,
    exit: ExitIdentity,
    boundary: Option<fss_core::ExecutionBoundary>,
) -> (String, ExitIdentity) {
    // A refusal is still subject to the operation's original read authority.
    let read = if operation.name == "session.orient" {
        crate::orient_cmd::read_orientation_snapshot
    } else {
        read_deployment
    };
    let snapshot = match read(&operation.root, &OrientLimits::default()) {
        Ok(snapshot) => snapshot,
        // No reliable anchor exists for the refusal. Preserve the deployment
        // reader's redacted reason and recovery advice in the CLI diagnostic.
        Err(error) => return read_refusal(operation.command, &operation.root, &error),
    };
    rendered(
        refusal_response(
            operation,
            &snapshot.anchor,
            snapshot.latest_evidence_time.0,
            refusal,
            boundary,
        ),
        exit,
        operation.command,
        &operation.root,
    )
}

fn execute_open(
    args: &SessionOpenArgs,
    clock: crate::session_time::Clock<'_>,
) -> (String, ExitIdentity) {
    let request = OpenSessionRequest {
        mission: args.mission.clone(),
        objective: args.objective.clone(),
        principal: args.principal.clone(),
        view: args.view,
        token_budget: args.budget_tokens,
    };
    if let Some(expected_site) = &args.site
        && let Ok(snapshot) =
            crate::orient_cmd::read_orientation_snapshot(&args.root, &OrientLimits::default())
        && let Err(reason) = crate::compact_envelope::verify_site_filter(
            Some(expected_site.as_str()),
            &snapshot.anchor.site_lineage,
        )
    {
        let operation = Operation {
            command: "session",
            name: "session.open",
            capability: CAPABILITY_SESSION_OPEN,
            payload_schema: SITUATION_PAYLOAD_SCHEMA,
            view: args.view,
            root: args.root.clone(),
            principal: args.principal.clone(),
            request: [args.mission.as_bytes(), b"\0", args.objective.as_bytes()].concat(),
        };
        return rendered(
            refusal_response(
                &operation,
                &snapshot.anchor,
                snapshot.latest_evidence_time.0,
                Refusal {
                    error_id: ERR_OP_REQUEST_REFUSED,
                    reason,
                    guidance: "Pass the deployment's exact --site lineage identifier or omit --site.",
                    recovery_class: "never_unchanged",
                    safe_retry: ResponseSafeRetry::No,
                },
                None,
            ),
            ExitIdentity::AGENT_REFUSED,
            "session",
            &args.root,
        );
    }
    match open_session(crate::session_time::context(&args.root, clock), &request) {
        Ok(opened) => rendered(
            open_response(&opened, args.compact),
            ExitIdentity::SUCCESS,
            "session",
            &args.root,
        ),
        Err(error) => refuse(
            &Operation {
                command: "session",
                name: "session.open",
                capability: CAPABILITY_SESSION_OPEN,
                payload_schema: SITUATION_PAYLOAD_SCHEMA,
                view: args.view,
                root: args.root.clone(),
                principal: args.principal.clone(),
                request: [args.mission.as_bytes(), b"\0", args.objective.as_bytes()].concat(),
            },
            error,
        ),
    }
}

fn execute_handoff(
    args: &SessionHandoffArgs,
    clock: crate::session_time::Clock<'_>,
) -> (String, ExitIdentity) {
    let operation = Operation {
        command: "session",
        name: "handoff",
        capability: CAPABILITY_HANDOFF_WRITE,
        payload_schema: HANDOFF_PAYLOAD_SCHEMA,
        view: AgentView::Handoff,
        root: args.root.clone(),
        principal: args.principal.clone(),
        request: args.session.as_str().as_bytes().to_vec(),
    };
    let request = HandoffRequest {
        session_id: args.session.clone(),
        principal: args.principal.clone(),
        note: args.note.clone(),
    };
    let prepared = match prepare_handoff(crate::session_time::context(&args.root, clock), &request)
    {
        Ok(prepared) => prepared,
        Err(error) => return refuse(&operation, error),
    };
    let children = handoff_children(&prepared);
    let orientation = prepared.orientation.clone();
    let objective = prepared.orientation.objective.desired_outcome.clone();
    let journal_root = prepared.journal_root;
    let request_digest = prepared.request_digest;
    let published = match clock {
        Some(clock) => prepared.publish_with_time(&children, clock),
        None => prepared.publish(&children),
    };
    match published {
        Ok(published) => rendered(
            handoff_response(
                &orientation,
                &published,
                &objective,
                &children,
                journal_root,
                request_digest,
            ),
            ExitIdentity::SUCCESS,
            "session",
            &args.root,
        ),
        Err(error) => refuse(&operation, error),
    }
}

fn execute_resume(
    args: &SessionResumeArgs,
    clock: crate::session_time::Clock<'_>,
) -> (String, ExitIdentity) {
    let request = ResumeRequest {
        handoff_id: args.handoff.clone(),
        principal: args.principal.clone(),
    };
    match resume_session(crate::session_time::context(&args.root, clock), &request) {
        Ok(resumed) => rendered(
            resume_response(&resumed),
            ExitIdentity::SUCCESS,
            "session",
            &args.root,
        ),
        Err(error) => refuse(
            &Operation {
                command: "session",
                name: "session.resume",
                capability: CAPABILITY_SESSION_READ,
                payload_schema: SITUATION_PAYLOAD_SCHEMA,
                view: AgentView::Handoff,
                root: args.root.clone(),
                principal: args.principal.clone(),
                request: args.handoff.as_str().as_bytes().to_vec(),
            },
            error,
        ),
    }
}

/// Executes one `fss session` subcommand, returning the rendered response and its exit identity.
#[must_use]
pub fn execute_session(command: &SessionCommand) -> (String, ExitIdentity) {
    execute_session_with_time(command, None)
}

pub(crate) fn execute_session_with_time(
    command: &SessionCommand,
    clock: crate::session_time::Clock<'_>,
) -> (String, ExitIdentity) {
    match command {
        SessionCommand::Open(args) => execute_open(args, clock),
        SessionCommand::Handoff(args) => execute_handoff(args, clock),
        SessionCommand::Resume(args) => execute_resume(args, clock),
    }
}

#[cfg(test)]
mod tests {
    use super::{DeploymentSessionError, ResponseSafeRetry, classify};

    #[test]
    fn clock_storage_refusal_directs_the_operator_to_historical_inspection()
    -> Result<(), DeploymentSessionError> {
        let row = classify(DeploymentSessionError::ClockStorageReadOnly)?;
        assert_eq!(row.error_id, fss_core::ERR_OP_EXECUTION_FAILED_001);
        assert_eq!(row.recovery_class, "operator_action_required");
        assert!(matches!(row.safe_retry, ResponseSafeRetry::No));
        assert_eq!(
            row.reason,
            "the live session clock cannot be recorded on read-only storage"
        );
        assert_eq!(
            row.guidance,
            "Live reads require an authorized session on writable storage. For history, \
             use fss-backup agent-inspect --root <DIR> --allow-originals only with \
             original-read permission."
        );
        Ok(())
    }
}
